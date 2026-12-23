# Talos nodes for the prod cluster (OIKOS-004). Machines are booted from the factory image
# below (rescue system, ISO or netboot); this configuration then installs and bootstraps them.
# Nothing here creates or pays for hardware.
terraform {
  required_version = ">= 1.10"
  required_providers {
    talos = {
      source  = "siderolabs/talos"
      version = "0.12.0"
    }
  }
  # State holds the cluster secrets: encrypted, never committed (see the cold-bootstrap runbook).
  encryption {
    key_provider "pbkdf2" "state" {
      passphrase = var.state_passphrase
    }
    method "aes_gcm" "state" {
      keys = key_provider.pbkdf2.state
    }
    state {
      method   = method.aes_gcm.state
      enforced = true
    }
    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}

locals {
  control_plane = { for name, node in var.nodes : name => node if node.control_plane }
  patches       = "${path.module}/../talos/patches"
}

resource "talos_image_factory_schematic" "this" {
  schematic = file("${path.module}/../talos/schematic.yaml")
}

# The Secure Boot installer, because the TPM keys of the encrypted volumes are sealed against a
# signed kernel image. The plain installer cannot enroll them and the node never starts.
data "talos_image_factory_urls" "this" {
  talos_version = var.talos_version
  schematic_id  = talos_image_factory_schematic.this.id
  platform      = "metal"
}

resource "talos_machine_secrets" "this" {
  talos_version = var.talos_version
}

data "talos_machine_configuration" "node" {
  for_each           = var.nodes
  cluster_name       = "oikos"
  cluster_endpoint   = var.cluster_endpoint
  machine_type       = each.value.control_plane ? "controlplane" : "worker"
  machine_secrets    = talos_machine_secrets.this.machine_secrets
  talos_version      = var.talos_version
  kubernetes_version = var.kubernetes_version
}

resource "talos_machine_configuration_apply" "node" {
  for_each                    = var.nodes
  client_configuration        = talos_machine_secrets.this.client_configuration
  machine_configuration_input = data.talos_machine_configuration.node[each.key].machine_configuration
  node                        = each.value.address
  config_patches = concat(
    [file("${local.patches}/common.yaml")],
    each.value.control_plane ? [file("${local.patches}/role-core.yaml")] : [],
    each.value.kvm ? [file("${local.patches}/role-kvm.yaml")] : [],
    [yamlencode({ machine = { install = {
      disk  = each.value.install_disk
      image = data.talos_image_factory_urls.this.urls.installer_secureboot
    } } })],
    # The encrypted partition that carries the TopoLVM volume group (openwiki/operations/cold-bootstrap.md).
    each.value.data_disk == null ? [] : [
      yamlencode({ machine = { nodeLabels = { "oikos.io/storage" = "true" } } }),
      yamlencode({
        apiVersion = "v1alpha1"
        kind       = "RawVolumeConfig"
        name       = "oikos"
        provisioning = {
          diskSelector = { match = "disk.dev_path == '${each.value.data_disk}'" }
          minSize      = "10GiB"
          grow         = true
        }
        encryption = {
          provider = "luks2"
          keys     = [{ slot = 0, tpm = { checkSecurebootStatusOnEnroll = true } }]
        }
      }),
    ],
  )
}

resource "talos_machine_bootstrap" "this" {
  depends_on           = [talos_machine_configuration_apply.node]
  client_configuration = talos_machine_secrets.this.client_configuration
  node                 = values(local.control_plane)[0].address
}

resource "talos_cluster_kubeconfig" "this" {
  depends_on           = [talos_machine_bootstrap.this]
  client_configuration = talos_machine_secrets.this.client_configuration
  node                 = values(local.control_plane)[0].address
}

data "talos_client_configuration" "this" {
  cluster_name         = "oikos"
  client_configuration = talos_machine_secrets.this.client_configuration
  endpoints            = [for node in local.control_plane : node.address]
  nodes                = [for node in var.nodes : node.address]
}

output "kubeconfig" {
  value     = talos_cluster_kubeconfig.this.kubeconfig_raw
  sensitive = true
}

output "talosconfig" {
  value     = data.talos_client_configuration.this.talos_config
  sensitive = true
}

output "schematic_id" {
  value = talos_image_factory_schematic.this.id
}

output "iso_url" {
  description = "Boot the machines from this image, with Secure Boot in setup mode."
  value       = data.talos_image_factory_urls.this.urls.iso_secureboot
}
