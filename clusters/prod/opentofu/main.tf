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
      image = "factory.talos.dev/installer/${talos_image_factory_schematic.this.id}:${var.talos_version}"
    } } })],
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

output "kubeconfig" {
  value     = talos_cluster_kubeconfig.this.kubeconfig_raw
  sensitive = true
}

output "schematic_id" {
  value = talos_image_factory_schematic.this.id
}
