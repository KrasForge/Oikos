variable "state_passphrase" {
  description = "Encrypts state and plan files; from the offline key store."
  type        = string
  sensitive   = true
}

variable "cluster_endpoint" {
  description = "Kubernetes API endpoint, for example https://10.0.0.1:6443."
  type        = string
}

variable "talos_version" {
  type    = string
  default = "v1.13.14"
}

variable "kubernetes_version" {
  description = "Not older than 1.35: KubeVirt needs image volumes switched on, 1.34 is out of support."
  type        = string
  default     = "1.36.8"
}

variable "nodes" {
  description = "One machine with both flags, or a core and a KVM machine (roadmap 2.2)."
  type = map(object({
    address       = string
    install_disk  = string
    data_disk     = optional(string) # whole disk for the databases and volumes; must be empty
    control_plane = bool
    kvm           = bool
  }))
  validation {
    condition     = length([for n in var.nodes : n if n.control_plane]) >= 1
    error_message = "At least one node must be a control plane."
  }
}
