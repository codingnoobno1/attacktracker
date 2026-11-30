variable "subscription_id" {
  description = "Azure Subscription ID for deploying the 5-region tracked VM fleet"
  type        = string
}

variable "ssh_public_key" {
  description = "SSH public key for administrative access (e.g. ~/.ssh/id_ed25519.pub)"
  type        = string
}

variable "allowed_admin_cidr" {
  description = "CIDR block allowed to reach SSH (22) and the Python VM Tracker port (e.g. your public IP /32)"
  type        = string
  default     = "0.0.0.0/0"
}

variable "vm_tracker_port" {
  description = "TCP port for the read-only Python VM Tracker HTTP status server"
  type        = number
  default     = 9000
}

variable "vm_size" {
  description = "Azure VM SKU (Standard_B1s is cost-effective for telemetry nodes)"
  type        = string
  default     = "Standard_B1s"
}

variable "azure_vms" {
  description = "5 global Azure regions for the tracked VM fleet (US East, Europe, India, Japan, Southeast Asia)"
  type = map(object({
    location = string
    label    = string
  }))
  default = {
    eastus = {
      location = "eastus"
      label    = "US East (Virginia)"
    }
    westeurope = {
      location = "westeurope"
      label    = "West Europe (Amsterdam)"
    }
    centralindia = {
      location = "centralindia"
      label    = "Central India (Pune)"
    }
    japaneast = {
      location = "japaneast"
      label    = "Japan East (Tokyo)"
    }
    southeastasia = {
      location = "southeastasia"
      label    = "Southeast Asia (Singapore)"
    }
  }
}
