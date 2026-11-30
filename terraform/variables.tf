variable "subscription_id" {
  description = "Azure Subscription ID for deploying temporary exhibition runners"
  type        = string
}

variable "honeypot_target_ip" {
  description = "Public IP address of YOUR OWN honeypot server (CandyJar / T-Pot / Cowrie)"
  type        = string
}

variable "honeypot_http_port" {
  description = "HTTP port exposed by your CandyJar / T-Pot honeypot"
  type        = number
  default     = 8080
}

variable "ssh_public_key" {
  description = "Your SSH public key (contents of ~/.ssh/id_rsa.pub or id_ed25519.pub)"
  type        = string
}

variable "vm_size" {
  description = "Azure VM SKU (Standard_B1s is cheapest for temporary demos)"
  type        = string
  default     = "Standard_B1s"
}

variable "duration_minutes" {
  description = "Auto-stop safety timer in minutes so runners never loop indefinitely"
  type        = number
  default     = 20
}

variable "runners" {
  description = "Map of temporary Azure regions and their assigned authorized simulation tool"
  type = map(object({
    location = string
    tool     = string # "curl" or "siege"
  }))
  default = {
    eastus = {
      location = "eastus"
      tool     = "curl"
    }
    westeurope = {
      location = "westeurope"
      tool     = "siege"
    }
    centralindia = {
      location = "centralindia"
      tool     = "curl"
    }
    japaneast = {
      location = "japaneast"
      tool     = "siege"
    }
  }
}
