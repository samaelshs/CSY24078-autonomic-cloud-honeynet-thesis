variable "subscription_id" {
  description = "Azure subscription hosting the attacker. May differ from the honeynet's."
  type        = string
}

variable "admin_ssh_public_key" {
  description = "SSH public key for the admin user. Azure requires one; no inbound port is open, so it is not used."
  type        = string
}

variable "location" {
  description = "Region of the attacker. Kept apart from the honeynet's region because each region allows only 3 public IPs (D18)."
  type        = string
  default     = "belgiumcentral"

  validation {
    condition     = contains(["germanywestcentral", "belgiumcentral", "francecentral", "polandcentral", "switzerlandnorth"], var.location)
    error_message = "location must be one of the regions allowed by subscription policy: germanywestcentral, belgiumcentral, francecentral, polandcentral, switzerlandnorth."
  }
}

variable "environment" {
  description = "Short environment name used in resource names and tags."
  type        = string
  default     = "dev"

  validation {
    condition     = can(regex("^[a-z0-9]{2,8}$", var.environment))
    error_message = "environment must be 2-8 lowercase letters or digits."
  }
}

variable "vm_size" {
  description = "Size of the attacker VM. Check availability first: az vm list-skus -l <region> --size <size> -o table."
  type        = string
  default     = "Standard_D2s_v4"
}

variable "admin_username" {
  description = "Local admin user on the VM."
  type        = string
  default     = "azureadmin"
}
