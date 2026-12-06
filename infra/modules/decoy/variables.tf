variable "name" {
  description = "Short decoy name, used in Azure resource names (e.g. ssh-01)."
  type        = string
}

variable "role" {
  description = "Decoy role: \"ssh\" runs Cowrie on 22; \"web\", \"db\" and \"web-db\" run OpenCanary on 80, 3306, or both."
  type        = string

  validation {
    condition     = contains(["ssh", "web", "db", "web-db"], var.role)
    error_message = "role must be ssh, web, db or web-db."
  }
}

variable "hostname" {
  description = "Hostname inside the OS and the one the honeypot reports to attackers. Should look like a real server."
  type        = string
}

variable "resource_group_name" {
  type = string
}

variable "location" {
  type = string
}

variable "subnet_id" {
  description = "Subnet the decoy NIC joins (snet-decoys)."
  type        = string
}

variable "application_security_group_id" {
  description = "ASG the decoy NIC joins (asg-decoys); NSG rules target it."
  type        = string
}

variable "vm_size" {
  type = string
}

variable "admin_username" {
  type = string
}

variable "admin_ssh_public_key" {
  description = "Required by Azure for Linux VMs. Unused in practice: the real sshd is disabled on decoys and they are managed with az vm run-command."
  type        = string
}

variable "cowrie_ref" {
  description = "Git ref (tag or commit) of Cowrie to check out. Empty = the repository's default branch; pin it once a build is known to work."
  type        = string
  default     = ""
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "user_assigned_identity_id" {
  description = "User-assigned managed identity for the Azure Monitor Agent. It has no RBAC role assignments (D06)."
  type        = string
}

variable "data_collection_rule_id" {
  description = "DCR that tells the Azure Monitor Agent which honeypot log to ship."
  type        = string
}
