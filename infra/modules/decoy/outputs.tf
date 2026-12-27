output "vm_id" {
  value = azurerm_linux_virtual_machine.this.id
}

output "vm_name" {
  value = azurerm_linux_virtual_machine.this.name
}

output "role" {
  value = var.role
}

output "public_ip" {
  value = azurerm_public_ip.this.ip_address
}

output "private_ip" {
  value = azurerm_network_interface.this.private_ip_address
}

output "cloud_init" {
  description = "Rendered cloud-init (for tests and debugging)."
  value       = local.cloud_init
}

output "sensor_config" {
  description = "Settings file of the fast-path sensor (SSH decoys with the fast path on)."
  value       = local.sensor_config
}

output "persona_config" {
  description = "Settings of the persona build (SSH decoys with the persona on)."
  value       = local.persona_config
}

output "userdb" {
  description = "Cowrie user database (SSH decoys with the persona on)."
  value       = local.userdb
}
