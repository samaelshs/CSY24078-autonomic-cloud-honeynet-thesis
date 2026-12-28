output "public_ips" {
  description = "Public IP of each role. The honeynet must allow them (attackctl.py vars prints the flags)."
  value       = { for name, ip in azurerm_public_ip.role : name => ip.ip_address }
}

output "vm" {
  description = "Where attackctl.py sends its commands."
  value = {
    name           = azurerm_linux_virtual_machine.attacker.name
    resource_group = azurerm_resource_group.attacker.name
  }
}

output "results" {
  description = "Storage account and container that receive the run results."
  value = {
    account   = azurerm_storage_account.results.name
    container = azurerm_storage_container.results.name
  }
}
