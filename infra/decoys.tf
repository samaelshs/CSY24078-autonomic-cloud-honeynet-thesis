module "decoy" {
  source   = "./modules/decoy"
  for_each = local.decoys

  name                          = each.key
  role                          = each.value.role
  hostname                      = each.value.hostname
  resource_group_name           = azurerm_resource_group.honeynet.name
  location                      = azurerm_resource_group.honeynet.location
  subnet_id                     = azurerm_subnet.decoys.id
  application_security_group_id = azurerm_application_security_group.decoys.id
  vm_size                       = var.vm_size
  admin_username                = var.admin_username
  admin_ssh_public_key          = var.admin_ssh_public_key
  cowrie_ref                    = var.cowrie_ref
  tags                          = local.tags

  # The NSG must be on the subnet before a public IP makes the VM reachable.
  depends_on = [azurerm_subnet_network_security_group_association.decoys]
}
