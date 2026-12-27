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
  persona_enabled               = var.decoy_persona_enabled
  cowrie_credentials            = var.cowrie_credentials
  user_assigned_identity_id     = azurerm_user_assigned_identity.decoy_ama.id
  data_collection_rule_id       = each.value.role == "ssh" ? azurerm_monitor_data_collection_rule.cowrie.id : azurerm_monitor_data_collection_rule.opencanary.id

  # Fast path (stage 5b, D23)
  fast_path_url                = local.fast_path_url
  fast_path_identity_client_id = azurerm_user_assigned_identity.decoy_ama.client_id
  fast_path_token_resource     = local.fast_path_token_resource
  fast_path_resend_minutes     = var.block_minutes
  tags                         = local.tags

  # The NSG must be on the subnet before a public IP makes the VM reachable.
  depends_on = [azurerm_subnet_network_security_group_association.decoys]
}
