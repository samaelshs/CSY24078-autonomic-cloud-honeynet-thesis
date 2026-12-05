resource "azurerm_virtual_network" "honeynet" {
  name                = "vnet-${local.name_suffix}"
  location            = azurerm_resource_group.honeynet.location
  resource_group_name = azurerm_resource_group.honeynet.name
  address_space       = [var.vnet_address_space]
  tags                = local.tags
}

# Decoy hosts (Cowrie). Any traffic reaching this subnet is treated as hostile.
resource "azurerm_subnet" "decoys" {
  name                 = "snet-decoys"
  resource_group_name  = azurerm_resource_group.honeynet.name
  virtual_network_name = azurerm_virtual_network.honeynet.name
  address_prefixes     = [local.subnet_prefixes.decoys]

  # Outbound internet goes through each VM's own public IP (D16), not implicit default outbound access.
  default_outbound_access_enabled = false
}

# The production workload that the quarantine protects.
resource "azurerm_subnet" "prod" {
  name                 = "snet-prod"
  resource_group_name  = azurerm_resource_group.honeynet.name
  virtual_network_name = azurerm_virtual_network.honeynet.name
  address_prefixes     = [local.subnet_prefixes.prod]

  default_outbound_access_enabled = false
}
