# Bastion Developer (D10): free, shared pool, portal-only SSH, one session at a time.
# No AzureBastionSubnet and no public IP needed. Used for the prod VM only: decoys
# have Cowrie on port 22 and are managed with `az vm run-command`.
resource "azurerm_bastion_host" "dev" {
  count = var.enable_bastion ? 1 : 0

  name                = "bas-${local.name_suffix}"
  location            = azurerm_resource_group.honeynet.location
  resource_group_name = azurerm_resource_group.honeynet.name
  sku                 = "Developer"
  virtual_network_id  = azurerm_virtual_network.honeynet.id
  tags                = local.tags

  lifecycle {
    precondition {
      # Developer SKU regions among the allowed ones (checked 2026-11-09, D10).
      condition     = contains(["germanywestcentral", "francecentral", "switzerlandnorth"], var.location)
      error_message = "Bastion Developer is not offered in ${var.location}. Set enable_bastion = false and manage VMs with az vm run-command."
    }
  }
}
