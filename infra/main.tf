resource "azurerm_resource_group" "honeynet" {
  name     = "rg-${local.name_suffix}"
  location = var.location
  tags     = local.tags
}
