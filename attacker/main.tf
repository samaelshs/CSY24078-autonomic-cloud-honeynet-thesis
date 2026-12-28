# Attack harness (stage 8): one VM that plays every outside party of the evaluation.
#
# The VM has three addresses on one network card, each with its own public IP. The harness binds
# each connection to the address of the role it plays, so the honeynet sees three separate
# sources, while all times come from one clock. Three IPs is the regional limit (D18).
#
# There is no inbound access at all: runs are started with "az vm run-command", and the results
# go to a storage container through the VM's managed identity.

locals {
  name_suffix = "attacker-${var.environment}"
  subnet      = "10.100.1.0/24"

  # The first role gets the primary IP configuration.
  roles = {
    attacker  = { address = cidrhost(local.subnet, 10), primary = true }
    attacker2 = { address = cidrhost(local.subnet, 11), primary = false }
    client    = { address = cidrhost(local.subnet, 12), primary = false }
  }

  tags = {
    project     = "autonomic-cloud-honeynet"
    environment = var.environment
    managed_by  = "terraform"
    role        = "attack-harness"
  }
}

data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "attacker" {
  name     = "rg-${local.name_suffix}"
  location = var.location
  tags     = local.tags
}

# --- Network ----------------------------------------------------------------------------------
# Not peered with the honeynet: traffic takes the public path, like any outside attacker's.

resource "azurerm_virtual_network" "attacker" {
  name                = "vnet-${local.name_suffix}"
  location            = azurerm_resource_group.attacker.location
  resource_group_name = azurerm_resource_group.attacker.name
  address_space       = ["10.100.0.0/16"]
  tags                = local.tags
}

resource "azurerm_subnet" "attacker" {
  name                            = "snet-attacker"
  resource_group_name             = azurerm_resource_group.attacker.name
  virtual_network_name            = azurerm_virtual_network.attacker.name
  address_prefixes                = [local.subnet]
  default_outbound_access_enabled = false
}

# No rules on purpose: the defaults refuse everything from the internet and allow outbound.
# The empty list also makes Terraform remove any rule added by hand.
resource "azurerm_network_security_group" "attacker" {
  name                = "nsg-${local.name_suffix}"
  location            = azurerm_resource_group.attacker.location
  resource_group_name = azurerm_resource_group.attacker.name
  security_rule       = []
  tags                = local.tags
}

resource "azurerm_subnet_network_security_group_association" "attacker" {
  subnet_id                 = azurerm_subnet.attacker.id
  network_security_group_id = azurerm_network_security_group.attacker.id
}

resource "azurerm_public_ip" "role" {
  for_each = local.roles

  name                = "pip-${each.key}"
  location            = azurerm_resource_group.attacker.location
  resource_group_name = azurerm_resource_group.attacker.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_network_interface" "attacker" {
  name                = "nic-${local.name_suffix}"
  location            = azurerm_resource_group.attacker.location
  resource_group_name = azurerm_resource_group.attacker.name
  tags                = local.tags

  # Azure requires the primary configuration first; the keys sort that way.
  dynamic "ip_configuration" {
    for_each = local.roles
    content {
      name                          = ip_configuration.key
      primary                       = ip_configuration.value.primary
      subnet_id                     = azurerm_subnet.attacker.id
      private_ip_address_allocation = "Static"
      private_ip_address            = ip_configuration.value.address
      public_ip_address_id          = azurerm_public_ip.role[ip_configuration.key].id
    }
  }

  depends_on = [azurerm_subnet_network_security_group_association.attacker]
}

# --- Results storage ----------------------------------------------------------------------------

resource "azurerm_storage_account" "results" {
  name                            = "stattack${substr(sha1("${var.subscription_id}-${local.name_suffix}"), 0, 10)}"
  location                        = azurerm_resource_group.attacker.location
  resource_group_name             = azurerm_resource_group.attacker.name
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false
  tags                            = local.tags
}

resource "azurerm_storage_container" "results" {
  name                  = "results"
  storage_account_id    = azurerm_storage_account.results.id
  container_access_type = "private"
}

resource "azurerm_role_assignment" "vm_writes_results" {
  scope                = azurerm_storage_container.results.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_linux_virtual_machine.attacker.identity[0].principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "operator_reads_results" {
  scope                = azurerm_storage_container.results.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = data.azurerm_client_config.current.object_id
}

# --- VM ---------------------------------------------------------------------------------------------

resource "azurerm_linux_virtual_machine" "attacker" {
  name                            = "vm-${local.name_suffix}"
  computer_name                   = "attacker"
  location                        = azurerm_resource_group.attacker.location
  resource_group_name             = azurerm_resource_group.attacker.name
  size                            = var.vm_size
  admin_username                  = var.admin_username
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.attacker.id]
  tags                            = local.tags

  # The harness itself is not here: attackctl.py sends the current version with each run.
  custom_data = base64encode(templatefile("${path.module}/cloud-init/attacker.yaml.tftpl", {
    roles_json = jsonencode({ for name, r in local.roles : name => r.address })
  }))

  admin_ssh_key {
    username   = var.admin_username
    public_key = var.admin_ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  identity {
    type = "SystemAssigned"
  }

  boot_diagnostics {}
}
