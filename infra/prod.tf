# The production workload the quarantine protects: one nginx web VM (D15).

resource "azurerm_public_ip" "prod" {
  name                = "pip-prod-web"
  location            = azurerm_resource_group.honeynet.location
  resource_group_name = azurerm_resource_group.honeynet.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_network_interface" "prod" {
  name                = "nic-prod-web"
  location            = azurerm_resource_group.honeynet.location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags

  ip_configuration {
    name                          = "ipconfig1"
    subnet_id                     = azurerm_subnet.prod.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.prod.id
  }

  depends_on = [azurerm_subnet_network_security_group_association.prod]
}

resource "azurerm_network_interface_application_security_group_association" "prod" {
  network_interface_id          = azurerm_network_interface.prod.id
  application_security_group_id = azurerm_application_security_group.prod.id
}

resource "azurerm_linux_virtual_machine" "prod" {
  name                            = "vm-prod-web"
  computer_name                   = "srv-portal01"
  location                        = azurerm_resource_group.honeynet.location
  resource_group_name             = azurerm_resource_group.honeynet.name
  size                            = var.vm_size
  admin_username                  = var.admin_username
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.prod.id]
  custom_data                     = base64encode(file("${path.module}/cloud-init/prod.yaml"))
  tags                            = merge(local.tags, { role = "prod-web" })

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

  boot_diagnostics {}

  lifecycle {
    precondition {
      condition     = local.vm_count <= var.max_vms_per_region
      error_message = "This plan needs ${local.vm_count} VMs and public IPs in ${var.location}, above max_vms_per_region (${var.max_vms_per_region}). Use a smaller decoy_profile or raise the quota (D18)."
    }
  }
}
