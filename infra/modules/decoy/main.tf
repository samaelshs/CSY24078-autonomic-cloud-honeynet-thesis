# One decoy VM: public IP (inbound for the attacker, outbound for package installs, D16),
# NIC in the decoy ASG, Ubuntu 24.04 with the honeypot installed by cloud-init.
# Telemetry (stage 3): a role-less user-assigned identity, used only by the Azure Monitor Agent
# to authenticate to the ingestion endpoint (D06), and a DCR association choosing the log file.

locals {
  opencanary_config = {
    "device.node_id"     = var.hostname
    "ip.ignorelist"      = []
    "logtype.ignorelist" = []
    "logger" = {
      class = "PyLogger"
      kwargs = {
        formatters = { plain = { format = "%(message)s" } }
        handlers = {
          file = {
            class    = "logging.FileHandler"
            filename = "/var/log/opencanary/opencanary.json"
          }
        }
      }
    }

    "http.enabled"  = contains(["web", "web-db"], var.role)
    "http.port"     = 80
    "http.banner"   = "Apache/2.4.58 (Ubuntu)"
    "http.skin"     = "nasLogin"
    "mysql.enabled" = contains(["db", "web-db"], var.role)
    "mysql.port"    = 3306
    "mysql.banner"  = "5.7.44-log"

    # Everything else off.
    "ftp.enabled"       = false
    "git.enabled"       = false
    "httpproxy.enabled" = false
    "https.enabled"     = false
    "llmnr.enabled"     = false
    "mssql.enabled"     = false
    "ntp.enabled"       = false
    "portscan.enabled"  = false
    "rdp.enabled"       = false
    "redis.enabled"     = false
    "sip.enabled"       = false
    "smb.enabled"       = false
    "snmp.enabled"      = false
    "ssh.enabled"       = false
    "tcpbanner.enabled" = false
    "telnet.enabled"    = false
    "tftp.enabled"      = false
    "vnc.enabled"       = false
  }

  # Fast-path sensor settings (stage 5b, D23). Not secret: the trigger accepts only Entra ID
  # tokens of the decoy identity, which the sensor gets from IMDS at run time.
  sensor_config = jsonencode({
    url            = var.fast_path_url
    client_id      = var.fast_path_identity_client_id
    resource       = var.fast_path_token_resource
    log_path       = "/opt/cowrie/var/log/cowrie/cowrie.json"
    resend_minutes = var.fast_path_resend_minutes
    sensor         = var.hostname
  })

  # Persona (stage 5R, D22). The real admin account must not show up in the fake system, unless
  # its name is also one of the lure logins.
  persona_config = {
    hostname = var.hostname
    hide     = [for u in [var.admin_username] : u if !contains(var.cowrie_credentials[*].username, u)]
    logins   = var.cowrie_credentials
  }

  # Cowrie's user database: first match wins, no match is refused.
  userdb = join("", [for c in var.cowrie_credentials : "${c.username}:x:${c.password}\n"])

  cloud_init = var.role == "ssh" ? templatefile("${path.module}/cloud-init/cowrie.yaml.tftpl", {
    hostname          = var.hostname
    cowrie_ref        = var.cowrie_ref
    fast_path         = var.fast_path_url != ""
    sensor_config_b64 = base64encode(local.sensor_config)
    sensor_b64        = base64encode(file("${path.module}/sensor/honeysensor.py"))
    persona           = var.persona_enabled
    persona_b64       = base64encode(jsonencode(local.persona_config))
    userdb_b64        = base64encode(local.userdb)
    # Compressed, because custom data is limited to 64 KB.
    build_persona_gz    = base64gzip(file("${path.module}/persona/build_persona.py"))
    persona_commands_gz = base64gzip(file("${path.module}/persona/persona_commands.py"))
    }) : templatefile("${path.module}/cloud-init/opencanary.yaml.tftpl", {
    config_b64 = base64encode(jsonencode(local.opencanary_config))
  })
}

resource "azurerm_public_ip" "this" {
  name                = "pip-decoy-${var.name}"
  location            = var.location
  resource_group_name = var.resource_group_name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = var.tags
}

resource "azurerm_network_interface" "this" {
  name                = "nic-decoy-${var.name}"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags

  ip_configuration {
    name                          = "ipconfig1"
    subnet_id                     = var.subnet_id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.this.id
  }
}

resource "azurerm_network_interface_application_security_group_association" "this" {
  network_interface_id          = azurerm_network_interface.this.id
  application_security_group_id = var.application_security_group_id
}

resource "azurerm_linux_virtual_machine" "this" {
  name                            = "vm-decoy-${var.name}"
  computer_name                   = var.hostname
  location                        = var.location
  resource_group_name             = var.resource_group_name
  size                            = var.vm_size
  admin_username                  = var.admin_username
  disable_password_authentication = true
  network_interface_ids           = [azurerm_network_interface.this.id]
  custom_data                     = base64encode(local.cloud_init)
  tags                            = merge(var.tags, { role = "decoy-${var.role}" })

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
    type         = "UserAssigned"
    identity_ids = [var.user_assigned_identity_id]
  }

  lifecycle {
    precondition {
      condition     = length(base64encode(local.cloud_init)) < 65535
      error_message = "The cloud-init of decoy ${var.name} is larger than the 64 KB Azure accepts as custom data."
    }
  }

  # Managed boot diagnostics: enables the serial console if cloud-init fails.
  boot_diagnostics {}
}

resource "azurerm_virtual_machine_extension" "ama" {
  name                       = "AzureMonitorLinuxAgent"
  virtual_machine_id         = azurerm_linux_virtual_machine.this.id
  publisher                  = "Microsoft.Azure.Monitor"
  type                       = "AzureMonitorLinuxAgent"
  type_handler_version       = "1.0"
  auto_upgrade_minor_version = true
  automatic_upgrade_enabled  = true
  tags                       = var.tags

  # Tell the agent which identity to request tokens for (through IMDS).
  settings = jsonencode({
    authentication = {
      managedIdentity = {
        identifier-name  = "mi_res_id"
        identifier-value = var.user_assigned_identity_id
      }
    }
  })
}

resource "azurerm_monitor_data_collection_rule_association" "this" {
  name                    = "dcra-decoy-${var.name}"
  target_resource_id      = azurerm_linux_virtual_machine.this.id
  data_collection_rule_id = var.data_collection_rule_id
}
