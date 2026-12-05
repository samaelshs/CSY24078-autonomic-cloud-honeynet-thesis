# Segmentation and exposure (D08, D15, D16).
#
# Rules are separate azurerm_network_security_rule resources, never inline blocks,
# so Terraform manages only the rules it declares.
#
# Priorities (lower is evaluated first):
#   100  quarantine deny (contents written by the containment playbook)
#   200  service allow / egress control
#   300  egress control
#   4000 decoys: deny everything else from inside the VNet

# --- Application security groups -------------------------------------------

resource "azurerm_application_security_group" "decoys" {
  name                = "asg-decoys"
  location            = azurerm_resource_group.honeynet.location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
}

resource "azurerm_application_security_group" "prod" {
  name                = "asg-prod"
  location            = azurerm_resource_group.honeynet.location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
}

# --- Network security groups ------------------------------------------------

resource "azurerm_network_security_group" "decoys" {
  name                = "nsg-decoys"
  location            = azurerm_resource_group.honeynet.location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags

  lifecycle {
    precondition {
      condition     = !local.internet_mode || var.internet_exposure_approved
      error_message = "exposure_mode = \"internet\" exposes the decoys to anyone. Set internet_exposure_approved = true only after the advisor's ethics approval (D16)."
    }
  }
}

resource "azurerm_network_security_group" "prod" {
  name                = "nsg-prod"
  location            = azurerm_resource_group.honeynet.location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
}

resource "azurerm_subnet_network_security_group_association" "decoys" {
  subnet_id                 = azurerm_subnet.decoys.id
  network_security_group_id = azurerm_network_security_group.decoys.id
}

resource "azurerm_subnet_network_security_group_association" "prod" {
  subnet_id                 = azurerm_subnet.prod.id
  network_security_group_id = azurerm_network_security_group.prod.id
}

# --- Quarantine deny rules (both subnets) ------------------------------------
# Terraform owns the rule's existence and priority; the playbook owns its source list.

resource "azurerm_network_security_rule" "quarantine" {
  for_each = {
    decoys = azurerm_network_security_group.decoys.name
    prod   = azurerm_network_security_group.prod.name
  }

  name                        = "Quarantine-Deny-In"
  description                 = "Attacker IPs quarantined by the containment playbook. Source list is managed outside Terraform."
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefixes     = local.quarantine_placeholder
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.honeynet.name
  network_security_group_name = each.value

  lifecycle {
    ignore_changes = [source_address_prefixes, source_address_prefix]
  }
}

# --- Decoy subnet -------------------------------------------------------------

resource "azurerm_network_security_rule" "decoys_allow_services" {
  count = local.internet_mode || length(var.attacker_source_cidrs) > 0 ? 1 : 0

  name                                       = "Allow-Decoy-Services-In"
  priority                                   = 200
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_ranges                    = var.decoy_service_ports
  source_address_prefix                      = local.internet_mode ? "Internet" : null
  source_address_prefixes                    = local.internet_mode ? null : var.attacker_source_cidrs
  destination_application_security_group_ids = [azurerm_application_security_group.decoys.id]
  resource_group_name                        = azurerm_resource_group.honeynet.name
  network_security_group_name                = azurerm_network_security_group.decoys.name
}

# Nothing inside the VNet has a reason to talk to a decoy (this also keeps prod and
# management traffic out of the decoy logs). Overrides the default AllowVnetInBound.
resource "azurerm_network_security_rule" "decoys_deny_vnet_in" {
  name                        = "Deny-VNet-In"
  priority                    = 4000
  direction                   = "Inbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "VirtualNetwork"
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.honeynet.name
  network_security_group_name = azurerm_network_security_group.decoys.name
}

# Azure Monitor Agent upload (D06).
resource "azurerm_network_security_rule" "decoys_allow_azure_monitor_out" {
  name                        = "Allow-AzureMonitor-Out"
  priority                    = 200
  direction                   = "Outbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "443"
  source_address_prefix       = "*"
  destination_address_prefix  = "AzureMonitor"
  resource_group_name         = azurerm_resource_group.honeynet.name
  network_security_group_name = azurerm_network_security_group.decoys.name
}

# No lateral pivot from a decoy into private address space (D15).
resource "azurerm_network_security_rule" "decoys_deny_private_out" {
  name                         = "Deny-RFC1918-Out"
  priority                     = 300
  direction                    = "Outbound"
  access                       = "Deny"
  protocol                     = "*"
  source_port_range            = "*"
  destination_port_range       = "*"
  source_address_prefix        = "*"
  destination_address_prefixes = local.rfc1918
  resource_group_name          = azurerm_resource_group.honeynet.name
  network_security_group_name  = azurerm_network_security_group.decoys.name
}

# --- Prod subnet --------------------------------------------------------------

resource "azurerm_network_security_rule" "prod_allow_http" {
  count = local.internet_mode || length(concat(var.attacker_source_cidrs, var.legit_client_cidrs)) > 0 ? 1 : 0

  name                                       = "Allow-HTTP-In"
  priority                                   = 200
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "80"
  source_address_prefix                      = local.internet_mode ? "Internet" : null
  source_address_prefixes                    = local.internet_mode ? null : distinct(concat(var.attacker_source_cidrs, var.legit_client_cidrs))
  destination_application_security_group_ids = [azurerm_application_security_group.prod.id]
  resource_group_name                        = azurerm_resource_group.honeynet.name
  network_security_group_name                = azurerm_network_security_group.prod.name
}

# Prod never talks to the decoys, so any decoy contact stays a hostile signal.
resource "azurerm_network_security_rule" "prod_deny_decoys_out" {
  name                        = "Deny-To-Decoys-Out"
  priority                    = 300
  direction                   = "Outbound"
  access                      = "Deny"
  protocol                    = "*"
  source_port_range           = "*"
  destination_port_range      = "*"
  source_address_prefix       = "*"
  destination_address_prefix  = local.subnet_prefixes.decoys
  resource_group_name         = azurerm_resource_group.honeynet.name
  network_security_group_name = azurerm_network_security_group.prod.name
}
