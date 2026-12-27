# Plan and Execute stages of the MAPE-K loop (stage 5, D21). A Sentinel automation rule runs
# the containment playbook when either detection rule opens an incident, and a second rule runs
# it when a repeat alert joins an open incident. The playbook adds the attacker IP to the
# quarantine rule on both NSGs (D16) and records the block, with an expiry time, in a Sentinel
# watchlist (the Knowledge part). How long a block lasts depends on the current posture
# (posture.tf); if the posture cannot be read, the block gets the NORMAL duration. An expiry
# playbook removes blocks whose time is up. Both playbooks are Consumption Logic Apps in the
# monitoring region (D18).
#
# Fast path (stage 5b, D23): a sensor on each SSH decoy posts a contact straight to a third
# Logic App over HTTPS, skipping ingestion and the Sentinel pipeline. It shares the containment
# playbook's guardrails (playbooks/block_ip.json.tftpl and update_rules.json.tftpl) and accepts
# only Entra ID tokens issued to the decoys' managed identity. Sentinel still raises the incident
# and finds the IP already blocked.

data "azurerm_client_config" "current" {}

# "Azure Security Insights" is Microsoft Sentinel's own service principal. It needs a role on the
# playbooks' resource group before an automation rule may run them.
data "azuread_service_principal" "sentinel" {
  client_id = "98785600-1bb7-4fb9-b9fa-19afe2c8a360"
}

locals {
  # Ranges the playbook must never block: private, shared, loopback, link-local, multicast and
  # reserved space, the Azure platform address, the legitimate clients, and any extras.
  reserved_cidrs = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "168.63.129.16/32",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
  ]
  containment_allowlist = distinct(concat(local.reserved_cidrs, var.legit_client_cidrs, var.containment_allowlist_cidrs))

  # Logic Apps has no CIDR functions, so each range is handed over as first and last address,
  # both as a number (a.b.c.d = a*2^24 + b*2^16 + c*2^8 + d). The playbook converts the IP the
  # same way and compares.
  allow_bounds = [for c in local.containment_allowlist : {
    cidr  = c
    first = split(".", cidrhost(c, 0))
    last  = split(".", cidrhost(c, -1))
  }]
  allow_ranges = [for b in local.allow_bounds : {
    cidr  = b.cidr
    start = b.first[0] * 16777216 + b.first[1] * 65536 + b.first[2] * 256 + b.first[3]
    end   = b.last[0] * 16777216 + b.last[1] * 65536 + b.last[2] * 256 + b.last[3]
  }]

  quarantine_rule_ids = [for k in sort(keys(azurerm_network_security_rule.quarantine)) : azurerm_network_security_rule.quarantine[k].id]

  # Built from the name rather than the watchlist resource, so the fast path (and with it the
  # decoy VMs) need not wait for Sentinel onboarding to finish.
  quarantine_watchlist_name = "honeynet-quarantine"
  watchlist_items_url       = "https://management.azure.com${azurerm_log_analytics_workspace.honeynet.id}/providers/Microsoft.SecurityInsights/watchlists/${local.quarantine_watchlist_name}/watchlistItems"

  playbook_auth = jsonencode({
    type     = "ManagedServiceIdentity"
    identity = azurerm_user_assigned_identity.playbook.id
    audience = "https://management.azure.com/"
  })

  # Shared guardrails: the per-IP checks and the rule update, rendered once per playbook.
  block_ip_vars = {
    auth                = local.playbook_auth
    watchlist_items_url = local.watchlist_items_url
    allow_ranges        = jsonencode(local.allow_ranges)
    max_active_blocks   = var.max_active_blocks
  }
  update_rules = templatefile("${path.module}/playbooks/update_rules.json.tftpl", {
    auth     = local.playbook_auth
    rule_ids = jsonencode(local.quarantine_rule_ids)
  })

  contain_definition = jsondecode(templatefile("${path.module}/playbooks/contain.json.tftpl", {
    auth                = local.playbook_auth
    watchlist_items_url = local.watchlist_items_url
    posture_item_url    = local.posture_item_url
    block_minutes       = local.block_minutes_by_posture
    block_ip = templatefile("${path.module}/playbooks/block_ip.json.tftpl", merge(local.block_ip_vars, {
      incident_number = "@{triggerBody()?['object']?['properties']?['incidentNumber']}"
      source          = "sentinel"
    }))
    update_rules = local.update_rules
  }))

  fastpath_definition = jsondecode(templatefile("${path.module}/playbooks/fastpath.json.tftpl", {
    auth                = local.playbook_auth
    watchlist_items_url = local.watchlist_items_url
    posture_item_url    = local.posture_item_url
    block_minutes       = local.block_minutes_by_posture
    block_ip = templatefile("${path.module}/playbooks/block_ip.json.tftpl", merge(local.block_ip_vars, {
      incident_number = ""
      source          = "fastpath"
    }))
    update_rules = local.update_rules
  }))

  expire_definition = jsondecode(templatefile("${path.module}/playbooks/expire.json.tftpl", {
    auth                = local.playbook_auth
    watchlist_items_url = local.watchlist_items_url
    rule_ids            = jsonencode(local.quarantine_rule_ids)
    placeholder         = local.quarantine_placeholder[0]
    interval_minutes    = var.expiry_check_minutes
  }))

  contain_workflow_name  = "la-contain-${var.environment}"
  expire_workflow_name   = "la-expire-${var.environment}"
  fastpath_workflow_name = "la-fastpath-${var.environment}"
  sentinel_connection    = "azuresentinel-${var.environment}"
}

# --- Knowledge: the quarantine watchlist ----------------------------------------------------
# One item per blocked IP: IP, BlockedAt, ExpiresAt, IncidentNumber, Source, Posture.

resource "azurerm_sentinel_watchlist" "quarantine" {
  name                       = local.quarantine_watchlist_name
  log_analytics_workspace_id = time_sleep.sentinel_ready.triggers["workspace_id"]
  display_name               = "Honeynet quarantine"
  description                = "IPs blocked by the containment playbook, with expiry times. Written by the playbooks, not by Terraform."
  item_search_key            = "IP"
}

# --- Identity and least-privilege roles -----------------------------------------------------
# A user-assigned identity, so its roles exist before the playbooks are created and the
# Sentinel trigger can subscribe on the first try.

resource "azurerm_user_assigned_identity" "playbook" {
  name                = "id-playbook-${var.environment}"
  location            = var.monitoring_location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
}

# Only what the playbooks do: read and write NSG security rules, and manage watchlists.
# Assigned at the narrowest scopes below, so in practice it reaches only the two quarantine
# rules and this workspace's watchlists.
resource "azurerm_role_definition" "containment" {
  name        = "Honeynet containment (${local.name_suffix})"
  scope       = azurerm_resource_group.honeynet.id
  description = "Lets the honeynet playbooks edit the quarantine rules and the quarantine watchlist."

  permissions {
    actions = [
      "Microsoft.Network/networkSecurityGroups/securityRules/read",
      "Microsoft.Network/networkSecurityGroups/securityRules/write",
      "Microsoft.SecurityInsights/watchlists/*",
    ]
  }

  assignable_scopes = [azurerm_resource_group.honeynet.id]
}

# Scope is the single quarantine rule, not the NSG: the identity cannot touch the allow rules.
resource "azurerm_role_assignment" "playbook_quarantine_rules" {
  for_each = azurerm_network_security_rule.quarantine

  scope              = each.value.id
  role_definition_id = azurerm_role_definition.containment.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.playbook.principal_id
  principal_type     = "ServicePrincipal"
}

resource "azurerm_role_assignment" "playbook_watchlist" {
  scope              = azurerm_log_analytics_workspace.honeynet.id
  role_definition_id = azurerm_role_definition.containment.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.playbook.principal_id
  principal_type     = "ServicePrincipal"
}

# Incident trigger and incident comments.
resource "azurerm_role_assignment" "playbook_sentinel_responder" {
  scope                = azurerm_log_analytics_workspace.honeynet.id
  role_definition_name = "Microsoft Sentinel Responder"
  principal_id         = azurerm_user_assigned_identity.playbook.principal_id
  principal_type       = "ServicePrincipal"
}

# Lets Microsoft Sentinel run playbooks in this resource group from automation rules.
resource "azurerm_role_assignment" "sentinel_runs_playbooks" {
  scope                = azurerm_resource_group.honeynet.id
  role_definition_name = "Microsoft Sentinel Automation Contributor"
  principal_id         = data.azuread_service_principal.sentinel.object_id
  principal_type       = "ServicePrincipal"
}

# Role assignments take a while to reach every Azure service. Without this pause the trigger
# subscription or the first run can fail with 403.
resource "time_sleep" "rbac_ready" {
  create_duration = "90s"

  depends_on = [
    azurerm_role_assignment.playbook_quarantine_rules,
    azurerm_role_assignment.playbook_watchlist,
    azurerm_role_assignment.playbook_sentinel_responder,
    azurerm_role_assignment.sentinel_runs_playbooks,
    azurerm_role_assignment.posture_query,
    azurerm_role_assignment.posture_watchlist,
  ]
}

# --- Playbooks ------------------------------------------------------------------------------
# Deployed as an ARM template because the Sentinel connection needs managed-identity
# authentication ("parameterValueType": "Alternative"), which the azurerm API connection
# resource cannot set. The workflow definitions live in playbooks/*.json.tftpl and are passed
# as parameters, so ARM does not try to read anything in them as a template expression.

resource "azurerm_resource_group_template_deployment" "playbooks" {
  name                = "playbooks-${local.name_suffix}"
  resource_group_name = azurerm_resource_group.honeynet.name
  deployment_mode     = "Incremental"

  parameters_content = jsonencode({
    containDefinition = { value = local.contain_definition }
    expireDefinition  = { value = local.expire_definition }
  })

  template_content = jsonencode({
    "$schema"      = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
    contentVersion = "1.0.0.0"
    parameters = {
      containDefinition = { type = "object" }
      expireDefinition  = { type = "object" }
    }
    resources = [
      {
        type       = "Microsoft.Web/connections"
        apiVersion = "2016-06-01"
        name       = local.sentinel_connection
        location   = var.monitoring_location
        kind       = "V1"
        tags       = local.tags
        properties = {
          displayName        = local.sentinel_connection
          parameterValueType = "Alternative"
          api = {
            id = "/subscriptions/${var.subscription_id}/providers/Microsoft.Web/locations/${var.monitoring_location}/managedApis/azuresentinel"
          }
        }
      },
      {
        type       = "Microsoft.Logic/workflows"
        apiVersion = "2019-05-01"
        name       = local.contain_workflow_name
        location   = var.monitoring_location
        tags       = local.tags
        dependsOn  = ["[resourceId('Microsoft.Web/connections', '${local.sentinel_connection}')]"]
        identity = {
          type                   = "UserAssigned"
          userAssignedIdentities = { (azurerm_user_assigned_identity.playbook.id) = {} }
        }
        properties = {
          state      = "Enabled"
          definition = "[parameters('containDefinition')]"
          parameters = {
            "$connections" = {
              value = {
                azuresentinel = {
                  connectionId   = "/subscriptions/${var.subscription_id}/resourceGroups/${azurerm_resource_group.honeynet.name}/providers/Microsoft.Web/connections/${local.sentinel_connection}"
                  connectionName = local.sentinel_connection
                  id             = "/subscriptions/${var.subscription_id}/providers/Microsoft.Web/locations/${var.monitoring_location}/managedApis/azuresentinel"
                  connectionProperties = {
                    authentication = {
                      type     = "ManagedServiceIdentity"
                      identity = azurerm_user_assigned_identity.playbook.id
                    }
                  }
                }
              }
            }
          }
        }
      },
      {
        type       = "Microsoft.Logic/workflows"
        apiVersion = "2019-05-01"
        name       = local.expire_workflow_name
        location   = var.monitoring_location
        tags       = local.tags
        identity = {
          type                   = "UserAssigned"
          userAssignedIdentities = { (azurerm_user_assigned_identity.playbook.id) = {} }
        }
        properties = {
          state      = "Enabled"
          definition = "[parameters('expireDefinition')]"
        }
      },
    ]
    outputs = {
      containWorkflowId = { type = "string", value = "[resourceId('Microsoft.Logic/workflows', '${local.contain_workflow_name}')]" }
      expireWorkflowId  = { type = "string", value = "[resourceId('Microsoft.Logic/workflows', '${local.expire_workflow_name}')]" }
    }
  })

  depends_on = [time_sleep.rbac_ready, azurerm_sentinel_watchlist.quarantine]
}

locals {
  contain_workflow_id = jsondecode(azurerm_resource_group_template_deployment.playbooks.output_content).containWorkflowId.value

  # Both automation rules act only on incidents from the honeynet's own detection rules.
  honeynet_incident_condition = {
    conditionType = "Property"
    conditionProperties = {
      propertyName = "IncidentRelatedAnalyticRuleIds"
      operator     = "Contains"
      propertyValues = [
        azurerm_sentinel_alert_rule_nrt.decoy_contact.id,
        azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.id,
      ]
    }
  }
}

# --- Automation rule: incident from either detection rule -> containment playbook ------------

resource "azurerm_sentinel_automation_rule" "contain" {
  # The API requires a GUID. Derived from the deployment suffix so a rebuild gets a new one
  # (Sentinel reserves deleted IDs for a while, see detection.tf).
  name                       = uuidv5("url", "honeynet/${local.name_suffix}/contain/${local.deployment_suffix}")
  log_analytics_workspace_id = time_sleep.sentinel_ready.triggers["workspace_id"]
  display_name               = "Honeynet: contain attacker IP"
  order                      = 1
  triggers_on                = "Incidents"
  triggers_when              = "Created"

  condition_json = jsonencode([local.honeynet_incident_condition])

  action_playbook {
    order        = 1
    logic_app_id = local.contain_workflow_id
    tenant_id    = data.azurerm_client_config.current.tenant_id
  }
}

# Alerts for the same IP are grouped into one incident for an hour (detection.tf), so an attacker
# who comes back after the block expired adds an alert to the open incident and creates no new
# one (seen live on 2026-12-27, D23). This rule runs the same playbook when an alert is added. If
# the IP is still blocked, the playbook only re-checks the rules. The "alerts added" condition is
# essential: the playbook's own comment also updates the incident and would trigger it forever.
resource "azurerm_sentinel_automation_rule" "contain_repeat" {
  name                       = uuidv5("url", "honeynet/${local.name_suffix}/contain-repeat/${local.deployment_suffix}")
  log_analytics_workspace_id = time_sleep.sentinel_ready.triggers["workspace_id"]
  display_name               = "Honeynet: contain attacker IP again (alert added)"
  order                      = 2
  triggers_on                = "Incidents"
  triggers_when              = "Updated"

  condition_json = jsonencode([
    local.honeynet_incident_condition,
    {
      conditionType       = "PropertyArrayChanged"
      conditionProperties = { arrayType = "Alerts", changeType = "Added" }
    },
  ])

  action_playbook {
    order        = 1
    logic_app_id = local.contain_workflow_id
    tenant_id    = data.azurerm_client_config.current.tenant_id
  }
}

# --- Fast path (stage 5b, D23) ---------------------------------------------------------------
# HTTP-triggered Logic App called by the sensor on each SSH decoy. Authorization policy: only an
# Entra ID token from this tenant, for Azure Resource Manager, whose subject is the decoys'
# managed identity (role-less, D06). SAS signatures are turned off, so the trigger URL is not a
# secret and no secret is stored on the decoy or in the Terraform state.
# It does not wait for the role assignments: the decoy VMs depend on this deployment, and the
# roles are needed only when a run happens.

locals {
  # Audience the sensor asks IMDS for. Azure Resource Manager is used only as a well-known
  # audience: the decoy identity has no roles there, so the token is useless anywhere else.
  fast_path_token_resource = "https://management.azure.com/"
  fast_path_url            = var.fast_path_enabled ? jsondecode(azurerm_resource_group_template_deployment.fastpath[0].output_content).fastPathUrl.value : ""
}

resource "azurerm_resource_group_template_deployment" "fastpath" {
  count = var.fast_path_enabled ? 1 : 0

  name                = "fastpath-${local.name_suffix}"
  resource_group_name = azurerm_resource_group.honeynet.name
  deployment_mode     = "Incremental"

  parameters_content = jsonencode({
    fastpathDefinition = { value = local.fastpath_definition }
  })

  template_content = jsonencode({
    "$schema"      = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
    contentVersion = "1.0.0.0"
    parameters = {
      fastpathDefinition = { type = "object" }
    }
    resources = [
      {
        type       = "Microsoft.Logic/workflows"
        apiVersion = "2019-05-01"
        name       = local.fastpath_workflow_name
        location   = var.monitoring_location
        tags       = local.tags
        identity = {
          type                   = "UserAssigned"
          userAssignedIdentities = { (azurerm_user_assigned_identity.playbook.id) = {} }
        }
        properties = {
          state      = "Enabled"
          definition = "[parameters('fastpathDefinition')]"
          accessControl = {
            triggers = {
              openAuthenticationPolicies = {
                policies = {
                  "decoy-sensor" = {
                    type = "AAD"
                    claims = [
                      { name = "iss", value = "https://sts.windows.net/${data.azurerm_client_config.current.tenant_id}/" },
                      { name = "aud", value = local.fast_path_token_resource },
                      { name = "sub", value = azurerm_user_assigned_identity.decoy_ama.principal_id },
                    ]
                  }
                }
              }
              sasAuthenticationPolicy = { state = "Disabled" }
            }
          }
        }
      },
    ]
    outputs = {
      # The trigger URL without a SAS signature: the workflow endpoint plus the Request trigger's path.
      fastPathUrl = {
        type  = "string"
        value = "[concat(reference(resourceId('Microsoft.Logic/workflows', '${local.fastpath_workflow_name}'), '2019-05-01').accessEndpoint, '/triggers/manual/paths/invoke?api-version=2016-10-01')]"
      }
    }
  })
}
