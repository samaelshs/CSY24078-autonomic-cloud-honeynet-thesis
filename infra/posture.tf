# Threat posture (stages 6 and 7, D13/D26/D27). Every few minutes a playbook counts the recent decoy
# activity and derives a target posture (NORMAL, ALERT, UNDER_ATTACK) in two ways: from fixed
# thresholds, and from an AI model that reads the same counts (ai.tf). The model may only raise the
# threshold result; if it gives no valid answer, the thresholds decide alone. The overall posture
# then moves at most one level towards the target. It is kept in a watchlist (Knowledge). The
# containment playbooks read it to decide how long a new block lasts (Plan). Every decision is
# logged to Posture_CL with both results.

locals {
  # Built from names, like the quarantine watchlist: the fast path must not wait for Sentinel.
  posture_watchlist_name = "honeynet-posture"
  posture_item_id        = uuidv5("url", "honeynet/posture/current")
  posture_item_url       = "https://management.azure.com${azurerm_log_analytics_workspace.honeynet.id}/providers/Microsoft.SecurityInsights/watchlists/${local.posture_watchlist_name}/watchlistItems/${local.posture_item_id}"
  posture_workflow_name  = "la-posture-${var.environment}"

  posture_columns = {
    TimeGenerated      = "datetime"
    Engine             = "string" # what set the target: "ai", "fallback" (AI on, no valid answer) or "thresholds"
    PreviousPosture    = "string"
    ThresholdPosture   = "string"
    ModelPosture       = "string" # the model's own answer, before the guardrail; empty if none
    ModelStatus        = "string" # "ok", "rejected" (answer failed the schema) or "no answer"
    ModelReason        = "string"
    ModelMs            = "int"
    ModelTokensIn      = "int"
    ModelTokensOut     = "int"
    TargetPosture      = "string"
    Posture            = "string"
    CalmCycles         = "int"
    Contacts           = "int"
    Sources            = "int"
    Services           = "int"
    LoginAttempts      = "int"
    LoginSuccesses     = "int"
    Commands           = "int"
    PrevContacts       = "int" # the window before, for the model only
    PrevSources        = "int"
    PrevServices       = "int"
    PrevLoginAttempts  = "int"
    PrevLoginSuccesses = "int"
    PrevCommands       = "int"
  }

  # How long a new block lasts in each posture.
  block_minutes_by_posture = {
    NORMAL       = var.block_minutes
    ALERT        = var.block_minutes * var.posture_block_multipliers.alert
    UNDER_ATTACK = var.block_minutes * var.posture_block_multipliers.under_attack
  }

  # One managed identity, one token audience per API.
  posture_auth = { for api, audience in {
    arm   = "https://management.azure.com/"
    query = "https://api.loganalytics.io" # the newer api.loganalytics.azure.com audience is unknown to the tenant (AADSTS500011)
    log   = "https://monitor.azure.com/"
    model = "https://cognitiveservices.azure.com"
    } : api => jsonencode({
      type     = "ManagedServiceIdentity"
      identity = azurerm_user_assigned_identity.posture.id
      audience = audience
  }) }

  posture_definition = jsondecode(templatefile("${path.module}/playbooks/posture.json.tftpl", {
    interval_minutes = var.posture_check_minutes
    window_minutes   = var.posture_window_minutes
    calm_cycles      = var.posture_calm_cycles
    posture_item_url = local.posture_item_url
    workspace_guid   = azurerm_log_analytics_workspace.honeynet.workspace_id
    log_url          = "${azurerm_monitor_data_collection_endpoint.posture.logs_ingestion_endpoint}/dataCollectionRules/${azurerm_monitor_data_collection_rule.posture.immutable_id}/streams/Custom-Posture?api-version=2023-01-01"
    arm_auth         = local.posture_auth["arm"]
    query_auth       = local.posture_auth["query"]
    log_auth         = local.posture_auth["log"]
    model_auth       = local.posture_auth["model"]
    model_url        = local.model_url
    model_request    = jsonencode(local.model_request)
    answer_schema    = jsonencode(local.answer_schema)

    # The guardrail. Model_target is -1 without a valid answer, so max() leaves the threshold
    # result. No decoy activity (threshold 0) is always NORMAL, whatever the model says.
    target_expression = local.ai_drives ? "@if(equals(outputs('Threshold_target'), 0), 0, max(outputs('Threshold_target'), outputs('Model_target')))" : "@outputs('Threshold_target')"
    engine_expression = local.ai_drives ? "@{if(less(outputs('Model_target'), 0), 'fallback', 'ai')}" : "thresholds"
    query = jsonencode(templatefile("${path.module}/detections/posture.kql.tftpl", {
      window_minutes        = var.posture_window_minutes
      attack_login_attempts = var.posture_attack_login_attempts
      attack_sources        = var.posture_attack_sources
    }))
  }))
}

# --- Knowledge: the current posture -----------------------------------------------------------
# One item, "current". Terraform creates it as NORMAL; from then on only the playbook writes it.

resource "azurerm_sentinel_watchlist" "posture" {
  name                       = local.posture_watchlist_name
  log_analytics_workspace_id = time_sleep.sentinel_ready.triggers["workspace_id"]
  display_name               = "Honeynet posture"
  description                = "Current threat posture. Written by the posture playbook, read by the containment playbooks."
  item_search_key            = "Name"
}

resource "azurerm_sentinel_watchlist_item" "posture" {
  name         = local.posture_item_id
  watchlist_id = azurerm_sentinel_watchlist.posture.id

  properties = {
    Name       = "current"
    Posture    = "NORMAL"
    Level      = "0"
    CalmCycles = "0"
    ChangedAt  = time_static.deployment.rfc3339
    UpdatedAt  = time_static.deployment.rfc3339
  }

  lifecycle {
    ignore_changes = [properties]
  }
}

# --- Decision log -----------------------------------------------------------------------------

resource "azurerm_log_analytics_workspace_table_custom_log" "posture" {
  name         = "Posture_CL"
  workspace_id = azurerm_log_analytics_workspace.honeynet.id
  description  = "One row per posture decision: the counts, the threshold and model results, and the resulting posture."

  dynamic "column" {
    for_each = local.posture_columns
    content {
      name = column.key
      type = column.value == "datetime" ? "dateTime" : column.value
    }
  }
}

# The Logs Ingestion API needs an endpoint. The provider does not expose the one built into newer
# DCRs, hence a separate data collection endpoint.
resource "azurerm_monitor_data_collection_endpoint" "posture" {
  name                = "dce-posture-${var.environment}"
  location            = var.monitoring_location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
}

resource "azurerm_monitor_data_collection_rule" "posture" {
  name                        = "dcr-posture-${var.environment}"
  location                    = var.monitoring_location
  resource_group_name         = azurerm_resource_group.honeynet.name
  data_collection_endpoint_id = azurerm_monitor_data_collection_endpoint.posture.id
  tags                        = local.tags
  depends_on                  = [time_sleep.tables_ready]

  stream_declaration {
    stream_name = "Custom-Posture"

    dynamic "column" {
      for_each = local.posture_columns
      content {
        name = column.key
        type = column.value
      }
    }
  }

  destinations {
    log_analytics {
      name                  = "honeynet-workspace"
      workspace_resource_id = azurerm_log_analytics_workspace.honeynet.id
    }
  }

  data_flow {
    streams       = ["Custom-Posture"]
    destinations  = ["honeynet-workspace"]
    output_stream = "Custom-${azurerm_log_analytics_workspace_table_custom_log.posture.name}"
    transform_kql = "source"
  }
}

# --- Identity ---------------------------------------------------------------------------------
# Separate from the containment identity: this one reads logs and calls the AI model, and cannot
# edit the NSG rules.

resource "azurerm_user_assigned_identity" "posture" {
  name                = "id-posture-${var.environment}"
  location            = var.monitoring_location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
}

resource "azurerm_role_assignment" "posture_query" {
  scope                = azurerm_log_analytics_workspace.honeynet.id
  role_definition_name = "Log Analytics Data Reader"
  principal_id         = azurerm_user_assigned_identity.posture.principal_id
  principal_type       = "ServicePrincipal"
}

# The containment role at workspace scope gives watchlist access only: its NSG actions apply just
# where the role is assigned on a rule, and this identity has no such assignment.
resource "azurerm_role_assignment" "posture_watchlist" {
  scope              = azurerm_log_analytics_workspace.honeynet.id
  role_definition_id = azurerm_role_definition.containment.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.posture.principal_id
  principal_type     = "ServicePrincipal"
}

resource "azurerm_role_assignment" "posture_log" {
  scope                = azurerm_monitor_data_collection_rule.posture.id
  role_definition_name = "Monitoring Metrics Publisher"
  principal_id         = azurerm_user_assigned_identity.posture.principal_id
  principal_type       = "ServicePrincipal"
}

# --- Playbook ---------------------------------------------------------------------------------
# If a run fails, the posture keeps its last value and the next run tries again. The first runs
# after a deployment can fail with 403 until the role assignments have spread (up to 30 minutes
# for log ingestion, according to Microsoft).

resource "azurerm_resource_group_template_deployment" "posture" {
  name                = "posture-${local.name_suffix}"
  resource_group_name = azurerm_resource_group.honeynet.name
  deployment_mode     = "Incremental"

  parameters_content = jsonencode({
    postureDefinition = { value = local.posture_definition }
  })

  template_content = jsonencode({
    "$schema"      = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
    contentVersion = "1.0.0.0"
    parameters = {
      postureDefinition = { type = "object" }
    }
    resources = [
      {
        type       = "Microsoft.Logic/workflows"
        apiVersion = "2019-05-01"
        name       = local.posture_workflow_name
        location   = var.monitoring_location
        tags       = local.tags
        identity = {
          type                   = "UserAssigned"
          userAssignedIdentities = { (azurerm_user_assigned_identity.posture.id) = {} }
        }
        properties = {
          state      = "Enabled"
          definition = "[parameters('postureDefinition')]"
        }
      },
    ]
  })

  lifecycle {
    precondition {
      condition     = var.posture_window_minutes >= 2 * var.posture_check_minutes
      error_message = "posture_window_minutes must be at least twice posture_check_minutes: reaching UNDER_ATTACK from NORMAL takes two checks that both see the attack."
    }
  }

  depends_on = [
    time_sleep.rbac_ready,
    azurerm_role_assignment.posture_log,
    azurerm_role_assignment.posture_model,
    azurerm_cognitive_deployment.posture,
    azurerm_sentinel_watchlist_item.posture,
  ]
}
