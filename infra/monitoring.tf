# Monitor stage of the MAPE-K loop (stage 3).
# Workspace, tables and DCRs live in var.monitoring_location (Sentinel is not offered in
# polandcentral, D18); the VMs in var.location send to them across regions.

resource "azurerm_log_analytics_workspace" "honeynet" {
  name                         = "log-${local.name_suffix}-${local.deployment_suffix}" # unique per deployment, see detection.tf
  location                     = var.monitoring_location
  resource_group_name          = azurerm_resource_group.honeynet.name
  sku                          = "PerGB2018"
  retention_in_days            = 30
  daily_quota_gb               = var.log_daily_quota_gb
  local_authentication_enabled = false # Entra ID only; no shared workspace keys
  tags                         = local.tags
}

# --- Identity for the Azure Monitor Agent on the decoys (D06) -------------------
# Deliberately has no role assignments: AMA only uses it to get a token for the
# ingestion endpoint, so a stolen token grants nothing in the subscription.
resource "azurerm_user_assigned_identity" "decoy_ama" {
  name                = "id-decoy-ama-${var.environment}"
  location            = var.location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
}

# --- Custom tables ---------------------------------------------------------------
# Must exist before the DCRs that write to them.

resource "azurerm_log_analytics_workspace_table_custom_log" "cowrie" {
  name         = "Cowrie_CL"
  workspace_id = azurerm_log_analytics_workspace.honeynet.id
  description  = "Cowrie SSH honeypot events (one JSON object per line from cowrie.json)."

  dynamic "column" {
    for_each = local.cowrie_table_columns
    content {
      name = column.key
      type = column.value
    }
  }
}

resource "azurerm_log_analytics_workspace_table_custom_log" "opencanary" {
  name         = "OpenCanary_CL"
  workspace_id = azurerm_log_analytics_workspace.honeynet.id
  description  = "OpenCanary events (HTTP and MySQL decoys)."

  dynamic "column" {
    for_each = local.opencanary_table_columns
    content {
      name = column.key
      type = column.value
    }
  }
}

# --- Data collection rules -------------------------------------------------------

# Table creation is asynchronous: the API returns before the new schema reaches the DCR
# validator, and a DCR created in that gap fails with "InvalidPayload" (seen 2026-12-07,
# 1-2 s apart). Wait before creating the DCRs; the wait reruns only if a table schema changes.
resource "time_sleep" "tables_ready" {
  create_duration = "60s"

  # Built from the locals, not the table resources: their column attributes change from null
  # to "" during apply, which the time provider rejects as an inconsistent plan.
  triggers = {
    cowrie     = jsonencode(local.cowrie_table_columns)
    opencanary = jsonencode(local.opencanary_table_columns)
    posture    = jsonencode(local.posture_columns)
  }

  depends_on = [
    azurerm_log_analytics_workspace_table_custom_log.cowrie,
    azurerm_log_analytics_workspace_table_custom_log.opencanary,
    azurerm_log_analytics_workspace_table_custom_log.posture,
  ]
}

resource "azurerm_monitor_data_collection_rule" "cowrie" {
  name                = "dcr-cowrie-${var.environment}"
  location            = var.monitoring_location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
  depends_on          = [time_sleep.tables_ready]

  stream_declaration {
    stream_name = "Custom-Json-Cowrie"

    dynamic "column" {
      for_each = local.cowrie_stream_columns
      content {
        name = column.key
        type = column.value
      }
    }
  }

  data_sources {
    log_file {
      name          = "cowrie-json"
      format        = "json"
      file_patterns = ["/opt/cowrie/var/log/cowrie/cowrie.json"]
      streams       = ["Custom-Json-Cowrie"]
    }
  }

  destinations {
    log_analytics {
      name                  = "honeynet-workspace"
      workspace_resource_id = azurerm_log_analytics_workspace.honeynet.id
    }
  }

  data_flow {
    streams       = ["Custom-Json-Cowrie"]
    destinations  = ["honeynet-workspace"]
    output_stream = "Custom-${azurerm_log_analytics_workspace_table_custom_log.cowrie.name}"
    transform_kql = "source | extend TimeGenerated = todatetime(timestamp) | project-away timestamp"
  }
}

resource "azurerm_monitor_data_collection_rule" "opencanary" {
  name                = "dcr-opencanary-${var.environment}"
  location            = var.monitoring_location
  resource_group_name = azurerm_resource_group.honeynet.name
  tags                = local.tags
  depends_on          = [time_sleep.tables_ready]

  stream_declaration {
    stream_name = "Custom-Json-OpenCanary"

    dynamic "column" {
      for_each = local.opencanary_stream_columns
      content {
        name = column.key
        type = column.value
      }
    }
  }

  data_sources {
    log_file {
      name          = "opencanary-json"
      format        = "json"
      file_patterns = ["/var/log/opencanary/opencanary.json"]
      streams       = ["Custom-Json-OpenCanary"]
    }
  }

  destinations {
    log_analytics {
      name                  = "honeynet-workspace"
      workspace_resource_id = azurerm_log_analytics_workspace.honeynet.id
    }
  }

  data_flow {
    streams       = ["Custom-Json-OpenCanary"]
    destinations  = ["honeynet-workspace"]
    output_stream = "Custom-${azurerm_log_analytics_workspace_table_custom_log.opencanary.name}"
    transform_kql = "source | extend TimeGenerated = todatetime(utc_time) | project-away local_time, local_time_adjusted"
  }
}

# --- VNet flow logs (slow path, D04) ---------------------------------------------
# The storage account must be in the VNet's region. No Traffic Analytics yet: blobs only.

resource "azurerm_storage_account" "flowlogs" {
  name                            = "stflow${substr(sha1("${var.subscription_id}-${local.name_suffix}"), 0, 10)}"
  location                        = var.location
  resource_group_name             = azurerm_resource_group.honeynet.name
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  tags                            = local.tags
}

resource "azurerm_network_watcher_flow_log" "vnet" {
  name                 = "fl-${local.name_suffix}"
  network_watcher_name = var.network_watcher_name
  resource_group_name  = var.network_watcher_resource_group
  location             = var.location
  target_resource_id   = azurerm_virtual_network.honeynet.id
  storage_account_id   = azurerm_storage_account.flowlogs.id
  enabled              = true
  version              = 2
  tags                 = local.tags

  retention_policy {
    enabled = true
    days    = var.flow_log_retention_days
  }

  # Creating the flow log locks the VNet; a subnet association running at the same time failed
  # with 409 "AnotherOperationInProgress" (2026-12-27).
  depends_on = [
    azurerm_subnet_network_security_group_association.decoys,
    azurerm_subnet_network_security_group_association.prod,
  ]
}
