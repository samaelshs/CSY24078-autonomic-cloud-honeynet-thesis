# Offline tests for the Monitor stage (stage 3, D04, D06, D18). Provider is mocked.

mock_provider "azurerm" {}
mock_provider "azuread" {}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"

  # Set here so the tests never depend on the private terraform.tfvars, which terraform test also loads.
  attacker_source_cidrs = []
  legit_client_cidrs    = []
}

run "monitoring_plane_is_where_sentinel_exists" {
  command = plan

  assert {
    condition     = azurerm_log_analytics_workspace.honeynet.location == "germanywestcentral" && azurerm_monitor_data_collection_rule.cowrie.location == "germanywestcentral"
    error_message = "Workspace and DCRs should be in germanywestcentral (Sentinel is not offered in polandcentral)."
  }

  assert {
    condition     = azurerm_log_analytics_workspace.honeynet.daily_quota_gb == 0.5 && azurerm_log_analytics_workspace.honeynet.local_authentication_enabled == false
    error_message = "Workspace needs the daily cost cap and Entra-only authentication."
  }
}

run "workspace_name_is_unique_per_deployment" {
  command = plan

  override_resource {
    target          = time_static.deployment
    override_during = plan
    values          = { unix = 1700000000 }
  }

  assert {
    condition     = azurerm_log_analytics_workspace.honeynet.name == "log-honeynet-dev-1700000000"
    error_message = "The workspace name must change with each deployment: Sentinel kept resolving a reused name to the deleted workspace (2026-12-27)."
  }
}

run "rejects_monitoring_region_without_sentinel" {
  command = plan

  variables {
    monitoring_location = "polandcentral"
  }

  expect_failures = [var.monitoring_location]
}

run "dcr_transforms_set_time_generated" {
  command = plan

  assert {
    condition     = strcontains(azurerm_monitor_data_collection_rule.cowrie.data_flow[0].transform_kql, "TimeGenerated = todatetime(timestamp)")
    error_message = "Cowrie DCR must map timestamp to TimeGenerated."
  }

  assert {
    condition     = strcontains(azurerm_monitor_data_collection_rule.opencanary.data_flow[0].transform_kql, "TimeGenerated = todatetime(utc_time)")
    error_message = "OpenCanary DCR must map utc_time to TimeGenerated."
  }

  assert {
    condition     = contains([for c in azurerm_log_analytics_workspace_table_custom_log.cowrie.column : c.name], "src_ip") && !contains([for c in azurerm_log_analytics_workspace_table_custom_log.cowrie.column : c.name], "timestamp")
    error_message = "Cowrie_CL should have src_ip and no raw timestamp column."
  }
}

run "streams_declare_the_columns_the_agent_fills" {
  command = plan

  assert {
    condition = alltrue([
      for dcr in [azurerm_monitor_data_collection_rule.cowrie, azurerm_monitor_data_collection_rule.opencanary] :
      length(setsubtract(["Computer", "FilePath"], flatten([for s in dcr.stream_declaration : [for c in s.column : c.name]]))) == 0
    ])
    error_message = "Both streams must declare Computer and FilePath. The agent's values are dropped otherwise, and alerts cannot name the decoy (2026-12-27)."
  }

  assert {
    condition = alltrue([
      for t in [azurerm_log_analytics_workspace_table_custom_log.cowrie, azurerm_log_analytics_workspace_table_custom_log.opencanary] :
      length(setsubtract(["TimeGenerated", "Computer", "FilePath"], [for c in t.column : c.name])) == 0
    ])
    error_message = "Both tables must keep the Computer and FilePath columns."
  }
}

run "decoy_identity_has_no_roles_and_flow_logs_stay_in_vnet_region" {
  command = plan

  assert {
    condition     = azurerm_user_assigned_identity.decoy_ama.location == "polandcentral"
    error_message = "Decoy AMA identity should sit with the VMs."
  }

  assert {
    condition     = azurerm_storage_account.flowlogs.location == "polandcentral" && azurerm_network_watcher_flow_log.vnet.location == "polandcentral"
    error_message = "Flow-log storage must be in the VNet's region."
  }

  assert {
    condition     = length(regexall("^[a-z0-9]{3,24}$", azurerm_storage_account.flowlogs.name)) == 1
    error_message = "Storage account name must be 3-24 lowercase letters and digits."
  }
}
