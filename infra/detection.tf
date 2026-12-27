# Analyze stage of the MAPE-K loop (stage 4, D14): Sentinel on the honeynet workspace and
# the detection rules. Each alert carries the attacker IP as an entity; alerts for the same
# IP are grouped into one incident, which the containment playbook acts on (stage 5).

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "honeynet" {
  workspace_id = azurerm_log_analytics_workspace.honeynet.id
}

# Sentinel test-runs a rule's query when the rule is created. On a fresh or recovered
# workspace the query service answers "workspace could not be found" for a while (rules
# failed 48 s after the workspace write on 2026-12-08). The rules take the workspace ID from
# this resource, so they wait for it; the tables must also exist because the queries use them.
resource "time_sleep" "sentinel_ready" {
  create_duration = "180s"

  triggers = {
    workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.honeynet.workspace_id
  }

  depends_on = [time_sleep.tables_ready]
}

# Two names cannot be reused by a destroy-then-apply cycle, so both carry a per-deployment
# suffix, which changes only when the deployment is recreated from scratch:
# - rule IDs: Sentinel keeps a deleted rule's ID reserved for a while (409 "recently deleted");
# - the workspace name: Sentinel kept resolving a reused name to the deleted workspace's ID and
#   refused both rules ("workspace could not be found") for over 2.5 h (2026-12-27).
resource "time_static" "deployment" {}

locals {
  deployment_suffix = time_static.deployment.unix

  # Our own allowance for ingestion lag: the brute-force window must cover one run interval
  # plus the worst lag measured so far (D11: 427 s, rounded up to 10 minutes).
  ingestion_lag_allowance_minutes = 10
}

resource "azurerm_sentinel_alert_rule_nrt" "decoy_contact" {
  name                       = "decoy-contact-${local.deployment_suffix}"
  log_analytics_workspace_id = time_sleep.sentinel_ready.triggers["workspace_id"]
  display_name               = "Honeynet: decoy contact"
  description                = "A source opened a session to a decoy. Nothing legitimate talks to a decoy (D15), so the source is treated as hostile."
  severity                   = "Medium"
  tactics                    = ["Reconnaissance"]
  techniques                 = ["T1595"]
  query                      = file("${path.module}/detections/decoy_contact.kql")

  event_grouping {
    aggregation_method = "AlertPerResult"
  }

  entity_mapping {
    entity_type = "IP"
    field_mapping {
      identifier  = "Address"
      column_name = "SourceIp"
    }
  }

  custom_details = {
    Events   = "Events"
    Services = "Services"
    Decoys   = "Decoys"
  }

  incident {
    create_incident_enabled = true
    grouping {
      enabled                 = true
      lookback_duration       = "PT1H"
      entity_matching_method  = "AllEntities"
      reopen_closed_incidents = false
    }
  }
}

resource "azurerm_sentinel_alert_rule_scheduled" "ssh_brute_force" {
  name                       = "ssh-brute-force-${local.deployment_suffix}"
  log_analytics_workspace_id = time_sleep.sentinel_ready.triggers["workspace_id"]
  display_name               = "Honeynet: SSH brute force against a decoy"
  description                = "At least ${var.brute_force_threshold} Cowrie login attempts (failed or accepted) from one source within ${var.brute_force_window_minutes} minutes."
  severity                   = "High"
  tactics                    = ["CredentialAccess"]
  techniques                 = ["T1110"]
  query_frequency            = "PT${var.brute_force_frequency_minutes}M"
  query_period               = "PT${var.brute_force_window_minutes}M"
  trigger_operator           = "GreaterThan"
  trigger_threshold          = 0

  query = templatefile("${path.module}/detections/ssh_brute_force.kql.tftpl", {
    window_minutes    = var.brute_force_window_minutes
    frequency_minutes = var.brute_force_frequency_minutes
    threshold         = var.brute_force_threshold
  })

  event_grouping {
    aggregation_method = "AlertPerResult"
  }

  entity_mapping {
    entity_type = "IP"
    field_mapping {
      identifier  = "Address"
      column_name = "SourceIp"
    }
  }

  custom_details = {
    Attempts          = "Attempts"
    Failed            = "Failed"
    Succeeded         = "Succeeded"
    DistinctUsernames = "DistinctUsernames"
  }

  incident {
    create_incident_enabled = true
    grouping {
      enabled                 = true
      lookback_duration       = "PT1H"
      entity_matching_method  = "AllEntities"
      reopen_closed_incidents = false
    }
  }

  lifecycle {
    precondition {
      condition     = var.brute_force_window_minutes >= var.brute_force_frequency_minutes + local.ingestion_lag_allowance_minutes
      error_message = "brute_force_window_minutes must be at least the run frequency plus ${local.ingestion_lag_allowance_minutes} minutes of ingestion lag (D11), or late rows are never counted."
    }
  }
}
