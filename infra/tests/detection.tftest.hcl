# Offline tests for the Analyze stage (stage 4, D11, D14, D15). Provider is mocked.

mock_provider "azurerm" {}
mock_provider "azuread" {}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"

  # Set here so the tests never depend on the private terraform.tfvars, which terraform test also loads.
  attacker_source_cidrs = []
  legit_client_cidrs    = []
}

run "rules_map_attacker_ip_entity" {
  command = plan

  assert {
    condition     = azurerm_sentinel_alert_rule_nrt.decoy_contact.entity_mapping[0].entity_type == "IP" && azurerm_sentinel_alert_rule_nrt.decoy_contact.entity_mapping[0].field_mapping[0].column_name == "SourceIp"
    error_message = "Decoy-contact alerts must carry the source IP as an IP entity (the playbook reads it)."
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.entity_mapping[0].field_mapping[0].column_name == "SourceIp"
    error_message = "Brute-force alerts must carry the source IP as an IP entity."
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_nrt.decoy_contact.incident[0].grouping[0].enabled && azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.incident[0].grouping[0].enabled
    error_message = "Alerts for the same IP should group into one incident."
  }
}

run "rules_wait_for_workspace" {
  command = plan

  assert {
    condition     = time_sleep.sentinel_ready.create_duration == "180s"
    error_message = "Rules must wait for the workspace's query service (2026-12-08 apply failure)."
  }
}

run "decoy_contact_covers_both_honeypots" {
  command = plan

  assert {
    condition     = strcontains(azurerm_sentinel_alert_rule_nrt.decoy_contact.query, "Cowrie_CL") && strcontains(azurerm_sentinel_alert_rule_nrt.decoy_contact.query, "OpenCanary_CL")
    error_message = "Decoy-contact rule must read both honeypot tables."
  }
}

run "brute_force_query_uses_variables" {
  command = plan

  variables {
    brute_force_threshold = 8
  }

  assert {
    condition     = strcontains(azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.query, "let threshold = 8;")
    error_message = "Threshold variable must reach the query."
  }

  assert {
    condition     = strcontains(azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.query, "where Attempts >= threshold")
    error_message = "The rule must count all login attempts, not only failures (Cowrie accepts most passwords)."
  }

  assert {
    condition     = azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.query_frequency == "PT5M" && azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.query_period == "PT30M"
    error_message = "Default schedule should be every 5 minutes over 30 minutes."
  }
}

run "window_too_short_for_ingestion_lag_is_rejected" {
  command = plan

  variables {
    brute_force_window_minutes = 10
  }

  expect_failures = [azurerm_sentinel_alert_rule_scheduled.ssh_brute_force]
}
