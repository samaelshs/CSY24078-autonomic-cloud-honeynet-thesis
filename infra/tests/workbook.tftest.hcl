# Offline tests for the Sentinel Workbook (stage 9, D24). All providers are mocked.

mock_provider "azurerm" {}
mock_provider "azuread" {}
mock_provider "time" {}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"

  # Set here so the tests never depend on the private terraform.tfvars, which terraform test also loads.
  attacker_source_cidrs = ["198.51.100.10/32"]
  legit_client_cidrs    = ["203.0.113.7/32"]
}

override_resource {
  target          = azurerm_log_analytics_workspace.honeynet
  override_during = plan
  values = {
    id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.OperationalInsights/workspaces/log-honeynet-dev-1798448797"
  }
}

override_resource {
  target          = azurerm_sentinel_log_analytics_workspace_onboarding.honeynet
  override_during = plan
  values = {
    workspace_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.OperationalInsights/workspaces/log-honeynet-dev-1798448797"
  }
}

override_resource {
  target          = time_static.deployment
  override_during = plan
  values          = { unix = 1798448797, rfc3339 = "2026-12-28T09:46:37Z" }
}

run "workbook_is_valid_json_on_the_honeynet_workspace" {
  command = plan

  assert {
    condition     = jsondecode(azurerm_application_insights_workbook.honeynet.data_json).version == "Notebook/1.0"
    error_message = "The Workbook content must be a valid Notebook/1.0 document."
  }

  assert {
    condition = (
      azurerm_application_insights_workbook.honeynet.category == "sentinel" &&
      endswith(azurerm_application_insights_workbook.honeynet.source_id, "/workspaces/log-honeynet-dev-1798448797")
    )
    error_message = "The Workbook must belong to Sentinel on the honeynet workspace."
  }
}

run "every_query_is_shown_and_follows_the_time_range" {
  command = plan

  assert {
    condition = alltrue([
      for q in values(local.workbook_query) : contains([for i in local.workbook_items : try(i.content.query, "")], q)
    ])
    error_message = "Every query file in workbook/ must be used by the Workbook."
  }

  assert {
    condition     = alltrue([for i in local.workbook_items : i.content.timeContextFromParameter == "TimeRange" if i.type == 3])
    error_message = "Every query must follow the time range picker."
  }

  assert {
    condition     = strcontains(local.workbook_contain_summary, trimspace(file("queries/time_to_contain.kql")))
    error_message = "The Workbook must use the same time-to-contain calculation as the evaluation."
  }
}
