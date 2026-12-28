# Offline tests for the posture: thresholds (stage 6) and AI model (stage 7). All providers are mocked. The step-up and
# step-down logic itself is tested in playbooks/test_posture.py.

mock_provider "azurerm" {}
mock_provider "azuread" {}
mock_provider "time" {}

override_resource {
  target          = azurerm_monitor_data_collection_endpoint.posture
  override_during = plan
  values = {
    id                      = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.Insights/dataCollectionEndpoints/dce-posture-dev"
    logs_ingestion_endpoint = "https://dce-posture-dev.germanywestcentral-1.ingest.monitor.azure.com"
  }
}

override_resource {
  target          = azurerm_monitor_data_collection_rule.posture
  override_during = plan
  values = {
    id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.Insights/dataCollectionRules/dcr-posture-dev"
    immutable_id = "dcr-00000000000000000000000000000000"
  }
}

override_resource {
  target          = azurerm_user_assigned_identity.posture
  override_during = plan
  values = {
    id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-posture-dev"
    principal_id = "44444444-4444-4444-4444-444444444444"
  }
}

override_resource {
  target          = azurerm_cognitive_account.ai
  override_during = plan
  values = {
    id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.CognitiveServices/accounts/ai-honeynet-dev"
  }
}

override_resource {
  target          = time_static.deployment
  override_during = plan
  values          = { unix = 1798448797, rfc3339 = "2026-12-28T09:46:37Z" }
}

override_resource {
  target          = azurerm_resource_group_template_deployment.fastpath
  override_during = plan
  values = {
    output_content = "{\"fastPathUrl\":{\"type\":\"String\",\"value\":\"https://prod-00.germanywestcentral.logic.azure.com:443/workflows/0000/triggers/manual/paths/invoke?api-version=2016-10-01\"}}"
  }
}

override_resource {
  target          = azurerm_resource_group_template_deployment.playbooks
  override_during = plan
  values = {
    output_content = "{\"containWorkflowId\":{\"type\":\"String\",\"value\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.Logic/workflows/la-contain-dev\"},\"expireWorkflowId\":{\"type\":\"String\",\"value\":\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.Logic/workflows/la-expire-dev\"}}"
  }
}

override_resource {
  target          = azurerm_resource_group.honeynet
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev" }
}

override_resource {
  target          = azurerm_log_analytics_workspace.honeynet
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.OperationalInsights/workspaces/log-honeynet-dev", workspace_id = "55555555-5555-5555-5555-555555555555" }
}

# Both instances get the same ID; the tests compare against whatever the rules resolve to.
override_resource {
  target          = azurerm_network_security_rule.quarantine
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.Network/networkSecurityGroups/nsg-x/securityRules/Quarantine-Deny-In" }
}

override_resource {
  target          = azurerm_user_assigned_identity.playbook
  override_during = plan
  values = {
    id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-playbook-dev"
    principal_id = "11111111-1111-1111-1111-111111111111"
  }
}

override_resource {
  target          = azurerm_sentinel_alert_rule_nrt.decoy_contact
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.OperationalInsights/workspaces/log-honeynet-dev/providers/Microsoft.SecurityInsights/alertRules/decoy-contact-1" }
}

override_resource {
  target          = azurerm_sentinel_alert_rule_scheduled.ssh_brute_force
  override_during = plan
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.OperationalInsights/workspaces/log-honeynet-dev/providers/Microsoft.SecurityInsights/alertRules/ssh-brute-force-1" }
}

override_data {
  target          = data.azuread_service_principal.sentinel
  override_during = plan
  values          = { object_id = "22222222-2222-2222-2222-222222222222" }
}

override_data {
  target          = data.azurerm_client_config.current
  override_during = plan
  values          = { tenant_id = "33333333-3333-3333-3333-333333333333" }
}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"

  # Set here so the tests never depend on the private terraform.tfvars, which terraform test also loads.
  attacker_source_cidrs = ["198.51.100.10/32"]
  legit_client_cidrs    = ["203.0.113.7/32"]
}

run "posture_identity_cannot_edit_the_quarantine_rules" {
  command = plan

  assert {
    condition     = !contains([for ra in azurerm_role_assignment.playbook_quarantine_rules : ra.principal_id], azurerm_user_assigned_identity.posture.principal_id)
    error_message = "The posture identity must have no role on the NSG rules."
  }

  assert {
    condition     = azurerm_role_assignment.posture_watchlist.scope == azurerm_log_analytics_workspace.honeynet.id && azurerm_role_assignment.posture_query.scope == azurerm_log_analytics_workspace.honeynet.id && azurerm_role_assignment.posture_log.scope == azurerm_monitor_data_collection_rule.posture.id
    error_message = "Its roles must stay on the workspace and on its own data collection rule."
  }
}

run "thresholds_reach_the_query_and_only_counts_leave_it" {
  command = plan

  variables {
    posture_window_minutes        = 20
    posture_attack_login_attempts = 33
    posture_attack_sources        = 4
  }

  assert {
    condition = alltrue([for line in ["let window = 20m;", "let attack_logins = 33;", "let attack_sources = 4;"] :
    strcontains(jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Query_features.inputs.body.query, line)])
    error_message = "The thresholds must come from the variables."
  }

  assert {
    condition     = !can(regex("\\b(username|password|message|logdata)\\b", jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Query_features.inputs.body.query))
    error_message = "The query must not read text typed by the attacker."
  }
}

run "posture_starts_normal_and_is_owned_by_the_playbook" {
  command = plan

  assert {
    condition     = azurerm_sentinel_watchlist_item.posture.properties["Posture"] == "NORMAL" && azurerm_sentinel_watchlist_item.posture.properties["Level"] == "0"
    error_message = "A new deployment must start in NORMAL."
  }

  assert {
    condition     = toset(keys(jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Update_state.inputs.body.properties.itemsKeyValue)) == toset(keys(azurerm_sentinel_watchlist_item.posture.properties))
    error_message = "The playbook must write the same fields that Terraform creates."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Get_state.inputs.uri == jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Update_state.inputs.uri && strcontains(jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Get_state.inputs.uri, azurerm_sentinel_watchlist_item.posture.name)
    error_message = "The playbook must read and write the item Terraform created."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.triggers.Every_interval.runtimeConfiguration.concurrency.runs == 1
    error_message = "Two runs at once could move the posture two levels."
  }
}

run "every_logged_field_is_a_table_column" {
  command = plan

  assert {
    condition     = toset(keys(jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Log_decision.inputs.body[0])) == toset(keys(local.posture_columns))
    error_message = "Fields missing from the stream declaration are dropped without an error."
  }
}

run "block_length_follows_the_posture_on_both_paths" {
  command = plan

  variables {
    block_minutes = 30
  }

  assert {
    condition = alltrue([for d in [jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value, jsondecode(azurerm_resource_group_template_deployment.fastpath[0].parameters_content).fastpathDefinition.value] :
    d.actions.Block_minutes.inputs == "@if(equals(outputs('Posture'), 'UNDER_ATTACK'), 120, if(equals(outputs('Posture'), 'ALERT'), 60, 30))"])
    error_message = "Blocks must last block_minutes x 1, 2 and 4 in NORMAL, ALERT and UNDER_ATTACK."
  }
}

run "containment_does_not_depend_on_the_posture" {
  command = plan

  assert {
    condition = alltrue([for d in [jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value, jsondecode(azurerm_resource_group_template_deployment.fastpath[0].parameters_content).fastpathDefinition.value] :
    toset(d.actions.Block_minutes.runAfter.Posture) == toset(["Succeeded", "Failed", "Skipped", "TimedOut"])])
    error_message = "If the posture cannot be read, containment must go on with the NORMAL duration."
  }

  assert {
    condition = alltrue([for d in [jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value, jsondecode(azurerm_resource_group_template_deployment.fastpath[0].parameters_content).fastpathDefinition.value] :
    d.actions.Get_posture.inputs.retryPolicy.type == "none" && d.actions.Get_posture.limit.timeout == "PT10S"])
    error_message = "A slow posture read must not hold up a block: no retries, 10 seconds at most."
  }
}

run "multipliers_of_one_give_equal_blocks" {
  command = plan

  variables {
    block_minutes             = 10
    posture_block_multipliers = { alert = 1, under_attack = 1 }
  }

  assert {
    condition     = toset(values(local.block_minutes_by_posture)) == toset([10])
    error_message = "Evaluation runs E1 and E2 need 10-minute blocks in every posture."
  }
}

run "rejects_shorter_blocks_under_attack" {
  command = plan

  variables {
    posture_block_multipliers = { alert = 4, under_attack = 2 }
  }

  expect_failures = [var.posture_block_multipliers]
}

run "rejects_window_too_short_to_reach_under_attack" {
  command = plan

  variables {
    posture_window_minutes = 9
  }

  expect_failures = [azurerm_resource_group_template_deployment.posture]
}

run "model_receives_only_counts" {
  command = plan

  assert {
    condition = alltrue([for part in ["current", "previous"] : alltrue([for v in values(jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Model_input.inputs[part]) :
    can(regex("^@outputs\\('Features'\\)\\['(Prev)?(Contacts|Sources|Services|LoginAttempts|LoginSuccesses|Commands)'\\]$", v))])])
    error_message = "Every value sent to the model must be one of the query's counts."
  }

  assert {
    condition = (
      length(local.model_request.messages) == 2 &&
      !strcontains(local.model_request.messages[0].content, "@") &&
      local.model_request.messages[1].content == "@{string(outputs('Model_input'))}"
    )
    error_message = "The model must get the fixed prompt and the counts, nothing else."
  }
}

run "model_answer_is_checked_twice" {
  command = plan

  assert {
    condition = (
      local.model_request.response_format.json_schema.strict &&
      jsonencode(jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Model_answer.inputs.schema) == jsonencode(local.model_request.response_format.json_schema.schema)
    )
    error_message = "The API and the playbook must both enforce the same answer schema."
  }

  assert {
    condition     = toset(local.answer_schema.properties.posture.enum) == toset(["NORMAL", "ALERT", "UNDER_ATTACK"]) && !local.answer_schema.additionalProperties
    error_message = "The model may only answer with one of the three postures."
  }

  assert {
    condition     = keys(local.answer_schema.properties)[0] == "explanation"
    error_message = "The model must explain before it decides: keys are sent in alphabetical order."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Ask_model.inputs.retryPolicy.type == "none" && jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Ask_model.limit.timeout == "PT30S"
    error_message = "A slow model must not hold up the check: no retries, 30 seconds at most."
  }
}

run "model_access_uses_no_keys_and_the_posture_identity_only" {
  command = plan

  assert {
    condition     = !azurerm_cognitive_account.ai.local_auth_enabled
    error_message = "API keys must stay disabled."
  }

  assert {
    condition     = azurerm_role_assignment.posture_model.principal_id == azurerm_user_assigned_identity.posture.principal_id && azurerm_role_assignment.posture_model.scope == azurerm_cognitive_account.ai.id && azurerm_role_assignment.posture_model.role_definition_name == "Cognitive Services OpenAI User"
    error_message = "Only the posture identity may call the model, with an inference-only role."
  }
}

run "thresholds_engine_ignores_the_model_but_still_logs_it" {
  command = plan

  variables {
    posture_engine = "thresholds"
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Target.inputs == "@outputs('Threshold_target')" && jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Log_decision.inputs.body[0].Engine == "thresholds"
    error_message = "With posture_engine = thresholds the model must have no effect."
  }

  assert {
    condition     = strcontains(jsondecode(azurerm_resource_group_template_deployment.posture.parameters_content).postureDefinition.value.actions.Log_decision.inputs.body[0].ModelPosture, "Model_target")
    error_message = "The model's answer must still be logged for comparison."
  }
}

run "rejects_unknown_posture_engine" {
  command = plan

  variables {
    posture_engine = "off"
  }

  expect_failures = [var.posture_engine]
}
