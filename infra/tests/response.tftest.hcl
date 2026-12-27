# Offline tests for the Plan/Execute stage (stage 5, D21). All providers are mocked. The
# overrides give the resources the playbooks refer to realistic, known IDs at plan time.

mock_provider "azurerm" {}
mock_provider "azuread" {}
mock_provider "time" {}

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
  values          = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.OperationalInsights/workspaces/log-honeynet-dev" }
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

run "playbook_identity_reaches_only_the_quarantine_rules" {
  command = plan

  assert {
    condition     = alltrue([for k, ra in azurerm_role_assignment.playbook_quarantine_rules : ra.scope == azurerm_network_security_rule.quarantine[k].id])
    error_message = "The NSG permission must be scoped to the quarantine rule itself, not the NSG."
  }

  assert {
    condition     = length(azurerm_role_assignment.playbook_quarantine_rules) == 2
    error_message = "Both quarantine rules (decoys and prod) need the role."
  }

  assert {
    condition     = !contains(azurerm_role_definition.containment.permissions[0].actions, "Microsoft.Network/networkSecurityGroups/write") && !contains(azurerm_role_definition.containment.permissions[0].actions, "Microsoft.Network/networkSecurityGroups/securityRules/delete")
    error_message = "The custom role must not allow editing the NSG itself or deleting rules."
  }

  assert {
    condition     = azurerm_role_assignment.sentinel_runs_playbooks.principal_id == data.azuread_service_principal.sentinel.object_id && azurerm_role_assignment.sentinel_runs_playbooks.scope == azurerm_resource_group.honeynet.id
    error_message = "Sentinel's service principal needs Automation Contributor on the resource group."
  }
}

run "allowlist_covers_private_ranges_and_legit_clients" {
  command = plan

  assert {
    condition = contains(
      jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value.actions.For_each_IP.actions.Is_IPv4.actions.Valid_address.actions.Allowlisted.inputs.from,
      { cidr = "10.0.0.0/8", start = 167772160, end = 184549375 }
    )
    error_message = "10.0.0.0/8 must be allowlisted as 10.0.0.0 to 10.255.255.255."
  }

  assert {
    condition = contains(
      jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value.actions.For_each_IP.actions.Is_IPv4.actions.Valid_address.actions.Allowlisted.inputs.from,
      { cidr = "203.0.113.7/32", start = 3405803783, end = 3405803783 }
    )
    error_message = "Legitimate clients must never be blocked."
  }

  assert {
    condition = !anytrue([
      for r in jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value.actions.For_each_IP.actions.Is_IPv4.actions.Valid_address.actions.Allowlisted.inputs.from :
      r.cidr == "198.51.100.10/32"
    ])
    error_message = "Attacker test sources must not be allowlisted."
  }
}

run "playbooks_target_both_quarantine_rules" {
  command = plan

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value.actions.Any_to_block.actions.For_each_rule.foreach == [for k in sort(keys(azurerm_network_security_rule.quarantine)) : azurerm_network_security_rule.quarantine[k].id]
    error_message = "The containment playbook must update the quarantine rule on both NSGs."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).expireDefinition.value.triggers.Every_interval.recurrence.interval == 5
    error_message = "Expiry should run every expiry_check_minutes (default 5)."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value.triggers.Microsoft_Sentinel_incident.runtimeConfiguration.concurrency.runs == 1
    error_message = "Containment runs must not overlap (two incidents for the same IP arrive close together)."
  }
}

run "automation_rule_runs_containment_for_both_rules" {
  command = plan

  assert {
    condition     = azurerm_sentinel_automation_rule.contain.triggers_on == "Incidents" && azurerm_sentinel_automation_rule.contain.triggers_when == "Created"
    error_message = "Containment should start when an incident is created."
  }

  assert {
    condition = toset(jsondecode(azurerm_sentinel_automation_rule.contain.condition_json)[0].conditionProperties.propertyValues) == toset([
      azurerm_sentinel_alert_rule_nrt.decoy_contact.id,
      azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.id,
    ])
    error_message = "Both detection rules must trigger containment."
  }

  assert {
    condition     = azurerm_sentinel_automation_rule.contain.action_playbook[0].logic_app_id == "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.Logic/workflows/la-contain-dev"
    error_message = "The automation rule must run the containment workflow."
  }
}

run "repeat_alert_on_an_open_incident_runs_containment_again" {
  command = plan

  # The rule IDs are derived from the deployment time; fix it so they can be compared.
  override_resource {
    target          = time_static.deployment
    override_during = plan
    values          = { unix = 1700000000 }
  }

  assert {
    condition     = azurerm_sentinel_automation_rule.contain_repeat.triggers_on == "Incidents" && azurerm_sentinel_automation_rule.contain_repeat.triggers_when == "Updated"
    error_message = "A repeat contact joins the open incident (alert grouping), so containment must also start on incident updates."
  }

  assert {
    condition = contains(jsondecode(azurerm_sentinel_automation_rule.contain_repeat.condition_json), {
      conditionType       = "PropertyArrayChanged"
      conditionProperties = { arrayType = "Alerts", changeType = "Added" }
    })
    error_message = "Only added alerts may trigger it. The playbook's own incident comment is also an update and would start an endless loop."
  }

  assert {
    condition = anytrue([
      for c in jsondecode(azurerm_sentinel_automation_rule.contain_repeat.condition_json) :
      c.conditionType == "Property" && toset(try(c.conditionProperties.propertyValues, [])) == toset([
        azurerm_sentinel_alert_rule_nrt.decoy_contact.id,
        azurerm_sentinel_alert_rule_scheduled.ssh_brute_force.id,
      ])
    ])
    error_message = "It must be limited to incidents from the two honeynet detection rules."
  }

  assert {
    condition     = azurerm_sentinel_automation_rule.contain_repeat.action_playbook[0].logic_app_id == azurerm_sentinel_automation_rule.contain.action_playbook[0].logic_app_id
    error_message = "Repeat alerts must run the same containment workflow, with the same guardrails."
  }

  assert {
    condition     = azurerm_sentinel_automation_rule.contain_repeat.name != azurerm_sentinel_automation_rule.contain.name
    error_message = "The two automation rules need different IDs."
  }
}

run "too_short_block_is_rejected" {
  command = plan

  variables {
    block_minutes = 5
  }

  expect_failures = [var.block_minutes]
}
