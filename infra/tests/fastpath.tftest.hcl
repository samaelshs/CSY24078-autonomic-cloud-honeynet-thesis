# Offline tests for the fast path (stage 5b, D23). All providers are mocked. The overrides give
# the identities and deployments known values at plan time.

mock_provider "azurerm" {}
mock_provider "azuread" {}
mock_provider "time" {}

override_resource {
  target          = azurerm_resource_group_template_deployment.fastpath
  override_during = plan
  values = {
    output_content = "{\"fastPathUrl\":{\"type\":\"String\",\"value\":\"https://prod-00.germanywestcentral.logic.azure.com:443/workflows/0000/triggers/manual/paths/invoke?api-version=2016-10-01\"}}"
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
  target          = azurerm_user_assigned_identity.decoy_ama
  override_during = plan
  values = {
    id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-decoy-ama-dev"
    principal_id = "44444444-4444-4444-4444-444444444444"
    client_id    = "55555555-5555-5555-5555-555555555555"
  }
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

run "trigger_accepts_only_the_decoy_identity" {
  command = plan

  assert {
    condition = toset(jsondecode(azurerm_resource_group_template_deployment.fastpath[0].template_content).resources[0].properties.accessControl.triggers.openAuthenticationPolicies.policies["decoy-sensor"].claims) == toset([
      { name = "iss", value = "https://sts.windows.net/33333333-3333-3333-3333-333333333333/" },
      { name = "aud", value = "https://management.azure.com/" },
      { name = "sub", value = "44444444-4444-4444-4444-444444444444" },
    ])
    error_message = "Only tokens from this tenant, for ARM, issued to the decoy identity may start the fast path."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.fastpath[0].template_content).resources[0].properties.accessControl.triggers.sasAuthenticationPolicy.state == "Disabled"
    error_message = "SAS signatures must be off, so the trigger URL is not a secret."
  }
}

run "fast_path_shares_the_containment_guardrails" {
  command = plan

  assert {
    condition = contains(
      jsondecode(azurerm_resource_group_template_deployment.fastpath[0].parameters_content).fastpathDefinition.value.actions.Is_IPv4.actions.Valid_address.actions.Allowlisted.inputs.from,
      { cidr = "203.0.113.7/32", start = 3405803783, end = 3405803783 }
    )
    error_message = "The fast path must never block legitimate clients."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.fastpath[0].parameters_content).fastpathDefinition.value.actions.Any_to_block.actions.For_each_rule == jsondecode(azurerm_resource_group_template_deployment.playbooks.parameters_content).containDefinition.value.actions.Any_to_block.actions.For_each_rule
    error_message = "Both playbooks must update the quarantine rules in exactly the same way."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.fastpath[0].parameters_content).fastpathDefinition.value.triggers.manual.runtimeConfiguration.concurrency.runs == 1
    error_message = "Fast-path runs must not overlap (read-modify-write of the rules)."
  }

  assert {
    condition     = jsondecode(azurerm_resource_group_template_deployment.fastpath[0].parameters_content).fastpathDefinition.value.actions.Is_IPv4.actions.Valid_address.actions.Is_allowlisted.else.actions.Is_already_active.else.actions.Cap_reached.else.actions.Record_block.inputs.body.properties.itemsKeyValue.Source == "fastpath"
    error_message = "Blocks from the fast path must be recorded with Source = fastpath, so the two paths can be told apart."
  }
}

run "sensor_runs_on_ssh_decoys_only" {
  command = plan

  variables {
    decoy_profile = "small-dmz"
  }

  assert {
    condition     = strcontains(module.decoy["ssh-01"].cloud_init, "systemctl enable --now honeysensor") && strcontains(module.decoy["ssh-01"].cloud_init, base64encode(file("${path.module}/modules/decoy/sensor/honeysensor.py")))
    error_message = "The SSH decoy must install and start the sensor."
  }

  assert {
    condition     = !strcontains(module.decoy["svc-01"].cloud_init, "honeysensor")
    error_message = "OpenCanary decoys have no sensor (D22: Cowrie only)."
  }

  assert {
    condition = jsondecode(module.decoy["ssh-01"].sensor_config) == {
      url            = "https://prod-00.germanywestcentral.logic.azure.com:443/workflows/0000/triggers/manual/paths/invoke?api-version=2016-10-01"
      client_id      = "55555555-5555-5555-5555-555555555555"
      resource       = "https://management.azure.com/"
      log_path       = "/opt/cowrie/var/log/cowrie/cowrie.json"
      resend_minutes = 60
      sensor         = "srv-jump01"
    }
    error_message = "The sensor must call the fast-path URL with the decoy identity and the policy's audience, and resend once per block period."
  }

  assert {
    condition     = !strcontains(module.decoy["ssh-01"].cloud_init, "sig=")
    error_message = "No SAS signature may reach the decoy."
  }
}

run "fast_path_can_be_turned_off" {
  command = plan

  variables {
    fast_path_enabled = false
  }

  assert {
    condition     = length(azurerm_resource_group_template_deployment.fastpath) == 0 && !strcontains(module.decoy["ssh-01"].cloud_init, "honeysensor")
    error_message = "With the fast path off, neither the Logic App nor the sensor should exist (Sentinel-only measurement)."
  }
}
