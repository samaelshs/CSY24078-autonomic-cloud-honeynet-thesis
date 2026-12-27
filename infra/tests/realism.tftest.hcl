# Offline tests for decoy realism (stage 5R, D22). Providers are mocked; the persona itself is
# tested by modules/decoy/persona/test_build_persona.py and checks/decoy_check.py.

mock_provider "azurerm" {}
mock_provider "azuread" {}

override_resource {
  target          = azurerm_user_assigned_identity.decoy_ama
  override_during = plan
  values = {
    id        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-honeynet-dev/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-decoy-ama-dev"
    client_id = "55555555-5555-5555-5555-555555555555"
  }
}

override_resource {
  target          = azurerm_resource_group_template_deployment.fastpath
  override_during = plan
  values = {
    output_content = "{\"fastPathUrl\":{\"type\":\"String\",\"value\":\"https://prod-00.germanywestcentral.logic.azure.com:443/workflows/0000/triggers/manual/paths/invoke?api-version=2016-10-01\"}}"
  }
}

variables {
  subscription_id       = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"
  attacker_source_cidrs = []
  legit_client_cidrs    = []
}

run "ssh_decoy_installs_the_persona" {
  command = plan

  assert {
    condition = alltrue([
      for f in ["build_persona.py", "persona_commands.py"] :
      strcontains(module.decoy["ssh-01"].cloud_init, base64gzip(file("modules/decoy/persona/${f}")))
    ])
    error_message = "The persona files must be shipped to the SSH decoy."
  }

  assert {
    condition     = strcontains(module.decoy["ssh-01"].cloud_init, "/opt/cowrie/cowrie-env/bin/python /opt/cowrie-setup/build_persona.py")
    error_message = "cloud-init must run the persona build with Cowrie's own Python."
  }

  # The build reads the checkout and the installed package, and the service reads its result.
  assert {
    condition = (
      length(split("build_persona.py ||", split("pip install -e /opt/cowrie", module.decoy["ssh-01"].cloud_init)[1])) == 2
      && length(split("systemctl enable --now cowrie", split("build_persona.py ||", module.decoy["ssh-01"].cloud_init)[1])) == 2
    )
    error_message = "The persona must be built after Cowrie is installed and before it starts, and a failed build must not stop the decoy."
  }

  assert {
    condition     = module.decoy["ssh-01"].persona_config.hostname == "srv-jump01" && module.decoy["ssh-01"].persona_config.hide == ["azureadmin"]
    error_message = "The persona must use the decoy's hostname and hide the real admin account."
  }
}

run "only_the_listed_weak_logins_are_accepted" {
  command = plan

  assert {
    condition = module.decoy["ssh-01"].userdb == join("\n", [
      "root:x:123456",
      "root:x:password",
      "admin:x:admin",
      "ubuntu:x:ubuntu",
      "test:x:test",
      "",
    ])
    error_message = "The user database must hold exactly the five agreed logins and no wildcard."
  }

  assert {
    condition     = strcontains(module.decoy["ssh-01"].cloud_init, base64encode(module.decoy["ssh-01"].userdb)) && strcontains(module.decoy["ssh-01"].cloud_init, "/opt/cowrie/etc/userdb.txt")
    error_message = "The user database must be installed where Cowrie reads it."
  }
}

# Cowrie's file format gives ':' '*' '!' and '/' a meaning, so a careless entry could open the
# decoy to every password or silently refuse one.
run "rejects_wildcard_login" {
  command = plan
  variables {
    cowrie_credentials = [{ username = "root", password = "*" }]
  }
  expect_failures = [var.cowrie_credentials]
}

run "rejects_login_with_separator" {
  command = plan
  variables {
    cowrie_credentials = [{ username = "root", password = "a:b" }]
  }
  expect_failures = [var.cowrie_credentials]
}

run "rejects_empty_login_list" {
  command = plan
  variables {
    cowrie_credentials = []
  }
  expect_failures = [var.cowrie_credentials]
}

run "persona_can_be_turned_off_for_the_before_run" {
  command = plan
  variables {
    decoy_persona_enabled = false
  }

  assert {
    condition     = !strcontains(module.decoy["ssh-01"].cloud_init, "persona") && !strcontains(module.decoy["ssh-01"].cloud_init, "userdb")
    error_message = "With the persona off the decoy must be stock Cowrie."
  }

  assert {
    condition     = strcontains(module.decoy["ssh-01"].cloud_init, "listen_endpoints = tcp:22:") && strcontains(module.decoy["ssh-01"].cloud_init, "systemctl enable --now honeysensor")
    error_message = "Turning the persona off must not touch the listener or the fast-path sensor."
  }
}

run "opencanary_is_unchanged" {
  command = plan
  variables {
    decoy_profile = "small-dmz"
  }

  assert {
    condition     = !strcontains(module.decoy["svc-01"].cloud_init, "persona")
    error_message = "The persona is for Cowrie only (D22)."
  }
}

run "custom_data_fits_azure_limit" {
  command = plan

  assert {
    condition     = length(base64encode(module.decoy["ssh-01"].cloud_init)) < 65535
    error_message = "Azure accepts at most 65,535 bytes of custom data."
  }
}

run "detection_and_sensor_inputs_are_unchanged" {
  command = plan

  assert {
    condition     = jsondecode(module.decoy["ssh-01"].sensor_config).log_path == "/opt/cowrie/var/log/cowrie/cowrie.json" && strcontains(module.decoy["ssh-01"].cloud_init, base64encode(file("modules/decoy/sensor/honeysensor.py")))
    error_message = "The sensor and the Cowrie log path it follows must stay as they were."
  }
}
