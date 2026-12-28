# Offline tests for the hosts (decoy profiles, prod VM, Bastion). Provider is mocked.
# The SSH key below is a throwaway public key generated only for these tests.

mock_provider "azurerm" {}
mock_provider "azuread" {}

# The SSH decoy's cloud-init contains the fast-path trigger URL (stage 5b), from an ARM
# deployment output, and the decoy identity's client ID. Give both known values so the
# cloud-init text is known at plan time.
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
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"

  # Set here so the tests never depend on the private terraform.tfvars, which terraform test also loads.
  attacker_source_cidrs = []
  legit_client_cidrs    = []
}

run "minimal_profile_is_one_ssh_decoy" {
  command = plan

  assert {
    condition     = length(module.decoy) == 1 && module.decoy["ssh-01"].role == "ssh"
    error_message = "The default (minimal) profile should deploy exactly one SSH decoy."
  }

  assert {
    condition     = strcontains(module.decoy["ssh-01"].cloud_init, "listen_endpoints = tcp:22:") && strcontains(module.decoy["ssh-01"].cloud_init, "systemctl disable --now ssh.socket") && strcontains(module.decoy["ssh-01"].cloud_init, "pip install -e /opt/cowrie")
    error_message = "SSH decoy cloud-init must put Cowrie on port 22, disable the real sshd and install Cowrie as a package."
  }
}

run "small_dmz_profile_fits_region_quota" {
  command = plan

  variables {
    decoy_profile = "small-dmz"
  }

  assert {
    condition     = toset([for d in module.decoy : d.role]) == toset(["ssh", "web-db"])
    error_message = "small-dmz should deploy an SSH decoy and a web+database decoy."
  }

  assert {
    condition     = local.vm_count == 3
    error_message = "small-dmz plus prod should be exactly 3 VMs (student quota, D18)."
  }

  assert {
    condition     = strcontains(module.decoy["svc-01"].cloud_init, "opencanary") && !strcontains(module.decoy["svc-01"].cloud_init, "cowrie")
    error_message = "The web+database decoy should run OpenCanary, not Cowrie."
  }

  assert {
    condition     = can(regex("pip install opencanary==[0-9.]+\n", module.decoy["svc-01"].cloud_init))
    error_message = "OpenCanary should be pinned to an exact version, so every deployment runs the same decoy."
  }
}

run "quota_guard_blocks_oversized_plan" {
  command = plan

  variables {
    decoy_profile      = "small-dmz"
    max_vms_per_region = 2
  }

  expect_failures = [azurerm_linux_virtual_machine.prod]
}

run "bastion_off_by_default" {
  command = plan

  assert {
    condition     = length(azurerm_bastion_host.dev) == 0
    error_message = "Bastion should be off by default (not offered in polandcentral)."
  }
}

run "cowrie_ref_is_pinned_when_set" {
  command = plan

  variables {
    cowrie_ref = "abc1234"
  }

  assert {
    condition     = strcontains(module.decoy["ssh-01"].cloud_init, "checkout abc1234")
    error_message = "cowrie_ref should be checked out when set."
  }
}

run "bastion_is_developer_sku" {
  command = plan

  variables {
    location       = "germanywestcentral"
    enable_bastion = true
  }

  assert {
    condition     = azurerm_bastion_host.dev[0].sku == "Developer"
    error_message = "Bastion must use the free Developer SKU."
  }
}

run "rejects_unknown_profile" {
  command = plan

  variables {
    decoy_profile = "corporate"
  }

  expect_failures = [var.decoy_profile]
}

run "bastion_blocked_in_unsupported_region" {
  command = plan

  variables {
    location       = "polandcentral"
    enable_bastion = true
  }

  expect_failures = [azurerm_bastion_host.dev]
}

run "poland_without_bastion_plans" {
  command = plan

  variables {
    location       = "polandcentral"
    enable_bastion = false
  }

  assert {
    condition     = azurerm_resource_group.honeynet.location == "polandcentral" && length(azurerm_bastion_host.dev) == 0
    error_message = "polandcentral with enable_bastion = false should plan cleanly."
  }
}
