# Offline tests for exposure and segmentation (D16). Provider is mocked; nothing is deployed.

mock_provider "azurerm" {}
mock_provider "azuread" {}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"

  # Set here so the tests never depend on the private terraform.tfvars, which terraform test also loads.
  attacker_source_cidrs = []
  legit_client_cidrs    = []
}

run "restricted_without_attacker_opens_nothing" {
  command = plan


  assert {
    condition     = length(azurerm_network_security_rule.decoys_allow_services) == 0 && length(azurerm_network_security_rule.prod_allow_http) == 0
    error_message = "With no attacker or client CIDRs, no inbound allow rules should exist."
  }

  assert {
    condition     = toset(keys(azurerm_network_security_rule.quarantine)) == toset(["decoys", "prod"])
    error_message = "A quarantine rule must exist on both NSGs."
  }

  assert {
    condition     = alltrue([for r in azurerm_network_security_rule.quarantine : r.priority == 100 && r.access == "Deny"])
    error_message = "Quarantine rules must be Deny at priority 100."
  }
}

run "restricted_allows_only_listed_sources" {
  command = plan

  variables {
    attacker_source_cidrs = ["203.0.113.10/32"]
    legit_client_cidrs    = ["198.51.100.20/32"]
  }

  assert {
    condition     = toset(azurerm_network_security_rule.decoys_allow_services[0].source_address_prefixes) == toset(["203.0.113.10/32"])
    error_message = "Decoys must accept only the attacker CIDRs."
  }

  assert {
    condition     = toset(azurerm_network_security_rule.prod_allow_http[0].source_address_prefixes) == toset(["203.0.113.10/32", "198.51.100.20/32"])
    error_message = "Prod HTTP must accept the attacker and the legitimate client."
  }
}

run "quarantine_priority_beats_allow" {
  command = plan

  variables {
    attacker_source_cidrs = ["203.0.113.10/32"]
  }

  assert {
    condition     = azurerm_network_security_rule.quarantine["decoys"].priority < azurerm_network_security_rule.decoys_allow_services[0].priority
    error_message = "Quarantine deny must be evaluated before the decoy allow rule."
  }
}

run "internet_mode_blocked_without_approval" {
  command = plan

  variables {
    exposure_mode = "internet"
  }

  expect_failures = [azurerm_network_security_group.decoys]
}

run "internet_mode_with_approval" {
  command = plan

  variables {
    exposure_mode              = "internet"
    internet_exposure_approved = true
  }

  assert {
    condition     = azurerm_network_security_rule.decoys_allow_services[0].source_address_prefix == "Internet"
    error_message = "Approved internet mode should open the decoy services to the Internet service tag."
  }
}

run "rejects_any_cidr_in_restricted_lists" {
  command = plan

  variables {
    attacker_source_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [var.attacker_source_cidrs]
}
