# Offline tests: the provider is mocked, nothing is deployed. Run from attacker/: terraform test

mock_provider "azurerm" {}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"
}

run "three_roles_with_their_own_public_ip" {
  command = plan

  assert {
    condition     = toset(keys(azurerm_public_ip.role)) == toset(["attacker", "attacker2", "client"])
    error_message = "Each role needs its own public IP, and the region allows only three."
  }

  assert {
    condition     = length(distinct(azurerm_network_interface.attacker.ip_configuration[*].private_ip_address)) == 3
    error_message = "Each role needs its own private address."
  }

  assert {
    condition     = azurerm_network_interface.attacker.ip_configuration[0].primary && length([for c in azurerm_network_interface.attacker.ip_configuration : c if c.primary]) == 1
    error_message = "Exactly one IP configuration is primary, and it must come first."
  }
}

run "nothing_can_connect_in" {
  command = plan

  assert {
    condition     = length(azurerm_network_security_group.attacker.security_rule) == 0
    error_message = "The attacker NSG must not open any port."
  }
}

run "results_need_an_entra_login" {
  command = plan

  assert {
    condition     = !azurerm_storage_account.results.shared_access_key_enabled && !azurerm_storage_account.results.allow_nested_items_to_be_public
    error_message = "Results must be reachable only with an Entra ID identity."
  }
}

run "separate_from_the_honeynet" {
  command = plan

  assert {
    condition     = azurerm_resource_group.attacker.location == "belgiumcentral" && azurerm_resource_group.attacker.name == "rg-attacker-dev"
    error_message = "The attacker lives in its own region and resource group (D18)."
  }
}

run "rejects_disallowed_region" {
  command = plan

  variables {
    location = "westeurope"
  }

  expect_failures = [var.location]
}
