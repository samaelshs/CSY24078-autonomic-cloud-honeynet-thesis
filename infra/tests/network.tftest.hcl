# Offline tests: the azurerm provider is mocked, so no Azure credentials are used
# and nothing is deployed. Run from infra/: terraform test

mock_provider "azurerm" {}
mock_provider "azuread" {}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"

  # Set here so the tests never depend on the private terraform.tfvars, which terraform test also loads.
  attacker_source_cidrs = []
  legit_client_cidrs    = []
}

run "default_address_plan" {
  command = plan

  assert {
    condition     = azurerm_subnet.decoys.address_prefixes[0] == "10.0.1.0/24"
    error_message = "Decoy subnet should be 10.0.1.0/24 with the default address space."
  }

  assert {
    condition     = azurerm_subnet.prod.address_prefixes[0] == "10.0.2.0/24"
    error_message = "Prod subnet should be 10.0.2.0/24 with the default address space."
  }

  assert {
    condition     = azurerm_resource_group.honeynet.location == "polandcentral"
    error_message = "Default region should be polandcentral (D18)."
  }
}

run "subnets_follow_custom_address_space" {
  command = plan

  variables {
    vnet_address_space = "10.20.0.0/16"
  }

  assert {
    condition     = azurerm_subnet.decoys.address_prefixes[0] == "10.20.1.0/24" && azurerm_subnet.prod.address_prefixes[0] == "10.20.2.0/24"
    error_message = "Subnets should be carved from the configured address space."
  }
}

run "rejects_disallowed_region" {
  command = plan

  variables {
    location = "westeurope"
  }

  expect_failures = [var.location]
}

run "rejects_small_address_space" {
  command = plan

  variables {
    vnet_address_space = "10.0.0.0/24"
  }

  expect_failures = [var.vnet_address_space]
}
