# Offline tests for the hosts (decoy profiles, prod VM, Bastion). Provider is mocked.
# The SSH key below is a throwaway public key generated only for these tests.

mock_provider "azurerm" {}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDanYsjioUJ9Ra24UqY9PuR/3Jdn3UUfEaqOOUb2SF/K terraform-test-only"
}

run "minimal_profile_is_one_ssh_decoy" {
  command = plan

  assert {
    condition     = length(module.decoy) == 1 && module.decoy["ssh-01"].role == "ssh"
    error_message = "The default (minimal) profile should deploy exactly one SSH decoy."
  }

  assert {
    condition     = strcontains(module.decoy["ssh-01"].cloud_init, "listen_endpoints = tcp:22:") && strcontains(module.decoy["ssh-01"].cloud_init, "systemctl disable --now ssh.socket")
    error_message = "SSH decoy cloud-init must put Cowrie on port 22 and disable the real sshd."
  }
}

run "small_dmz_profile_has_three_roles" {
  command = plan

  variables {
    decoy_profile = "small-dmz"
  }

  assert {
    condition     = toset([for d in module.decoy : d.role]) == toset(["ssh", "web", "db"])
    error_message = "small-dmz should deploy one SSH, one web and one database decoy."
  }

  assert {
    condition     = strcontains(module.decoy["web-01"].cloud_init, "opencanary") && !strcontains(module.decoy["web-01"].cloud_init, "cowrie")
    error_message = "Web decoy should run OpenCanary, not Cowrie."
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

  assert {
    condition     = azurerm_bastion_host.dev[0].sku == "Developer"
    error_message = "Bastion must use the free Developer SKU."
  }
}

run "bastion_can_be_disabled" {
  command = plan

  variables {
    enable_bastion = false
  }

  assert {
    condition     = length(azurerm_bastion_host.dev) == 0
    error_message = "enable_bastion = false should remove Bastion."
  }
}

run "rejects_unknown_profile" {
  command = plan

  variables {
    decoy_profile = "corporate"
  }

  expect_failures = [var.decoy_profile]
}
