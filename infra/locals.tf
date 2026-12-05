locals {
  name_suffix = "honeynet-${var.environment}"

  # Address plan: /24 subnets carved from the VNet (/16 -> /24 adds 8 bits).
  # netnum 0 is left unused; netnum 3 is reserved for a future inspection subnet.
  subnet_prefixes = {
    decoys = cidrsubnet(var.vnet_address_space, 8, 1) # 10.0.1.0/24 with the default space
    prod   = cidrsubnet(var.vnet_address_space, 8, 2) # 10.0.2.0/24
  }

  # Quarantine deny rule placeholder (D16): TEST-NET-1 address, never routed.
  # The containment playbook replaces the source list; Terraform ignores that change.
  quarantine_placeholder = ["192.0.2.255/32"]

  rfc1918 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

  internet_mode = var.exposure_mode == "internet"

  # Decoy profiles (D15). Keys become Azure names (vm-decoy-<key>); hostnames are what an
  # attacker sees, so they look like ordinary servers.
  decoy_profiles = {
    "minimal" = {
      "ssh-01" = { role = "ssh", hostname = "srv-jump01" }
    }
    "small-dmz" = {
      "ssh-01" = { role = "ssh", hostname = "srv-jump01" }
      "web-01" = { role = "web", hostname = "srv-web02" }
      "db-01"  = { role = "db", hostname = "srv-db01" }
    }
  }

  decoys = local.decoy_profiles[var.decoy_profile]

  tags = {
    project     = "autonomic-cloud-honeynet"
    environment = var.environment
    managed_by  = "terraform"
  }
}
