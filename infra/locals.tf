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

  # Decoy profiles (D15, D18). Keys become Azure names (vm-decoy-<key>); hostnames are what an
  # attacker sees, so they look like ordinary servers. small-dmz uses 2 decoy hosts so that,
  # with the prod VM, the region stays within the student quota (3 VMs / 3 public IPs).
  decoy_profiles = {
    "minimal" = {
      "ssh-01" = { role = "ssh", hostname = "srv-jump01" }
    }
    "small-dmz" = {
      "ssh-01" = { role = "ssh", hostname = "srv-jump01" }
      "svc-01" = { role = "web-db", hostname = "srv-app01" }
    }
  }

  decoys = local.decoy_profiles[var.decoy_profile]

  # Every VM here (decoys + prod) has one Standard public IP, so both counts are equal.
  vm_count = length(local.decoys) + 1

  # Honeypot log schemas (stage 3). Stream columns = the JSON keys AMA parses; table columns =
  # what lands in Log Analytics after the DCR transformation (timestamp -> TimeGenerated).
  # Computer and FilePath are not in the files: the agent fills them, but only if the stream
  # declares them (Computer was blank until this was added, 2026-12-27).
  agent_columns = { Computer = "string", FilePath = "string" }

  cowrie_stream_columns = merge(local.agent_columns, {
    timestamp = "string"
    eventid   = "string"
    src_ip    = "string"
    src_port  = "int"
    dst_ip    = "string"
    dst_port  = "int"
    session   = "string"
    protocol  = "string"
    username  = "string"
    password  = "string"
    input     = "string"
    message   = "string"
    sensor    = "string"
  })
  cowrie_table_columns = merge(
    { TimeGenerated = "dateTime" },
    { for k, v in local.cowrie_stream_columns : k => v if k != "timestamp" }
  )

  opencanary_stream_columns = merge(local.agent_columns, {
    utc_time            = "string"
    local_time          = "string"
    local_time_adjusted = "string"
    node_id             = "string"
    logtype             = "int"
    src_host            = "string"
    src_port            = "int"
    dst_host            = "string"
    dst_port            = "int"
    logdata             = "dynamic"
  })
  opencanary_table_columns = merge(
    { TimeGenerated = "dateTime" },
    { for k, v in local.opencanary_stream_columns : k => v if !contains(["local_time", "local_time_adjusted"], k) }
  )

  tags = {
    project     = "autonomic-cloud-honeynet"
    environment = var.environment
    managed_by  = "terraform"
  }
}
