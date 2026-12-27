output "resource_group_name" {
  description = "Name of the honeynet resource group."
  value       = azurerm_resource_group.honeynet.name
}

output "vnet_id" {
  description = "Resource ID of the honeynet VNet."
  value       = azurerm_virtual_network.honeynet.id
}

output "subnet_ids" {
  description = "Resource IDs of the honeynet subnets, keyed by role."
  value = {
    decoys = azurerm_subnet.decoys.id
    prod   = azurerm_subnet.prod.id
  }
}

output "subnet_prefixes" {
  description = "Address prefixes of the honeynet subnets, keyed by role."
  value       = local.subnet_prefixes
}

output "quarantine_rule_ids" {
  description = "Resource IDs of the quarantine deny rules, keyed by subnet role. The containment playbook updates their source lists."
  value       = { for k, r in azurerm_network_security_rule.quarantine : k => r.id }
}

output "application_security_group_ids" {
  description = "Resource IDs of the ASGs, keyed by role. Decoy and prod NICs join these in the host step."
  value = {
    decoys = azurerm_application_security_group.decoys.id
    prod   = azurerm_application_security_group.prod.id
  }
}

output "decoys" {
  description = "Deployed decoys: Azure VM name, role, public and private IP."
  value = {
    for k, d in module.decoy : k => {
      vm_name    = d.vm_name
      role       = d.role
      public_ip  = d.public_ip
      private_ip = d.private_ip
    }
  }
}

output "prod_public_ip" {
  description = "Public IP of the prod web VM (http://<ip>/)."
  value       = azurerm_public_ip.prod.ip_address
}

output "log_analytics_workspace" {
  description = "Workspace name and resource ID (KQL queries, Sentinel onboarding in stage 4)."
  value = {
    name = azurerm_log_analytics_workspace.honeynet.name
    id   = azurerm_log_analytics_workspace.honeynet.id
  }
}

output "flow_log_storage_account" {
  description = "Storage account receiving VNet flow log blobs."
  value       = azurerm_storage_account.flowlogs.name
}

output "playbooks" {
  description = "Containment, expiry, fast-path and posture Logic Apps, and the watchlist that records active blocks (stages 5, 5b and 6)."
  value = {
    contain   = local.contain_workflow_name
    expire    = local.expire_workflow_name
    fastpath  = var.fast_path_enabled ? local.fastpath_workflow_name : null
    posture   = local.posture_workflow_name
    watchlist = azurerm_sentinel_watchlist.quarantine.name
  }
}
