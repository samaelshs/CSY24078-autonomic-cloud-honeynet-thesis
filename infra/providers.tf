provider "azurerm" {
  features {
    log_analytics_workspace {
      # A soft-deleted workspace with the same name is recovered on the next apply, old rows
      # included (seen 2026-12-08). Evaluation runs need a clean workspace, so delete for good.
      # Export any results before terraform destroy.
      permanently_delete_on_destroy = true
    }
  }
  subscription_id     = var.subscription_id
  storage_use_azuread = true
}
# Used only to look up the Microsoft Sentinel service principal ("Azure Security Insights"),
# which needs a role on the resource group to run playbooks (stage 5). Uses the az CLI login.
provider "azuread" {}
