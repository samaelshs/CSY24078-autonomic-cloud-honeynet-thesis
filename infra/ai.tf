# AI model for the posture (stage 7, D13/D27): gpt-oss-120b, hosted by Microsoft Foundry. The posture
# playbook (posture.tf) sends it counts only, never text an attacker typed, so a prompt injection
# typed into a decoy cannot reach it.
#
# GlobalStandard is the only type the student quota offers for a usable model: the resource stays in
# monitoring_location, but a request may be processed in any Azure region. Billing is per token.

locals {
  ai_drives     = var.posture_engine == "ai"
  model_url     = "https://${azurerm_cognitive_account.ai.custom_subdomain_name}.openai.azure.com/openai/v1/chat/completions"
  answer_schema = jsondecode(file("${path.module}/playbooks/posture_schema.json"))

  # The API enforces the schema while generating; the playbook validates the answer against it again.
  # The model fills the fields in schema order and Terraform sorts keys, so "explanation" comes
  # before "posture" only because of its name.
  model_request = {
    model                 = azurerm_cognitive_deployment.posture.name
    temperature           = 0
    reasoning_effort      = "medium" # low missed slow guessing and paired sources (offline test, 2026-12-28)
    max_completion_tokens = 1000
    messages = [
      { role = "system", content = replace(file("${path.module}/playbooks/posture_prompt.txt"), "\r\n", "\n") },
      { role = "user", content = "@{string(outputs('Model_input'))}" },
    ]
    response_format = {
      type = "json_schema"
      json_schema = {
        name   = "posture"
        strict = true
        schema = local.answer_schema
      }
    }
  }
}

resource "azurerm_cognitive_account" "ai" {
  name                  = "ai-${local.name_suffix}-${local.deployment_suffix}"
  custom_subdomain_name = "ai-${local.name_suffix}-${local.deployment_suffix}" # globally unique, needed for Entra ID tokens
  location              = var.monitoring_location
  resource_group_name   = azurerm_resource_group.honeynet.name
  kind                  = "AIServices"
  sku_name              = "S0"
  local_auth_enabled    = false # no API keys: Entra ID only
  tags                  = local.tags
}

resource "azurerm_cognitive_deployment" "posture" {
  name                   = "posture"
  cognitive_account_id   = azurerm_cognitive_account.ai.id
  version_upgrade_option = "NoAutoUpgrade" # the evaluated version must not change by itself

  model {
    format  = "OpenAI-OSS"
    name    = "gpt-oss-120b"
    version = "4"
  }

  sku {
    name     = "GlobalStandard"
    capacity = 10 # thousand tokens per minute: a limit, not a cost. One check needs about 700 tokens.
  }
}

# Inference only: this role cannot read keys or change deployments.
resource "azurerm_role_assignment" "posture_model" {
  scope                = azurerm_cognitive_account.ai.id
  role_definition_name = "Cognitive Services OpenAI User"
  principal_id         = azurerm_user_assigned_identity.posture.principal_id
  principal_type       = "ServicePrincipal"
}
