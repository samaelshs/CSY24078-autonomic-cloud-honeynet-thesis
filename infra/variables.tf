variable "subscription_id" {
  description = "Azure subscription hosting the honeynet"
  type        = string
}

variable "location" {
  description = "Azure region for the honeynet (VMs, network, and later monitoring). Restricted by subscription policy to the regions listed in the validation. polandcentral is the default because it offers B-series sizes to the student subscription (D18)."
  type        = string
  default     = "polandcentral"

  validation {
    condition = contains([
      "germanywestcentral",
      "belgiumcentral",
      "francecentral",
      "polandcentral",
      "switzerlandnorth",
    ], var.location)
    error_message = "location must be one of the regions allowed by subscription policy: germanywestcentral, belgiumcentral, francecentral, polandcentral, switzerlandnorth."
  }
}

variable "environment" {
  description = "Short environment name used in resource names and tags (e.g. dev, eval)."
  type        = string
  default     = "dev"

  validation {
    condition     = can(regex("^[a-z0-9]{2,8}$", var.environment))
    error_message = "environment must be 2-8 lowercase letters or digits."
  }
}

variable "vnet_address_space" {
  description = "Address space of the honeynet VNet. Subnets are carved out of it as /24s (see locals.tf)."
  type        = string
  default     = "10.0.0.0/16"

  validation {
    condition     = can(cidrhost(var.vnet_address_space, 0)) && tonumber(split("/", var.vnet_address_space)[1]) <= 16
    error_message = "vnet_address_space must be a valid IPv4 CIDR of /16 or larger."
  }
}

variable "exposure_mode" {
  description = "Who may reach the decoys and the prod web port. \"restricted\" (default): only attacker_source_cidrs (and legit_client_cidrs for prod). \"internet\": anyone; also requires internet_exposure_approved = true (D16)."
  type        = string
  default     = "restricted"

  validation {
    condition     = contains(["restricted", "internet"], var.exposure_mode)
    error_message = "exposure_mode must be \"restricted\" or \"internet\"."
  }
}

variable "internet_exposure_approved" {
  description = "Must be set to true, deliberately, before exposure_mode = \"internet\" can be applied (ethics approval, D16)."
  type        = bool
  default     = false
}

variable "attacker_source_cidrs" {
  description = "Public IPv4 CIDRs of the controlled attacker VM(s). In restricted mode only these reach the decoy services and the prod web port."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.attacker_source_cidrs : can(cidrnetmask(c)) && c != "0.0.0.0/0"])
    error_message = "attacker_source_cidrs must be IPv4 CIDRs (e.g. 203.0.113.10/32) and must not be 0.0.0.0/0; use exposure_mode = \"internet\" for that."
  }
}

variable "legit_client_cidrs" {
  description = "Public IPv4 CIDRs of legitimate clients allowed to the prod web port (used to show the quarantine does not block real users)."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.legit_client_cidrs : can(cidrnetmask(c)) && c != "0.0.0.0/0"])
    error_message = "legit_client_cidrs must be IPv4 CIDRs and must not be 0.0.0.0/0."
  }
}

variable "decoy_service_ports" {
  description = "TCP ports the decoys expose (small-dmz profile: SSH, HTTP, MySQL)."
  type        = list(string)
  default     = ["22", "80", "3306"]
}

variable "decoy_profile" {
  description = "Decoy set to deploy (see locals.tf). \"minimal\": one SSH decoy, for cheap development runs. \"small-dmz\": an SSH decoy and a web+database decoy (D15, D18), for evaluation runs."
  type        = string
  default     = "minimal"

  validation {
    condition     = contains(["minimal", "small-dmz"], var.decoy_profile)
    error_message = "decoy_profile must be \"minimal\" or \"small-dmz\"."
  }
}

variable "vm_size" {
  description = "Size for all VMs. Check availability first: az vm list-skus -l <region> --size <size> -o table."
  type        = string
  default     = "Standard_B2ats_v2"
}

variable "admin_username" {
  description = "Local admin user on all VMs."
  type        = string
  default     = "azureadmin"
}

variable "admin_ssh_public_key" {
  description = "SSH public key (contents, not a path) for the admin user. Used for the prod VM through Bastion Developer."
  type        = string
}

variable "enable_bastion" {
  description = "Deploy Bastion Developer (free) for portal SSH to the prod VM (D10). Off by default: it is not offered in polandcentral (D18)."
  type        = bool
  default     = false
}

variable "cowrie_ref" {
  description = "Git ref of Cowrie to install on SSH decoys. Pinned to a commit verified on Ubuntu 24.04 (2026-12-06); empty = default branch."
  type        = string
  default     = "ce7cbcb4fa7fdaf6e9d6f453013ce116efd5f79c"
}

variable "decoy_persona_enabled" {
  description = "Give SSH decoys the Ubuntu 24.04 persona of their own VM, consistent with prod (D22). Turn off only to measure stock Cowrie."
  type        = bool
  default     = true
}

variable "cowrie_credentials" {
  description = "Weak logins the SSH decoys accept; every other login is refused (D22). Lures, not secrets: never put a real password here."
  type        = list(object({ username = string, password = string }))
  default = [
    { username = "root", password = "123456" },
    { username = "root", password = "password" },
    { username = "admin", password = "admin" },
    { username = "ubuntu", password = "ubuntu" },
    { username = "test", password = "test" },
  ]

  # In Cowrie's user database ':' separates fields, '*' matches anything, a leading '!' refuses
  # and '/' starts a regular expression.
  validation {
    condition = length(var.cowrie_credentials) > 0 && alltrue([
      for c in var.cowrie_credentials :
      can(regex("^[a-z_][a-z0-9_-]*$", c.username)) && can(regex("^[A-Za-z0-9@#$%&+=._-]+$", c.password))
    ])
    error_message = "cowrie_credentials needs at least one login, with a plain Linux username and a password of letters, digits and @#$%&+=._- only."
  }
}

variable "max_vms_per_region" {
  description = "Regional limit on VMs, each with one Standard public IP. The student subscription allows 6 vCPUs and 3 Standard public IPs per region, so 3 two-vCPU VMs (D18)."
  type        = number
  default     = 3
}

variable "monitoring_location" {
  description = "Region for the Log Analytics workspace, Sentinel, the DCRs and (later) the playbooks. Sentinel is not offered in polandcentral, so this differs from location (D18)."
  type        = string
  default     = "germanywestcentral"

  validation {
    condition     = contains(["germanywestcentral", "francecentral", "switzerlandnorth"], var.monitoring_location)
    error_message = "monitoring_location must be an allowed region where Microsoft Sentinel is offered: germanywestcentral, francecentral or switzerlandnorth."
  }
}

variable "log_daily_quota_gb" {
  description = "Daily ingestion cap on the workspace (cost guard). Ingestion stops for the rest of the day once reached."
  type        = number
  default     = 0.5
}

variable "flow_log_retention_days" {
  description = "Days to keep VNet flow log blobs."
  type        = number
  default     = 7
}

variable "network_watcher_name" {
  description = "Network Watcher in the honeynet region. Azure creates it automatically (NetworkWatcher_<region> in NetworkWatcherRG) when the first VNet is created there."
  type        = string
  default     = "NetworkWatcher_polandcentral"
}

variable "network_watcher_resource_group" {
  type    = string
  default = "NetworkWatcherRG"
}

variable "brute_force_threshold" {
  description = "Cowrie login attempts (failed or accepted) from one source within the window that raise the brute-force alert."
  type        = number
  default     = 5

  validation {
    condition     = var.brute_force_threshold >= 2
    error_message = "brute_force_threshold must be at least 2."
  }
}

variable "brute_force_window_minutes" {
  description = "Look-back window of the brute-force rule. Must exceed run frequency plus worst ingestion lag (D11)."
  type        = number
  default     = 30
}

variable "brute_force_frequency_minutes" {
  description = "How often the brute-force rule runs."
  type        = number
  default     = 5
}

# --- Response (stage 5, D21) ---------------------------------------------------------

variable "block_minutes" {
  description = "How long a contained IP stays in the quarantine rule before the expiry playbook removes it, in posture NORMAL. posture_block_multipliers lengthens it in the higher postures."
  type        = number
  default     = 60

  validation {
    condition     = var.block_minutes >= 10 && var.block_minutes <= 10080
    error_message = "block_minutes must be between 10 minutes and 7 days."
  }
}

variable "max_active_blocks" {
  description = "Upper limit on IPs blocked at the same time. New IPs beyond it are logged on the incident but not blocked (guards against flooding the rule)."
  type        = number
  default     = 50

  validation {
    condition     = var.max_active_blocks >= 1 && var.max_active_blocks <= 1000
    error_message = "max_active_blocks must be between 1 and 1000."
  }
}

variable "expiry_check_minutes" {
  description = "How often the expiry playbook runs. Each run costs a few Logic App actions."
  type        = number
  default     = 5

  validation {
    condition     = var.expiry_check_minutes >= 1 && var.expiry_check_minutes <= 60
    error_message = "expiry_check_minutes must be between 1 and 60."
  }
}

variable "containment_allowlist_cidrs" {
  description = "Extra IPv4 CIDRs the playbook must never block. legit_client_cidrs and reserved ranges are always included."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.containment_allowlist_cidrs : can(cidrhost(c, 0)) && !strcontains(c, ":")])
    error_message = "containment_allowlist_cidrs must contain IPv4 CIDRs only."
  }
}

# --- Fast path (stage 5b, D23) --------------------------------------------------------

variable "fast_path_enabled" {
  description = "Run a sensor on each SSH decoy that sends a contact straight to the fast-path Logic App, skipping ingestion and Sentinel. Turn off to measure the Sentinel path alone."
  type        = bool
  default     = true
}

# --- Posture baseline (stage 6, D13/D26) ----------------------------------------------

variable "posture_check_minutes" {
  description = "How often the posture is re-evaluated. It moves at most one level per check."
  type        = number
  default     = 5

  validation {
    condition     = var.posture_check_minutes >= 1 && var.posture_check_minutes <= 60
    error_message = "posture_check_minutes must be between 1 and 60."
  }
}

variable "posture_window_minutes" {
  description = "Decoy activity that reached the workspace within this many minutes counts towards the posture."
  type        = number
  default     = 15

  validation {
    condition     = var.posture_window_minutes >= 2 && var.posture_window_minutes <= 60
    error_message = "posture_window_minutes must be between 2 and 60."
  }
}

variable "posture_attack_login_attempts" {
  description = "SSH login attempts within the window, over all sources, that mean UNDER_ATTACK."
  type        = number
  default     = 20

  validation {
    condition     = var.posture_attack_login_attempts >= 1
    error_message = "posture_attack_login_attempts must be at least 1."
  }
}

variable "posture_attack_sources" {
  description = "Different sources active on the decoys within the window that mean UNDER_ATTACK. Raise it for internet mode, where unrelated scanners overlap all the time."
  type        = number
  default     = 2

  validation {
    condition     = var.posture_attack_sources >= 2
    error_message = "posture_attack_sources must be at least 2: a single source is an ALERT."
  }
}

variable "posture_calm_cycles" {
  description = "Consecutive checks below the current level before the posture steps down one level."
  type        = number
  default     = 2

  validation {
    condition     = var.posture_calm_cycles >= 1
    error_message = "posture_calm_cycles must be at least 1."
  }
}

variable "posture_block_multipliers" {
  description = "Factor on block_minutes for new blocks made in ALERT and UNDER_ATTACK. Set both to 1 for equal blocks in every posture (evaluation runs E1 and E2)."
  type        = object({ alert = number, under_attack = number })
  default     = { alert = 2, under_attack = 4 }

  validation {
    condition = (
      var.posture_block_multipliers.alert >= 1 &&
      var.posture_block_multipliers.under_attack >= var.posture_block_multipliers.alert &&
      floor(var.posture_block_multipliers.alert) == var.posture_block_multipliers.alert &&
      floor(var.posture_block_multipliers.under_attack) == var.posture_block_multipliers.under_attack
    )
    error_message = "posture_block_multipliers must be whole numbers with 1 <= alert <= under_attack."
  }
}

# --- AI posture (stage 7, D13/D27) -----------------------------------------------------

variable "posture_engine" {
  description = "What sets the posture. \"ai\": the model's answer, never below the threshold result and with the thresholds as fallback. \"thresholds\": the thresholds alone. Both results are logged either way."
  type        = string
  default     = "ai"

  validation {
    condition     = contains(["ai", "thresholds"], var.posture_engine)
    error_message = "posture_engine must be \"ai\" or \"thresholds\"."
  }
}
