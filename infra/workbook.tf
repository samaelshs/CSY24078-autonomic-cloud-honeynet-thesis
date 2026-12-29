# Sentinel Workbook: the honeynet's live view and the results view for the evaluation (D24).
# It only reads the workspace. The queries are in workbook/ and, for the time to contain, in
# queries/, so the Workbook and the evaluation use the same calculation.

locals {
  workbook_query = {
    for f in fileset("${path.module}/workbook", "*.kql") :
    trimsuffix(f, ".kql") => file("${path.module}/workbook/${f}")
  }

  workbook_contain_summary = <<-EOT
    ${trimspace(file("${path.module}/queries/time_to_contain.kql"))}
    | summarize Blocks = count(), Fastest = min(SecondsToContain), Median = percentile(SecondsToContain, 50), Slowest = max(SecondsToContain) by Path = Source
  EOT

  # Fields shared by every query item. The time range picker filters every table.
  workbook_query_defaults = {
    version                  = "KqlItem/1.0"
    queryType                = 0
    resourceType             = "microsoft.operationalinsights/workspaces"
    timeContextFromParameter = "TimeRange"
    noDataMessage            = "Nothing in this time range."
  }

  # Colours always come with the state in words.
  workbook_state_icons = {
    Active = "warning", Ending = "pending", Ended = "success", Renewed = "right"
  }

  workbook_items = [
    {
      type    = 1
      name    = "title"
      content = { json = "## Honeynet: attacks, containment and posture\nNothing legitimate talks to a decoy, so every contact counts as hostile. Times are shown in your local time unless marked UTC. New rows appear a few minutes after the event." }
    },
    {
      type = 9
      name = "parameters"
      content = {
        version      = "KqlParameterItem/1.0"
        style        = "pills"
        queryType    = 0
        resourceType = "microsoft.operationalinsights/workspaces"
        parameters = [{
          id         = uuidv5("url", "honeynet-workbook-time-range")
          version    = "KqlParameterItem/1.0"
          name       = "TimeRange"
          label      = "Time range"
          type       = 4
          isRequired = true
          value      = { durationMs = 86400000 }
          typeSettings = {
            selectableValues = [for h in [1, 4, 12, 24, 48, 72] : { durationMs = h * 3600000 }]
            allowCustom      = true
          }
        }]
      }
    },
    {
      type = 3
      name = "summary"
      content = merge(local.workbook_query_defaults, {
        query         = local.workbook_query["summary"]
        size          = 3
        visualization = "tiles"
        tileSettings = {
          titleContent   = { columnMatch = "Name", formatter = 1 }
          leftContent    = { columnMatch = "Value", formatter = 1, formatOptions = { style = "decimal" } }
          showBorder     = true
          size           = "auto"
          sortOrderField = 1
        }
      })
    },
    {
      type        = 3
      name        = "posture"
      customWidth = "50"
      content = merge(local.workbook_query_defaults, {
        title         = "Posture (0 normal, 1 alert, 2 under attack)"
        query         = local.workbook_query["posture"]
        size          = 0
        visualization = "linechart"
        chartSettings = {
          ySettings   = { min = 0, max = 2 }
          showMetrics = false # a sum of levels means nothing
          showLegend  = true
          seriesLabelSettings = [
            { seriesName = "Thresholds alone", color = "orange" },
            { seriesName = "Posture in effect", color = "blue" },
          ]
        }
      })
    },
    {
      type        = 3
      name        = "activity"
      customWidth = "50"
      content = merge(local.workbook_query_defaults, {
        title         = "Activity on the decoys (events)"
        query         = local.workbook_query["activity"]
        size          = 0
        visualization = "barchart"
        chartSettings = {
          xAxis = "TimeGenerated"
          yAxis = ["Events"]
          group = "Activity"
          seriesLabelSettings = [
            { seriesName = "Contacts", color = "blue" },
            { seriesName = "Login attempts", color = "orange" },
            { seriesName = "Commands", color = "purple" },
          ]
        }
      })
    },
    {
      type = 3
      name = "time-to-contain"
      content = merge(local.workbook_query_defaults, {
        title         = "Seconds from first contact to the block decision, per path (renewals without a new contact not counted)"
        query         = local.workbook_contain_summary
        size          = 4
        visualization = "table"
      })
    },
    {
      type = 3
      name = "blocks"
      content = merge(local.workbook_query_defaults, {
        title         = "Blocks"
        query         = local.workbook_query["blocks"]
        size          = 0
        visualization = "table"
        gridSettings = {
          formatters = [{
            columnMatch = "State"
            formatter   = 18
            formatOptions = {
              thresholdsOptions = "icons"
              thresholdsGrid = concat(
                [for state, icon in local.workbook_state_icons : { operator = "==", thresholdValue = state, representation = icon, text = "{0}{1}" }],
                [{ operator = "Default", representation = "unknown", text = "{0}{1}" }],
              )
            }
          }]
        }
      })
    },
    {
      type = 3
      name = "timeline"
      content = merge(local.workbook_query_defaults, {
        title         = "Attack timeline"
        query         = local.workbook_query["timeline"]
        size          = 0
        visualization = "table"
        gridSettings  = { rowLimit = 500, filter = true }
      })
    },
    {
      type = 3
      name = "commands"
      content = merge(local.workbook_query_defaults, {
        title         = "Commands typed on the SSH decoy"
        query         = local.workbook_query["commands"]
        size          = 0
        visualization = "table"
        gridSettings  = { rowLimit = 200, filter = true }
      })
    },
  ]
}

resource "azurerm_application_insights_workbook" "honeynet" {
  # Azure requires a GUID as the name; this one is stable for a deployment.
  name                = uuidv5("url", "honeynet-workbook-${local.name_suffix}-${local.deployment_suffix}")
  display_name        = "Honeynet overview"
  location            = var.monitoring_location
  resource_group_name = azurerm_resource_group.honeynet.name
  category            = "sentinel"
  source_id           = lower(time_sleep.sentinel_ready.triggers["workspace_id"])
  tags                = local.tags

  # Items have different fields, so each is encoded on its own and the parts are joined.
  data_json = format("{\"version\":\"Notebook/1.0\",\"items\":[%s],\"fallbackResourceIds\":[%s]}",
    join(",", [for item in local.workbook_items : jsonencode(item)]),
    jsonencode(lower(time_sleep.sentinel_ready.triggers["workspace_id"])),
  )
}
