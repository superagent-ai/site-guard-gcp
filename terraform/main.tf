locals {
  regions_set = toset(var.regions)
  lure_cel = var.host_match_cel != "" ? (
    "(${var.host_match_cel}) && (request.path == '/robots.txt' || request.path == '/llms.txt')"
  ) : "request.path == '/robots.txt' || request.path == '/llms.txt'"
  interactive_decoy_path_cel = "request.method == 'POST' && (request.path == '/mcp' || request.path == '/graphql' || request.path.startsWith('/internal/mcp') || request.path.startsWith('/mcp-internal') || request.path.startsWith('/tools/mcp') || request.path.startsWith('/ops/mcp'))"
  interactive_decoy_cel = var.host_match_cel != "" ? (
    "(${var.host_match_cel}) && ${local.interactive_decoy_path_cel}"
  ) : local.interactive_decoy_path_cel
  default_cel = var.host_match_cel != "" ? (
    "(${var.host_match_cel}) && request.path.startsWith('/')"
  ) : "request.path.startsWith('/')"
}

resource "google_service_account" "callout" {
  project      = var.project_id
  account_id   = "${var.name_prefix}-callout"
  display_name = "Superagent Site Guard Callout"
  description  = "Runs the in-project Superagent Site Guard Service Extensions callout."
}

resource "google_secret_manager_secret_iam_member" "site_key_accessor" {
  project   = var.project_id
  secret_id = var.site_key_secret
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.callout.email}"
}

resource "google_cloud_run_v2_service" "callout" {
  for_each = local.regions_set

  project              = var.project_id
  name                 = "${var.name_prefix}-${each.key}"
  location             = each.key
  ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  invoker_iam_disabled = true

  template {
    service_account = google_service_account.callout.email

    scaling {
      min_instance_count = var.min_instance_count
      max_instance_count = var.max_instance_count
    }

    containers {
      image = var.image

      ports {
        name           = "h2c"
        container_port = 8080
      }

      env {
        name  = "SUPERAGENT_URL"
        value = var.superagent_url
      }

      env {
        name = "SUPERAGENT_SITE_KEY"
        value_source {
          secret_key_ref {
            secret  = var.site_key_secret
            version = var.site_key_secret_version
          }
        }
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle          = false
        startup_cpu_boost = true
      }

      startup_probe {
        grpc {
          port = 8080
        }
        initial_delay_seconds = 1
        period_seconds        = 3
        failure_threshold     = 5
      }
    }
  }

  depends_on = [google_secret_manager_secret_iam_member.site_key_accessor]
}

resource "google_compute_region_network_endpoint_group" "callout" {
  for_each = local.regions_set

  project               = var.project_id
  name                  = "${var.name_prefix}-neg-${each.key}"
  region                = each.key
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = google_cloud_run_v2_service.callout[each.key].name
  }
}

resource "google_compute_backend_service" "callout" {
  project               = var.project_id
  name                  = "${var.name_prefix}-callout-backend"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  protocol              = "HTTP2"
  timeout_sec           = 5

  dynamic "backend" {
    for_each = local.regions_set
    content {
      group = google_compute_region_network_endpoint_group.callout[backend.key].id
    }
  }
}

resource "google_network_services_lb_traffic_extension" "site_guard" {
  project               = var.project_id
  name                  = var.name_prefix
  location              = "global"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  description           = "Superagent Site Guard Service Extensions Traffic Callout (fail-open)."
  forwarding_rules      = var.forwarding_rules

  dynamic "extension_chains" {
    for_each = var.enable_lure_file_append ? [1] : []
    content {
      name = "site-guard-lure-files"

      match_condition {
        cel_expression = local.lure_cel
      }

      extensions {
        name      = "site-guard-callout"
        authority = "site-guard.superagent.internal"
        service   = google_compute_backend_service.callout.self_link
        timeout   = var.timeout
        fail_open = true
        supported_events = [
          "REQUEST_HEADERS",
          "RESPONSE_HEADERS",
          "RESPONSE_BODY",
        ]
        forward_attributes = length(var.forward_attributes) > 0 ? var.forward_attributes : null
        metadata = {
          "superagent_chain" = "lure-files"
        }
      }
    }
  }

  dynamic "extension_chains" {
    for_each = var.enable_interactive_decoy_bodies ? [1] : []
    content {
      name = "site-guard-interactive-decoys"

      match_condition {
        cel_expression = local.interactive_decoy_cel
      }

      extensions {
        name      = "site-guard-callout"
        authority = "site-guard.superagent.internal"
        service   = google_compute_backend_service.callout.self_link
        timeout   = var.timeout
        fail_open = true
        supported_events = [
          "REQUEST_HEADERS",
          "REQUEST_BODY",
          "RESPONSE_HEADERS",
        ]
        forward_attributes = length(var.forward_attributes) > 0 ? var.forward_attributes : null
        metadata = {
          "superagent_chain" = "interactive-decoys"
        }
      }
    }
  }

  extension_chains {
    name = "site-guard-requests"

    match_condition {
      cel_expression = local.default_cel
    }

    extensions {
      name      = "site-guard-callout"
      authority = "site-guard.superagent.internal"
      service   = google_compute_backend_service.callout.self_link
      timeout   = var.timeout
      fail_open = true
      supported_events = [
        "REQUEST_HEADERS",
        "RESPONSE_HEADERS",
      ]
      forward_attributes = length(var.forward_attributes) > 0 ? var.forward_attributes : null
      metadata = {
        "superagent_chain" = "requests"
      }
    }
  }
}
