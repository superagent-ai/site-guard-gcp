output "service_account_email" {
  description = "Service account email used by the Site Guard Cloud Run callout."
  value       = google_service_account.callout.email
}

output "cloud_run_services" {
  description = "Map of region to Cloud Run service URI."
  value = {
    for region, svc in google_cloud_run_v2_service.callout : region => svc.uri
  }
}

output "backend_service_id" {
  description = "ID of the HTTP/2 backend service fronting the callout Serverless NEGs."
  value       = google_compute_backend_service.callout.id
}

output "traffic_extension_id" {
  description = "ID of the LbTrafficExtension attached to your forwarding rules."
  value       = google_network_services_lb_traffic_extension.site_guard.id
}
