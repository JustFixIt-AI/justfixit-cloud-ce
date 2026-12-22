output "service_url" {
  value       = google_cloud_run_v2_service.cloud_ce.uri
  description = "HTTPS endpoint for your self-hosted JustFixIt Cloud CE service."
}

output "catalog_bucket" {
  value       = google_storage_bucket.catalog.name
  description = "GCS bucket for storing your signed catalog.json and .jfx files. The Cloud CE server does not read it; the served catalog is baked into the container image."
}
