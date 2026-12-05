# BYO-GCP Cloud Run Free-Tier deployment for JustFixIt Cloud Community Edition.
# Deploys strictly into YOUR own Google Cloud project (var.project_id) with
# min_instance_count = 0 (idle cost $0) and max_instances = 1 (consistent
# in-memory single-use confirmation tokens).
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.40"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

resource "google_project_service" "required" {
  for_each = toset([
    "run.googleapis.com",
    "storage.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
}

resource "google_storage_bucket" "catalog" {
  name                        = "${var.project_id}-justfixit-ce-catalog"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  versioning {
    enabled = true
  }
  depends_on = [google_project_service.required]
}

resource "google_service_account" "cloud_ce" {
  account_id   = "justfixit-cloud-ce"
  display_name = "JustFixIt Cloud CE Runtime"
}

resource "google_storage_bucket_iam_member" "catalog_reader" {
  bucket = google_storage_bucket.catalog.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.cloud_ce.email}"
}

resource "google_cloud_run_v2_service" "cloud_ce" {
  name     = var.service_name
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.cloud_ce.email
    scaling {
      min_instance_count = 0
      max_instance_count = var.max_instances
    }
    containers {
      image = var.container_image
      ports {
        container_port = 8080
      }
      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
      }
      startup_probe {
        http_get {
          path = "/health"
        }
      }
      liveness_probe {
        http_get {
          path = "/health"
        }
      }
      env {
        name = "CLOUD_CE_API_KEY"
        value_source {
          secret_key_ref {
            secret  = var.api_key_secret_id
            version = "latest"
          }
        }
      }
      dynamic "env" {
        for_each = var.ollama_base_url != "" ? [1] : []
        content {
          name  = "OLLAMA_BASE_URL"
          value = var.ollama_base_url
        }
      }
    }
  }

  depends_on = [google_project_service.required]
}
