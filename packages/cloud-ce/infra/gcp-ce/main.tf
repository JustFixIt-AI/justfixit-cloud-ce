# BYO-GCP Cloud Run Free-Tier deployment for JustFixIt Cloud Community Edition.
# Deploys strictly into YOUR own Google Cloud project (var.project_id) with
# min_instance_count = 0 (idle cost $0) and max_instances = 1 (consistent
# in-memory single-use confirmation tokens).
#
# Security defaults:
# - CLOUD_CE_API_KEY and CLOUD_CE_CONFIRMATION_SECRET (>= 32 bytes) are mounted
#   strictly from GCP Secret Manager (never stored in Terraform state).
# - CLOUD_CE_HOST is set to 0.0.0.0 so the Cloud Run container accepts ingress.
# - Cloud Run IAM authentication is REQUIRED by default (allow_unauthenticated = false).
#   Set allow_unauthenticated = true ONLY if you explicitly opt into public ingress
#   (Cloud CE still enforces CLOUD_CE_API_KEY Bearer auth on all /api/v1/* routes).
#
# Catalog:
# - The server loads its catalog only from the container image: build your signed
#   catalog into packages/cloud-ce/catalog/ BEFORE building var.container_image (the
#   Dockerfile copies it to /data/catalog). var.catalog_public_key_hex is required, so
#   an image without a matching signed catalog refuses to start instead of serving nothing.
# - The bucket below is storage for your catalog files only. The server does not read it.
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
    "secretmanager.googleapis.com",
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

resource "google_secret_manager_secret_iam_member" "api_key_accessor" {
  project    = var.project_id
  secret_id  = var.api_key_secret_id
  role       = "roles/secretmanager.secretAccessor"
  member     = "serviceAccount:${google_service_account.cloud_ce.email}"
  depends_on = [google_project_service.required]
}

resource "google_secret_manager_secret_iam_member" "confirmation_secret_accessor" {
  project    = var.project_id
  secret_id  = var.confirmation_secret_id
  role       = "roles/secretmanager.secretAccessor"
  member     = "serviceAccount:${google_service_account.cloud_ce.email}"
  depends_on = [google_project_service.required]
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
        name  = "CLOUD_CE_HOST"
        value = "0.0.0.0"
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
      env {
        name = "CLOUD_CE_CONFIRMATION_SECRET"
        value_source {
          secret_key_ref {
            secret  = var.confirmation_secret_id
            version = "latest"
          }
        }
      }
      env {
        name  = "CLOUD_CE_CATALOG_DIR"
        value = "/data/catalog"
      }
      env {
        name  = "CLOUD_CE_CATALOG_PUBLIC_KEY_HEX"
        value = var.catalog_public_key_hex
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

  depends_on = [
    google_project_service.required,
    google_secret_manager_secret_iam_member.api_key_accessor,
    google_secret_manager_secret_iam_member.confirmation_secret_accessor,
  ]
}

# Public Cloud Run ingress is OFF by default (require Cloud Run IAM invoker).
# Only created when var.allow_unauthenticated = true; /api/v1/* still requires
# Authorization: Bearer <CLOUD_CE_API_KEY>.
resource "google_cloud_run_v2_service_iam_member" "public_invoker" {
  count    = var.allow_unauthenticated ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.cloud_ce.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}
