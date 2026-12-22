variable "project_id" {
  type        = string
  description = "Your Google Cloud project ID (never shared with JustFixIt Cloud)."
}

variable "region" {
  type        = string
  default     = "us-central1"
  description = "Google Cloud region for Cloud Run and the static catalog bucket."
}

variable "service_name" {
  type        = string
  default     = "justfixit-cloud-ce"
  description = "Cloud Run service name."
}

variable "container_image" {
  type        = string
  description = "Container image URI built from the repo root using packages/cloud-ce/Dockerfile, after building your signed catalog into packages/cloud-ce/catalog/ (the image is the only way a catalog reaches the server)."
}

variable "api_key_secret_id" {
  type        = string
  default     = "cloud-ce-api-key"
  description = "Secret ID in your GCP project containing CLOUD_CE_API_KEY (>= 16 chars, high entropy; never stored in Terraform state)."
}

variable "confirmation_secret_id" {
  type        = string
  default     = "cloud-ce-confirmation-secret"
  description = "Secret ID in your GCP project containing CLOUD_CE_CONFIRMATION_SECRET (>= 32 bytes, high entropy; never stored in Terraform state)."
}

variable "catalog_public_key_hex" {
  type        = string
  description = "Required 64-character hex Ed25519 public key that verifies the signed catalog baked into var.container_image (CLOUD_CE_CATALOG_PUBLIC_KEY_HEX). The server refuses to start without a matching catalog.json.sig."

  validation {
    condition     = can(regex("^[0-9a-fA-F]{64}$", var.catalog_public_key_hex))
    error_message = "catalog_public_key_hex must be a 64-character hex Ed25519 public key."
  }
}

variable "allow_unauthenticated" {
  type        = bool
  default     = false
  description = "Explicit opt-in to allow unauthenticated Cloud Run ingress (allUsers roles/run.invoker). Defaults to false (IAM-authenticated). Note: Cloud CE still enforces CLOUD_CE_API_KEY Bearer auth on /api/v1/*."
}

variable "max_instances" {
  type        = number
  default     = 1
  description = "Maximum Cloud Run instances (default 1 keeps in-memory confirmation tokens consistent and caps spend)."
}

variable "ollama_base_url" {
  type        = string
  default     = ""
  description = "Optional BYO Ollama or OpenAI-compatible endpoint URL."
}
