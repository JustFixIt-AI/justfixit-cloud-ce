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
  description = "Container image URI built from the repo root using packages/cloud-ce/Dockerfile."
}

variable "api_key_secret_id" {
  type        = string
  default     = "justfixit-cloud-ce-api-key"
  description = "Secret ID in your GCP project containing CLOUD_CE_API_KEY (never stored in Terraform state)."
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
