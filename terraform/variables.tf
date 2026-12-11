variable "project_id" {
  description = "Target GCP project ID (never hardcode a real project ID in defaults)."
  type        = string
}

variable "region" {
  description = "GCP region for Artifact Registry, Cloud Run, and Vertex AI."
  type        = string
  default     = "us-central1"
}

variable "bigquery_location" {
  description = "BigQuery dataset location."
  type        = string
  default     = "US"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "dev"
}

variable "artifact_repo_id" {
  description = "Artifact Registry Docker repository ID."
  type        = string
  default     = "ai-gateway"
}

variable "gateway_image" {
  description = "Optional container image URI override for ai-gateway-service."
  type        = string
  default     = ""
}

variable "max_instance_count" {
  description = "Maximum Cloud Run container instances (capped at 2 for cost safety)."
  type        = number
  default     = 2

  validation {
    condition     = var.max_instance_count >= 1 && var.max_instance_count <= 2
    error_message = "max_instance_count must be between 1 and 2 to enforce portfolio cost guardrails."
  }
}

variable "vertex_ai_model" {
  description = "Default Vertex AI Gemini model routed by the gateway."
  type        = string
  default     = "gemini-2.0-flash"
}

variable "vertex_ai_enabled" {
  description = "Enable live Vertex AI Gemini calls (falls back deterministically if unavailable)."
  type        = bool
  default     = true
}

variable "dlp_enabled" {
  description = "Enable Google Cloud DLP inspection/redaction (falls back to regex if unavailable)."
  type        = bool
  default     = true
}

variable "rate_limit_max_requests" {
  description = "Maximum requests allowed per department within the sliding window."
  type        = number
  default     = 5
}

variable "rate_limit_window_seconds" {
  description = "Sliding window duration in seconds for per-department rate limiting."
  type        = number
  default     = 60
}

variable "additional_invoker_members" {
  description = "Optional list of IAM members (e.g. serviceAccount:...) granted roles/run.invoker on the private Cloud Run service."
  type        = list(string)
  default     = []
}
