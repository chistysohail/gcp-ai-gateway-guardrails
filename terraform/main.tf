locals {
  gateway_image = (
    var.gateway_image != ""
    ? var.gateway_image
    : "${var.region}-docker.pkg.dev/${var.project_id}/${var.artifact_repo_id}/ai-gateway-service:latest"
  )

  common_labels = {
    project     = "gcp-ai-gateway-guardrails"
    domain      = "ai-governance-finops"
    environment = var.environment
    managed_by  = "terraform"
  }
}

# ------------------------------------------------------------------------------
# Artifact Registry (Container Images)
# ------------------------------------------------------------------------------
resource "google_artifact_registry_repository" "docker_repo" {
  location      = var.region
  repository_id = var.artifact_repo_id
  description   = "Container images for the Enterprise AI Gateway & Guardrails service."
  format        = "DOCKER"
  labels        = local.common_labels

  cleanup_policies {
    id     = "keep-recent-versions"
    action = "KEEP"

    most_recent_versions {
      keep_count = 3
    }
  }
}

# ------------------------------------------------------------------------------
# BigQuery FinOps & Security Audit Ledger
# ------------------------------------------------------------------------------
resource "google_bigquery_dataset" "ai_finops" {
  dataset_id                 = "ai_finops"
  friendly_name              = "AI Gateway FinOps & Security Audit"
  description                = "Partitioned gateway usage ledger and department-level FinOps/security views."
  location                   = var.bigquery_location
  delete_contents_on_destroy = true
  labels                     = local.common_labels
}

resource "google_bigquery_table" "gateway_usage_logs" {
  dataset_id          = google_bigquery_dataset.ai_finops.dataset_id
  table_id            = "gateway_usage_logs"
  description         = "Audit and FinOps ledger for every AI Gateway request (zero raw PII stored)."
  deletion_protection = false
  labels              = local.common_labels

  time_partitioning {
    type  = "DAY"
    field = "request_timestamp"
  }

  clustering = ["department_id", "status"]

  schema = jsonencode([
    {
      name        = "request_id"
      type        = "STRING"
      mode        = "REQUIRED"
      description = "Unique UUID generated for each gateway request."
    },
    {
      name        = "request_timestamp"
      type        = "TIMESTAMP"
      mode        = "REQUIRED"
      description = "UTC timestamp when the request was audited (partition column)."
    },
    {
      name        = "department_id"
      type        = "STRING"
      mode        = "REQUIRED"
      description = "Tenant/department identifier extracted from X-Department-ID header."
    },
    {
      name        = "status"
      type        = "STRING"
      mode        = "REQUIRED"
      description = "Gateway decision: ALLOWED, REDACTED, BLOCKED, or RATE_LIMITED."
    },
    {
      name        = "pii_redacted_count"
      type        = "INT64"
      mode        = "REQUIRED"
      description = "Total number of sensitive PII entities redacted before LLM routing."
    },
    {
      name        = "pii_entity_types"
      type        = "STRING"
      mode        = "NULLABLE"
      description = "JSON map of redacted entity types and counts (no raw PII values)."
    },
    {
      name        = "redaction_method"
      type        = "STRING"
      mode        = "NULLABLE"
      description = "Redaction engine used: cloud_dlp, cloud_dlp+regex_defense, regex_fallback, or none."
    },
    {
      name        = "block_reason"
      type        = "STRING"
      mode        = "NULLABLE"
      description = "Security or rate-limit rule identifier when a request is denied."
    },
    {
      name        = "model_name"
      type        = "STRING"
      mode        = "NULLABLE"
      description = "Target Vertex AI Gemini model name."
    },
    {
      name        = "llm_route"
      type        = "STRING"
      mode        = "NULLABLE"
      description = "Execution path: vertex_ai, deterministic_fallback, or none."
    },
    {
      name        = "input_tokens"
      type        = "INT64"
      mode        = "REQUIRED"
      description = "Input token count (provider usage metadata or deterministic estimate)."
    },
    {
      name        = "output_tokens"
      type        = "INT64"
      mode        = "REQUIRED"
      description = "Output token count (0 for blocked or rate-limited requests)."
    },
    {
      name        = "estimated_tokens"
      type        = "INT64"
      mode        = "REQUIRED"
      description = "Total estimated tokens (input_tokens + output_tokens)."
    },
    {
      name        = "estimated_cost_usd"
      type        = "FLOAT64"
      mode        = "REQUIRED"
      description = "Estimated LLM spend in USD based on model token pricing."
    },
    {
      name        = "latency_ms"
      type        = "FLOAT64"
      mode        = "REQUIRED"
      description = "End-to-end gateway processing latency in milliseconds."
    }
  ])
}

resource "google_bigquery_table" "v_department_finops_summary" {
  dataset_id          = google_bigquery_dataset.ai_finops.dataset_id
  table_id            = "v_department_finops_summary"
  description         = "Department-level FinOps spend, token volume, PII redactions, and security blocks."
  deletion_protection = false
  labels              = local.common_labels

  view {
    query          = <<-SQL
      SELECT
        department_id,
        COUNT(*) AS total_requests,
        COUNTIF(status = 'ALLOWED') AS allowed_requests,
        COUNTIF(status = 'REDACTED') AS redacted_requests,
        COUNTIF(status = 'BLOCKED') AS blocked_requests,
        COUNTIF(status = 'RATE_LIMITED') AS rate_limited_requests,
        COUNTIF(status IN ('BLOCKED', 'RATE_LIMITED')) AS total_security_blocks,
        SUM(pii_redacted_count) AS total_pii_entities_redacted,
        SUM(input_tokens) AS total_input_tokens,
        SUM(output_tokens) AS total_output_tokens,
        SUM(estimated_tokens) AS total_estimated_tokens,
        ROUND(SUM(estimated_cost_usd), 6) AS total_estimated_cost_usd,
        ROUND(AVG(latency_ms), 2) AS avg_latency_ms,
        MAX(request_timestamp) AS last_request_at
      FROM `${var.project_id}.${google_bigquery_dataset.ai_finops.dataset_id}.${google_bigquery_table.gateway_usage_logs.table_id}`
      GROUP BY department_id
      ORDER BY total_estimated_cost_usd DESC, total_requests DESC
    SQL
    use_legacy_sql = false
  }

  depends_on = [google_bigquery_table.gateway_usage_logs]
}

# ------------------------------------------------------------------------------
# Least-Privilege Service Accounts & IAM Bindings
# ------------------------------------------------------------------------------
resource "google_service_account" "gateway_runner" {
  account_id   = "ai-gateway-runner"
  display_name = "AI Gateway Cloud Run Runtime Service Account"
  description  = "Least-privilege runtime identity for ai-gateway-service (DLP, Vertex AI, BigQuery ai_finops)."
}

resource "google_service_account" "gateway_client" {
  account_id   = "ai-gateway-client"
  display_name = "AI Gateway Authorized Client Invoker"
  description  = "Dedicated client identity permitted to invoke the private Cloud Run AI Gateway."
}

# Runtime SA: Cloud DLP inspection/de-identification
resource "google_project_iam_member" "runner_dlp_user" {
  project = var.project_id
  role    = "roles/dlp.user"
  member  = "serviceAccount:${google_service_account.gateway_runner.email}"
}

# Runtime SA: Vertex AI Gemini invocation
resource "google_project_iam_member" "runner_vertex_user" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.gateway_runner.email}"
}

# Runtime SA: BigQuery dataEditor scoped strictly to ai_finops dataset
resource "google_bigquery_dataset_iam_member" "runner_bq_editor" {
  dataset_id = google_bigquery_dataset.ai_finops.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = "serviceAccount:${google_service_account.gateway_runner.email}"
}

# Runtime SA: BigQuery jobUser for query/load operations if needed
resource "google_project_iam_member" "runner_bq_job_user" {
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = "serviceAccount:${google_service_account.gateway_runner.email}"
}

# Runtime SA: Cloud Logging writer
resource "google_project_iam_member" "runner_log_writer" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.gateway_runner.email}"
}

# ------------------------------------------------------------------------------
# Private IAM-Authenticated Cloud Run AI Gateway (max_instance_count = 2)
# ------------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "ai_gateway" {
  name                = "ai-gateway-service"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false
  labels              = local.common_labels

  template {
    service_account = google_service_account.gateway_runner.email

    scaling {
      min_instance_count = 0
      max_instance_count = var.max_instance_count
    }

    containers {
      image = local.gateway_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle = true
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }

      env {
        name  = "GCP_REGION"
        value = var.region
      }

      env {
        name  = "BIGQUERY_DATASET"
        value = google_bigquery_dataset.ai_finops.dataset_id
      }

      env {
        name  = "BIGQUERY_TABLE"
        value = google_bigquery_table.gateway_usage_logs.table_id
      }

      env {
        name  = "BIGQUERY_ENABLED"
        value = "true"
      }

      env {
        name  = "DLP_ENABLED"
        value = tostring(var.dlp_enabled)
      }

      env {
        name  = "VERTEX_AI_ENABLED"
        value = tostring(var.vertex_ai_enabled)
      }

      env {
        name  = "VERTEX_AI_MODEL"
        value = var.vertex_ai_model
      }

      env {
        name  = "RATE_LIMIT_MAX_REQUESTS"
        value = tostring(var.rate_limit_max_requests)
      }

      env {
        name  = "RATE_LIMIT_WINDOW_SECONDS"
        value = tostring(var.rate_limit_window_seconds)
      }

      startup_probe {
        http_get {
          path = "/healthz"
        }
        initial_delay_seconds = 2
        timeout_seconds       = 5
        period_seconds        = 10
        failure_threshold     = 3
      }
    }
  }

  depends_on = [
    google_artifact_registry_repository.docker_repo,
    google_bigquery_table.gateway_usage_logs,
    google_project_iam_member.runner_dlp_user,
    google_project_iam_member.runner_vertex_user,
    google_bigquery_dataset_iam_member.runner_bq_editor,
    google_project_iam_member.runner_bq_job_user,
    google_project_iam_member.runner_log_writer,
  ]
}

# Private Cloud Run IAM: grant roles/run.invoker ONLY to explicit service accounts (NEVER allUsers)
resource "google_cloud_run_v2_service_iam_member" "client_invoker" {
  location = google_cloud_run_v2_service.ai_gateway.location
  name     = google_cloud_run_v2_service.ai_gateway.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.gateway_client.email}"
}

resource "google_cloud_run_v2_service_iam_member" "additional_invokers" {
  for_each = toset(var.additional_invoker_members)

  location = google_cloud_run_v2_service.ai_gateway.location
  name     = google_cloud_run_v2_service.ai_gateway.name
  role     = "roles/run.invoker"
  member   = each.value
}
