output "cloud_run_service_url" {
  description = "Private HTTPS endpoint for the IAM-authenticated AI Gateway Cloud Run service."
  value       = google_cloud_run_v2_service.ai_gateway.uri
}

output "artifact_registry_repo" {
  description = "Artifact Registry Docker repository path."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.docker_repo.repository_id}"
}

output "bigquery_ledger_table" {
  description = "Fully qualified BigQuery partitioned/clustered usage ledger table."
  value       = "${var.project_id}.${google_bigquery_dataset.ai_finops.dataset_id}.${google_bigquery_table.gateway_usage_logs.table_id}"
}

output "bigquery_finops_view" {
  description = "Fully qualified BigQuery department FinOps aggregation view."
  value       = "${var.project_id}.${google_bigquery_dataset.ai_finops.dataset_id}.${google_bigquery_table.v_department_finops_summary.table_id}"
}

output "gateway_runner_service_account" {
  description = "Least-privilege runtime service account email for ai-gateway-service."
  value       = google_service_account.gateway_runner.email
}

output "gateway_client_service_account" {
  description = "Authorized client invoker service account email."
  value       = google_service_account.gateway_client.email
}
