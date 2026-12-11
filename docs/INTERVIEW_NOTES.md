# Architecture & Interview Notes: Enterprise AI Gateway, PII Guardrails & FinOps

This document captures the key engineering trade-offs, security decisions, failure modes, and FinOps governance design choices behind `gcp-ai-gateway-guardrails`.

---

## 1. Architecture Trade-Offs

### A. Cloud DLP + Defense-in-Depth Regex Fallback
- **Why Cloud DLP first?** Google Cloud DLP (Sensitive Data Protection API) uses context-aware ML detectors, checksums, and built-in infoType libraries (`EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD_NUMBER`, `US_SOCIAL_SECURITY_NUMBER`) plus custom regex infoTypes (`API_KEY`), dramatically lowering false positives compared to naive regular expressions alone.
- **Why keep a deterministic regex fallback and defense-in-depth sweep?**
  1. **Availability / Resilience**: If the DLP API hits transient quota limits, network timeouts, or is disabled in local/CI environments, the gateway degrades safely to compiled regexes instead of failing open (which would leak PII) or failing completely closed for internal testing.
  2. **Synthetic / Edge-Case Coverage**: Cloud DLP's probabilistic likelihood filters can occasionally skip synthetic test numbers (such as `123-45-6789` or `555-` exchange numbers). Running a lightweight deterministic sweep over the already-deidentified text guarantees zero leakage without double-matching `[ENTITY_TYPE]` tokens.
- **Production Upgrade Path**: For strict regulated workloads (HIPAA/PCI), configure a **fail-closed** flag (`DLP_FAIL_CLOSED=true`) that returns `HTTP 503` if Cloud DLP is unreachable, and use Cloud DLP Inspection Templates managed via Terraform.

### B. In-Memory Sliding-Window Rate Limiter vs. Distributed Store
- **Current Design**: `SlidingWindowRateLimiter` uses a thread-safe `collections.deque` per `department_id` with monotonic timestamps. Because Cloud Run `max_instance_count` is capped at `2` (and `min_instance_count = 0`), a single container handles low-to-moderate bursts deterministically with sub-millisecond overhead and **$0 fixed infrastructure cost**.
- **Trade-Off**: In a high-scale multi-instance deployment (e.g., 20+ Cloud Run instances across regions), in-memory windows are per-container, so an attacker or noisy tenant could multiply their effective burst quota by the number of warm instances.
- **Production Upgrade Path**: Back the sliding window with **Memorystore for Redis** (atomic Lua script using `ZREMRANGEBYSCORE` + `ZCARD` + `ZADD`) or enforce coarse quotas at **Cloud Armor / Apigee** at the edge while keeping per-token budgets inside the gateway.

### C. BigQuery Streaming Insert (`insert_rows_json`) vs. Storage Write API / Pub/Sub
- **Current Design**: The gateway writes one row per request to `ai_finops.gateway_usage_logs` using `insert_rows_json` with `row_ids=[request_id]` for best-effort streaming deduplication.
- **Why this fits**: Sub-100ms latency, immediate SQL visibility in `v_department_finops_summary` for real-time FinOps dashboards, and zero extra broker infrastructure.
- **Partitioning & Clustering**: Daily partitioning on `request_timestamp` limits scan bytes for time-bounded billing reports, while clustering on `(department_id, status)` accelerates department chargeback and security-incident queries.
- **Production Upgrade Path**: At high QPS (>1,000 req/s), decouple audit telemetry asynchronously through **Cloud Pub/Sub -> BigQuery Subscription** (or the **BigQuery Storage Write API**) so BigQuery latency never sits on the synchronous HTTP response path.

### D. Vertex AI Routing + Graceful Deterministic Fallback
- **Current Design**: Uses the unified `google-genai` SDK (`genai.Client(vertexai=True, project=..., location=...)`) to call Vertex AI Gemini models, extracting authoritative `usage_metadata` token counts when available. If the model endpoint is unavailable (e.g., 404/429/quota exhaustion), it falls back cleanly to a deterministic responder while flagging `llm_route = "deterministic_fallback"` in both the HTTP response and BigQuery audit row.
- **Production Upgrade Path**: Implement multi-model routing (e.g., `gemini-2.5-flash` primary -> `gemini-2.0-flash` fallback -> secondary region failover) with circuit breaking and per-department model allowlists.

---

## 2. Security, Privacy & IAM Design

### A. Private Zero-Trust Cloud Run Perimeter
- `ai-gateway-service` has **zero** `allUsers` or `allAuthenticatedUsers` IAM bindings.
- Only explicitly provisioned service accounts (`ai-gateway-client` and approved caller principals passed via `var.additional_invoker_members`) hold `roles/run.invoker`.
- Unauthenticated requests are rejected by Google's Cloud Run IAM layer with `HTTP 403 Forbidden` before container code ever executes.

### B. Least-Privilege Runtime Service Account (`ai-gateway-runner`)
| IAM Binding | Scope | Purpose |
| --- | --- | --- |
| `roles/dlp.user` | Project | Invoke Cloud DLP `deidentifyContent` for PII masking |
| `roles/aiplatform.user` | Project | Invoke Vertex AI Gemini generation endpoints |
| `roles/bigquery.dataEditor` | Dataset (`ai_finops` only) | Insert usage rows exclusively into `ai_finops` |
| `roles/bigquery.jobUser` | Project | Run BigQuery jobs if needed |
| `roles/logging.logWriter` | Project | Emit structured non-PII application telemetry |

### C. Zero-PII Logging & Execution Order
- **Pipeline Ordering Matters**: PII redaction runs **before** prompt-injection inspection, LLM routing, and audit logging. Even if a malicious prompt contains an SSN or API key, raw PII never appears in Python logs, Cloud Logging, HTTP error payloads, or BigQuery rows.
- Only aggregate counts (`pii_redacted_count`) and entity type maps (`{"EMAIL_ADDRESS": 1, "API_KEY": 1}`) are persisted.

### D. Secret Manager Pattern (Enterprise Extension)
- For GCP-native APIs (Cloud DLP, Vertex AI, BigQuery), this architecture uses **Workload Identity / Attached Service Accounts**—eliminating static JSON service account keys completely.
- If extending the gateway to route to external third-party LLM providers (OpenAI, Anthropic), store provider API keys in **Google Cloud Secret Manager**, grant `ai-gateway-runner` `roles/secretmanager.secretAccessor` on those specific secrets only, and mount them as Cloud Run secret environment variables (`value_source.secret_key_ref`).

### E. Prompt Injection Defense-in-Depth
- Pattern-based detection catches common jailbreaks (`ignore previous instructions`, `reveal system prompt`, `DAN`, guardrail bypasses, env-var exfiltration) in <1ms at zero LLM cost.
- **Limitation**: Regex rules alone cannot catch obfuscated, base64-encoded, or multi-turn semantic prompt injections.
- **Production Upgrade Path**: Pair fast deterministic pre-filters with **Google Cloud Model Armor** (managed prompt-injection & jailbreak classifier), strict system-instruction separation, and output schema validation.

---

## 3. Failure Handling & FinOps Governance

| Failure Scenario | Gateway Behavior | Audit Status Logged |
| --- | --- | --- |
| Unauthenticated caller | Rejected at Cloud Run IAM edge (`HTTP 403`) | Cloud Audit Logs |
| Missing/invalid `X-Department-ID` | Rejected immediately (`HTTP 400`) | None (invalid tenant) |
| Department burst exceeds limit | Short-circuited before DLP & LLM (`HTTP 429` + `Retry-After`) | `RATE_LIMITED` (`$0.00`) |
| Prompt injection detected | Halted after PII redaction, before LLM (`HTTP 400`) | `BLOCKED` (`$0.00`) |
| Cloud DLP API error/timeout | Automatically switches to deterministic regex fallback | `REDACTED` / `ALLOWED` (`redaction_method=regex_fallback`) |
| Vertex AI endpoint 404/429/5xx | Graceful deterministic fallback (`llm_route=deterministic_fallback`) | `REDACTED` / `ALLOWED` |
| BigQuery streaming insert error | Logs structured warning (no PII), sets `audit_logged=false`, preserves API SLA | Cloud Logging alert metric |

### FinOps Chargeback & Showback
- Every department (`X-Department-ID`) is attributed exact token counts (`input_tokens`, `output_tokens`, `estimated_tokens`) and USD spend (`estimated_cost_usd`) in `ai_finops.gateway_usage_logs`.
- Finance and Platform Engineering teams can query `ai_finops.v_department_finops_summary` directly from Looker Studio or BigQuery to monitor:
  - Spend per department and cost anomalies
  - High-PII departments requiring developer training or upstream masking
  - Security block spikes (`blocked_requests` + `rate_limited_requests`) indicating abuse or runaway scripts.

---

## 4. Cost Safety Guardrails

- Cloud Run scales to zero (`min_instance_count = 0`) and is strictly bounded (`max_instance_count = 2`, enforced by a Terraform variable validation rule).
- No always-on NAT Gateways, Cloud SQL instances, Memorystore clusters, or GKE nodes are provisioned.
- Artifact Registry enforces a cleanup policy retaining only the 3 most recent container digests.
- BigQuery dataset sets `delete_contents_on_destroy = true` and tables set `deletion_protection = false` so `terraform destroy` cleanly removes all resources with zero orphaned billing.
