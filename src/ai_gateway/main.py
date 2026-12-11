"""FastAPI Enterprise AI Gateway with PII redaction, prompt-injection defense, and FinOps."""

import json
import logging
import re
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

from ai_gateway.config import Settings, get_settings
from ai_gateway.finops import calculate_cost_usd, estimate_tokens
from ai_gateway.ledger import BigQueryAuditLedger
from ai_gateway.llm_router import VertexAILLMRouter
from ai_gateway.pii_guardrail import PIIGuardrail
from ai_gateway.prompt_injection import detect_prompt_injection
from ai_gateway.rate_limiter import SlidingWindowRateLimiter
from ai_gateway.schemas import (
    FinOpsMetadata,
    GatewayAuditRecord,
    GatewayErrorResponse,
    GatewayStatus,
    GenerateRequest,
    GenerateResponse,
    GuardrailMetadata,
)

DEPARTMENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$")

logger = logging.getLogger(__name__)


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def create_app(
    settings: Settings | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    pii_guardrail: PIIGuardrail | None = None,
    llm_router: VertexAILLMRouter | None = None,
    audit_ledger: BigQueryAuditLedger | None = None,
) -> FastAPI:
    """Construct and wire the Enterprise AI Gateway FastAPI application."""
    cfg = settings or get_settings()
    _configure_logging(cfg.log_level)

    limiter = rate_limiter or SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_max_requests,
        window_seconds=cfg.rate_limit_window_seconds,
    )
    guardrail = pii_guardrail or PIIGuardrail(
        project_id=cfg.gcp_project_id,
        dlp_enabled=cfg.dlp_enabled,
    )
    router = llm_router or VertexAILLMRouter(
        project_id=cfg.gcp_project_id,
        region=cfg.gcp_region,
        default_model=cfg.vertex_ai_model,
        vertex_ai_enabled=cfg.vertex_ai_enabled,
    )
    ledger = audit_ledger or BigQueryAuditLedger(
        project_id=cfg.gcp_project_id,
        dataset_id=cfg.bigquery_dataset,
        table_id=cfg.bigquery_table,
        enabled=cfg.bigquery_enabled,
    )

    application = FastAPI(
        title="GCP Enterprise AI Gateway & Guardrails",
        version="1.0.0",
        description=(
            "Private IAM-authenticated AI Gateway providing per-department rate limiting, "
            "Cloud DLP PII redaction, prompt-injection blocking, Vertex AI Gemini routing, "
            "and BigQuery FinOps chargeback auditing."
        ),
    )

    application.state.settings = cfg
    application.state.rate_limiter = limiter
    application.state.pii_guardrail = guardrail
    application.state.llm_router = router
    application.state.audit_ledger = ledger

    @application.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "ai-gateway-service",
            "rate_limit_max_requests": limiter.max_requests,
            "rate_limit_window_seconds": limiter.window_seconds,
            "dlp_enabled": guardrail.dlp_enabled,
            "vertex_ai_enabled": router.vertex_ai_enabled,
            "bigquery_enabled": ledger.enabled,
        }

    @application.post(
        "/v1/generate",
        response_model=GenerateResponse,
        responses={
            400: {"model": GatewayErrorResponse},
            429: {"model": GatewayErrorResponse},
        },
    )
    def generate(
        payload: GenerateRequest,
        x_department_id: str | None = Header(default=None, alias="X-Department-ID"),
    ) -> JSONResponse:
        request_id = str(uuid.uuid4())
        started = time.perf_counter()
        requested_model = (payload.model or cfg.vertex_ai_model).strip()

        # 1. Validate tenant/department header
        if not x_department_id or not DEPARTMENT_ID_PATTERN.match(x_department_id.strip()):
            error_body = GatewayErrorResponse(
                request_id=request_id,
                department_id="unknown",
                status="BLOCKED",
                detail=(
                    "Missing or invalid X-Department-ID header. "
                    "Provide an alphanumeric department identifier (2-64 chars)."
                ),
                block_reason="missing_or_invalid_department_id",
            )
            return JSONResponse(status_code=400, content=error_body.model_dump())

        department_id = x_department_id.strip().lower()

        # 2. Enforce per-department sliding-window rate limit
        decision = limiter.check_and_record(department_id)
        rate_headers = {
            "X-Request-ID": request_id,
            "X-RateLimit-Limit": str(decision.limit),
            "X-RateLimit-Remaining": str(decision.remaining),
        }

        if not decision.allowed:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            audit_logged = ledger.record(
                GatewayAuditRecord(
                    request_id=request_id,
                    request_timestamp=datetime.now(UTC),
                    department_id=department_id,
                    status="RATE_LIMITED",
                    pii_redacted_count=0,
                    pii_entity_types="{}",
                    redaction_method="none",
                    block_reason="rate_limit_exceeded",
                    model_name=requested_model,
                    llm_route="none",
                    input_tokens=0,
                    output_tokens=0,
                    estimated_tokens=0,
                    estimated_cost_usd=0.0,
                    latency_ms=latency_ms,
                )
            )
            logger.warning(
                "Gateway request rate-limited: request_id=%s department_id=%s audit_logged=%s",
                request_id,
                department_id,
                audit_logged,
            )
            error_body = GatewayErrorResponse(
                request_id=request_id,
                department_id=department_id,
                status="RATE_LIMITED",
                detail=(
                    f"Department '{department_id}' exceeded rate limit of "
                    f"{decision.limit} requests per {limiter.window_seconds}s."
                ),
                block_reason="rate_limit_exceeded",
                audit_logged=audit_logged,
            )
            rate_headers["Retry-After"] = str(decision.retry_after_seconds)
            return JSONResponse(
                status_code=429,
                content=error_body.model_dump(),
                headers=rate_headers,
            )

        # 3. PII Redaction Guardrail (runs BEFORE injection check or LLM call; zero raw PII logged)
        pii_result = guardrail.redact(payload.prompt)
        sanitized_prompt = pii_result.sanitized_text

        # 4. Prompt Injection Guardrail (inspects sanitized prompt)
        injection_result = detect_prompt_injection(sanitized_prompt)
        if injection_result.is_blocked:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            input_tokens = estimate_tokens(sanitized_prompt)
            audit_logged = ledger.record(
                GatewayAuditRecord(
                    request_id=request_id,
                    request_timestamp=datetime.now(UTC),
                    department_id=department_id,
                    status="BLOCKED",
                    pii_redacted_count=pii_result.redacted_count,
                    pii_entity_types=json.dumps(pii_result.entity_counts, sort_keys=True),
                    redaction_method=pii_result.redaction_method,
                    block_reason=injection_result.reason,
                    model_name=requested_model,
                    llm_route="none",
                    input_tokens=input_tokens,
                    output_tokens=0,
                    estimated_tokens=input_tokens,
                    estimated_cost_usd=0.0,
                    latency_ms=latency_ms,
                )
            )
            logger.warning(
                "Gateway request blocked by prompt-injection guardrail: "
                "request_id=%s department_id=%s rule=%s pii_redacted_count=%d audit_logged=%s",
                request_id,
                department_id,
                injection_result.rule_name,
                pii_result.redacted_count,
                audit_logged,
            )
            error_body = GatewayErrorResponse(
                request_id=request_id,
                department_id=department_id,
                status="BLOCKED",
                detail=(
                    "Request blocked by prompt-injection security guardrail "
                    f"(rule: {injection_result.rule_name})."
                ),
                block_reason=injection_result.reason,
                pii_redacted_count=pii_result.redacted_count,
                pii_entity_types=pii_result.entity_counts,
                audit_logged=audit_logged,
            )
            return JSONResponse(
                status_code=400,
                content=error_body.model_dump(),
                headers=rate_headers,
            )

        # 5. Forward sanitized prompt to Vertex AI Gemini (with deterministic fallback)
        llm_result = router.generate(
            sanitized_prompt=sanitized_prompt,
            model_override=requested_model,
            max_output_tokens=payload.max_output_tokens,
            temperature=payload.temperature,
        )

        # 6. Compute FinOps telemetry and persist audit row to BigQuery
        total_tokens = llm_result.input_tokens + llm_result.output_tokens
        estimated_cost_usd = calculate_cost_usd(
            model_name=llm_result.model_name,
            input_tokens=llm_result.input_tokens,
            output_tokens=llm_result.output_tokens,
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        status: GatewayStatus = "REDACTED" if pii_result.redacted_count > 0 else "ALLOWED"

        audit_logged = ledger.record(
            GatewayAuditRecord(
                request_id=request_id,
                request_timestamp=datetime.now(UTC),
                department_id=department_id,
                status=status,
                pii_redacted_count=pii_result.redacted_count,
                pii_entity_types=json.dumps(pii_result.entity_counts, sort_keys=True),
                redaction_method=pii_result.redaction_method,
                block_reason=None,
                model_name=llm_result.model_name,
                llm_route=llm_result.llm_route,
                input_tokens=llm_result.input_tokens,
                output_tokens=llm_result.output_tokens,
                estimated_tokens=total_tokens,
                estimated_cost_usd=estimated_cost_usd,
                latency_ms=latency_ms,
            )
        )

        logger.info(
            "Gateway request completed: request_id=%s department_id=%s status=%s "
            "pii_redacted_count=%d tokens=%d cost_usd=%.8f llm_route=%s latency_ms=%.2f "
            "audit_logged=%s",
            request_id,
            department_id,
            status,
            pii_result.redacted_count,
            total_tokens,
            estimated_cost_usd,
            llm_result.llm_route,
            latency_ms,
            audit_logged,
        )

        response_body = GenerateResponse(
            request_id=request_id,
            department_id=department_id,
            status=status,
            sanitized_prompt=sanitized_prompt,
            response_text=llm_result.response_text,
            guardrails=GuardrailMetadata(
                pii_redacted_count=pii_result.redacted_count,
                pii_entity_types=pii_result.entity_counts,
                redaction_method=pii_result.redaction_method,
                prompt_injection_detected=False,
                block_reason=None,
            ),
            finops=FinOpsMetadata(
                model_name=llm_result.model_name,
                llm_route=llm_result.llm_route,
                input_tokens=llm_result.input_tokens,
                output_tokens=llm_result.output_tokens,
                estimated_tokens=total_tokens,
                estimated_cost_usd=estimated_cost_usd,
                latency_ms=latency_ms,
                audit_logged=audit_logged,
            ),
        )
        return JSONResponse(
            status_code=200,
            content=response_body.model_dump(),
            headers=rate_headers,
        )

    return application


app = create_app()
