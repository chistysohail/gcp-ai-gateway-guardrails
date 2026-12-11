"""Pydantic schemas for AI Gateway requests, responses, and FinOps audit records."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

GatewayStatus = Literal["ALLOWED", "REDACTED", "BLOCKED", "RATE_LIMITED"]


class GenerateRequest(BaseModel):
    """Incoming prompt payload for the AI Gateway."""

    prompt: str = Field(..., min_length=1, max_length=16000, description="User prompt text.")
    model: str | None = Field(
        default=None,
        max_length=64,
        description="Optional Vertex AI Gemini model override.",
    )
    max_output_tokens: int = Field(
        default=256,
        ge=16,
        le=2048,
        description="Maximum output tokens requested from the LLM.",
    )
    temperature: float = Field(
        default=0.2,
        ge=0.0,
        le=2.0,
        description="Sampling temperature for generation.",
    )


class GuardrailMetadata(BaseModel):
    """Metadata describing PII redaction and prompt-injection checks."""

    pii_redacted_count: int = Field(..., ge=0)
    pii_entity_types: dict[str, int] = Field(default_factory=dict)
    redaction_method: str
    prompt_injection_detected: bool = False
    block_reason: str | None = None


class FinOpsMetadata(BaseModel):
    """Token, cost, and latency metrics returned per request."""

    model_name: str
    llm_route: str
    input_tokens: int = Field(..., ge=0)
    output_tokens: int = Field(..., ge=0)
    estimated_tokens: int = Field(..., ge=0)
    estimated_cost_usd: float = Field(..., ge=0.0)
    latency_ms: float = Field(..., ge=0.0)
    audit_logged: bool


class GenerateResponse(BaseModel):
    """Successful AI Gateway response containing sanitized prompt, output, and telemetry."""

    request_id: str
    department_id: str
    status: GatewayStatus
    sanitized_prompt: str
    response_text: str
    guardrails: GuardrailMetadata
    finops: FinOpsMetadata


class GatewayErrorResponse(BaseModel):
    """Structured error payload for blocked or rate-limited gateway requests."""

    request_id: str
    department_id: str
    status: GatewayStatus
    detail: str
    block_reason: str | None = None
    pii_redacted_count: int = 0
    pii_entity_types: dict[str, int] = Field(default_factory=dict)
    audit_logged: bool = False


class GatewayAuditRecord(BaseModel):
    """Row schema written to BigQuery table ai_finops.gateway_usage_logs."""

    request_id: str
    request_timestamp: datetime
    department_id: str
    status: GatewayStatus
    pii_redacted_count: int
    pii_entity_types: str
    redaction_method: str
    block_reason: str | None = None
    model_name: str
    llm_route: str
    input_tokens: int
    output_tokens: int
    estimated_tokens: int
    estimated_cost_usd: float
    latency_ms: float

    def to_bigquery_row(self) -> dict[str, object]:
        """Serialize record into a JSON-compatible BigQuery streaming row."""
        return {
            "request_id": self.request_id,
            "request_timestamp": self.request_timestamp.isoformat(),
            "department_id": self.department_id,
            "status": self.status,
            "pii_redacted_count": self.pii_redacted_count,
            "pii_entity_types": self.pii_entity_types,
            "redaction_method": self.redaction_method,
            "block_reason": self.block_reason,
            "model_name": self.model_name,
            "llm_route": self.llm_route,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "estimated_tokens": self.estimated_tokens,
            "estimated_cost_usd": round(self.estimated_cost_usd, 8),
            "latency_ms": round(self.latency_ms, 2),
        }
