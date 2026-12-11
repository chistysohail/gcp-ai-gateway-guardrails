"""LLM router forwarding sanitized prompts to Vertex AI Gemini with deterministic fallback."""

import logging
import time
from dataclasses import dataclass
from typing import Any

from ai_gateway.finops import estimate_tokens

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LLMGenerationResult:
    """Response text, token counts, route metadata, and latency from LLM routing."""

    response_text: str
    model_name: str
    llm_route: str
    input_tokens: int
    output_tokens: int
    llm_latency_ms: float


class VertexAILLMRouter:
    """Routes sanitized prompts to Vertex AI Gemini with graceful deterministic fallback."""

    def __init__(
        self,
        project_id: str = "",
        region: str = "us-central1",
        default_model: str = "gemini-2.0-flash",
        vertex_ai_enabled: bool = True,
        genai_client: Any | None = None,
    ) -> None:
        self.project_id = project_id
        self.region = region
        self.default_model = default_model
        self.vertex_ai_enabled = vertex_ai_enabled
        self._genai_client = genai_client

    def _get_client(self) -> Any:
        if self._genai_client is None:
            from google import genai

            self._genai_client = genai.Client(
                vertexai=True,
                project=self.project_id,
                location=self.region,
            )
        return self._genai_client

    def generate(
        self,
        sanitized_prompt: str,
        model_override: str | None = None,
        max_output_tokens: int = 256,
        temperature: float = 0.2,
    ) -> LLMGenerationResult:
        """Generate an LLM completion for a sanitized prompt."""
        model_name = (model_override or self.default_model).strip()
        started = time.perf_counter()

        if self.vertex_ai_enabled and self.project_id:
            try:
                client = self._get_client()
                response = client.models.generate_content(
                    model=model_name,
                    contents=sanitized_prompt,
                    config={
                        "max_output_tokens": max_output_tokens,
                        "temperature": temperature,
                    },
                )
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                response_text = (getattr(response, "text", None) or "").strip()
                if not response_text:
                    raise RuntimeError("Empty completion returned by Vertex AI")

                usage = getattr(response, "usage_metadata", None)
                input_tokens = int(getattr(usage, "prompt_token_count", 0) or 0) or estimate_tokens(
                    sanitized_prompt
                )
                output_tokens = int(
                    getattr(usage, "candidates_token_count", 0) or 0
                ) or estimate_tokens(response_text)

                return LLMGenerationResult(
                    response_text=response_text,
                    model_name=model_name,
                    llm_route="vertex_ai",
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    llm_latency_ms=round(elapsed_ms, 2),
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Vertex AI generation failed (%s); using deterministic fallback.",
                    type(exc).__name__,
                )

        return self._deterministic_fallback(sanitized_prompt, model_name, started)

    def _deterministic_fallback(
        self,
        sanitized_prompt: str,
        model_name: str,
        started: float,
    ) -> LLMGenerationResult:
        """Produce a safe deterministic response when Vertex AI is unavailable."""
        preview = sanitized_prompt[:240]
        if len(sanitized_prompt) > 240:
            preview = f"{preview}..."
        response_text = (
            "[Deterministic Fallback Response] Sanitized prompt received and processed "
            f"safely without exposing PII: {preview}"
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return LLMGenerationResult(
            response_text=response_text,
            model_name=model_name,
            llm_route="deterministic_fallback",
            input_tokens=estimate_tokens(sanitized_prompt),
            output_tokens=estimate_tokens(response_text),
            llm_latency_ms=round(elapsed_ms, 2),
        )
