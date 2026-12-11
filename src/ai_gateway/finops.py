"""FinOps token estimation and per-model cost calculation."""

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ModelPricing:
    """USD pricing per 1,000,000 tokens for input and output."""

    input_per_1m_usd: float
    output_per_1m_usd: float


# Reference Vertex AI Gemini pricing (USD per 1M tokens).
MODEL_PRICING_TABLE: dict[str, ModelPricing] = {
    "gemini-2.0-flash": ModelPricing(input_per_1m_usd=0.10, output_per_1m_usd=0.40),
    "gemini-2.0-flash-lite": ModelPricing(input_per_1m_usd=0.075, output_per_1m_usd=0.30),
    "gemini-2.5-flash": ModelPricing(input_per_1m_usd=0.15, output_per_1m_usd=0.60),
    "gemini-2.5-pro": ModelPricing(input_per_1m_usd=1.25, output_per_1m_usd=10.00),
}

DEFAULT_PRICING = ModelPricing(input_per_1m_usd=0.15, output_per_1m_usd=0.60)


def estimate_tokens(text: str) -> int:
    """Estimate LLM token count using the ~4 characters/token heuristic."""
    cleaned = text.strip()
    if not cleaned:
        return 0
    return max(1, math.ceil(len(cleaned) / 4))


def get_model_pricing(model_name: str) -> ModelPricing:
    """Return pricing rates for a model, falling back to default Gemini Flash rates."""
    normalized = model_name.strip().lower()
    if normalized in MODEL_PRICING_TABLE:
        return MODEL_PRICING_TABLE[normalized]
    for prefix, pricing in MODEL_PRICING_TABLE.items():
        if normalized.startswith(prefix):
            return pricing
    return DEFAULT_PRICING


def calculate_cost_usd(model_name: str, input_tokens: int, output_tokens: int) -> float:
    """Compute estimated USD cost for a given model and token counts."""
    if input_tokens < 0 or output_tokens < 0:
        raise ValueError("Token counts must be non-negative")
    pricing = get_model_pricing(model_name)
    input_cost = (input_tokens / 1_000_000) * pricing.input_per_1m_usd
    output_cost = (output_tokens / 1_000_000) * pricing.output_per_1m_usd
    return round(input_cost + output_cost, 8)
