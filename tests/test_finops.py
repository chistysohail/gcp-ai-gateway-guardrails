"""Unit tests for FinOps token estimation and cost calculation."""

import pytest

from ai_gateway.finops import calculate_cost_usd, estimate_tokens


def test_estimate_tokens_handles_empty_and_normal_text() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("   ") == 0
    assert estimate_tokens("Hi") == 1
    assert estimate_tokens("abcd" * 25) == 25


def test_calculate_cost_usd_gemini_2_0_flash() -> None:
    # gemini-2.0-flash: $0.10 / 1M input, $0.40 / 1M output
    cost = calculate_cost_usd("gemini-2.0-flash", input_tokens=1_000_000, output_tokens=500_000)
    assert cost == pytest.approx(0.30, rel=1e-6)


def test_calculate_cost_usd_gemini_2_5_pro() -> None:
    # gemini-2.5-pro: $1.25 / 1M input, $10.00 / 1M output
    cost = calculate_cost_usd("gemini-2.5-pro", input_tokens=100_000, output_tokens=10_000)
    assert cost == pytest.approx(0.225, rel=1e-6)


def test_calculate_cost_usd_unknown_model_uses_default_rate() -> None:
    cost = calculate_cost_usd("custom-enterprise-model", input_tokens=1_000, output_tokens=1_000)
    assert cost == pytest.approx(0.00075, rel=1e-6)


def test_calculate_cost_usd_rejects_negative_tokens() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        calculate_cost_usd("gemini-2.0-flash", input_tokens=-1, output_tokens=10)
