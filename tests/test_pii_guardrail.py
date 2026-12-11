"""Unit tests for Cloud DLP PII redaction and deterministic regex fallback."""

from types import SimpleNamespace

from ai_gateway.pii_guardrail import PIIGuardrail, redact_with_regex


def test_regex_redacts_all_supported_pii_types() -> None:
    raw_prompt = (
        "Please help jane.doe@example.com at 415-555-0192. "
        "Her SSN is 123-45-6789, card 4111-1111-1111-1111, "
        "and API key sk-proj-AbCdEf1234567890XyZ."
    )
    result = redact_with_regex(raw_prompt)

    assert result.redaction_method == "regex_fallback"
    assert result.redacted_count == 5
    assert result.entity_counts == {
        "API_KEY": 1,
        "EMAIL_ADDRESS": 1,
        "US_SOCIAL_SECURITY_NUMBER": 1,
        "CREDIT_CARD_NUMBER": 1,
        "PHONE_NUMBER": 1,
    }
    for secret in (
        "jane.doe@example.com",
        "415-555-0192",
        "123-45-6789",
        "4111-1111-1111-1111",
        "sk-proj-AbCdEf1234567890XyZ",
    ):
        assert secret not in result.sanitized_text
    assert "[EMAIL_ADDRESS]" in result.sanitized_text
    assert "[PHONE_NUMBER]" in result.sanitized_text
    assert "[US_SOCIAL_SECURITY_NUMBER]" in result.sanitized_text
    assert "[CREDIT_CARD_NUMBER]" in result.sanitized_text
    assert "[API_KEY]" in result.sanitized_text


def test_regex_leaves_clean_prompt_unchanged() -> None:
    prompt = "Summarize BigQuery partitioning best practices for FinOps dashboards."
    result = redact_with_regex(prompt)

    assert result.sanitized_text == prompt
    assert result.redacted_count == 0
    assert result.entity_counts == {}


def test_cloud_dlp_happy_path_returns_counts() -> None:
    class FakeDlpClient:
        def deidentify_content(self, request: dict) -> SimpleNamespace:
            assert request["parent"] == "projects/demo-project"
            return SimpleNamespace(
                item=SimpleNamespace(value="Contact [EMAIL_ADDRESS] for invoice support."),
                overview=SimpleNamespace(
                    transformation_summaries=[
                        SimpleNamespace(
                            info_type=SimpleNamespace(name="EMAIL_ADDRESS"),
                            results=[SimpleNamespace(count=1, code="SUCCESS")],
                        )
                    ]
                ),
            )

    guardrail = PIIGuardrail(
        project_id="demo-project",
        dlp_enabled=True,
        dlp_client=FakeDlpClient(),
    )
    result = guardrail.redact("Contact alice@corp.example for invoice support.")

    assert result.redaction_method == "cloud_dlp"
    assert result.redacted_count == 1
    assert result.entity_counts == {"EMAIL_ADDRESS": 1}
    assert result.sanitized_text == "Contact [EMAIL_ADDRESS] for invoice support."


def test_cloud_dlp_failure_falls_back_to_regex() -> None:
    class BrokenDlpClient:
        def deidentify_content(self, request: dict) -> None:
            raise RuntimeError("DLP quota unavailable")

    guardrail = PIIGuardrail(
        project_id="demo-project",
        dlp_enabled=True,
        dlp_client=BrokenDlpClient(),
    )
    result = guardrail.redact("Email bob@example.org or call (415) 555-0100.")

    assert result.redaction_method == "regex_fallback"
    assert result.redacted_count == 2
    assert "bob@example.org" not in result.sanitized_text
    assert "555-0100" not in result.sanitized_text


def test_cloud_dlp_plus_regex_defense_in_depth() -> None:
    class PartialDlpClient:
        def deidentify_content(self, request: dict) -> SimpleNamespace:
            return SimpleNamespace(
                item=SimpleNamespace(value="Email [EMAIL_ADDRESS], SSN 123-45-6789."),
                overview=SimpleNamespace(
                    transformation_summaries=[
                        SimpleNamespace(
                            info_type=SimpleNamespace(name="EMAIL_ADDRESS"),
                            results=[SimpleNamespace(count=1, code="SUCCESS")],
                        )
                    ]
                ),
            )

    guardrail = PIIGuardrail(
        project_id="demo-project",
        dlp_enabled=True,
        dlp_client=PartialDlpClient(),
    )
    result = guardrail.redact("Email user@example.com, SSN 123-45-6789.")

    assert result.redaction_method == "cloud_dlp+regex_defense"
    assert result.redacted_count == 2
    assert result.entity_counts == {"EMAIL_ADDRESS": 1, "US_SOCIAL_SECURITY_NUMBER": 1}
    assert "123-45-6789" not in result.sanitized_text
