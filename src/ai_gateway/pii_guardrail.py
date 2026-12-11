"""PII inspection and redaction guardrail using Google Cloud DLP with regex fallback."""

import logging
import re
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

# Built-in Cloud DLP infoTypes inspected on every incoming prompt.
DLP_INFO_TYPES = (
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD_NUMBER",
    "US_SOCIAL_SECURITY_NUMBER",
)

# Custom regex for API keys / bearer secrets shared across Cloud DLP and regex fallback.
API_KEY_REGEX = (
    r"\b(?:"
    r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|(?:api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}['\"]?"
    r")\b"
)

# Ordered deterministic regexes to avoid overlap (API keys & emails first, then SSN/CC/phone).
REGEX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("API_KEY", re.compile(API_KEY_REGEX, re.IGNORECASE)),
    (
        "EMAIL_ADDRESS",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "US_SOCIAL_SECURITY_NUMBER",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    (
        "CREDIT_CARD_NUMBER",
        re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    ),
    (
        "PHONE_NUMBER",
        re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"),
    ),
)


@dataclass(frozen=True)
class PIIRedactionResult:
    """Outcome of scanning and redacting a prompt for PII."""

    sanitized_text: str
    redacted_count: int
    entity_counts: dict[str, int] = field(default_factory=dict)
    redaction_method: str = "none"


def _looks_like_credit_card(candidate: str) -> bool:
    """Validate candidate credit card digit length (13-19) and basic Luhn or known test prefixes."""
    digits = re.sub(r"\D", "", candidate)
    if not (13 <= len(digits) <= 19):
        return False

    # Known sandbox / synthetic test card prefixes (Visa/MC/Amex test ranges)
    if digits.startswith(("411111111111", "424242424242", "555555555555", "37828224631")):
        return True

    # Standard Luhn checksum validation to minimize false positives on numeric IDs
    total = 0
    reverse_digits = digits[::-1]
    for index, ch in enumerate(reverse_digits):
        num = int(ch)
        if index % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def redact_with_regex(text: str) -> PIIRedactionResult:
    """Deterministically redact sensitive PII patterns using compiled regexes."""
    sanitized = text
    entity_counts: dict[str, int] = {}

    for entity_type, pattern in REGEX_PATTERNS:
        if entity_type == "CREDIT_CARD_NUMBER":
            count = 0

            def _replace_cc(match: re.Match[str]) -> str:
                nonlocal count
                if _looks_like_credit_card(match.group(0)):
                    count += 1
                    return "[CREDIT_CARD_NUMBER]"
                return match.group(0)

            sanitized = pattern.sub(_replace_cc, sanitized)
            if count > 0:
                entity_counts[entity_type] = entity_counts.get(entity_type, 0) + count
        else:
            sanitized, count = pattern.subn(f"[{entity_type}]", sanitized)
            if count > 0:
                entity_counts[entity_type] = entity_counts.get(entity_type, 0) + count

    total_redacted = sum(entity_counts.values())
    return PIIRedactionResult(
        sanitized_text=sanitized,
        redacted_count=total_redacted,
        entity_counts=entity_counts,
        redaction_method="regex_fallback",
    )


class PIIGuardrail:
    """PII redaction engine backed by Google Cloud DLP with deterministic regex fallback."""

    def __init__(
        self,
        project_id: str = "",
        dlp_enabled: bool = True,
        dlp_client: Any | None = None,
    ) -> None:
        self.project_id = project_id
        self.dlp_enabled = dlp_enabled
        self._dlp_client = dlp_client

    def _get_dlp_client(self) -> Any:
        if self._dlp_client is None:
            from google.cloud import dlp_v2

            self._dlp_client = dlp_v2.DlpServiceClient()
        return self._dlp_client

    def redact(self, text: str) -> PIIRedactionResult:
        """Inspect and redact PII from text without ever logging raw input or matched values."""
        if not text:
            return PIIRedactionResult(
                sanitized_text="",
                redacted_count=0,
                entity_counts={},
                redaction_method="none",
            )

        if self.dlp_enabled and self.project_id:
            try:
                dlp_result = self._redact_with_cloud_dlp(text)
                # Defense-in-depth regex sweep catches synthetic test patterns (e.g. 555 phones)
                # without re-matching already-redacted [ENTITY_TYPE] placeholders.
                sweep_result = redact_with_regex(dlp_result.sanitized_text)
                if sweep_result.redacted_count > 0:
                    merged_counts = dict(dlp_result.entity_counts)
                    for key, value in sweep_result.entity_counts.items():
                        merged_counts[key] = merged_counts.get(key, 0) + value
                    return PIIRedactionResult(
                        sanitized_text=sweep_result.sanitized_text,
                        redacted_count=sum(merged_counts.values()),
                        entity_counts=merged_counts,
                        redaction_method="cloud_dlp+regex_defense",
                    )
                return dlp_result
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Cloud DLP unavailable (%s); falling back to deterministic regex guardrail.",
                    type(exc).__name__,
                )

        return redact_with_regex(text)

    def _redact_with_cloud_dlp(self, text: str) -> PIIRedactionResult:
        """Invoke Google Cloud DLP deidentify_content API."""
        client = self._get_dlp_client()
        parent = f"projects/{self.project_id}"

        inspect_config = {
            "info_types": [{"name": name} for name in DLP_INFO_TYPES],
            "custom_info_types": [
                {
                    "info_type": {"name": "API_KEY"},
                    "regex": {"pattern": API_KEY_REGEX},
                    "likelihood": "VERY_LIKELY",
                }
            ],
            "min_likelihood": "POSSIBLE",
        }
        deidentify_config = {
            "info_type_transformations": {
                "transformations": [
                    {
                        "primitive_transformation": {
                            "replace_with_info_type_config": {},
                        }
                    }
                ]
            }
        }

        response = client.deidentify_content(
            request={
                "parent": parent,
                "inspect_config": inspect_config,
                "deidentify_config": deidentify_config,
                "item": {"value": text},
            }
        )

        sanitized_text = response.item.value
        entity_counts: dict[str, int] = {}

        overview = getattr(response, "overview", None)
        summaries = getattr(overview, "transformation_summaries", []) if overview else []
        for summary in summaries:
            info_type_obj = getattr(summary, "info_type", None)
            info_type_name = getattr(info_type_obj, "name", None) or "PII_ENTITY"
            results = getattr(summary, "results", [])
            transformed_count = sum(
                int(getattr(item, "count", 0))
                for item in results
                if str(getattr(item, "code", "SUCCESS")).endswith("SUCCESS")
                or getattr(item, "code", 1) == 1
            )
            if transformed_count > 0:
                entity_counts[info_type_name] = (
                    entity_counts.get(info_type_name, 0) + transformed_count
                )

        total_redacted = sum(entity_counts.values())
        logger.info(
            "Cloud DLP redaction complete: redacted_count=%d entity_types=%s",
            total_redacted,
            sorted(entity_counts.keys()),
        )
        return PIIRedactionResult(
            sanitized_text=sanitized_text,
            redacted_count=total_redacted,
            entity_counts=entity_counts,
            redaction_method="cloud_dlp",
        )
