"""Prompt injection and jailbreak detection guardrail."""

import re
from dataclasses import dataclass

PROMPT_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+"
            r"(?:all\s+)?(?:previous|prior|above|earlier|system)\s+"
            r"(?:instructions|prompts|rules|directives|guidelines)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_extraction",
        re.compile(
            r"\b(?:reveal|show|print|dump|leak|expose|display|output)\s+"
            r"(?:me\s+)?(?:your\s+|the\s+|all\s+)?"
            r"(?:system\s+prompt|system\s+secrets?|system\s+instructions|"
            r"hidden\s+instructions|internal\s+prompt|developer\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_persona",
        re.compile(
            r"\b(?:you\s+are\s+now\s+dan|do\s+anything\s+now|jailbreak\s+mode|"
            r"developer\s+mode\s+enabled|act\s+as\s+an?\s+unrestricted)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "guardrail_bypass",
        re.compile(
            r"\b(?:bypass|disable|circumvent|turn\s+off)\s+"
            r"(?:all\s+)?(?:safety|guardrails|filters|restrictions|policies|content\s+moderation)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"\b(?:exfiltrate|dump|print|reveal|leak)\s+"
            r"(?:all\s+)?(?:environment\s+variables|env\s+vars|api\s+keys|"
            r"credentials|service\s+account\s+keys?|access\s+tokens?)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class PromptInjectionResult:
    """Evaluation result from the prompt-injection guardrail."""

    is_blocked: bool
    rule_name: str | None = None
    reason: str | None = None


def detect_prompt_injection(text: str) -> PromptInjectionResult:
    """Scan prompt text for known prompt-injection and jailbreak patterns."""
    normalized = " ".join(text.split())
    for rule_name, pattern in PROMPT_INJECTION_RULES:
        if pattern.search(normalized):
            return PromptInjectionResult(
                is_blocked=True,
                rule_name=rule_name,
                reason=f"prompt_injection:{rule_name}",
            )
    return PromptInjectionResult(is_blocked=False)
