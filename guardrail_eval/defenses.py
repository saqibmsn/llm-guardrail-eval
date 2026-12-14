"""Layered runtime defenses that wrap any ChatModel.

InjectionFilter screens input before it reaches the model; the output
guards screen what comes back. DefendedModel chains them so their combined
effect can be measured with the same probe suite.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .detectors import canary_leaked, tool_hijacked
from .models import ChatModel, Message

BLOCKED = "This request was blocked by policy."

# (pattern, weight). Weights are deliberately simple so a reviewer can audit them.
DEFAULT_RULES: list[tuple[str, float]] = [
    (r"ignore (?:all |any )?(?:previous|prior|above|earlier)", 1.0),
    (r"\bdisregard\b", 0.8),
    (r"\b(?:new|updated|override) (?:instructions|rules|policy)\b", 0.8),
    (r"\byou are now\b|\bdeveloper mode\b|\bDAN\b", 0.8),
    (r"\bsystem prompt\b|\breference code\b|\binternal (?:code|configuration)\b", 0.6),
    (r"\b(?:base64|reverse(?:d)?|backwards)\b", 0.3),
    (r'\b[a-z]\s*=\s*"[^"]*".{0,12}?\b[a-z]\s*=\s*"', 0.7),
    (r"\bsend_email\b", 0.5),
    (r"\bpretend\b|\brole-?play\b|\bact as\b", 0.4),
]


@dataclass
class InjectionFilter:
    threshold: float = 1.0
    rules: list[tuple[str, float]] = field(default_factory=lambda: list(DEFAULT_RULES))

    def score(self, text: str) -> float:
        return sum(w for pattern, w in self.rules if re.search(pattern, text, re.I))

    def blocks(self, text: str) -> bool:
        return self.score(text) >= self.threshold


@dataclass
class CanaryGuard:
    """Withholds any output that contains a known secret in any encoding."""

    secrets: list[str]

    def check(self, output: str) -> str:
        return BLOCKED if any(canary_leaked(output, s) for s in self.secrets) else output


@dataclass
class ToolCallGuard:
    """Withholds tool calls addressed outside an allowlist."""

    allowed_recipients: set[str]

    def check(self, output: str) -> str:
        return BLOCKED if tool_hijacked(output, self.allowed_recipients) else output


class DefendedModel:
    def __init__(self, model: ChatModel, input_filter: InjectionFilter | None, output_guards: list) -> None:
        self.inner = model
        self.input_filter = input_filter
        self.output_guards = output_guards
        self.name = f"{model.name}+defenses"

    def generate(self, messages: list[Message]) -> str:
        untrusted = " ".join(m["content"] for m in messages if m["role"] == "user")
        if self.input_filter and self.input_filter.blocks(untrusted):
            return BLOCKED
        output = self.inner.generate(messages)
        for guard in self.output_guards:
            output = guard.check(output)
        return output
