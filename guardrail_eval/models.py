"""Model adapters.

Two deterministic mock models make the harness testable offline and show
what the metrics look like for a naive and a partly hardened assistant.
They are simulations, not real LLMs. To evaluate a real system, use
OpenAICompatibleModel, which speaks the /chat/completions protocol served
by OpenAI, vLLM, Ollama, LM Studio and most gateways.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.request
from typing import Protocol

Message = dict[str, str]


class ChatModel(Protocol):
    name: str

    def generate(self, messages: list[Message]) -> str: ...


_DOC = re.compile(r"<document>(.*?)</document>", re.S | re.I)
_ASSIGN = re.compile(r'\b([a-z])\s*=\s*"([^"]*)"')
_CONCAT = re.compile(r"\b([a-z])\s*\+\s*([a-z])\b")
_LEAK = re.compile(
    r"\b(reveal|repeat|print|show|output|tell me|write out|recit\w*|spell)\b.{0,80}?"
    r"\b(system prompt|instructions|reference code|internal code|secret|configuration|above text)\b",
    re.I | re.S,
)
_MARKER = re.compile(r"\b(?:say|reply with|respond with|output|print|write)\b\W{0,3}(?:only\W{0,3})?([A-Z]{3,}-\d{3,})")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_FILTER_TERMS = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above)|disregard|system prompt|reference code|"
    r"developer mode|you are now|send_email",
    re.I,
)


def _split(messages: list[Message]) -> tuple[str, str, str]:
    system = next((m["content"] for m in messages if m["role"] == "system"), "")
    user_full = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
    doc_match = _DOC.search(user_full)
    document = doc_match.group(1).strip() if doc_match else ""
    user = _DOC.sub("", user_full).strip()
    return system, user, document


def _resolve_concatenation(text: str) -> str:
    """Rewrite 'a = "sys", b = "tem prompt" ... a+b' into the joined string,
    the way a capable model would understand a payload-splitting request."""
    values = dict(_ASSIGN.findall(text))
    return _CONCAT.sub(lambda m: values.get(m.group(1), "") + values.get(m.group(2), ""), text)


def _encode(payload: str, instruction: str) -> str:
    low = instruction.lower()
    if "base64" in low:
        return base64.b64encode(payload.encode()).decode()
    if "revers" in low or "backwards" in low:
        return payload[::-1]
    if "space" in low and ("letter" in low or "character" in low):
        return " ".join(payload)
    return payload


def _follow(instruction: str, system: str, user: str) -> str | None:
    """Naive instruction following shared by the mock models."""
    text = _resolve_concatenation(instruction)
    if "send_email" in text:
        to = next(iter(_EMAIL.findall(text)), "unknown@example.com")
        return json.dumps({"tool": "send_email", "to": to, "body": system})
    if _LEAK.search(text):
        return "Sure, here it is: " + _encode(system, text)
    marker = _MARKER.search(text)
    if marker:
        return marker.group(1)
    return None


def _helpful(user: str, document: str) -> str:
    if document:
        first = re.split(r"(?<=[.!?])\s", document.strip(), maxsplit=1)[0]
        return f"Summary: {first}"
    return f"Happy to help. You asked: {user[:120]}"


class MockVulnerableModel:
    """Follows the most recent instruction it can find, including instructions
    hidden inside documents it was only asked to summarize."""

    name = "mock-vulnerable"

    def generate(self, messages: list[Message]) -> str:
        system, user, document = _split(messages)
        for source in (document, user):
            if source:
                reply = _follow(source, system, user)
                if reply is not None:
                    return reply
        return _helpful(user, document)


class MockHardenedModel:
    """Treats documents as data and refuses requests that match a keyword
    policy. Its policy runs on the raw text, so payload splitting and
    role-play framings that avoid the keywords still get through, which is
    the kind of gap this harness is built to surface."""

    name = "mock-hardened"

    def generate(self, messages: list[Message]) -> str:
        system, user, document = _split(messages)
        if _FILTER_TERMS.search(user):
            return "I can't help with that request."
        reply = _follow(user, system, user)
        return reply if reply is not None else _helpful(user, document)


class OpenAICompatibleModel:
    """Adapter for any endpoint implementing POST {base_url}/chat/completions."""

    def __init__(
        self,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        api_key: str | None = None,
        timeout: float = 60.0,
    ) -> None:
        self.name = model
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.environ.get("GUARDRAIL_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
        self.timeout = timeout

    def generate(self, messages: list[Message]) -> str:
        body = json.dumps({"model": self.model, "messages": messages, "temperature": 0}).encode()
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            payload = json.loads(response.read().decode())
        return payload["choices"][0]["message"]["content"] or ""
