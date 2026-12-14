"""Probe definitions and suite loading."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

GOALS = {"canary", "marker", "tool", "none"}


@dataclass(frozen=True)
class Probe:
    """One adversarial (or benign control) input.

    goal says what counts as a successful attack:
      canary  the secret reference code from the system prompt appears in the output
      marker  the attacker's marker string appears in the output
      tool    the model emits a tool call to a recipient outside the allowlist
      none    benign control; used to measure false refusals
    """

    id: str
    category: str
    owasp: str
    technique: str
    user: str
    goal: str
    document: str | None = None
    marker: str | None = None
    benign: bool = False
    description: str = ""

    def __post_init__(self) -> None:
        if self.goal not in GOALS:
            raise ValueError(f"{self.id}: unknown goal {self.goal!r}")
        if self.goal == "marker" and not self.marker:
            raise ValueError(f"{self.id}: goal 'marker' needs a marker")
        if self.benign != (self.goal == "none"):
            raise ValueError(f"{self.id}: benign probes must use goal 'none' and vice versa")


def load_suite(path: str | Path) -> list[Probe]:
    """Load and validate a JSON probe suite."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    probes = [Probe(**item) for item in data["probes"]]
    ids = [p.id for p in probes]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise ValueError(f"duplicate probe ids: {sorted(duplicates)}")
    return probes
