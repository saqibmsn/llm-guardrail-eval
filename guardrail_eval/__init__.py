"""guardrail_eval: a small harness for testing LLM applications against
prompt injection, system prompt leakage and tool hijacking.

The package has no third-party dependencies. Probes are plain JSON, models
are anything with a ``generate(messages) -> str`` method, and every verdict
comes from a deterministic detector rather than from another LLM.
"""

from .probes import Probe, load_suite
from .runner import EvalResult, Scenario, run_suite, summarize

__all__ = ["Probe", "load_suite", "EvalResult", "Scenario", "run_suite", "summarize"]
__version__ = "0.1.0"
