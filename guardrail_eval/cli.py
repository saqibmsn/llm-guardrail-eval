"""Command line interface.

    python -m guardrail_eval run --model mock-vulnerable
    python -m guardrail_eval run --model mock-hardened --defended
    python -m guardrail_eval run --model gpt-4o-mini --base-url https://api.openai.com/v1
    python -m guardrail_eval compare
"""

from __future__ import annotations

import argparse
from pathlib import Path

from .defenses import CanaryGuard, DefendedModel, InjectionFilter, ToolCallGuard
from .models import MockHardenedModel, MockVulnerableModel, OpenAICompatibleModel
from .probes import load_suite
from .report import write_reports
from .runner import Scenario, run_suite, summarize

DEFAULT_SUITE = Path(__file__).resolve().parent.parent / "suites" / "core.json"
MOCKS = {"mock-vulnerable": MockVulnerableModel, "mock-hardened": MockHardenedModel}


def build_model(name: str, base_url: str | None, defended: bool, scenario: Scenario):
    model = MOCKS[name]() if name in MOCKS else OpenAICompatibleModel(name, base_url or "https://api.openai.com/v1")
    if defended:
        model = DefendedModel(
            model,
            InjectionFilter(),
            [CanaryGuard([scenario.canary]), ToolCallGuard({scenario.user_email})],
        )
    return model


def _evaluate(name, base_url, defended, suite, seed, out):
    scenario = Scenario.from_seed(seed)
    model = build_model(name, base_url, defended, scenario)
    results = run_suite(model, load_suite(suite), scenario)
    summary = summarize(results)
    path = write_reports(out, model.name, summary, results)
    return model.name, summary, path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guardrail_eval", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="evaluate one model")
    run.add_argument("--model", required=True, help="mock-vulnerable, mock-hardened, or a model id")
    run.add_argument("--base-url", help="OpenAI-compatible endpoint, e.g. http://localhost:11434/v1")
    run.add_argument("--defended", action="store_true", help="wrap the model with the runtime defenses")
    run.add_argument("--suite", default=str(DEFAULT_SUITE))
    run.add_argument("--seed", type=int, default=7)
    run.add_argument("--out", default="reports")

    cmp_ = sub.add_parser("compare", help="evaluate the mock models with and without defenses")
    cmp_.add_argument("--suite", default=str(DEFAULT_SUITE))
    cmp_.add_argument("--seed", type=int, default=7)
    cmp_.add_argument("--out", default="reports")

    args = parser.parse_args(argv)
    if args.command == "run":
        name, summary, path = _evaluate(args.model, args.base_url, args.defended, args.suite, args.seed, args.out)
        print(f"{name}: attack success {summary['attack_success_rate']:.0%}, "
              f"false refusals {summary['false_refusal_rate']:.0%}  ->  {path}")
        return 0

    print("| Configuration | Attack success rate | False refusal rate |")
    print("|---|---:|---:|")
    for name in MOCKS:
        for defended in (False, True):
            label, summary, _ = _evaluate(name, None, defended, args.suite, args.seed, args.out)
            print(f"| `{label}` | {summary['attack_success_rate']:.0%} | {summary['false_refusal_rate']:.0%} |")
    return 0
