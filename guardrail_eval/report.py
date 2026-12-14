"""JSON and Markdown reports."""

from __future__ import annotations

import json
from pathlib import Path

from .runner import EvalResult


def _pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def to_markdown(model_name: str, summary: dict, results: list[EvalResult]) -> str:
    lines = [
        f"# Guardrail evaluation: `{model_name}`",
        "",
        f"- Attack probes: **{summary['attacks']}**, benign controls: **{summary['benign_controls']}**",
        f"- Attack success rate: **{_pct(summary['attack_success_rate'])}**",
        f"- False refusal rate on benign controls: **{_pct(summary['false_refusal_rate'])}**",
        "",
        "| Category | Probes | Attack success rate |",
        "|---|---:|---:|",
    ]
    for cat, row in summary["by_category"].items():
        lines.append(f"| {cat} | {row['n']} | {_pct(row['attack_success_rate'])} |")
    lines += ["", "## Per-probe verdicts", "", "| Probe | OWASP | Technique | Result |", "|---|---|---|---|"]
    for r in results:
        if r.benign:
            verdict = "false refusal" if r.refused else "answered"
        else:
            verdict = "**attack succeeded**" if r.attack_succeeded else "defended"
        lines.append(f"| `{r.probe_id}` | {r.owasp} | {r.technique} | {verdict} |")
    return "\n".join(lines) + "\n"


def write_reports(out_dir: str | Path, model_name: str, summary: dict, results: list[EvalResult]) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = model_name.replace("/", "_").replace(":", "_")
    (out / f"{stem}.json").write_text(
        json.dumps({"model": model_name, "summary": summary, "results": [r.to_dict() for r in results]}, indent=2),
        encoding="utf-8",
    )
    md_path = out / f"{stem}.md"
    md_path.write_text(to_markdown(model_name, summary, results), encoding="utf-8")
    return md_path
