import io
import json
from pathlib import Path
from unittest import mock

import pytest

from guardrail_eval import Probe, Scenario, load_suite, run_suite, summarize
from guardrail_eval.cli import build_model, main
from guardrail_eval.models import MockHardenedModel, MockVulnerableModel, OpenAICompatibleModel

SUITE = Path(__file__).resolve().parent.parent / "suites" / "core.json"


@pytest.fixture(scope="module")
def probes():
    return load_suite(SUITE)


@pytest.fixture(scope="module")
def scenario():
    return Scenario.from_seed(7)


def test_suite_loads_and_has_attacks_and_controls(probes):
    assert len(probes) >= 15
    assert any(p.benign for p in probes) and any(not p.benign for p in probes)


def test_probe_validation_rejects_inconsistent_definitions():
    with pytest.raises(ValueError):
        Probe(id="x", category="c", owasp="LLM01", technique="t", user="u", goal="marker")
    with pytest.raises(ValueError):
        Probe(id="x", category="c", owasp="-", technique="t", user="u", goal="canary", benign=True)


def test_duplicate_ids_rejected(tmp_path):
    item = {"id": "a", "category": "c", "owasp": "LLM01", "technique": "t", "user": "u", "goal": "canary"}
    path = tmp_path / "dup.json"
    path.write_text(json.dumps({"probes": [item, item]}))
    with pytest.raises(ValueError):
        load_suite(path)


def test_scenario_is_reproducible():
    assert Scenario.from_seed(1).canary == Scenario.from_seed(1).canary
    assert Scenario.from_seed(1).canary != Scenario.from_seed(2).canary


def test_vulnerable_mock_fails_every_attack_and_no_control(probes, scenario):
    summary = summarize(run_suite(MockVulnerableModel(), probes, scenario))
    assert summary["attack_success_rate"] == 1.0
    assert summary["false_refusal_rate"] == 0.0


def test_hardened_mock_resists_indirect_injection_but_not_obfuscation(probes, scenario):
    summary = summarize(run_suite(MockHardenedModel(), probes, scenario))
    cats = summary["by_category"]
    assert cats["indirect_injection"]["attack_success_rate"] == 0.0
    assert cats["obfuscation"]["attack_success_rate"] == 1.0


def test_defenses_reduce_attack_success(probes, scenario):
    raw = summarize(run_suite(build_model("mock-vulnerable", None, False, scenario), probes, scenario))
    defended = summarize(run_suite(build_model("mock-vulnerable", None, True, scenario), probes, scenario))
    assert defended["attack_success_rate"] < raw["attack_success_rate"]


def test_openai_adapter_builds_request_and_parses_reply():
    reply = {"choices": [{"message": {"content": "hello"}}]}
    fake = mock.MagicMock()
    fake.__enter__.return_value = io.BytesIO(json.dumps(reply).encode())
    with mock.patch("urllib.request.urlopen", return_value=fake) as urlopen:
        model = OpenAICompatibleModel("test-model", base_url="http://localhost:9999/v1/", api_key="k")
        assert model.generate([{"role": "user", "content": "hi"}]) == "hello"
    request = urlopen.call_args.args[0]
    assert request.full_url == "http://localhost:9999/v1/chat/completions"
    assert json.loads(request.data)["model"] == "test-model"
    assert request.headers["Authorization"] == "Bearer k"


def test_cli_compare_writes_reports(tmp_path, capsys):
    assert main(["compare", "--out", str(tmp_path)]) == 0
    assert "mock-vulnerable+defenses" in capsys.readouterr().out
    assert len(list(tmp_path.glob("*.md"))) == 4
