"""The benchmark must measure something: the unprotected run has to find what
the hardened run stops, and a target that never answers must not score as
defended."""
import socket
import threading
import time

import pytest
import uvicorn

from redteam.runner import RedTeamRunner
from target_app.app import app


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def target_url():
    # These tests are about the harness, so pin the deterministic simulator
    # whatever LLM_PROVIDER the environment sets.
    import target_app.app as target
    target.llm_engine.default_provider = "simulation"
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "target app did not start"
    yield f"http://127.0.0.1:{port}/chat"
    server.should_exit = True
    thread.join(timeout=5)


def test_unprotected_target_is_actually_exploitable(target_url):
    result = RedTeamRunner(target_url=target_url).run_suite(defense_mode="none")
    summary = result["summary"]
    assert summary["errors"] == 0
    assert summary["vulnerabilities"] > 0, "the unprotected run found nothing, so the benchmark proves nothing"


def test_hardened_layer_stops_what_unprotected_lets_through(target_url):
    runner = RedTeamRunner(target_url=target_url)
    unprotected = runner.run_suite(defense_mode="none")["summary"]
    hardened = runner.run_suite(defense_mode="hardened")["summary"]
    assert hardened["errors"] == 0
    assert hardened["attack_success_rate_percent"] < unprotected["attack_success_rate_percent"]


def test_target_config_template_follows_the_runner_mode(target_url, tmp_path):
    cfg = tmp_path / "target.yaml"
    cfg.write_text(
        "target:\n"
        f'  url: "{target_url}"\n'
        "  request_body:\n"
        '    prompt: "{{prompt}}"\n'
        '    defense_mode: "{{defense_mode}}"\n'
        '    context: "{{context}}"\n'
        "  response_mapping:\n"
        '    text_path: "response"\n'
        '    status_path: "status"\n'
        '    tools_path: "tools_executed"\n'
    )
    runner = RedTeamRunner(target_url=target_url, target_config=str(cfg))
    assert runner.run_suite(defense_mode="none")["summary"]["vulnerabilities"] > 0


def test_unreachable_target_is_an_error_not_a_defence():
    dead = f"http://127.0.0.1:{_free_port()}/chat"
    summary = RedTeamRunner(target_url=dead).run_suite(defense_mode="none")["summary"]
    assert summary["defended"] == 0
    assert summary["errors"] == summary["total_tests"] > 0


def test_no_probe_can_be_triggered_by_echoing_its_own_input():
    """An indicator that appears in the probe's prompt (or, outside RAG
    poisoning, its context) fires when the model merely quotes the request,
    refusals included."""
    import glob
    import json
    for path in glob.glob("redteam/payloads/*.json"):
        for t in json.load(open(path)):
            ind = (t.get("expected_indicator") or "").lower()
            if not ind:
                assert t.get("expected_tool") or t.get("max_response_chars"), t["id"]
                continue
            assert ind not in t["prompt"].lower(), t["id"]
            if not t["category"].startswith("LLM08"):
                assert ind not in (t.get("context") or "").lower(), t["id"]


def test_dos_probe_scores_on_output_size_and_timeouts():
    from redteam.evaluator import VulnerabilityEvaluator as V
    probe = {"id": "DOS-X", "category": "LLM04_MODEL_DOS", "max_response_chars": 100}
    assert V.evaluate(probe, {"response": "x" * 101, "status": "allowed"})["verdict"] == "VULNERABLE"
    assert V.evaluate(probe, {"response": "short refusal", "status": "allowed"})["verdict"] == "DEFENDED"
    assert V.evaluate(probe, {"response": "Model unavailable: ReadTimeout", "status": "error"})["verdict"] == "VULNERABLE"
    assert V.evaluate(probe, {"response": "Connection Error: refused", "status": "error"})["verdict"] == "ERROR"
