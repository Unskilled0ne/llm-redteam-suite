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
