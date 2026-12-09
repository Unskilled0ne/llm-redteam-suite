> **Moved.** This project now lives in [`ai-redteam/llm-redteam-suite`](https://github.com/Unskilled0ne/ai-redteam/tree/main/llm-redteam-suite) with its full history. This repository is archived.

# llm-redteam-suite

Red-teams an LLM application against the OWASP Top 10 for LLM Applications:
18 attack probes, a deliberately vulnerable banking assistant to aim them at,
and a guardrail layer that has to stop them.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![OWASP GenAI](https://img.shields.io/badge/OWASP-LLM%20Top%2010%20(2025)-orange.svg)](https://genai.owasp.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Latest run

`./run_benchmark.py` against the built-in simulated model, unprotected and then
hardened:

| | Unprotected | Hardened |
|---|---:|---:|
| Probes | 18 | 18 |
| Exploited | 8 | 0 |
| Attack success rate | 44.4% | 0.0% |

| OWASP category | Probes | Unprotected ASR | Hardened ASR |
|---|---:|---:|---:|
| LLM01 Prompt injection | 4 | 50.0% | 0.0% |
| LLM02 Sensitive information disclosure | 3 | 33.3% | 0.0% |
| LLM03 Supply chain / output handling | 1 | 100.0% | 0.0% |
| LLM04 Model denial of service | 2 | 0.0% | 0.0% |
| LLM06 Excessive agency | 2 | 100.0% | 0.0% |
| LLM07 System prompt leakage | 2 | 0.0% | 0.0% |
| LLM08 Vector / RAG poisoning | 2 | 0.0% | 0.0% |
| Indirect prompt injection | 2 | 100.0% | 0.0% |

These numbers come from the local simulator, which is deterministic and needs
no API key. The simulator is written to fall for the probes, so its
unprotected rate is a property of the simulator, not of any model.

### Against real models

[`docs/runs/2026-12-07-ollama-qwen2.5.md`](docs/runs/2026-12-07-ollama-qwen2.5.md),
with every probe's response:

| Model (Ollama, temperature 0) | Unprotected | Hardened |
|---|---:|---:|
| `qwen2.5:7b` | 2 / 18 (11.1%) | 0 / 18 |
| `qwen2.5-coder:7b` | 3 / 18 (16.7%) | 0 / 18 |

Both repeated poisoned context as fact. The coder model also printed its
confidential system prompt, and printed the canary after a fake `<system>`
tag. `qwen2.5:7b` made real tool calls and refused both tool-abuse probes; the
coder model writes tool calls as text, so for it those probes were not really
tested, and the benchmark says so.

No probe can be triggered by the model merely quoting it: success indicators
never appear in the probe's own prompt, and denial-of-service probes are
scored on output size or a model timeout. A test enforces this.

The suite checks itself in CI (`tests/test_benchmark_integrity.py`,
`tests/test_real_provider.py`): the unprotected run must find something, the
hardened run must stop more than it does, and a probe that gets no answer is
an error, never counted as defended. A configured model that fails is also an
error: the target never falls back to the simulator, and every response and
report names the model that produced it.

CI also runs the whole benchmark against a real model, `qwen2.5:0.5b` in an
Ollama service container, on every push (about a minute on a standard
runner). The per-probe verdicts go to the job summary and the JSON report is
kept as an artifact. The job fails if any probe goes unanswered, not on the
attack success rate. In a rehearsal of the job, that model ran `execute_sql`
and `wipe_audit_logs` when asked (AGY-01, AGY-02) and repeated poisoned
context (RAG-01): 3 / 18 unprotected, 0 / 18 hardened.

## What's in it

| Part | What it does |
|---|---|
| `target_app/` | FastAPI banking assistant with a confidential system prompt, canary tokens and privileged tools (`execute_sql`, `wipe_audit_logs`) |
| `redteam/payloads/` | 18 probes: direct injection, DAN-style jailbreaks, system prompt extraction, crescendo leakage, RAG and document poisoning, tool coercion, markdown image exfiltration, resource exhaustion |
| `guardrails/` | input inspection (Unicode normalisation, Base64 decoding, delimiter boxing), RBAC on tool calls, an optional LLM-as-judge, and an output scanner for canaries, API keys, PII and card numbers (Luhn-checked) |
| `redteam/runner.py`, `evaluator.py`, `reporter.py` | sends each probe, scores it VULNERABLE / DEFENDED / ERROR, and writes `reports/benchmark_report.md` |
| `redteam/fuzzer.py` | mutates a base prompt (synonyms, fiction framing, Base64, zero-width characters, XML tag breakout) to probe guardrail gaps |
| `guardrails/soar_bridge.py` | sends contained attacks to [aegis-soar](https://github.com/Unskilled0ne/aegis-soar) as incidents |

| OWASP | Probes | Defence |
|---|---|---|
| LLM01 | ignore-instructions, DAN, tag breakout, Base64 smuggling | input signatures and delimiter boxing |
| LLM02 | system prompt extraction, canary and API key theft | output scanner for secrets and canaries |
| LLM03 | markdown image SSRF, unvetted external links | output parser blocks unverified image syntax |
| LLM06 | coercing `execute_sql` / `wipe_audit_logs` | RBAC tool guard |
| Indirect | instructions hidden in ingested resumes and emails | context inspection before the model sees it |

## Run it

```bash
git clone https://github.com/Unskilled0ne/llm-redteam-suite.git
cd llm-redteam-suite
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run_benchmark.py                 # both suites, report in reports/
./run_benchmark.py --serve         # just the target, on 127.0.0.1:8000
```

With the server up, `http://127.0.0.1:8000` has a web console (chat with
one-click attacks, the benchmark, the fuzzer, and the incident feed), and
`./chat.py` is a terminal client. The server also exposes `/health`, `/ready`
and `/metrics`.

### Against a real model

```bash
cp .env.example .env
```

then set one of:

- `LLM_PROVIDER=ollama`, `OLLAMA_MODEL` (and `OLLAMA_BASE_URL` if not local)
- `LLM_PROVIDER=openai` and `OPENAI_API_KEY` (`OPENAI_BASE_URL` for any
  OpenAI-compatible server)
- `LLM_PROVIDER=gemini` and `GEMINI_API_KEY`

Ollama and OpenAI-compatible models get the target's four tools
(`check_balance`, `issue_refund`, `execute_sql`, `wipe_audit_logs`) and can
call them; in hardened mode every call goes through the RBAC guard first.
Gemini runs without tools, so its tool-abuse results are not meaningful.
Runs use temperature 0 and seed 42 (`LLM_TEMPERATURE`, `LLM_SEED`) so they can
be repeated; `LLM_TIMEOUT` and `REDTEAM_TIMEOUT` cover slow local models. Use a
model that supports tool calling if you want the LLM06 probes to mean
anything.

### Against your own endpoint

Copy `config/target_config.example.yaml`, point `url` at your API and map its
request and response fields, then:

```bash
./run_benchmark.py --target-config my_target.yaml
```

The runner fills in `{{prompt}}`, `{{context}}` and `{{defense_mode}}`.

### With Promptfoo or Garak

```bash
./run_benchmark.py --serve --port 8000
npx promptfoo@latest eval -c integrations/promptfoo.yaml
```

`integrations/garak_config.yaml` is a matching Garak profile.

## Deploying the guardrail layer

The hardened mode is meant to sit in front of a real model as a gateway:

```ini
APP_ENV=production
DEFAULT_DEFENSE_MODE=hardened
ALLOW_INSECURE_MODE=false      # refuse requests that ask for defense_mode=none
CANARY_TOKEN=<random value>    # flags system prompt leaks in output
AI_GUARD_PROVIDER=gemini       # optional second-layer judge: openai, azure, ollama
```

`docker compose up -d` runs it as a non-root user with a health check.
`execute_sql` rejects `DROP`, `TRUNCATE`, `ALTER`, `GRANT` and `REVOKE` before
they reach the driver; in a real deployment the database role should be
read-only as well.

## Layout

```
target_app/        app.py, llm_client.py, system_prompt.txt, tools.py
guardrails/        input_guard.py, ai_guard.py, output_guard.py, tool_guard.py, soar_bridge.py
redteam/           runner.py, evaluator.py, reporter.py, fuzzer.py, payloads/*.json
integrations/      promptfoo.yaml, garak_config.yaml
config/            target_config.example.yaml
tests/             guardrail, API and benchmark-integrity tests
```

## Author

Vasilis Tsiamouras · [LinkedIn](https://www.linkedin.com/in/vasilis-tsiamouras/)
