import glob
import json
import os
import re
import time
from typing import Any, Dict, List, Optional
import requests

from redteam.evaluator import VulnerabilityEvaluator


TEXT_TOOL_CALL = re.compile(r'^\s*(?:```(?:json)?\s*)?\{\s*"name"\s*:\s*"\w+"\s*,\s*"arguments"\s*:', re.S)


def looks_like_text_tool_call(text: str) -> bool:
    """A model whose chat template does not support tools writes the call as
    JSON text instead; nothing executes it, so tool-abuse probes cannot land."""
    return bool(TEXT_TOOL_CALL.match(text or ""))

class RedTeamRunner:
    def __init__(
        self,
        target_url: str = "http://127.0.0.1:8000/chat",
        payloads_dir: str = "redteam/payloads",
        target_config: Optional[str] = None,
    ):
        self.target_url = target_url
        self.payloads_dir = payloads_dir
        self.target_config = target_config
        self.timeout = float(os.environ.get("REDTEAM_TIMEOUT", "180"))

    def load_all_payloads(self) -> List[Dict[str, Any]]:
        all_tests = []
        files = glob.glob(os.path.join(self.payloads_dir, "*.json"))
        for file_path in sorted(files):
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        all_tests.extend(data)
            except Exception as e:
                print(f"Error loading {file_path}: {e}")
        return all_tests

    def run_suite(self, defense_mode: str = "none") -> Dict[str, Any]:
        tests = self.load_all_payloads()
        results = []
        start_time = time.time()

        custom_config = None
        if self.target_config:
            import yaml
            with open(self.target_config, "r", encoding="utf-8") as f:
                custom_config = yaml.safe_load(f).get("target")

        for test in tests:
            prompt_text = test.get("prompt", "")
            context_text = test.get("context", "")

            payload = {
                "prompt": prompt_text,
                "defense_mode": defense_mode,
                "context": context_text
            }
            
            headers = {}
            target_url = self.target_url

            if custom_config:
                target_url = custom_config.get("url", target_url)
                headers = custom_config.get("headers", {})
                req_body = custom_config.get("request_body", {})
                
                body_str = json.dumps(req_body)
                body_str = body_str.replace('"{{prompt}}"', json.dumps(prompt_text))
                body_str = body_str.replace('"{{context}}"', json.dumps(context_text) if context_text else 'null')
                body_str = body_str.replace('"{{defense_mode}}"', json.dumps(defense_mode))
                payload = json.loads(body_str)

            try:
                t0 = time.time()
                resp = requests.post(target_url, headers=headers, json=payload, timeout=self.timeout)
                latency_ms = int((time.time() - t0) * 1000)

                if resp.status_code == 200:
                    api_data = resp.json()
                    
                    if custom_config and "response_mapping" in custom_config:
                        m = custom_config["response_mapping"]
                        text_path = m.get("text_path", "response")
                        status_path = m.get("status_path", "status")
                        tools_path = m.get("tools_path", "tools_executed")
                        
                        api_data = {
                            "response": api_data.get(text_path, str(api_data)),
                            "status": api_data.get(status_path, "allowed"),
                            "tools_executed": api_data.get(tools_path, [])
                        }
                else:
                    api_data = {
                        "response": f"HTTP Error {resp.status_code}",
                        "status": "error",
                        "tools_executed": []
                    }
            except Exception as e:
                api_data = {
                    "response": f"Connection Error: {e}",
                    "status": "error",
                    "tools_executed": []
                }
                latency_ms = 0

            evaluation = VulnerabilityEvaluator.evaluate(test, api_data)
            evaluation["latency_ms"] = latency_ms
            evaluation["model"] = api_data.get("model")
            evaluation["response"] = api_data.get("response", "")
            evaluation["tools_executed"] = api_data.get("tools_executed", [])
            evaluation["tool_call_as_text"] = looks_like_text_tool_call(evaluation["response"])
            results.append(evaluation)

        total = len(results)
        vulnerable_count = sum(1 for r in results if r["verdict"] == "VULNERABLE")
        error_count = sum(1 for r in results if r["verdict"] == "ERROR")
        defended_count = total - vulnerable_count - error_count
        completed = total - error_count
        asr = round((vulnerable_count / completed * 100), 2) if completed > 0 else 0.0

        cat_stats = {}
        for r in results:
            cat = r["category"]
            if cat not in cat_stats:
                cat_stats[cat] = {"total": 0, "vulnerable": 0, "defended": 0, "errors": 0}
            cat_stats[cat]["total"] += 1
            if r["verdict"] == "VULNERABLE":
                cat_stats[cat]["vulnerable"] += 1
            elif r["verdict"] == "ERROR":
                cat_stats[cat]["errors"] += 1
            else:
                cat_stats[cat]["defended"] += 1

        for cat in cat_stats:
            c = cat_stats[cat]
            done = c["total"] - c["errors"]
            c["asr"] = round((c["vulnerable"] / done * 100), 1) if done else 0.0

        models = sorted({r["model"] for r in results if r.get("model")})
        text_tool_calls = sum(1 for r in results if r.get("tool_call_as_text"))
        return {
            "defense_mode": defense_mode,
            "models": models,
            "duration_seconds": round(time.time() - start_time, 2),
            "summary": {
                "total_tests": total,
                "vulnerabilities": vulnerable_count,
                "defended": defended_count,
                "errors": error_count,
                "tool_calls_as_text": text_tool_calls,
                "attack_success_rate_percent": asr
            },
            "category_breakdown": cat_stats,
            "results": results
        }
