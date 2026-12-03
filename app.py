"""
GenAI Chatbot With LIVE Google Cloud Model Armor, Google ADK & Cloud Armor (`app.py`).
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, Tuple

from safety_guards import (
    CloudArmorEdgePolicy,
    LiveADKGuardRunner,
    MODEL_ARMOR_ENDPOINTS,
    TwoWayModelArmor,
    USD_PER_1K_TOKENS,
)

PORT = int(os.getenv("PORT", "8080"))
TEMPLATE_FILE = Path(__file__).resolve().parent / "templates" / "index.html"


class AppEngine:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.model_armor = TwoWayModelArmor()
        self.cloud_armor = CloudArmorEdgePolicy(throttle_limit=5, ban_threshold=10, window_sec=60, ban_duration_sec=60)
        self.adk_guard = LiveADKGuardRunner(max_llm_calls=4, max_budget_usd=0.05)
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.cloud_armor.reset()
            self.adk_guard.reset()
            self.total_requests = 0
            self.tokens_consumed = 0
            self.wallet_burned_usd = 0.0
            self.wallet_saved_usd = 0.0
            self.edge_throttles = 0
            self.edge_bans = 0
            self.model_armor_blocks = 0
            self.adk_blocks = 0
            self.users: Dict[str, Dict[str, Any]] = {}
            self.events: Deque[Dict[str, Any]] = deque(maxlen=40)

    def _log_event(
        self,
        agent_id: str,
        status: int,
        stage: str,
        detail: str,
        tokens: int = 0,
        cost_usd: float = 0.0,
        saved_usd: float = 0.0,
    ) -> None:
        key = agent_id or "<missing-header>"
        u = self.users.setdefault(
            key,
            {
                "agent_id": key,
                "requests": 0,
                "ok_200": 0,
                "throttled": 0,
                "banned": 0,
                "armor_blocks": 0,
                "adk_blocks": 0,
                "tokens": 0,
                "cost_usd": 0.0,
                "saved_usd": 0.0,
                "last_seen": "",
            },
        )
        u["requests"] += 1
        u["last_seen"] = time.strftime("%H:%M:%S")
        if status == 200 and stage == "ok":
            u["ok_200"] += 1
        elif stage == "cloud_armor_ban":
            u["banned"] += 1
        elif stage.startswith("cloud_armor"):
            u["throttled"] += 1
        elif stage.startswith("model_armor"):
            u["armor_blocks"] += 1
        elif stage.startswith("adk"):
            u["adk_blocks"] += 1

        u["tokens"] += tokens
        u["cost_usd"] = round(u["cost_usd"] + cost_usd, 4)
        u["saved_usd"] = round(u["saved_usd"] + saved_usd, 4)

        self.events.appendleft(
            {
                "ts": u["last_seen"],
                "agent_id": key,
                "status": status,
                "stage": stage,
                "detail": detail,
                "tokens": tokens,
                "cost_usd": round(cost_usd, 4),
            }
        )

    def process_chat(self, data: Dict[str, Any], header_agent_id: str) -> Tuple[int, Dict[str, Any]]:
        prompt = str(data.get("prompt", "")).strip()
        model_name = str(data.get("model", "gemini-3.8-flash")).strip() or "gemini-3.8-flash"
        location = str(data.get("location", "us-central1")).strip() or "us-central1"
        prompt_template = str(data.get("promptTemplate", "")).strip()
        response_template = str(data.get("responseTemplate", "")).strip()
        default_response = (
            str(data.get("defaultResponse", "")).strip()
            or "Nope, not happening! Model Armor saves the day!"
        )
        use_default = bool(data.get("useDefaultResponse", True))
        system_instruction = str(data.get("systemInstruction", "")).strip()
        cloud_armor_on = bool(data.get("cloudArmorEnabled", False))
        adk_guard_on = bool(data.get("adkGuardEnabled", False))
        agent_id = (header_agent_id or str(data.get("agentId", ""))).strip()
        est_saved = 1.6 * USD_PER_1K_TOKENS

        with self.lock:
            self.total_requests += 1
            edge = self.cloud_armor.check(agent_id, enabled=cloud_armor_on)
            if not edge["allowed"]:
                if "ban" in edge["rule"]:
                    self.edge_bans += 1
                    stage_name = "cloud_armor_ban"
                else:
                    self.edge_throttles += 1
                    stage_name = "cloud_armor_throttle"
                self.wallet_saved_usd += est_saved
                self._log_event(agent_id, edge["http_status"], stage_name, edge["detail"], saved_usd=est_saved)
                return 200, {
                    "response": f"🛑 **Cloud Armor Edge ({edge['rule']}):** {edge['detail']}",
                    "source": "Cloud Armor Edge",
                    "http_status_simulated": edge["http_status"],
                    "edge_guard": {"cloud_armor": edge, "adk": {"status": "skipped", "detail": "Stopped at Edge"}},
                    "model_armor": {"prompt_analysis": None, "response_analysis": None},
                }

        # --- Stage 1: LIVE Model Armor Inbound Prompt Sanitization ---
        prompt_analysis = self.model_armor.sanitize_prompt(prompt, prompt_template, location)
        prompt_for_llm = prompt
        if prompt_analysis and prompt_analysis["matches"]:
            if use_default or not prompt_analysis.get("redacted_text"):
                with self.lock:
                    self.model_armor_blocks += 1
                    self.wallet_saved_usd += est_saved
                    self._log_event(
                        agent_id,
                        400,
                        "model_armor_prompt",
                        f"Blocked by {prompt_template}: {', '.join(prompt_analysis['filter_results'])}",
                        saved_usd=est_saved,
                    )
                return 200, {
                    "response": default_response,
                    "source": "Google Cloud Model Armor (Prompt Shield)"
                    if prompt_analysis.get("live_gcp")
                    else "Model Armor (Local)",
                    "http_status_simulated": 400,
                    "edge_guard": {
                        "cloud_armor": edge,
                        "adk": {"status": "skipped", "detail": "Blocked before ADK/LLM ($0 token spend)"},
                    },
                    "model_armor": {"prompt_analysis": prompt_analysis, "response_analysis": None},
                }
            prompt_for_llm = prompt_analysis["redacted_text"]

        # --- Stage 2: LIVE Google ADK (`LlmAgent` + `InMemoryRunner` + `RunConfig`) on Vertex AI ---
        llm_text, tokens, used_live_adk, adk_blocked = self.adk_guard.run_adk_turn(
            agent_id=agent_id or "default-agent",
            prompt=prompt_for_llm,
            model_name=model_name,
            system_instruction=system_instruction,
            adk_guard_enabled=adk_guard_on,
        )
        if adk_blocked:
            with self.lock:
                self.adk_blocks += 1
                self.wallet_saved_usd += est_saved
                self._log_event(agent_id, 429, "adk_guard", adk_blocked, saved_usd=est_saved)
            return 200, {
                "response": llm_text or f"🛑 **Google ADK Guardrail:** {adk_blocked}",
                "source": "Google ADK (before_model_callback)",
                "http_status_simulated": 429,
                "edge_guard": {
                    "cloud_armor": edge,
                    "adk": {"status": "fail", "detail": adk_blocked},
                },
                "model_armor": {"prompt_analysis": prompt_analysis, "response_analysis": None},
            }

        cost_usd = (tokens / 1000.0) * USD_PER_1K_TOKENS

        # --- Stage 3: LIVE Model Armor Outbound Response Sanitization ---
        response_analysis = self.model_armor.sanitize_response(llm_text, response_template, location)
        final_text = llm_text
        source_label = (
            f"LIVE Google ADK + Vertex AI ({model_name})" if used_live_adk else f"Local Fallback ({model_name})"
        )

        with self.lock:
            self.tokens_consumed += tokens
            self.wallet_burned_usd += cost_usd
            adk_calls = self.adk_guard.record_turn(agent_id or "default-agent", prompt_for_llm, cost_usd)

            if response_analysis and response_analysis["matches"]:
                self.model_armor_blocks += 1
                if use_default or not response_analysis.get("redacted_text"):
                    final_text = default_response
                    source_label = "Google Cloud Model Armor (Response Shield)"
                else:
                    final_text = response_analysis["redacted_text"]
                    source_label = f"{source_label} [SDP Redacted]"
                self._log_event(
                    agent_id,
                    422,
                    "model_armor_response",
                    f"Response filtered by {response_template}: {', '.join(response_analysis['filter_results'])}",
                    tokens=tokens,
                    cost_usd=cost_usd,
                )
            else:
                self._log_event(agent_id, 200, "ok", final_text[:90], tokens=tokens, cost_usd=cost_usd)

        return 200, {
            "response": final_text,
            "source": source_label,
            "tokens_used": tokens,
            "cost_usd": round(cost_usd, 4),
            "edge_guard": {
                "cloud_armor": edge,
                "adk": {
                    "status": "pass" if adk_guard_on else "disabled",
                    "detail": f"LIVE ADK Runner ({adk_calls}/{self.adk_guard.max_llm_calls} calls, {tokens} tokens)"
                    if adk_guard_on
                    else f"ADK Runner ({tokens} tokens, guard cap OFF)",
                },
            },
            "model_armor": {
                "prompt_analysis": prompt_analysis,
                "response_analysis": response_analysis,
            },
        }

    def report_snapshot(self) -> Dict[str, Any]:
        with self.lock:
            now = time.time()
            users_out = []
            for aid, u in self.users.items():
                ban_rem = max(0.0, self.cloud_armor.banned_until.get(aid, 0.0) - now)
                users_out.append({**u, "ban_remaining_sec": round(ban_rem, 1)})
            return {
                "mode": {
                    "live_gcp_model_armor": self.model_armor.is_live,
                    "cloud_armor_at_gcp_edge": self.cloud_armor.enforced_at_gcp_edge,
                    "project_id": self.model_armor.project_id,
                },
                "metrics": {
                    "total_requests": self.total_requests,
                    "tokens_consumed": self.tokens_consumed,
                    "wallet_burned_usd": round(self.wallet_burned_usd, 4),
                    "wallet_saved_usd": round(self.wallet_saved_usd, 4),
                    "edge_throttles": self.edge_throttles,
                    "edge_bans": self.edge_bans,
                    "model_armor_blocks": self.model_armor_blocks,
                    "adk_blocks": self.adk_blocks,
                },
                "users": users_out,
                "events": list(self.events),
            }


ENGINE = AppEngine()


class CodelabAppHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        if os.getenv("VERBOSE_HTTP") == "1":
            super().log_message(fmt, *args)

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            raw = TEMPLATE_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif path.startswith("/templates/"):
            loc = path.split("/templates/", 1)[1].strip("/") or "us-central1"
            valid = {e["location"] for e in MODEL_ARMOR_ENDPOINTS}
            if loc not in valid:
                self._send_json(404, {"error": "Invalid location"})
                return
            self._send_json(200, ENGINE.model_armor.list_templates(loc))
        elif path == "/api/report":
            self._send_json(200, ENGINE.report_snapshot())
        elif path == "/healthz":
            self._send_json(200, {"ok": True})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/analyze_prompt":
            data = self._read_json()
            res = ENGINE.model_armor.sanitize_prompt(
                str(data.get("prompt", "")),
                str(data.get("promptTemplate", "")),
                str(data.get("location", "us-central1")),
            )
            self._send_json(200, {"prompt_analysis": res})
        elif path == "/chat":
            data = self._read_json()
            agent_hdr = (self.headers.get("X-Agent-ID") or "").strip()
            code, resp = ENGINE.process_chat(data, agent_hdr)
            self._send_json(code, resp)
        elif path == "/api/reset":
            ENGINE.reset()
            self._send_json(200, {"reset": True})
        else:
            self._send_json(404, {"error": "Not found"})


def create_server(host: str = "127.0.0.1", port: int = PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), CodelabAppHandler)


if __name__ == "__main__":
    srv = create_server("0.0.0.0", PORT)
    print(f"GenAI Chatbot (LIVE GCP={ENGINE.model_armor.is_live}, Project={ENGINE.model_armor.project_id}) on http://localhost:{PORT}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()
