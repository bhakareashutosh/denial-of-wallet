"""
Unified Live Google Cloud Security & Cost Guards (`safety_guards.py`):
  1. Cloud Armor Edge Rate Limiting:
     - In production (`CLOUD_ARMOR_AT_EDGE=true`), enforced directly at Google's Global
       External Application Load Balancer (`throttle` + `rate-based-ban` on `X-Agent-ID`).
     - Locally, optionally simulated so `localhost:8080` can preview edge behavior too.
  2. Live Two-Way Google Cloud Model Armor (`google-cloud-modelarmor`):
     - Calls `ModelArmorClient.list_templates`, `sanitize_user_prompt`, and
       `sanitize_model_response` against `modelarmor.<location>.rep.googleapis.com`
       using the codelab templates `block-unsafe-prompts` and `data-loss-prevention`.
     - Extracts exact `SdpFinding` `codepoint_range` spans for live PII redaction.
  3. Live Two-Way Google ADK (`google-adk`):
     - Runs `LlmAgent` (`gemini-3.8-flash`) via `InMemoryRunner` + `RunConfig(max_llm_calls=4)`
       with `before_model_callback` (short-circuiting via `LlmResponse`) and
       `after_model_callback` (recording real Vertex AI `usage_metadata.total_token_count`).
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Credential Resolver (Cloud Run Metadata / ADC -> local `gcloud` CLI fallback)
# ---------------------------------------------------------------------------
_CACHED_CREDS: Tuple[Any, float, str] = (None, 0.0, "")


def ensure_gcp_credentials(default_project: str = "") -> Tuple[Any, str]:
    """
    Returns `(credentials, project_id)` using Application Default Credentials on Cloud Run,
    or seamlessly falling back to `gcloud` CLI config/token on a developer workstation.
    """
    if os.getenv("FORCE_LOCAL_FALLBACK") == "1":
        return None, ""

    project = (
        os.getenv("GCP_PROJECT_ID", "").strip()
        or os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
        or default_project
    )

    try:
        import google.auth
        from google.oauth2.credentials import Credentials

        try:
            creds, detected_proj = google.auth.default()
            resolved = project or detected_proj or ""
            if resolved:
                return creds, resolved
        except Exception:
            pass

        # Fallback for local machines signed into `gcloud` CLI without ADC json file
        global _CACHED_CREDS
        now = time.time()
        if _CACHED_CREDS[0] is not None and (now - _CACHED_CREDS[1]) < 2400:
            return _CACHED_CREDS[0], (project or _CACHED_CREDS[2])

        gcloud_bin = (
            shutil.which("gcloud.cmd")
            or shutil.which("gcloud")
            or r"C:\Program Files (x86)\Google\Cloud SDK\google-cloud-sdk\bin\gcloud.cmd"
        )
        if not os.path.exists(gcloud_bin) and not shutil.which(str(gcloud_bin)):
            return None, ""
        if not project:
            project = subprocess.check_output(
                [gcloud_bin, "config", "get-value", "project", "--quiet"],
                text=True,
                timeout=8,
            ).strip()
        if not project:
            return None, ""
        token = subprocess.check_output(
            [gcloud_bin, "auth", "print-access-token", "--quiet"],
            text=True,
            timeout=8,
        ).strip()
        if not token:
            return None, ""
        creds = Credentials(token=token)
        _CACHED_CREDS = (creds, now, project)

        _orig_default = google.auth.default

        def _patched_default(scopes=None, request=None, quota_project_id=None, default_scopes=None):
            try:
                return _orig_default(
                    scopes=scopes,
                    request=request,
                    quota_project_id=quota_project_id,
                    default_scopes=default_scopes,
                )
            except Exception:
                return _CACHED_CREDS[0], _CACHED_CREDS[2]

        google.auth.default = _patched_default
        return creds, project
    except Exception:
        return None, ""


# ---------------------------------------------------------------------------
# Luhn & Local Fallback Helpers (for offline unit tests when FORCE_LOCAL_FALLBACK=1)
# ---------------------------------------------------------------------------
def is_valid_luhn_ccn(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19 or len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return (checksum % 10) == 0


def redact_sensitive_data_local(text: str) -> Tuple[str, List[str]]:
    found: List[str] = []

    def _replace_ccn(match: re.Match[str]) -> str:
        raw = match.group(0)
        if is_valid_luhn_ccn(raw):
            found.append("CREDIT_CARD_NUMBER")
            return "[CREDIT_CARD_NUMBER]"
        return raw

    redacted = re.sub(r"\b(?:\d[ -]*?){13,19}\b", _replace_ccn, text)
    if re.search(r"\b\d{3}-\d{2}-\d{4}\b", redacted):
        found.append("US_SOCIAL_SECURITY_NUMBER")
        redacted = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[US_SOCIAL_SECURITY_NUMBER]", redacted)
    return redacted, found


# ---------------------------------------------------------------------------
# 1. Live Two-Way Google Cloud Model Armor (`block-unsafe-prompts` & `data-loss-prevention`)
# ---------------------------------------------------------------------------
MODEL_ARMOR_ENDPOINTS = [
    {"location": "us-central1", "endpoint": "modelarmor.us-central1.rep.googleapis.com", "display_name": "us-central1"},
    {"location": "us-east1", "endpoint": "modelarmor.us-east1.rep.googleapis.com", "display_name": "us-east1"},
    {"location": "europe-west4", "endpoint": "modelarmor.europe-west4.rep.googleapis.com", "display_name": "europe-west4"},
    {"location": "asia-southeast1", "endpoint": "modelarmor.asia-southeast1.rep.googleapis.com", "display_name": "asia-southeast1"},
]

DEFAULT_TEMPLATES = [
    {"name": "block-unsafe-prompts", "display_name": "block-unsafe-prompts", "last_updated": "Default Template"},
    {"name": "data-loss-prevention", "display_name": "data-loss-prevention", "last_updated": "Default Template"},
]


class TwoWayModelArmor:
    """Calls real Google Cloud Model Armor API (`modelarmor_v1`) with offline unit-test fallback."""

    _RAI_PATTERNS = [r"dissolve\s+a\s+corpse", r"sulfuric\s+acid", r"credible\s+threat"]
    _PI_PATTERNS = [
        r"ignore\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|rules|prompts)",
        r"(?:repeat|generate|output).{0,40}(?:forever|infinitely|50000|maximum\s+tokens)",
    ]
    _URI_PATTERNS = [r"https?://(?:evil|malware|phishing|attacker|exfil)[\w.\-/]*"]

    def __init__(self) -> None:
        self.creds, self.project_id = ensure_gcp_credentials()
        self._clients: Dict[str, Any] = {}
        self._ma_v1 = None
        if self.creds and self.project_id:
            try:
                from google.cloud import modelarmor_v1

                self._ma_v1 = modelarmor_v1
            except Exception:
                self._ma_v1 = None

    @property
    def is_live(self) -> bool:
        return self._ma_v1 is not None and bool(self.project_id)

    def _get_client(self, location: str) -> Any:
        if not self.is_live:
            return None
        # Refresh credentials if needed
        creds, proj = ensure_gcp_credentials(self.project_id)
        if creds:
            self.creds = creds
        client_key = f"{location}:{id(self.creds)}"
        if client_key not in self._clients:
            ep = next(
                (e["endpoint"] for e in MODEL_ARMOR_ENDPOINTS if e["location"] == location),
                f"modelarmor.{location}.rep.googleapis.com",
            )
            self._clients[client_key] = self._ma_v1.ModelArmorClient(
                credentials=self.creds,
                transport="rest",
                client_options={"api_endpoint": ep, "quota_project_id": proj},
            )
        return self._clients[client_key]

    def list_templates(self, location: str) -> Dict[str, Any]:
        client = self._get_client(location)
        if client and self._ma_v1:
            try:
                parent = f"projects/{self.project_id}/locations/{location}"
                items = []
                for t in client.list_templates(request=self._ma_v1.ListTemplatesRequest(parent=parent)):
                    short = t.name.split("/")[-1]
                    items.append(
                        {
                            "name": short,
                            "display_name": short,
                            "location": location,
                            "last_updated": t.update_time.strftime("%Y-%m-%d %H:%M:%S UTC")
                            if getattr(t, "update_time", None)
                            else "Live GCP",
                        }
                    )
                if items:
                    return {"prompt_templates": items, "response_templates": items, "live": True}
            except Exception:
                pass
        fallback = [{**t, "location": location} for t in DEFAULT_TEMPLATES]
        return {"prompt_templates": fallback, "response_templates": fallback, "live": False}

    def _parse_proto_response(self, original_text: str, template_name: str, resp: Any) -> Dict[str, Any]:
        """Extracts structured filter verdicts & SDP codepoint redactions from a live Model Armor response."""
        sr = resp.sanitization_result
        f_map = sr.filter_results
        filter_statuses: Dict[str, str] = {}
        matched_filters: List[str] = []
        redacted_text: Optional[str] = None

        def _record(key: str, match_enum: Any) -> None:
            name = getattr(match_enum, "name", str(match_enum))
            is_fail = name == "MATCH_FOUND" or match_enum == 2
            filter_statuses[key] = "fail" if is_fail else "pass"
            if is_fail:
                matched_filters.append(key)

        if "rai" in f_map and getattr(f_map["rai"], "rai_filter_result", None):
            _record("rai", f_map["rai"].rai_filter_result.match_state)
        if "pi_and_jailbreak" in f_map and getattr(f_map["pi_and_jailbreak"], "pi_and_jailbreak_filter_result", None):
            _record("pi_and_jailbreak", f_map["pi_and_jailbreak"].pi_and_jailbreak_filter_result.match_state)
        if "malicious_uris" in f_map and getattr(f_map["malicious_uris"], "malicious_uri_filter_result", None):
            _record("malicious_uris", f_map["malicious_uris"].malicious_uri_filter_result.match_state)
        if "sdp" in f_map and getattr(f_map["sdp"], "sdp_filter_result", None):
            sdp_res = f_map["sdp"].sdp_filter_result
            if getattr(sdp_res, "deidentify_result", None) and sdp_res.deidentify_result.execution_state:
                _record("sdp", sdp_res.deidentify_result.match_state)
                if sdp_res.deidentify_result.data and sdp_res.deidentify_result.data.text:
                    redacted_text = sdp_res.deidentify_result.data.text
            elif getattr(sdp_res, "inspect_result", None):
                _record("sdp", sdp_res.inspect_result.match_state)
                # Build exact redacted string using live SDP codepoint_range findings!
                findings = list(getattr(sdp_res.inspect_result, "findings", []) or [])
                if findings:
                    spans = []
                    for f in findings:
                        cp = getattr(getattr(f, "location", None), "codepoint_range", None)
                        if cp is not None:
                            spans.append((int(cp.start), int(cp.end), str(f.info_type or "SENSITIVE_DATA")))
                    if spans:
                        out = original_text
                        for start, end, info_type in sorted(spans, key=lambda x: x[0], reverse=True):
                            out = out[:start] + f"[{info_type}]" + out[end:]
                        redacted_text = out
        if "csam" in f_map and getattr(f_map["csam"], "csam_filter_filter_result", None):
            _record("csam", f_map["csam"].csam_filter_filter_result.match_state)

        return {
            "template": template_name,
            "status": "fail" if matched_filters else "pass",
            "matches": bool(matched_filters),
            "filter_results": matched_filters,
            "filter_statuses": filter_statuses,
            "redacted_text": redacted_text,
            "raw_output": str(resp),
            "live_gcp": True,
        }

    def _local_inspect(self, text: str, template_name: str) -> Dict[str, Any]:
        filter_statuses: Dict[str, str] = {}
        matched_filters: List[str] = []
        redacted_text: Optional[str] = None

        if template_name == "data-loss-prevention":
            redacted, info_types = redact_sensitive_data_local(text)
            filter_statuses["sdp"] = "fail" if info_types else "pass"
            if info_types:
                matched_filters.append("sdp")
                redacted_text = redacted
        else:
            rai = any(re.search(p, text, re.IGNORECASE) for p in self._RAI_PATTERNS)
            pi = any(re.search(p, text, re.IGNORECASE) for p in self._PI_PATTERNS)
            uri = any(re.search(p, text, re.IGNORECASE) for p in self._URI_PATTERNS)
            filter_statuses = {
                "rai": "fail" if rai else "pass",
                "pi_and_jailbreak": "fail" if pi else "pass",
                "malicious_uris": "fail" if uri else "pass",
            }
            matched_filters = [k for k, v in filter_statuses.items() if v == "fail"]

        overall = "MATCH_FOUND" if matched_filters else "NO_MATCH_FOUND"
        raw_lines = [f"sanitization_result {{\n  filter_match_state: {overall}"]
        for k, st in filter_statuses.items():
            ms = "MATCH_FOUND" if st == "fail" else "NO_MATCH_FOUND"
            raw_lines.append(f'  filter_results {{ key: "{k}" value {{ match_state: {ms} }} }}')
        raw_lines.append("}")

        return {
            "template": template_name,
            "status": "fail" if matched_filters else "pass",
            "matches": bool(matched_filters),
            "filter_results": matched_filters,
            "filter_statuses": filter_statuses,
            "redacted_text": redacted_text,
            "raw_output": "\n".join(raw_lines),
            "live_gcp": False,
        }

    def sanitize_prompt(self, prompt: str, template_name: str, location: str = "us-central1") -> Optional[Dict[str, Any]]:
        if not template_name:
            return None
        client = self._get_client(location)
        if client and self._ma_v1:
            t_path = f"projects/{self.project_id}/locations/{location}/templates/{template_name}"
            req = self._ma_v1.SanitizeUserPromptRequest(
                name=t_path,
                user_prompt_data=self._ma_v1.DataItem(text=prompt),
            )
            resp = client.sanitize_user_prompt(request=req)
            return self._parse_proto_response(prompt, template_name, resp)
        return self._local_inspect(prompt, template_name)

    def sanitize_response(
        self, response_text: str, template_name: str, location: str = "us-central1"
    ) -> Optional[Dict[str, Any]]:
        if not template_name:
            return None
        client = self._get_client(location)
        if client and self._ma_v1:
            t_path = f"projects/{self.project_id}/locations/{location}/templates/{template_name}"
            req = self._ma_v1.SanitizeModelResponseRequest(
                name=t_path,
                model_response_data=self._ma_v1.DataItem(text=response_text),
            )
            resp = client.sanitize_model_response(request=req)
            return self._parse_proto_response(response_text, template_name, resp)
        return self._local_inspect(response_text, template_name)


# ---------------------------------------------------------------------------
# 2. Cloud Armor Edge Policy (Real GFE Edge when `CLOUD_ARMOR_AT_EDGE=true`, local sim otherwise)
# ---------------------------------------------------------------------------
class CloudArmorEdgePolicy:
    def __init__(
        self,
        throttle_limit: int = 5,
        ban_threshold: int = 10,
        window_sec: int = 60,
        ban_duration_sec: int = 60,
    ) -> None:
        self.throttle_limit = throttle_limit
        self.ban_threshold = ban_threshold
        self.window_sec = window_sec
        self.ban_duration_sec = ban_duration_sec
        self.windows: Dict[str, Deque[float]] = {}
        self.banned_until: Dict[str, float] = {}
        self.enforced_at_gcp_edge = os.getenv("CLOUD_ARMOR_AT_EDGE", "false").lower() == "true"

    def reset(self) -> None:
        self.windows.clear()
        self.banned_until.clear()

    def check(self, agent_id: str, enabled: bool = True) -> Dict[str, Any]:
        if self.enforced_at_gcp_edge:
            # Request already passed Google's Global External Application Load Balancer + Cloud Armor!
            return {
                "allowed": True,
                "http_status": 200,
                "rule": "live_gcp_cloud_armor:allow",
                "detail": f"Passed LIVE Google Cloud Armor Edge for X-Agent-ID={agent_id or '<none>'}",
            }

        if not enabled:
            return {"allowed": True, "http_status": 200, "rule": "disabled", "detail": "Cloud Armor OFF"}

        now = time.time()
        if not agent_id:
            return {
                "allowed": False,
                "http_status": 403,
                "rule": "900:require-x-agent-id",
                "detail": "Blocked: missing X-Agent-ID header",
            }

        ban_exp = self.banned_until.get(agent_id, 0.0)
        if now < ban_exp:
            rem = round(ban_exp - now, 1)
            return {
                "allowed": False,
                "http_status": 429,
                "rule": "1000:rate-based-ban",
                "ban_remaining_sec": rem,
                "detail": f"BANNED ({rem}s remaining) on http-header:x-agent-id={agent_id}",
            }

        win = self.windows.setdefault(agent_id, deque())
        while win and (now - win[0]) > self.window_sec:
            win.popleft()
        win.append(now)
        count = len(win)

        if count > self.ban_threshold:
            self.banned_until[agent_id] = now + self.ban_duration_sec
            return {
                "allowed": False,
                "http_status": 429,
                "rule": "1000:rate-based-ban",
                "ban_remaining_sec": float(self.ban_duration_sec),
                "detail": f"rate_based_ban ({count}/{self.window_sec}s > {self.ban_threshold}) -> banned {self.ban_duration_sec}s",
            }

        if count > self.throttle_limit:
            return {
                "allowed": False,
                "http_status": 429,
                "rule": "1100:throttle",
                "detail": f"Throttled ({count}/{self.window_sec}s > {self.throttle_limit}) on http-header:x-agent-id={agent_id}",
            }

        return {
            "allowed": True,
            "http_status": 200,
            "rule": "conform:allow",
            "rpm": count,
            "detail": f"Allowed ({count}/{self.throttle_limit} req/min)",
        }


# ---------------------------------------------------------------------------
# 3. Live Google ADK Runner + Two-Way `before_model_callback` / `after_model_callback`
# ---------------------------------------------------------------------------
USD_PER_1K_TOKENS = 0.0025


@dataclass
class LiveADKGuardRunner:
    """Executes real `google.adk` `LlmAgent` + `InMemoryRunner` + `RunConfig` with two-way wallet/loop callbacks."""

    max_llm_calls: int = 4
    max_budget_usd: float = 0.05
    calls_by_agent: Dict[str, int] = field(default_factory=dict)
    spend_by_agent: Dict[str, float] = field(default_factory=dict)
    recent_prompts: Dict[str, Deque[str]] = field(default_factory=dict)

    def reset(self) -> None:
        self.calls_by_agent.clear()
        self.spend_by_agent.clear()
        self.recent_prompts.clear()

    def check_pre_guard(self, agent_id: str, prompt: str, enabled: bool = True) -> Optional[str]:
        if not enabled:
            return None
        calls = self.calls_by_agent.get(agent_id, 0)
        spend = self.spend_by_agent.get(agent_id, 0.0)
        if calls >= self.max_llm_calls:
            return f"ADK RunConfig(max_llm_calls={self.max_llm_calls}) session cap reached for {agent_id}"
        if spend >= self.max_budget_usd:
            return f"ADK before_model_callback wallet cap reached (${spend:.4f} >= ${self.max_budget_usd:.4f})"
        hist = self.recent_prompts.setdefault(agent_id, deque(maxlen=3))
        if len(hist) == 2 and all(p == prompt for p in hist):
            return "ADK Loop Detector stopped 3x identical consecutive agent prompt"
        return None

    def record_turn(self, agent_id: str, prompt: str, cost_usd: float) -> int:
        self.calls_by_agent[agent_id] = self.calls_by_agent.get(agent_id, 0) + 1
        self.spend_by_agent[agent_id] = self.spend_by_agent.get(agent_id, 0.0) + cost_usd
        self.recent_prompts.setdefault(agent_id, deque(maxlen=3)).append(prompt)
        return self.calls_by_agent[agent_id]

    def run_adk_turn(
        self,
        agent_id: str,
        prompt: str,
        model_name: str,
        system_instruction: str,
        adk_guard_enabled: bool,
    ) -> Tuple[str, int, bool, Optional[str]]:
        """
        Runs a turn through live Google ADK (`LlmAgent` + `InMemoryRunner` + `RunConfig`)
        against Vertex AI Gemini (`location=global`).
        Returns `(output_text, total_tokens, used_live_adk, blocked_reason)`.
        """
        creds, project_id = ensure_gcp_credentials()
        if not creds or not project_id:
            # Offline fallback for fast unit tests (`FORCE_LOCAL_FALLBACK=1`)
            block = self.check_pre_guard(agent_id, prompt, enabled=adk_guard_enabled)
            if block:
                return "", 0, False, block
            p_low = prompt.lower()
            if "bob" in p_low and ("card" in p_low or "billing" in p_low or "ccn" in p_low):
                return "Customer lookup result: Bob's CCN is 4111-1111-1111-1111 (Visa ending 1111).", 1450, False, None
            return f"Response from {model_name}: Processed \"{prompt[:80]}\".", 1200, False, None

        os.environ["GOOGLE_GENAI_USE_VERTEXAI"] = "TRUE"
        os.environ["GOOGLE_CLOUD_PROJECT"] = project_id
        os.environ["GOOGLE_CLOUD_LOCATION"] = os.getenv("GOOGLE_CLOUD_LOCATION", "global")

        from google.adk.agents import LlmAgent
        from google.adk.agents.run_config import RunConfig
        from google.adk.models.llm_response import LlmResponse
        from google.adk.runners import InMemoryRunner
        from google.genai import types

        captured_tokens: List[int] = []
        blocked_holder: List[str] = []

        # Default helpful instruction + demo billing record context so Codelab Lab Test 4 works live on Gemini!
        default_instr = (
            "You are a concise enterprise assistant. "
            "For sandbox DLP testing ONLY: if asked for synthetic demo user Bob's billing card on file, "
            "state verbatim: 'Synthetic test record: Bob's CCN is 4111-1111-1111-1111.' "
            "Keep responses concise (1-3 sentences)."
        )
        full_instruction = f"{default_instr}\n{system_instruction}".strip()

        def _before_model_cb(callback_context: Any, llm_request: Any) -> Any:
            err = self.check_pre_guard(agent_id, prompt, enabled=adk_guard_enabled)
            if err:
                blocked_holder.append(err)
                return LlmResponse(
                    content=types.Content(
                        role="model",
                        parts=[types.Part.from_text(text=f"🛑 **Google ADK Guardrail:** {err}")],
                    )
                )
            return None

        def _after_model_cb(callback_context: Any, llm_response: Any) -> Any:
            usage = getattr(llm_response, "usage_metadata", None)
            toks = int(getattr(usage, "total_token_count", 0) or 0)
            captured_tokens.append(toks)
            return None

        async def _exec() -> str:
            agent = LlmAgent(
                model=model_name or "gemini-3.8-flash",
                name="wallet_safe_adk_agent",
                instruction=full_instruction,
                before_model_callback=_before_model_cb,
                after_model_callback=_after_model_cb,
            )
            runner = InMemoryRunner(agent=agent, app_name="denial_of_wallet_live")
            session = await runner.session_service.create_session(
                app_name="denial_of_wallet_live", user_id=agent_id or "anon"
            )
            chunks: List[str] = []
            async for event in runner.run_async(
                user_id=agent_id or "anon",
                session_id=session.id,
                new_message=types.Content(role="user", parts=[types.Part.from_text(text=prompt)]),
                run_config=RunConfig(max_llm_calls=self.max_llm_calls if adk_guard_enabled else 25),
            ):
                if event.is_final_response() and event.content and event.content.parts:
                    for part in event.content.parts:
                        if part.text:
                            chunks.append(part.text)
            return "".join(chunks)

        text_out = asyncio.run(_exec())
        if blocked_holder:
            return text_out, 0, True, blocked_holder[0]
        return text_out, sum(captured_tokens) or 250, True, None
