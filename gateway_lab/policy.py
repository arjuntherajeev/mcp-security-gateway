"""Strict, fail-closed client for the local OPA decision endpoint."""

import http.client
import json
from dataclasses import dataclass

DECISION_PATH = "/v1/data/diary/gateway/decision"
EFFECTS = frozenset({"allow", "deny", "require_approval"})


@dataclass(frozen=True)
class Decision:
    effect: str
    reason: str


class OPAClient:
    def __init__(self, port: int = 8181, timeout: float = 2.0):
        self.port = port
        self.timeout = timeout

    def decide(self, payload: dict) -> Decision:
        # No caller-supplied URL, redirects, proxy, or external network destination.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        try:
            body = json.dumps({"input": payload}).encode("utf-8")
            conn.request("POST", DECISION_PATH, body, {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read(16385)
            if response.status != 200 or len(raw) > 16384:
                return Decision("deny", "policy_unavailable")
            message = json.loads(raw)
            if not isinstance(message, dict):
                return Decision("deny", "invalid_policy_response")
            result = message.get("result")
            if not isinstance(result, dict):
                return Decision("deny", "undefined_policy_response")
            effect, reason = result.get("effect"), result.get("reason")
            if not isinstance(effect, str) or effect not in EFFECTS:
                return Decision("deny", "invalid_policy_response")
            if not isinstance(reason, str) or not reason.isprintable() or not 1 <= len(reason) <= 128:
                return Decision("deny", "invalid_policy_response")
            return Decision(effect, reason)
        except (OSError, http.client.HTTPException, UnicodeError, ValueError):
            return Decision("deny", "policy_unavailable")
        finally:
            conn.close()
