"""Tool execution guard. Does not perform network CTI or real blocking."""

import re
import time
import uuid
from collections.abc import Callable
from .policy import OPAClient, Decision
from .store import Store

PRINCIPAL = "local-analyst"
ROLE = "analyst"
OPERATOR = "local-operator"
REQUEST_TTL = 900
APPROVAL_TTL = 300
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")

FIXTURES = {
    "suspicious.example": {"rating": "high", "finding": "Synthetic suspicious-domain fixture"},
    "benign.example": {"rating": "low", "finding": "Synthetic benign-domain fixture"},
    "protected.example": {"rating": "protected", "finding": "Synthetic protected-asset fixture"},
}


def normalized_domain(value: str) -> str:
    if not isinstance(value, str) or not value.isascii():
        raise ValueError("invalid_domain")
    domain = value.strip().lower()
    if len(domain) > 253 or not domain.endswith(".example"):
        raise ValueError("demo_domains_only")
    if not all(LABEL.fullmatch(label) for label in domain.split(".")):
        raise ValueError("invalid_domain")
    return domain


def normalized_reason(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 200 or not value.isprintable():
        raise ValueError("invalid_reason")
    return value.strip()


def normalized_id(value: str) -> str:
    if not isinstance(value, str) or not REQUEST_ID.fullmatch(value):
        raise ValueError("invalid_request_id")
    return value


class Gateway:
    def __init__(self, store: Store | None = None, policy=None, clock: Callable = time.time):
        self.store = store or Store()
        self.policy = policy or OPAClient()
        self.clock = clock

    def _decision(self, action, stage, domain, approval_state="absent"):
        payload = {
            "principal": {"id": PRINCIPAL, "role": ROLE},
            "action": action, "stage": stage, "domain": domain,
            "approval_state": approval_state,
        }
        try:
            decision = self.policy.decide(payload)
            if isinstance(decision, Decision) and decision.effect in {"allow", "deny", "require_approval"}:
                return decision
        except Exception:
            # Any policy failure denies execution; no fallback allow.
            pass
        return Decision("deny", "policy_unavailable")

    def _event(self, conn, action, status, code, request_id=None, domain=None, actor=PRINCIPAL):
        self.store.audit(conn, now=self.clock(), actor=actor, action=action,
                         outcome=status, code=code, request_id=request_id, domain=domain)
        result = {"status": status, "code": code, "simulated": True}
        if request_id is not None:
            result["request_id"] = request_id
        if domain is not None:
            result["domain"] = domain
        return result

    def _invalid(self, action, code, actor=PRINCIPAL):
        with self.store.transaction() as conn:
            return self._event(conn, action, "denied", code, actor=actor)

    def lookup_domain(self, domain: str) -> dict:
        try:
            domain = normalized_domain(domain)
        except ValueError as exc:
            return self._invalid("lookup_domain", str(exc))
        with self.store.transaction() as conn:
            decision = self._decision("domain.lookup", "lookup", domain)
            if decision.effect != "allow":
                return self._event(conn, "lookup_domain", "denied", decision.reason, domain=domain)
            result = self._event(conn, "lookup_domain", "allowed", decision.reason, domain=domain)
            result["intelligence"] = FIXTURES.get(domain, {"rating": "unknown", "finding": "No synthetic fixture"})
            return result

    def request_domain_block(self, domain: str, reason: str) -> dict:
        try:
            domain, reason = normalized_domain(domain), normalized_reason(reason)
        except ValueError as exc:
            return self._invalid("request_domain_block", str(exc))
        with self.store.transaction() as conn:
            decision = self._decision("domain.block", "request", domain)
            # Even a policy that says allow at the proposal stage cannot trigger a write.
            if decision.effect != "require_approval":
                code = decision.reason if decision.effect == "deny" else "unexpected_policy_effect"
                return self._event(conn, "request_domain_block", "denied", code, domain=domain)
            now = self.clock()
            request_id = uuid.uuid4().hex
            conn.execute(
                "INSERT INTO requests(id,principal,domain,reason,status,created_at,expires_at) VALUES(?,?,?,?,?,?,?)",
                (request_id, PRINCIPAL, domain, reason, "pending", now, now + REQUEST_TTL),
            )
            result = self._event(conn, "request_domain_block", "pending_approval",
                                 decision.reason, request_id, domain)
            result["expires_at_epoch"] = now + REQUEST_TTL
            return result

    def operator_review(self, request_id: str, *, approve: bool) -> dict:
        """Trusted operator CLI only. Never registered as an MCP tool."""
        try:
            request_id = normalized_id(request_id)
        except ValueError as exc:
            return self._invalid("operator_review", str(exc), OPERATOR)
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            now = self.clock()
            if row is None or row["principal"] != PRINCIPAL:
                return self._event(conn, "operator_review", "denied", "request_not_found",
                                   request_id, actor=OPERATOR)
            if row["status"] != "pending" or row["expires_at"] <= now:
                return self._event(conn, "operator_review", "denied", "request_not_pending_or_expired",
                                   request_id, row["domain"], OPERATOR)
            if approve:
                until = min(row["expires_at"], now + APPROVAL_TTL)
                conn.execute("UPDATE requests SET status='approved', approved_until=?, approved_by=? WHERE id=?",
                             (until, OPERATOR, request_id))
                result = self._event(conn, "operator_review", "approved", "human_approved",
                                     request_id, row["domain"], OPERATOR)
                result["approved_until_epoch"] = until
                return result
            conn.execute("UPDATE requests SET status='rejected' WHERE id=?", (request_id,))
            return self._event(conn, "operator_review", "rejected", "human_rejected",
                               request_id, row["domain"], OPERATOR)

    def execute_approved_block(self, request_id: str) -> dict:
        try:
            request_id = normalized_id(request_id)
        except ValueError as exc:
            return self._invalid("execute_approved_block", str(exc))
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            if row is None or row["principal"] != PRINCIPAL:
                return self._event(conn, "execute_approved_block", "denied", "request_not_found", request_id)
            domain = row["domain"]
            now = self.clock()
            if row["status"] != "approved" or row["approved_by"] != OPERATOR:
                return self._event(conn, "execute_approved_block", "denied", "approval_required_or_consumed",
                                   request_id, domain)
            if row["expires_at"] <= now or row["approved_until"] is None or row["approved_until"] <= now:
                return self._event(conn, "execute_approved_block", "denied", "approval_expired", request_id, domain)

            # Authorization uses the immutable stored domain, not tool-supplied replacement arguments.
            decision = self._decision("domain.block", "execute", domain, "approved")
            if decision.effect != "allow":
                return self._event(conn, "execute_approved_block", "denied", decision.reason, request_id, domain)
            now = self.clock()
            if row["expires_at"] <= now or row["approved_until"] <= now:
                return self._event(conn, "execute_approved_block", "denied", "approval_expired", request_id, domain)
            # This reference lab has no external side effect: both operations are atomic in SQLite.
            cur = conn.execute("INSERT OR IGNORE INTO simulated_blocklist(domain,request_id,created_at) VALUES(?,?,?)",
                               (domain, request_id, now))
            conn.execute("UPDATE requests SET status='consumed', consumed_at=? WHERE id=?", (now, request_id))
            result = self._event(conn, "execute_approved_block", "executed",
                                 "simulated_block_added" if cur.rowcount else "already_simulated_blocked",
                                 request_id, domain)
            result["policy_reason"] = decision.reason
            return result
