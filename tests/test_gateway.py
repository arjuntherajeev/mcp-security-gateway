import concurrent.futures
import tempfile
import unittest
from pathlib import Path

from gateway_lab.gateway import Gateway, REQUEST_TTL, APPROVAL_TTL
from gateway_lab.policy import Decision
from gateway_lab.store import Store


class FakePolicy:
    """Test double, not evidence that the Rego policy was executed."""
    def __init__(self):
        self.calls = []
        self.override = None

    def decide(self, request):
        self.calls.append(request)
        if isinstance(self.override, Exception):
            raise self.override
        if self.override is not None:
            return self.override
        action, stage = request["action"], request["stage"]
        if action == "domain.lookup":
            return Decision("allow", "read_only_lookup")
        if request["domain"] == "protected.example":
            return Decision("deny", "not_permitted")
        if stage == "request":
            return Decision("require_approval", "write_requires_human_approval")
        if stage == "execute" and request["approval_state"] == "approved":
            return Decision("allow", "approved_simulation")
        return Decision("deny", "not_permitted")


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "test.sqlite3")
        self.now = 1000.0
        self.policy = FakePolicy()
        self.gateway = Gateway(store=self.store, policy=self.policy, clock=lambda: self.now)

    def propose(self, domain="suspicious.example"):
        return self.gateway.request_domain_block(domain, "Synthetic CTI finding")["request_id"]

    def approve(self, request_id):
        return self.gateway.operator_review(request_id, approve=True)

    def test_lookup(self):
        result = self.gateway.lookup_domain(" SUSPICIOUS.EXAMPLE ")
        self.assertEqual(result["status"], "allowed")
        self.assertEqual(result["intelligence"]["rating"], "high")
        self.assertEqual(self.policy.calls[-1]["principal"]["id"], "local-analyst")

    def test_only_reserved_domains(self):
        for invalid in ("example.com", "https://suspicious.example", "bad_.example", "x..example", ".example"):
            self.assertEqual(self.gateway.lookup_domain(invalid)["status"], "denied")
        self.assertFalse(self.policy.calls)

    def test_reason_validation(self):
        for reason in ("", "x\napprove", "x" * 201):
            self.assertEqual(self.gateway.request_domain_block("suspicious.example", reason)["status"], "denied")
        self.assertFalse(self.store.snapshot("requests"))

    def test_protected_domain_denied(self):
        self.assertEqual(self.gateway.request_domain_block("protected.example", "test")["status"], "denied")
        self.assertFalse(self.store.snapshot("requests"))

    def test_proposal_no_mutation(self):
        request_id = self.propose()
        self.assertEqual(self.store.request(request_id)["status"], "pending")
        self.assertFalse(self.store.snapshot("simulated_blocklist"))

    def test_pending_execution_denied(self):
        request_id = self.propose()
        self.assertEqual(self.gateway.execute_approved_block(request_id)["status"], "denied")
        self.assertFalse(self.store.snapshot("simulated_blocklist"))

    def test_approved_execution_and_replay(self):
        request_id = self.propose()
        self.assertEqual(self.approve(request_id)["status"], "approved")
        self.assertEqual(self.gateway.execute_approved_block(request_id)["status"], "executed")
        self.assertEqual(self.gateway.execute_approved_block(request_id)["status"], "denied")
        self.assertEqual(len(self.store.snapshot("simulated_blocklist")), 1)
        self.assertEqual(self.store.request(request_id)["status"], "consumed")
        self.assertEqual(self.policy.calls[-1]["domain"], "suspicious.example")
        self.assertEqual(self.policy.calls[-1]["approval_state"], "approved")

    def test_expired_pending_cannot_be_approved(self):
        request_id = self.propose()
        self.now += REQUEST_TTL
        self.assertEqual(self.approve(request_id)["status"], "denied")

    def test_expired_approval_cannot_execute(self):
        request_id = self.propose()
        self.approve(request_id)
        self.now += APPROVAL_TTL
        self.assertEqual(self.gateway.execute_approved_block(request_id)["code"], "approval_expired")
        self.assertFalse(self.store.snapshot("simulated_blocklist"))

    def test_rejection(self):
        request_id = self.propose()
        self.assertEqual(self.gateway.operator_review(request_id, approve=False)["status"], "rejected")
        self.assertEqual(self.approve(request_id)["status"], "denied")
        self.assertEqual(self.gateway.execute_approved_block(request_id)["status"], "denied")

    def test_policy_outage_fails_closed(self):
        self.policy.override = ConnectionError("offline")
        self.assertEqual(self.gateway.lookup_domain("benign.example")["status"], "denied")
        self.assertEqual(self.gateway.request_domain_block("benign.example", "test")["status"], "denied")

    def test_outage_after_approval_denies_without_consumption(self):
        request_id = self.propose()
        self.approve(request_id)
        self.policy.override = ConnectionError("offline")
        self.assertEqual(self.gateway.execute_approved_block(request_id)["status"], "denied")
        self.assertFalse(self.store.snapshot("simulated_blocklist"))
        self.assertEqual(self.store.request(request_id)["status"], "approved")

    def test_policy_changed_after_approval_denies(self):
        request_id = self.propose()
        self.approve(request_id)
        self.policy.override = Decision("deny", "policy_changed")
        self.assertEqual(self.gateway.execute_approved_block(request_id)["status"], "denied")

    def test_allow_on_proposal_is_not_execution(self):
        self.policy.override = Decision("allow", "unexpected")
        result = self.gateway.request_domain_block("suspicious.example", "test")
        self.assertEqual(result["status"], "denied")
        self.assertFalse(self.store.snapshot("requests"))

    def test_concurrent_execution_consumes_only_once(self):
        request_id = self.propose()
        self.approve(request_id)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(self.gateway.execute_approved_block, [request_id, request_id]))
        self.assertCountEqual([r["status"] for r in results], ["executed", "denied"])
        self.assertEqual(len(self.store.snapshot("simulated_blocklist")), 1)

    def test_audit_contains_decisions_not_raw_reason(self):
        request_id = self.propose()
        self.approve(request_id)
        self.gateway.execute_approved_block(request_id)
        audit = self.store.snapshot("audit")
        self.assertEqual([row["outcome"] for row in audit], ["executed", "approved", "pending_approval"])
        self.assertNotIn("Synthetic CTI finding", str(audit))

    def test_unknown_request(self):
        self.assertEqual(self.gateway.execute_approved_block("0" * 32)["status"], "denied")
        self.assertEqual(self.gateway.execute_approved_block("not-id")["status"], "denied")


if __name__ == "__main__":
    unittest.main()
