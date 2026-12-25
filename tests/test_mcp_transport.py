"""Real MCP stdio subprocess with an isolated mock OPA HTTP endpoint.

This test verifies packaging and tool transport, not the actual Rego runtime.
Port 8181 must be free in the test environment; skip rather than touching a live OPA.
"""

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from gateway_lab.gateway import Gateway
from gateway_lab.store import Store

ROOT = Path(__file__).resolve().parents[1]


class MockOPA(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["input"]
        if req["action"] == "domain.lookup":
            effect = "allow"
        elif req["stage"] == "request" and req["domain"] != "protected.example":
            effect = "require_approval"
        elif req["stage"] == "execute" and req["approval_state"] == "approved":
            effect = "allow"
        else:
            effect = "deny"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"result":{"effect":effect,"reason":"mock_policy"}}).encode())

    def log_message(self, *args):
        pass


class MCPTransportTest(unittest.TestCase):
    def test_end_to_end_stdio_simulation(self):
        try:
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 8181), MockOPA)
        except OSError:
            self.skipTest("Port 8181 in use; run this mock test with OPA stopped.")
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)

        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, DOA_GATEWAY_STATE_DIR=tmp)
            def client(*args):
                result = subprocess.run([sys.executable, str(ROOT / "client.py"), *args],
                                        cwd=ROOT, env=env, capture_output=True, text=True, timeout=25)
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout)
            tools = client("list")
            self.assertEqual({t["name"] for t in tools}, {
                "lookup_domain", "request_domain_block", "execute_approved_block"})
            self.assertEqual(client("lookup", "suspicious.example")["status"], "allowed")
            request = client("request", "suspicious.example", "synthetic")
            request_id = request["request_id"]
            self.assertEqual(request["status"], "pending_approval")
            self.assertEqual(client("execute", request_id)["status"], "denied")
            operator = Gateway(store=Store(Path(tmp) / "gateway.sqlite3"))
            self.assertEqual(operator.operator_review(request_id, approve=True)["status"], "approved")
            self.assertEqual(client("execute", request_id)["status"], "executed")
            self.assertEqual(client("execute", request_id)["status"], "denied")
            self.assertEqual(len(operator.store.snapshot("simulated_blocklist")), 1)


if __name__ == "__main__":
    unittest.main()
