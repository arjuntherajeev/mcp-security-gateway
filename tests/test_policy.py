import http.server
import json
import threading
import unittest

from gateway_lab.policy import OPAClient, DECISION_PATH


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.record = (self.path, json.loads(body))
        self.send_response(self.server.status)
        self.end_headers()
        self.wfile.write(self.server.body)

    def log_message(self, *args):
        pass


class PolicyClientTests(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.body = b'{"result":{"effect":"allow","reason":"test"}}'
        self.server.status = 200
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.client = OPAClient(port=self.server.server_port)

    def test_valid_response(self):
        self.assertEqual(self.client.decide({"test": "input"}).effect, "allow")
        self.assertEqual(self.server.record, (DECISION_PATH, {"input": {"test": "input"}}))

    def test_undefined_response(self):
        self.server.body = b'{}'
        self.assertEqual(self.client.decide({}).effect, "deny")

    def test_malformed_decisions(self):
        for body in (b'not json', b'{"result":true}', b'{"result":{"effect":"ALLOW","reason":"x"}}',
                     b'{"result":{"effect":[],"reason":"x"}}', b'{"result":{"effect":"allow","reason":null}}'):
            self.server.body = body
            self.assertEqual(self.client.decide({}).effect, "deny")

    def test_error_status(self):
        self.server.status = 500
        self.assertEqual(self.client.decide({}).effect, "deny")

    def test_redirect_is_denied(self):
        self.server.status = 302
        self.assertEqual(self.client.decide({}).effect, "deny")

    def test_overlarge_body(self):
        self.server.body = b" " * 20000
        self.assertEqual(self.client.decide({}).effect, "deny")


if __name__ == "__main__":
    unittest.main()
