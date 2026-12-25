"""Regression checks for the loopback preview's role cookie headers."""
import http.client
import threading
import unittest
from unittest.mock import Mock
from http.server import ThreadingHTTPServer

from preview_theme import Preview


class PreviewCookieTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Preview)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, path, headers=None, method="GET"):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            body = response.read()
            return response.status, response.getheaders(), body
        finally:
            connection.close()

    def test_only_literal_role_cookies_are_sent(self):
        for role in ("owner", "operator", "viewer", "client"):
            with self.subTest(role=role):
                status, headers, _ = self.request("/?screen=" + role)
                self.assertEqual(status, 200)
                self.assertEqual([v for k, v in headers if k.lower() == "set-cookie"],
                                 ["preview_role=" + role + "; Path=/; SameSite=Strict; HttpOnly"])
        _, headers, _ = self.request("/api/session", method="DELETE")
        self.assertIn(("Set-Cookie", "preview_role=; Path=/; SameSite=Strict; HttpOnly"), headers)

    def test_injected_input_cannot_create_a_header(self):
        status, headers, _ = self.request("/?screen=owner%0d%0aX-Injected%3Ayes")
        self.assertEqual(status, 200)
        self.assertNotIn("x-injected", [key.lower() for key, _ in headers])
        self.assertNotIn("set-cookie", [key.lower() for key, _ in headers])

    def test_unknown_cookie_is_rejected_before_headers(self):
        handler = object.__new__(Preview)
        handler.send_response = Mock()
        with self.assertRaises(ValueError):
            handler.payload(b"x", "text/plain", cookie="owner\r\nX-Injected: yes")
        handler.send_response.assert_not_called()


if __name__ == "__main__":
    unittest.main()
