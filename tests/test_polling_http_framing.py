from __future__ import annotations

import socket
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

from app import DashboardHandler


class _BodyReadingHandler(DashboardHandler):
    def _create_user(self) -> None:
        # Model an authenticated mutation without creating any accounts.
        if not self._require_session(api=True):
            return
        self.server.mutation_count += 1
        self._json({"received": self._read_json().get("value")})


class PollingFramingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _BodyReadingHandler)
        session = SimpleNamespace(session_id="synthetic-session")
        self.server.mutation_count = 0
        self.server.telemetry_runtime = SimpleNamespace(revalidate_session=lambda _session_id: session)
        self.server.context = SimpleNamespace(
            public_origin="https://dashboard.example.test",
            config=SimpleNamespace(dashboard_name="Dashboard", router_display_name="Router"),
            sessions=SimpleNamespace(
                get=lambda session_id, **_kwargs: session if session_id == "synthetic-session" else None
            ),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 3)
        self.addCleanup(self.server.shutdown)

    def exchange(self, request: bytes) -> bytes:
        with socket.create_connection(self.server.server_address, timeout=3) as connection:
            connection.settimeout(3)
            connection.sendall(request)
            parts = []
            while True:
                part = connection.recv(65536)
                if not part:
                    return b"".join(parts)
                parts.append(part)

    def test_early_rejections_close_before_interpreting_body_as_request(self) -> None:
        embedded = b"GET /healthz HTTP/1.1\r\nHost: local\r\n\r\n"
        for path, expected in ((b"/missing", b"404"), (b"/login", b"403"), (b"/api/admin/api-tokens", b"401")):
            with self.subTest(path=path):
                request = (
                    b"POST " + path + b" HTTP/1.1\r\nHost: local\r\nContent-Length: "
                    + str(len(embedded)).encode("ascii") + b"\r\n\r\n" + embedded
                )
                response = self.exchange(request)
                self.assertEqual(response.count(b"HTTP/1.1 "), 1)
                self.assertTrue(response.startswith(b"HTTP/1.1 " + expected))
                self.assertIn(b"connection: close\r\n", response.lower())
                self.assertNotIn(b'"status":"ok"', response)

    def test_fully_read_body_allows_normal_pipelined_request(self) -> None:
        body = b'{"value":"ok"}'
        request = (
            b"POST /api/users HTTP/1.1\r\nHost: local\r\nCookie: __Host-vpn_session=synthetic-session\r\nContent-Length: "
            + str(len(body)).encode("ascii") + b"\r\n\r\n" + body
            + b"GET /healthz HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n"
        )
        response = self.exchange(request)
        self.assertEqual(response.count(b"HTTP/1.1 200"), 2)
        self.assertIn(b'"received":"ok"', response)
        self.assertIn(b'"status":"ok"', response)
        self.assertEqual(self.server.mutation_count, 1)

    def test_empty_body_allows_normal_pipelined_request(self) -> None:
        response = self.exchange(
            b"POST /missing HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\n\r\n"
            b"GET /healthz HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n"
        )
        self.assertIn(b"HTTP/1.1 404", response)
        self.assertIn(b"HTTP/1.1 200", response)

    def test_early_rejection_does_not_wait_indefinitely_for_missing_body(self) -> None:
        started = time.monotonic()
        response = self.exchange(
            b"POST /missing HTTP/1.1\r\nHost: local\r\nContent-Length: 1000000\r\n\r\n"
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 404"))
        self.assertIn(b"connection: close\r\n", response.lower())
        self.assertLess(time.monotonic() - started, 2)

    def test_parser_error_after_keepalive_returns_a_response(self) -> None:
        response = self.exchange(
            b"POST /missing HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\n\r\n"
            b"GET / HTTP/1.1\r\n" + b"X-Test: value\r\n" * 101 + b"\r\n"
        )
        self.assertIn(b"HTTP/1.1 404", response)
        self.assertIn(b"HTTP/1.1 431", response)

    def test_ambiguous_transfer_encoding_closes_connection(self) -> None:
        response = self.exchange(
            b"POST /missing HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"0\r\n\r\nGET /healthz HTTP/1.1\r\nHost: local\r\n\r\n"
        )
        self.assertEqual(response.count(b"HTTP/1.1 "), 1)
        self.assertIn(b"connection: close\r\n", response.lower())

    def test_duplicate_lengths_close_even_when_first_is_zero(self) -> None:
        response = self.exchange(
            b"POST /missing HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\n"
            b"Content-Length: 37\r\n\r\nGET /healthz HTTP/1.1\r\nHost: local\r\n\r\n"
        )
        self.assertEqual(response.count(b"HTTP/1.1 "), 1)
        self.assertIn(b"connection: close\r\n", response.lower())

    def test_invalid_zero_lengths_close_before_pipelined_bytes(self) -> None:
        for value in (b"+0", b"-0", b"0 0"):
            with self.subTest(value=value):
                response = self.exchange(
                    b"POST /missing HTTP/1.1\r\nHost: local\r\nContent-Length: " + value
                    + b"\r\n\r\nGET /healthz HTTP/1.1\r\nHost: local\r\n\r\n"
                )
                self.assertEqual(response.count(b"HTTP/1.1 "), 1)
                self.assertIn(b"connection: close\r\n", response.lower())

    def test_ambiguous_framing_rejected_before_authenticated_mutation(self) -> None:
        body = b'{"value":"ok"}'
        invalid_headers = (
            b"Content-Length: 14\r\nTransfer-Encoding: chunked\r\n",
            b"Content-Length: 14\r\nContent-Length: 14\r\n",
            b"Content-Length: +14\r\n",
        )
        for headers in invalid_headers:
            with self.subTest(headers=headers):
                response = self.exchange(
                    b"POST /api/users HTTP/1.1\r\nHost: local\r\n"
                    b"Cookie: __Host-vpn_session=synthetic-session\r\n" + headers + b"\r\n" + body
                )
                self.assertTrue(response.startswith(b"HTTP/1.1 400"))
                self.assertIn(b"connection: close\r\n", response.lower())
                self.assertEqual(self.server.mutation_count, 0)

    def test_expect_continue_does_not_close_before_body_is_read(self) -> None:
        body = b'{"value":"ok"}'
        with socket.create_connection(self.server.server_address, timeout=3) as connection:
            connection.settimeout(3)
            connection.sendall(
                b"POST /api/users HTTP/1.1\r\nHost: local\r\nCookie: __Host-vpn_session=synthetic-session\r\nExpect: 100-continue\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n"
            )
            interim = connection.recv(4096)
            self.assertIn(b"HTTP/1.1 100 Continue", interim)
            self.assertNotIn(b"connection: close", interim.lower())
            connection.sendall(body + b"GET /healthz HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
            parts = []
            while True:
                part = connection.recv(65536)
                if not part:
                    break
                parts.append(part)
        self.assertEqual(b"".join(parts).count(b"HTTP/1.1 200"), 2)


if __name__ == "__main__":
    unittest.main()
