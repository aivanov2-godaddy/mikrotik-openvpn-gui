from __future__ import annotations

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import URLError
from urllib.request import Request, build_opener

from scripts.promote_routeros_release import _ready_probe
from scripts.collect_release_acceptance import _get


REVISION = "a" * 40
READY = json.dumps({"status": "ready", "revision": REVISION}).encode()


@contextmanager
def local_server(handler: type[BaseHTTPRequestHandler], *, tls: ssl.SSLContext | None = None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def proxy_environment(proxy_url: str) -> dict[str, str]:
    # Preserve OS/runtime settings but eliminate every inherited proxy value.
    env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
    env.update({"http_proxy": proxy_url, "HTTP_PROXY": proxy_url,
                "https_proxy": proxy_url, "HTTPS_PROXY": proxy_url, "no_proxy": "", "NO_PROXY": ""})
    return env


class ReadinessRoutingTests(unittest.TestCase):
    def test_http_probe_ignores_environment_proxy_even_if_it_spoofs_readiness(self) -> None:
        hits = {"target": 0, "proxy": 0}

        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                hits["target"] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(READY)

            def log_message(self, *_):
                pass

        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                hits["proxy"] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(READY)

            def log_message(self, *_):
                pass

        with local_server(Target) as target, local_server(Proxy) as proxy:
            url = f"http://127.0.0.1:{target.server_port}/readyz"
            proxy_url = f"http://127.0.0.1:{proxy.server_port}"
            env = proxy_environment(proxy_url)
            with patch.dict(os.environ, env, clear=True):
                # Positive control: normal urllib proxy discovery reaches the
                # fake proxy even though the direct target is also ready.
                with build_opener().open(Request(url), timeout=3) as response:
                    self.assertEqual(response.read(), READY)
                self.assertEqual(hits, {"target": 0, "proxy": 1})
                # Only the test permits loopback and an ephemeral HTTP port;
                # production URL validation remains in force.
                with patch("scripts.promote_routeros_release._safe_ready_url"):
                    self.assertTrue(_ready_probe(url, REVISION, 3, None))
                self.assertEqual(hits, {"target": 1, "proxy": 1})

    def test_https_probe_ignores_proxy_and_still_verifies_tls_and_rejects_redirects(self) -> None:
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl is unavailable for temporary TLS test certificate")
        hits = {"target": 0, "proxy": 0}
        redirect = False

        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                hits["target"] += 1
                self.send_response(302 if redirect else 200)
                if redirect:
                    self.send_header("Location", "/another-path")
                self.end_headers()
                if not redirect:
                    self.wfile.write(READY)

            def log_message(self, *_):
                pass

        class Proxy(BaseHTTPRequestHandler):
            def do_CONNECT(self):
                hits["proxy"] += 1
                self.send_response(502)
                self.end_headers()

            def log_message(self, *_):
                pass

        with tempfile.TemporaryDirectory() as temporary:
            certificate = Path(temporary) / "test-cert.pem"
            key = Path(temporary) / "test-key.pem"
            config = Path(temporary) / "openssl.cnf"
            config.write_text("[req]\ndistinguished_name = dn\n[dn]\n", encoding="ascii")
            subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(key), "-out", str(certificate), "-days", "1",
                 "-config", str(config), "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                check=True, capture_output=True, timeout=30,
            )
            unrelated_certificate = Path(temporary) / "unrelated-cert.pem"
            unrelated_key = Path(temporary) / "unrelated-key.pem"
            subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(unrelated_key), "-out", str(unrelated_certificate), "-days", "1",
                 "-config", str(config), "-subj", "/CN=unrelated", "-addext", "subjectAltName=DNS:unrelated"],
                check=True, capture_output=True, timeout=30,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(certificate, key)
            with local_server(Target, tls=context) as target, local_server(Proxy) as proxy:
                url = f"https://localhost:{target.server_port}/readyz"
                proxy_url = f"http://127.0.0.1:{proxy.server_port}"
                env = proxy_environment(proxy_url)
                with patch.dict(os.environ, env, clear=True):
                    # The normal urllib path tries CONNECT through the proxy.
                    with self.assertRaises((URLError, OSError)):
                        build_opener().open(Request(url), timeout=3)
                    self.assertEqual(hits, {"target": 0, "proxy": 1})
                    ca_pem = certificate.read_text(encoding="ascii")
                    self.assertTrue(_ready_probe(url, REVISION, 3, ca_pem))
                    self.assertEqual(hits, {"target": 1, "proxy": 1})
                    # The certificate has a DNS SAN only, not an IP SAN.
                    self.assertFalse(_ready_probe(f"https://127.0.0.1:{target.server_port}/readyz", REVISION, 3, ca_pem))
                    self.assertEqual(hits, {"target": 1, "proxy": 1})
                    wrong_ca = unrelated_certificate.read_text(encoding="ascii")
                    self.assertFalse(_ready_probe(url, REVISION, 3, wrong_ca))
                    self.assertEqual(hits, {"target": 1, "proxy": 1})
                    redirect = True
                    self.assertFalse(_ready_probe(url, REVISION, 3, ca_pem))
                    self.assertEqual(hits, {"target": 2, "proxy": 1})


class AcceptanceRoutingTests(unittest.TestCase):
    def test_collector_http_probe_reaches_target_not_ambient_proxy(self) -> None:
        hits = {"target": 0, "proxy": 0}

        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                hits["target"] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"target-response")
            def log_message(self, *_):
                pass

        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                hits["proxy"] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"proxy-response")
            def log_message(self, *_):
                pass

        with local_server(Target) as target, local_server(Proxy) as proxy:
            url = f"http://127.0.0.1:{target.server_port}/readyz"
            env = proxy_environment(f"http://127.0.0.1:{proxy.server_port}")
            with patch.dict(os.environ, env, clear=True):
                with build_opener().open(Request(url), timeout=3) as response:
                    self.assertEqual(response.read(), b"proxy-response")
                self.assertEqual(hits, {"target": 0, "proxy": 1})
                self.assertEqual(_get(url, timeout=3), (200, b"target-response"))
                self.assertEqual(hits, {"target": 1, "proxy": 1})

    def test_collector_https_preserves_tls_hostname_and_redirect_checks(self) -> None:
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl is unavailable for temporary TLS test certificate")
        hits = {"target": 0, "proxy": 0}
        redirect = False

        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                hits["target"] += 1
                self.send_response(302 if redirect else 200)
                if redirect:
                    self.send_header("Location", "/another-path")
                self.end_headers()
                if not redirect:
                    self.wfile.write(READY)
            def log_message(self, *_):
                pass

        class Proxy(BaseHTTPRequestHandler):
            def do_CONNECT(self):
                hits["proxy"] += 1
                self.send_response(502)
                self.end_headers()
            def log_message(self, *_):
                pass

        with tempfile.TemporaryDirectory() as temporary:
            cert = Path(temporary) / "test-cert.pem"
            key = Path(temporary) / "test-key.pem"
            config = Path(temporary) / "openssl.cnf"
            config.write_text("[req]\ndistinguished_name = dn\n[dn]\n", encoding="ascii")
            subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                 "-out", str(cert), "-days", "1", "-config", str(config), "-subj", "/CN=localhost",
                 "-addext", "subjectAltName=DNS:localhost"],
                check=True, capture_output=True, timeout=30,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            with local_server(Target, tls=context) as target, local_server(Proxy) as proxy:
                url = f"https://localhost:{target.server_port}/readyz"
                env = proxy_environment(f"http://127.0.0.1:{proxy.server_port}")
                env["SSL_CERT_FILE"] = str(cert)
                with patch.dict(os.environ, env, clear=True):
                    with self.assertRaises((URLError, OSError)):
                        build_opener().open(Request(url), timeout=3)
                    self.assertEqual(hits, {"target": 0, "proxy": 1})
                    self.assertEqual(_get(url, timeout=3), (200, READY))
                    self.assertEqual(hits, {"target": 1, "proxy": 1})
                    self.assertEqual(_get(f"https://127.0.0.1:{target.server_port}/readyz", timeout=3), (0, b""))
                    self.assertEqual(hits, {"target": 1, "proxy": 1})
                    redirect = True
                    self.assertEqual(_get(url, timeout=3), (302, b""))
                    self.assertEqual(hits, {"target": 2, "proxy": 1})
                # The generated test certificate is not a trusted system CA.
                env.pop("SSL_CERT_FILE")
                with patch.dict(os.environ, env, clear=True):
                    self.assertEqual(_get(url, timeout=3), (0, b""))
                    self.assertEqual(hits, {"target": 2, "proxy": 1})


if __name__ == "__main__":
    unittest.main()
