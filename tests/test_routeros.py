from __future__ import annotations

import io
import json
import threading
import unittest
import urllib.error
import urllib.request
from http import HTTPStatus
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from unittest.mock import patch

from config import ConfigurationError, OpenVPNTopology
from routeros import (
    ProvisionedProfile,
    RouterOSClient,
    RouterOSCredentials,
    RouterOSError,
    _project_routeros_fields,
    harden_profile,
)
from profile_crypto import _pem_marker
from routeros_binary import RouterOSReply
from tests.mock_routeros import MockRouterOS


TEST_TOPOLOGY = OpenVPNTopology(
    ppp_profile="vpn-full-tunnel",
    server_name="vpn-server",
    ca_name="vpn-ca",
    host="vpn.example.test",
    server_identity="vpn.example.test",
    lan_cidr="192.0.2.0/24",
    router_dns="192.0.2.1",
)


def _mock_routeros_client(base_url: str, **kwargs: Any) -> RouterOSClient:
    return RouterOSClient(
        base_url,
        allow_insecure_loopback_for_tests=True,
        **kwargs,
    )


class RouterOSClientTests(unittest.TestCase):
    def test_routeros_reply_projection_drops_unrequested_properties(self) -> None:
        attributes = {
            "name": "operator-test",
            "group": "admin",
            "disabled": "no",
            "password": "unrequested-sentinel",
        }

        self.assertEqual(
            _project_routeros_fields(attributes, ("name", "group", "disabled")),
            {"name": "operator-test", "group": "admin", "disabled": "no"},
        )

    def test_fresh_admin_role_uses_narrow_tls_api_queries_and_closes_connection(self) -> None:
        credentials = RouterOSCredentials("operator-test", "routerpass")
        calls: list[tuple[str, tuple[str, ...]]] = []
        connection_instances: list[Any] = []

        class FakeConnection:
            def __init__(self, host: str, **kwargs: Any) -> None:
                self.host = host
                self.kwargs = kwargs
                self.closed = False
                connection_instances.append(self)

            def connect(self, username: str, password: str) -> None:
                self.username = username
                self.password = password

            def execute(self, path: str, *, query: tuple[str, ...]) -> list[RouterOSReply]:
                calls.append((path, query))
                if path == "/user/print":
                    return [RouterOSReply("re", {"name": "operator-test", "group": "admin", "disabled": "no"})]
                return [RouterOSReply("re", {"name": "admin", "policy": "local,read,write,api,rest-api,!telnet"})]

            def close(self) -> None:
                self.closed = True

        with patch("routeros.ssl.create_default_context") as create_context:
            client = RouterOSClient(
                "https://router.example.test/rest",
                ca_file="C:/private/router-ca.crt",
                api_ssl_port=9729,
            )
        create_context.assert_called_once_with(cafile="C:/private/router-ca.crt")
        with patch("routeros_binary.RouterOSBinaryConnection", FakeConnection):
            self.assertEqual(client.get_admin_role_fresh(credentials), "administrator")
            self.assertEqual(client.get_admin_role_fresh(credentials), "administrator")

        self.assertEqual(len(connection_instances), 2)
        for connection in connection_instances:
            self.assertEqual(connection.host, "router.example.test")
            self.assertEqual(connection.kwargs, {"port": 9729, "ca_file": "C:/private/router-ca.crt", "timeout": 15})
            self.assertEqual(connection.username, credentials.username)
            self.assertEqual(connection.password, credentials.password)
            self.assertTrue(connection.closed)
        self.assertEqual(
            calls,
            [
                ("/user/print", (".proplist=name,group,disabled", "?name=operator-test")),
                ("/user/group/print", (".proplist=name,policy", "?name=admin")),
            ] * 2,
        )

    def test_fresh_admin_role_observes_policy_changes_on_next_connection(self) -> None:
        credentials = RouterOSCredentials("owner-test", "routerpass")
        policy = ["read,write,policy,api,rest-api"]

        class FakeConnection:
            def __init__(self, *_args: Any, **_kwargs: Any) -> None:
                return None

            def connect(self, *_args: Any) -> None:
                return None

            def execute(self, path: str, *, query: tuple[str, ...]) -> list[RouterOSReply]:
                if path == "/user/print":
                    return [RouterOSReply("re", {"name": "owner-test", "group": "owner", "disabled": "no"})]
                return [RouterOSReply("re", {"name": "owner", "policy": policy[0]})]

            def close(self) -> None:
                return None

        client = RouterOSClient("https://router.example.test/rest")
        with patch("routeros_binary.RouterOSBinaryConnection", FakeConnection):
            self.assertEqual(client.get_admin_role_fresh(credentials), "owner")
            policy[0] = "read"
            self.assertEqual(client.get_admin_role_fresh(credentials), "read_only")

    def test_fresh_admin_role_fails_closed_and_redacts_binary_api_errors(self) -> None:
        credentials = RouterOSCredentials("owner-test", "routerpass")

        class FailedConnection:
            def __init__(self, *_args: Any, **_kwargs: Any) -> None:
                self.closed = False

            def connect(self, *_args: Any) -> None:
                raise RouterOSError("sensitive transport details")

            def close(self) -> None:
                self.closed = True

        instances: list[FailedConnection] = []

        class TrackingFailedConnection(FailedConnection):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                instances.append(self)

        client = RouterOSClient("https://router.example.test/rest")
        with patch("routeros_binary.RouterOSBinaryConnection", TrackingFailedConnection):
            self.assertIsNone(client.get_admin_role_fresh(credentials))
            with self.assertRaisesRegex(RouterOSError, "could not be verified") as raised:
                client.get_admin_role_fresh(credentials, raise_on_error=True)
        self.assertNotIn("sensitive transport details", str(raised.exception))
        self.assertTrue(all(connection.closed for connection in instances))

    def test_fresh_admin_role_fails_closed_for_missing_disabled_or_unreadable_user(self) -> None:
        credentials = RouterOSCredentials("operator-test", "routerpass")
        user_records = [
            None,
            {"name": "operator-test", "group": "admin", "disabled": "yes"},
            {"name": "operator-test", "group": "admin", "disabled": "no"},
        ]
        policies = ["read", "read", "write,api,rest-api"]

        class FakeConnection:
            def __init__(self, *_args: Any, **_kwargs: Any) -> None:
                return None

            def connect(self, *_args: Any) -> None:
                return None

            def execute(self, path: str, *, query: tuple[str, ...]) -> list[RouterOSReply]:
                if path == "/user/print":
                    return [] if user_records[0] is None else [RouterOSReply("re", user_records[0])]
                return [RouterOSReply("re", {"name": "admin", "policy": policies[0]})]

            def close(self) -> None:
                return None

        client = RouterOSClient("https://router.example.test/rest")
        with patch("routeros_binary.RouterOSBinaryConnection", FakeConnection):
            for index in range(3):
                with self.subTest(index=index):
                    self.assertIsNone(client.get_admin_role_fresh(credentials))
                    user_records.append(user_records.pop(0))
                    policies.append(policies.pop(0))

    def test_fresh_admin_role_fails_closed_when_refresh_capacity_is_full(self) -> None:
        client = RouterOSClient("https://router.example.test/rest", timeout=0.01)
        credentials = RouterOSCredentials("operator-test", "routerpass")
        with patch("routeros._ROUTEROS_ROLE_REFRESH_SLOTS", threading.BoundedSemaphore(0)):
            self.assertIsNone(client.get_admin_role_fresh(credentials))
            with self.assertRaisesRegex(RouterOSError, "capacity is temporarily exhausted") as raised:
                client.get_admin_role_fresh(credentials, raise_on_error=True)
        self.assertEqual(raised.exception.failure_kind, "capacity_limited")

    def test_rest_client_rejects_non_loopback_cleartext_urls(self) -> None:
        for url in (
            "http://router.example.test/rest",
            "http://192.0.2.1/rest",
        ):
            for allow_test_override in (False, True):
                with self.subTest(url=url, allow_test_override=allow_test_override):
                    with self.assertRaisesRegex(ConfigurationError, "requires HTTPS"):
                        RouterOSClient(
                            url,
                            allow_insecure_loopback_for_tests=allow_test_override,
                        )

    def test_loopback_http_requires_explicit_test_opt_in(self) -> None:
        url = "http://127.0.0.1:8080/rest"
        with self.assertRaisesRegex(ConfigurationError, "requires HTTPS"):
            RouterOSClient(url)

        client = RouterOSClient(url, allow_insecure_loopback_for_tests=True)
        self.assertIsNone(client.ssl_context)

    def test_rest_response_body_is_bounded_without_content_length(self) -> None:
        class LargeResponseHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"x" * 64)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), LargeResponseHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        read_sizes: list[int | None] = []
        original_read = HTTPResponse.read

        def record_read(response: HTTPResponse, amount: int | None = None) -> bytes:
            read_sizes.append(amount)
            return original_read(response, amount)

        try:
            client = RouterOSClient(
                f"http://127.0.0.1:{server.server_port}/rest",
                allow_insecure_loopback_for_tests=True,
            )
            with patch("http.client.HTTPResponse.read", new=record_read):
                with patch("routeros.MAX_ROUTEROS_RESPONSE_BYTES", 16):
                    with self.assertRaises(RouterOSError) as raised:
                        client._request(
                            "GET",
                            "/system/resource",
                            RouterOSCredentials("admin", "routerpass"),
                        )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.assertEqual(read_sizes, [17])
        self.assertEqual(raised.exception.failure_kind, "response_too_large")
        self.assertNotIn("xxxxxxxx", str(raised.exception))

    def test_rest_request_capacity_limits_concurrent_body_parsing(self) -> None:
        slots = threading.BoundedSemaphore(1)
        slots.acquire()
        client = RouterOSClient("https://router.example.test/rest", timeout=0.01)
        credentials = RouterOSCredentials("admin", "routerpass")

        with patch("routeros._ROUTEROS_REST_REQUEST_SLOTS", slots):
            with patch.object(client, "_request_with_slot") as request:
                with self.assertRaises(RouterOSError) as raised:
                    client._request("GET", "/system/resource", credentials)

        slots.release()
        self.assertEqual(raised.exception.failure_kind, "capacity_limited")
        request.assert_not_called()

    def test_rest_request_releases_capacity_when_request_fails(self) -> None:
        slots = threading.BoundedSemaphore(1)
        client = RouterOSClient("https://router.example.test/rest", timeout=0.01)

        with patch("routeros._ROUTEROS_REST_REQUEST_SLOTS", slots):
            with patch.object(client, "_request_with_slot", side_effect=RuntimeError("failure")):
                with self.assertRaisesRegex(RuntimeError, "failure"):
                    client._request(
                        "GET",
                        "/system/resource",
                        RouterOSCredentials("admin", "routerpass"),
                    )
            acquired = slots.acquire(blocking=False)
            if acquired:
                slots.release()

        self.assertTrue(acquired)

    def test_routeros_credentials_are_not_forwarded_to_redirect_target(self) -> None:
        forwarded_authorization: list[str | None] = []
        target_url = ""

        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", target_url)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        class TargetHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                forwarded_authorization.append(self.headers.get("Authorization"))
                payload = b"[]"
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                return

        redirect_server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        target_server = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
        target_url = f"http://127.0.0.1:{target_server.server_port}/capture"
        servers = (redirect_server, target_server)
        threads = [
            threading.Thread(target=server.serve_forever, daemon=True)
            for server in servers
        ]
        for thread in threads:
            thread.start()
        try:
            client = RouterOSClient(
                f"http://127.0.0.1:{redirect_server.server_port}/rest",
                allow_insecure_loopback_for_tests=True,
            )
            with self.assertRaises(RouterOSError) as raised:
                client._request(
                    "GET",
                    "/redirect",
                    RouterOSCredentials("admin", "redirect-test-password"),
                )
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=2)

        self.assertEqual(raised.exception.status, 302)
        self.assertEqual(forwarded_authorization, [])

    def test_routeros_credentials_repr_omits_password(self) -> None:
        credentials = RouterOSCredentials("operator", "router-password-sentinel")

        rendered = repr(credentials)

        self.assertIn("operator", rendered)
        self.assertNotIn("router-password-sentinel", rendered)
        self.assertNotIn("password=", rendered)

    def test_provisioned_profile_repr_omits_private_profile_bytes(self) -> None:
        profile = ProvisionedProfile(
            profile=b"private-profile-sentinel",
            certificate_id="cert1",
            certificate_name="vpn-client",
            fingerprint="00:11:22:33",
        )

        rendered = repr(profile)

        self.assertIn("vpn-client", rendered)
        self.assertNotIn("private-profile-sentinel", rendered)

    def test_certificate_settings_rejects_stale_malformed_missing_or_wrong_ca_crls(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            mock.state.certificate_settings[0].update({
                "crl-download": "true",
                "crl-use": "true",
                "crl-store": "system",
            })
            mock.state.certificates["*CA"]["trusted"] = "no"

            invalid_crls = {
                "stale expiry": [{
                    "cert": "vpn-ca",
                    "revoked": "0",
                    "next-update": "2000-01-01 00:00:00",
                }],
                "malformed expiry": [{
                    "cert": "vpn-ca",
                    "revoked": "0",
                    "next-update": "not-a-routeros-date",
                }],
                "missing expiry": [{
                    "cert": "vpn-ca",
                    "revoked": "0",
                }],
                "different CA": [{
                    "cert": "another-ca",
                    "revoked": "0",
                    "next-update": "2036-08-03 00:00:00",
                }],
            }

            for case, crls in invalid_crls.items():
                with self.subTest(case=case):
                    mock.state.certificate_crls = crls
                    settings = client.get_certificate_settings(credentials)
                    self.assertFalse(settings["downloaded_ovpn_ca_crl_current"])
                    self.assertFalse(settings["router_hosted_ovpn_ca_crl"])
                    self.assertFalse(settings["crl_ready"])

    def test_admin_role_lookup_fails_closed_for_unknown_disabled_or_unavailable_accounts(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            self.assertEqual(client.get_admin_role(credentials), "owner")

            mock.state.admin_group = "read"
            self.assertEqual(client.get_admin_role(credentials), "read_only")
            self.assertIsNone(client.get_admin_role(RouterOSCredentials("missing", "routerpass")))

            mock.state.admin_group = "full"
            mock.state.admin_disabled = True
            self.assertIsNone(client.get_admin_role(credentials))

            mock.state.admin_disabled = False
            for status in (401, 403, 503):
                with self.subTest(status=status):
                    mock.state.admin_user_read_error = status
                    self.assertIsNone(client.get_admin_role(credentials))
            mock.state.admin_user_read_error = 503
            with self.assertRaises(RouterOSError):
                client.get_admin_role(credentials, raise_on_error=True)

    def test_admin_role_lookup_fails_closed_when_user_endpoint_is_unsupported(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            mock.state.admin_user_read_error = 404

            self.assertIsNone(client.get_admin_role(credentials))

    def test_admin_role_lookup_fails_closed_when_group_is_missing_or_empty(self) -> None:
        client = RouterOSClient("https://router.example.test", topology=TEST_TOPOLOGY)
        credentials = RouterOSCredentials("admin", "routerpass")
        for record in (
            {"name": "admin", "disabled": "no"},
            {"name": "admin", "group": "", "disabled": "no"},
            {"name": "admin", "group": None, "disabled": "no"},
        ):
            with self.subTest(record=record), patch.object(client, "_request", return_value=[record]):
                self.assertEqual(client.get_admin_role(credentials), "read_only")

    def test_admin_role_lookup_requires_explicit_enabled_status(self) -> None:
        client = RouterOSClient("https://router.example.test", topology=TEST_TOPOLOGY)
        credentials = RouterOSCredentials("admin", "routerpass")
        records = (
            {"name": "admin", "group": "full"},
            {"name": "admin", "group": "full", "disabled": ""},
            {"name": "admin", "group": "full", "disabled": "unknown"},
            {"name": "admin", "group": "full", "disabled": "maybe"},
            {"name": "admin", "group": "full", "disabled": "yes"},
            {"name": "admin", "group": "full", "disabled": "true"},
        )

        for record in records:
            with self.subTest(record=record), patch.object(client, "_request", return_value=[record]):
                self.assertIsNone(client.get_admin_role(credentials))

    def test_admin_role_lookup_accepts_routeros_enabled_status_encodings(self) -> None:
        client = RouterOSClient("https://router.example.test", topology=TEST_TOPOLOGY)
        credentials = RouterOSCredentials("admin", "routerpass")
        full_policy = "local,telnet,ssh,ftp,reboot,read,write,policy,test,winbox,password,web,sniff,sensitive,api,rest-api,romon"

        for status in ("no", "false"):
            record = {"name": "admin", "group": "full", "disabled": status}
            def response(_method: str, path: str, *_args: Any, **_kwargs: Any) -> list[dict[str, str]]:
                if path == "/user":
                    return [record]
                if path == "/user/group":
                    return [{"name": "full", "policy": full_policy}]
                return []

            with self.subTest(status=status), patch.object(client, "_request", side_effect=response):
                self.assertEqual(client.get_admin_role(credentials), "owner")

    def test_builtin_full_group_downgrades_when_effective_policy_is_restricted(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            mock.state.user_groups = [{"name": "full", "policy": "read,api,rest-api"}]

            self.assertEqual(
                client.get_admin_role(RouterOSCredentials("admin", "routerpass")),
                "read_only",
            )

    def test_builtin_write_group_downgrades_when_effective_policy_is_restricted(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            mock.state.admin_group = "write"
            mock.state.user_groups = [{
                "name": "write",
                "policy": "read,api,rest-api,!write",
            }]

            self.assertEqual(client.get_admin_role(credentials), "read_only")

            mock.state.user_groups = [{
                "name": "write",
                "policy": "read,write,api,rest-api,!policy",
            }]
            self.assertEqual(client.get_admin_role(credentials), "administrator")

    def test_custom_role_group_read_failure_or_missing_record_fails_closed(self) -> None:
        client = RouterOSClient("https://router.example.test", topology=TEST_TOPOLOGY)
        credentials = RouterOSCredentials("admin", "routerpass")

        def missing_group(_method: str, path: str, *_args: Any, **_kwargs: Any) -> list[dict[str, str]]:
            if path == "/user":
                return [{"name": "admin", "group": "owner", "disabled": "no"}]
            return []

        with patch.object(client, "_request", side_effect=missing_group):
            self.assertEqual(client.get_admin_role(credentials), "read_only")

        def unavailable_group(_method: str, path: str, *_args: Any, **_kwargs: Any) -> list[dict[str, str]]:
            if path == "/user":
                return [{"name": "admin", "group": "owner", "disabled": "no"}]
            raise RouterOSError("unavailable")

        with patch.object(client, "_request", side_effect=unavailable_group):
            self.assertEqual(client.get_admin_role(credentials), "read_only")
            with self.assertRaisesRegex(RouterOSError, "group permissions"):
                client.get_admin_role(credentials, raise_on_error=True)

    def test_rest_client_refuses_to_disable_tls_certificate_verification(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "cannot be disabled"):
            RouterOSClient("https://router.example.test/rest", insecure_tls=True)

    def test_custom_routeros_owner_group_requires_effective_admin_policies(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            mock.state.admin_group = "owner"
            mock.state.user_groups = [{"name": "owner", "policy": "read,api,rest-api"}]

            self.assertEqual(client.get_admin_role(credentials), "read_only")

            mock.state.user_groups = [{
                "name": "owner",
                "policy": "read,write,policy,api,rest-api,!write",
            }]
            self.assertEqual(client.get_admin_role(credentials), "read_only")

            mock.state.user_groups = [{
                "name": "owner",
                "policy": "read,write,policy,api,rest-api,!ftp",
            }]
            self.assertEqual(client.get_admin_role(credentials), "owner")

    def test_custom_routeros_admin_group_requires_effective_read_write_api_policies(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            mock.state.admin_group = "administrator"
            mock.state.user_groups = [{"name": "administrator", "policy": "read,api,rest-api"}]

            self.assertEqual(client.get_admin_role(credentials), "read_only")

            mock.state.user_groups = [{
                "name": "administrator",
                "policy": "read,write,api,rest-api,!policy",
            }]
            self.assertEqual(client.get_admin_role(credentials), "administrator")

    def test_rate_profile_change_requires_reviewed_state_and_exact_readback(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            reviewed = client.rate_profile_snapshot(credentials, username="user-one")
            self.assertEqual(reviewed, {"exists": False})

            profile = client.ensure_rate_profile(
                credentials, username="user-one", rate_limit_kbps=10240,
                expected_state=reviewed,
            )
            self.assertEqual(profile, "vpn-ui-user-one")
            self.assertEqual(
                client.rate_profile_snapshot(credentials, username="user-one")["rate_limit"],
                "10240k/10240k",
            )

    def test_rate_profile_refuses_stale_state_before_mutation(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            expected = {"exists": True, "id": "*P9", "rate_limit": "1k/1k"}
            with self.assertRaisesRegex(RouterOSError, "changed since it was reviewed"):
                client.ensure_rate_profile(
                    credentials, username="user-one", rate_limit_kbps=10240,
                    expected_state=expected,
                )
            self.assertFalse(mock.state.mutation_requests)

    def test_rate_profile_lease_loss_after_snapshot_prevents_write(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")

            def lose_lease() -> None:
                raise RuntimeError("lease lost")

            with self.assertRaisesRegex(RuntimeError, "lease lost"):
                client.ensure_rate_profile(
                    credentials,
                    username="user-one",
                    rate_limit_kbps=10240,
                    expected_state={"exists": False},
                    before_mutation=lose_lease,
                )

            self.assertFalse(mock.state.mutation_requests)

    def test_rate_profile_mismatch_after_write_is_not_reported_as_success(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            with patch.object(
                client, "rate_profile_snapshot",
                side_effect=[
                    {"exists": False},
                    {"exists": True, "id": "*P1", "rate_limit": "1k/1k"},
                ],
            ):
                with self.assertRaisesRegex(RouterOSError, "could not be verified"):
                    client.ensure_rate_profile(
                        credentials, username="user-one", rate_limit_kbps=10240,
                        expected_state={"exists": False},
                    )

    def test_rate_profile_reconciles_lost_write_response_by_exact_readback(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            request = client._request

            def commit_then_lose_response(method, path, *args, **kwargs):
                result = request(method, path, *args, **kwargs)
                if method == "PUT" and path == "/ppp/profile":
                    raise RouterOSError("private response-loss detail")
                return result

            with patch.object(client, "_request", side_effect=commit_then_lose_response):
                profile = client.ensure_rate_profile(
                    credentials, username="user-one", rate_limit_kbps=10240,
                    expected_state={"exists": False},
                )

            self.assertEqual(profile, "vpn-ui-user-one")
            self.assertEqual(
                client.rate_profile_snapshot(credentials, username="user-one")["rate_limit"],
                "10240k/10240k",
            )

    def test_management_exposure_uses_only_allowlisted_read_probes(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            snapshot = client.get_management_exposure(RouterOSCredentials("admin", "routerpass"))

        self.assertEqual(snapshot["account"]["name"], "admin")
        self.assertNotIn("password", snapshot["account"])
        self.assertEqual(set(snapshot["group"]), {"name", "policy"})
        self.assertTrue(all(set(service) <= {"name", "disabled", "address", "available-from", "certificate"} for service in snapshot["services"]))
        self.assertEqual({path for path, _ in mock.state.rest_reads}, {"/user", "/user/group", "/ip/service", "/user/active"})
        self.assertEqual(
            {path: query.get(".proplist") for path, query in mock.state.rest_reads},
            {"/user": ["name,group,disabled,address"], "/user/group": ["name,policy"],
             "/ip/service": ["name,disabled,available-from,address,certificate"],
             "/user/active": ["name,via,address"]},
        )
        self.assertEqual(snapshot["active_source"], "172.31.250.10")
        self.assertEqual(snapshot["rest_service"], "www")
        self.assertEqual(mock.state.mutation_requests, [])

    def test_management_exposure_falls_back_for_legacy_routeros_service_property(self) -> None:
        with MockRouterOS() as mock:
            mock.state.reject_available_from_service_property = True
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            snapshot = client.get_management_exposure(RouterOSCredentials("admin", "routerpass"))

        service_queries = [query[".proplist"][0] for path, query in mock.state.rest_reads if path == "/ip/service"]
        self.assertEqual(service_queries, [
            "name,disabled,available-from,address,certificate",
            "name,disabled,address,certificate",
        ])
        self.assertEqual(snapshot["source_status"]["services"], "verified")
        self.assertEqual(mock.state.mutation_requests, [])

    def test_management_exposure_keeps_current_service_property_allowlisted(self) -> None:
        with MockRouterOS() as mock:
            mock.state.ip_services = [
                {"name": "api-ssl", "disabled": "no", "available-from": "192.0.2.0/24", "certificate": "private-cert"},
            ]
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            snapshot = client.get_management_exposure(RouterOSCredentials("admin", "routerpass"))

        self.assertEqual(snapshot["services"], [
            {"name": "api-ssl", "disabled": "no", "available-from": "192.0.2.0/24", "certificate": "private-cert"},
        ])
        self.assertEqual(mock.state.mutation_requests, [])

    def test_management_exposure_marks_ambiguous_or_unsupported_active_source_unknown(self) -> None:
        with MockRouterOS() as mock:
            mock.state.active_router_users.append({
                "name": "admin", "via": "rest-api", "address": "203.0.113.77",
            })
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            ambiguous = client.get_management_exposure(RouterOSCredentials("admin", "routerpass"))
            self.assertIsNone(ambiguous["active_source"])
            self.assertEqual(ambiguous["active_source_status"], "unknown")

            mock.state.unsupported_active_router_users = True
            unsupported = client.get_management_exposure(RouterOSCredentials("admin", "routerpass"))

        self.assertIsNone(unsupported["active_source"])
        self.assertEqual(unsupported["active_source_status"], "unsupported")
        self.assertEqual(mock.state.mutation_requests, [])

    def test_management_exposure_rejects_non_ip_active_source(self) -> None:
        with MockRouterOS() as mock:
            mock.state.active_router_users = [{
                "name": "admin", "via": "rest-api", "address": "private-hostname",
            }]
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            snapshot = client.get_management_exposure(RouterOSCredentials("admin", "routerpass"))

        self.assertIsNone(snapshot["active_source"])
        self.assertEqual(snapshot["active_source_status"], "unknown")

    def test_missing_routeros_group_is_unknown_not_verified(self) -> None:
        with MockRouterOS() as mock:
            mock.state.user_groups = []
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            snapshot = client.get_management_exposure(RouterOSCredentials("admin", "routerpass"))

        self.assertIsNone(snapshot["group"])
        self.assertEqual(snapshot["source_status"]["group"], "unknown")
        self.assertEqual(mock.state.mutation_requests, [])

    def test_unsupported_management_service_endpoint_is_not_misreported(self) -> None:
        with MockRouterOS() as mock:
            mock.state.unsupported_management_services = True
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            snapshot = client.get_management_exposure(RouterOSCredentials("admin", "routerpass"))

        self.assertIsNone(snapshot["services"])
        self.assertEqual(snapshot["source_status"]["services"], "unsupported")
        self.assertEqual(mock.state.mutation_requests, [])

    def test_certificate_inventory_treats_revocation_timestamp_as_revoked(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            mock.state.certificates["*CL1"]["revoked"] = "2026-09-15 12:34:56"

            certificates = client.list_ovpn_client_certificates(credentials)

        by_name = {item["name"]: item for item in certificates}
        self.assertTrue(by_name["ovpn-user-one-device-a"]["revoked"])
        self.assertFalse(by_name["ovpn-user-two-device-b"]["revoked"])

    def test_certificate_inventory_normalizes_revocation_forms_without_leaking_secrets(self) -> None:
        missing = object()
        cases = (
            ("timestamp", "2026-09-15 12:34:56", True),
            ("empty", "", False),
            ("no", "no", False),
            ("false string", "false", False),
            ("false boolean", False, False),
            ("null", None, False),
            ("zero string", "0", False),
            ("omitted", missing, False),
        )
        secret_markers = (
            "SYNTHETIC-PASSWORD-DO-NOT-LEAK",
            "SYNTHETIC-PRIVATE-KEY-DO-NOT-LEAK",
            "SYNTHETIC-PROFILE-DO-NOT-LEAK",
            "SYNTHETIC-TOKEN-DO-NOT-LEAK",
        )

        with MockRouterOS() as mock:
            template = mock.state.certificates["*CL1"]
            for index, (label, revoked, _) in enumerate(cases, start=1):
                record = dict(template)
                record[".id"] = f"*SYNTH{index}"
                record["name"] = f"synthetic-{label.replace(' ', '-')}"
                if revoked is missing:
                    record.pop("revoked", None)
                else:
                    record["revoked"] = revoked
                record.update({
                    "password": secret_markers[0],
                    "private-key": secret_markers[1],
                    "profile": secret_markers[2],
                    "token": secret_markers[3],
                })
                mock.state.certificates[record[".id"]] = record

            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            inventory = client.list_ovpn_client_certificates(
                RouterOSCredentials("admin", "routerpass")
            )

        by_name = {item["name"]: item for item in inventory}
        for label, _, expected in cases:
            with self.subTest(revoked_form=label):
                self.assertEqual(by_name[f"synthetic-{label.replace(' ', '-')}"]["revoked"], expected)

        serialized_inventory = json.dumps(inventory, sort_keys=True)
        for marker in secret_markers:
            self.assertNotIn(marker, serialized_inventory)
        self.assertTrue(all(
            set(item) == {
                "id", "name", "common_name", "fingerprint", "issuer",
                "certificate_authority", "invalid_after", "expires_after",
                "revoked", "trusted",
            }
            for item in inventory
        ))
        self.assertEqual(mock.state.mutation_requests, [])
        self.assertEqual(
            mock.state.rest_reads,
            [("/certificate", {
                ".proplist": [
                    ".id,name,common-name,fingerprint,issuer,invalid-after,"
                    "expires-after,revoked,key-usage,trusted,ca"
                ],
                "ca": ["vpn-ca"],
            })],
        )

    def test_scoped_certificate_inventory_handles_missing_identity_and_expiry_fields(self) -> None:
        with MockRouterOS() as mock:
            incomplete = dict(mock.state.certificates["*CL1"])
            for field in (
                ".id", "name", "common-name", "fingerprint", "issuer",
                "invalid-after", "expires-after",
            ):
                incomplete.pop(field, None)
            mock.state.certificates["*MISSING-FIELDS"] = incomplete

            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            inventory = client.list_ovpn_client_certificates(
                RouterOSCredentials("admin", "routerpass")
            )

        missing_fields = next(item for item in inventory if item["id"] == "")
        self.assertEqual(missing_fields["name"], "")
        self.assertEqual(missing_fields["common_name"], "")
        self.assertEqual(missing_fields["fingerprint"], "")
        self.assertEqual(missing_fields["issuer"], "")
        self.assertEqual(missing_fields["certificate_authority"], "vpn-ca")
        self.assertEqual(missing_fields["invalid_after"], "")
        self.assertEqual(missing_fields["expires_after"], "")
        self.assertEqual(mock.state.mutation_requests, [])

    def test_unfiltered_certificate_inventory_avoids_unrelated_invalid_utf8_metadata(self) -> None:
        for configured_ca in (True, False):
            with self.subTest(configured_ca=configured_ca), MockRouterOS() as mock:
                marker = "SYNTHETIC-INVALID-ISSUER"
                mock.state.invalid_utf8_json_marker = marker
                mock.state.certificates["*UNRELATED"] = {
                    ".id": "*UNRELATED", "name": "unrelated-server-certificate",
                    "issuer": marker, "key-usage": "tls-server",
                }
                mock.state.certificates["*NO-USAGE"] = {
                    ".id": "*NO-USAGE", "name": "unrelated-certificate-without-usage", "issuer": marker,
                }
                client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
                if not configured_ca:
                    client.ovpn_ca = ""
                credentials = RouterOSCredentials("admin", "routerpass")
                # This reproduces the former broad request's actual UTF-8
                # decoder failure using synthetic wire bytes, not a fixture
                # copied from an operational certificate.
                with self.assertRaises(RouterOSError) as broad_error:
                    client._request("GET", "/certificate", credentials, query={".proplist": ".id,issuer"})
                self.assertEqual(broad_error.exception.failure_kind, "invalid_response")
                mock.state.certificate_queries.clear()

                inventory = client.list_ovpn_client_certificates(credentials, include_legacy=configured_ca)

                self.assertEqual({row["id"] for row in inventory}, {"*CL1", "*CL2"})
                queries = mock.state.certificate_queries
                self.assertEqual(queries[0], {".proplist": [".id,key-usage"]})
                self.assertEqual(queries[-1], queries[0])
                self.assertEqual([query[".id"] for query in queries[1:-1]], [["*CL1"], ["*CL2"]])
                self.assertTrue(all("ca" not in query for query in queries))
                self.assertNotIn(marker, json.dumps(inventory))
                self.assertEqual(mock.state.mutation_requests, [])

    def test_unfiltered_certificate_inventory_rejects_relevant_invalid_utf8_metadata(self) -> None:
        with MockRouterOS() as mock:
            marker = "SYNTHETIC-INVALID-CLIENT-ISSUER"
            mock.state.invalid_utf8_json_marker = marker
            mock.state.certificates["*CL2"]["issuer"] = marker
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            with self.assertRaises(RouterOSError) as raised:
                client.list_ovpn_client_certificates(RouterOSCredentials("admin", "routerpass"), include_legacy=True)

        self.assertEqual(raised.exception.failure_kind, "invalid_response")
        self.assertEqual(str(raised.exception), "RouterOS certificate inventory could not be read")
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assertNotIn(marker, str(raised.exception))
        self.assertEqual(mock.state.mutation_requests, [])

    def test_unfiltered_certificate_inventory_rejects_ambiguous_index(self) -> None:
        client = _mock_routeros_client("http://127.0.0.1:1", topology=TEST_TOPOLOGY)
        valid = {".id": "*1", "key-usage": "tls-client"}
        cases = {
            "missing response": None,
            "unexpected object": valid,
            "malformed row": [valid, "not-a-record"],
            "missing identity": [{"key-usage": "tls-client"}],
            "empty identity": [{".id": "", "key-usage": "tls-client"}],
            "duplicate identity": [valid, dict(valid)],
            "invalid usage": [{".id": "*1", "key-usage": None}],
        }
        for label, rows in cases.items():
            with self.subTest(label=label), patch.object(client, "_request", return_value=rows) as request:
                with self.assertRaises(RouterOSError) as raised:
                    client.list_ovpn_client_certificates(
                        RouterOSCredentials("admin", "routerpass"), include_legacy=True,
                    )
                self.assertEqual(raised.exception.failure_kind, "invalid_response")
                self.assertEqual(request.call_count, 1)

    def test_unfiltered_certificate_inventory_rejects_missing_or_changed_detail(self) -> None:
        client = _mock_routeros_client("http://127.0.0.1:1", topology=TEST_TOPOLOGY)
        valid = {".id": "*1", "key-usage": "tls-client"}
        cases = {
            "missing detail": [],
            "duplicate detail": [valid, dict(valid)],
            "missing identity": [{"key-usage": "tls-client"}],
            "different identity": [{".id": "*2", "key-usage": "tls-client"}],
            "changed usage": [{".id": "*1", "key-usage": "tls-server"}],
            "missing usage": [{".id": "*1"}],
            "malformed detail": ["not-a-record"],
        }
        for label, rows in cases.items():
            with self.subTest(label=label), patch.object(client, "_request", side_effect=[[valid], rows]) as request:
                with self.assertRaises(RouterOSError) as raised:
                    client.list_ovpn_client_certificates(
                        RouterOSCredentials("admin", "routerpass"), include_legacy=True,
                    )
                self.assertEqual(raised.exception.failure_kind, "invalid_response")
                self.assertEqual(request.call_count, 2)

    def test_unfiltered_certificate_inventory_rejects_client_index_drift(self) -> None:
        client = _mock_routeros_client("http://127.0.0.1:1", topology=TEST_TOPOLOGY)
        valid = {".id": "*1", "key-usage": "tls-client"}
        cases = {
            "removed": [],
            "added": [valid, {".id": "*2", "key-usage": "tls-client"}],
            "usage changed": [{".id": "*1", "key-usage": "tls-client,digital-signature"}],
        }
        for label, after in cases.items():
            with self.subTest(label=label), patch.object(client, "_request", side_effect=[[valid], [valid], after]):
                with self.assertRaises(RouterOSError) as raised:
                    client.list_ovpn_client_certificates(
                        RouterOSCredentials("admin", "routerpass"), include_legacy=True,
                    )
                self.assertEqual(raised.exception.failure_kind, "invalid_response")

    def test_unfiltered_certificate_inventory_bounds_sequential_reads(self) -> None:
        client = _mock_routeros_client("http://127.0.0.1:1", topology=TEST_TOPOLOGY, timeout=1)
        with (
            patch.object(client, "_request", return_value=[{".id": "*1", "key-usage": "tls-client"}]) as request,
            patch("routeros.time.monotonic", side_effect=[10, 10, 11]),
        ):
            with self.assertRaises(RouterOSError) as raised:
                client.list_ovpn_client_certificates(
                    RouterOSCredentials("admin", "routerpass"), include_legacy=True,
                )
        self.assertEqual(raised.exception.failure_kind, "timeout")
        self.assertEqual(request.call_count, 1)

    def test_certificate_inventory_filters_ca_and_excludes_non_client_certificates(self) -> None:
        with MockRouterOS() as mock:
            legacy = dict(mock.state.certificates["*CL1"])
            legacy.update({".id": "*LEGACY", "name": "legacy-client", "ca": "old-ca"})
            mock.state.certificates[legacy[".id"]] = legacy

            server = dict(mock.state.certificates["*CL2"])
            server.update({".id": "*SERVER", "name": "server-certificate", "key-usage": "tls-server"})
            mock.state.certificates[server[".id"]] = server

            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            current_only = client.list_ovpn_client_certificates(credentials)
            include_legacy = client.list_ovpn_client_certificates(credentials, include_legacy=True)

        self.assertEqual(
            [item["name"] for item in current_only],
            ["ovpn-user-one-device-a", "ovpn-user-two-device-b"],
        )
        self.assertEqual(
            [item["name"] for item in include_legacy],
            ["legacy-client", "ovpn-user-one-device-a", "ovpn-user-two-device-b"],
        )
        self.assertNotIn("server-certificate", {item["name"] for item in include_legacy})
        self.assertEqual(mock.state.certificate_queries[0].get("ca"), ["vpn-ca"])
        self.assertNotIn("ca", mock.state.certificate_queries[1])
        self.assertEqual(mock.state.mutation_requests, [])

    def test_certificate_inventory_errors_do_not_echo_routeros_error_details(self) -> None:
        secret_marker = "SYNTHETIC-PRIVATE-KEY-ERROR-DO-NOT-LEAK"
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            response_body = json.dumps({"detail": f"RouterOS echoed {secret_marker}"}).encode()
            http_error = urllib.error.HTTPError(
                f"{mock.url}/rest/certificate",
                500,
                "Internal Server Error",
                {},
                io.BytesIO(response_body),
            )
            with patch.object(client._opener, "open", side_effect=http_error):
                with self.assertRaises(RouterOSError) as raised:
                    client.list_ovpn_client_certificates(
                        RouterOSCredentials("admin", "routerpass")
                    )

        self.assertNotIn(secret_marker, str(raised.exception))
        self.assertNotIn("PRIVATE KEY", str(raised.exception))
        self.assertEqual(str(raised.exception), "RouterOS certificate inventory could not be read")
        self.assertEqual(raised.exception.status, 500)
        self.assertIsNone(raised.exception.failure_kind)
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assertEqual(mock.state.mutation_requests, [])

    def test_certificate_inventory_sanitization_preserves_safe_failure_metadata(self) -> None:
        secret_marker = "SYNTHETIC-ERROR-DETAIL-DO-NOT-LEAK"
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            with patch.object(
                client,
                "_request",
                side_effect=RouterOSError(
                    f"RouterOS echoed {secret_marker}",
                    503,
                    failure_kind="timeout",
                ),
            ):
                with self.assertRaises(RouterOSError) as raised:
                    client.list_ovpn_client_certificates(
                        RouterOSCredentials("admin", "routerpass")
                    )

        self.assertNotIn(secret_marker, str(raised.exception))
        self.assertEqual(str(raised.exception), "RouterOS certificate inventory could not be read")
        self.assertEqual(raised.exception.status, 503)
        self.assertEqual(raised.exception.failure_kind, "timeout")
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assertEqual(mock.state.mutation_requests, [])

    def test_authentication_and_crud(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            resource = client.verify_credentials(credentials)
            self.assertEqual(resource["architecture-name"], "arm64")
            inventory = client.get_bootstrap_inventory(credentials)
            self.assertEqual(inventory["resource"]["version"], "7.23.3")
            self.assertEqual(inventory["packages"][0]["name"], "container")
            self.assertEqual(inventory["ovpn_servers"][0]["name"], "vpn-server")
            self.assertEqual(inventory["ppp_profiles"][0]["name"], "vpn-full-tunnel")
            self.assertEqual(inventory["dns"][0]["servers"], "192.0.2.1")
            self.assertEqual(inventory["firewall"][0]["dst-port"], "1194")
            self.assertEqual(
                [user["name"] for user in client.list_ovpn_users(credentials)],
                ["user-one", "user-two"],
            )
            server = client.get_ovpn_server_status(credentials)
            self.assertTrue(server["enabled"])
            self.assertTrue(server["require_client_certificate"])
            self.assertEqual(server["cipher"], "aes256-gcm")
            self.assertEqual(server["redirect_gateway"], "def1")
            certificate_settings = client.get_certificate_settings(credentials)
            self.assertFalse(certificate_settings["crl_use"])
            self.assertFalse(certificate_settings["crl_ready"])
            self.assertEqual(certificate_settings["crl_store"], "system")
            self.assertFalse(certificate_settings["downloaded_ovpn_ca_crl_current"])
            mock.state.certificate_settings[0]["crl-use"] = "true"
            mock.state.certificates["*CA"]["ca-crl-host"] = "crl.router.example.test"
            hosted_settings = client.get_certificate_settings(credentials)
            self.assertTrue(hosted_settings["router_hosted_ovpn_ca_crl"])
            self.assertFalse(hosted_settings["downloaded_ovpn_ca_crl_current"])
            mock.state.certificates["*CA"].pop("ca-crl-host")
            mock.state.certificate_crls = [{
                "cert": "vpn-ca",
                "revoked": "0",
                # Keep the fixture safely in the future so the test remains
                # deterministic when the suite runs on or after today's date.
                "next-update": "2036-08-03 00:00:00",
            }]
            crl_queries = []
            request = client._request

            def record_crl_query(method, path, *args, **kwargs):
                if path == "/certificate/crl":
                    crl_queries.append(kwargs.get("query"))
                return request(method, path, *args, **kwargs)

            with patch.object(client, "_request", side_effect=record_crl_query):
                current_settings = client.get_certificate_settings(credentials)

            self.assertTrue(current_settings["downloaded_ovpn_ca_crl_current"])
            self.assertTrue(current_settings["crl_ready"])
            self.assertEqual(crl_queries, [{
                "cert": "vpn-ca",
                ".proplist": "cert,revoked,next-update",
            }])
            certificates = client.list_ovpn_client_certificates(credentials)
            self.assertEqual(
                [item["name"] for item in certificates],
                ["ovpn-user-one-device-a", "ovpn-user-two-device-b"],
            )
            self.assertTrue(all(not item["revoked"] for item in certificates))
            self.assertEqual(mock.state.certificate_queries[-1].get("ca"), ["vpn-ca"])
            self.assertEqual(client.get_admin_role(credentials), "owner")
            checkpoint = client.create_configuration_export(
                credentials, name="vpn-dashboard-test-checkpoint"
            )
            self.assertEqual(checkpoint, "vpn-dashboard-test-checkpoint.rsc")
            self.assertIn(checkpoint, mock.state.files)

            created = client.create_user(
                credentials,
                username="newuser",
                password="long-password",
                comment="test",
            )
            client.update_user(credentials, user_id=created[".id"], comment="updated", disabled=True)
            changed = next(user for user in client.list_ovpn_users(credentials) if user["name"] == "newuser")
            self.assertTrue(changed["disabled"])
            client.delete_user(credentials, user_id=created[".id"])
            self.assertNotIn("newuser", [user["name"] for user in client.list_ovpn_users(credentials)])

    def test_profile_provisioning_and_cleanup(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            profile = client.provision_profile(
                credentials,
                vpn_user="user-one",
                device_name="Test Phone",
                key_passphrase="private-passphrase",
            )
            text = profile.profile.decode("utf-8")
            self.assertIn("redirect-gateway def1", text)
            self.assertIn("route 192.0.2.0 255.255.255.0", text)
            self.assertIn("dhcp-option DNS 192.0.2.1", text)
            self.assertIn("verify-x509-name vpn.example.test name", text)
            self.assertNotIn("private-passphrase", text)
            self.assertIn(profile.certificate_id, mock.state.certificates)
            self.assertEqual(
                sorted(mock.state.files),
                ["vpn-ca.crt"],
                "temporary certificate/key/profile files must be removed",
            )

    def test_profile_plain_mode_delivers_unencrypted_validated_key(self) -> None:
        plain_key = (
            f"{_pem_marker('BEGIN', 'PRIVATE KEY')}\n"
            f"validated-test-key\n{_pem_marker('END', 'PRIVATE KEY')}\n"
        )
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            with patch("routeros.decrypt_and_validate_key", return_value=plain_key) as decrypt:
                profile = client.provision_profile(
                    credentials,
                    vpn_user="user-one",
                    device_name="Plain profile test",
                    key_passphrase="transient-export-passphrase",
                    profile_protection="plain",
                )

            text = profile.profile.decode("utf-8")
            self.assertIn("<key>\n" + plain_key + "</key>", text)
            self.assertNotIn(_pem_marker("BEGIN", "ENCRYPTED PRIVATE KEY")[5:-5], text)
            self.assertNotIn("transient-export-passphrase", text)
            decrypt.assert_called_once()
            args = decrypt.call_args.args
            self.assertIn(_pem_marker("BEGIN", "ENCRYPTED PRIVATE KEY")[5:-5], args[0])
            self.assertIn("BEGIN CERTIFICATE", args[1])
            self.assertEqual(args[2], "transient-export-passphrase")
            self.assertEqual(sorted(mock.state.files), ["vpn-ca.crt"])

    def test_profile_protection_mode_is_validated_before_router_writes(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            for options, message in (
                ({"profile_protection": "unknown"}, "Unsupported OpenVPN profile key protection mode"),
                ({"key_passphrase": ""}, "non-empty OpenVPN export passphrase"),
            ):
                with self.subTest(options=options), self.assertRaisesRegex(RouterOSError, message):
                    arguments = {
                        "key_passphrase": "transient-export-passphrase",
                        **options,
                    }
                    client.provision_profile(
                        credentials,
                        vpn_user="user-one",
                        device_name="Invalid mode test",
                        **arguments,
                    )
                self.assertEqual(mock.state.mutation_requests, [])

    def test_profile_export_files_are_cleaned_when_ca_export_fails(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            with patch.object(
                client,
                "_ensure_ca_export",
                side_effect=RouterOSError("injected CA export failure"),
            ):
                with self.assertRaisesRegex(RouterOSError, "injected CA export failure"):
                    client.provision_profile(
                        credentials,
                        vpn_user="user-one",
                        device_name="CA cleanup test",
                        key_passphrase="private-passphrase",
                    )

            self.assertEqual(
                sorted(mock.state.files),
                ["vpn-ca.crt"],
                "exported client certificate and private-key files must be removed after a later failure",
            )
            self.assertEqual(len(mock.state.certificates), 3)

    def test_profile_readback_failure_fails_closed_for_unidentified_artifact(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            read_file_by_id = client._file_contents_by_id

            def fail_profile_readback(current_credentials, file_id):
                if any(
                    name.endswith(".ovpn") and record.get(".id") == file_id
                    for name, record in mock.state.files.items()
                ):
                    raise RouterOSError("injected profile readback failure")
                return read_file_by_id(current_credentials, file_id)

            with patch.object(client, "_file_contents_by_id", side_effect=fail_profile_readback):
                with self.assertRaisesRegex(RouterOSError, "operator inspection is required") as raised:
                    client.provision_profile(
                        credentials,
                        vpn_user="user-one",
                        device_name="Profile cleanup test",
                        key_passphrase="private-passphrase",
                    )

            self.assertIn("RouterOS Files", str(raised.exception))
            self.assertIn(".ovpn", str(raised.exception))
            remaining_profiles = [name for name in mock.state.files if name.endswith(".ovpn")]
            self.assertEqual(
                len(remaining_profiles), 1,
                "an unreadable profile is retained rather than risking deletion of another actor's file",
            )
            self.assertEqual(len(mock.state.files), 2, "exported certificate and private-key files are removed")
            self.assertEqual(len(mock.state.certificates), 3, "undelivered certificate is removed")

    def test_profile_provisioning_fails_closed_when_temporary_file_delete_fails(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            request = client._request

            def fail_file_delete(method, path, *args, **kwargs):
                if method == "DELETE" and path.startswith("/file/") and not path.endswith("/*F0"):
                    raise RouterOSError("private RouterOS detail")
                return request(method, path, *args, **kwargs)

            with patch.object(client, "_request", side_effect=fail_file_delete):
                with self.assertRaisesRegex(RouterOSError, "[Tt]emporary RouterOS profile files") as raised:
                    client.provision_profile(
                        credentials,
                        vpn_user="user-one",
                        device_name="Delete failure test",
                        key_passphrase="private-passphrase",
                    )

            self.assertNotIn("private RouterOS detail", str(raised.exception))
            self.assertEqual(len(mock.state.certificates), 3, "undelivered certificate must be removed")
            self.assertGreater(len(mock.state.files), 1, "injected router deletion failure leaves files for operator recovery")

    def test_profile_provisioning_identifies_its_export_among_concurrent_profiles(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            request = client._request

            def add_concurrent_profile(method, path, *args, **kwargs):
                result = request(method, path, *args, **kwargs)
                if method == "POST" and path == "/interface/ovpn-server/server/export-client-configuration":
                    mock.state.file("concurrent-client.ovpn", "operator-owned profile", ".ovpn file")
                return result

            with patch.object(client, "_request", side_effect=add_concurrent_profile):
                provisioned = client.provision_profile(
                    credentials,
                    vpn_user="user-one",
                    device_name="Concurrent profile test",
                    key_passphrase="private-passphrase",
                )

            profiles = [name for name in mock.state.files if name.endswith(".ovpn")]
            self.assertTrue(provisioned.profile)
            self.assertEqual(profiles, ["concurrent-client.ovpn"])
            self.assertEqual(len(mock.state.certificates), 4, "the delivered profile retains its certificate")

    def test_profile_cleanup_does_not_delete_same_name_file_replaced_by_another_actor(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            delete_file = client._delete_file
            replaced: dict[str, str] = {}

            def replace_profile_before_delete(current_credentials, file_id, *, before_mutation=None):
                profile = next(
                    (
                        (name, record)
                        for name, record in mock.state.files.items()
                        if name.endswith(".ovpn") and record.get(".id") == file_id
                    ),
                    None,
                )
                if profile:
                    name, old_record = profile
                    replacement = mock.state.file(name, "replacement owned by another actor", ".ovpn file")
                    replaced.update(name=name, old_id=str(old_record[".id"]), new_id=str(replacement[".id"]))
                delete_file(current_credentials, file_id, before_mutation=before_mutation)

            with patch.object(client, "_delete_file", side_effect=replace_profile_before_delete):
                provisioned = client.provision_profile(
                    credentials,
                    vpn_user="user-one",
                    device_name="Replacement race test",
                    key_passphrase="private-passphrase",
                )

            self.assertTrue(provisioned.profile)
            self.assertTrue(replaced, "test must replace the generated profile during cleanup")
            retained = mock.state.files[replaced["name"]]
            self.assertEqual(str(retained[".id"]), replaced["new_id"])
            self.assertNotEqual(replaced["old_id"], replaced["new_id"])
            self.assertEqual(retained.get("contents"), "replacement owned by another actor")

    def test_delete_file_reconciles_lost_response_when_readback_confirms_deletion(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            record = mock.state.file("temporary.key", "private material", ".key file")
            request = client._request

            def delete_then_lose_response(method, path, *args, **kwargs):
                result = request(method, path, *args, **kwargs)
                if method == "DELETE" and path == f"/file/{record['.id']}":
                    raise RouterOSError("injected lost DELETE response")
                return result

            with patch.object(client, "_request", side_effect=delete_then_lose_response):
                client._delete_file(credentials, str(record[".id"]))

            self.assertNotIn("temporary.key", mock.state.files)

    def test_delete_file_fails_closed_when_readback_cannot_be_verified(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            record = mock.state.file("temporary.key", "private material", ".key file")

            with patch.object(client, "_files", side_effect=RouterOSError("private router detail")):
                with self.assertRaisesRegex(RouterOSError, "cleanup could not be verified") as raised:
                    client._delete_file(credentials, str(record[".id"]))

            self.assertNotIn("private router detail", str(raised.exception))

    def test_profile_provisioning_requires_exact_current_certificate_readback(self) -> None:
        invalid_readbacks = (
            ("__duplicate__", "duplicate", "Could not verify the generated RouterOS certificate identity"),
            (".id", "*DECOY", "Could not verify the generated RouterOS certificate identity"),
            ("name", "different-name", "Could not verify the generated RouterOS certificate identity"),
            ("common-name", "different-common-name", "Could not verify the generated RouterOS certificate identity"),
            ("fingerprint", "  ", "did not return a fingerprint"),
            ("fingerprint", None, "did not return a fingerprint"),
            ("trusted", "no", "not confirm that the generated certificate is trusted"),
            ("revoked", "2026-10-01 12:00:00", "certificate is revoked"),
            ("revoked", "", "certificate is revoked"),
            ("invalid-after", "not-a-date", "invalid certificate expiry"),
            ("expires-after", "0s", "certificate is expired"),
            ("expires-after", "not-a-duration", "invalid certificate validity period"),
        )
        for field, value, expected_error in invalid_readbacks:
            with self.subTest(field=field, value=value), MockRouterOS() as mock:
                client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
                credentials = RouterOSCredentials("admin", "routerpass")
                request = client._request

                def alter_readback(method, path, *args, **kwargs):
                    result = request(method, path, *args, **kwargs)
                    query = kwargs.get("query", {})
                    if (
                        method == "GET"
                        and path == "/certificate"
                        and str(query.get("name", "")).startswith("ovpn-ui-")
                        and "fingerprint" in str(query.get(".proplist", ""))
                        and isinstance(result, list)
                        and result
                    ):
                        if field == "__duplicate__":
                            result.append(dict(result[0]))
                        else:
                            result[0][field] = value
                    return result

                with patch.object(client, "_request", side_effect=alter_readback):
                    with self.assertRaisesRegex(RouterOSError, expected_error):
                        client.provision_profile(
                            credentials,
                            vpn_user="user-one",
                            device_name="Readback test",
                            key_passphrase="private-passphrase",
                        )

                self.assertEqual(len(mock.state.certificates), 3, "partial issued certificate must be removed")
                self.assertEqual(
                    sorted(mock.state.files),
                    ["vpn-ca.crt"],
                    "temporary certificate/key/profile files must be removed after read-back failure",
                )

    def test_profile_provisioning_accepts_routeros_without_optional_status_fields(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            request = client._request

            def omit_optional_status(method, path, *args, **kwargs):
                result = request(method, path, *args, **kwargs)
                query = kwargs.get("query", {})
                if (
                    method == "GET"
                    and path == "/certificate"
                    and str(query.get("name", "")).startswith("ovpn-ui-")
                    and "fingerprint" in str(query.get(".proplist", ""))
                    and isinstance(result, list)
                    and result
                ):
                    for field in ("trusted", "revoked", "invalid-after", "expires-after"):
                        result[0].pop(field, None)
                return result

            with patch.object(client, "_request", side_effect=omit_optional_status):
                profile = client.provision_profile(
                    credentials,
                    vpn_user="user-one",
                    device_name="Optional status test",
                    key_passphrase="private-passphrase",
                )

            self.assertTrue(profile.fingerprint)
            self.assertIn(profile.certificate_id, mock.state.certificates)
            self.assertEqual(sorted(mock.state.files), ["vpn-ca.crt"])

    def test_profile_provisioning_stops_all_router_writes_after_lease_loss(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            checks = 0

            def lose_lease_before_third_write() -> None:
                nonlocal checks
                checks += 1
                if checks >= 3:
                    raise RuntimeError("lease lost")

            with self.assertRaisesRegex(RuntimeError, "lease lost"):
                client.provision_profile(
                    credentials,
                    vpn_user="user-one",
                    device_name="Lease loss test",
                    key_passphrase="private-passphrase",
                    before_mutation=lose_lease_before_third_write,
                )

            self.assertEqual(checks, 4, "cleanup must also check the fencing callback")
            self.assertEqual(len(mock.state.mutation_requests), 2, mock.state.mutation_requests)
            self.assertTrue(mock.state.mutation_requests[0].startswith("PUT /certificate"))
            self.assertTrue(mock.state.mutation_requests[1].startswith("POST /certificate/sign"))
            self.assertTrue(
                any(item.get("name", "").startswith("ovpn-ui-user-one-lease-loss-test-")
                    for item in mock.state.certificates.values()),
                "after lease loss, leave uncertain RouterOS state for explicit reconciliation",
            )

    def test_profile_provisioning_uses_relative_expiry_not_router_local_absolute_date(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            request = client._request

            def set_router_local_date(method, path, *args, **kwargs):
                result = request(method, path, *args, **kwargs)
                query = kwargs.get("query", {})
                if (
                    method == "GET"
                    and path == "/certificate"
                    and str(query.get("name", "")).startswith("ovpn-ui-")
                    and "fingerprint" in str(query.get(".proplist", ""))
                    and isinstance(result, list)
                    and result
                ):
                    result[0]["invalid-after"] = "2000-01-01 00:00:00"
                return result

            with patch.object(client, "_request", side_effect=set_router_local_date):
                profile = client.provision_profile(
                    credentials,
                    vpn_user="user-one",
                    device_name="Router-local expiry test",
                    key_passphrase="private-passphrase",
                )

            self.assertTrue(profile.fingerprint)
            self.assertIn(profile.certificate_id, mock.state.certificates)
            self.assertEqual(sorted(mock.state.files), ["vpn-ca.crt"])

    def test_failed_profile_cleanup_reports_unremoved_certificate(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            request = client._request

            def fail_certificate_delete(method, path, *args, **kwargs):
                if method == "DELETE" and path.startswith("/certificate/"):
                    raise RouterOSError("injected certificate cleanup failure")
                return request(method, path, *args, **kwargs)

            with (
                patch.object(client, "_ensure_ca_export", side_effect=RouterOSError("injected export failure")),
                patch.object(client, "_request", side_effect=fail_certificate_delete),
            ):
                with self.assertRaisesRegex(RouterOSError, "partial RouterOS certificate remains"):
                    client.provision_profile(
                        credentials,
                        vpn_user="user-one",
                        device_name="Cleanup test",
                        key_passphrase="private-passphrase",
                    )

            partial = [
                item for item in mock.state.certificates.values()
                if item.get("name", "").startswith("ovpn-ui-user-one-cleanup-test-")
            ]
            self.assertEqual(len(partial), 1, "failed cleanup must remain visible for operator recovery")

    def test_live_session_telemetry_and_termination(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            sessions = client.list_active_ovpn_sessions(credentials)
            self.assertEqual(len(sessions), 1)
            active = sessions[0]
            self.assertEqual(active["name"], "user-two")
            self.assertEqual(active["id"], "*A1")
            self.assertEqual(active["source_address"], "198.51.100.40")
            self.assertEqual(active["vpn_address"], "198.18.0.48")
            self.assertEqual(active["interface"], "<ovpn-user-two>")
            self.assertEqual(active["rx_bytes"], 69988)
            self.assertEqual(active["tx_bytes"], 192455)
            self.assertEqual(active["rx_packets"], 387)
            self.assertEqual(active["tx_packets"], 825)
            self.assertTrue(active["counter_complete"])

            client.terminate_session(credentials, session_id=active["id"])
            self.assertEqual(client.list_active_ovpn_sessions(credentials), [])

    def test_active_session_identity_survives_interface_counter_read_failure(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            request = client._request

            def fail_interface_counters(method, path, *args, **kwargs):
                if method == "GET" and path == "/interface":
                    raise RouterOSError("injected interface-counter read failure")
                return request(method, path, *args, **kwargs)

            with patch.object(client, "_request", side_effect=fail_interface_counters):
                sessions = client.list_active_ovpn_sessions(credentials)

        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["name"], "user-two")
        self.assertEqual(sessions[0]["id"], "*A1")
        self.assertEqual(sessions[0]["source_address"], "198.51.100.40")
        self.assertEqual(sessions[0]["vpn_address"], "198.18.0.48")
        self.assertFalse(sessions[0]["counter_complete"])
        self.assertEqual(sessions[0]["rx_bytes"], 0)
        self.assertEqual(sessions[0]["tx_bytes"], 0)

    def test_malformed_interface_counter_is_marked_incomplete(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url, topology=TEST_TOPOLOGY)
            credentials = RouterOSCredentials("admin", "routerpass")
            request = client._request

            def malformed_rx_counter(method, path, *args, **kwargs):
                result = request(method, path, *args, **kwargs)
                if method == "GET" and path == "/interface":
                    return [{**result[0], "rx-byte": "not-a-counter"}]
                return result

            with patch.object(client, "_request", side_effect=malformed_rx_counter):
                sessions = client.list_active_ovpn_sessions(credentials)

        self.assertEqual(len(sessions), 1)
        self.assertFalse(sessions[0]["counter_complete"])
        self.assertEqual(sessions[0]["rx_bytes"], 0)

    def test_authentication_http_statuses_distinguish_rejection_from_permission_denial(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url)
            credentials = RouterOSCredentials("admin", "routerpass")
            for status, failure_kind in (
                (HTTPStatus.UNAUTHORIZED, "credentials_rejected"),
                (HTTPStatus.FORBIDDEN, "permission_denied"),
            ):
                with self.subTest(status=status):
                    http_error = urllib.error.HTTPError(
                        f"{mock.url}/rest/system/identity",
                        status,
                        "Authentication response",
                        {},
                        io.BytesIO(b"synthetic response"),
                    )
                    with patch.object(client._opener, "open", side_effect=http_error):
                        with self.assertRaises(RouterOSError) as raised:
                            client.verify_credentials(credentials)
                    self.assertEqual(raised.exception.status, status)
                    self.assertEqual(raised.exception.failure_kind, failure_kind)

    def test_bad_credentials(self) -> None:
        with MockRouterOS() as mock:
            client = _mock_routeros_client(mock.url)
            with self.assertRaises(RouterOSError):
                client.verify_credentials(RouterOSCredentials("admin", "wrong"))

    def test_profile_requires_inline_credentials(self) -> None:
        with self.assertRaises(RouterOSError):
            harden_profile(
                "client\nremote example 1194 udp\n",
                server_identity="vpn.example.test",
                lan_cidr="192.0.2.0/24",
                router_dns="192.0.2.1",
            )

    def test_profile_policy_and_dns_presets(self) -> None:
        profile = "client\nredirect-gateway def1\nroute 192.0.2.0 255.255.255.0\ndhcp-option DNS 192.0.2.1\n<ca>\nca\n</ca>\n<cert>\ncert\n</cert>\n<key>\nkey\n</key>\n"
        lan_only = harden_profile(
            profile,
            server_identity="vpn.example.test",
            lan_cidr="192.0.2.0/24",
            router_dns="192.0.2.1",
            policy="lan-only",
            dns_mode="cloudflare",
        )
        self.assertNotIn("redirect-gateway def1", lan_only)
        self.assertIn("route 192.0.2.0 255.255.255.0", lan_only)
        self.assertIn("dhcp-option DNS 1.1.1.1", lan_only)
        internet_only = harden_profile(
            profile,
            server_identity="vpn.example.test",
            lan_cidr="192.0.2.0/24",
            router_dns="192.0.2.1",
            policy="internet-only",
        )
        self.assertIn("redirect-gateway def1", internet_only)
        self.assertNotIn("route 192.0.2.0 255.255.255.0", internet_only)


if __name__ == "__main__":
    unittest.main()
