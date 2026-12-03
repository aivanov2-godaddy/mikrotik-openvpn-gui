from __future__ import annotations

import csv
import base64
import datetime as dt
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
import socket
import urllib.parse
import ipaddress
import unicodedata
import zipfile
import contextlib
from dataclasses import dataclass
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from automation import AutomationMixin, simultaneous_session_sources  # noqa: F401
from config import ConfigurationError, RuntimeConfig
from certificate_lifecycle import remaining_seconds as _certificate_remaining_seconds
from connection_doctor import connection_doctor_snapshot
from diagnostic_bundle import build_diagnostic_bundle
from error_guidance import routeros_error_payload
from exposure_doctor import exposure_doctor_snapshot
from favicon import FAVICON_SVG, ico_bytes
from integrations import (
    RedisReviewCoordinationError,
    RedisReviewCoordinator,
    RedisStreamPublisher,
    WebhookDispatcher,
)
from routeros import ProvisionedProfile, RouterOSClient, RouterOSCredentials, RouterOSError
from qr import svg as qr_svg
from profile_diagnostics import diagnose_profile
from security import (
    ConcurrentSessionLimitReached,
    LoginRateLimiter,
    LIVE_STREAM_ROLE_REVALIDATION_SECONDS,
    SECURITY_HEADERS,
    SessionAuthorizationChanged,
    Session,
    SessionStore,
    SENSITIVE_ACTION_STEP_UP_SECONDS,
    csrf_matches,
    disable_process_core_dumps,
    has_capability,
    role_capabilities,
    role_label,
    normalize_role,
)
from store import MetadataStore
from templates import dashboard_page, login_page
from telemetry_state import TelemetryRuntimeState
from telemetry_runtime import TelemetryRuntime
from telemetry_socketio_polling import PollingClientCapacityError, SocketIOPollingBridge
from telemetry_gateway import redact_session


ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
_HTTP_HEADER_TOKEN_CHARS = frozenset("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
POLICY_VALUES = {"full-tunnel", "lan-only", "internet-only"}
DNS_VALUES = {"router", "cloudflare"}
EXPIRY_SECONDS = {"1h": 3600, "1d": 86400, "7d": 604800, "30d": 2592000}
QUOTA_VALUES_MB = {0, 1024, 5120, 10240, 25600, 51200, 102400}
PROCESS_START_TIME_SECONDS = time.time()


def _spreadsheet_safe_csv_cell(value: Any) -> Any:
    """Keep untrusted text cells from being evaluated as spreadsheet formulas."""
    if not isinstance(value, str):
        return value
    index = 0
    while index < len(value):
        character = value[index]
        if character.isspace() or unicodedata.category(character) in {"Cc", "Cf", "Zs", "Zl", "Zp"}:
            index += 1
            continue
        break
    if index < len(value) and value[index] in "=+-@":
        return "'" + value
    return value


def _spreadsheet_safe_csv_rows(rows: list[list[Any]]) -> list[list[Any]]:
    return [[_spreadsheet_safe_csv_cell(value) for value in row] for row in rows]


def _validated_response_headers(extra: dict[str, str] | None) -> list[tuple[str, str]]:
    """Reject malformed headers before any part of the HTTP response is written."""
    validated: list[tuple[str, str]] = []
    for key, value in (extra or {}).items():
        if not isinstance(key, str) or not key or any(char not in _HTTP_HEADER_TOKEN_CHARS for char in key):
            raise ValueError("Invalid response header")
        if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Invalid response header")
        validated.append((key, value))
    return validated
SCHEDULE_VALUES = {"always", "weekdays", "daytime"}
BULK_ACTIONS = {"suspend", "revoke", "tag"}
BULK_TAG_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}$")
IMMUTABLE_IMAGE_PATTERN = re.compile(
    r"^[a-z0-9][a-z0-9._/-]*:sha-(?P<revision>[a-f0-9]{40,64})(?:-(?:arm64|amd64))?@sha256:[a-f0-9]{64}$",
    re.I,
)
PROJECT_RELEASE_IMAGE_PATTERN = re.compile(
    r"^(?:ghcr\.io/)?aivanov2-godaddy/mikrotik-openvpn-gui:"
    r"sha-(?P<revision>[a-f0-9]{40})-(?P<architecture>arm64|amd64)"
    r"@(?P<digest>sha256:[a-f0-9]{64})$"
)
ROUTEROS_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,48}$")
VPN_ENDPOINT_PATTERN = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
API_TOKEN_SCOPES = frozenset({"health.read", "audit.read", "sessions.read", "policies.read"})
API_TOKEN_TTL_SECONDS = {"1h": 3600, "1d": 86400, "7d": 604800, "30d": 2592000}
SERVICE_HEALTH_FIELDS = frozenset({"overall", "checked_at", "checks"})
SERVICE_HEALTH_CHECK_FIELDS = frozenset({"id", "name", "status", "impact", "remediation"})
SESSION_TERMINATION_VERIFY_TIMEOUT_SECONDS = 5.0
SESSION_TERMINATION_VERIFY_POLL_INTERVAL_SECONDS = 0.25
LIVE_RESPONSE_WRITE_TIMEOUT_SECONDS = 10.0
MAX_REQUEST_BODY_BYTES = 64 * 1024
MAX_ROUTEROS_PASSWORD_LENGTH = 256
STATUS_ROUTER_FIELDS = frozenset(
    {
        "cpu-load",
        "free-memory",
        "total-memory",
        "free-hdd-space",
        "total-hdd-space",
        "uptime",
    }
)
STATUS_CONNECTION_FIELDS = frozenset(
    {
        "id",
        "session_id",
        "vpn_user",
        "source_address",
        "vpn_address",
        "encoding",
        "connected_at",
        "last_seen_at",
        "disconnected_at",
        "rx_bytes",
        "tx_bytes",
        "rx_packets",
        "tx_packets",
    }
)
STATUS_ALERT_FIELDS = frozenset(
    {"id", "severity", "title", "details", "created_at", "last_seen_at", "occurrence_count"}
)
STATUS_USER_CONTROL_FIELDS = frozenset(
    {
        "vpn_user",
        "policy",
        "expires_at",
        "max_sessions",
        "rate_limit_kbps",
        "dns_mode",
        "notifications",
        "quota_mb",
        "schedule",
        "enforcement_state",
        "updated_at",
    }
)
POLICY_TEMPLATE_CONTROL_FIELDS = frozenset(
    {
        "policy",
        "expires_at",
        "max_sessions",
        "rate_limit_kbps",
        "dns_mode",
        "notifications",
        "quota_mb",
        "schedule",
    }
)
POLICY_TEMPLATE_FIELDS = frozenset(
    {"id", "name", "description", "group_name", "controls", "protected", "created_at", "updated_at"}
)
POLICY_TEMPLATE_ASSIGNMENT_FIELDS = frozenset(
    {"vpn_user", "template_id", "overrides", "assigned_at", "updated_at"}
)


def _same_origin(left: str, right: str) -> bool:
    """Compare serialized HTTP origins, normalizing host case and default ports."""
    def normalized(value: str) -> tuple[str, str, int] | None:
        try:
            parsed = urllib.parse.urlsplit(value)
            if (
                parsed.scheme.casefold() not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
            ):
                return None
            port = parsed.port
        except ValueError:
            return None
        scheme = parsed.scheme.casefold()
        if port is None:
            port = 443 if scheme == "https" else 80
        return scheme, parsed.hostname.rstrip(".").casefold(), port

    parsed_left = normalized(left)
    return parsed_left is not None and parsed_left == normalized(right)


def _routeros_auth_failure_kind(error: RouterOSError) -> str:
    """Classify credential rejection separately from authorization and outages."""
    if error.failure_kind == "account_unavailable":
        return "credentials_rejected"
    if error.failure_kind in {"credentials_rejected", "permission_denied"}:
        return error.failure_kind
    if error.failure_kind is not None:
        return "unavailable"
    if error.status == HTTPStatus.UNAUTHORIZED:
        return "credentials_rejected"
    if error.status == HTTPStatus.FORBIDDEN:
        return "permission_denied"
    return "unavailable"


def _origin_header_relation(values: list[str], expected_origin: str, *, referer: bool = False) -> str:
    """Classify origin-like headers for logs without retaining their values."""
    if not values:
        return "absent"
    if len(values) > 1:
        return "duplicate"
    value = values[0]
    if value.strip().casefold() == "null":
        return "null"
    try:
        parsed = urllib.parse.urlsplit(value)
        if (
            parsed.scheme.casefold() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return "invalid"
        # Force validation of a malformed port before classifying it as foreign.
        _ = parsed.port
        if not referer and (parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
            return "invalid"
    except ValueError:
        return "invalid"
    serialized_origin = f"{parsed.scheme}://{parsed.netloc}" if referer else value
    return "same" if _same_origin(serialized_origin, expected_origin) else "other"


def operations_timeline(
    audit: list[dict[str, Any]],
    deployments: list[dict[str, Any]],
    health: list[dict[str, Any]],
    *,
    integrations: list[dict[str, Any]] | None = None,
    connections: list[dict[str, Any]] | None = None,
    start_at: int | None = None,
    end_at: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Join bounded, already-redacted dashboard ledgers without implying completeness."""
    generated_at = int(time.time() if now is None else now)
    events: list[dict[str, Any]] = []
    for item in audit:
        occurred_at = int(item.get("created_at", 0) or 0)
        if occurred_at <= 0:
            continue
        action = str(item.get("action", "change"))[:80]
        outcome = str(item.get("status", "unknown"))[:24]
        events.append({
            # The SQLite audit row ID is stable across timeline refreshes and
            # additions. The fallback keeps pure callers with legacy fixtures
            # deterministic without pretending their synthetic ID is durable.
            "id": (
                f"audit:{int(item['id'])}"
                if item.get("id") is not None
                else f"audit:legacy:{occurred_at}:{action}:{len(events)}"
            ),
            "occurred_at": occurred_at,
            "source": "dashboard audit",
            "type": "change",
            "actor": str(item.get("actor", ""))[:64],
            "target": str(item.get("target", ""))[:96],
            "outcome": outcome,
            "severity": "warning" if outcome in {"failed", "denied", "unknown", "partial"} else "info",
            "summary": action.replace(".", " ").replace("_", " ").capitalize(),
        })
    for item in deployments:
        occurred_at = int(item.get("created_at", 0) or 0)
        if occurred_at <= 0:
            continue
        outcome = str(item.get("status", "unknown"))[:24]
        events.append({
            "id": f"deployment:{item.get('id', occurred_at)}",
            "occurred_at": occurred_at,
            "source": "deployment ledger",
            "type": "deployment",
            "actor": "",
            "target": str(item.get("channel", "runtime"))[:32],
            "outcome": outcome,
            "severity": "warning" if outcome in {"failed", "unknown", "partial"} else "info",
            "summary": f"Release {str(item.get('version', 'unknown'))[:48]} · {outcome}",
        })
    for item in health:
        occurred_at = int(item.get("created_at", 0) or 0)
        if occurred_at <= 0:
            continue
        outcome = str(item.get("overall", "unavailable"))[:24]
        events.append({
            "id": f"health:{item.get('id', occurred_at)}",
            "occurred_at": occurred_at,
            "source": "health checks",
            "type": "health",
            "actor": "",
            "target": "dashboard and RouterOS readiness",
            "outcome": outcome,
            "severity": "warning" if outcome != "healthy" else "info",
            "summary": (
                f"{int(item.get('healthy_count', 0) or 0)} healthy · "
                f"{int(item.get('warning_count', 0) or 0)} review · "
                f"{int(item.get('unavailable_count', 0) or 0)} unavailable"
            ),
        })
    for item in integrations or []:
        occurred_at = int(item.get("delivered_at") or item.get("dead_lettered_at") or item.get("created_at", 0) or 0)
        if occurred_at <= 0:
            continue
        event_type = str(item.get("event_type", ""))
        # The outbox is currently audit-only; never surface arbitrary database
        # values as a type, target, summary, or label.
        if event_type != "audit":
            continue
        dead_lettered = bool(item.get("dead_lettered_at"))
        delivered = bool(item.get("delivered_at"))
        outcome = "dead-lettered" if dead_lettered else "delivered" if delivered else "pending"
        events.append({
            "id": f"integration:{int(item.get('source_id', 0) or 0)}",
            "occurred_at": occurred_at,
            "source": "integration delivery",
            "type": "integration",
            "actor": "",
            "target": "audit event delivery",
            "outcome": outcome,
            "severity": "warning" if dead_lettered else "info",
            "summary": (
                f"Audit delivery {outcome} · {max(0, int(item.get('attempts', 0) or 0))} attempts"
            ),
        })
    connections_included = connections is not None
    for item in connections or []:
        row_id = int(item.get("id", 0) or 0)
        username = str(item.get("vpn_user", ""))[:64]
        connected_at = int(item.get("connected_at", 0) or 0)
        if row_id <= 0 or connected_at <= 0:
            continue
        events.append({
            "id": f"connection:{row_id}:connected",
            "occurred_at": connected_at,
            "source": "session snapshot history",
            "type": "session",
            "actor": "",
            "target": username,
            "outcome": "observed",
            "severity": "info",
            "timestamp_quality": "uptime-derived",
            "summary": "VPN session appeared in a RouterOS snapshot",
        })
        disconnected_at = int(item.get("disconnected_at", 0) or 0)
        if disconnected_at > 0:
            events.append({
                "id": f"connection:{row_id}:absent",
                "occurred_at": disconnected_at,
                "source": "session snapshot history",
                "type": "session",
                "actor": "",
                "target": username,
                "outcome": "not-observed",
                "severity": "info",
                "timestamp_quality": "absence-observed",
            "summary": "VPN session was absent from a later RouterOS snapshot",
        })
    if start_at is not None:
        events = [event for event in events if event["occurred_at"] >= int(start_at)]
    if end_at is not None:
        events = [event for event in events if event["occurred_at"] < int(end_at)]
    events.sort(key=lambda item: (item["occurred_at"], item["id"]), reverse=True)
    bounded = events[:150]
    for event in bounded:
        event["clock_skew_seconds"] = max(0, event["occurred_at"] - generated_at)
        event["age_seconds"] = max(0, generated_at - event["occurred_at"])
        event["related_events"] = []

    audit_events = {event["id"]: event for event in bounded if event["type"] == "change"}
    def source_row_id(event: dict[str, Any], expected_type: str) -> int:
        if event.get("type") != expected_type:
            return 0
        try:
            return int(str(event.get("id", "")).split(":", 1)[1])
        except (IndexError, ValueError):
            return 0

    integration_events = {}
    for event in bounded:
        row_id = source_row_id(event, "integration")
        if row_id:
            integration_events[row_id] = event
    for event in bounded:
        related: list[dict[str, Any]] = []
        source_id = source_row_id(event, "integration")
        if event["type"] == "integration" and source_id:
            source_event = audit_events.get(f"audit:{source_id}")
            if source_event is not None:
                related.append({
                    "event_id": source_event["id"], "source": source_event["source"],
                    "relation": "delivery-of", "delta_seconds": event["occurred_at"] - source_event["occurred_at"],
                })
        if event["type"] == "change":
            source_id = source_row_id(event, "change")
            delivery_event = integration_events.get(source_id)
            if delivery_event is not None:
                related.append({
                    "event_id": delivery_event["id"], "source": delivery_event["source"],
                    "relation": "delivery-status", "delta_seconds": event["occurred_at"] - delivery_event["occurred_at"],
                })
        for other in bounded:
            if other["id"] == event["id"]:
                continue
            delta = event["occurred_at"] - other["occurred_at"]
            same_account = (
                {event["type"], other["type"]} == {"session", "change"}
                and bool(event.get("target"))
                and str(event.get("target", "")).casefold() == str(other.get("target", "")).casefold()
                and abs(delta) <= 300
            )
            global_context = (
                event["type"] in {"health", "deployment"}
                and other["type"] in {"session", "change"}
                or other["type"] in {"health", "deployment"}
                and event["type"] in {"session", "change"}
            ) and abs(delta) <= 120
            if same_account:
                related.append({
                    "event_id": other["id"], "source": other["source"],
                    "relation": "same-account-near-time", "delta_seconds": delta,
                })
            elif global_context:
                related.append({
                    "event_id": other["id"], "source": other["source"],
                    "relation": "nearby-context", "delta_seconds": delta,
                })
        event["related_events"] = sorted(
            related,
            key=lambda item: (0 if item["relation"] in {"delivery-of", "delivery-status"} else 1 if item["relation"] == "same-account-near-time" else 2, abs(item["delta_seconds"]), item["event_id"]),
        )[:5]
        relations = {item["relation"] for item in event["related_events"]}
        event["relationship_summary"] = (
            "Delivery status for this audit event" if relations & {"delivery-of", "delivery-status"} else
            "Same account within five minutes · temporal association, not proof of cause" if "same-account-near-time" in relations else
            "Nearby health/deployment signal · context only, not proof of cause" if "nearby-context" in relations else
            ""
        )
    return {
        "events": bounded,
        "generated_at": generated_at,
        "coverage": {
            "complete": False,
            "message": (
                "Bounded dashboard audit, health, deployment, and integration-delivery observations only. "
                + (
                    "Session starts are estimated from RouterOS uptime; an end is recorded when a later snapshot omits the session. "
                    "Same-account/time and nearby health/deployment links are context, not proof of cause. "
                    if connections_included else ""
                )
                + "RouterOS session/traffic events are not a complete durable feed; gaps are possible."
            ),
        },
    }


def container_image_target(architecture: Any) -> dict[str, Any]:
    """Describe the published image target for a RouterOS architecture.

    RouterOS reports several architecture names, but the public image is only
    validated for ARM64 hardware and x86/CHR (published as AMD64).  Keeping
    this mapping server-side prevents the installation wizard from suggesting
    an image tag that the router cannot execute.
    """
    detected = str(architecture or "unknown").strip().lower()
    targets = {
        "arm64": ("arm64", "ARM64 production image"),
        "amd64": ("amd64", "AMD64 evaluation image"),
        "x86": ("amd64", "AMD64 evaluation image"),
    }
    target = targets.get(detected)
    if target:
        suffix, label = target
        return {
            "architecture": detected,
            "image_suffix": suffix,
            "supported": True,
            "status": "pass",
            "label": label,
            "detail": f"Use the immutable image tag ending in -{suffix}.",
        }
    return {
        "architecture": detected,
        "image_suffix": None,
        "supported": False,
        "status": "fail",
        "label": "Unsupported container target",
        "detail": (
            f"RouterOS reports {detected}; this release publishes only arm64 and amd64 images. "
            "Do not install a different architecture tag."
        ),
    }


def _used_percent(free: Any, total: Any) -> int:
    """Return a bounded used percentage from RouterOS capacity fields."""
    try:
        total_value = int(total or 0)
        free_value = int(free or 0)
    except (TypeError, ValueError):
        return 0
    if total_value <= 0:
        return 0
    return max(0, min(100, round((total_value - free_value) * 100 / total_value)))


def _migration_replacement_problem(
    certificate: dict[str, Any] | None,
    *,
    vpn_user: str,
    current_ca: str,
    require_unexpired: bool,
) -> str:
    """Return a safe reason when a migration replacement is not usable."""
    if not certificate or certificate.get("revoked"):
        return "missing or revoked"
    if not current_ca or str(certificate.get("certificate_authority", "")) != current_ca:
        return "not issued by the configured CA"
    if not str(certificate.get("id", "")) or not str(certificate.get("fingerprint", "")):
        return "identity could not be verified"
    expected_prefix = f"{vpn_user.casefold()}-"
    if not vpn_user or not str(certificate.get("common_name", "")).casefold().startswith(expected_prefix):
        return "not associated with the VPN user"
    if require_unexpired:
        remaining = _certificate_remaining_seconds(certificate.get("expires_after"))
        if remaining is None:
            return "expiry is unknown"
        if remaining <= 0:
            return "expired"
    return ""


def service_health_snapshot(
    *,
    router: dict[str, Any] | None,
    ovpn_server: dict[str, Any] | None,
    certificates: list[dict[str, Any]] | None,
    config: RuntimeConfig,
    database_ready: bool,
    unavailable_reason: str = "",
) -> dict[str, Any]:
    """Build a non-mutating readiness view from already-fetched state.

    The response intentionally exposes useful operational guidance without
    disclosing RouterOS errors, credentials, or local storage paths.
    """
    if unavailable_reason:
        return {
            "overall": "unavailable",
            "checked_at": int(time.time()),
            "checks": [{
                "id": "routeros-rest",
                "name": "RouterOS REST connection",
                "status": "unavailable",
                "impact": "Live VPN health cannot be verified until the router responds.",
                "remediation": "Confirm the dashboard container can reach RouterOS REST over HTTPS, then refresh.",
            }],
        }

    router = router or {}
    ovpn_server = ovpn_server or {}
    certificates = certificates or []
    checks: list[dict[str, str]] = []

    def add(identifier: str, name: str, status: str, impact: str, remediation: str) -> None:
        checks.append({"id": identifier, "name": name, "status": status, "impact": impact, "remediation": remediation})

    add(
        "routeros-rest", "RouterOS REST connection", "healthy",
        "The dashboard can read the router and apply only reviewed changes.",
        "No action needed.",
    )
    add(
        "dashboard-storage", "Dashboard data store", "healthy" if database_ready else "unavailable",
        "Profiles, user controls, alerts, and change history are persistent." if database_ready else "Dashboard changes cannot be stored safely.",
        "No action needed." if database_ready else "Verify the container's persistent storage mount and available disk space, then refresh.",
    )
    if not ovpn_server.get("name"):
        add("openvpn-service", "OpenVPN server", "unavailable", "New VPN connections cannot be accepted.", "Create or select the RouterOS OpenVPN server, then refresh.")
    elif not ovpn_server.get("enabled"):
        add("openvpn-service", "OpenVPN server", "warning", "The configured OpenVPN server is currently disabled.", "Enable the selected OpenVPN server in WinBox after reviewing its configuration.")
    else:
        add("openvpn-service", "OpenVPN server", "healthy", "The configured OpenVPN server is enabled.", "No action needed.")

    try:
        config.topology.require_profile_generation(policy="full-tunnel", dns_mode="router")
    except ConfigurationError:
        add("profile-issuing", "Profile issuing prerequisites", "warning", "The dashboard may be unable to generate a complete phone profile.", "Set the required OVPN topology values in the container environment, then restart the dashboard.")
    else:
        add("profile-issuing", "Profile issuing prerequisites", "healthy", "New device profiles can be generated from the configured topology.", "No action needed.")

    if certificates:
        expiring = []
        expired = []
        unknown_expiry = []
        for certificate in certificates:
            if certificate.get("revoked"):
                continue
            remaining = _certificate_remaining_seconds(certificate.get("expires_after"))
            if remaining is None:
                unknown_expiry.append(str(certificate.get("name", "certificate")))
                continue
            if remaining <= 0:
                expired.append(str(certificate.get("name", "certificate")))
            elif remaining <= 30 * 86400:
                expiring.append(str(certificate.get("name", "certificate")))
        if expired:
            add("certificate-inventory", "Client certificate inventory", "warning", f"{len(expired)} active client certificate(s) have expired.", "Open Device Profiles and use Add another device to issue a replacement profile, then revoke the expired device.")
        elif expiring:
            add("certificate-inventory", "Client certificate inventory", "warning", f"{len(expiring)} active client certificate(s) expire within 30 days.", "Open Device Profiles and use Add another device to issue a replacement profile before expiry.")
        elif unknown_expiry:
            add("certificate-inventory", "Client certificate inventory", "warning", f"Expiry could not be confirmed for {len(unknown_expiry)} active client certificate(s).", "Refresh the RouterOS certificate inventory and verify its remaining-validity value before relying on expiry status.")
        else:
            add("certificate-inventory", "Client certificate inventory", "healthy", f"{len(certificates)} OpenVPN client certificate(s) are visible to the dashboard.", "No action needed.")
    else:
        add("certificate-inventory", "Client certificate inventory", "warning", "No OpenVPN client certificates were found for the configured CA.", "Issue a device profile or verify the configured CA name before distributing access.")

    capacity = max(
        _used_percent(router.get("free-memory"), router.get("total-memory")),
        _used_percent(router.get("free-hdd-space"), router.get("total-hdd-space")),
        max(0, min(100, int(router.get("cpu-load", 0) or 0))),
    )
    if capacity >= 95:
        capacity_status, capacity_impact = "warning", "Router capacity is critically high and may affect VPN reliability."
    elif capacity >= 85:
        capacity_status, capacity_impact = "warning", "Router capacity is elevated; monitor VPN performance."
    else:
        capacity_status, capacity_impact = "healthy", "Router CPU, memory, and storage are within the dashboard threshold."
    add("router-capacity", "Router capacity", capacity_status, capacity_impact, "Review CPU, memory, and storage in WinBox; reduce load or free storage before VPN users are affected." if capacity_status == "warning" else "No action needed.")

    statuses = {item["status"] for item in checks}
    overall = "unavailable" if "unavailable" in statuses else ("warning" if "warning" in statuses else "healthy")
    return {"overall": overall, "checked_at": int(time.time()), "checks": checks}


def baked_release_value(name: str) -> str:
    """Read one explicit, non-secret release value baked into the image."""
    try:
        value = (ROOT / name).read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    return value or "unknown"


def resolve_client_ip(
    peer: str,
    forwarded_header: str,
    *,
    trusted_proxy_header: str | None,
    trusted_proxy_sources: tuple[str, ...],
) -> str:
    if trusted_proxy_header and peer in trusted_proxy_sources:
        if trusted_proxy_header == "X-Forwarded-For":
            try:
                # Resolve a standard proxy chain from the trusted server side:
                # discard known hops, then use the nearest untrusted address.
                forwarded = [
                    ipaddress.ip_address(value.strip()).compressed
                    for value in forwarded_header.split(",")
                ]
            except ValueError:
                return peer
            for address in reversed(forwarded):
                if address not in trusted_proxy_sources:
                    return address
            return peer
        try:
            # Single-address proxy headers such as CF-Connecting-IP must not
            # contain a forwarded chain.
            return ipaddress.ip_address(forwarded_header.strip()).compressed
        except ValueError:
            return peer
    return peer


@dataclass(slots=True)
class AppContext:
    router: RouterOSClient
    store: MetadataStore
    sessions: SessionStore
    limiter: LoginRateLimiter
    config: RuntimeConfig
    release_version: str = "unknown"
    release_revision: str = "unknown"
    telemetry_state: TelemetryRuntimeState | None = None
    telemetry_runtime: TelemetryRuntime | None = None
    integration_dispatcher: WebhookDispatcher | None = None
    review_coordinator: RedisReviewCoordinator | None = None

    @property
    def public_origin(self) -> str:
        return self.config.public_origin


@dataclass(slots=True)
class SharedProfile:
    payload: bytes
    filename: str
    access_code_digest: bytes
    expires_at: float
    downloads: int = 0
    failed_attempts: int = 0
    locked_until: float = 0


class ProfileShareStoreClosedError(RuntimeError):
    """Raised when a profile share is created after shutdown has begun."""


class ProfileShareStore:
    """Bounded profile shares authorized by a separate short-lived access code."""

    ttl_seconds = 600
    max_downloads = 3
    max_failed_attempts = 5
    lockout_seconds = 60
    access_code_digits = 12
    purge_interval_seconds = 30.0

    def __init__(self, *, purge_interval_seconds: float | None = None) -> None:
        self._items: dict[str, SharedProfile] = {}
        self._lock = threading.Lock()
        self._closed = False
        self._purge_interval_seconds = (
            self.purge_interval_seconds
            if purge_interval_seconds is None
            else purge_interval_seconds
        )
        if self._purge_interval_seconds <= 0:
            raise ValueError("Profile share purge interval must be positive")
        self._purge_stop = threading.Event()
        self._purge_thread = threading.Thread(
            target=self._purge_expired_loop,
            name="vpn-dashboard-profile-share-purge",
            daemon=True,
        )
        self._purge_thread.start()

    def close(self) -> None:
        """Reject new shares, stop expiry cleanup, and discard retained profiles."""
        with self._lock:
            self._closed = True
            self._items.clear()
        self._purge_stop.set()
        if self._purge_thread is not threading.current_thread():
            self._purge_thread.join(timeout=2)

    def _purge_expired_loop(self) -> None:
        while not self._purge_stop.wait(self._purge_interval_seconds):
            with self._lock:
                self._purge(time.time())

    def put(self, payload: bytes, filename: str) -> tuple[str, str, int]:
        share_id = secrets.token_urlsafe(24)
        access_code = f"{secrets.randbelow(10**self.access_code_digits):0{self.access_code_digits}d}"
        access_code_digest = hashlib.sha256(access_code.encode("ascii")).digest()
        with self._lock:
            if self._closed:
                raise ProfileShareStoreClosedError("Profile share store is closed")
            now = time.time()
            self._purge(now)
            self._items[share_id] = SharedProfile(
                payload=payload,
                filename=filename,
                access_code_digest=access_code_digest,
                expires_at=now + self.ttl_seconds,
            )
        return share_id, access_code, self.ttl_seconds

    def take(self, share_id: str, access_code: str) -> SharedProfile | None:
        with self._lock:
            now = time.time()
            self._purge(now)
            item = self._items.get(share_id)
            if item is None:
                return None
            valid_input = re.fullmatch(
                r"(?:[0-9]{12}|[0-9]{4}-[0-9]{4}-[0-9]{4})",
                access_code,
            ) is not None
            normalized_code = access_code.replace("-", "") if valid_input else ""
            valid_format = re.fullmatch(r"[0-9]{12}", normalized_code) is not None
            candidate_digest = (
                hashlib.sha256(normalized_code.encode("ascii")).digest()
                if valid_format
                else b""
            )
            valid_code = valid_format and secrets.compare_digest(
                item.access_code_digest,
                candidate_digest,
            )
            if not valid_code:
                if item.locked_until > now:
                    return None
                if item.locked_until:
                    item.failed_attempts = 0
                    item.locked_until = 0
                item.failed_attempts += 1
                if item.failed_attempts >= self.max_failed_attempts:
                    item.failed_attempts = 0
                    item.locked_until = min(now + self.lockout_seconds, item.expires_at)
                return None
            item.failed_attempts = 0
            item.locked_until = 0
            item.downloads += 1
            if item.downloads >= self.max_downloads:
                self._items.pop(share_id, None)
            return SharedProfile(
                item.payload,
                item.filename,
                item.access_code_digest,
                item.expires_at,
                item.downloads,
                item.failed_attempts,
                item.locked_until,
            )

    def is_available(self, share_id: str) -> bool:
        """Check without consuming a download; expired entries are purged."""
        with self._lock:
            now = time.time()
            self._purge(now)
            item = self._items.get(share_id)
            return item is not None and item.expires_at > now

    def publish_if_open(self, share_id: str, publish: Callable[[], None]) -> bool:
        """Serialize a successful link response with expiry and shutdown."""
        with self._lock:
            now = time.time()
            self._purge(now)
            if self._closed or share_id not in self._items:
                return False
            # Serialize the response write with close so it cannot advertise a link that was just cleared.
            publish()
            return True

    def is_locked(self, share_id: str) -> bool:
        with self._lock:
            item = self._items.get(share_id)
            return item is not None and item.locked_until > time.time()

    def _purge(self, now: float) -> None:
        for share_id, item in list(self._items.items()):
            if item.expires_at <= now:
                self._items.pop(share_id, None)


@dataclass(slots=True)
class ReviewReceipt:
    session_id: str
    intent_digest: str
    expires_at: float
    resource_key: str | None = None
    resource_revision: int | None = None
    coordination_epoch: str | None = None


USER_PROVISIONING_GATE_RESOURCE = "vpn-user-provisioning-gate"


def _username_lock_resource(username: str) -> str:
    return f"vpn-username:{username.strip().casefold()}"


class ReviewLockGroup:
    """Assert all leases protecting one RouterOS operation remain owned."""

    def __init__(self, *locks: Any | None) -> None:
        self._locks = tuple({id(lock): lock for lock in locks if lock is not None}.values())

    def assert_owned(self) -> None:
        for lock in self._locks:
            lock.assert_owned()


class ReviewReceiptStore:
    """Bounded one-time session-bound review receipts with atomic claims."""

    ttl_seconds = 600
    max_items = 4096

    def __init__(self, coordinator: RedisReviewCoordinator | None = None) -> None:
        self._items: dict[str, ReviewReceipt] = {}
        self._lock = threading.Lock()
        self._secret_key = secrets.token_bytes(32)
        self._coordinator = coordinator
        self._resource_revisions: dict[str, int] = {}
        # Stripe locks keep the serialization table bounded while ensuring
        # reviewed edits for one RouterOS user cannot race.
        self._resource_locks = tuple(threading.RLock() for _ in range(64))

    def secret_commitment(self, value: str) -> str:
        """Bind secret input to a review without retaining or exposing it."""
        return hmac.new(self._secret_key, value.encode("utf-8"), hashlib.sha256).hexdigest()

    @staticmethod
    def assert_lock_owned(lock: Any | None) -> None:
        if lock is not None:
            lock.assert_owned()

    @contextlib.contextmanager
    def resource_lock(self, resource_key: str):
        digest = hashlib.sha256(resource_key.encode("utf-8")).digest()
        slot = int.from_bytes(digest[:4], "big") % len(self._resource_locks)
        with self._resource_locks[slot]:
            if self._coordinator is None:
                yield None
            else:
                with self._coordinator.resource_lock(resource_key) as lock:
                    yield lock

    @contextlib.contextmanager
    def resource_locks(self, resource_keys: list[str] | tuple[str, ...]):
        """Acquire multiple user locks in stable order to avoid deadlocks."""
        with contextlib.ExitStack() as stack:
            acquired = {
                key: stack.enter_context(self.resource_lock(key))
                for key in sorted(set(resource_keys))
            }
            yield acquired

    @contextlib.contextmanager
    def mutation_locks(self, resource_keys: list[str] | tuple[str, ...]):
        """Acquire user locks behind the account-provisioning cleanup gate."""
        resource_stack = contextlib.ExitStack()
        try:
            with self.resource_lock(USER_PROVISIONING_GATE_RESOURCE):
                acquired = {
                    key: resource_stack.enter_context(self.resource_lock(key))
                    for key in sorted(set(resource_keys))
                }
            # Release the short global gate once resource ownership is secured.
            # Provisioning holds the same gate through creation and cleanup.
            yield acquired
        finally:
            resource_stack.close()

    def invalidate(self, resource_key: str) -> None:
        """Invalidate outstanding reviews after another path mutates a user."""
        if self._coordinator is None:
            with self._lock:
                self._resource_revisions[resource_key] = (
                    self._resource_revisions.get(resource_key, 0) + 1
                )
            return
        epoch = self._coordinator.current_epoch()
        revision = self._coordinator.current_revision(resource_key)
        if not self._coordinator.advance_if_current(resource_key, revision, epoch):
            raise RedisReviewCoordinationError(
                "Redis review coordination state changed; restart the dashboard before retrying"
            )

    def issue(
        self,
        session_id: str,
        intent_digest: str,
        *,
        resource_key: str | None = None,
    ) -> str:
        now = time.time()
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._purge(now)
            if len(self._items) >= self.max_items:
                self._items.pop(next(iter(self._items)))
            self._items[token] = ReviewReceipt(
                session_id=session_id,
                intent_digest=intent_digest,
                expires_at=now + self.ttl_seconds,
                resource_key=resource_key,
                coordination_epoch=(
                    self._coordinator.current_epoch()
                    if resource_key is not None and self._coordinator is not None
                    else None
                ),
                resource_revision=(
                    self._coordinator.current_revision(resource_key)
                    if resource_key is not None and self._coordinator is not None
                    else self._resource_revisions.get(resource_key, 0)
                    if resource_key is not None else None
                ),
            )
        return token

    def consume(
        self,
        token: str,
        session_id: str,
        intent_digest: str,
        *,
        resource_key: str | None = None,
    ) -> bool:
        now = time.time()
        with self._lock:
            self._purge(now)
            receipt = self._items.get(token)
            if (
                receipt is None
                or receipt.expires_at <= now
                or not hmac.compare_digest(receipt.session_id, session_id)
                or not hmac.compare_digest(receipt.intent_digest, intent_digest)
                or receipt.resource_key != resource_key
            ):
                return False
            if resource_key is not None:
                if self._coordinator is not None:
                    if receipt.coordination_epoch != self._coordinator.current_epoch():
                        return False
                    current_revision = self._coordinator.current_revision(resource_key)
                else:
                    current_revision = self._resource_revisions.get(resource_key, 0)
                if receipt.resource_revision != current_revision:
                    return False
            if resource_key is not None and self._coordinator is not None:
                if receipt.resource_revision is None or not self._coordinator.advance_if_current(
                    resource_key,
                    receipt.resource_revision,
                    str(receipt.coordination_epoch),
                ):
                    return False
            # Validate ownership and intent before consuming. A denied request
            # from another session must not burn the issuing session's receipt.
            self._items.pop(token, None)
            if resource_key is not None and self._coordinator is None:
                # Any other edit preview for this account was based on a
                # pre-attempt state and must be reviewed again.
                self._resource_revisions[resource_key] = self._resource_revisions.get(resource_key, 0) + 1
            return True

    def _purge(self, now: float) -> None:
        for token, receipt in list(self._items.items()):
            if receipt.expires_at <= now:
                self._items.pop(token, None)


class DashboardServer(AutomationMixin, ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], context: AppContext) -> None:
        super().__init__(address, DashboardHandler)
        self.context = context
        self.socketio_engine = os.environ.get("SOCKETIO_ENGINE", "polling").strip().casefold() or "polling"
        self.profile_shares = ProfileShareStore()
        self.review_receipts = ReviewReceiptStore(context.review_coordinator)
        self.telemetry_runtime = TelemetryRuntime(
            sessions=context.sessions,
            rest_url=context.config.routeros_rest_url,
            ca_file=context.config.routeros_ca_file,
            insecure_tls=context.config.routeros_insecure_tls,
            api_ssl_port=context.config.routeros_api_ssl_port,
            requested_transport=context.config.live_transport,
            role_resolver=lambda session: context.router.get_admin_role_fresh(
                RouterOSCredentials(session.username, session.password)
            ),
            on_session_snapshot=context.store.observe_sessions,
        )
        self.context.telemetry_runtime = self.telemetry_runtime
        self.context.telemetry_state = self.telemetry_runtime.state
        self.socketio_bridge = (
            SocketIOPollingBridge(
                self.telemetry_runtime.gateway,
                self.telemetry_runtime.principal_for_session,
            )
            if self.telemetry_runtime.enabled
            else None
        )
        self.telemetry_runtime.start()
        self._telemetry_stop = threading.Event()
        self._telemetry_thread = threading.Thread(
            target=self._telemetry_loop,
            name="vpn-dashboard-telemetry",
            daemon=True,
        )
        self._telemetry_thread.start()

    def shutdown(self) -> None:
        self.profile_shares.close()
        self._telemetry_stop.set()
        super().shutdown()
        self._telemetry_thread.join(timeout=2)
        self.telemetry_runtime.stop()
        if self.context.integration_dispatcher is not None:
            self.context.integration_dispatcher.stop()

    def close(self) -> None:
        """Stop runtime workers when the server is owned by another host."""
        self.profile_shares.close()
        self._telemetry_stop.set()
        self._telemetry_thread.join(timeout=2)
        self.telemetry_runtime.stop()
        if self.context.integration_dispatcher is not None:
            self.context.integration_dispatcher.stop()
        self.server_close()


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer
    protocol_version = "HTTP/1.1"

    def handle_one_request(self) -> None:
        self._session_touch_candidate: str | None = None
        self._request_body_consumed = False
        self._drain_after_response = False
        # A parser error can happen before the next header block is available.
        # Never inspect a prior request's headers while reporting that error.
        if hasattr(self, "headers"):
            del self.headers
        super().handle_one_request()

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.get_all("Transfer-Encoding", [])
            or len(lengths) > 1
            or (lengths and not re.fullmatch(r"[0-9]+", lengths[0].strip(" \t")))
        ):
            # This server does not decode transfer encodings. Reject ambiguous
            # framing before any endpoint can act, not just before reuse.
            self.close_connection = True
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid request framing")
            return False
        return True

    def send_response(self, code: int, message: str | None = None) -> None:
        # A guard can reject a request before its body is read. In the direct
        # polling server, leaving that body on a persistent connection makes
        # the HTTP parser interpret it as the next request. Close instead of
        # attempting to drain attacker-controlled or ambiguously framed data.
        super().send_response(code, message)
        headers = getattr(self, "headers", None)
        if headers is not None:
            lengths = headers.get_all("Content-Length", [])
            transfer_encodings = headers.get_all("Transfer-Encoding", [])
            unread_body = bool(transfer_encodings) or len(lengths) > 1
            if lengths and not unread_body:
                length_text = lengths[0].strip(" \t")
                unread_body = not re.fullmatch(r"[0-9]+", length_text) or (
                    any(char != "0" for char in length_text)
                    and not getattr(self, "_request_body_consumed", False)
                )
            if unread_body:
                self.close_connection = True
                self._drain_after_response = True
                self.send_header("Connection", "close")

    def finish(self) -> None:
        super().finish()
        if not getattr(self, "_drain_after_response", False):
            return
        # A TCP close with unread input can reset the connection before the
        # peer receives the rejection. Send EOF first, then discard a bounded
        # amount of input for a bounded time. Never reuse this connection.
        try:
            self.connection.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + 0.1
            remaining = 65536
            while remaining:
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    break
                self.connection.settimeout(timeout)
                data = self.connection.recv(min(remaining, 4096))
                if not data:
                    break
                remaining -= len(data)
        except OSError:
            pass

    def log_message(self, message: str, *args: Any) -> None:
        try:
            rendered = message % args
        except (TypeError, ValueError):
            rendered = ""
        status_match = re.search(r'"\s+(\d{3})(?:\s|$)', rendered)
        method = self.command if self.command in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} else "OTHER"
        status = status_match.group(1) if status_match else "unknown"
        # Request paths may contain short-lived bearer profile-share tokens;
        # peer addresses are private operational data. Neither belongs in logs.
        print(f"http method={method} status={status}")

    def _client_ip(self) -> str:
        peer = self.client_address[0]
        context = self.server.context
        header = context.config.trusted_proxy_header
        forwarded_header = ""
        if header:
            forwarded_header = ", ".join(
                value.strip() for value in (self.headers.get_all(header, []) or [])
            )
        return resolve_client_ip(
            peer,
            forwarded_header,
            trusted_proxy_header=header,
            trusted_proxy_sources=context.config.trusted_proxy_sources,
        )

    def _headers(
        self,
        status: int,
        content_type: str,
        length: int,
        *,
        extra: dict[str, str] | None = None,
    ) -> None:
        safe_extra_headers = _validated_response_headers(extra)
        self.send_response(status)
        session_id = self._session_touch_candidate
        self._session_touch_candidate = None
        if session_id and int(status) < HTTPStatus.BAD_REQUEST:
            # Only successful, fully-guarded requests extend the idle lifetime.
            self.server.context.sessions.get(session_id, touch=True)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        for key, value in safe_extra_headers:
            # Keep newline removal at the HTTP sink as a defense in depth.
            value = value.replace("\n", "").replace("\r", "")
            self.send_header(key, value)
        self.end_headers()

    def _bytes(
        self,
        payload: bytes,
        *,
        status: int = 200,
        content_type: str = "text/plain; charset=utf-8",
        extra: dict[str, str] | None = None,
    ) -> None:
        self._headers(status, content_type, len(payload), extra=extra)
        self.wfile.write(payload)

    def _html(self, document: str, status: int = 200, extra: dict[str, str] | None = None) -> None:
        self._bytes(
            document.encode("utf-8"),
            status=status,
            content_type="text/html; charset=utf-8",
            extra=extra,
        )

    def _json(
        self,
        value: Any,
        status: int = 200,
        extra: dict[str, str] | None = None,
    ) -> None:
        payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self._bytes(
            payload,
            status=status,
            content_type="application/json; charset=utf-8",
            extra=extra,
        )

    def _json_download(self, filename: str, value: Any) -> None:
        payload = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self._bytes(
            payload,
            content_type="application/json; charset=utf-8",
            extra={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def _telemetry_status(self) -> dict[str, Any]:
        """Return transport health without exposing RouterOS or VPN secrets."""
        runtime = self.server.context.telemetry_runtime
        if runtime is not None:
            status = runtime.status()
            status["socketio_engine"] = self.server.socketio_engine
            return status
        state = self.server.context.telemetry_state
        if state is None:
            state = TelemetryRuntimeState(self.server.context.config.live_transport)
            self.server.context.telemetry_state = state
        status = state.as_dict()
        status["socketio_engine"] = self.server.socketio_engine
        return status

    def _csv(self, filename: str, headers: list[str], rows: list[list[Any]]) -> None:
        stream = io.StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(headers)
        writer.writerows(_spreadsheet_safe_csv_rows(rows))
        self._bytes(
            stream.getvalue().encode("utf-8-sig"),
            content_type="text/csv; charset=utf-8",
            extra={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def _redirect(self, location: str, *, cookie: str | None = None) -> None:
        headers = {"Location": location}
        if cookie:
            headers["Set-Cookie"] = cookie
        self._headers(HTTPStatus.SEE_OTHER, "text/plain; charset=utf-8", 0, extra=headers)

    def _read_body(self, maximum: int = MAX_REQUEST_BODY_BYTES) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid Content-Length") from None
        if length < 0 or length > maximum:
            raise ValueError("Request body is too large")
        body = self.rfile.read(length)
        self._request_body_consumed = len(body) == length
        return body

    def _read_form(self) -> dict[str, str]:
        body = self._read_body().decode("utf-8")
        parsed = urllib.parse.parse_qs(body, keep_blank_values=True, strict_parsing=False)
        return {key: values[-1] for key, values in parsed.items()}

    def _read_json(self) -> dict[str, Any]:
        try:
            value = json.loads(self._read_body().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            raise ValueError("Invalid JSON request") from None
        if not isinstance(value, dict):
            raise ValueError("JSON body must be an object")
        return value

    def _session_id(self) -> str:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return ""
        morsel = cookie.get("__Host-vpn_session")
        return morsel.value if morsel else ""

    def _session(self, *, touch: bool = True) -> Session | None:
        self._session_touch_candidate = None
        cookie_session = self.server.context.sessions.get(self._session_id(), touch=False)
        if cookie_session:
            session = self.server.telemetry_runtime.revalidate_session(cookie_session.session_id)
            if session and touch:
                self._session_touch_candidate = session.session_id
            return session
        authorization = self.headers.get("Authorization", "")
        scheme, _, value = authorization.partition(" ")
        if scheme.casefold() != "bearer" or not value.strip():
            return None
        token = self.server.context.store.authenticate_api_token(value.strip())
        if not token:
            return None
        return Session(
            session_id=f"api-token:{token['id']}",
            username=str(token["actor"]),
            password="",
            csrf_token="",
            created_at=float(time.time()),
            last_seen=float(time.time()),
            role="read_only",
            auth_method="api_token",
            token_id=str(token["id"]),
            capabilities=frozenset(str(item) for item in token.get("capabilities", [])),
        )

    def _require_session(self, *, api: bool = False, touch: bool = True) -> Session | None:
        session = self._session(touch=touch)
        if session:
            return session
        if api:
            self._json({"error": "Authentication required"}, status=HTTPStatus.UNAUTHORIZED)
        else:
            self._redirect("/login")
        return None

    def _require_routeros_session(self, session: Session) -> bool:
        """Prevent scoped API tokens from entering RouterOS-authenticated routes."""
        if session.auth_method == "routeros":
            return True
        self._json(
            {"error": "This endpoint requires an authenticated RouterOS dashboard session"},
            status=HTTPStatus.FORBIDDEN,
        )
        return False

    def _require_csrf(self, session: Session, body_token: str = "") -> bool:
        origins = self.headers.get_all("Origin", [])
        opaque_origin_with_verified_referer = (
            len(origins) == 1
            and origins[0].strip().casefold() == "null"
            and self._login_origin_allowed()
        )
        if len(origins) > 1 or (
            origins and not _same_origin(origins[0], self.server.context.public_origin)
            and not opaque_origin_with_verified_referer
        ):
            referers = self.headers.get_all("Referer", [])
            print(
                "security event=csrf_origin_rejected "
                f"origin_count={len(origins)} "
                f"origin_relation={_origin_header_relation(origins, self.server.context.public_origin)} "
                f"referer_count={len(referers)} "
                f"referer_relation={_origin_header_relation(referers, self.server.context.public_origin, referer=True)}",
                flush=True,
            )
            self._json({"error": "Request origin is not allowed"}, status=HTTPStatus.FORBIDDEN)
            return False
        csrf_headers = self.headers.get_all("X-CSRF-Token", [])
        if len(csrf_headers) > 1:
            self._json({"error": "CSRF validation failed"}, status=HTTPStatus.FORBIDDEN)
            return False
        supplied = (csrf_headers[0] if csrf_headers else "") or body_token
        if csrf_matches(session.csrf_token, supplied):
            return True
        self._json({"error": "CSRF validation failed"}, status=HTTPStatus.FORBIDDEN)
        return False

    def _require_capabilities(
        self,
        session: Session,
        capabilities: tuple[str, ...],
        *,
        action: str = "",
    ) -> bool:
        """Enforce a named dashboard capability and record denied attempts.

        The audit entry contains only the actor, route, role, and capability;
        credentials, cookies, private keys, and profile contents are never
        included.
        """
        required = tuple(dict.fromkeys(capabilities))
        role_revalidated = session.auth_method == "routeros" and any(
            capability.endswith(".manage") for capability in required
        )
        if role_revalidated:
            session = self.server.telemetry_runtime.revalidate_session(
                session.session_id,
                force_role_check=True,
            )
            if session is None:
                self._json({"error": "Authentication required"}, status=HTTPStatus.UNAUTHORIZED)
                return False
        # Evaluate a multi-capability requirement from the same refreshed role
        # snapshot so a concurrent role change cannot satisfy each part using
        # different RouterOS reads.
        missing = next((
            capability for capability in required
            if not (
                self._session_has_capability(session, capability)
                if role_revalidated
                else self._capability_allowed(session, capability)
            )
        ), None)
        if missing is None:
            return True
        target = action or urllib.parse.urlsplit(self.path).path
        normalized = normalize_role(session.role)
        self.server.context.store.audit(
            actor=session.username,
            action="role.denied",
            target=target,
            status="denied",
            details={"role": normalized, "capability": missing},
        )
        self._json(
            {
                "error": "This role is not allowed to perform that action.",
                "role": normalized,
                "required_capability": missing,
            },
            status=HTTPStatus.FORBIDDEN,
        )
        return False

    def _require_capability(self, session: Session, capability: str, *, action: str = "") -> bool:
        return self._require_capabilities(session, (capability,), action=action)

    def _require_recent_reauthentication(
        self, session: Session, *, action: str = "changing API tokens",
    ) -> bool:
        """Require a successful RouterOS password check within the step-up window."""
        now = time.time()
        age = now - session.reauthenticated_at
        if (
            session.auth_method == "routeros"
            and 0 <= age <= SENSITIVE_ACTION_STEP_UP_SECONDS
        ):
            return True
        self._json(
            {
                "error": f"Re-authenticate with your RouterOS password before {action}.",
                "step_up_required": True,
                "max_age_seconds": SENSITIVE_ACTION_STEP_UP_SECONDS,
            },
            status=HTTPStatus.PRECONDITION_REQUIRED,
        )
        return False

    @staticmethod
    def _session_has_capability(session: Session, capability: str) -> bool:
        if session.capabilities is not None:
            return capability in session.capabilities
        return has_capability(session.role, capability)

    def _revalidated_routeros_session(self, session: Session) -> Session | None:
        """Force one current RouterOS role check per session for this request."""
        if session.auth_method != "routeros":
            return session
        refreshed_sessions = getattr(self, "_sensitive_role_sessions_this_request", None)
        if not isinstance(refreshed_sessions, dict):
            refreshed_sessions = {}
            self._sensitive_role_sessions_this_request = refreshed_sessions
        session_id = session.session_id
        if session_id not in refreshed_sessions:
            refreshed_sessions[session_id] = self.server.telemetry_runtime.revalidate_session(
                session_id,
                force_role_check=True,
            )
        refreshed_session = refreshed_sessions[session_id]
        return refreshed_session if isinstance(refreshed_session, Session) else None

    def _capability_allowed(self, session: Session, capability: str) -> bool:
        """Check a capability without emitting an error response."""
        if capability in {"audit.read", "session.manage"} and session.auth_method == "routeros":
            refreshed_session = self._revalidated_routeros_session(session)
            return refreshed_session is not None and self._session_has_capability(
                refreshed_session,
                capability,
            )
        return self._session_has_capability(session, capability)

    def _require_operator(self, session: Session) -> bool:
        """Compatibility guard for routine administration operations."""
        return self._require_capability(session, "users.manage")

    def _require_target_confirmation(self, data: dict[str, Any], target: str) -> bool:
        """Require the exact RouterOS target name for an irreversible action."""
        confirmation = str(data.get("confirmation", "")).strip()
        if hmac.compare_digest(confirmation, target):
            return True
        self._json(
            {"error": f"Type the exact target name '{target}' to confirm this action."},
            status=HTTPStatus.BAD_REQUEST,
        )
        return False

    def _checkpoint(self, session: Session, action: str) -> bool:
        """Create a non-sensitive RouterOS export before configuration changes."""
        try:
            filename = self.server.context.router.create_configuration_export(
                self._credentials(session),
                name=f"vpn-dashboard-before-{action}-{int(time.time())}",
            )
        except RouterOSError as error:
            self.server.context.store.audit(
                actor=session.username,
                action="checkpoint.create",
                target=action,
                status="failed",
                details={"reason": type(error).__name__},
            )
            self._json(
                {"error": "RouterOS configuration checkpoint failed; no change was applied."},
                status=HTTPStatus.BAD_GATEWAY,
            )
            return False
        self.server.context.store.audit(
            actor=session.username,
            action="checkpoint.create",
            target=action,
            status="success",
            details={"file": filename},
        )
        return True

    @staticmethod
    def _credentials(session: Session) -> RouterOSCredentials:
        return RouterOSCredentials(session.username, session.password)

    @staticmethod
    def _validate_username(value: str) -> str:
        if not USERNAME_PATTERN.fullmatch(value):
            raise ValueError("Username may contain letters, digits, dot, underscore, @, and hyphen")
        return value

    @staticmethod
    def _review_workflow(data: dict[str, Any]) -> str:
        workflow = str(data.get("workflow", "advanced") or "advanced").strip().lower()
        if workflow not in {"simple", "advanced"}:
            raise ValueError("Choose a valid workflow")
        return workflow

    @staticmethod
    def _review_rationale(data: dict[str, Any], workflow: str, simple_default: str) -> str:
        rationale = str(data.get("reason") or "").strip()
        if not rationale and workflow == "simple":
            rationale = simple_default
        if not 12 <= len(rationale) <= 240 or any(ord(character) < 32 for character in rationale):
            raise ValueError("Provide a reason between 12 and 240 printable characters")
        return rationale

    @staticmethod
    def _validate_secret(value: str, label: str) -> str:
        if not 8 <= len(value) <= 256:
            raise ValueError(f"{label} must be between 8 and 256 characters")
        return value

    @staticmethod
    def _validate_device(value: str) -> str:
        cleaned = value.strip()
        if not 1 <= len(cleaned) <= 64:
            raise ValueError("Device name must be between 1 and 64 characters")
        return cleaned

    @staticmethod
    def _validate_email(value: str) -> str:
        cleaned = value.strip().lower()
        if (
            len(cleaned) > 254
            or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in cleaned)
            or cleaned.count("@") != 1
        ):
            raise ValueError("Enter a valid email address")
        local, domain = cleaned.split("@", 1)
        if (
            not local
            or len(local) > 64
            or local.startswith(".")
            or local.endswith(".")
            or ".." in local
            or not domain
            or "." not in domain
        ):
            raise ValueError("Enter a valid email address")
        try:
            ascii_domain = domain.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise ValueError("Enter a valid email address") from error
        labels = ascii_domain.split(".")
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or any(not (char.isascii() and (char.isalnum() or char == "-")) for char in label)
            for label in labels
        ):
            raise ValueError("Enter a valid email address")
        return cleaned

    @staticmethod
    def _parse_controls(
        data: dict[str, Any],
        current: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        existing = current or {
            "policy": "full-tunnel", "expires_at": None, "max_sessions": 5,
            "rate_limit_kbps": 0, "dns_mode": "router", "notifications": True,
            "quota_mb": 0, "schedule": "always",
        }
        policy = str(data.get("policy", existing.get("policy", "full-tunnel")))
        if policy not in POLICY_VALUES:
            raise ValueError("Choose a valid traffic policy")
        dns_mode = str(data.get("dns_mode", existing.get("dns_mode", "router")))
        if dns_mode not in DNS_VALUES:
            raise ValueError("Choose a valid DNS mode")
        expiry = str(data.get("expiry", ""))
        if expiry:
            if expiry == "keep":
                expires_at = existing.get("expires_at")
            elif expiry == "never":
                expires_at = None
            elif expiry in EXPIRY_SECONDS:
                expires_at = int(time.time()) + EXPIRY_SECONDS[expiry]
            else:
                raise ValueError("Choose a valid access expiration")
        else:
            expires_at = existing.get("expires_at")
        try:
            max_sessions = int(data.get("max_sessions", existing.get("max_sessions", 5)) or 5)
            rate_limit_kbps = int(data.get("rate_limit_kbps", existing.get("rate_limit_kbps", 0)) or 0)
        except (TypeError, ValueError):
            raise ValueError("Connection limits must be numbers") from None
        if not 1 <= max_sessions <= 5:
            raise ValueError("Maximum devices must be between 1 and 5")
        # Keep the two earlier presets readable for existing records, while
        # exposing the larger enterprise-friendly choices in the UI.
        if rate_limit_kbps not in {0, 512, 1024, 5120, 10240, 25600, 51200, 102400}:
            raise ValueError("Choose a valid speed limit")
        try:
            quota_mb = int(data.get("quota_mb", existing.get("quota_mb", 0)) or 0)
        except (TypeError, ValueError):
            raise ValueError("Data quota must be a number") from None
        if quota_mb not in QUOTA_VALUES_MB:
            raise ValueError("Choose a valid data quota")
        schedule = str(data.get("schedule", existing.get("schedule", "always")))
        if schedule not in SCHEDULE_VALUES:
            raise ValueError("Choose a valid access schedule")
        notifications = data.get("notifications", existing.get("notifications", True))
        if isinstance(notifications, str):
            notifications = notifications.lower() in {"1", "true", "yes", "on"}
        return {
            "policy": policy,
            "expires_at": expires_at,
            "max_sessions": max_sessions,
            "rate_limit_kbps": rate_limit_kbps,
            "dns_mode": dns_mode,
            "notifications": bool(notifications),
            "quota_mb": quota_mb,
            "schedule": schedule,
        }

    def _users_with_metadata(
        self, credentials: RouterOSCredentials
    ) -> list[dict[str, Any]]:
        emails = self.server.context.store.user_emails()
        tags_by_user = self.server.context.store.all_user_tags()
        assignments = self.server.context.store.user_template_assignments()
        templates = {item["id"]: item for item in self.server.context.store.list_policy_templates()}
        period_start = DashboardServer._quota_period_start(int(time.time()))
        values = []
        for user in self.server.context.router.list_ovpn_users(credentials):
            username = str(user.get("name", ""))
            # Keep the browser response independent of the RouterOS adapter's
            # returned fields. RouterOS records can grow over time; only expose
            # the fields the VPN-user UI is designed to consume.
            public_user = {
                "id": user.get("id", ""),
                "name": username,
                "profile": user.get("profile", ""),
                "comment": user.get("comment", ""),
                "disabled": user.get("disabled", False),
            }
            stored_controls = self.server.context.store.user_controls(username)
            controls = {
                key: stored_controls[key]
                for key in STATUS_USER_CONTROL_FIELDS
                if key in stored_controls
            }
            controls["quota_used_bytes"] = self.server.context.store.quota_usage(username, period_start)
            assignment = assignments.get(username)
            template = templates.get(str(assignment.get("template_id", ""))) if assignment else None
            values.append({
                **public_user, "email": emails.get(username, ""), "controls": controls,
                "tags": tags_by_user.get(username, []),
                "template": ({"id": template["id"], "name": template["name"],
                              "group_name": template["group_name"], "overrides": assignment["overrides"]}
                             if template and assignment else None),
            })
        return values

    def _service_health(self, credentials: RouterOSCredentials) -> dict[str, Any]:
        """Collect health inputs without changing RouterOS or dashboard state."""
        try:
            router = self.server.context.router.verify_credentials(credentials)
        except RouterOSError:
            health = service_health_snapshot(
                router=None,
                ovpn_server=None,
                certificates=None,
                config=self.server.context.config,
                database_ready=False,
                unavailable_reason="router",
            )
            self._record_health_snapshot(health)
            return health

        try:
            self.server.context.store.verify_readiness()
            database_ready = True
        except Exception as error:
            print(f"service health data store unavailable reason={type(error).__name__}")
            database_ready = False

        try:
            ovpn_server = self.server.context.router.get_ovpn_server_status(credentials)
        except RouterOSError:
            ovpn_server = {}
        try:
            certificates = self.server.context.router.list_ovpn_client_certificates(credentials)
        except RouterOSError:
            certificates = []
        self._record_certificate_expiry_alerts(certificates)
        health = service_health_snapshot(
            router=router,
            ovpn_server=ovpn_server,
            certificates=certificates,
            config=self.server.context.config,
            database_ready=database_ready,
        )
        self._record_health_snapshot(health)
        return health

    def _record_health_snapshot(self, health: dict[str, Any]) -> None:
        """Persist one compact service-health observation for operators."""
        try:
            self.server.context.store.record_health_snapshot(health)
        except Exception as error:
            # Observability must never turn a healthy dashboard into an outage;
            # the current check response remains available even if the timeline
            # store is temporarily locked or read-only.
            print(f"health timeline write unavailable reason={type(error).__name__}")

    def _observability(
        self, *, include_audit: bool = False, include_sessions: bool = False
    ) -> dict[str, Any]:
        """Return local deployment history, health timeline, and rollback state."""
        def text_value(item: dict[str, Any], key: str, limit: int) -> str:
            value = item.get(key)
            return value[:limit] if isinstance(value, str) else ""

        def integer_value(item: dict[str, Any], key: str) -> int:
            value = item.get(key)
            return value if type(value) is int else 0

        events = [
            {
                "id": integer_value(item, "id"),
                "version": text_value(item, "version", 64),
                "revision": text_value(item, "revision", 128),
                "status": text_value(item, "status", 32),
                "channel": text_value(item, "channel", 32),
                "created_at": integer_value(item, "created_at"),
            }
            for item in self.server.context.store.recent_deployment_events(20)
            if isinstance(item, dict)
        ]
        health_timeline = []
        for item in self.server.context.store.recent_health_snapshots(30):
            if not isinstance(item, dict):
                continue
            checks = item.get("checks")
            health_timeline.append({
                "id": integer_value(item, "id"),
                "overall": text_value(item, "overall", 24),
                "healthy_count": integer_value(item, "healthy_count"),
                "warning_count": integer_value(item, "warning_count"),
                "unavailable_count": integer_value(item, "unavailable_count"),
                "created_at": integer_value(item, "created_at"),
                "checks": [
                    {
                        "id": text_value(check, "id", 64),
                        "status": text_value(check, "status", 24),
                    }
                    for check in checks[:50]
                    if isinstance(check, dict)
                ] if isinstance(checks, list) else [],
            })
        operations = operations_timeline(
            self.server.context.store.recent_audit(100) if include_audit else [],
            events,
            health_timeline,
            integrations=(
                self.server.context.store.recent_integration_delivery_events(50)
                if include_audit else []
            ),
            connections=(
                self.server.context.store.recent_connection_timeline(50)
                if include_sessions else []
            ),
        )
        current = {
            "version": self.server.context.release_version,
            "revision": self.server.context.release_revision,
            "status": "running",
        }
        previous = next(
            (
                item for item in events
                if str(item.get("revision")) not in {"", "unknown", str(current["revision"])}
                and str(item.get("status", "")) in {"running", "promoted", "healthy"}
            ),
            None,
        )
        return {
            "current": current,
            "deployments": events,
            "health_timeline": health_timeline,
            "operations_timeline": operations,
            "rollback": {
                "available": bool(previous),
                "revision": previous.get("revision") if previous else None,
                "version": previous.get("version") if previous else None,
                "message": (
                    "A previous immutable release is recorded locally and can be selected by the router watchdog."
                    if previous else
                    "No previous immutable release has been observed by this container yet."
                ),
                "data_preserved": True,
            },
            "generated_at": int(time.time()),
        }

    def _record_certificate_expiry_alerts(self, certificates: list[dict[str, Any]]) -> None:
        """Persist actionable certificate expiry alerts without storing secrets.

        Service health is polled by the dashboard, so this is the right place
        to turn RouterOS inventory data into a durable alert.  The metadata
        store deduplicates an alert for an hour; repeated live polls therefore
        remain cheap while an operator still sees the warning after a refresh.
        Only the certificate name and RouterOS-reported remaining validity are recorded.
        """
        now = int(time.time())
        for certificate in certificates or []:
            remaining = _certificate_remaining_seconds(certificate.get("expires_after"))
            if remaining is None:
                continue
            name = str(certificate.get("name") or "unnamed certificate")
            days = (remaining + 86399) // 86400
            if remaining <= 0:
                self.server.context.store.add_alert(
                    severity="critical",
                    action="certificate.expired",
                    target=name,
                    title="OpenVPN certificate expired",
                    details=f"RouterOS reports no remaining validity for {name}. Issue a replacement profile and revoke the expired device.",
                    now=now,
                )
            elif remaining <= 30 * 86400:
                self.server.context.store.add_alert(
                    severity="warning",
                    action="certificate.expiring",
                    target=name,
                    title="OpenVPN certificate expires soon",
                    details=f"RouterOS reports about {days} days of remaining validity for {name}. Issue a replacement profile before expiry.",
                    now=now,
                )

    def do_GET(self) -> None:
        # Sensitive audit and administrator-session projections can appear in
        # the same response. Revalidate once per RouterOS session per request
        # and reuse the fresh session snapshot across those capability checks.
        self._sensitive_role_sessions_this_request: dict[str, Session | None] = {}
        parsed_url = urllib.parse.urlsplit(self.path)
        path = parsed_url.path
        if path == "/socket.io/":
            self._socketio_get(parsed_url)
            return
        query = urllib.parse.parse_qs(parsed_url.query)
        if path == "/healthz":
            self._json({"status": "ok"})
            return
        if path == "/readyz":
            try:
                self.server.context.store.verify_readiness()
            except Exception as error:
                print(f"readiness unavailable reason={type(error).__name__}")
                self._json(
                    {"status": "unavailable"},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
                return
            self._json(
                {
                    "status": "ready",
                    "version": self.server.context.release_version,
                    "revision": self.server.context.release_revision,
                }
            )
            return
        if path == "/favicon.svg":
            self._bytes(
                FAVICON_SVG.encode("utf-8"),
                content_type="image/svg+xml",
                extra={"Cache-Control": "public, max-age=86400"},
            )
            return
        if path == "/favicon.ico":
            self._bytes(
                ico_bytes(),
                content_type="image/x-icon",
                extra={"Cache-Control": "public, max-age=86400"},
            )
            return
        share_match = re.fullmatch(r"/share/([A-Za-z0-9_-]{32,64})", path)
        if share_match:
            self._profile_share_landing(share_match.group(1))
            return
        if path.startswith("/static/"):
            self._serve_static(path)
            return
        if path == "/":
            self._redirect("/dashboard" if self._session() else "/login")
            return
        if path == "/login":
            if self._session():
                self._redirect("/dashboard")
            else:
                self._html(
                    login_page(
                        dashboard_name=self.server.context.config.dashboard_name,
                        router_display_name=self.server.context.config.router_display_name,
                    ),
                )
            return
        if path == "/dashboard":
            self._dashboard()
            return
        if path == "/metrics":
            self._metrics()
            return
        if path == "/api/events":
            self._events()
            return
        if path == "/api/telemetry":
            session = self._require_session(api=True)
            if not session or not self._require_routeros_session(session):
                return
            # REST/SSE remains available as the fallback and mutation-adjacent
            # path.  When LIVE_TRANSPORT is binary or auto, the runtime also
            # advertises the authenticated Socket.IO telemetry gateway.
            self._json({"protocol_version": 1, **self._telemetry_status()})
            return
        if path == "/api/admin/sessions":
            session = self._require_session(api=True)
            if not session:
                return
            session = self._revalidated_routeros_session(session)
            if session is None:
                self._json({"error": "Authentication required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            if not self._require_capability(session, "sessions.read"):
                return
            self._json({
                "sessions": self.server.context.sessions.snapshot(
                    current_session_id=session.session_id,
                    include_revocation_refs=self._capability_allowed(session, "session.manage"),
                ),
                "idle_timeout_seconds": self.server.context.sessions.idle_seconds,
                "absolute_timeout_seconds": self.server.context.sessions.absolute_seconds,
                "generated_at": int(time.time()),
            })
            return
        if path == "/api/admin/api-tokens":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "security.manage"):
                return
            self._json({"tokens": self.server.context.store.list_api_tokens()})
            return
        if path == "/api/reports/compliance.zip":
            self._compliance_report()
            return
        if path == "/api/reports/diagnostics.zip":
            self._diagnostic_bundle()
            return
        if path == "/api/release/verify":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "health.read"):
                return
            self._release_verify(query)
            return
        if path == "/api/policy-templates":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "policies.read"):
                return
            templates = []
            for record in self.server.context.store.list_policy_templates():
                if not isinstance(record, dict):
                    continue
                template = {key: record[key] for key in POLICY_TEMPLATE_FIELDS if key in record}
                controls = record.get("controls")
                template["controls"] = (
                    {key: controls[key] for key in POLICY_TEMPLATE_CONTROL_FIELDS if key in controls}
                    if isinstance(controls, dict)
                    else {}
                )
                templates.append(template)

            assignments = {}
            for username, record in self.server.context.store.user_template_assignments().items():
                if not isinstance(record, dict):
                    continue
                assignment = {
                    key: record[key]
                    for key in POLICY_TEMPLATE_ASSIGNMENT_FIELDS - {"overrides"}
                    if key in record
                }
                overrides = record.get("overrides")
                assignment["overrides"] = (
                    [key for key in overrides if isinstance(key, str) and key in POLICY_TEMPLATE_CONTROL_FIELDS]
                    if isinstance(overrides, list)
                    else []
                )
                assignments[str(username)] = assignment
            self._json({
                "templates": templates,
                "assignments": assignments,
            })
            return
        if path == "/api/users":
            session = self._require_session(api=True)
            if (
                not session
                or not self._require_routeros_session(session)
                or not self._require_capability(session, "users.read")
            ):
                return
            try:
                users = self._users_with_metadata(self._credentials(session))
                self._json({"users": users})
            except RouterOSError as error:
                self._json(routeros_error_payload(error), status=HTTPStatus.BAD_GATEWAY)
            return
        if path == "/api/certificate-settings":
            # This route is refreshed automatically while its panel is open;
            # passive polling must not keep an unattended session alive.
            session = self._require_session(api=True, touch=False)
            if (
                not session
                or not self._require_routeros_session(session)
                or not self._require_capability(session, "profiles.read")
            ):
                return
            try:
                observed = self.server.context.router.get_certificate_settings(
                    self._credentials(session)
                )
                if not isinstance(observed, dict):
                    observed = {}
                crl_store = str(observed.get("crl_store", "")).strip().casefold()
                if crl_store not in {"system", "ram"}:
                    crl_store = "unknown"
                self._json({
                    "status": "observed",
                    "observed_at": int(time.time()),
                    "crl_download": observed.get("crl_download") if isinstance(observed.get("crl_download"), bool) else None,
                    "crl_use": observed.get("crl_use") if isinstance(observed.get("crl_use"), bool) else None,
                    "crl_store": crl_store,
                    "downloaded_ovpn_ca_crl_current": observed.get("downloaded_ovpn_ca_crl_current") if isinstance(observed.get("downloaded_ovpn_ca_crl_current"), bool) else None,
                    "router_hosted_ovpn_ca_crl": observed.get("router_hosted_ovpn_ca_crl") if isinstance(observed.get("router_hosted_ovpn_ca_crl"), bool) else None,
                })
            except RouterOSError:
                self._json(
                    {"status": "unavailable", "observed_at": int(time.time())},
                    status=HTTPStatus.BAD_GATEWAY,
                )
            return
        if path == "/api/bulk/views":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "sessions.read"):
                return
            self._json({"views": self.server.context.store.saved_views()})
            return
        if path == "/api/status":
            # The dashboard polls status in the background every few seconds.
            # Treat it as passive observation, not operator activity.
            session = self._require_session(api=True, touch=False)
            if (
                not session
                or not self._require_routeros_session(session)
                or not self._require_capability(session, "users.read")
                or not self._require_capability(session, "sessions.read")
                or not self._require_capability(session, "health.read")
            ):
                return
            try:
                credentials = self._credentials(session)
                router = self.server.context.router.verify_credentials(credentials)
                active_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
                self.server.context.store.observe_sessions(active_sessions)
                # The status endpoint is the dashboard's shared polling
                # surface.  Keep its RouterOS-derived records on the same
                # explicit disclosure contract as live telemetry instead of
                # passing through adapter fields that may grow over time.
                status_sessions = [redact_session(item) for item in active_sessions]
                status_router = {
                    key: router[key] for key in STATUS_ROUTER_FIELDS if key in router
                }
                status_connections = [
                    {key: item[key] for key in STATUS_CONNECTION_FIELDS if key in item}
                    for item in self.server.context.store.recent_connections(50)
                ]
                status_alerts = [
                    {key: item[key] for key in STATUS_ALERT_FIELDS if key in item}
                    for item in self.server.context.store.recent_alerts(20)
                ]
                telemetry_state = self.server.context.telemetry_state
                if telemetry_state is None:
                    telemetry_state = TelemetryRuntimeState(self.server.context.config.live_transport)
                    self.server.context.telemetry_state = telemetry_state
                telemetry_state.mark_event(reconciliation=True)
                payload = {
                    "users": self._users_with_metadata(credentials),
                    "sessions": status_sessions,
                    "connections": status_connections,
                    "alerts": status_alerts,
                    "router": status_router,
                    "telemetry": {"protocol_version": 1, **self._telemetry_status()},
                    "generated_at": int(time.time()),
                }
                # Status performs multiple potentially slow RouterOS reads.
                # Re-check the RouterOS-derived authorization after those reads
                # so a session revoked or downgraded mid-request cannot receive
                # a snapshot using only the authorization from request entry.
                response_session = self._revalidated_routeros_session(session)
                if (
                    response_session is None
                    or response_session.authorization_ref != session.authorization_ref
                ):
                    self._json({"error": "Authentication required"}, status=HTTPStatus.UNAUTHORIZED)
                    return
                for capability in ("users.read", "sessions.read", "health.read"):
                    if not self._require_capability(response_session, capability):
                        return
                payload.update({
                    "role": normalize_role(response_session.role),
                    "role_label": role_label(response_session.role),
                    "capabilities": sorted(role_capabilities(response_session.role)),
                    "observability": self._observability(
                        include_audit=self._capability_allowed(response_session, "audit.read"),
                        include_sessions=self._capability_allowed(response_session, "sessions.read"),
                    ),
                })
                self._json(payload)
            except RouterOSError as error:
                self._json(routeros_error_payload(error), status=HTTPStatus.BAD_GATEWAY)
            return
        if path == "/api/service-health":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "health.read"):
                return
            health = self._service_health(self._credentials(session))
            if not isinstance(health, dict):
                health = {}
            response = {key: health[key] for key in SERVICE_HEALTH_FIELDS if key in health}
            checks = health.get("checks")
            response["checks"] = [
                {key: check[key] for key in SERVICE_HEALTH_CHECK_FIELDS if key in check}
                for check in checks
                if isinstance(check, dict)
            ] if isinstance(checks, list) else []
            self._json(response)
            return
        if path == "/api/observability":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "health.read"):
                return
            self._json(self._observability(
                include_audit=self._capability_allowed(session, "audit.read"),
                include_sessions=self._capability_allowed(session, "sessions.read"),
            ))
            return
        if path == "/api/setup-preflight":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "health.read"):
                return
            try:
                credentials = self._credentials(session)
                inventory = self.server.context.router.get_bootstrap_inventory(credentials)
                router = inventory["resource"]
                servers = inventory.get("ovpn_servers") or []
                profiles = inventory.get("ppp_profiles") or []
                certificates = inventory.get("certificates") or []
                topology = self.server.context.config.topology
                configured_server = next((item for item in servers if item.get("name") == topology.server_name), {})
                configured_profile = next((item for item in profiles if item.get("name") == topology.ppp_profile), {})
                ca_certificate = next(
                    (
                        item for item in certificates
                        if item.get("name") == topology.ca_name
                        and "key-cert-sign" in str(item.get("key-usage", ""))
                    ),
                    {},
                )
                server_certificate = next(
                    (item for item in certificates if item.get("name") == configured_server.get("certificate")),
                    {},
                )
                architecture = str(router.get("architecture-name", "unknown"))
                version = str(router.get("version", "unknown"))
                image_target = container_image_target(architecture)
                try:
                    major_version = int(version.split(".", 1)[0])
                except (TypeError, ValueError):
                    major_version = 0
                checks = [
                    {
                        "name": "RouterOS version",
                        "status": "pass" if major_version >= 7 else "fail",
                        "detail": f"Detected RouterOS {version}; version 7 or newer is required.",
                    },
                    {
                        "name": "Container architecture",
                        "status": image_target["status"],
                        "detail": image_target["detail"],
                    },
                    {
                        "name": "Container package and device mode",
                        "status": "manual",
                        "detail": "Confirm the matching Container package is installed and device-mode is enabled in WinBox.",
                    },
                    {
                        "name": "OpenVPN server",
                        "status": "pass" if configured_server and str(configured_server.get("disabled", "no")).lower() not in {"yes", "true"} else "fail",
                        "detail": "Configured server is enabled." if configured_server else "Configured OpenVPN server was not found.",
                    },
                    {
                        "name": "PPP profile",
                        "status": "pass" if configured_profile else "fail",
                        "detail": "Configured profile exists." if configured_profile else "Configured PPP profile was not found.",
                    },
                    {
                        "name": "Certificate authority",
                        "status": "pass" if ca_certificate else "fail",
                        "detail": "A signing CA is available." if ca_certificate else "Configured CA is missing or cannot sign client certificates.",
                    },
                    {
                        "name": "OpenVPN server certificate",
                        "status": "pass" if server_certificate else "fail",
                        "detail": "The server certificate is present." if server_certificate else "The configured server certificate is missing.",
                    },
                    {
                        "name": "DNS and firewall review",
                        "status": "manual",
                        "detail": "Confirm public DNS, UDP access to the OpenVPN port, and RouterOS firewall rules during the maintenance window.",
                    },
                    {
                        "name": "Persistent storage",
                        "status": "manual",
                        "detail": "Confirm dedicated external storage for /data and /config with sufficient free space.",
                    },
                ]
                self._json({
                    "router": {
                        "architecture": architecture,
                        "version": version,
                        "free_storage": str(router.get("free-hdd-space", "unknown")),
                    },
                    "image_target": image_target,
                    "openvpn": {"name": configured_server.get("name", ""), "enabled": bool(configured_server)},
                    "checks": checks,
                })
            except RouterOSError as error:
                self._json(routeros_error_payload(error), status=HTTPStatus.BAD_GATEWAY)
            return
        if path == "/api/audit.csv":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "audit.read"):
                return
            try:
                start_at, end_at = self._report_range(query)
            except ValueError as error:
                self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
                return
            rows = self.server.context.store.recent_audit(100, start_at=start_at, end_at=end_at)
            self._csv(
                "vpn-change-history.csv",
                ["timestamp", "operator", "action", "target", "result", "details"],
                [
                    [
                        time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(int(item["created_at"]))),
                        item["actor"], item["action"], item["target"], item["status"], item["details"],
                    ]
                    for item in rows
                ],
            )
            return
        if path == "/api/audit.json":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "audit.read"):
                return
            try:
                start_at, end_at = self._report_range(query)
            except ValueError as error:
                self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
                return
            rows = self.server.context.store.recent_audit(100, start_at=start_at, end_at=end_at)
            self._json_download("vpn-change-history.json", {"entries": rows, "generated_at": int(time.time())})
            return
        if path == "/api/operations-timeline.json":
            session = self._require_session(api=True)
            if (
                not session
                or not self._require_capability(session, "audit.read")
                or not self._require_capability(session, "sessions.read")
            ):
                return
            try:
                start_at, end_at = self._report_range(query)
            except ValueError as error:
                self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
                return
            store = self.server.context.store
            report = operations_timeline(
                store.recent_audit(100, start_at=start_at, end_at=end_at),
                store.recent_deployment_events(20),
                store.recent_health_snapshots(30),
                integrations=store.recent_integration_delivery_events(50),
                connections=store.recent_connection_timeline(
                    50, start_at=start_at, end_at=end_at,
                ),
                start_at=start_at,
                end_at=end_at,
            )
            self._json_download("vpn-operations-timeline.json", report)
            return
        if path == "/api/backups/metadata.zip":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "backup.manage"):
                return
            self._metadata_backup(session)
            return
        if path == "/api/connections.csv":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "sessions.read"):
                return
            try:
                start_at, end_at = self._report_range(query)
            except ValueError as error:
                self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
                return
            rows = self.server.context.store.recent_connections(250, start_at=start_at, end_at=end_at)
            self._csv(
                "vpn-connection-history.csv",
                [
                    "user", "connected", "disconnected", "source_ip", "vpn_ip",
                    "encryption", "received_bytes", "sent_bytes", "received_packets", "sent_packets",
                ],
                [
                    [
                        item["vpn_user"],
                        time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(int(item["connected_at"]))),
                        (
                            time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(int(item["disconnected_at"])))
                            if item.get("disconnected_at") else "connected"
                        ),
                        item["source_address"], item["vpn_address"], item["encoding"],
                        item["rx_bytes"], item["tx_bytes"], item["rx_packets"], item["tx_packets"],
                    ]
                    for item in rows
                ],
            )
            return
        if path == "/api/usage.csv":
            session = self._require_session(api=True)
            if not session or not self._require_capability(session, "sessions.read"):
                return
            period_start = DashboardServer._quota_period_start(int(time.time()))
            usage = self.server.context.store.usage_summary(period_start)
            rows = []
            for username, item in usage.items():
                controls = self.server.context.store.user_controls(username)
                total_bytes = int(item.get("rx_bytes", 0) or 0) + int(item.get("tx_bytes", 0) or 0)
                quota_mb = int(controls.get("quota_mb", 0) or 0)
                rows.append(
                    [
                        username,
                        time.strftime("%Y-%m-%d", time.localtime(period_start)),
                        item.get("connection_count", 0),
                        item.get("rx_bytes", 0),
                        item.get("tx_bytes", 0),
                        total_bytes,
                        quota_mb or "unlimited",
                        time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(int(item.get("last_seen_at", 0) or 0))) if item.get("last_seen_at") else "never",
                    ]
                )
            self._csv(
                "vpn-monthly-usage.csv",
                ["user", "period_start", "connections", "received_bytes", "sent_bytes", "total_bytes", "quota_mb", "last_seen"],
                rows,
            )
            return
        self._json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    @staticmethod
    def _report_range(query: dict[str, list[str]]) -> tuple[int | None, int | None]:
        """Parse inclusive calendar dates into a UTC range without accepting timestamps."""
        def parse(name: str, *, inclusive_end: bool = False) -> int | None:
            raw = (query.get(name) or [""])[0]
            if not raw:
                return None
            try:
                day = dt.date.fromisoformat(raw)
            except ValueError as error:
                raise ValueError(f"{name} must be a date in YYYY-MM-DD format") from error
            if inclusive_end:
                day += dt.timedelta(days=1)
            return int(dt.datetime.combine(day, dt.time.min, tzinfo=dt.timezone.utc).timestamp())

        start_at, end_at = parse("from"), parse("to", inclusive_end=True)
        if start_at is not None and end_at is not None and start_at >= end_at:
            raise ValueError("from must be on or before to")
        return start_at, end_at

    def _metadata_backup(self, session: Session) -> None:
        """Download a self-verifying backup without copying RouterOS secrets."""
        created_at = int(time.time())
        metadata = json.dumps(
            self.server.context.store.backup_snapshot(), separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        manifest = json.dumps({
            "format": "mikrotik-openvpn-gui-backup",
            "version": 1,
            "created_at": created_at,
            "files": {"metadata.json": hashlib.sha256(metadata).hexdigest()},
            "contains": (
                "dashboard operational metadata only; may include VPN usernames/emails, device and "
                "certificate identifiers, policy/control settings, alerts, audit/deployment/health "
                "records, operator/client/VPN addresses, and RouterOS session identifiers; no RouterOS "
                "configuration, credentials, private keys, or client profile files"
            ),
        }, separators=(",", ":"), sort_keys=True).encode("utf-8")
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("manifest.json", manifest)
            archive.writestr("metadata.json", metadata)
        self.server.context.store.audit(
            actor=session.username, action="backup.export", target="dashboard-metadata", status="success",
            details={"format_version": 1},
        )
        self._bytes(
            stream.getvalue(), content_type="application/zip",
            extra={"Content-Disposition": f'attachment; filename="vpn-dashboard-backup-{created_at}.zip"'},
        )

    def _serve_static(self, path: str) -> None:
        name = path.removeprefix("/static/")
        if name not in {"app.css", "app.js", "manifest.webmanifest", "socket.io.min.js", "openvpn-logo.svg"}:
            self._json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return
        target = STATIC / name
        payload = target.read_bytes()
        content_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        self._bytes(
            payload,
            content_type=content_type + ("; charset=utf-8" if content_type.startswith("text/") else ""),
            extra={"Cache-Control": "public, max-age=3600"},
        )

    def _shared_profile(self, share_id: str) -> None:
        try:
            access_code = self._read_form().get("access_code", "")
        except ValueError:
            self._bytes(
                b"Invalid profile passcode request.",
                status=HTTPStatus.BAD_REQUEST,
                content_type="text/plain; charset=utf-8",
            )
            return
        shared = self.server.profile_shares.take(share_id, access_code)
        if shared is None:
            if self.server.profile_shares.is_available(share_id):
                self._profile_share_landing(
                    share_id,
                    code_error=True,
                    locked=self.server.profile_shares.is_locked(share_id),
                )
            else:
                self._bytes(
                    b"This profile link is expired or has already been used.",
                    status=HTTPStatus.GONE,
                    content_type="text/plain; charset=utf-8",
                )
            return
        self._bytes(
            shared.payload,
            content_type="application/zip",
            extra={"Content-Disposition": f'attachment; filename="{shared.filename}"'},
        )

    def _profile_share_landing(
        self,
        share_id: str,
        *,
        code_error: bool = False,
        locked: bool = False,
    ) -> None:
        if not self.server.profile_shares.is_available(share_id):
            self._bytes(
                b"This profile link is expired or has already been used.",
                status=HTTPStatus.GONE,
                content_type="text/plain; charset=utf-8",
            )
            return
        self._html(
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>Download OpenVPN profile</title><main><h1>OpenVPN profile</h1>"
            "<p>Enter the 12-digit passcode sent separately from this link. This link expires after 10 minutes and allows up to three downloads. Five incorrect passcodes trigger a one-minute cooldown.</p>"
            + (
                (
                    "<p role=\"alert\">Too many incorrect passcodes. Try again in one minute, if the link is still valid.</p>"
                    if locked
                    else "<p role=\"alert\">That passcode could not be verified. Check it and try again.</p>"
                )
                if code_error
                else ""
            )
            + "<form method=\"post\" autocomplete=\"off\"><label for=\"access-code\">Passcode</label>"
            "<input id=\"access-code\" name=\"access_code\" type=\"password\" required inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"14\" pattern=\"(?:[0-9]{12}|[0-9]{4}-[0-9]{4}-[0-9]{4})\">"
            "<button type=\"submit\">Download profile</button></form></main></html>",
            extra={"Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex, nofollow"},
        )

    def _dashboard(self) -> None:
        session = self._require_session()
        if not session:
            return
        if not self._require_routeros_session(session):
            return
        credentials = self._credentials(session)
        try:
            router = self.server.context.router.verify_credentials(credentials)
        except RouterOSError:
            self.server.context.sessions.destroy(session.session_id)
            self._redirect("/login")
            return

        warnings: list[str] = []

        def optional_router_data(
            label: str, default: Any, operation: Any, *, report_warning: bool = True
        ) -> Any:
            try:
                return operation()
            except RouterOSError:
                if report_warning:
                    warnings.append(label)
                return default

        users = optional_router_data(
            "VPN users are temporarily unavailable.",
            [],
            lambda: self._users_with_metadata(credentials),
        )
        active_sessions = optional_router_data(
            "Live connection data is temporarily unavailable.",
            [],
            lambda: self.server.context.router.list_active_ovpn_sessions(credentials),
        )
        self.server.context.store.observe_sessions(active_sessions)
        ovpn_server = optional_router_data(
            "OpenVPN security policy is temporarily unavailable.",
            {},
            lambda: self.server.context.router.get_ovpn_server_status(credentials),
        )
        certificates = optional_router_data(
            "Certificate inventory is temporarily unavailable.",
            [],
            lambda: self.server.context.router.list_ovpn_client_certificates(credentials),
        )
        # Preserve the regular CA-scoped inventory as the availability gate.
        # A second, broader read is only for discovering profiles issued by a
        # predecessor CA during migration; failure there never blocks normal
        # certificate visibility.
        if certificates:
            legacy_certificates = optional_router_data(
                "Legacy certificate discovery is temporarily unavailable.",
                [],
                lambda: self.server.context.router.list_ovpn_client_certificates(
                    credentials, include_legacy=True
                ),
                # Legacy discovery is an optional migration enhancement.  A
                # RouterOS permission/version limitation must not present as a
                # dashboard outage when the configured-CA inventory is healthy.
                report_warning=False,
            )
            certificates = list({
                str(item.get("name", "")): item
                for item in [*certificates, *legacy_certificates]
                if item.get("name")
            }.values())
        endpoint = optional_router_data(
            "RouterOS public endpoint is temporarily unavailable.",
            {},
            lambda: self.server.context.router.get_public_endpoint(credentials),
        )
        public_ip = str(endpoint.get("public_ip", ""))
        try:
            self.server.context.store.verify_readiness()
            database_ready = True
        except Exception as error:
            print(f"dashboard data store health unavailable reason={type(error).__name__}")
            warnings.append("Dashboard data store health is temporarily unavailable.")
            database_ready = False
        health = service_health_snapshot(
            router=router,
            ovpn_server=ovpn_server,
            certificates=certificates,
            config=self.server.context.config,
            database_ready=database_ready,
        )
        self._record_health_snapshot(health)
        self._html(
            dashboard_page(
                actor=session.username,
                csrf=session.csrf_token,
                users=users,
                sessions=active_sessions,
                admin_sessions=self.server.context.sessions.snapshot(
                    current_session_id=session.session_id,
                    include_revocation_refs=self._capability_allowed(session, "session.manage"),
                ),
                devices=self.server.context.store.active_devices(),
                connections=self.server.context.store.recent_connections(50),
                connection_summaries=self.server.context.store.connection_summaries(),
                certificates=certificates,
                profile_migrations=self.server.context.store.profile_migrations(),
                current_ca=str(self.server.context.router.ovpn_ca or ""),
                ovpn_server=ovpn_server,
                warnings=warnings,
                audit=(
                    self.server.context.store.recent_audit(100)
                    if self._capability_allowed(session, "audit.read")
                    else []
                ),
                alerts=self.server.context.store.recent_alerts(20),
                policy_templates=self.server.context.store.list_policy_templates(),
                admin_role=session.role,
                can_reauthenticate=session.auth_method == "routeros",
                router=router,
                dashboard_name=self.server.context.config.dashboard_name,
                router_display_name=self.server.context.config.router_display_name,
                vpn_host=self.server.context.config.topology.host,
                public_ip=public_ip,
                router_dns=self.server.context.config.topology.router_dns,
                access_layer_label=self.server.context.config.access_layer_label,
                health=health,
                observability=self._observability(
                    include_audit=self._capability_allowed(session, "audit.read"),
                    include_sessions=self._capability_allowed(session, "sessions.read"),
                ),
            )
        )

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/socket.io/":
            self._socketio_post()
            return
        share_match = re.fullmatch(r"/share/([A-Za-z0-9_-]{32,64})", path)
        if share_match:
            if not self._login_origin_allowed():
                self._bytes(
                    b"Profile download request origin could not be verified.",
                    status=HTTPStatus.FORBIDDEN,
                    content_type="text/plain; charset=utf-8",
                )
                return
            self._shared_profile(share_match.group(1))
            return
        if path == "/login":
            if not self._login_origin_allowed():
                self._html(
                    login_page(
                        "Login request origin could not be verified.",
                        dashboard_name=self.server.context.config.dashboard_name,
                        router_display_name=self.server.context.config.router_display_name,
                    ),
                    status=HTTPStatus.FORBIDDEN,
                )
                return
            self._login()
            return
        if path == "/api/auth/reauthenticate":
            self._reauthenticate()
            return
        if path == "/api/auth/sessions/revoke-others":
            self._revoke_own_other_sessions()
            return
        if path == "/api/admin/sessions/revoke-account":
            self._revoke_admin_account_sessions()
            return
        if path == "/logout":
            self._logout()
            return
        if path == "/api/users/preview":
            self._preview_user_provision()
            return
        match = re.fullmatch(r"/api/sessions/([^/]+)/preview", path)
        if match:
            self._terminate_session(urllib.parse.unquote(match.group(1)), preview=True)
            return
        match = re.fullmatch(r"/api/users/([^/]+)/duplicate/preview", path)
        if match:
            self._preview_user_provision(urllib.parse.unquote(match.group(1)))
            return
        if path == "/api/users":
            self._create_user()
            return
        match = re.fullmatch(r"/api/users/([^/]+)/preview", path)
        if match:
            self._update_user(urllib.parse.unquote(match.group(1)), preview=True)
            return
        if path == "/api/bulk/preview":
            self._bulk_user_action(preview=True)
            return
        if path == "/api/bulk/apply":
            self._bulk_user_action(preview=False)
            return
        if path == "/api/bulk/views":
            self._save_bulk_view()
            return
        if path == "/api/setup-plan":
            self._setup_plan()
            return
        if path == "/api/openvpn-foundation-plan":
            self._openvpn_foundation_plan()
            return
        if path == "/api/admin/api-tokens":
            self._create_api_token()
            return
        if path == "/api/admin/break-glass/plan":
            self._break_glass_plan()
            return
        if path == "/api/network/segment-plan":
            self._segment_plan()
            return
        if path == "/api/profile/diagnose":
            self._diagnose_profile()
            return
        if path == "/api/connection-doctor":
            self._connection_doctor()
            return
        if path == "/api/security/exposure-doctor":
            self._exposure_doctor()
            return
        if path == "/api/backups/preflight":
            self._backup_preflight()
            return
        if path == "/api/backups/validate":
            self._backup_validate_archive()
            return
        if path == "/api/backups/restore-plan":
            self._backup_restore_plan()
            return
        if path == "/api/policy-templates":
            self._create_policy_template()
            return
        match = re.fullmatch(r"/api/policy-templates/([A-Za-z0-9_-]{1,64})/(preview|apply)", path)
        if match:
            self._policy_template_action(match.group(1), match.group(2))
            return
        match = re.fullmatch(r"/api/users/([^/]+)/(suspend|restore)/preview", path)
        if match:
            if match.group(2) == "suspend":
                self._preview_user_suspend(urllib.parse.unquote(match.group(1)))
            else:
                self._preview_user_restore(urllib.parse.unquote(match.group(1)))
            return
        match = re.fullmatch(r"/api/users/([^/]+)/delete/preview", path)
        if match:
            self._delete_user(urllib.parse.unquote(match.group(1)), preview=True)
            return
        match = re.fullmatch(r"/api/users/([^/]+)/(suspend|restore)", path)
        if match:
            self._set_user_access(
                urllib.parse.unquote(match.group(1)),
                suspended=match.group(2) == "suspend",
            )
            return
        match = re.fullmatch(r"/api/users/([^/]+)/profiles/preview", path)
        if match:
            self._preview_profile(urllib.parse.unquote(match.group(1)))
            return
        match = re.fullmatch(r"/api/profile-migrations/([^/]+)/steps/(imported|tested)", path)
        if match:
            self._confirm_profile_migration_step(
                urllib.parse.unquote(match.group(1)), match.group(2)
            )
            return
        match = re.fullmatch(r"/api/users/([^/]+)/profiles", path)
        if match:
            self._create_profile(urllib.parse.unquote(match.group(1)))
            return
        match = re.fullmatch(r"/api/devices/([^/]+)/revoke/preview", path)
        if match:
            self._revoke_device(urllib.parse.unquote(match.group(1)), preview=True)
            return
        match = re.fullmatch(r"/api/devices/([^/]+)/revoke", path)
        if match:
            self._revoke_device(urllib.parse.unquote(match.group(1)))
            return
        match = re.fullmatch(r"/api/profile-migrations/([^/]+)/revoke/preview", path)
        if match:
            self._revoke_device(urllib.parse.unquote(match.group(1)), preview=True)
            return
        match = re.fullmatch(r"/api/profile-migrations/([^/]+)/revoke", path)
        if match:
            self._revoke_device(urllib.parse.unquote(match.group(1)))
            return
        match = re.fullmatch(r"/api/users/([^/]+)/duplicate", path)
        if match:
            self._duplicate_user(urllib.parse.unquote(match.group(1)))
            return
        match = re.fullmatch(r"/api/alerts/(\d+)/ack", path)
        if match:
            self._ack_alert(int(match.group(1)))
            return
        self._json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def _socketio_get(self, parsed_url: urllib.parse.SplitResult) -> None:
        if self._reject_socketio_origin(require_origin=False):
            return
        bridge = self.server.socketio_bridge
        if bridge is None:
            self._json({"error": "Socket.IO telemetry is disabled"}, status=HTTPStatus.NOT_FOUND)
            return
        query = urllib.parse.parse_qs(parsed_url.query)
        if query.get("EIO", [""])[0] != "4" or query.get("transport", [""])[0] != "polling":
            self._json({"error": "Unsupported Socket.IO transport"}, status=HTTPStatus.BAD_REQUEST)
            return
        session_id = self._session_id()
        sid = query.get("sid", [""])[0]
        if not sid:
            try:
                result = bridge.handshake(session_id)
            except PollingClientCapacityError:
                self._json(
                    {"error": "Socket.IO polling capacity reached; retry shortly"},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                    extra={"Retry-After": "1"},
                )
                return
            if result is None:
                self._json({"error": "Authentication required"}, status=HTTPStatus.UNAUTHORIZED)
                return
            sid, packet = result
        else:
            packet = bridge.poll(sid, session_id)
            if packet is None:
                self._json({"error": "Socket.IO session is no longer valid"}, status=HTTPStatus.UNAUTHORIZED)
                return
        try:
            sent = self._write_authorized_live_payload(
                session_id,
                lambda: self._bytes(
                    packet.encode("utf-8"),
                    content_type="text/plain; charset=UTF-8",
                    extra={"Cache-Control": "no-store"},
                ),
            )
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            if sid:
                bridge.close(sid)
            return
        if not sent:
            if sid:
                bridge.close(sid)
            self._json(
                {"error": "Socket.IO session is no longer valid"},
                status=HTTPStatus.UNAUTHORIZED,
            )

    def _socketio_post(self) -> None:
        if self._reject_socketio_origin(require_origin=True):
            return
        bridge = self.server.socketio_bridge
        if bridge is None:
            self._json({"error": "Socket.IO telemetry is disabled"}, status=HTTPStatus.NOT_FOUND)
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if query.get("EIO", [""])[0] != "4" or query.get("transport", [""])[0] != "polling":
            self._json({"error": "Unsupported Socket.IO transport"}, status=HTTPStatus.BAD_REQUEST)
            return
        sid = query.get("sid", [""])[0]
        if not sid or not bridge.post(sid, self._session_id(), self._read_body(maximum=1_000_000)):
            self._json({"error": "Socket.IO session is no longer valid"}, status=HTTPStatus.UNAUTHORIZED)
            return
        self._bytes(b"ok", content_type="text/plain; charset=UTF-8", extra={"Cache-Control": "no-store"})

    def _reject_socketio_origin(self, *, require_origin: bool) -> bool:
        origins = self.headers.get_all("Origin", [])
        if len(origins) > 1:
            self._json(
                {"error": "Socket.IO polling origin is not allowed"},
                status=HTTPStatus.FORBIDDEN,
            )
            return True
        origin = origins[0] if origins else None
        if origin is None and not require_origin:
            # Polling GETs may omit Origin in some clients, but must still
            # prove a same-origin browser context before allocating a SID.
            if self._login_origin_allowed():
                return False
            self._json(
                {"error": "Socket.IO polling origin is not allowed"},
                status=HTTPStatus.FORBIDDEN,
            )
            return True
        if origin is not None and _same_origin(origin, self.server.context.public_origin):
            return False
        self._json(
            {"error": "Socket.IO polling origin is not allowed"},
            status=HTTPStatus.FORBIDDEN,
        )
        return True

    def _reject_live_events_origin(self) -> bool:
        """Reject an explicitly foreign browser origin before starting SSE work.

        Some non-browser EventSource clients omit Origin, so absence remains
        compatible. Those callers still need the authenticated RouterOS
        session and sessions.read capability enforced by ``_events``.
        """
        origins = self.headers.get_all("Origin", [])
        if len(origins) > 1:
            self._json(
                {"error": "Live events origin is not allowed"},
                status=HTTPStatus.FORBIDDEN,
            )
            return True
        origin = origins[0] if origins else None
        if origin is None or _same_origin(origin, self.server.context.public_origin):
            return False
        self._json(
            {"error": "Live events origin is not allowed"},
            status=HTTPStatus.FORBIDDEN,
        )
        return True

    def _login_origin_allowed(self) -> bool:
        """Require same-origin browser evidence before accepting credentials."""
        origins = self.headers.get_all("Origin", [])
        if len(origins) > 1:
            return False
        origin = origins[0] if origins else None
        if origin is not None and origin.strip().casefold() != "null":
            return _same_origin(origin, self.server.context.public_origin)
        referers = self.headers.get_all("Referer", [])
        if len(referers) != 1 or not referers[0]:
            return False
        try:
            parsed = urllib.parse.urlsplit(referers[0])
        except ValueError:
            return False
        if not parsed.scheme or not parsed.netloc:
            return False
        return _same_origin(
            f"{parsed.scheme}://{parsed.netloc}",
            self.server.context.public_origin,
        )

    def _create_api_token(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "security.manage"):
            return
        if not self._require_recent_reauthentication(session):
            return
        try:
            data = self._read_json()
            label = str(data.get("label", "")).strip()
            if not 2 <= len(label) <= 80 or any(ord(character) < 32 for character in label):
                raise ValueError("Token label must be between 2 and 80 printable characters")
            raw_scopes = data.get("scopes", ["health.read"])
            if isinstance(raw_scopes, str):
                raw_scopes = [item.strip() for item in raw_scopes.split(",")]
            if not isinstance(raw_scopes, list):
                raise ValueError("Token scopes must be a list")
            scopes = sorted({str(item).strip() for item in raw_scopes if str(item).strip()})
            if not scopes or not set(scopes).issubset(API_TOKEN_SCOPES):
                raise ValueError(f"Token scopes must be selected from: {', '.join(sorted(API_TOKEN_SCOPES))}")
            ttl = str(data.get("expires_in", "30d")).strip().lower()
            if ttl not in API_TOKEN_TTL_SECONDS:
                raise ValueError("Token expiration must be one of: 1h, 1d, 7d, 30d")
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        plaintext = f"vpt_{secrets.token_urlsafe(36)}"
        token_id = secrets.token_urlsafe(12)
        token = self.server.context.store.create_api_token(
            token_id=token_id,
            token_hash=hashlib.sha256(plaintext.encode("utf-8")).hexdigest(),
            label=label,
            actor=session.username,
            capabilities=scopes,
            expires_at=int(time.time()) + API_TOKEN_TTL_SECONDS[ttl],
        )
        self.server.context.store.audit(
            actor=session.username,
            action="api-token.create",
            target=label,
            status="success",
            details={"scopes": scopes, "expires_in": ttl},
        )
        self._json({
            "token": plaintext,
            "warning": "Copy this token now. The plaintext is shown only once and is never stored.",
            "metadata": token,
        }, status=HTTPStatus.CREATED)

    def _revoke_api_token(self, token_id: str) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "security.manage"):
            return
        if not self._require_recent_reauthentication(session):
            return
        if not self.server.context.store.revoke_api_token(token_id):
            self._json({"error": "API token was not found or is already revoked"}, status=HTTPStatus.NOT_FOUND)
            return
        self.server.context.store.audit(
            actor=session.username,
            action="api-token.revoke",
            target="api-token",
            status="success",
            details={"token_id_hash": hashlib.sha256(token_id.encode("utf-8")).hexdigest()[:16]},
        )
        self._json({"ok": True})

    def _revoke_admin_session(self, revocation_ref: str) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "session.manage"):
            return
        if hmac.compare_digest(
            session.revocation_ref.encode("utf-8"), revocation_ref.encode("utf-8")
        ):
            self._json({"error": "The current session cannot be revoked from itself"}, status=HTTPStatus.BAD_REQUEST)
            return
        if not self._require_routeros_session(session):
            return
        try:
            data = self._read_json()
            password = data.get("password")
            if (
                not isinstance(password, str)
                or not password
                or len(password) > MAX_ROUTEROS_PASSWORD_LENGTH
            ):
                raise ValueError("Enter your RouterOS password to confirm this action")
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return

        identity = self._client_ip()
        reservation = self.server.context.limiter.reserve(identity)
        if reservation is None:
            self.server.context.store.audit(
                actor=session.username,
                action="admin-session.reauth.rate_limited",
                target="administrator-session",
                status="denied",
                details={"session_ref_hash": hashlib.sha256(revocation_ref.encode("utf-8")).hexdigest()[:16]},
            )
            self._json({"error": "Too many authentication attempts. Try again later."}, status=HTTPStatus.TOO_MANY_REQUESTS)
            return
        try:
            self.server.context.router.verify_credentials(
                RouterOSCredentials(session.username, password)
            )
        except RouterOSError as error:
            failure_kind = _routeros_auth_failure_kind(error)
            rejected = failure_kind == "credentials_rejected"
            permission_denied = failure_kind == "permission_denied"
            self.server.context.limiter.finish(reservation, failed=True if rejected else None)
            self.server.context.store.audit(
                actor=session.username,
                action=(
                    "admin-session.reauth.failed" if rejected
                    else "admin-session.reauth.denied" if permission_denied
                    else "admin-session.reauth.unavailable"
                ),
                target="administrator-session",
                status="denied" if rejected or permission_denied else "unavailable",
                details={"session_ref_hash": hashlib.sha256(revocation_ref.encode("utf-8")).hexdigest()[:16]},
            )
            if rejected:
                self._json({"error": "Authentication failed. The administrator session was not revoked."}, status=HTTPStatus.UNAUTHORIZED)
            elif permission_denied:
                self._json({"error": "RouterOS denied the required API permission. The administrator session was not revoked."}, status=HTTPStatus.FORBIDDEN)
            else:
                self._json({"error": "RouterOS could not verify the password right now. The administrator session was not revoked."}, status=HTTPStatus.SERVICE_UNAVAILABLE)
            return
        except Exception:
            self.server.context.limiter.finish(reservation, failed=None)
            raise
        self.server.context.limiter.finish(reservation, failed=False)
        self.server.context.store.audit(
            actor=session.username,
            action="admin-session.reauth.success",
            target="administrator-session",
            status="success",
            details={"session_ref_hash": hashlib.sha256(revocation_ref.encode("utf-8")).hexdigest()[:16]},
        )

        # The RouterOS account's effective role can change while step-up is in
        # flight. Re-read it before the session-management mutation.
        refreshed = self.server.telemetry_runtime.revalidate_session(
            session.session_id,
            force_role_check=True,
        )
        if refreshed is None or not self._session_has_capability(refreshed, "session.manage"):
            self._json({"error": "Authentication or session-management permission changed; no session was revoked"}, status=HTTPStatus.FORBIDDEN)
            return
        if not self.server.context.sessions.revoke_by_reference(revocation_ref):
            self._json({"error": "Administrator session was not found or already expired"}, status=HTTPStatus.NOT_FOUND)
            return
        self.server.context.store.audit(
            actor=session.username,
            action="admin-session.revoke",
            target="administrator-session",
            status="success",
            details={"session_ref_hash": hashlib.sha256(revocation_ref.encode("utf-8")).hexdigest()[:16]},
        )
        self._json({"ok": True})

    def _revoke_admin_account_sessions(self) -> None:
        session = self._require_session(api=True)
        if (
            not session
            or not self._require_csrf(session)
            or not self._require_capability(session, "session.manage")
        ):
            return
        if not self._require_routeros_session(session):
            return

        try:
            data = self._read_json()
            requested_username = data.get("username")
            password = data.get("password")
            confirmation = data.get("confirmation")
            if (
                not isinstance(requested_username, str)
                or not requested_username.strip()
                or len(requested_username) > 128
                or any(ord(character) < 32 for character in requested_username)
            ):
                raise ValueError("Select an active RouterOS account")
            requested_username = requested_username.strip()
            active_sessions = self.server.context.sessions.snapshot()
            matching_sessions = [
                item for item in active_sessions
                if item.get("auth_method") == "routeros"
                and str(item.get("username", "")).casefold() == requested_username.casefold()
            ]
            if not matching_sessions:
                self._json(
                    {"error": "No active dashboard sessions were found for that account"},
                    status=HTTPStatus.NOT_FOUND,
                )
                return
            target_username = str(matching_sessions[0].get("username", "")).strip()
            if target_username.casefold() == session.username.casefold():
                raise ValueError(
                    "Use the self-service sign-out action for your own account; it preserves this login"
                )
            expected_confirmation = (
                f"REVOKE ALL DASHBOARD SESSIONS FOR {target_username}"
            )
            if not isinstance(confirmation, str) or not hmac.compare_digest(
                confirmation, expected_confirmation
            ):
                raise ValueError(f"Type {expected_confirmation} to confirm this action")
            if (
                not isinstance(password, str)
                or not password
                or len(password) > MAX_ROUTEROS_PASSWORD_LENGTH
            ):
                raise ValueError("Enter your RouterOS password to confirm this action")
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return

        audit_details = {"target_username": target_username}
        identity = self._client_ip()
        reservation = self.server.context.limiter.reserve(identity)
        if reservation is None:
            if self.server.context.limiter.reserve_admin_account_rate_limited_audit():
                audit_succeeded = False
                try:
                    self.server.context.store.audit(
                        actor=session.username,
                        action="admin-account-sessions.reauth.rate_limited",
                        target="administrator-sessions",
                        status="denied",
                        details=audit_details,
                    )
                    audit_succeeded = True
                except Exception:
                    # Keep the 429 response stable while allowing the next
                    # limited request to retry the failed audit write.
                    print("audit event=admin-account-sessions.reauth.rate_limited status=failed")
                finally:
                    self.server.context.limiter.complete_admin_account_rate_limited_audit(
                        succeeded=audit_succeeded
                    )
            self._json(
                {"error": "Too many authentication attempts. Try again later."},
                status=HTTPStatus.TOO_MANY_REQUESTS,
            )
            return
        try:
            self.server.context.router.verify_credentials(
                RouterOSCredentials(session.username, password)
            )
        except RouterOSError as error:
            failure_kind = _routeros_auth_failure_kind(error)
            rejected = failure_kind == "credentials_rejected"
            permission_denied = failure_kind == "permission_denied"
            self.server.context.limiter.finish(
                reservation, failed=True if rejected else None
            )
            self.server.context.store.audit(
                actor=session.username,
                action=(
                    "admin-account-sessions.reauth.failed" if rejected
                    else "admin-account-sessions.reauth.denied" if permission_denied
                    else "admin-account-sessions.reauth.unavailable"
                ),
                target="administrator-sessions",
                status="denied" if rejected or permission_denied else "unavailable",
                details=audit_details,
            )
            if rejected:
                self._json(
                    {"error": "Authentication failed. No dashboard sessions were revoked."},
                    status=HTTPStatus.UNAUTHORIZED,
                )
            elif permission_denied:
                self._json(
                    {"error": "RouterOS denied the required API permission. No dashboard sessions were revoked."},
                    status=HTTPStatus.FORBIDDEN,
                )
            else:
                self._json(
                    {"error": "RouterOS could not verify the password right now. No dashboard sessions were revoked."},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
            return
        except Exception:
            self.server.context.limiter.finish(reservation, failed=None)
            raise
        self.server.context.limiter.finish(reservation, failed=False)
        self.server.context.store.audit(
            actor=session.username,
            action="admin-account-sessions.reauth.success",
            target="administrator-sessions",
            status="success",
            details=audit_details,
        )

        refreshed = self.server.telemetry_runtime.revalidate_session(
            session.session_id,
            force_role_check=True,
        )
        if (
            refreshed is None
            or not self._session_has_capability(refreshed, "session.manage")
            or refreshed.username.casefold() == target_username.casefold()
        ):
            self.server.context.store.audit(
                actor=session.username,
                action="admin-account-sessions.revoke.denied",
                target="administrator-sessions",
                status="denied",
                details=audit_details,
            )
            self._json(
                {"error": "Authentication or session-management permission changed; no sessions were revoked"},
                status=HTTPStatus.FORBIDDEN,
            )
            return

        operation_details = {
            **audit_details,
            "operation_id": secrets.token_urlsafe(12),
        }
        try:
            self.server.context.store.audit(
                actor=refreshed.username,
                action="admin-account-sessions.revoke.started",
                target="administrator-sessions",
                status="pending",
                details=operation_details,
            )
        except Exception:
            print("audit event=admin-account-sessions.revoke.started status=failed")
            self._json(
                {
                    "error": "The audit log is unavailable. No dashboard sessions were revoked.",
                    "outcome": "not_applied",
                    "audit_status": "unavailable",
                },
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return

        revoked_count = self.server.context.sessions.revoke_account_sessions(
            target_username
        )
        if revoked_count is None:
            pending_audit_succeeded = False
            try:
                self.server.context.store.audit(
                    actor=refreshed.username,
                    action="admin-account-sessions.revoke.pending",
                    target="administrator-sessions",
                    status="pending",
                    details={**operation_details, "outcome": "retry_queued"},
                )
                pending_audit_succeeded = True
            except Exception:
                print("audit event=admin-account-sessions.revoke.pending status=failed")
            self._json(
                {
                    "ok": True,
                    "username": target_username,
                    "revoked_count": 0,
                    "outcome": "pending",
                    "audit_status": "pending" if pending_audit_succeeded else "incomplete",
                },
                status=HTTPStatus.ACCEPTED,
            )
            return
        try:
            self.server.context.store.audit(
                actor=refreshed.username,
                action="admin-account-sessions.revoke",
                target="administrator-sessions",
                status="success",
                details={**operation_details, "revoked_count": revoked_count},
            )
        except Exception:
            print("audit event=admin-account-sessions.revoke status=failed")
            try:
                self.server.context.store.audit(
                    actor=refreshed.username,
                    action="admin-account-sessions.revoke.audit_incomplete",
                    target="administrator-sessions",
                    status="partial",
                    details={**operation_details, "revoked_count": revoked_count},
                )
            except Exception:
                print("audit event=admin-account-sessions.revoke.audit_incomplete status=failed")
            self._json(
                {
                    "error": (
                        "Dashboard sessions were revoked, but the completion could not be "
                        "written to the audit log. Review the pending audit entry before retrying."
                    ),
                    "outcome": "applied",
                    "audit_status": "incomplete",
                    "username": target_username,
                    "revoked_count": revoked_count,
                },
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return
        self._json({
            "ok": True,
            "username": target_username,
            "revoked_count": revoked_count,
        })

    def _revoke_own_other_sessions(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session):
            return
        if not self._login_origin_allowed() or session.auth_method != "routeros":
            self._json({"error": "A RouterOS-authenticated same-origin session is required"}, status=HTTPStatus.FORBIDDEN)
            return
        try:
            data = self._read_json()
            password = data.get("password")
            confirmation = data.get("confirmation")
            if not isinstance(confirmation, str) or not hmac.compare_digest(
                confirmation, "SIGN OUT MY OTHER SESSIONS"
            ):
                raise ValueError("Type SIGN OUT MY OTHER SESSIONS to confirm this action")
            if (
                not isinstance(password, str)
                or not password
                or len(password) > MAX_ROUTEROS_PASSWORD_LENGTH
            ):
                raise ValueError("Enter your RouterOS password to confirm this action")
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return

        identity = self._client_ip()
        reservation = self.server.context.limiter.reserve(identity)
        if reservation is None:
            self.server.context.store.audit(
                actor=session.username,
                action="session.revoke-others.reauth.rate_limited",
                target="dashboard-sessions",
                status="denied",
                details={"scope": "own-account-other-sessions"},
            )
            self._json({"error": "Too many authentication attempts. Try again later."}, status=HTTPStatus.TOO_MANY_REQUESTS)
            return
        try:
            self.server.context.router.verify_credentials(
                RouterOSCredentials(session.username, password)
            )
        except RouterOSError as error:
            failure_kind = _routeros_auth_failure_kind(error)
            rejected = failure_kind == "credentials_rejected"
            permission_denied = failure_kind == "permission_denied"
            self.server.context.limiter.finish(reservation, failed=True if rejected else None)
            self.server.context.store.audit(
                actor=session.username,
                action=(
                    "session.revoke-others.reauth.failed"
                    if rejected
                    else "session.revoke-others.reauth.denied"
                    if permission_denied
                    else "session.revoke-others.reauth.unavailable"
                ),
                target="dashboard-sessions",
                status="denied" if rejected or permission_denied else "unavailable",
                details={"scope": "own-account-other-sessions"},
            )
            if rejected:
                self._json({"error": "Authentication failed. No other sessions were signed out."}, status=HTTPStatus.UNAUTHORIZED)
            elif permission_denied:
                self._json({"error": "RouterOS denied the required API permission. No other sessions were signed out."}, status=HTTPStatus.FORBIDDEN)
            else:
                self._json({"error": "RouterOS could not verify the password right now. No other sessions were signed out."}, status=HTTPStatus.SERVICE_UNAVAILABLE)
            return
        except Exception:
            self.server.context.limiter.finish(reservation, failed=None)
            raise
        self.server.context.limiter.finish(reservation, failed=False)
        self.server.context.store.audit(
            actor=session.username,
            action="session.revoke-others.reauth.success",
            target="dashboard-sessions",
            status="success",
            details={"scope": "own-account-other-sessions"},
        )

        refreshed = self.server.telemetry_runtime.revalidate_session(
            session.session_id,
            force_role_check=True,
        )
        if (
            refreshed is None
            or refreshed.auth_method != "routeros"
            or refreshed.username.casefold() != session.username.casefold()
        ):
            self._json({"error": "Authentication changed; no other sessions were signed out"}, status=HTTPStatus.FORBIDDEN)
            return

        revoked_count = self.server.context.sessions.revoke_account_sessions_except(
            session.username,
            session.session_id,
        )
        if revoked_count is None:
            self.server.context.store.audit(
                actor=session.username,
                action="session.revoke-others.stale-session",
                target="dashboard-sessions",
                status="denied",
                details={"scope": "own-account-other-sessions"},
            )
            self._json(
                {"error": "The dashboard session changed; no other sessions were signed out. Try again."},
                status=HTTPStatus.CONFLICT,
            )
            return
        self.server.context.store.audit(
            actor=session.username,
            action="session.revoke-others",
            target="dashboard-sessions",
            status="success",
            details={"scope": "own-account-other-sessions", "revoked_count": revoked_count},
        )
        self._json({"ok": True, "revoked_count": revoked_count})

    def _break_glass_plan(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "security.manage"):
            return
        try:
            data = self._read_json()
            reason = str(data.get("reason", "")).strip()
            if not 12 <= len(reason) <= 240 or any(ord(character) < 32 for character in reason):
                raise ValueError("Provide a printable break-glass reason between 12 and 240 characters")
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        expires_at = int(time.time()) + 600
        self.server.context.store.audit(
            actor=session.username,
            action="break-glass.plan",
            target="routeros-recovery",
            status="success",
            details={"expires_at": expires_at, "reason_length": len(reason)},
        )
        self._json({
            "mode": "review-only",
            "expires_at": expires_at,
            "steps": [
                "Confirm the owner identity through an independent channel.",
                "Create a temporary RouterOS administrator credential in WinBox with the minimum required group.",
                "Use it only for the documented recovery action and remove it before the expiration time.",
                "Record the result and rotate the temporary credential after recovery.",
            ],
            "message": "No fallback credential was created and no RouterOS setting was changed.",
        })

    def _segment_plan(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "policies.manage"):
            return
        try:
            data = self._read_json()
            zone = str(data.get("zone", "")).strip().lower()
            if zone not in {"full", "lan", "internet"}:
                raise ValueError("zone must be full, lan, or internet")
            raw_cidrs = data.get("cidrs", [])
            if isinstance(raw_cidrs, str):
                raw_cidrs = [item.strip() for item in raw_cidrs.split(",") if item.strip()]
            if not isinstance(raw_cidrs, list) or len(raw_cidrs) > 32:
                raise ValueError("cidrs must be a list of at most 32 networks")
            cidrs = [str(ipaddress.ip_network(str(item), strict=True)) for item in raw_cidrs]
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        self.server.context.store.audit(
            actor=session.username,
            action="network.segment-plan",
            target=zone,
            status="success",
            details={"cidr_count": len(cidrs)},
        )
        route_description = {
            "full": "Route internet and configured LAN networks through the VPN.",
            "lan": "Route only the explicitly listed LAN networks through the VPN.",
            "internet": "Route internet traffic through the VPN and keep LAN networks local.",
        }[zone]
        self._json({
            "mode": "review-only",
            "zone": zone,
            "cidrs": cidrs,
            "summary": route_description,
            "steps": [
                "Review the route and firewall diff against the current RouterOS export.",
                "Verify the selected VPN address pool does not overlap an existing LAN.",
                "Apply during a maintenance window only after owner approval.",
            ],
            "message": "No RouterOS routes, firewall rules, users, or certificates were changed.",
        })

    def _diagnose_profile(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "profiles.read"):
            return
        try:
            data = self._read_json()
            profile = str(data.get("profile", ""))
            if not profile or len(profile.encode("utf-8")) > 128 * 1024:
                raise ValueError("Provide an OpenVPN profile smaller than 128 KiB")
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        result = diagnose_profile(profile)
        self.server.context.store.audit(
            actor=session.username,
            action="profile.diagnose",
            target="uploaded-profile",
            status="success" if result["status"] == "pass" else "warning",
            details={"check_count": len(result["checks"]), "error_count": result["summary"]["errors"]},
        )
        self._json(result)

    def _connection_doctor(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "health.read"):
            return
        try:
            data = self._read_json()
            username = str(data.get("username", "")).strip()
            if not USERNAME_PATTERN.fullmatch(username):
                raise ValueError("Enter a valid OpenVPN username")
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return

        credentials = self._credentials(session)
        router = server = users = active_sessions = None
        client = self.server.context.router
        try:
            router = client.verify_credentials(credentials)
        except RouterOSError:
            pass
        if router is not None:
            try:
                server = client.get_ovpn_server_status(credentials)
            except RouterOSError:
                pass
            try:
                users = client.list_ovpn_users(credentials)
            except RouterOSError:
                pass
            try:
                active_sessions = client.list_active_ovpn_sessions(credentials)
            except RouterOSError:
                pass
        result = connection_doctor_snapshot(
            username=username,
            router=router,
            server=server,
            users=users,
            sessions=active_sessions,
            checked_at=int(time.time()),
        )
        self.server.context.store.audit(
            actor=session.username,
            action="connection.doctor",
            target="redacted-read-only-check",
            status=result["overall"],
            details={"check_count": len(result["checks"]), "overall": result["overall"]},
        )
        self._json(result)

    def _exposure_doctor(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "health.read"):
            return
        try:
            self._read_json()
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return

        try:
            snapshot = self.server.context.router.get_management_exposure(self._credentials(session))
        except RouterOSError:
            # Never relay RouterOS error details into a report or audit record.
            snapshot = {"account": None, "group": None, "services": None,
                        "source_status": {"account": "unknown", "group": "unknown", "services": "unknown"}}
        result = exposure_doctor_snapshot(**snapshot, checked_at=int(time.time()))
        self.server.context.store.audit(
            actor=session.username,
            action="security.exposure.doctor",
            target="redacted-read-only-check",
            status=result["overall"],
            details={"check_count": len(result["checks"]), "overall": result["overall"]},
        )
        self._json(result)

    def _metrics(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_capability(session, "health.read"):
            return
        payload = self._prometheus_payload().encode("utf-8")
        self._bytes(payload, content_type="text/plain; version=0.0.4; charset=utf-8")

    def _prometheus_payload(self) -> str:
        now = int(time.time())
        active_admin = len(self.server.context.sessions.active(now))
        recent_connections = self.server.context.store.recent_connections(250)
        active_vpn = sum(1 for item in recent_connections if not item.get("disconnected_at"))
        health = self.server.context.store.recent_health_snapshots(1)
        health_state = str(health[0].get("overall", "unavailable")) if health else "unavailable"
        health_value = {"healthy": 1, "warning": 0.5, "unavailable": 0}.get(health_state, 0)
        deployments = self.server.context.store.recent_deployment_events(1)
        outbox = self.server.context.store.integration_outbox_metrics(now=now)
        database = self.server.context.store.database_metrics()
        telemetry_state = self.server.context.telemetry_state
        telemetry = telemetry_state.as_dict() if telemetry_state is not None else {}
        dispatcher = self.server.context.integration_dispatcher
        integration = dispatcher.metrics() if dispatcher is not None else {
            "enabled": 0, "webhook_configured": 0,
            "delivery_successes": 0, "delivery_failures": 0, "last_delivery_success": 0,
            "outbox_storage_failures": 0,
            "redis_configured": 0, "redis_available": -1, "redis_publish_successes": 0,
            "redis_publish_failures": 0, "redis_last_publish_success": 0,
        }
        lines = [
            "# HELP vpn_dashboard_info Runtime release identity.",
            "# TYPE vpn_dashboard_info gauge",
            f'vpn_dashboard_info{{version="{self._metric_escape(self.server.context.release_version)}",revision="{self._metric_escape(self.server.context.release_revision)}"}} 1',
            "# HELP vpn_dashboard_process_start_time_seconds Unix timestamp when this dashboard process started.",
            "# TYPE vpn_dashboard_process_start_time_seconds gauge",
            f"vpn_dashboard_process_start_time_seconds {PROCESS_START_TIME_SECONDS:.6f}",
            "# HELP vpn_dashboard_admin_sessions Active dashboard administrator sessions.",
            "# TYPE vpn_dashboard_admin_sessions gauge",
            f"vpn_dashboard_admin_sessions {active_admin}",
            "# HELP vpn_dashboard_vpn_sessions Active VPN sessions observed in the local ledger.",
            "# TYPE vpn_dashboard_vpn_sessions gauge",
            f"vpn_dashboard_vpn_sessions {active_vpn}",
            "# HELP vpn_dashboard_health Current service-health state (1 healthy, 0.5 warning, 0 unavailable).",
            "# TYPE vpn_dashboard_health gauge",
            f'vpn_dashboard_health{{state="{self._metric_escape(health_state)}"}} {health_value}',
            "# HELP vpn_dashboard_health_checks Number of checks in the most recent snapshot.",
            "# TYPE vpn_dashboard_health_checks gauge",
            f"vpn_dashboard_health_checks {int(health[0].get('healthy_count', 0) + health[0].get('warning_count', 0) + health[0].get('unavailable_count', 0)) if health else 0}",
            "# HELP vpn_dashboard_integration_outbox_pending Undelivered integration events in the durable SQLite outbox.",
            "# TYPE vpn_dashboard_integration_outbox_pending gauge",
            f"vpn_dashboard_integration_outbox_pending {outbox['pending']}",
            "# HELP vpn_dashboard_integration_outbox_due Events currently eligible for delivery retry.",
            "# TYPE vpn_dashboard_integration_outbox_due gauge",
            f"vpn_dashboard_integration_outbox_due {outbox['due']}",
            "# HELP vpn_dashboard_integration_outbox_retried Pending events that have required at least one retry.",
            "# TYPE vpn_dashboard_integration_outbox_retried gauge",
            f"vpn_dashboard_integration_outbox_retried {outbox['retried']}",
            "# HELP vpn_dashboard_integration_outbox_dead_lettered Events retained for operator review after malformed payload or retry exhaustion.",
            "# TYPE vpn_dashboard_integration_outbox_dead_lettered gauge",
            f"vpn_dashboard_integration_outbox_dead_lettered {outbox['dead_lettered']}",
            "# HELP vpn_dashboard_integration_outbox_oldest_age_seconds Age of the oldest pending integration event.",
            "# TYPE vpn_dashboard_integration_outbox_oldest_age_seconds gauge",
            f"vpn_dashboard_integration_outbox_oldest_age_seconds {outbox['oldest_pending_age']}",
            "# HELP vpn_dashboard_integration_outbox_last_delivered_timestamp_seconds Unix timestamp of the last delivered outbox event.",
            "# TYPE vpn_dashboard_integration_outbox_last_delivered_timestamp_seconds gauge",
            f"vpn_dashboard_integration_outbox_last_delivered_timestamp_seconds {outbox['last_delivered']}",
            "# HELP vpn_dashboard_sqlite_file_bytes Current SQLite database, WAL, and shared-memory file sizes.",
            "# TYPE vpn_dashboard_sqlite_file_bytes gauge",
            f'vpn_dashboard_sqlite_file_bytes{{file="database"}} {database["database_bytes"]}',
            f'vpn_dashboard_sqlite_file_bytes{{file="wal"}} {database["wal_bytes"]}',
            f'vpn_dashboard_sqlite_file_bytes{{file="shm"}} {database["shm_bytes"]}',
            "# HELP vpn_dashboard_sqlite_volume_free_bytes Free bytes on the filesystem containing SQLite; -1 means unavailable.",
            "# TYPE vpn_dashboard_sqlite_volume_free_bytes gauge",
            f"vpn_dashboard_sqlite_volume_free_bytes {database['volume_free_bytes']}",
            "# HELP vpn_dashboard_integration_delivery_total Outbox delivery attempts completed by this process, labeled by outcome.",
            "# TYPE vpn_dashboard_integration_delivery_total counter",
            f'vpn_dashboard_integration_delivery_total{{outcome="success"}} {integration["delivery_successes"]}',
            f'vpn_dashboard_integration_delivery_total{{outcome="failure"}} {integration["delivery_failures"]}',
            "# HELP vpn_dashboard_integration_outbox_storage_failures_total SQLite failures while reading or updating the durable integration outbox.",
            "# TYPE vpn_dashboard_integration_outbox_storage_failures_total counter",
            f"vpn_dashboard_integration_outbox_storage_failures_total {integration['outbox_storage_failures']}",
            "# HELP vpn_dashboard_integration_last_delivery_success_timestamp_seconds Unix timestamp of the last successful outbox delivery.",
            "# TYPE vpn_dashboard_integration_last_delivery_success_timestamp_seconds gauge",
            f"vpn_dashboard_integration_last_delivery_success_timestamp_seconds {integration['last_delivery_success']}",
            "# HELP vpn_dashboard_redis_configured Whether the optional Redis Streams publisher is configured.",
            "# TYPE vpn_dashboard_redis_configured gauge",
            f"vpn_dashboard_redis_configured {integration['redis_configured']}",
            "# HELP vpn_dashboard_redis_last_observed_available Last observed Redis publish result; -1 means not yet observed.",
            "# TYPE vpn_dashboard_redis_last_observed_available gauge",
            f"vpn_dashboard_redis_last_observed_available {integration['redis_available']}",
            "# HELP vpn_dashboard_redis_publish_total Redis XADD outcomes observed by this process.",
            "# TYPE vpn_dashboard_redis_publish_total counter",
            f'vpn_dashboard_redis_publish_total{{outcome="success"}} {integration["redis_publish_successes"]}',
            f'vpn_dashboard_redis_publish_total{{outcome="failure"}} {integration["redis_publish_failures"]}',
            "# HELP vpn_dashboard_redis_last_publish_success_timestamp_seconds Unix timestamp of the last successful Redis XADD.",
            "# TYPE vpn_dashboard_redis_last_publish_success_timestamp_seconds gauge",
            f"vpn_dashboard_redis_last_publish_success_timestamp_seconds {integration['redis_last_publish_success']}",
            "# HELP vpn_dashboard_telemetry_session_event_age_seconds Age of the most recently observed aggregate session event; -1 means none observed.",
            "# TYPE vpn_dashboard_telemetry_session_event_age_seconds gauge",
            f"vpn_dashboard_telemetry_session_event_age_seconds {telemetry.get('session_event_age_seconds') if telemetry.get('session_event_age_seconds') is not None else -1}",
            "# HELP vpn_dashboard_telemetry_session_event_timestamp_seconds Unix timestamp when the process last observed a session event; -1 means none observed.",
            "# TYPE vpn_dashboard_telemetry_session_event_timestamp_seconds gauge",
            f"vpn_dashboard_telemetry_session_event_timestamp_seconds {telemetry.get('last_session_event_at') if telemetry.get('last_session_event_at') is not None else -1}",
            "# HELP vpn_dashboard_telemetry_session_events_total Session observations accepted by the live telemetry runtime.",
            "# TYPE vpn_dashboard_telemetry_session_events_total counter",
            f"vpn_dashboard_telemetry_session_events_total {telemetry.get('session_events', 0)}",
            "# HELP vpn_dashboard_telemetry_traffic_sample_age_seconds Age of the most recently observed interface-counter sample; -1 means none observed.",
            "# TYPE vpn_dashboard_telemetry_traffic_sample_age_seconds gauge",
            f"vpn_dashboard_telemetry_traffic_sample_age_seconds {telemetry.get('traffic_sample_age_seconds') if telemetry.get('traffic_sample_age_seconds') is not None else -1}",
            "# HELP vpn_dashboard_telemetry_traffic_sample_timestamp_seconds Unix timestamp when the process last observed an interface-counter sample; -1 means none observed.",
            "# TYPE vpn_dashboard_telemetry_traffic_sample_timestamp_seconds gauge",
            f"vpn_dashboard_telemetry_traffic_sample_timestamp_seconds {telemetry.get('last_traffic_sample_at') if telemetry.get('last_traffic_sample_at') is not None else -1}",
            "# HELP vpn_dashboard_telemetry_traffic_samples_total Successful interface-counter poll cycles completed by the live telemetry runtime.",
            "# TYPE vpn_dashboard_telemetry_traffic_samples_total counter",
            f"vpn_dashboard_telemetry_traffic_samples_total {telemetry.get('traffic_samples', 0)}",
        ]
        telemetry_runtime = self.server.context.telemetry_runtime
        gateway = telemetry_runtime.gateway.metrics() if telemetry_runtime is not None else {
            "active_clients": 0,
            "buffered_events": 0,
            "published_events": 0,
            "replayed_events": 0,
            "snapshot_recoveries": 0,
            "rejected_clients": 0,
            "delivery_observations": 0,
            "delivery_queue_age_seconds": -1.0,
            "delivery_queue_age_p95_seconds": -1.0,
        }
        supervisor = (
            telemetry_runtime.supervisor.health()
            if telemetry_runtime is not None and telemetry_runtime.supervisor is not None
            else None
        )
        supervisor_status = (
            supervisor.status
            if supervisor is not None and supervisor.status in {"disabled", "connecting", "healthy", "degraded", "stopped"}
            else "disabled" if supervisor is None else "unknown"
        )
        supervisor_metrics = {
            "enabled": int(supervisor is not None and supervisor.enabled),
            "attempts": max(0, int(supervisor.attempts)) if supervisor is not None else 0,
            "reconnects": max(0, int(supervisor.reconnects)) if supervisor is not None else 0,
            "failures": max(0, int(supervisor.failures)) if supervisor is not None else 0,
            "events": max(0, int(supervisor.events)) if supervisor is not None else 0,
            "last_connected_at": max(0, int(supervisor.last_connected_at)) if supervisor and supervisor.last_connected_at else -1,
            "last_event_at": max(0, int(supervisor.last_event_at)) if supervisor and supervisor.last_event_at else -1,
            "last_snapshot_at": max(0, int(supervisor.last_snapshot_at)) if supervisor and supervisor.last_snapshot_at else -1,
            "backoff_seconds": max(0.0, float(supervisor.backoff_seconds)) if supervisor is not None else 0.0,
        }
        lines.extend([
            "# HELP vpn_dashboard_telemetry_gateway_clients Current authorized telemetry subscriptions.",
            "# TYPE vpn_dashboard_telemetry_gateway_clients gauge",
            f"vpn_dashboard_telemetry_gateway_clients {gateway['active_clients']}",
            "# HELP vpn_dashboard_telemetry_gateway_buffered_events Events retained in the bounded in-memory replay window.",
            "# TYPE vpn_dashboard_telemetry_gateway_buffered_events gauge",
            f"vpn_dashboard_telemetry_gateway_buffered_events {gateway['buffered_events']}",
            "# HELP vpn_dashboard_telemetry_gateway_events_total Gateway event outcomes, labeled by aggregate outcome only.",
            "# TYPE vpn_dashboard_telemetry_gateway_events_total counter",
            f'vpn_dashboard_telemetry_gateway_events_total{{outcome="published"}} {gateway["published_events"]}',
            f'vpn_dashboard_telemetry_gateway_events_total{{outcome="replayed"}} {gateway["replayed_events"]}',
            f'vpn_dashboard_telemetry_gateway_events_total{{outcome="snapshot_recovery"}} {gateway["snapshot_recoveries"]}',
            "# HELP vpn_dashboard_telemetry_gateway_rejected_clients_total Subscription attempts rejected by authentication, authorization, or client limit.",
            "# TYPE vpn_dashboard_telemetry_gateway_rejected_clients_total counter",
            f"vpn_dashboard_telemetry_gateway_rejected_clients_total {gateway['rejected_clients']}",
            "# HELP vpn_dashboard_telemetry_gateway_delivery_queue_age_seconds Latest observed time from gateway enqueue to authorized client poll; -1 means none observed.",
            "# TYPE vpn_dashboard_telemetry_gateway_delivery_queue_age_seconds gauge",
            f"vpn_dashboard_telemetry_gateway_delivery_queue_age_seconds {gateway['delivery_queue_age_seconds']}",
            "# HELP vpn_dashboard_telemetry_gateway_delivery_queue_age_p95_seconds P95 gateway enqueue-to-poll delay across the bounded recent sample window; -1 means none observed.",
            "# TYPE vpn_dashboard_telemetry_gateway_delivery_queue_age_p95_seconds gauge",
            f"vpn_dashboard_telemetry_gateway_delivery_queue_age_p95_seconds {gateway['delivery_queue_age_p95_seconds']}",
            "# HELP vpn_dashboard_telemetry_gateway_delivery_observations Number of queue-delay samples in the bounded recent window.",
            "# TYPE vpn_dashboard_telemetry_gateway_delivery_observations gauge",
            f"vpn_dashboard_telemetry_gateway_delivery_observations {gateway['delivery_observations']}",
            "# HELP vpn_dashboard_telemetry_supervisor_enabled Whether the read-only RouterOS Binary API supervisor is enabled.",
            "# TYPE vpn_dashboard_telemetry_supervisor_enabled gauge",
            f"vpn_dashboard_telemetry_supervisor_enabled {supervisor_metrics['enabled']}",
            "# HELP vpn_dashboard_telemetry_supervisor_status Current supervisor state, represented as a bounded one-hot gauge.",
            "# TYPE vpn_dashboard_telemetry_supervisor_status gauge",
            *[
                f'vpn_dashboard_telemetry_supervisor_status{{state="{state}"}} {int(state == supervisor_status)}'
                for state in ("disabled", "connecting", "healthy", "degraded", "stopped", "unknown")
            ],
            "# HELP vpn_dashboard_telemetry_supervisor_attempts_total RouterOS telemetry connection attempts in this process.",
            "# TYPE vpn_dashboard_telemetry_supervisor_attempts_total counter",
            f"vpn_dashboard_telemetry_supervisor_attempts_total {supervisor_metrics['attempts']}",
            "# HELP vpn_dashboard_telemetry_supervisor_reconnects_total RouterOS telemetry reconnects after the first connection.",
            "# TYPE vpn_dashboard_telemetry_supervisor_reconnects_total counter",
            f"vpn_dashboard_telemetry_supervisor_reconnects_total {supervisor_metrics['reconnects']}",
            "# HELP vpn_dashboard_telemetry_supervisor_failures_total RouterOS telemetry listen or connection failures.",
            "# TYPE vpn_dashboard_telemetry_supervisor_failures_total counter",
            f"vpn_dashboard_telemetry_supervisor_failures_total {supervisor_metrics['failures']}",
            "# HELP vpn_dashboard_telemetry_supervisor_events_total Redacted RouterOS telemetry events handled by the supervisor.",
            "# TYPE vpn_dashboard_telemetry_supervisor_events_total counter",
            f"vpn_dashboard_telemetry_supervisor_events_total {supervisor_metrics['events']}",
            "# HELP vpn_dashboard_telemetry_supervisor_last_connected_timestamp_seconds Unix timestamp of the last successful RouterOS API connection; -1 means none.",
            "# TYPE vpn_dashboard_telemetry_supervisor_last_connected_timestamp_seconds gauge",
            f"vpn_dashboard_telemetry_supervisor_last_connected_timestamp_seconds {supervisor_metrics['last_connected_at']}",
            "# HELP vpn_dashboard_telemetry_supervisor_last_event_timestamp_seconds Unix timestamp of the last event handled by the supervisor; -1 means none.",
            "# TYPE vpn_dashboard_telemetry_supervisor_last_event_timestamp_seconds gauge",
            f"vpn_dashboard_telemetry_supervisor_last_event_timestamp_seconds {supervisor_metrics['last_event_at']}",
            "# HELP vpn_dashboard_telemetry_supervisor_last_snapshot_timestamp_seconds Unix timestamp of the last successful snapshot recovery; -1 means none.",
            "# TYPE vpn_dashboard_telemetry_supervisor_last_snapshot_timestamp_seconds gauge",
            f"vpn_dashboard_telemetry_supervisor_last_snapshot_timestamp_seconds {supervisor_metrics['last_snapshot_at']}",
            "# HELP vpn_dashboard_telemetry_supervisor_backoff_seconds Current bounded reconnect backoff delay.",
            "# TYPE vpn_dashboard_telemetry_supervisor_backoff_seconds gauge",
            f"vpn_dashboard_telemetry_supervisor_backoff_seconds {supervisor_metrics['backoff_seconds']}",
        ])
        socketio = getattr(self.server, "native_socketio", None)
        socketio_metrics = socketio.metrics() if socketio is not None else {
            "engine": self.server.socketio_engine,
            "active_connections": 0,
            "connections_total": 0,
            "disconnects_total": 0,
            "rejected_connections_total": 0,
            "events_emitted_total": 0,
            "health_heartbeats_total": 0,
        }
        engine = self._metric_escape(socketio_metrics["engine"])
        lines.extend([
            "# HELP vpn_dashboard_socketio_active_connections Authenticated live Socket.IO connections currently open.",
            "# TYPE vpn_dashboard_socketio_active_connections gauge",
            f'vpn_dashboard_socketio_active_connections{{engine="{engine}"}} {int(socketio_metrics["active_connections"])}',
            "# HELP vpn_dashboard_socketio_connections_total Authenticated live Socket.IO connections accepted.",
            "# TYPE vpn_dashboard_socketio_connections_total counter",
            f'vpn_dashboard_socketio_connections_total{{engine="{engine}"}} {int(socketio_metrics["connections_total"])}',
            "# HELP vpn_dashboard_socketio_disconnects_total Authenticated live Socket.IO connections closed.",
            "# TYPE vpn_dashboard_socketio_disconnects_total counter",
            f'vpn_dashboard_socketio_disconnects_total{{engine="{engine}"}} {int(socketio_metrics["disconnects_total"])}',
            "# HELP vpn_dashboard_socketio_rejected_connections_total Live Socket.IO connection attempts rejected by authentication or authorization.",
            "# TYPE vpn_dashboard_socketio_rejected_connections_total counter",
            f'vpn_dashboard_socketio_rejected_connections_total{{engine="{engine}"}} {int(socketio_metrics["rejected_connections_total"])}',
            "# HELP vpn_dashboard_socketio_events_emitted_total Redacted live telemetry events emitted to Socket.IO clients.",
            "# TYPE vpn_dashboard_socketio_events_emitted_total counter",
            f'vpn_dashboard_socketio_events_emitted_total{{engine="{engine}"}} {int(socketio_metrics["events_emitted_total"])}',
            "# HELP vpn_dashboard_socketio_health_heartbeats_total Redacted upstream-health heartbeats emitted to authenticated Socket.IO clients.",
            "# TYPE vpn_dashboard_socketio_health_heartbeats_total counter",
            f'vpn_dashboard_socketio_health_heartbeats_total{{engine="{engine}"}} {int(socketio_metrics["health_heartbeats_total"])}',
            "# HELP vpn_dashboard_last_deployment_timestamp_seconds Last local release observation.",
            "# TYPE vpn_dashboard_last_deployment_timestamp_seconds gauge",
            f"vpn_dashboard_last_deployment_timestamp_seconds {int(deployments[0].get('created_at', 0)) if deployments else 0}",
            f"# vpn_dashboard_generated_at {now}",
            "",
        ])
        return "\n".join(lines)

    @staticmethod
    def _metric_escape(value: Any) -> str:
        return str(value or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    def _write_sse_event(self, payload: bytes) -> None:
        self.wfile.write(payload)
        self.wfile.flush()

    def _write_authorized_live_payload(self, session_id: str, write: Callable[[], None]) -> bool:
        """Hold the session role lock through a live HTTP body write."""
        runtime = self.server.telemetry_runtime
        lock_resolver = getattr(runtime, "role_check_lock_for_session", None)
        principal_resolver = getattr(runtime, "cached_principal_for_session", None)
        refresh_resolver = getattr(runtime, "principal_for_session", None)
        if not all(callable(item) for item in (lock_resolver, principal_resolver, refresh_resolver)):
            return False

        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            role_lock = lock_resolver(session_id)
            if role_lock is None:
                return False
            while not role_lock.acquire(blocking=False):
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.025)
            try:
                try:
                    cache_is_authoritative, principal = principal_resolver(
                        session_id,
                        role_check_lock_held=True,
                    )
                    allowed = principal is not None and principal.may_stream
                except Exception:  # noqa: BLE001 - live-response authorization fails closed
                    return False
                if cache_is_authoritative:
                    if not allowed:
                        return False
                    original_timeout = self.connection.gettimeout()
                    try:
                        self.connection.settimeout(LIVE_RESPONSE_WRITE_TIMEOUT_SECONDS)
                        write()
                        return True
                    finally:
                        self.connection.settimeout(original_timeout)
            finally:
                role_lock.release()

            try:
                principal = refresh_resolver(session_id, force_role_check=True)
            except Exception:  # noqa: BLE001 - role refresh failure fails closed
                return False
            if principal is None or not principal.may_stream:
                return False
        return False

    def _events(self) -> None:
        if self._reject_live_events_origin():
            return
        session = self._require_session(api=True, touch=False)
        if not session:
            return
        if session.auth_method != "routeros":
            self._json({"error": "Live router events require an authenticated RouterOS session"}, status=HTTPStatus.FORBIDDEN)
            return
        if not self._require_capability(session, "sessions.read"):
            return
        session_id = session.session_id
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        # This bounded SSE response terminates after its final event; close the
        # HTTP connection so EventSource can reconnect and be authenticated
        # again instead of leaving an idle persistent socket behind.
        self.send_header("Connection", "close")
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        credentials = self._credentials(session)
        deadline = time.monotonic() + 30
        try:
            while time.monotonic() < deadline:
                # SSE is a long-lived response, so the initial HTTP check is
                # not sufficient: logout, revocation, or expiry must stop the
                # next telemetry write. Do not touch idle time merely because
                # the stream is open.
                current_session = self.server.telemetry_runtime.revalidate_session(
                    session_id,
                    role_revalidation_interval_seconds=LIVE_STREAM_ROLE_REVALIDATION_SECONDS,
                )
                if (
                    current_session is None
                    or current_session.auth_method != "routeros"
                    or not self._capability_allowed(current_session, "sessions.read")
                ):
                    return
                active = self.server.context.router.list_active_ovpn_sessions(credentials)
                def write_snapshot() -> None:
                    self.server.context.store.observe_sessions(active)
                    telemetry_state = self.server.context.telemetry_state
                    if telemetry_state is None:
                        telemetry_state = TelemetryRuntimeState(self.server.context.config.live_transport)
                        self.server.context.telemetry_state = telemetry_state
                    telemetry_state.mark_event(reconciliation=True)
                    data = json.dumps(
                        {
                            "sessions": [redact_session(item) for item in active],
                            "generated_at": int(time.time()),
                        },
                        separators=(",", ":"),
                    )
                    self._write_sse_event(f"event: status\ndata: {data}\n\n".encode("utf-8"))
                if not self._write_authorized_live_payload(session_id, write_snapshot):
                    return
                time.sleep(2)
        except (BrokenPipeError, ConnectionResetError, RouterOSError, TimeoutError):
            return

    def _compliance_report(self) -> None:
        session = self._require_session(api=True)
        if (
            not session
            or not self._require_capability(session, "audit.read")
            or not self._require_capability(session, "sessions.read")
        ):
            return
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        try:
            start_at, end_at = self._report_range(query)
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        audit = self.server.context.store.recent_audit(100, start_at=start_at, end_at=end_at)
        connections = self.server.context.store.recent_connections(250, start_at=start_at, end_at=end_at)
        summary = {
            "format": "mikrotik-openvpn-gui-compliance-report",
            "version": 1,
            "generated_at": int(time.time()),
            "range": {"from": start_at, "to": end_at},
            "counts": {
                "audit_entries": len(audit),
                "connection_entries": len(connections),
                "failed_audit_entries": sum(1 for item in audit if item.get("status") in {"failed", "denied"}),
            },
            "redaction": (
                "Passwords, tokens, private keys, profiles, and RouterOS credentials are excluded; "
                "the audit and connection CSVs may include operator/client/VPN IP addresses, "
                "VPN usernames, timestamps, encryption labels, and traffic totals."
            ),
        }
        audit_stream = io.StringIO(newline="")
        writer = csv.writer(audit_stream)
        writer.writerow(["timestamp", "operator", "action", "target", "result", "details"])
        writer.writerows(_spreadsheet_safe_csv_rows([
            [time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(int(item["created_at"]))), item["actor"], item["action"], item["target"], item["status"], item["details"]]
            for item in audit
        ]))
        connection_stream = io.StringIO(newline="")
        writer = csv.writer(connection_stream)
        writer.writerow(["user", "connected", "disconnected", "source_ip", "vpn_ip", "encryption", "received_bytes", "sent_bytes"])
        writer.writerows(_spreadsheet_safe_csv_rows([
            [item["vpn_user"], time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(int(item["connected_at"]))), time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(int(item["disconnected_at"]))) if item.get("disconnected_at") else "connected", item["source_address"], item["vpn_address"], item["encoding"], item["rx_bytes"], item["tx_bytes"]]
            for item in connections
        ]))
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("summary.json", json.dumps(summary, separators=(",", ":"), sort_keys=True))
            archive.writestr("audit.csv", audit_stream.getvalue())
            archive.writestr("connections.csv", connection_stream.getvalue())
        self.server.context.store.audit(
            actor=session.username,
            action="report.compliance.export",
            target="compliance-report",
            status="success",
            details={"audit_entries": len(audit), "connection_entries": len(connections)},
        )
        self._bytes(stream.getvalue(), content_type="application/zip", extra={"Content-Disposition": 'attachment; filename="vpn-compliance-report.zip"'})

    def _diagnostic_bundle(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_capability(session, "health.read"):
            return
        try:
            snapshots = self.server.context.store.recent_health_snapshots(1)
            latest = snapshots[0] if snapshots else None
            health = ({
                "overall": latest.get("overall"),
                "checked_at": latest.get("created_at"),
                "checks": latest.get("checks", []),
            } if latest else None)
            archive = build_diagnostic_bundle(
                version=self.server.context.release_version,
                revision=self.server.context.release_revision,
                generated_at=int(time.time()),
                health=health,
                telemetry=self._telemetry_status(),
            )
        except Exception as error:
            print(f"diagnostic bundle unavailable reason={type(error).__name__}")
            self._json({"error": "The redacted diagnostic bundle is temporarily unavailable."}, status=HTTPStatus.SERVICE_UNAVAILABLE)
            return
        self.server.context.store.audit(
            actor=session.username,
            action="report.diagnostics.export",
            target="diagnostic-bundle",
            status="success",
            details={"schema_version": 1, "bytes": len(archive)},
        )
        self._bytes(
            archive,
            content_type="application/zip",
            extra={"Content-Disposition": 'attachment; filename="vpn-diagnostic-bundle.zip"'},
        )

    def _release_verify(self, query: dict[str, list[str]]) -> None:
        image = str((query.get("image") or [""])[0]).strip()
        expected = str((query.get("revision") or [self.server.context.release_revision])[0]).strip().lower()
        errors: list[str] = []
        image_match = PROJECT_RELEASE_IMAGE_PATTERN.fullmatch(image)
        if not image_match:
            errors.append("Image must be this project's architecture-specific sha- reference pinned by a full sha256 digest.")
        if not re.fullmatch(r"[a-f0-9]{40}", expected):
            errors.append("Revision must be a 40-character hexadecimal commit SHA.")
        image_sha = ""
        revision_match = False
        if not errors and image_match:
            image_sha = image_match.group("revision").lower()
            revision_match = hmac.compare_digest(image_sha, expected)
            if not revision_match:
                errors.append("Image revision does not match the approved revision.")
        reference_valid = not errors
        self._json({
            # This endpoint validates only the image-reference syntax and the
            # source revision embedded in its tag. It does not resolve GHCR or
            # verify the image's SLSA provenance, so it must never claim that
            # the artifact itself has been verified.
            "verified": False,
            "reference_valid": reference_valid,
            "verification_scope": "reference_syntax_and_revision_match",
            "image": image,
            "revision": expected,
            "checks": [
                {"name": "Official project image reference", "status": "pass" if image_match else "fail"},
                {"name": "Revision match", "status": "pass" if revision_match else "fail"},
                {"name": "Registry digest resolved", "status": "not_checked", "detail": "This endpoint does not contact GHCR."},
                {"name": "Build provenance verified", "status": "not_checked", "detail": "Verify the published image digest with GitHub artifact attestations."},
            ],
            "errors": errors,
            "verification_note": "A valid pinned reference is not proof of registry contents or build provenance.",
        })

    def _setup_plan(self) -> None:
        """Generate an intentionally non-executable installation review plan."""
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session):
            return
        try:
            data = self._read_json()
            origin = str(data.get("origin", "")).strip().rstrip("/")
            image = str(data.get("image", "")).strip()
            storage = str(data.get("storage", "")).strip()
            subnet = ipaddress.ip_network(str(data.get("subnet", "")).strip(), strict=True)
            lan = ipaddress.ip_network(str(data.get("lan", "")).strip(), strict=True)
        except (ValueError, TypeError):
            self._json({"error": "Use valid IPv4 or IPv6 CIDRs for the container and LAN networks."}, status=HTTPStatus.BAD_REQUEST)
            return
        if not origin.startswith(("https://", "http://")):
            self._json({"error": "Dashboard origin must be an http:// or https:// URL."}, status=HTTPStatus.BAD_REQUEST)
            return
        if origin.startswith("http://") and not re.match(r"^http://(?:127\.0\.0\.1|localhost|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)", origin):
            self._json({"error": "Public dashboard origins require HTTPS; plain HTTP is limited to private/local setup."}, status=HTTPStatus.BAD_REQUEST)
            return
        if not IMMUTABLE_IMAGE_PATTERN.fullmatch(image):
            self._json(
                {"error": "Use a commit-tagged sha- image pinned by @sha256:<digest>; mutable or unpinned tags are rejected."},
                status=HTTPStatus.BAD_REQUEST,
            )
            return
        if not storage.startswith("/") or ".." in storage or storage in {"/", "/flash"}:
            self._json({"error": "Choose a dedicated absolute external-storage path, without '..' or /flash."}, status=HTTPStatus.BAD_REQUEST)
            return
        if (
            subnet.version != lan.version
            or subnet.num_addresses < 4
            or subnet.overlaps(lan)
        ):
            self._json(
                {"error": "The container and LAN CIDRs must use the same IPv4 or IPv6 family, provide two usable addresses, and not overlap."},
                status=HTTPStatus.BAD_REQUEST,
            )
            return
        # Do not materialise ``network.hosts()``: IPv6 /64 networks are
        # enormous.  RouterOS needs only deterministic gateway/veth addresses.
        gateway_address = subnet.network_address + 1
        veth_address = subnet.network_address + 2
        plan = "\n".join([
            "# REVIEW ONLY — do not paste until each placeholder is reviewed.",
            "# This plan intentionally omits passwords, tokens, private keys, and profile files.",
            f"# Dashboard origin: {origin}",
            f"# Immutable image: {image}",
            f"# Dedicated external storage: {storage}",
            f"# Container subnet: {subnet} ({'IPv6' if subnet.version == 6 else 'IPv4'}; non-overlapping with LAN {lan})",
            "",
            "# Manual gates before any apply:",
            "# 1. Install the matching RouterOS Container package and complete physical device-mode confirmation.",
            "# 2. Confirm free external storage, DNS, and HTTPS access to the chosen registry.",
            "# 3. Review existing bridges, firewall rules, OpenVPN objects, certificates, and REST TLS.",
            "# 4. If an OpenVPN foundation is missing, create it deliberately in WinBox first:",
            "#    - create/import a trusted CA and server certificate;",
            "#    - create an enabled OpenVPN server bound to the intended UDP port;",
            "#    - create a PPP profile with the intended address pool and DNS;",
            "#    - add the required input/NAT rules, restricted to the chosen public endpoint.",
            "# 5. Back up the router and test one disposable client before issuing real profiles.",
            "# 6. CA PRESERVATION GATE: record the existing CA and server certificate names; do not create, replace, revoke, or migrate them.",
            "",
            "# Idempotent dashboard container skeleton (replace <...> only after a backup and maintenance window):",
            f"/container/config/set tmpdir={storage}/tmp",
            f"/interface/veth/add name=<veth-vpn-dashboard> address={veth_address}/{subnet.prefixlen} gateway={gateway_address}",
            "# Attach the veth to a reviewed dedicated bridge; do not change WAN firewall automatically.",
            f"/container/add remote-image={image} interface=<veth-vpn-dashboard> root-dir={storage}/root",
            f"# Mount persistent dashboard data at {storage}/data -> /data; configure non-secret environment values separately.",
            "# Existing OpenVPN prerequisites (review only; preserve current CA/certificates):",
            "/ppp/profile/print detail where name=<existing-ppp-profile>",
            "/interface/ovpn-server/server/print detail",
            "/certificate/print detail where name=<existing-ca-or-server-cert>",
            "# Confirm the existing PPP profile, OVPN server, CA, and server certificate before any manual apply.",
            "# Start the canary, verify /healthz over the local bridge, then publish HTTPS only after certificate validation.",
        ])
        self._json({"plan": plan, "origin": origin, "image": image})

    def _openvpn_foundation_plan(self) -> None:
        """Create a non-mutating OpenVPN-foundation plan for an empty router.

        The normal container installation path deliberately remains separate.
        This advanced helper returns copyable RouterOS commands only after
        checking that it would not overwrite an existing VPN foundation.
        """
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "security.manage"):
            return
        try:
            data = self._read_json()
            endpoint = str(data.get("endpoint", "")).strip().rstrip(".")
            lan = ipaddress.ip_network(str(data.get("lan", "")).strip(), strict=True)
            vpn_subnet = ipaddress.ip_network(str(data.get("vpn_subnet", "")).strip(), strict=True)
            dns_server = ipaddress.ip_address(str(data.get("dns_server", "")).strip())
            port = int(str(data.get("port", "1194")).strip())
            names = {
                key: str(data.get(key, "")).strip()
                for key in ("ca_name", "server_certificate", "server_name", "ppp_profile", "pool_name")
            }
        except (TypeError, ValueError):
            self._json({"error": "Use a valid endpoint, IPv4 LAN/VPN CIDRs, DNS server, and UDP port."}, status=HTTPStatus.BAD_REQUEST)
            return
        if not VPN_ENDPOINT_PATTERN.fullmatch(endpoint) or endpoint.startswith(("-", ".")):
            self._json({"error": "VPN endpoint must be a hostname or IP address without a URL scheme."}, status=HTTPStatus.BAD_REQUEST)
            return
        if any(not ROUTEROS_NAME_PATTERN.fullmatch(value) for value in names.values()):
            self._json({"error": "RouterOS object names may contain only letters, numbers, dot, dash, and underscore (maximum 48 characters)."}, status=HTTPStatus.BAD_REQUEST)
            return
        if (
            lan.version != 4
            or vpn_subnet.version != 4
            or vpn_subnet.num_addresses < 8
            or lan.overlaps(vpn_subnet)
            or dns_server.version != 4
            or not 1 <= port <= 65535
        ):
            self._json({"error": "Use non-overlapping IPv4 LAN/VPN CIDRs, a VPN subnet with at least six usable addresses, an IPv4 DNS server, and a valid UDP port."}, status=HTTPStatus.BAD_REQUEST)
            return
        try:
            credentials = self._credentials(session)
            inventory = self.server.context.router.get_bootstrap_inventory(credentials)
        except RouterOSError as error:
            self._json(routeros_error_payload(error), status=HTTPStatus.BAD_GATEWAY)
            return
        existing_servers = inventory.get("ovpn_servers") or []
        existing_profiles = {str(item.get("name", "")) for item in inventory.get("ppp_profiles") or []}
        existing_certificates = {str(item.get("name", "")) for item in inventory.get("certificates") or []}
        if existing_servers:
            self._json({"error": "OpenVPN bootstrap is available only when the router has no existing OpenVPN server. Use the normal installer for an existing VPN."}, status=HTTPStatus.CONFLICT)
            return
        conflicts = sorted(
            set(names.values()).intersection(existing_profiles | existing_certificates)
        )
        if conflicts:
            self._json({"error": f"Bootstrap would reuse existing RouterOS objects: {', '.join(conflicts)}. Choose different names or review the router manually."}, status=HTTPStatus.CONFLICT)
            return
        # Avoid materialising ``network.hosts()``: a valid IPv4 network can
        # contain millions of addresses, while this plan needs only its edges.
        local_address = ipaddress.IPv4Address(int(vpn_subnet.network_address) + 1)
        pool_start = ipaddress.IPv4Address(int(vpn_subnet.network_address) + 2)
        pool_end = ipaddress.IPv4Address(int(vpn_subnet.broadcast_address) - 1)
        checkpoint = f"vpn-bootstrap-before-{int(time.time())}"
        plan = "\n".join([
            "# REVIEW-ONLY OPENVPN FOUNDATION PLAN — no command is executed by the dashboard.",
            "# Supported only for an otherwise unconfigured OpenVPN router.",
            "# This plan contains no passwords, private keys, tokens, user accounts, or dashboard data.",
            "",
            "# 1. Make a rollback checkpoint before changing RouterOS.",
            f"/export file={checkpoint} compact",
            "",
            "# 2. Create the dedicated client-address pool and PPP profile.",
            f"/ip/pool/add name={names['pool_name']} ranges={pool_start}-{pool_end} comment=\"VPN Dashboard bootstrap\"",
            f"/ppp/profile/add name={names['ppp_profile']} local-address={local_address} remote-address={names['pool_name']} dns-server={dns_server} only-one=yes comment=\"VPN Dashboard bootstrap\"",
            "",
            "# 3. Create a local CA and server certificate. Keep private keys on the router.",
            f"/certificate/add name={names['ca_name']} common-name={names['ca_name']} key-usage=key-cert-sign,crl-sign days-valid=3650 key-size=2048 digest-algorithm=sha256",
            f"/certificate/sign {names['ca_name']}",
            f"/certificate/set {names['ca_name']} trusted=yes",
            f"/certificate/add name={names['server_certificate']} common-name={endpoint} key-usage=tls-server days-valid=1825 key-size=2048 digest-algorithm=sha256",
            f"/certificate/sign {names['server_certificate']} ca={names['ca_name']}",
            f"/certificate/set {names['server_certificate']} trusted=yes",
            "",
            "# 4. Create the OpenVPN server disabled. Inspect it before enabling it.",
            f"/interface/ovpn-server/server/add name={names['server_name']} disabled=yes protocol=udp port={port} mode=ip certificate={names['server_certificate']} default-profile={names['ppp_profile']} require-client-certificate=yes tls-version=only-1.2 auth=null cipher=aes256-gcm redirect-gateway=def1",
            "",
            "# 5. Firewall placement is topology-specific. Add this disabled rule, then move it above the reviewed WAN drop rule before enabling it.",
            f"/ip/firewall/filter/add chain=input action=accept protocol=udp dst-port={port} disabled=yes comment=\"VPN Dashboard bootstrap: review placement before enable\"",
            "",
            "# 6. Verify the certificate dates, server settings, route/NAT policy, and firewall position in WinBox.",
            "#    Enable the firewall rule first, then enable the server only after a maintenance-window test.",
            "# /ip/firewall/filter/enable [find comment=\"VPN Dashboard bootstrap: review placement before enable\"]",
            f"# /interface/ovpn-server/server/enable [find name={names['server_name']}]",
            "",
            f"# Endpoint for generated profiles: {endpoint}:{port}/udp",
            f"# LAN route to review: {lan}; VPN client network: {vpn_subnet}.",
            "# If the router does not already masquerade this VPN pool to WAN, add a reviewed source-NAT rule manually.",
        ])
        self.server.context.store.audit(
            actor=session.username,
            action="bootstrap.foundation-plan",
            target=names["server_name"],
            status="success",
            details={"port": port, "vpn_subnet": str(vpn_subnet), "endpoint": endpoint},
        )
        self._json({"plan": plan, "checkpoint": checkpoint, "server_name": names["server_name"]})

    def _backup_preflight(self) -> None:
        """Validate a backup manifest only; this route never restores data."""
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "backup.manage"):
            return
        try:
            value = self._read_json()
            manifest = value.get("manifest")
            metadata_sha256 = str(value.get("metadata_sha256", ""))
            if not isinstance(manifest, dict):
                raise ValueError("Backup manifest is required")
            if manifest.get("format") != "mikrotik-openvpn-gui-backup" or manifest.get("version") != 1:
                raise ValueError("This backup format is not supported")
            expected = str((manifest.get("files") or {}).get("metadata.json", ""))
            if not re.fullmatch(r"[a-f0-9]{64}", expected) or not secrets.compare_digest(expected, metadata_sha256):
                raise ValueError("Metadata checksum does not match the backup manifest")
        except ValueError as error:
            self._json({"compatible": False, "error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        self.server.context.store.audit(
            actor=session.username, action="backup.preflight", target="dashboard-metadata", status="success",
            details={"format_version": 1},
        )
        self._json({
            "compatible": True,
            "restore_available": False,
            "message": "Backup is compatible. Restore remains review-first and is not applied automatically.",
        })

    def _backup_validate_archive(self) -> None:
        """Validate an uploaded local backup archive without restoring or persisting it."""
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "backup.manage"):
            return
        try:
            value = self._read_json()
            encoded = value.get("archive_base64")
            if not isinstance(encoded, str) or not encoded:
                raise ValueError("Backup archive is required")
            if len(encoded) > 48 * 1024:
                raise ValueError("Backup archive is too large")
            archive_bytes = base64.b64decode(encoded, validate=True)
            if len(archive_bytes) > 36 * 1024:
                raise ValueError("Backup archive is too large")
            with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
                names = set(archive.namelist())
                if names != {"manifest.json", "metadata.json"}:
                    raise ValueError("Backup must contain only manifest.json and metadata.json")
                manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
                metadata = archive.read("metadata.json")
            if not isinstance(manifest, dict) or manifest.get("format") != "mikrotik-openvpn-gui-backup" or manifest.get("version") != 1:
                raise ValueError("This backup format is not supported")
            expected = str((manifest.get("files") or {}).get("metadata.json", ""))
            actual = hashlib.sha256(metadata).hexdigest()
            if not re.fullmatch(r"[a-f0-9]{64}", expected) or not secrets.compare_digest(expected, actual):
                raise ValueError("Metadata checksum does not match the backup manifest")
        except (ValueError, OSError, zipfile.BadZipFile, json.JSONDecodeError, UnicodeDecodeError) as error:
            self._json({"compatible": False, "error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        self.server.context.store.audit(
            actor=session.username, action="backup.validate", target="dashboard-metadata", status="success",
            details={"format_version": 1, "metadata_bytes": len(metadata)},
        )
        self._json({
            "compatible": True,
            "restore_available": False,
            "metadata_bytes": len(metadata),
            "message": "Backup is valid and compatible. No data was restored or changed.",
        })

    def _backup_restore_plan(self) -> None:
        """Return a review-only restore plan for a validated metadata archive.

        The public dashboard never restores automatically.  This endpoint is
        intentionally limited to safe metadata counts and explicit operator
        steps; the archive is decoded in memory and discarded after the
        response is built.
        """
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "backup.manage"):
            return
        try:
            value = self._read_json()
            encoded = value.get("archive_base64")
            if not isinstance(encoded, str) or not encoded:
                raise ValueError("Backup archive is required")
            if len(encoded) > 48 * 1024:
                raise ValueError("Backup archive is too large")
            archive_bytes = base64.b64decode(encoded, validate=True)
            if len(archive_bytes) > 36 * 1024:
                raise ValueError("Backup archive is too large")
            with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
                if set(archive.namelist()) != {"manifest.json", "metadata.json"}:
                    raise ValueError("Backup must contain only manifest.json and metadata.json")
                manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
                metadata_bytes = archive.read("metadata.json")
            if not isinstance(manifest, dict) or manifest.get("format") != "mikrotik-openvpn-gui-backup" or manifest.get("version") != 1:
                raise ValueError("This backup format is not supported")
            expected = str((manifest.get("files") or {}).get("metadata.json", ""))
            actual = hashlib.sha256(metadata_bytes).hexdigest()
            if not re.fullmatch(r"[a-f0-9]{64}", expected) or not secrets.compare_digest(expected, actual):
                raise ValueError("Metadata checksum does not match the backup manifest")
            metadata = json.loads(metadata_bytes.decode("utf-8"))
            if not isinstance(metadata, dict):
                raise ValueError("Backup metadata must be an object")
        except (ValueError, OSError, zipfile.BadZipFile, json.JSONDecodeError, UnicodeDecodeError) as error:
            self._json({"compatible": False, "error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        users = metadata.get("users") if isinstance(metadata.get("users"), list) else []
        self.server.context.store.audit(
            actor=session.username, action="backup.restore-plan", target="dashboard-metadata", status="success",
            details={"format_version": 1, "metadata_bytes": len(metadata_bytes), "user_count": len(users)},
        )
        self._json({
            "compatible": True,
            "restore_available": False,
            "metadata_sha256": actual,
            "metadata_bytes": len(metadata_bytes),
            "summary": {"users": len(users)},
            "steps": [
                "Create a fresh encrypted RouterOS backup and stop the dashboard container.",
                "Copy the current /data directory to a private rollback checkpoint.",
                "Restore metadata.json into the router-local /data store using a reviewed maintenance script.",
                "Start the container and verify /readyz, user counts, and Change History.",
                "Keep the pre-restore checkpoint until the observation window closes.",
            ],
            "message": "Plan generated. No data was restored or persisted.",
        })

    def do_PATCH(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        match = re.fullmatch(r"/api/policy-templates/([A-Za-z0-9_-]{1,64})", path)
        if match:
            self._update_policy_template(match.group(1))
            return
        match = re.fullmatch(r"/api/users/([^/]+)", path)
        if not match:
            self._json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return
        self._update_user(urllib.parse.unquote(match.group(1)))

    def do_DELETE(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        match = re.fullmatch(r"/api/admin/api-tokens/([A-Za-z0-9_-]{8,96})", path)
        if match:
            self._revoke_api_token(match.group(1))
            return
        match = re.fullmatch(r"/api/admin/sessions/([^/]+)", path)
        if match:
            self._revoke_admin_session(urllib.parse.unquote(match.group(1)))
            return
        match = re.fullmatch(r"/api/bulk/views/([A-Za-z0-9_-]{1,64})", path)
        if match:
            self._delete_bulk_view(match.group(1))
            return
        match = re.fullmatch(r"/api/sessions/([^/]+)", path)
        if match:
            self._terminate_session(urllib.parse.unquote(match.group(1)))
            return
        match = re.fullmatch(r"/api/users/([^/]+)", path)
        if not match:
            self._json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return
        self._delete_user(urllib.parse.unquote(match.group(1)))

    def _login(self) -> None:
        def audit_unavailable(message: str = "Dashboard authentication is temporarily unavailable. Please try again.") -> None:
            self._html(
                login_page(
                    message,
                    dashboard_name=self.server.context.config.dashboard_name,
                    router_display_name=self.server.context.config.router_display_name,
                ),
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )

        identity = self._client_ip()
        reservation = self.server.context.limiter.reserve(identity)
        if reservation is None:
            suppressed_attempts = (
                self.server.context.limiter.reserve_rate_limited_login_audit()
            )
            if suppressed_attempts is not None:
                try:
                    self.server.context.store.audit(
                        actor="unknown",
                        action="login.rate_limited",
                        target="dashboard",
                        status="failed",
                        details={"suppressed_attempts": suppressed_attempts},
                    )
                except Exception:
                    self.server.context.limiter.complete_rate_limited_login_audit(
                        succeeded=False
                    )
                    audit_unavailable()
                    return
                self.server.context.limiter.complete_rate_limited_login_audit(
                    succeeded=True
                )
            self._html(
                login_page(
                    "Too many attempts. Try again in a few minutes.",
                    dashboard_name=self.server.context.config.dashboard_name,
                    router_display_name=self.server.context.config.router_display_name,
                ),
                status=429,
            )
            return
        try:
            form = self._read_form()
            username = self._validate_username(form.get("username", ""))
            account_revocation_generation = (
                self.server.context.sessions.account_revocation_generation(username)
            )
            password = form.get("password", "")
            if (
                not isinstance(password, str)
                or not password
                or len(password) > MAX_ROUTEROS_PASSWORD_LENGTH
            ):
                raise ValueError("Invalid RouterOS credentials")
            credentials = RouterOSCredentials(username, password)
            self.server.context.router.verify_credentials(credentials)
            role = self.server.context.router.get_admin_role_fresh(
                credentials,
                raise_on_error=True,
            )
            if role is None:
                raise RouterOSError(
                    "RouterOS account is disabled or unavailable",
                    HTTPStatus.UNAUTHORIZED,
                    failure_kind="account_unavailable",
                )
        except (ValueError, RouterOSError) as error:
            failure_kind = (
                "credentials_rejected"
                if isinstance(error, ValueError)
                else _routeros_auth_failure_kind(error)
            )
            authentication_rejected = failure_kind == "credentials_rejected"
            permission_denied = failure_kind == "permission_denied"
            self.server.context.limiter.finish(
                reservation,
                failed=True if authentication_rejected else None,
            )
            try:
                self.server.context.store.audit(
                    actor=username if "username" in locals() else "unknown",
                    action=(
                        "login.failure" if authentication_rejected
                        else "login.denied" if permission_denied
                        else "login.unavailable"
                    ),
                    target="dashboard",
                    status=(
                        "failed" if authentication_rejected
                        else "denied" if permission_denied
                        else "unavailable"
                    ),
                    details={
                        "source": identity,
                        "auth_method": "routeros",
                        "reason": type(error).__name__,
                    },
                )
            except Exception:
                audit_unavailable()
                return
            if authentication_rejected:
                message = "MikroTik authentication failed."
                response_status = HTTPStatus.UNAUTHORIZED
            elif permission_denied:
                message = "RouterOS denied the API permission required for dashboard access."
                response_status = HTTPStatus.FORBIDDEN
            else:
                message = "MikroTik authentication is temporarily unavailable. Please try again."
                response_status = HTTPStatus.BAD_GATEWAY
            self._html(
                login_page(
                    message,
                    dashboard_name=self.server.context.config.dashboard_name,
                    router_display_name=self.server.context.config.router_display_name,
                ),
                status=response_status,
            )
            return
        except Exception:
            self.server.context.limiter.finish(reservation, failed=None)
            raise
        role = normalize_role(role)
        try:
            session = self.server.context.sessions.create(
                username,
                password,
                role=role,
                source_address=identity,
                user_agent=self.headers.get("User-Agent", ""),
                expected_account_revocation_generation=account_revocation_generation,
                before_commit=lambda _session: self.server.context.store.audit_many([
                    {
                        "actor": username,
                        "action": "routeros.login.credentials_verified",
                        "target": "dashboard",
                        "status": "success",
                        "details": {"role": role, "source": identity, "auth_method": "routeros"},
                    },
                    {
                        "actor": username,
                        "action": "routeros.role.verified",
                        "target": "dashboard",
                        "status": "success",
                        "details": {"role": role, "source": "routeros-group"},
                    },
                ]),
            )
        except SessionAuthorizationChanged:
            self.server.context.limiter.finish(reservation, failed=False)
            try:
                self.server.context.store.audit(
                    actor=username,
                    action="login.failure", target="dashboard", status="denied",
                    details={"source": identity, "auth_method": "routeros", "reason": "authorization_changed"},
                )
            except Exception:
                audit_unavailable("Dashboard access changed; please try again.")
                return
            self._html(
                login_page(
                    "MikroTik authentication failed.",
                    dashboard_name=self.server.context.config.dashboard_name,
                    router_display_name=self.server.context.config.router_display_name,
                ),
                status=HTTPStatus.UNAUTHORIZED,
            )
            return
        except ConcurrentSessionLimitReached:
            self.server.context.limiter.finish(reservation, failed=False)
            limit = self.server.context.sessions.max_sessions_per_account
            try:
                self.server.context.store.audit(
                    actor=username,
                    action="login.concurrent_session_limit",
                    target="dashboard",
                    status="denied",
                    details={"source": identity, "limit": limit},
                )
            except Exception:
                audit_unavailable()
                return
            self._html(
                login_page(
                    f"This account already has the maximum of {limit} active dashboard sessions. "
                    "Use an existing session to sign out or revoke one, or wait for a session to expire.",
                    dashboard_name=self.server.context.config.dashboard_name,
                    router_display_name=self.server.context.config.router_display_name,
                ),
                status=HTTPStatus.TOO_MANY_REQUESTS,
            )
            return
        except Exception:
            self.server.context.limiter.finish(reservation, failed=None)
            self._html(
                login_page(
                    "Dashboard could not start a session. Please try again.",
                    dashboard_name=self.server.context.config.dashboard_name,
                    router_display_name=self.server.context.config.router_display_name,
                ),
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return
        self.server.context.limiter.finish(reservation, failed=False)
        cookie = (
            f"__Host-vpn_session={session.session_id}; Path=/; Max-Age=28800; "
            "Secure; HttpOnly; SameSite=Strict"
        )
        self._redirect("/dashboard", cookie=cookie)

    def _logout(self) -> None:
        session = self._require_session()
        if not session:
            return
        try:
            form = self._read_form()
        except ValueError:
            self._json({"error": "Invalid request"}, status=HTTPStatus.BAD_REQUEST)
            return
        if not self._require_csrf(session, form.get("csrf", "")):
            return
        self.server.context.sessions.destroy(session.session_id)
        cookie = "__Host-vpn_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
        try:
            self.server.context.store.audit(
                actor=session.username,
                action="session.revoked",
                target="dashboard",
                status="success",
                details={"reason": "logout", "role": normalize_role(session.role)},
            )
        except Exception:
            # A failed audit write must not leave a valid logout session behind.
            # Avoid logging the session, actor, or database exception text.
            print("audit event=session.revoked status=failed")
        self._redirect("/login", cookie=cookie)

    def _reauthenticate(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_routeros_session(session):
            return
        if not self._require_csrf(session):
            return
        if not self._login_origin_allowed():
            self._json(
                {"error": "Re-authentication request origin could not be verified."},
                status=HTTPStatus.FORBIDDEN,
            )
            return
        try:
            data = self._read_json()
            password = data.get("password")
            if (
                not isinstance(password, str)
                or not password
                or len(password) > MAX_ROUTEROS_PASSWORD_LENGTH
            ):
                raise ValueError("Enter your RouterOS password to re-authenticate")
        except (ValueError, TypeError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return

        identity = self._client_ip()
        reservation = self.server.context.limiter.reserve(identity)
        if reservation is None:
            self.server.context.store.audit(
                actor=session.username,
                action="session.reauth.rate_limited",
                target="dashboard",
                status="denied",
                details={"source": identity},
            )
            self._json(
                {"error": "Too many authentication attempts. Try again later."},
                status=HTTPStatus.TOO_MANY_REQUESTS,
            )
            return

        credentials = RouterOSCredentials(session.username, password)
        try:
            self.server.context.router.verify_credentials(credentials)
            role = self.server.context.router.get_admin_role_fresh(
                credentials,
                raise_on_error=True,
            )
            if role is None:
                self.server.context.limiter.finish(reservation, failed=True)
                self.server.context.store.audit(
                    actor=session.username,
                    action="session.reauth.failed",
                    target="dashboard",
                    status="denied",
                    details={"source": identity, "reason": "account_unavailable"},
                )
                self._json(
                    {"error": "RouterOS could not confirm this account is enabled."},
                    status=HTTPStatus.UNAUTHORIZED,
                )
                return
        except RouterOSError as error:
            failure_kind = _routeros_auth_failure_kind(error)
            rejected = failure_kind == "credentials_rejected"
            permission_denied = failure_kind == "permission_denied"
            self.server.context.limiter.finish(reservation, failed=True if rejected else None)
            self.server.context.store.audit(
                actor=session.username,
                action=(
                    "session.reauth.failed" if rejected
                    else "session.reauth.denied" if permission_denied
                    else "session.reauth.unavailable"
                ),
                target="dashboard",
                status="denied" if rejected or permission_denied else "unavailable",
                details={"source": identity, "reason": type(error).__name__},
            )
            if rejected:
                self._json(
                    {"error": "Authentication failed. The dashboard session was not changed."},
                    status=HTTPStatus.UNAUTHORIZED,
                )
            elif permission_denied:
                self._json(
                    {"error": "RouterOS denied the required API permission. The dashboard session was not changed."},
                    status=HTTPStatus.FORBIDDEN,
                )
            else:
                self._json(
                    {"error": "RouterOS could not verify the password right now. The dashboard session was not changed."},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
            return
        except Exception:
            self.server.context.limiter.finish(reservation, failed=None)
            raise

        self.server.context.limiter.finish(reservation, failed=False)
        try:
            replacement = self.server.context.sessions.rotate(
                session.session_id,
                password,
                role=role,
                before_commit=lambda current: self.server.context.store.audit_many([{
                    "actor": current.username,
                    "action": "routeros.reauthentication.credentials_verified",
                    "target": "dashboard",
                    "status": "success",
                    "details": {"role": normalize_role(current.role), "source": identity},
                }]),
            )
        except Exception:
            self._json(
                {"error": "Re-authentication could not be recorded; the session was not changed."},
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return
        if replacement is None:
            try:
                self.server.context.store.audit(
                    actor=session.username,
                    action="session.reauthentication",
                    target="dashboard",
                    status="denied",
                    details={
                        "source": identity,
                        "reason": "session_changed_before_rotation_commit",
                    },
                )
            except Exception:
                self._json(
                    {"error": "The session changed, but the denial could not be recorded."},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
                return
            self._json(
                {"error": "The dashboard session expired or changed during re-authentication."},
                status=HTTPStatus.UNAUTHORIZED,
            )
            return

        cookie = (
            f"__Host-vpn_session={replacement.session_id}; Path=/; Max-Age=28800; "
            "Secure; HttpOnly; SameSite=Strict"
        )
        self._json(
            {
                "ok": True,
                "role": normalize_role(replacement.role),
                "csrf_token": replacement.csrf_token,
            },
            extra={"Set-Cookie": cookie},
        )

    def _find_user(self, credentials: RouterOSCredentials, user_id: str) -> dict[str, Any]:
        for user in self.server.context.router.list_ovpn_users(credentials):
            if user.get("id") == user_id:
                return user
        raise ValueError("VPN user was not found")

    def _find_session(self, credentials: RouterOSCredentials, session_id: str) -> dict[str, Any]:
        for item in self.server.context.router.list_active_ovpn_sessions(credentials):
            if item.get("id") == session_id:
                return item
        raise ValueError("OpenVPN session is no longer active")

    def _profile_response(self, profile: ProvisionedProfile, filename: str) -> None:
        safe_filename = re.sub(r"[^A-Za-z0-9_.-]+", "-", filename).strip("-") or "openvpn.ovpn"
        self._bytes(
            profile.profile,
            content_type="application/x-openvpn-profile",
            extra={"Content-Disposition": f'attachment; filename="{safe_filename}"'},
        )

    @staticmethod
    def _profile_archive(profile: ProvisionedProfile, filename: str) -> tuple[bytes, str]:
        safe_filename = re.sub(r"[^A-Za-z0-9_.-]+", "-", filename).strip("-") or "openvpn.ovpn"
        if not safe_filename.lower().endswith(".ovpn"):
            safe_filename += ".ovpn"
        archive_name = f"{safe_filename[:-5]}.zip"
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(safe_filename, profile.profile)
        return stream.getvalue(), archive_name

    def _profile_archive_response(self, profile: ProvisionedProfile, filename: str) -> None:
        payload, archive_name = self._profile_archive(profile, filename)
        self._bytes(
            payload,
            content_type="application/zip",
            extra={"Content-Disposition": f'attachment; filename="{archive_name}"'},
        )

    def _profile_share_response(self, profile: ProvisionedProfile, filename: str) -> None:
        payload, archive_name = self._profile_archive(profile, filename)
        try:
            share_id, access_code, ttl = self.server.profile_shares.put(payload, archive_name)
        except ProfileShareStoreClosedError:
            self._json(
                {"error": "Profile sharing is unavailable while the dashboard is shutting down."},
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return
        share_url = f"{self.server.context.public_origin.rstrip('/')}/share/{share_id}"
        response = {
            "download_url": share_url,
            "access_code": f"{access_code[:4]}-{access_code[4:8]}-{access_code[8:]}",
            "filename": archive_name,
            "expires_in": ttl,
            "qr_svg": qr_svg(share_url),
        }
        if not self.server.profile_shares.publish_if_open(
            share_id,
            lambda: self._json(response),
        ):
            self._json(
                {"error": "Profile sharing is unavailable while the dashboard is shutting down."},
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )

    def _deliver_profile(self, profile: ProvisionedProfile, filename: str, delivery: str) -> None:
        if delivery == "qr":
            self._profile_share_response(profile, filename)
        elif delivery == "zip":
            self._profile_archive_response(profile, filename)
        else:
            self._profile_response(profile, filename)

    def _record_profile(
        self,
        *,
        session: Session,
        vpn_user: str,
        device_name: str,
        profile: ProvisionedProfile,
        rationale: str = "",
    ) -> None:
        self.server.context.store.add_device(
            device_id=secrets.token_urlsafe(12),
            vpn_user=vpn_user,
            device_name=device_name,
            certificate_name=profile.certificate_name,
            certificate_id=profile.certificate_id,
            fingerprint=profile.fingerprint,
        )
        self.server.context.store.audit(
            actor=session.username,
            action="profile.create",
            target=vpn_user,
            status="success",
            details={
                "device": device_name,
                "certificate": profile.certificate_name,
                **({"rationale": rationale} if rationale else {}),
            },
        )

    def _provision_user(
        self,
        *,
        session: Session,
        data: dict[str, Any],
        audit_action: str,
        source_name: str | None = None,
        review_lock: Any | None = None,
    ) -> None:
        credentials = self._credentials(session)
        user_id: str | None = None
        username = ""
        profile: ProvisionedProfile | None = None
        rate_profile_recovery = "not_applicable"
        mutation_attempted = False
        coordination_lost = False
        rationale = str(data.get("_review_rationale", ""))
        workflow = str(data.get("_review_workflow", "advanced"))
        simple_workflow = workflow == "simple"
        try:
            username = self._validate_username(str(data.get("username", "")))
            password = self._validate_secret(str(data.get("password", "")), "VPN password")
            key_passphrase = ""
            if not simple_workflow:
                # Keep VPN authentication and private-key protection independent.
                # The fallback preserves compatibility for older API clients that
                # did not send the newly-separated field yet.
                key_passphrase = self._validate_secret(
                    str(data.get("key_passphrase") or password), "Private-key passphrase"
                )
            device_name = self._validate_device(str(data.get("device_name", "")))
            email_value = str(data.get("email") or "")
            email = (
                self._validate_email(email_value)
                if email_value.strip() or not simple_workflow else ""
            )
            delivery = str(data.get("delivery", "ovpn"))
            if delivery not in {"ovpn", "zip", "qr"}:
                raise ValueError("Choose a valid profile delivery method")
            comment = str(data.get("comment", "")).strip()[:96]
            controls = self._parse_controls(data)
            self.server.context.config.topology.require_profile_generation(
                policy=controls["policy"], dns_mode=controls["dns_mode"]
            )
            if not self._checkpoint(session, audit_action):
                return

            def before_rate_profile_mutation() -> None:
                nonlocal mutation_attempted
                self.server.review_receipts.assert_lock_owned(review_lock)
                mutation_attempted = True

            router_profile = self.server.context.router.ensure_rate_profile(
                credentials,
                username=username,
                rate_limit_kbps=int(controls["rate_limit_kbps"]),
                expected_state=data.get("_review_rate_profile_state"),
                before_mutation=before_rate_profile_mutation,
            )
            self.server.review_receipts.assert_lock_owned(review_lock)
            mutation_attempted = True
            expected_comment = comment or f"Managed by VPN Dashboard · {device_name}"
            created = self.server.context.router.create_user(
                credentials,
                username=username,
                password=password,
                comment=expected_comment,
                profile=router_profile,
            )
            reported_user_id = str(created.get(".id") or created.get("id") or "")
            same_name_users = [
                item for item in self.server.context.router.list_ovpn_users(credentials)
                if str(item.get("name", "")).casefold() == username.casefold()
            ]
            verified_users = [
                item for item in same_name_users
                if (not reported_user_id or str(item.get("id", "")) == reported_user_id)
                and str(item.get("profile", "")) == router_profile
                and str(item.get("comment", "")) == expected_comment
                and not item.get("disabled", False)
            ]
            if len(same_name_users) != 1 or len(verified_users) != 1 or not verified_users[0].get("id"):
                raise RouterOSError(
                    "RouterOS did not verify the new VPN user",
                    failure_kind="provision_verification",
                )
            # Only a RouterOS read-back that matches the exact reviewed user
            # proves ownership well enough to compensate by ID if later setup
            # fails. A create response alone is not sufficient evidence.
            user_id = str(verified_users[0]["id"])
            self.server.review_receipts.assert_lock_owned(review_lock)
            if email:
                self.server.context.store.set_user_email(username, email)
            self.server.review_receipts.assert_lock_owned(review_lock)
            self.server.context.store.set_user_controls(username, **controls)
            self.server.review_receipts.assert_lock_owned(review_lock)
            mutation_attempted = True
            profile_options: dict[str, Any] = {}
            if simple_workflow:
                # This transient key only protects the profile while RouterOS
                # assembles it; plain delivery avoids asking the user for a
                # second password and the key is never persisted or returned.
                key_passphrase = secrets.token_urlsafe(32)
                profile_options["profile_protection"] = "plain"
            profile = self.server.context.router.provision_profile(
                credentials,
                vpn_user=username,
                device_name=device_name,
                key_passphrase=key_passphrase,
                policy=controls["policy"],
                dns_mode=controls["dns_mode"],
                before_mutation=lambda: self.server.review_receipts.assert_lock_owned(review_lock),
                **profile_options,
            )
            self.server.review_receipts.assert_lock_owned(review_lock)
            self._record_profile(
                session=session,
                vpn_user=username,
                device_name=device_name,
                profile=profile,
            )
            self.server.review_receipts.assert_lock_owned(review_lock)
            self.server.context.store.audit(
                actor=session.username,
                action=audit_action,
                target=username,
                status="success",
                details={
                    "device": device_name, "email": email, "rationale": rationale,
                    **({"source": source_name} if source_name else {}),
                },
            )
            self.server.review_receipts.assert_lock_owned(review_lock)
        except Exception as error:  # noqa: BLE001 - reconcile failures after RouterOS provisioning begins
            coordination_lost = isinstance(error, RedisReviewCoordinationError)

            def cleanup_lock_owned() -> bool:
                nonlocal coordination_lost
                if coordination_lost:
                    return False
                try:
                    self.server.review_receipts.assert_lock_owned(review_lock)
                    return True
                except RedisReviewCoordinationError:
                    coordination_lost = True
                    return False

            certificate_cleanup = "verified"
            if profile is not None:
                if not cleanup_lock_owned():
                    certificate_cleanup = "unknown"
                else:
                    try:
                        if cleanup_lock_owned():
                            try:
                                self.server.context.router.revoke_certificate(
                                    credentials, certificate_id=profile.certificate_id,
                                )
                            except RouterOSError:
                                # Resolve an ambiguous mutation response only by exact certificate read-back.
                                pass
                            cleanup_lock_owned()
                        certificates = self.server.context.router.list_ovpn_client_certificates(
                            credentials, include_legacy=True,
                        )
                        certificate = next(
                            (item for item in certificates if str(item.get("id", "")) == profile.certificate_id),
                            None,
                        )
                        certificate_cleanup = "verified" if certificate and certificate.get("revoked") else "mismatch"
                    except RouterOSError:
                        certificate_cleanup = "unknown"

            account_absent: bool | None = None
            if user_id:
                if cleanup_lock_owned():
                    try:
                        self.server.context.router.delete_user(credentials, user_id=user_id)
                    except RouterOSError:
                        # The response can be lost after RouterOS commits DELETE.
                        pass
                    cleanup_lock_owned()
                else:
                    account_absent = None
            try:
                remaining_users = self.server.context.router.list_ovpn_users(credentials)
                # Any same-name account prevents a verified-absent result.
                # If we did not verify its RouterOS ID after creation, leave it
                # untouched and require an operator to inspect it before retry.
                account_absent = not any(
                    str(item.get("name", "")).casefold() == username.casefold()
                    for item in remaining_users
                )
            except RouterOSError:
                account_absent = None

            recovery = (
                "verified" if (
                    account_absent is True
                    and certificate_cleanup == "verified"
                    and rate_profile_recovery in {"not_applicable", "verified_unchanged"}
                )
                else "unknown" if account_absent is None or certificate_cleanup == "unknown"
                else "partial"
            )
            reviewed_rate_profile = data.get("_review_rate_profile_state")
            if isinstance(reviewed_rate_profile, dict):
                try:
                    current_rate_profile = self.server.context.router.rate_profile_snapshot(
                        credentials, username=username,
                    )
                    rate_profile_recovery = (
                        "verified_unchanged"
                        if current_rate_profile == reviewed_rate_profile
                        else "retained_or_changed"
                    )
                except RouterOSError:
                    rate_profile_recovery = "unknown"
                # A generated PPP profile can be shared by other PPP accounts.
                # Never remove it as compensation without proving exclusive ownership.
                if rate_profile_recovery not in {"verified_unchanged"}:
                    recovery = (
                        "unknown" if rate_profile_recovery == "unknown" or recovery == "unknown"
                        else "partial"
                    )
            if username and recovery == "verified" and cleanup_lock_owned():
                self.server.context.store.delete_user_email(username)
                if cleanup_lock_owned():
                    self.server.context.store.delete_user_controls(username)
            self.server.context.store.audit(
                actor=session.username,
                action=audit_action,
                target=username or "unresolved-user",
                status="unknown" if coordination_lost else "failed" if recovery == "verified" else recovery,
                details={
                    "reason": type(error).__name__,
                    "recovery": recovery,
                    "account_absent": account_absent,
                    "certificate_cleanup": certificate_cleanup,
                    "rate_profile_recovery": rate_profile_recovery,
                    "review_coordination_lost": coordination_lost,
                    "rationale": rationale,
                },
            )
            if coordination_lost:
                self._json({
                    "code": "review.coordination_unavailable",
                    "error": "Review coordination was lost during VPN user provisioning. No further cleanup was attempted; inspect VPN Users, Device Profiles, and generated PPP rate profiles before retrying.",
                    "verified": False,
                    "mutation_attempted": mutation_attempted,
                }, status=HTTPStatus.SERVICE_UNAVAILABLE)
                return
            if recovery != "verified":
                self._json({
                    "code": "routeros.provision_recovery_incomplete",
                    "error": "VPN account setup failed and cleanup could not be fully verified. No profile was delivered; inspect VPN Users, Device Profiles, and any generated PPP rate profile before retrying.",
                    "verified": False,
                    "recovery": recovery,
                    "rate_profile_recovery": rate_profile_recovery,
                }, status=HTTPStatus.BAD_GATEWAY)
                return
            if isinstance(error, RouterOSError) and error.failure_kind == "provision_verification":
                self._json({
                    "code": "routeros.provision_verification_failed",
                    "error": "RouterOS did not confirm the requested VPN account. No profile was issued. Check VPN Users and Change History before retrying.",
                }, status=HTTPStatus.BAD_GATEWAY)
            elif isinstance(error, RouterOSError):
                self._json(routeros_error_payload(error), status=HTTPStatus.BAD_GATEWAY)
            else:
                self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
        else:
            # RouterOS access, device metadata and the successful audit are
            # committed. A disconnected HTTP recipient cannot undo that state:
            # the download may already have reached the client. Keep delivery
            # outside provisioning compensation and never retry its response.
            try:
                self._deliver_profile(profile, f"{username}-{device_name}.ovpn", delivery)
            except Exception as error:  # noqa: BLE001 - delivery cannot roll back committed VPN access
                self.close_connection = True
                try:
                    self.server.context.store.audit(
                        actor=session.username,
                        action="profile.delivery",
                        target=username,
                        status="unknown",
                        details={"delivery": delivery, "reason": type(error).__name__},
                    )
                except Exception:  # noqa: BLE001 - an unavailable audit must not enter RouterOS cleanup
                    print("profile delivery outcome unknown; delivery audit unavailable")

    def _user_provision_review_context(
        self, session: Session, data: dict[str, Any], *, source_id: str = "",
        validate_secrets: bool = True,
    ) -> tuple[dict[str, Any], str, dict[str, Any]]:
        credentials = self._credentials(session)
        enriched = dict(data)
        workflow = self._review_workflow(enriched)
        simple_workflow = workflow == "simple"
        source: dict[str, Any] | None = None
        if source_id:
            source = self._find_user(credentials, source_id)
            source_controls = self.server.context.store.user_controls(str(source["name"]))
            for key in (
                "policy", "max_sessions", "rate_limit_kbps", "dns_mode", "notifications",
                "quota_mb", "schedule",
            ):
                enriched.setdefault(key, source_controls.get(key))
            if not str(enriched.get("comment", "")).strip():
                source_comment = str(source.get("comment", "")).strip()
                enriched["comment"] = f"Copy of {source['name']} · {source_comment}"[:96]
        username = self._validate_username(str(enriched.get("username", "")))
        password = ""
        key_passphrase = ""
        if validate_secrets:
            password = self._validate_secret(str(enriched.get("password", "")), "VPN password")
            if not simple_workflow:
                key_passphrase = self._validate_secret(
                    str(enriched.get("key_passphrase") or password), "Private-key passphrase",
                )
        email_value = str(enriched.get("email") or "")
        email = (
            self._validate_email(email_value)
            if email_value.strip() or not simple_workflow else ""
        )
        device_value = str(enriched.get("device_name") or "")
        if simple_workflow and not device_value.strip():
            device_value = "Primary device"
        device_name = self._validate_device(device_value)
        delivery = str(enriched.get("delivery", "ovpn"))
        if delivery not in {"ovpn", "zip", "qr"}:
            raise ValueError("Choose a valid profile delivery method")
        comment = str(enriched.get("comment", "")).strip()[:96]
        enriched.update({
            "username": username, "password": password, "key_passphrase": key_passphrase,
            "email": email, "device_name": device_name, "delivery": delivery, "comment": comment,
            "workflow": workflow, "_review_workflow": workflow,
        })
        if validate_secrets:
            enriched["password"] = password
            enriched["key_passphrase"] = key_passphrase
        enriched["_review_source_name"] = str(source.get("name", "")) if source else ""
        controls = self._parse_controls(enriched)
        self.server.context.config.topology.require_profile_generation(
            policy=controls["policy"], dns_mode=controls["dns_mode"],
        )
        rationale = self._review_rationale(
            enriched, workflow, "Operator requested VPN access",
        )
        enriched["_review_rationale"] = rationale
        rate_profile_state = (
            self.server.context.router.rate_profile_snapshot(credentials, username=username)
            if int(controls["rate_limit_kbps"]) > 0
            else None
        )
        enriched["_review_rate_profile_state"] = rate_profile_state
        if any(
            str(item.get("name", "")).casefold() == username.casefold()
            for item in self.server.context.router.list_ovpn_users(credentials)
        ):
            raise ValueError("A VPN user with this username already exists")
        receipt = {
            "source_id": source_id,
            "source_name": str(source.get("name", "")) if source else "",
            "username": username,
            "workflow": workflow,
            "email": email,
            "device_name": device_name,
            "delivery": delivery,
            "comment": comment,
            "rationale": rationale,
            "controls": {**controls, "expires_at": None},
            "router_rate_profile": rate_profile_state,
            "expiry_intent": str(enriched.get("expiry", "")),
        }
        digest = hashlib.sha256(
            json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return enriched, digest, controls

    def _preview_user_provision(self, source_id: str = "") -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "users.manage"):
            return
        try:
            data = self._read_json()
            enriched, digest, controls = self._user_provision_review_context(
                session, data, source_id=source_id, validate_secrets=False,
            )
            token = self.server.review_receipts.issue(session.session_id, digest)
            self._json({
                "username": enriched["username"],
                "workflow": enriched["workflow"],
                "email": enriched["email"],
                "device": enriched["device_name"],
                "delivery": enriched["delivery"],
                "comment": enriched["comment"],
                "reason": enriched["_review_rationale"],
                "policy": controls["policy"],
                "dns_mode": controls["dns_mode"],
                "notifications": controls["notifications"],
                "max_sessions": controls["max_sessions"],
                "rate_limit_kbps": controls["rate_limit_kbps"],
                "quota_mb": controls["quota_mb"],
                "schedule": controls["schedule"],
                "source_id": source_id,
                "review_token": token,
                "secrets_included": False,
            })
        except RouterOSError:
            self._json({
                "error": "RouterOS could not verify that this username is available. Refresh and review the request again.",
                "review_available": False,
            }, status=HTTPStatus.BAD_GATEWAY)
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _provision_user_after_review(
        self, session: Session, data: dict[str, Any], *, source_id: str = "",
    ) -> None:
        try:
            username_resource = _username_lock_resource(str(data.get("username", "")))
            with self.server.review_receipts.resource_locks(
                [USER_PROVISIONING_GATE_RESOURCE, username_resource],
            ) as locks:
                review_lock = ReviewLockGroup(
                    locks[USER_PROVISIONING_GATE_RESOURCE], locks[username_resource],
                )
                self._provision_user_after_review_under_gate(
                    session, data, source_id=source_id, review_lock=review_lock,
                )
        except RedisReviewCoordinationError as error:
            self._json({
                "code": "review.coordination_unavailable",
                "error": str(error),
                "mutation_attempted": False,
            }, status=HTTPStatus.SERVICE_UNAVAILABLE)

    def _provision_user_after_review_under_gate(
        self,
        session: Session,
        data: dict[str, Any],
        *,
        source_id: str = "",
        review_lock: Any | None = None,
    ) -> None:
        try:
            enriched, digest, _ = self._user_provision_review_context(
                session, data, source_id=source_id, validate_secrets=True,
            )
        except RouterOSError:
            self._json({
                "error": "RouterOS could not verify the user or username state. Review the request again before applying.",
                "verification": "unknown",
            }, status=HTTPStatus.BAD_GATEWAY)
            return
        except ValueError as error:
            if str(error) == "A VPN user with this username already exists":
                self.server.review_receipts.consume(
                    str(data.get("review_token", "")), session.session_id, "stale",
                )
                self._json({
                    "code": "routeros.review_stale",
                    "error": "That username is no longer available. Review the request with a different username.",
                }, status=HTTPStatus.CONFLICT)
            else:
                self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        supplied = str(data.get("review_token", ""))
        self.server.review_receipts.assert_lock_owned(review_lock)
        if not self.server.review_receipts.consume(supplied, session.session_id, digest):
            self._json({
                "code": "routeros.review_stale",
                "error": "The account request, username availability, or access settings changed since review. Review it again before applying.",
            }, status=HTTPStatus.CONFLICT)
            return
        self._provision_user(
            session=session,
            data=enriched,
            audit_action="user.duplicate" if source_id else "user.create",
            source_name=enriched.get("_review_source_name"),
            review_lock=review_lock,
        )

    def _create_user(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "users.manage"):
            return
        try:
            data = self._read_json()
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        self._provision_user_after_review(session, data)

    def _duplicate_user(self, source_id: str) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "users.manage"):
            return
        try:
            data = self._read_json()
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        self._provision_user_after_review(session, data, source_id=source_id)

    def _profile_review_context(
        self, session: Session, credentials: RouterOSCredentials,
        user_id: str, data: dict[str, Any],
    ) -> tuple[dict[str, Any], str, str, str, dict[str, Any], list[dict[str, Any]], str, str, str]:
        workflow = self._review_workflow(data)
        reason = self._review_rationale(
            data, workflow, "Operator requested profile issuance",
        )
        device_value = str(data.get("device_name") or "")
        if workflow == "simple" and not device_value.strip():
            device_value = "Primary device"
        device_name = self._validate_device(device_value)
        delivery = str(data.get("delivery", "ovpn"))
        if delivery not in {"ovpn", "zip", "qr"}:
            raise ValueError("Choose a valid profile delivery method")
        user = self._find_user(credentials, user_id)
        legacy_certificate_name = str(data.get("legacy_certificate", "")).strip()
        certificates = self.server.context.router.list_ovpn_client_certificates(
            credentials, include_legacy=True,
        )
        if legacy_certificate_name:
            legacy = next(
                (item for item in certificates if str(item.get("name", "")) == legacy_certificate_name),
                None,
            )
            username = str(user["name"])
            common_name = str((legacy or {}).get("common_name", "")).casefold()
            current_ca = str(self.server.context.router.ovpn_ca or "").strip()
            authority = str((legacy or {}).get("certificate_authority", "")).strip()
            if not legacy or not current_ca or not authority or bool(legacy.get("revoked")):
                raise ValueError("Choose an active certificate with a verifiable issuer")
            managed = self.server.context.store.device_by_certificate(legacy_certificate_name)
            certificate_id = str(legacy.get("id", "")).strip()
            fingerprint = str(legacy.get("fingerprint", "")).strip()
            managed_matches_routeros = bool(managed) and (
                bool(certificate_id and fingerprint)
                and str(managed.get("certificate_id") or "").strip() == certificate_id
                and str(managed.get("fingerprint") or "").strip() == fingerprint
            )
            managed_by_user = managed_matches_routeros and str(managed.get("vpn_user", "")) == username
            is_current_ca = authority == current_ca
            if is_current_ca and not managed_by_user:
                raise ValueError("Same-CA renewal is available only for a dashboard-managed device owned by this VPN user")
            owned_by_user = common_name.startswith(f"{username.casefold()}-") or managed_by_user
            if not owned_by_user:
                raise ValueError("The existing certificate does not belong to this VPN user")
        controls = self.server.context.store.user_controls(str(user["name"]))
        policy = str(controls.get("policy", "full-tunnel"))
        dns_mode = str(controls.get("dns_mode", "router"))
        self.server.context.config.topology.require_profile_generation(policy=policy, dns_mode=dns_mode)
        inventory = sorted(
            ({
                "id": str(item.get("id", "")),
                "name": str(item.get("name", "")),
                "revoked": bool(item.get("revoked")),
                "authority": str(item.get("certificate_authority", "")),
            } for item in certificates),
            key=lambda item: (item["id"], item["name"]),
        )
        source_certificate = next(
            (item for item in certificates if str(item.get("name", "")) == legacy_certificate_name),
            None,
        ) if legacy_certificate_name else None
        receipt = {
            "user_id": str(user.get("id", "")),
            "username": str(user.get("name", "")),
            "workflow": workflow,
            "disabled": bool(user.get("disabled")),
            "device_name": device_name,
            "reason": reason,
            "delivery": delivery,
            "legacy_certificate": legacy_certificate_name,
            "source_certificate_identity": ({
                "id": str(source_certificate.get("id", "")),
                "fingerprint": str(source_certificate.get("fingerprint", "")),
                "authority": str(source_certificate.get("certificate_authority", "")),
                "revoked": bool(source_certificate.get("revoked")),
            } if source_certificate else None),
            "policy": policy,
            "dns_mode": dns_mode,
            "certificate_inventory": inventory,
        }
        intent_digest = hashlib.sha256(
            json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return (
            user, device_name, delivery, legacy_certificate_name, controls,
            certificates, intent_digest, workflow, reason,
        )

    def _confirm_profile_migration_step(self, legacy_certificate_name: str, step: str) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "profiles.manage"):
            return
        migration = self.server.context.store.profile_migrations().get(legacy_certificate_name)
        if migration is None:
            self._json({"error": "Profile migration was not found"}, status=HTTPStatus.NOT_FOUND)
            return
        if step == "tested" and migration.get("imported_at") is None:
            self._json(
                {"error": "Confirm the replacement import before recording its connection test"},
                status=HTTPStatus.CONFLICT,
            )
            return
        try:
            credentials = self._credentials(session)
            certificates = self.server.context.router.list_ovpn_client_certificates(
                credentials, include_legacy=True
            )
        except RouterOSError:
            self._json(
                {"error": "RouterOS certificate state is unavailable; no migration progress was recorded"},
                status=HTTPStatus.BAD_GATEWAY,
            )
            return
        by_name = {str(item.get("name", "")): item for item in certificates}
        old_certificate = by_name.get(legacy_certificate_name)
        replacement_name = str(migration.get("replacement_certificate_name", ""))
        replacement = by_name.get(replacement_name)
        current_ca = str(getattr(self.server.context.router, "ovpn_ca", ""))
        replacement_problem = _migration_replacement_problem(
            replacement,
            vpn_user=str(migration.get("vpn_user", "")),
            current_ca=current_ca,
            require_unexpired=step == "tested",
        )
        if (
            old_certificate is None
            or bool(old_certificate.get("revoked"))
            or replacement_problem
        ):
            self._json(
                {"error": "RouterOS no longer shows the source identity and a matching active replacement under the configured CA, or replacement validity could not be confirmed; no progress was recorded."},
                status=HTTPStatus.CONFLICT,
            )
            return
        active_session_observed = False
        active_session_ids: list[str] = []
        if step in {"imported", "tested"}:
            try:
                active_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
            except RouterOSError:
                self._json(
                    {"error": "RouterOS live-session state is unavailable; no migration progress was recorded"},
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return
            active_session_ids = [
                str(item.get(".id", item.get("id", "")))
                for item in active_sessions
                if str(item.get("name", "")) == str(migration.get("vpn_user", ""))
                and str(item.get(".id", item.get("id", "")))
            ]
            if step == "tested":
                active_session_observed = bool(active_session_ids)
                if not active_session_observed:
                    self._json(
                        {"error": "RouterOS does not currently show an identifiable active session for this VPN user; no migration test was recorded"},
                        status=HTTPStatus.CONFLICT,
                    )
                    return
        try:
            updated = self.server.context.store.record_profile_migration_step(
                legacy_certificate_name=legacy_certificate_name,
                step=step,
                actor=session.username,
                active_session_observed=active_session_observed,
                active_session_ids=active_session_ids,
            )
        except (KeyError, ValueError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.CONFLICT)
            return
        self.server.context.store.audit(
            actor=session.username,
            action=f"profile.migration.{step}",
            target=legacy_certificate_name,
            status="operator_attested",
            details={
                "replacement_certificate": replacement_name,
                "active_user_session_observed": active_session_observed,
                "certificate_attribution_verified": False,
            },
        )
        # RouterOS does not expose which client certificate was used by a
        # particular session. These steps remain explicitly operator-attested.
        self._json(
            {
                "status": "recorded",
                "step": step,
                "operator_attested": True,
                "active_user_session_observed": active_session_observed,
                "certificate_attribution_verified": False,
                "imported_at": updated.get("imported_at"),
                "tested_at": updated.get("tested_at"),
            }
        )

    def _preview_profile(self, user_id: str) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "profiles.manage"):
            return
        try:
            data = self._read_json()
            user, device_name, delivery, legacy_name, controls, certificates, intent_digest, workflow, reason = self._profile_review_context(
                session, self._credentials(session), user_id, data,
            )
            source_certificate = next(
                (item for item in certificates if str(item.get("name", "")) == legacy_name),
                None,
            ) if legacy_name else None
            replacement_type = (
                "renewal"
                if source_certificate and str(source_certificate.get("certificate_authority", ""))
                == str(self.server.context.router.ovpn_ca or "")
                else "migration" if source_certificate else ""
            )
            token = self.server.review_receipts.issue(
                session.session_id, intent_digest,
                resource_key=f"vpn-user:{user_id}",
            )
            self._json({
                "user": str(user["name"]),
                "workflow": workflow,
                "device": device_name,
                "reason": reason,
                "policy": str(controls.get("policy", "full-tunnel")),
                "dns_mode": str(controls.get("dns_mode", "router")),
                "delivery": delivery,
                "legacy_migration": bool(legacy_name),
                "replacement_type": replacement_type,
                "old_profile_remains_active": bool(legacy_name),
                "review_token": token,
            })
        except RouterOSError:
            self._json({
                "error": "RouterOS could not verify the user or certificate state. Refresh and review profile issuance again.",
                "review_available": False,
            }, status=HTTPStatus.BAD_GATEWAY)
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _create_profile(
        self,
        user_id: str,
        *,
        _data: dict[str, Any] | None = None,
        _lock_held: bool = False,
        _profile_lock: Any | None = None,
        _mutation_state: dict[str, bool] | None = None,
    ) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "profiles.manage"):
            return
        credentials = self._credentials(session)
        try:
            data = _data if _data is not None else self._read_json()
            resource_key = f"vpn-user:{user_id}"
            mutation_state = _mutation_state if _mutation_state is not None else {"attempted": False}
            if not _lock_held:
                with self.server.review_receipts.mutation_locks([resource_key]) as locks:
                    self._create_profile(
                        user_id,
                        _data=data,
                        _lock_held=True,
                        _profile_lock=locks[resource_key],
                        _mutation_state=mutation_state,
                    )
                return
            workflow = self._review_workflow(data)
            passphrase = ""
            if workflow != "simple":
                passphrase = self._validate_secret(
                    str(data.get("key_passphrase", "")), "Private-key passphrase"
                )
            user, device_name, delivery, legacy_certificate_name, controls, certificates, intent_digest, workflow, reason = (
                self._profile_review_context(session, credentials, user_id, data)
            )
            source_certificate = next(
                (item for item in certificates if str(item.get("name", "")) == legacy_certificate_name),
                None,
            ) if legacy_certificate_name else None
            replacement_type = (
                "renewal"
                if source_certificate and str(source_certificate.get("certificate_authority", ""))
                == str(self.server.context.router.ovpn_ca or "")
                else "migration" if source_certificate else ""
            )
            supplied_token = str(data.get("review_token", ""))
            self.server.review_receipts.assert_lock_owned(_profile_lock)
            if not self.server.review_receipts.consume(
                supplied_token, session.session_id, intent_digest,
                resource_key=resource_key,
            ):
                self.server.context.store.audit(
                    actor=session.username,
                    action="profile.create",
                    target=str(user["name"]),
                    status="failed",
                    details={"reason": "stale_or_missing_review", "rationale": reason},
                )
                self._json({
                    "code": "routeros.review_stale",
                    "error": "The user, device request, policy, or certificate inventory changed since review. Review profile issuance again.",
                }, status=HTTPStatus.CONFLICT)
                return
            if not self._checkpoint(session, "profile.create"):
                return

            def before_routeros_mutation() -> None:
                self.server.review_receipts.assert_lock_owned(_profile_lock)
                mutation_state["attempted"] = True

            profile_options: dict[str, Any] = {}
            if workflow == "simple":
                # The ephemeral key is not part of the review, response, audit,
                # or local metadata. It is only an internal provisioning input.
                passphrase = secrets.token_urlsafe(32)
                profile_options["profile_protection"] = "plain"
            profile = self.server.context.router.provision_profile(
                credentials,
                vpn_user=str(user["name"]),
                device_name=device_name,
                key_passphrase=passphrase,
                policy=str(controls.get("policy", "full-tunnel")),
                dns_mode=str(controls.get("dns_mode", "router")),
                before_mutation=before_routeros_mutation,
                **profile_options,
            )
            self.server.review_receipts.assert_lock_owned(_profile_lock)
            try:
                self.server.review_receipts.assert_lock_owned(_profile_lock)
                self._record_profile(
                    session=session,
                    vpn_user=str(user["name"]),
                    device_name=device_name,
                    profile=profile,
                    rationale=reason,
                )
                if legacy_certificate_name:
                    self.server.review_receipts.assert_lock_owned(_profile_lock)
                    self.server.context.store.record_profile_migration(
                        legacy_certificate_name=legacy_certificate_name,
                        vpn_user=str(user["name"]),
                        replacement_certificate_name=profile.certificate_name,
                    )
                    self.server.review_receipts.assert_lock_owned(_profile_lock)
                    self.server.context.store.audit(
                        actor=session.username,
                        action="profile.renew" if replacement_type == "renewal" else "profile.migrate",
                        target=legacy_certificate_name,
                        status="success",
                        details={
                            "replacement_certificate": profile.certificate_name,
                            "replacement_type": replacement_type,
                            "rationale": reason,
                        },
                    )
            except Exception as storage_error:  # noqa: BLE001 - reconcile router state after local commit failure
                router_verified = False
                local_reconciled = False
                try:
                    try:
                        self.server.review_receipts.assert_lock_owned(_profile_lock)
                        mutation_state["attempted"] = True
                        self.server.context.router.revoke_certificate(
                            credentials, certificate_id=profile.certificate_id,
                        )
                        self.server.review_receipts.assert_lock_owned(_profile_lock)
                    except RouterOSError:
                        # A lost RouterOS response is resolved only by the exact certificate read-back.
                        pass
                    certificates = self.server.context.router.list_ovpn_client_certificates(
                        credentials, include_legacy=True,
                    )
                    certificate = next(
                        (item for item in certificates if str(item.get("id", "")) == profile.certificate_id),
                        None,
                    )
                    router_verified = bool(certificate and certificate.get("revoked"))
                except RouterOSError:
                    router_verified = False
                try:
                    recorded_device = self.server.context.store.device_by_certificate(
                        profile.certificate_name,
                    )
                    if recorded_device:
                        if router_verified:
                            self.server.review_receipts.assert_lock_owned(_profile_lock)
                            self.server.context.store.mark_revoked(str(recorded_device["id"]))
                            updated_device = self.server.context.store.device_by_id(
                                str(recorded_device["id"]),
                            )
                            local_reconciled = bool(updated_device and updated_device.get("revoked_at"))
                    else:
                        local_reconciled = True
                except Exception:  # noqa: BLE001 - storage is the failed boundary
                    local_reconciled = False
                reconciliation = "verified" if router_verified and local_reconciled else "unknown"
                try:
                    self.server.context.store.audit(
                        actor=session.username,
                        action="profile.create.recovery",
                        target=str(user["name"]),
                        status=reconciliation,
                        details={
                            "rationale": reason,
                            "router_certificate_revoked": router_verified,
                            "local_metadata_reconciled": local_reconciled,
                            "storage_error": type(storage_error).__name__,
                        },
                    )
                except Exception:  # noqa: BLE001 - preserve the safe API response if storage remains unavailable
                    pass
                self._json(
                    {
                        "error": (
                            "Dashboard storage could not finalize this device. RouterOS confirms the new certificate was revoked; no profile was delivered. Retry after storage recovers."
                            if reconciliation == "verified" else
                            "Dashboard storage could not finalize this device, and recovery is not fully verified. No profile was delivered; check Device Profiles and the RouterOS certificate inventory before retrying."
                        ),
                        "recovery": reconciliation,
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return
            self.server.review_receipts.assert_lock_owned(_profile_lock)
            self._deliver_profile(profile, f"{user['name']}-{device_name}.ovpn", delivery)
        except RedisReviewCoordinationError:
            attempted = bool((_mutation_state or {}).get("attempted", False))
            self._json({
                "code": "review.coordination_unavailable",
                "error": (
                    "Review coordination was lost during profile issuance. No further RouterOS cleanup or profile delivery was attempted; inspect Device Profiles, RouterOS Certificates, and RouterOS Files before retrying."
                    if attempted else
                    "Review coordination is unavailable. No profile issuance was attempted."
                ),
                "mutation_attempted": attempted,
                "verified": False,
            }, status=HTTPStatus.SERVICE_UNAVAILABLE)
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
        except RouterOSError as error:
            self._json(routeros_error_payload(error), status=HTTPStatus.BAD_GATEWAY)

    def _revoke_active_user_sessions(
        self,
        credentials: RouterOSCredentials,
        username: str,
        reviewed_sessions: list[dict[str, str]],
        *,
        review_lock: Any | None = None,
        mutation_state: dict[str, Any] | None = None,
        update_outcome_ambiguous: bool = False,
    ) -> tuple[str, int]:
        """Revoke only reviewed RouterOS rows with the same unique session ID."""
        reviewed = {
            (str(item.get("id", "")), str(item.get("session_id", "")))
            for item in reviewed_sessions
            if item.get("id") and item.get("session_id")
        }
        apply_reviewed_row_ids = {active_id for active_id, _ in reviewed}
        identity_unknown: set[tuple[str, str]] = set()
        post_update_inventory_unknown = False

        # A connection can arrive after the apply-time snapshot but before
        # RouterOS commits the password update. Capture again after the update
        # so that session is also revoked. Old credentials cannot establish
        # another session once the password write has committed.
        try:
            post_update_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
        except RouterOSError:
            post_update_inventory_unknown = True
        else:
            for item in post_update_sessions:
                if str(item.get("name", "")) != username:
                    continue
                active_id = str(item.get("id", ""))
                unique_id = str(item.get("session_id", ""))
                if not active_id or not unique_id:
                    post_update_inventory_unknown = True
                    continue
                if (
                    active_id in apply_reviewed_row_ids
                    and (active_id, unique_id) not in reviewed
                ):
                    # RouterOS reused this row for a different connection
                    # after review. Never revoke a session that was not reviewed.
                    continue
                reviewed.add((active_id, unique_id))

        def summarize_sessions(sessions: list[dict[str, Any]]) -> tuple[str, int]:
            remaining_sessions = [
                item for item in sessions if str(item.get("name", "")) == username
            ]
            remaining_reviewed = {
                (str(item.get("id", "")), str(item.get("session_id", "")))
                for item in remaining_sessions
                if item.get("id") and item.get("session_id")
            }
            unresolved = set(identity_unknown)
            unreviewed_active = False
            unreviewed_identity_unknown = False
            for item in remaining_sessions:
                row_id = str(item.get("id", ""))
                unique_id = str(item.get("session_id", ""))
                if not row_id or not unique_id:
                    matching_reviewed = {pair for pair in reviewed if pair[0] == row_id} if row_id else set()
                    if matching_reviewed:
                        unresolved.update(matching_reviewed)
                    else:
                        unreviewed_identity_unknown = True
                    continue
                if (row_id, unique_id) not in reviewed and row_id not in apply_reviewed_row_ids:
                    unreviewed_active = True
            incomplete = bool(reviewed.intersection(remaining_reviewed)) or unreviewed_active
            unresolved -= remaining_reviewed
            disconnected = len(reviewed - remaining_reviewed - unresolved)
            status = (
                "incomplete" if incomplete
                else "unknown" if (
                    unresolved or unreviewed_identity_unknown or post_update_inventory_unknown
                    or update_outcome_ambiguous
                )
                else "verified"
            )
            return status, disconnected

        for active_session_id, reviewed_unique_id in sorted(reviewed):
            try:
                current_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
            except RouterOSError:
                return "unknown", 0
            current = next(
                (
                    item for item in current_sessions
                    if str(item.get("id", "")) == active_session_id
                    and str(item.get("name", "")) == username
                ),
                None,
            )
            if current is None:
                continue
            current_unique_id = str(current.get("session_id", ""))
            if not current_unique_id:
                identity_unknown.add((active_session_id, reviewed_unique_id))
                continue
            if current_unique_id != reviewed_unique_id:
                # RouterOS reused the row ID for a different connection.
                continue
            try:
                self.server.review_receipts.assert_lock_owned(review_lock)
                self.server.context.router.terminate_session(
                    credentials, session_id=active_session_id,
                )
            except RedisReviewCoordinationError:
                try:
                    remaining_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
                except RouterOSError:
                    status, disconnected = "unknown", 0
                else:
                    status, disconnected = summarize_sessions(remaining_sessions)
                if mutation_state is not None:
                    mutation_state["session_revocation"] = status
                    mutation_state["active_sessions_disconnected"] = disconnected
                raise
            except RouterOSError:
                # A concurrent disconnect is resolved by the read-back below.
                continue

        try:
            remaining_sessions = [
                item for item in self.server.context.router.list_active_ovpn_sessions(credentials)
                if str(item.get("name", "")) == username
            ]
        except RouterOSError:
            return "unknown", 0
        return summarize_sessions(remaining_sessions)

    @staticmethod
    def _session_revocation_summary(status: str, disconnected: int) -> str:
        return f"Reviewed VPN session revocation: {status}; {disconnected} session(s) disconnected."

    @staticmethod
    def _router_update_definitely_rejected(error: RouterOSError) -> bool:
        if error.failure_kind in {"credentials_rejected", "permission_denied"}:
            return True
        # A completed client-error response is a definitive rejection, apart
        # from timeout/early-data/client-close codes with ambiguous processing.
        return error.status is not None and 400 <= error.status < 500 and error.status not in {
            408, 425, 499,
        }

    def _update_user(self, user_id: str, *, preview: bool = False) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "users.manage"):
            return
        credentials = self._credentials(session)
        try:
            data = self._read_json()
        except (ValueError, RouterOSError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        # Serialize every reviewed edit for this account. A non-secret edit
        # changes the same RouterOS record as a password update and must not
        # race it or preserve a stale review receipt.
        resource_key = f"vpn-user:{user_id}"
        mutation_state: dict[str, Any] = {
            "attempted": False,
            "password_requested": False,
            "session_revocation": "not_started",
            "active_sessions_disconnected": 0,
        }
        try:
            with self.server.review_receipts.mutation_locks([resource_key]) as locks:
                update_lock = locks[resource_key]
                self._update_user_payload(
                    user_id, preview, session, credentials, data, update_lock, mutation_state,
                )
        except RedisReviewCoordinationError as error:
            payload: dict[str, Any] = {
                "error": str(error),
                "code": "review.coordination_unavailable",
                "mutation_attempted": mutation_state["attempted"],
            }
            if mutation_state["password_requested"]:
                payload["session_revocation"] = mutation_state["session_revocation"]
                payload["active_sessions_disconnected"] = mutation_state["active_sessions_disconnected"]
                if mutation_state["session_revocation"] != "not_started":
                    payload["error"] += " " + self._session_revocation_summary(
                        str(mutation_state["session_revocation"]),
                        int(mutation_state["active_sessions_disconnected"]),
                    )
            self._json(
                payload,
                status=HTTPStatus.SERVICE_UNAVAILABLE,
            )

    def _update_user_payload(
        self,
        user_id: str,
        preview: bool,
        session: Session,
        credentials: RouterOSCredentials,
        data: dict[str, Any],
        update_lock: Any | None = None,
        mutation_state: dict[str, bool] | None = None,
    ) -> None:
        try:
            # Authorization may change while this request waits for the
            # cross-instance account lock. Revalidate the broad user-management
            # capability after ownership is secured, before reading or mutating
            # the RouterOS account.
            if not self._require_capability(session, "users.manage"):
                return
            user = self._find_user(credentials, user_id)
            password_raw = str(data.get("password", ""))
            password = self._validate_secret(password_raw, "VPN password") if password_raw else None

            class _UserUpdateAuthorizationRevoked(Exception):
                """Stop profile reconciliation when the actor lost access."""

            def revalidate_user_update_authorization() -> bool:
                required_capabilities = (
                    ("users.manage", "session.manage") if password else ("users.manage",)
                )
                if not self._require_capabilities(session, required_capabilities):
                    return False
                if password and not self._require_recent_reauthentication(
                    session, action="changing this VPN user's password",
                ):
                    return False
                return True

            if password and not revalidate_user_update_authorization():
                return

            email = (
                self._validate_email(str(data.get("email", "")))
                if "email" in data
                else None
            )
            comment = str(data.get("comment", "")).strip()[:96]
            disabled = bool(data.get("disabled", False))
            controls = self._parse_controls(
                data, self.server.context.store.user_controls(str(user["name"]))
            )
            expiry_intent = str(data.get("expiry", ""))
            reviewed_controls = dict(controls)
            if expiry_intent in EXPIRY_SECONDS:
                # Relative expiries resolve to a fresh absolute timestamp each
                # request. Bind the reviewed choice, not the preview/apply second.
                reviewed_controls["expires_at"] = f"relative:{expiry_intent}"
            reason = str(data.get("reason", "")).strip()
            if not 12 <= len(reason) <= 240 or any(ord(character) < 32 for character in reason):
                raise ValueError("Provide a reason between 12 and 240 printable characters")
            intent = {
                "user_id": str(user_id), "username": str(user["name"]),
                "password_changed": bool(password_raw), "email": email,
                "password_commitment": self.server.review_receipts.secret_commitment(password_raw),
                "comment": comment, "disabled": disabled, "controls": reviewed_controls,
                "expiry_intent": expiry_intent,
                "reason": reason,
            }
            control_keys = tuple(controls)
            router_rate_profile = (
                self.server.context.router.rate_profile_snapshot(
                    credentials, username=str(user["name"]),
                )
                if int(controls["rate_limit_kbps"]) > 0
                else None
            )
            active_session_ids: list[dict[str, str]] = []
            if password:
                try:
                    active_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
                except RouterOSError as error:
                    self._json(routeros_error_payload(error), status=HTTPStatus.BAD_GATEWAY)
                    return
                active_session_ids = sorted(
                    (
                        {
                            "id": str(item.get("id", "")),
                            "session_id": str(item.get("session_id", "")),
                        }
                        for item in active_sessions
                        if str(item.get("name", "")) == str(user["name"])
                    ),
                    key=lambda item: (item["id"], item["session_id"]),
                )
                if any(not item["id"] or not item["session_id"] for item in active_session_ids):
                    self._json(
                        {"error": "RouterOS did not provide a safe unique session identifier; the password change was not applied."},
                        status=HTTPStatus.BAD_GATEWAY,
                    )
                    return
            state = {
                "router_comment": str(user.get("comment", "")),
                "router_disabled": str(user.get("disabled", "false")).lower() == "true",
                "router_profile": str(user.get("profile", "")),
                "email": self.server.context.store.user_emails().get(str(user["name"]), ""),
                "controls": {key: self.server.context.store.user_controls(str(user["name"])).get(key) for key in control_keys},
                "router_rate_profile": router_rate_profile,
                "active_session_ids": active_session_ids,
            }
            receipt_payload = json.dumps(
                {"intent": intent, "state": state}, sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")
            intent_digest = hashlib.sha256(receipt_payload).hexdigest()
            if preview:
                review_token = self.server.review_receipts.issue(
                    session.session_id,
                    intent_digest,
                    resource_key=f"vpn-user:{user_id}",
                )
                self._json({
                    "username": str(user["name"]), "reason": reason,
                    "changes": {
                        "password_changed": bool(password_raw), "email_changed": email is not None,
                        "email": email, "comment": comment, "disabled": disabled,
                        "active_sessions_to_disconnect": len(active_session_ids),
                        "controls": controls,
                    },
                    "review_token": review_token,
                })
                return
            supplied_review_token = str(data.get("review_token", ""))
            if not self.server.review_receipts.consume(
                supplied_review_token,
                session.session_id,
                intent_digest,
                resource_key=f"vpn-user:{user_id}",
            ):
                self.server.context.store.audit(
                    actor=session.username, action="user.update", target=str(user["name"]),
                    status="failed", details={"reason": "stale_or_missing_review"},
                )
                self._json({"error": "The reviewed edit or RouterOS state has changed. Preview the edit again."}, status=HTTPStatus.CONFLICT)
                return
            if not revalidate_user_update_authorization():
                return
            if not self._checkpoint(session, "user.update"):
                return

            # Reads and the RouterOS checkpoint above may take time. Recheck
            # immediately before entering the profile mutation path.
            if not revalidate_user_update_authorization():
                return

            def before_rate_profile_mutation() -> None:
                if update_lock is not None:
                    update_lock.assert_owned()
                if not revalidate_user_update_authorization():
                    raise _UserUpdateAuthorizationRevoked
                if mutation_state is not None:
                    mutation_state["attempted"] = True

            try:
                router_profile = self.server.context.router.ensure_rate_profile(
                    credentials,
                    username=str(user["name"]),
                    rate_limit_kbps=int(controls["rate_limit_kbps"]),
                    expected_state=state["router_rate_profile"],
                    before_mutation=before_rate_profile_mutation,
                )
            except _UserUpdateAuthorizationRevoked:
                return
            mutation_error: RouterOSError | None = None
            try:
                if update_lock is not None:
                    update_lock.assert_owned()
                if not revalidate_user_update_authorization():
                    return
                if mutation_state is not None:
                    mutation_state["attempted"] = True
                    mutation_state["password_requested"] = bool(password)
                self.server.context.router.update_user(
                    credentials,
                    user_id=user_id,
                    password=password,
                    comment=comment,
                    disabled=disabled,
                    profile=router_profile,
                )
            except RouterOSError as error:
                # RouterOS may commit the PATCH before its response is lost.
                mutation_error = error

            active_sessions_disconnected = 0
            session_revocation = "not_requested"
            mutation_rejected = bool(
                mutation_error and self._router_update_definitely_rejected(mutation_error)
            )
            if password and mutation_rejected:
                session_revocation = "not_attempted_rejected"
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.update",
                    target=str(user["name"]),
                    status="failed",
                    details={
                        "phase": "password_update",
                        "reason": "definitive_rejection",
                        "router_status": mutation_error.status if mutation_error else None,
                        "session_revocation": session_revocation,
                    },
                )
                self._json(
                    {
                        "code": "routeros.password_update_rejected",
                        "error": "RouterOS rejected the account update. No active VPN sessions were disconnected. Check the user's current settings before retrying.",
                        "verified": False,
                        "verification": "rejected",
                        "session_revocation": session_revocation,
                        "active_sessions_disconnected": 0,
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return
            elif password:
                # On an ambiguous write, password values cannot be read back;
                # revoke immediately to contain a possible committed change.
                if mutation_state is not None:
                    mutation_state["session_revocation"] = "in_progress"
                session_revocation, active_sessions_disconnected = self._revoke_active_user_sessions(
                    credentials,
                    str(user["name"]),
                    active_session_ids,
                    review_lock=update_lock,
                    mutation_state=mutation_state,
                    update_outcome_ambiguous=mutation_error is not None,
                )
                if mutation_state is not None:
                    mutation_state["session_revocation"] = session_revocation
                    mutation_state["active_sessions_disconnected"] = active_sessions_disconnected

            self.server.review_receipts.assert_lock_owned(update_lock)
            try:
                verified_user = self._find_user(credentials, user_id)
            except (ValueError, RouterOSError) as error:
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.update",
                    target=str(user["name"]),
                    status="unknown",
                    details={
                        "phase": "routeros_readback",
                        "reason": type(error).__name__,
                        "mutation_response_lost": mutation_error is not None,
                        "password_requested": bool(password),
                        "session_revocation": session_revocation,
                        "active_sessions_disconnected": active_sessions_disconnected,
                    },
                )
                payload = {
                    "code": "routeros.mutation_verification_unavailable",
                    "error": "The account update may have reached RouterOS, but its state could not be verified. Local settings were not changed; check VPN Users before retrying.",
                    "verified": False,
                    "verification": "unknown",
                }
                if password:
                    payload["session_revocation"] = session_revocation
                    payload["active_sessions_disconnected"] = active_sessions_disconnected
                    payload["error"] += " " + self._session_revocation_summary(
                        session_revocation, active_sessions_disconnected,
                    )
                self._json(payload, status=HTTPStatus.BAD_GATEWAY)
                return

            expected_state = {
                "comment": comment,
                "disabled": disabled,
                "profile": router_profile,
            }
            actual_state = {
                "comment": str(verified_user.get("comment", "")),
                "disabled": bool(verified_user.get("disabled")),
                "profile": str(verified_user.get("profile", "")),
            }
            if actual_state != expected_state:
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.update",
                    target=str(user["name"]),
                    status="failed",
                    details={
                        "phase": "routeros_readback",
                        "reason": "state_mismatch",
                        "mutation_response_lost": mutation_error is not None,
                        "session_revocation": session_revocation,
                        "active_sessions_disconnected": active_sessions_disconnected,
                    },
                )
                payload = {
                    "code": "routeros.mutation_verification_failed",
                    "error": "RouterOS did not confirm the requested account settings. Dashboard settings were not changed; inspect VPN Users before retrying.",
                    "verified": False,
                    "verification": "mismatch",
                }
                if password:
                    payload["session_revocation"] = session_revocation
                    payload["active_sessions_disconnected"] = active_sessions_disconnected
                    payload["error"] += " " + self._session_revocation_summary(
                        session_revocation, active_sessions_disconnected,
                    )
                self._json(payload, status=HTTPStatus.CONFLICT)
                return

            if mutation_error is not None and password:
                # RouterOS does not expose the stored password for read-back.
                # Matching the other fields cannot establish whether this
                # secret change committed after a lost response.
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.update",
                    target=str(user["name"]),
                    status="unknown",
                    details={
                        "phase": "password_update",
                        "verification": "unavailable",
                        "mutation_response_lost": True,
                        "session_revocation": session_revocation,
                        "active_sessions_disconnected": active_sessions_disconnected,
                    },
                )
                self._json(
                    {
                        "code": "routeros.secret_update_verification_unavailable",
                        "error": "RouterOS accepted the other account settings, but the password change could not be verified after a lost response. Check the account before retrying; local settings were not changed. " + self._session_revocation_summary(
                            session_revocation, active_sessions_disconnected,
                        ),
                        "verified": False,
                        "verification": "unknown",
                        "session_revocation": session_revocation,
                        "active_sessions_disconnected": active_sessions_disconnected,
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return

            if update_lock is not None:
                update_lock.assert_owned()
            try:
                self.server.context.store.set_enforcement_state(str(user["name"]), "")
                if email is not None:
                    self.server.context.store.set_user_email(str(user["name"]), email)
                self.server.context.store.set_user_controls(str(user["name"]), **controls)
                # A direct per-user edit is intentional. Keep the template link so
                # the UI can show exactly which settings now override the group.
                assignment = self.server.context.store.user_template_assignments().get(str(user["name"]))
                if assignment:
                    template = self.server.context.store.policy_template(str(assignment["template_id"]))
                    if template:
                        template_controls = dict(template.get("controls") or {})
                        override_keys = [
                            key for key in controls
                            if controls.get(key) != template_controls.get(key)
                        ]
                        self.server.context.store.assign_policy_template(
                            str(user["name"]), str(template["id"]), overrides=override_keys,
                        )
            except Exception as storage_error:  # noqa: BLE001 - RouterOS changes cannot be rolled back safely
                try:
                    self.server.context.store.audit(
                        actor=session.username,
                        action="user.update",
                        target=str(user["name"]),
                        status="partial",
                        details={
                            "phase": "local_metadata",
                            "reason": type(storage_error).__name__,
                            "password_changed": bool(password),
                            "session_revocation": session_revocation,
                            "active_sessions_disconnected": active_sessions_disconnected,
                        },
                    )
                except Exception:  # noqa: BLE001 - preserve the safe response if the database is unavailable
                    pass
                response_payload = {
                    "ok": False,
                    "verified": not bool(password),
                    "verification": "partial",
                    "error": "RouterOS confirmed the account settings, but dashboard metadata could not be fully saved. Check VPN Users and retry the dashboard update.",
                }
                if password:
                    response_payload["session_revocation"] = session_revocation
                    response_payload["active_sessions_disconnected"] = active_sessions_disconnected
                    response_payload["error"] += " " + self._session_revocation_summary(
                        session_revocation, active_sessions_disconnected,
                    )
                self._json(response_payload, status=HTTPStatus.BAD_GATEWAY)
                return
            verification = "partial" if password else "verified"
            self.server.context.store.audit(
                actor=session.username,
                action="user.update",
                target=str(user["name"]),
                status="partial" if password else "success",
                details={
                    "password_changed": bool(password), "email_changed": email is not None,
                    "disabled": disabled, "policy": controls["policy"],
                    "expires_at": controls["expires_at"],
                    "max_sessions": controls["max_sessions"],
                    "quota_mb": controls["quota_mb"], "schedule": controls["schedule"],
                    "verification": verification,
                    "password_verification": "not_readable" if password else "not_requested",
                    "mutation_response_lost": mutation_error is not None,
                    "session_revocation": session_revocation,
                    "active_sessions_disconnected": active_sessions_disconnected,
                },
            )
            response_payload = {
                "ok": True,
                "verified": not bool(password),
                "verification": verification,
                "password_verified": False if password else None,
                "reconciled": mutation_error is not None,
            }
            if password:
                response_payload["session_revocation"] = session_revocation
                response_payload["active_sessions_disconnected"] = active_sessions_disconnected
                if session_revocation != "verified":
                    response_payload.update({
                        "ok": False,
                        "error": "The VPN password change was attempted, but RouterOS could not confirm that all active tunnels were disconnected. Review Connections and terminate any remaining sessions. " + self._session_revocation_summary(
                            session_revocation, active_sessions_disconnected,
                        ),
                    })
                    self._json(response_payload, status=HTTPStatus.BAD_GATEWAY)
                    return
            self._json(response_payload)
        except (ValueError, RouterOSError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    @staticmethod
    def _template_identity(data: dict[str, Any]) -> tuple[str, str, str]:
        name = re.sub(r"\s+", " ", str(data.get("name", "")).strip())
        description = str(data.get("description", "")).strip()
        group_name = re.sub(r"\s+", " ", str(data.get("group_name", "")).strip())
        if not 2 <= len(name) <= 48:
            raise ValueError("Template name must be between 2 and 48 characters")
        if not 1 <= len(description) <= 180:
            raise ValueError("Give the template a short description")
        if not 2 <= len(group_name) <= 48:
            raise ValueError("Group name must be between 2 and 48 characters")
        return name, description, group_name

    def _create_policy_template(self) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "policies.manage"):
            return
        try:
            data = self._read_json()
            name, description, group_name = self._template_identity(data)
            controls = self._parse_controls(data)
            template = self.server.context.store.save_policy_template(
                template_id=f"custom-{secrets.token_hex(8)}", name=name, description=description,
                group_name=group_name, controls=controls,
            )
            self.server.context.store.audit(
                actor=session.username, action="policy_template.create", target=template["id"],
                status="success", details={"name": name, "group": group_name},
            )
            self._json({"template": template}, status=HTTPStatus.CREATED)
        except (ValueError, RouterOSError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _update_policy_template(self, template_id: str) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "policies.manage"):
            return
        try:
            data = self._read_json()
            existing = self.server.context.store.policy_template(template_id)
            if not existing:
                raise ValueError("Policy template was not found")
            name, description, group_name = self._template_identity(data)
            controls = self._parse_controls(data, dict(existing.get("controls") or {}))
            template = self.server.context.store.save_policy_template(
                template_id=template_id, name=name, description=description,
                group_name=group_name, controls=controls,
            )
            self.server.context.store.audit(
                actor=session.username, action="policy_template.update", target=template_id,
                status="success", details={"name": name, "group": group_name},
            )
            self._json({"template": template})
        except (ValueError, RouterOSError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _policy_template_action(
        self,
        template_id: str,
        action: str,
        *,
        _data: dict[str, Any] | None = None,
        _locks_held: bool = False,
        _held_locks: dict[str, Any] | None = None,
        _mutation_state: dict[str, Any] | None = None,
    ) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "policies.manage"):
            return
        try:
            data = _data if _data is not None else self._read_json()
            requested_ids = data.get("user_ids")
            if not isinstance(requested_ids, list) or not requested_ids or len(requested_ids) > 100:
                raise ValueError("Select between 1 and 100 VPN users before continuing")
            requested = {str(value) for value in requested_ids if str(value)}
            if len(requested) != len(requested_ids):
                raise ValueError("Each selected VPN user must be unique")
            resource_keys = [f"vpn-user:{user_id}" for user_id in requested]
            if action == "apply" and not _locks_held:
                mutation_state = {"attempted": False}
                with self.server.review_receipts.mutation_locks(resource_keys) as held_locks:
                    self._policy_template_action(
                        template_id,
                        action,
                        _data=data,
                        _locks_held=True,
                        _held_locks=held_locks,
                        _mutation_state=mutation_state,
                    )
                return
            rationale = str(data.get("reason", "")).strip()
            if not 12 <= len(rationale) <= 240 or any(ord(character) < 32 for character in rationale):
                raise ValueError("Provide a reason between 12 and 240 printable characters")
            template = self.server.context.store.policy_template(template_id)
            if not template:
                raise ValueError("Policy template was not found")
            controls = dict(template.get("controls") or {})
            # Re-use the exact same validation as the normal user editor.
            controls = self._parse_controls(controls)
            credentials = self._credentials(session)
            users = {str(item.get("id", "")): item for item in self.server.context.router.list_ovpn_users(credentials)}
            missing = requested.difference(users)
            if missing:
                raise ValueError("One or more selected VPN users no longer exist; refresh and try again")
            preview = []
            review_basis = []
            control_keys = ("policy", "expires_at", "max_sessions", "rate_limit_kbps", "dns_mode", "notifications", "quota_mb", "schedule")
            for user_id in sorted(requested):
                user = users[user_id]
                current = self.server.context.store.user_controls(str(user["name"]))
                changes = [key for key in control_keys if current.get(key) != controls.get(key)]
                preview.append({"id": user_id, "username": str(user["name"]), "changes": changes})
                review_basis.append({
                    "id": user_id,
                    "username": str(user["name"]),
                    "router_profile": str(user.get("profile", "")),
                    "router_rate_profile": (
                        self.server.context.router.rate_profile_snapshot(
                            credentials, username=str(user["name"]),
                        )
                        if int(controls["rate_limit_kbps"]) > 0
                        else None
                    ),
                    "current": {key: current.get(key) for key in control_keys},
                })
            receipt_payload = json.dumps(
                {
                    "template_id": template_id,
                    "template": template,
                    "users": review_basis,
                    "rationale": rationale,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            intent_digest = hashlib.sha256(receipt_payload).hexdigest()
            if action == "preview":
                review_token = self.server.review_receipts.issue(session.session_id, intent_digest)
                self._json({
                    "template": template,
                    "users": preview,
                    "changed_users": sum(bool(item["changes"]) for item in preview),
                    "reason": rationale,
                    "review_token": review_token,
                })
                return
            supplied_review_token = str(data.get("review_token", ""))
            if not self.server.review_receipts.consume(
                supplied_review_token, session.session_id, intent_digest,
            ):
                self.server.context.store.audit(
                    actor=session.username,
                    action="policy_template.apply",
                    target=template_id,
                    status="failed",
                    details={"reason": "stale_or_missing_review", "rationale": rationale},
                )
                self._json(
                    {"error": "The reviewed template or user state has changed. Preview the selected users again before applying."},
                    status=HTTPStatus.CONFLICT,
                )
                return
            if not self._checkpoint(session, "policy-template-apply"):
                return
            for resource_key in resource_keys:
                self.server.review_receipts.invalidate(resource_key)
            applied: list[str] = []
            outcomes: list[dict[str, str]] = []
            if _mutation_state is not None:
                _mutation_state["outcomes"] = outcomes
            reviewed_profiles = {str(item["id"]): item["router_rate_profile"] for item in review_basis}
            for item in preview:
                if _mutation_state is not None:
                    _mutation_state["current_username"] = str(item["username"])
                    _mutation_state["current_mutation_started"] = False
                resource_lock = (_held_locks or {}).get(f"vpn-user:{item['id']}")
                self.server.review_receipts.assert_lock_owned(resource_lock)
                if not item["changes"]:
                    if _mutation_state is not None:
                        _mutation_state["attempted"] = True
                    self.server.context.store.assign_policy_template(item["username"], template_id)
                    outcomes.append({"username": item["username"], "status": "unchanged"})
                    continue
                try:
                    self.server.review_receipts.assert_lock_owned(resource_lock)
                    if _mutation_state is not None:
                        _mutation_state["attempted"] = True
                        _mutation_state["current_mutation_started"] = True
                    router_profile = self.server.context.router.ensure_rate_profile(
                        credentials,
                        username=item["username"],
                        rate_limit_kbps=int(controls["rate_limit_kbps"]),
                        expected_state=reviewed_profiles.get(str(item["id"])),
                        before_mutation=lambda: self.server.review_receipts.assert_lock_owned(resource_lock),
                    )
                except (RouterOSError, ValueError) as error:
                    outcomes.append({"username": item["username"], "status": "failed", "reason": type(error).__name__})
                    continue
                mutation_error: RouterOSError | None = None
                try:
                    self.server.review_receipts.assert_lock_owned(resource_lock)
                    if _mutation_state is not None:
                        _mutation_state["attempted"] = True
                    self.server.context.router.update_user(
                        credentials, user_id=item["id"], profile=router_profile,
                    )
                except RouterOSError as error:
                    # A transport error may happen after RouterOS committed the
                    # PATCH. Read back before deciding whether retry is safe.
                    mutation_error = error
                try:
                    current_users = self.server.context.router.list_ovpn_users(credentials)
                except RouterOSError:
                    outcomes.append({"username": item["username"], "status": "unknown"})
                    continue
                current_user = next(
                    (user for user in current_users if str(user.get("id", "")) == str(item["id"])),
                    None,
                )
                if current_user is None or str(current_user.get("profile", "")) != router_profile:
                    outcomes.append({
                        "username": item["username"],
                        "status": "failed",
                        "reason": "readback_mismatch" if mutation_error is None else type(mutation_error).__name__,
                    })
                    continue
                self.server.review_receipts.assert_lock_owned(resource_lock)
                self.server.context.store.set_enforcement_state(item["username"], "")
                self.server.context.store.set_user_controls(item["username"], **controls)
                self.server.context.store.assign_policy_template(item["username"], template_id)
                applied.append(item["username"])
                outcomes.append({"username": item["username"], "status": "verified"})
            failed = sum(item["status"] == "failed" for item in outcomes)
            unknown = sum(item["status"] == "unknown" for item in outcomes)
            overall = "partial" if failed or unknown else "verified"
            self.server.context.store.audit(
                actor=session.username, action="policy_template.apply", target=template_id,
                status=overall,
                details={
                    "group": template["group_name"], "verified": len(applied),
                    "failed": failed, "unknown": unknown, "selected": len(preview),
                    "rationale": rationale,
                },
            )
            self._json({
                "ok": not (failed or unknown), "status": overall,
                "template": template, "applied": applied,
                "selected": len(preview), "outcomes": outcomes,
            })
        except RedisReviewCoordinationError as error:
            attempted = bool((_mutation_state or {}).get("attempted", False))
            outcomes = list((_mutation_state or {}).get("outcomes", []))
            current_username = str((_mutation_state or {}).get("current_username", ""))
            if (
                (_mutation_state or {}).get("current_mutation_started")
                and current_username
                and not any(item.get("username") == current_username for item in outcomes)
            ):
                outcomes.append({"username": current_username, "status": "unknown", "reason": "coordination_lost"})
            self._json({
                "code": "review.coordination_unavailable",
                "error": (
                    "Review coordination was lost during the template apply. Check VPN Users before retrying."
                    if attempted else str(error)
                ),
                "mutation_attempted": attempted,
                "outcomes": outcomes,
            }, status=HTTPStatus.SERVICE_UNAVAILABLE)
        except (ValueError, RouterOSError) as error:
            self.server.context.store.audit(
                actor=session.username, action=f"policy_template.{action}", target=template_id,
                status="failed", details={
                    "reason": type(error).__name__,
                    **({"rationale": str(data.get("reason", "")).strip()} if data.get("reason") else {}),
                },
            )
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _bulk_user_action(
        self,
        *,
        preview: bool,
        _data: dict[str, Any] | None = None,
        _locks_held: bool = False,
        _held_locks: dict[str, Any] | None = None,
        _mutation_state: dict[str, Any] | None = None,
    ) -> None:
        """Preview or apply an idempotent bulk user operation.

        The endpoint deliberately operates on the selected RouterOS user IDs
        received from the current page, never on an arbitrary filter sent by
        the browser. A fresh RouterOS read validates every ID before preview
        or apply, which keeps retries safe when another administrator changes
        the user list at the same time.
        """
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session):
            return
        try:
            data = _data if _data is not None else self._read_json()
            action = str(data.get("action", "")).strip().lower()
            if action not in BULK_ACTIONS:
                raise ValueError("Bulk action must be suspend, revoke, or tag")
            capability = "device.manage" if action == "revoke" else "users.manage"
            if not self._require_capability(session, capability, action=f"bulk.{action}"):
                return
            requested_ids = data.get("user_ids")
            if not isinstance(requested_ids, list) or not requested_ids or len(requested_ids) > 100:
                raise ValueError("Select between 1 and 100 VPN users before continuing")
            requested = [str(value).strip() for value in requested_ids]
            if any(not value for value in requested) or len(set(requested)) != len(requested):
                raise ValueError("Each selected VPN user must be unique")
            resource_keys = [f"vpn-user:{user_id}" for user_id in requested]
            if not preview and action in {"suspend", "revoke"} and not _locks_held:
                mutation_state: dict[str, Any] = {
                    "attempted": False, "outcomes": [],
                    "current_username": "", "current_mutation_started": False,
                }
                with self.server.review_receipts.mutation_locks(resource_keys) as held_locks:
                    self._bulk_user_action(
                        preview=False,
                        _data=data,
                        _locks_held=True,
                        _held_locks=held_locks,
                        _mutation_state=mutation_state,
                    )
                return
            tag = str(data.get("tag", "")).strip()
            reason = str(data.get("reason", "")).strip()
            if action in {"suspend", "revoke"} and (
                not 12 <= len(reason) <= 240 or any(ord(character) < 32 for character in reason)
            ):
                raise ValueError("Provide a reason between 12 and 240 printable characters")
            if action == "tag":
                if not BULK_TAG_PATTERN.fullmatch(tag):
                    raise ValueError("Tags must be 1–32 characters and use letters, numbers, spaces, dots, dashes, or underscores")
                tag = " ".join(tag.split())
            credentials = self._credentials(session)
            users = {
                str(item.get("id", "")): item
                for item in self.server.context.router.list_ovpn_users(credentials)
            }
            missing = [user_id for user_id in requested if user_id not in users]
            if missing:
                raise ValueError("One or more selected VPN users no longer exist; refresh and try again")
            active_sessions = []
            if action == "suspend":
                active_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
            preview_rows: list[dict[str, Any]] = []
            review_basis: list[dict[str, Any]] = []
            for user_id in requested:
                user = users[user_id]
                username = str(user.get("name", ""))
                router_state = {
                    "id": user_id, "username": username,
                    "disabled": str(user.get("disabled", "no")).strip().lower() in {"yes", "true", "1"},
                    "profile": str(user.get("profile", "")),
                }
                if action == "suspend":
                    already = str(user.get("disabled", "no")).strip().lower() in {"yes", "true", "1"}
                    session_ids = sorted(
                        str(item.get("id", "")) for item in active_sessions
                        if str(item.get("name", "")) == username
                    )
                    active_count = len(session_ids)
                    preview_rows.append({
                        "id": user_id, "username": username,
                        "state": "already_suspended" if already else "will_suspend",
                        "active_sessions": active_count,
                    })
                    review_basis.append({**router_state, "active_session_ids": session_ids})
                elif action == "revoke":
                    devices = self.server.context.store.devices_for_user(username)
                    revocable = [item for item in devices if not item.get("revoked_at") and item.get("certificate_id")]
                    preview_rows.append({
                        "id": user_id, "username": username,
                        "state": "will_revoke" if revocable else "no_active_profiles",
                        "profiles": len(revocable),
                    })
                    review_basis.append({
                        **router_state,
                        "certificates": sorted(str(item.get("certificate_id", "")) for item in revocable),
                    })
                else:
                    tags = self.server.context.store.user_tags(username)
                    preview_rows.append({
                        "id": user_id, "username": username,
                        "state": "already_tagged" if tag in tags else "will_tag",
                        "tags": tags,
                    })
                    review_basis.append({**router_state, "tags": tags})
            confirmation = f"APPLY {action.upper()} TO {len(requested)} USERS"
            intent_digest = hashlib.sha256(json.dumps(
                {
                    "action": action, "tag": tag, "requested_ids": requested,
                    "confirmation": confirmation, "reason": reason, "users": review_basis,
                },
                sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
            if preview:
                self._json({
                    "action": action, "tag": tag, "users": preview_rows,
                    "selected": len(requested), "confirmation": confirmation,
                    "reason": reason,
                    "review_token": self.server.review_receipts.issue(session.session_id, intent_digest),
                })
                return
            if not self._require_target_confirmation(data, confirmation):
                return
            if not self.server.review_receipts.consume(
                str(data.get("review_token", "")), session.session_id, intent_digest,
            ):
                self.server.context.store.audit(
                    actor=session.username, action="bulk.apply", target="selected-users",
                    status="failed", details={"reason": "stale_or_missing_review", "rationale": reason},
                )
                self._json({
                    "code": "routeros.review_stale",
                    "error": "The selected users or their live state changed since review. Preview the operation again before applying.",
                }, status=HTTPStatus.CONFLICT)
                return
            if action in {"suspend", "revoke"} and not self._checkpoint(session, f"bulk-{action}"):
                return
            if action in {"suspend", "revoke"}:
                for resource_key in resource_keys:
                    self.server.review_receipts.invalidate(resource_key)
            outcomes: list[dict[str, Any]] = []
            if _mutation_state is not None:
                _mutation_state["outcomes"] = outcomes
            for row in preview_rows:
                user_id = str(row["id"])
                username = str(row["username"])
                if _mutation_state is not None:
                    _mutation_state["current_username"] = username
                    _mutation_state["current_mutation_started"] = False
                try:
                    resource_lock = (_held_locks or {}).get(f"vpn-user:{user_id}")
                    if action in {"suspend", "revoke"}:
                        self.server.review_receipts.assert_lock_owned(resource_lock)
                    if action == "suspend":
                        if row["state"] == "already_suspended":
                            outcomes.append({"username": username, "status": "skipped", "reason": "already_suspended"})
                            continue
                        mutation_error: RouterOSError | None = None
                        try:
                            self.server.review_receipts.assert_lock_owned(resource_lock)
                            if _mutation_state is not None:
                                _mutation_state["attempted"] = True
                                _mutation_state["current_mutation_started"] = True
                            self.server.context.router.update_user(credentials, user_id=user_id, disabled=True)
                        except RouterOSError as error:
                            mutation_error = error
                        try:
                            current_users = self.server.context.router.list_ovpn_users(credentials)
                        except RouterOSError as error:
                            outcomes.append({
                                "username": username,
                                "status": "unknown",
                                "reason": type(error).__name__,
                                "verification": "unavailable",
                            })
                            continue
                        current_user = next(
                            (item for item in current_users if str(item.get("id", "")) == user_id),
                            None,
                        )
                        if current_user is None or not bool(current_user.get("disabled")):
                            outcomes.append({
                                "username": username,
                                "status": "failed",
                                "reason": "readback_mismatch" if mutation_error is None else type(mutation_error).__name__,
                                "verification": "mismatch",
                            })
                            continue

                        disconnected = 0
                        remaining: int | None = None
                        try:
                            for active in active_sessions:
                                if str(active.get("name", "")) != username:
                                    continue
                                try:
                                    self.server.review_receipts.assert_lock_owned(resource_lock)
                                    if _mutation_state is not None:
                                        _mutation_state["attempted"] = True
                                    self.server.context.router.terminate_session(credentials, session_id=str(active["id"]))
                                    disconnected += 1
                                except RouterOSError:
                                    pass
                            refreshed = self.server.context.router.list_active_ovpn_sessions(credentials)
                            self.server.review_receipts.assert_lock_owned(resource_lock)
                            self.server.context.store.observe_sessions(refreshed)
                            remaining = sum(1 for item in refreshed if str(item.get("name", "")) == username)
                        except RouterOSError:
                            pass
                        self.server.review_receipts.assert_lock_owned(resource_lock)
                        self.server.context.store.set_enforcement_state(username, "")
                        outcomes.append({
                            "username": username,
                            "status": "partial" if remaining is None or remaining else "verified",
                            "verification": "verified",
                            "reconciled": mutation_error is not None,
                            "disconnected": disconnected,
                            "remaining_sessions": remaining,
                        })
                    elif action == "revoke":
                        devices = self.server.context.store.devices_for_user(username)
                        revocable = [item for item in devices if not item.get("revoked_at") and item.get("certificate_id")]
                        if not revocable:
                            outcomes.append({"username": username, "status": "skipped", "reason": "no_active_profiles"})
                            continue
                        failed = 0
                        unknown = 0
                        revoked = 0
                        reconciled = False
                        for device in revocable:
                            certificate_id = str(device["certificate_id"])
                            mutation_error: RouterOSError | None = None
                            try:
                                self.server.review_receipts.assert_lock_owned(resource_lock)
                                if _mutation_state is not None:
                                    _mutation_state["attempted"] = True
                                    _mutation_state["current_mutation_started"] = True
                                self.server.context.router.revoke_certificate(credentials, certificate_id=certificate_id)
                            except RouterOSError as error:
                                mutation_error = error
                            reconciled = reconciled or mutation_error is not None
                            try:
                                certificates = self.server.context.router.list_ovpn_client_certificates(
                                    credentials, include_legacy=True,
                                )
                            except RouterOSError as error:
                                unknown += 1
                                outcomes.append({
                                    "username": username,
                                    "status": "unknown",
                                    "reason": type(error).__name__,
                                    "verification": "unavailable",
                                    "revoked": revoked,
                                    "failed": failed,
                                    "unknown": unknown,
                                })
                                break
                            certificate = next(
                                (item for item in certificates if str(item.get("id", "")) == certificate_id),
                                None,
                            )
                            if certificate is not None and bool(certificate.get("revoked")):
                                self.server.review_receipts.assert_lock_owned(resource_lock)
                                self.server.context.store.mark_revoked(str(device["id"]))
                                revoked += 1
                            else:
                                failed += 1
                        else:
                            outcomes.append({
                                "username": username,
                                "status": "partial" if failed else "verified",
                                "verification": "verified" if not failed else "mismatch",
                                "revoked": revoked,
                                "failed": failed,
                                "unknown": unknown,
                                "reconciled": reconciled,
                            })
                    else:
                        changed = self.server.context.store.add_user_tag(username, tag)
                        outcomes.append({"username": username, "status": "applied" if changed else "skipped", "reason": "already_tagged" if not changed else "tagged", "tag": tag})
                except (RouterOSError, ValueError) as error:
                    outcomes.append({"username": username, "status": "failed", "reason": type(error).__name__})
                finally:
                    if _mutation_state is not None:
                        _mutation_state["outcomes"] = outcomes
            failed = sum(1 for item in outcomes if item["status"] in {"failed", "partial", "unknown"})
            applied = sum(1 for item in outcomes if item["status"] in {"applied", "verified"})
            unknown = sum(1 for item in outcomes if item["status"] == "unknown")
            status = "partial" if failed else "success"
            self.server.context.store.audit(
                actor=session.username,
                action=f"bulk.{action}",
                target="selected-users",
                status=status,
                details={"selected": len(requested), "applied": applied, "failed": failed, "unknown": unknown, "tagged": tag if action == "tag" else "", **({"rationale": reason} if reason else {})},
            )
            self._json({"ok": True, "action": action, "status": status, "selected": len(requested), "outcomes": outcomes})
        except RedisReviewCoordinationError as error:
            attempted = bool((_mutation_state or {}).get("attempted", False))
            outcomes = list((_mutation_state or {}).get("outcomes", []))
            current_username = str((_mutation_state or {}).get("current_username", ""))
            if (
                (_mutation_state or {}).get("current_mutation_started")
                and current_username
                and not any(item.get("username") == current_username for item in outcomes)
            ):
                outcomes.append({"username": current_username, "status": "unknown", "reason": "coordination_lost"})
            self._json({
                "code": "review.coordination_unavailable",
                "error": (
                    "Review coordination was lost during the bulk operation. Check VPN Users and Device Profiles before retrying."
                    if attempted else str(error)
                ),
                "mutation_attempted": attempted,
                "outcomes": outcomes,
                "selected": len(requested_ids) if isinstance(requested_ids, list) else 0,
                "applied": sum(item.get("status") in {"applied", "verified"} for item in outcomes),
                "failed": sum(item.get("status") in {"failed", "partial", "unknown"} for item in outcomes),
            }, status=HTTPStatus.SERVICE_UNAVAILABLE)
        except (ValueError, RouterOSError) as error:
            self.server.context.store.audit(
                actor=session.username,
                action="bulk.preview" if preview else "bulk.apply",
                target="selected-users",
                status="failed",
                details={"reason": type(error).__name__},
            )
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    @staticmethod
    def _safe_bulk_filters(value: Any) -> dict[str, str]:
        raw = value if isinstance(value, dict) else {}
        filters: dict[str, str] = {}
        for key in ("query", "status", "tag"):
            item = str(raw.get(key, "")).strip()
            if len(item) > 80:
                raise ValueError("Saved view filters are too long")
            filters[key] = item
        if filters["status"] not in {"", "all", "online", "offline", "suspended"}:
            raise ValueError("Saved view status is invalid")
        return filters

    def _save_bulk_view(self) -> None:
        session = self._require_session(api=True)
        if (
            not session
            or not self._require_csrf(session)
            or not self._require_capability(session, "sessions.read")
        ):
            return
        try:
            data = self._read_json()
            filters = self._safe_bulk_filters(data.get("filters"))
            saved = self.server.context.store.save_view(
                name=str(data.get("name", "")),
                filters=filters,
                view_id=str(data.get("id", "")).strip() or None,
            )
            self.server.context.store.audit(
                actor=session.username, action="bulk.view.save", target="saved-view",
                status="success", details={"filter_keys": sorted(key for key, value in filters.items() if value)},
            )
            self._json({"view": saved})
        except (ValueError, sqlite3.IntegrityError) as error:
            self._json({"error": "A saved view with that name already exists." if isinstance(error, sqlite3.IntegrityError) else str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _delete_bulk_view(self, view_id: str) -> None:
        session = self._require_session(api=True)
        if (
            not session
            or not self._require_csrf(session)
            or not self._require_capability(session, "sessions.read")
        ):
            return
        if self.server.context.store.delete_view(view_id):
            self.server.context.store.audit(actor=session.username, action="bulk.view.delete", target="saved-view", status="success")
            self._json({"ok": True})
            return
        self._json({"error": "Saved view was not found"}, status=HTTPStatus.NOT_FOUND)

    def _user_suspend_intent_digest(
        self, user: dict[str, Any], active_sessions: list[dict[str, Any]], reason: str = "",
    ) -> str:
        receipt = {
            "user_id": str(user.get("id", "")),
            "username": str(user.get("name", "")),
            "disabled": bool(user.get("disabled")),
            "active_session_ids": sorted(
                str(item.get("id", "")) for item in active_sessions
                if str(item.get("name", "")) == str(user.get("name", ""))
            ),
            "reason": reason,
        }
        return hashlib.sha256(
            json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        ).hexdigest()

    def _preview_user_suspend(self, user_id: str) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "users.manage"):
            return
        credentials = self._credentials(session)
        try:
            data = self._read_json()
            reason = str(data.get("reason", "")).strip()
            if not 12 <= len(reason) <= 240 or any(ord(character) < 32 for character in reason):
                raise ValueError("Provide a reason between 12 and 240 printable characters")
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
            return
        try:
            user = self._find_user(credentials, user_id)
            active_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
        except (RouterOSError, ValueError):
            self._json({
                "error": "RouterOS could not verify the account and active-session state. Refresh and review before suspending.",
                "review_available": False,
            }, status=HTTPStatus.BAD_GATEWAY)
            return
        username = str(user["name"])
        active_count = sum(1 for item in active_sessions if str(item.get("name", "")) == username)
        intent_digest = self._user_suspend_intent_digest(user, active_sessions, reason)
        self._json({
            "user": username,
            "active_sessions": active_count,
            "effect": "Block new logins and disconnect the active sessions currently shown; device profiles remain issued.",
            "reason": reason,
            "review_token": self.server.review_receipts.issue(
                session.session_id, intent_digest, resource_key=f"vpn-user:{user_id}",
            ),
        })

    def _preview_user_restore(self, user_id: str) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "users.manage"):
            return
        credentials = self._credentials(session)
        try:
            user = self._find_user(credentials, user_id)
        except (RouterOSError, ValueError):
            self._json({
                "error": "RouterOS could not verify the account. Refresh VPN Users before restoring access.",
                "review_available": False,
            }, status=HTTPStatus.BAD_GATEWAY)
            return
        if not user.get("disabled"):
            self._json({"error": "This VPN user is already enabled."}, status=HTTPStatus.CONFLICT)
            return
        intent_digest = self._user_suspend_intent_digest(user, [])
        self._json({
            "user": str(user["name"]),
            "effect": "Allow this account to establish new VPN connections again.",
            "review_token": self.server.review_receipts.issue(
                session.session_id, intent_digest, resource_key=f"vpn-user:{user_id}",
            ),
        })

    def _set_user_access(
        self,
        user_id: str,
        *,
        suspended: bool,
        _data: dict[str, Any] | None = None,
        _lock_held: bool = False,
        _update_lock: Any | None = None,
        _mutation_state: dict[str, bool] | None = None,
    ) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "users.manage"):
            return
        credentials = self._credentials(session)
        try:
            data = _data if _data is not None else self._read_json()
            resource_key = f"vpn-user:{user_id}"
            if not _lock_held:
                mutation_state = {"attempted": False}
                with self.server.review_receipts.mutation_locks([resource_key]) as locks:
                    update_lock = locks[resource_key]
                    self._set_user_access(
                        user_id,
                        suspended=suspended,
                        _data=data,
                        _lock_held=True,
                        _update_lock=update_lock,
                        _mutation_state=mutation_state,
                    )
                return
            user = self._find_user(credentials, user_id)
            username = str(user["name"])
            reason = str(data.get("reason", "")).strip() if suspended else ""
            if suspended and (
                not 12 <= len(reason) <= 240 or any(ord(character) < 32 for character in reason)
            ):
                raise ValueError("Provide a reason between 12 and 240 printable characters")
            if suspended and not self._require_target_confirmation(data, username):
                return
            if suspended:
                try:
                    active_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
                except RouterOSError:
                    self._json({
                        "error": "RouterOS could not verify active sessions. Review the suspension again before applying.",
                        "verification": "unknown",
                    }, status=HTTPStatus.BAD_GATEWAY)
                    return
                expected_digest = self._user_suspend_intent_digest(user, active_sessions, reason)
                supplied_receipt = str(data.get("review_token", ""))
                if not self.server.review_receipts.consume(
                    supplied_receipt, session.session_id, expected_digest,
                    resource_key=resource_key,
                ):
                    self.server.context.store.audit(
                        actor=session.username, action="user.suspend", target=username,
                        status="failed", details={"reason": "stale_or_missing_review", "rationale": reason},
                    )
                    self._json({
                        "error": "The account or active-session state changed since review. Review the suspension again before applying.",
                        "code": "routeros.review_stale",
                    }, status=HTTPStatus.CONFLICT)
                    return
            else:
                expected_digest = self._user_suspend_intent_digest(user, [])
                if not self.server.review_receipts.consume(
                    str(data.get("review_token", "")), session.session_id, expected_digest,
                    resource_key=resource_key,
                ):
                    self.server.context.store.audit(
                        actor=session.username, action="user.restore", target=username,
                        status="failed", details={"reason": "stale_or_missing_review"},
                    )
                    self._json({
                        "error": "The account state changed since review. Review the restore again before applying.",
                        "code": "routeros.review_stale",
                    }, status=HTTPStatus.CONFLICT)
                    return
            if not self._checkpoint(session, "user.suspend" if suspended else "user.restore"):
                return
            self.server.review_receipts.assert_lock_owned(_update_lock)
            if _mutation_state is not None:
                _mutation_state["attempted"] = True
            mutation_error: RouterOSError | None = None
            try:
                self.server.context.router.update_user(
                    credentials,
                    user_id=user_id,
                    disabled=suspended,
                )
            except RouterOSError as error:
                # RouterOS may commit the PATCH before its response is lost.
                # Reconcile the exact account state before deciding whether
                # the operator should retry.
                mutation_error = error
            try:
                verified_user = self._find_user(credentials, user_id)
            except (RouterOSError, ValueError):
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.suspend" if suspended else "user.restore",
                    target=username,
                    status="unknown",
                    details={
                        **({"rationale": reason} if suspended else {}),
                        "phase": "routeros_readback",
                        "reason": "verification_unavailable",
                        "mutation_response_lost": mutation_error is not None,
                    },
                )
                self._json(
                    {
                        "code": "routeros.mutation_verification_unavailable",
                        "error": "The account change may have applied, but RouterOS could not verify its current state. Check the user before retrying.",
                        "verified": False,
                        "verification": "unknown",
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return
            if bool(verified_user.get("disabled")) != suspended:
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.suspend" if suspended else "user.restore",
                    target=username,
                    status="failed",
                    details={
                        **({"rationale": reason} if suspended else {}),
                        "phase": "routeros_readback",
                        "reason": "state_mismatch",
                        "mutation_response_lost": mutation_error is not None,
                    },
                )
                self._json(
                    {
                        "code": "routeros.mutation_verification_failed",
                        "error": "RouterOS did not apply the requested account state. The dashboard did not report the change as successful.",
                        "verified": False,
                        "verification": "mismatch",
                    },
                    status=HTTPStatus.CONFLICT,
                )
                return
            # A manual action always takes precedence over a previous
            # automated quota/schedule state. The next telemetry poll will
            # re-evaluate the policy if the restriction still applies.
            self.server.review_receipts.assert_lock_owned(_update_lock)
            self.server.context.store.set_enforcement_state(username, "")

            disconnected = 0
            remaining: int | None = 0
            if suspended:
                try:
                    for active in active_sessions:
                        if str(active.get("name", "")) != username:
                            continue
                        try:
                            self.server.review_receipts.assert_lock_owned(_update_lock)
                            self.server.context.router.terminate_session(
                                credentials, session_id=str(active["id"])
                            )
                            disconnected += 1
                        except RouterOSError:
                            pass
                    refreshed = self.server.context.router.list_active_ovpn_sessions(credentials)
                    remaining = sum(
                        1 for active in refreshed
                        if str(active.get("name", "")) == username
                    )
                    self.server.review_receipts.assert_lock_owned(_update_lock)
                    self.server.context.store.observe_sessions(refreshed)
                except RouterOSError:
                    remaining = None

            action = "user.suspend" if suspended else "user.restore"
            audit_status = "success" if remaining == 0 else "partial"
            self.server.context.store.audit(
                actor=session.username,
                action=action,
                target=username,
                status=audit_status,
                details={
                    **({"rationale": reason} if suspended else {}),
                    "disconnected_sessions": disconnected,
                    "remaining_sessions": remaining if remaining is not None else "verification unavailable",
                    "verification": "verified",
                    "mutation_response_lost": mutation_error is not None,
                },
            )
            self._json(
                {
                    "ok": True,
                    "disabled": suspended,
                    "verified": True,
                    "verification": "verified",
                    "reconciled": mutation_error is not None,
                    "disconnected": disconnected,
                    "remaining": remaining,
                }
            )
        except RedisReviewCoordinationError as error:
            attempted = bool((_mutation_state or {}).get("attempted", False))
            self._json({
                "code": "review.coordination_unavailable",
                "error": (
                    "Review coordination was lost during the account change. Check VPN Users and Connections before retrying."
                    if attempted else str(error)
                ),
                "mutation_attempted": attempted,
            }, status=HTTPStatus.SERVICE_UNAVAILABLE)
        except (ValueError, RouterOSError) as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _user_delete_review_context(
        self, credentials: RouterOSCredentials, user_id: str, reason: str, workflow: str,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], int, str]:
        user = self._find_user(credentials, user_id)
        username = str(user["name"])
        active_session_count = sum(
            1 for active in self.server.context.router.list_active_ovpn_sessions(credentials)
            if str(active.get("name", "")) == username
        )
        devices = self.server.context.store.devices_for_user(username)
        if any(not str(device.get("certificate_id") or "") for device in devices):
            raise ValueError(
                "A managed device has no certificate identity to verify. The VPN user was not deleted."
            )
        certificates = self.server.context.router.list_ovpn_client_certificates(
            credentials, include_legacy=True,
        )
        certificates_by_id = {str(item.get("id", "")): item for item in certificates}
        reviewed_devices: list[dict[str, str]] = []
        for device in devices:
            certificate_id = str(device["certificate_id"])
            certificate = certificates_by_id.get(certificate_id)
            if not certificate or certificate.get("revoked"):
                raise ValueError(
                    "RouterOS does not show every managed certificate as active. Refresh Device Profiles before continuing."
                )
            reviewed_devices.append({
                "device_id": str(device.get("id", "")),
                "device_name": str(device.get("device_name", "")),
                "certificate_id": certificate_id,
                "certificate_name": str(certificate.get("name", "")),
                "certificate_authority": str(certificate.get("certificate_authority", "")),
            })
        store = self.server.context.store
        controls = store.all_user_controls().get(username)
        assignment = store.user_template_assignments().get(username)
        local_metadata = {
            "email": store.user_emails().get(username),
            "controls": controls,
            "policy_template": assignment,
            "tags": sorted(store.user_tags(username), key=str.casefold),
        }
        intent_digest = hashlib.sha256(json.dumps(
            {
                "user": {
                    "id": str(user_id), "username": username,
                    "profile": str(user.get("profile", "")),
                    "comment": str(user.get("comment", "")),
                    "disabled": bool(user.get("disabled")),
                },
                "devices": sorted(reviewed_devices, key=lambda item: item["device_id"]),
                "active_sessions": active_session_count,
                "local_metadata": local_metadata,
                "workflow": workflow,
                "reason": reason,
            },
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        return user, devices, active_session_count, intent_digest

    def _delete_user(
        self,
        user_id: str,
        *,
        preview: bool = False,
        _data: dict[str, Any] | None = None,
        _lock_held: bool = False,
        _update_lock: Any | None = None,
        _locked_username: str | None = None,
        _mutation_state: dict[str, bool] | None = None,
    ) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "users.manage"):
            return
        credentials = self._credentials(session)
        try:
            data = _data if _data is not None else self._read_json()
            workflow = self._review_workflow(data)
            reason = self._review_rationale(
                data, workflow, "Operator requested VPN access removal",
            )
            resource_key = f"vpn-user:{user_id}"
            if not preview and not _lock_held:
                mutation_state = {"attempted": False}
                current_user = self._find_user(credentials, user_id)
                locked_username = str(current_user["name"])
                username_resource = _username_lock_resource(locked_username)
                with self.server.review_receipts.mutation_locks(
                    [resource_key, username_resource],
                ) as locks:
                    update_lock = ReviewLockGroup(
                        locks[resource_key], locks[username_resource],
                    )
                    self._delete_user(
                        user_id,
                        preview=False,
                        _data=data,
                        _lock_held=True,
                        _update_lock=update_lock,
                        _locked_username=locked_username,
                        _mutation_state=mutation_state,
                    )
                return
            user, devices, active_session_count, intent_digest = self._user_delete_review_context(
                credentials, user_id, reason, workflow,
            )
            username = str(user["name"])
            if (
                _locked_username is not None
                and _username_lock_resource(_locked_username) != _username_lock_resource(username)
            ):
                self._json({
                    "code": "routeros.review_stale",
                    "error": "The VPN username changed while deletion was being coordinated. Review the deletion again.",
                }, status=HTTPStatus.CONFLICT)
                return
            if preview:
                self._json({
                    "username": username,
                    "managed_devices": len(devices),
                    "active_sessions": active_session_count,
                    "confirmation": username,
                    "workflow": workflow,
                    "reason": reason,
                    "review_token": self.server.review_receipts.issue(
                        session.session_id, intent_digest, resource_key=resource_key,
                    ),
                })
                return
            if not self._require_target_confirmation(data, username):
                return
            if not self.server.review_receipts.consume(
                str(data.get("review_token", "")), session.session_id, intent_digest,
                resource_key=resource_key,
            ):
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.delete",
                    target=username,
                    status="failed",
                    details={"reason": "stale_or_missing_review", "rationale": reason},
                )
                self._json(
                    {
                        "code": "routeros.review_stale",
                        "error": "The user or managed certificate set changed since review. Preview the deletion again before applying.",
                    },
                    status=HTTPStatus.CONFLICT,
                )
                return
            if not self._checkpoint(session, "user.delete"):
                return
            self.server.review_receipts.assert_lock_owned(_update_lock)

            # Deleting the PPP secret alone does not reliably terminate an
            # established tunnel. Disable first to prevent reconnects, then
            # explicitly terminate and read back every active session before
            # revoking certificates or deleting the account.
            if not bool(user.get("disabled")):
                try:
                    self.server.review_receipts.assert_lock_owned(_update_lock)
                    if _mutation_state is not None:
                        _mutation_state["attempted"] = True
                    self.server.context.router.update_user(
                        credentials, user_id=user_id, disabled=True,
                    )
                    user = self._find_user(credentials, user_id)
                except (RouterOSError, ValueError) as error:
                    self.server.context.store.audit(
                        actor=session.username,
                        action="user.delete",
                        target=username,
                        status="unknown",
                        details={
                            "rationale": reason,
                            "phase": "disable_before_delete",
                            "verification": "unavailable",
                            "reason": type(error).__name__,
                        },
                    )
                    self._json(
                        {
                            "code": "routeros.mutation_verification_unavailable",
                            "error": "The VPN account could not be confirmed disabled. No certificates or user data were deleted; check VPN Users before retrying.",
                            "verified": False,
                            "verification": "unknown",
                            "user_deleted": False,
                        },
                        status=HTTPStatus.BAD_GATEWAY,
                    )
                    return
                if not bool(user.get("disabled")):
                    self.server.context.store.audit(
                        actor=session.username,
                        action="user.delete",
                        target=username,
                        status="failed",
                        details={
                            "rationale": reason,
                            "phase": "disable_before_delete",
                            "verification": "mismatch",
                        },
                    )
                    self._json(
                        {
                            "code": "routeros.mutation_verification_failed",
                            "error": "RouterOS did not confirm the VPN account disabled. No certificates or user data were deleted.",
                            "verified": False,
                            "verification": "mismatch",
                            "user_deleted": False,
                        },
                        status=HTTPStatus.BAD_GATEWAY,
                    )
                    return

            disconnected_sessions = 0
            try:
                self.server.review_receipts.assert_lock_owned(_update_lock)
                active_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
                for active in active_sessions:
                    if str(active.get("name", "")) != username:
                        continue
                    try:
                        self.server.review_receipts.assert_lock_owned(_update_lock)
                        if _mutation_state is not None:
                            _mutation_state["attempted"] = True
                        self.server.context.router.terminate_session(
                            credentials, session_id=str(active["id"]),
                        )
                        disconnected_sessions += 1
                    except RouterOSError:
                        pass
                # RouterOS may acknowledge removal before its active table settles.
                # Reconcile with reads only; never replay a disconnect mutation.
                verify_deadline = time.monotonic() + SESSION_TERMINATION_VERIFY_TIMEOUT_SECONDS
                while True:
                    self.server.review_receipts.assert_lock_owned(_update_lock)
                    remaining_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
                    self.server.review_receipts.assert_lock_owned(_update_lock)
                    self.server.context.store.observe_sessions(remaining_sessions)
                    active_session_count = sum(
                        1 for active in remaining_sessions
                        if str(active.get("name", "")) == username
                    )
                    if active_session_count == 0:
                        break
                    remaining_time = verify_deadline - time.monotonic()
                    if remaining_time <= 0:
                        break
                    time.sleep(min(SESSION_TERMINATION_VERIFY_POLL_INTERVAL_SECONDS, remaining_time))
            except RouterOSError:
                active_session_count = -1
            if active_session_count != 0:
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.delete",
                    target=username,
                    status="partial" if active_session_count > 0 else "unknown",
                    details={
                        "rationale": reason,
                        "phase": "active_session_termination",
                        "disconnected_sessions": disconnected_sessions,
                        "remaining_sessions": active_session_count if active_session_count > 0 else "verification unavailable",
                        "verification": "failed" if active_session_count > 0 else "unavailable",
                    },
                )
                self._json(
                    {
                        "code": "routeros.session_termination_unverified",
                        "error": "The VPN account is disabled, but active tunnel termination could not be verified. Certificates and user data were not deleted; verify Connections before retrying.",
                        "verified": False,
                        "verification": "unknown" if active_session_count < 0 else "mismatch",
                        "user_deleted": False,
                        "disconnected_sessions": disconnected_sessions,
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return

            revoked_device_ids: list[str] = []
            for device in devices:
                certificate_id = str(device["certificate_id"])
                mutation_error: RouterOSError | None = None
                try:
                    self.server.review_receipts.assert_lock_owned(_update_lock)
                    if _mutation_state is not None:
                        _mutation_state["attempted"] = True
                    self.server.context.router.revoke_certificate(
                        credentials, certificate_id=certificate_id
                    )
                except RouterOSError as error:
                    # A lost response is ambiguous; exact certificate read-back
                    # decides whether the revocation committed.
                    mutation_error = error
                try:
                    certificates = self.server.context.router.list_ovpn_client_certificates(
                        credentials, include_legacy=True
                    )
                except RouterOSError as error:
                    self.server.context.store.audit(
                        actor=session.username,
                        action="user.delete",
                        target=username,
                        status="unknown",
                        details={
                            "rationale": reason,
                            "phase": "certificate_revocation",
                            "verification": "unavailable",
                            "retired_devices": len(revoked_device_ids),
                            "reason": type(error).__name__,
                        },
                    )
                    self._json(
                        {
                            "code": "routeros.mutation_verification_unavailable",
                            "error": "Certificate revocation could not be verified. The VPN user was not deleted; inspect Device Profiles before retrying.",
                            "verified": False,
                            "verification": "unknown",
                            "user_deleted": False,
                        },
                        status=HTTPStatus.BAD_GATEWAY,
                    )
                    return
                certificate = next(
                    (item for item in certificates if str(item.get("id", "")) == certificate_id),
                    None,
                )
                if not certificate or not certificate.get("revoked"):
                    self.server.context.store.audit(
                        actor=session.username,
                        action="user.delete",
                        target=username,
                        status="partial" if revoked_device_ids else "failed",
                        details={
                            "rationale": reason,
                            "phase": "certificate_revocation",
                            "verification": "mismatch",
                            "mutation_response": "error" if mutation_error else "ok",
                            "retired_devices": len(revoked_device_ids),
                        },
                    )
                    self._json(
                        {
                            "code": "routeros.mutation_verification_failed",
                            "error": "RouterOS did not confirm every managed certificate as revoked. The VPN user was not deleted; review Device Profiles before retrying.",
                            "verified": False,
                            "verification": "mismatch",
                            "user_deleted": False,
                            "retired_devices": len(revoked_device_ids),
                        },
                        status=HTTPStatus.BAD_GATEWAY,
                    )
                    return
                self.server.context.store.mark_revoked(str(device["id"]))
                revoked_device_ids.append(str(device["id"]))

            delete_error: RouterOSError | None = None
            try:
                self.server.review_receipts.assert_lock_owned(_update_lock)
                if _mutation_state is not None:
                    _mutation_state["attempted"] = True
                self.server.context.router.delete_user(credentials, user_id=user_id)
            except RouterOSError as error:
                # Reconcile a lost DELETE response against the authoritative
                # RouterOS list before deciding whether local state can change.
                delete_error = error
            try:
                remaining_users = self.server.context.router.list_ovpn_users(credentials)
            except RouterOSError as error:
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.delete",
                    target=username,
                    status="unknown",
                    details={
                        "rationale": reason,
                        "phase": "user_delete",
                        "verification": "unavailable",
                        "reason": type(error).__name__,
                    },
                )
                self._json(
                    {
                        "code": "routeros.mutation_verification_unavailable",
                        "error": "The VPN user deletion may have reached RouterOS, but its state could not be verified. Local metadata was retained; check VPN Users before retrying.",
                        "verified": False,
                        "verification": "unknown",
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return
            if any(
                str(item.get("id", "")) == user_id or str(item.get("name", "")) == username
                for item in remaining_users
            ):
                self.server.context.store.audit(
                    actor=session.username,
                    action="user.delete",
                    target=username,
                    status="failed",
                    details={
                        "rationale": reason,
                        "phase": "user_delete",
                        "verification": "still_present",
                        "mutation_response": "error" if delete_error else "ok",
                    },
                )
                self._json(
                    {
                        "code": "routeros.mutation_verification_failed",
                        "error": "RouterOS still reports this VPN user. Local metadata was retained; inspect the user before retrying.",
                        "verified": False,
                        "verification": "mismatch",
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return

            for cleanup in (
                self.server.context.store.delete_user_email,
                self.server.context.store.delete_user_controls,
                self.server.context.store.clear_policy_template_assignment,
                self.server.context.store.remove_user_tags,
            ):
                self.server.review_receipts.assert_lock_owned(_update_lock)
                cleanup(username)
            self.server.context.store.audit(
                actor=session.username,
                action="user.delete",
                target=username,
                status="success",
                details={
                    "retired_devices": len(revoked_device_ids),
                    "verification": "confirmed_absent",
                    "rationale": reason,
                },
            )
            self._json({
                "ok": True,
                "verified": True,
                "retired_devices": len(revoked_device_ids),
                "disconnected_sessions": disconnected_sessions,
            })
        except RedisReviewCoordinationError as error:
            attempted = bool((_mutation_state or {}).get("attempted", False))
            self._json({
                "code": "review.coordination_unavailable",
                "error": (
                    "Review coordination was lost during the deletion. Check VPN Users and Device Profiles before retrying."
                    if attempted else str(error)
                ),
                "mutation_attempted": attempted,
                "verified": False,
            }, status=HTTPStatus.SERVICE_UNAVAILABLE)
        except RouterOSError as error:
            self.server.context.store.audit(
                actor=session.username,
                action="user.delete.preview" if preview else "user.delete",
                target="selected-user",
                status="unknown",
                details={"phase": "review_readback", "reason": type(error).__name__, "rationale": reason},
            )
            self._json({
                "code": "routeros.mutation_verification_unavailable",
                "error": "RouterOS state could not be verified. No user deletion was attempted; refresh VPN Users and review the current state.",
                "verified": False,
                "verification": "unknown",
                "user_deleted": False,
            }, status=HTTPStatus.BAD_GATEWAY)
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _revoke_device(self, device_id: str, *, preview: bool = False) -> None:
        """Review and retire one managed certificate against current RouterOS state."""
        audit_action = "device.revoke.preview" if preview else "device.revoke"
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "device.manage"):
            return
        credentials = self._credentials(session)
        try:
            data = self._read_json()
            device = self.server.context.store.device_by_id(device_id)
            migration = None
            if device:
                if device.get("revoked_at"):
                    raise ValueError("This device profile is already revoked")
                device_name = str(device.get("device_name") or "Unnamed device")
                certificate_id = str(device.get("certificate_id") or "")
                certificate_name = str(device.get("certificate_name") or "")
                vpn_user = str(device.get("vpn_user", ""))
                migration = self.server.context.store.profile_migrations().get(certificate_name)
                if migration and (
                    migration.get("tested_at") is None
                    or not migration.get("tested_with_active_session")
                ):
                    raise ValueError(
                        "Import the replacement and confirm its live connection test before retiring this device certificate"
                    )
            else:
                migration = self.server.context.store.profile_migrations().get(device_id)
                if (
                    not migration
                    or migration.get("tested_at") is None
                    or not migration.get("tested_with_active_session")
                ):
                    raise ValueError("Only a replacement test recorded while RouterOS showed an active VPN-user session can retire an unmanaged legacy certificate")
                device_name = str(migration.get("legacy_certificate_name") or "")
                certificate_id = ""
                certificate_name = device_id
                vpn_user = str(migration.get("vpn_user", ""))
            if not device and not migration:
                raise ValueError("Device profile was not found")
            if device and not certificate_id:
                raise ValueError("This device has no revocable certificate identity")
            confirmation = str(data.get("confirmation", "")).strip()
            reason = str(data.get("reason", "")).strip()
            if not 12 <= len(reason) <= 240 or any(ord(character) < 32 for character in reason):
                raise ValueError("Provide a reason between 12 and 240 printable characters")
            if not hmac.compare_digest(confirmation, device_name):
                raise ValueError(f"Type the exact target name '{device_name}' to confirm this action.")

            certificates = self.server.context.router.list_ovpn_client_certificates(
                credentials, include_legacy=True
            )
            certificate = next((item for item in certificates if (
                str(item.get("id", "")) == certificate_id if device
                else str(item.get("name", "")) == certificate_name
            )), None)
            if not certificate or bool(certificate.get("revoked")):
                raise ValueError("RouterOS does not currently show this certificate as active; refresh Device Profiles before continuing")
            certificate_id = str(certificate.get("id", ""))
            if not certificate_id:
                raise ValueError("RouterOS did not provide a revocable certificate identity")
            replacement = None
            if migration:
                replacement = next((item for item in certificates if
                    str(item.get("name", "")) == str(migration.get("replacement_certificate_name", ""))), None)
                current_ca = str(getattr(self.server.context.router, "ovpn_ca", ""))
                old_certificate_owned = str(certificate.get("common_name", "")).casefold().startswith(
                    f"{vpn_user.casefold()}-"
                )
                replacement_problem = _migration_replacement_problem(
                    replacement,
                    vpn_user=vpn_user,
                    current_ca=current_ca,
                    require_unexpired=True,
                )
                if (
                    not current_ca
                    or not str(certificate.get("certificate_authority", ""))
                    or (not device and str(certificate.get("certificate_authority", "")) == current_ca)
                    or not old_certificate_owned
                    or str(migration.get("vpn_user", "")) != vpn_user
                    or replacement_problem
                ):
                    raise ValueError(
                        "The source certificate and a matching, unexpired active replacement under the current CA could not both be verified"
                    )
            receipt = {
                "intent": {
                    "device_id": device_id,
                    "device_name": device_name,
                    "vpn_user": vpn_user,
                    "certificate_id": str(certificate.get("id", "")),
                    "migration_replacement": str(migration.get("replacement_certificate_name", "")) if migration else "",
                    "migration_tested_at": migration.get("tested_at") if migration else None,
                    "confirmation": confirmation,
                    "reason": reason,
                },
                "router_state": {
                    "certificate_id": str(certificate.get("id", "")),
                    "certificate_name": str(certificate.get("name", "")),
                    "certificate_fingerprint": str(certificate.get("fingerprint", "")),
                    "certificate_authority": str(certificate.get("certificate_authority", "")),
                    "revoked": bool(certificate.get("revoked")),
                    "replacement": ({
                        "id": str(replacement.get("id", "")),
                        "name": str(replacement.get("name", "")),
                        "common_name": str(replacement.get("common_name", "")),
                        "fingerprint": str(replacement.get("fingerprint", "")),
                        "authority": str(replacement.get("certificate_authority", "")),
                        "invalid_after": str(replacement.get("invalid_after", "")),
                        "revoked": bool(replacement.get("revoked")),
                    } if replacement else None),
                },
            }
            intent_digest = hashlib.sha256(
                json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            ).hexdigest()
            if preview:
                review_token = self.server.review_receipts.issue(session.session_id, intent_digest)
                try:
                    active_sessions = self.server.context.router.list_active_ovpn_sessions(credentials)
                    active_for_user: int | None = sum(
                        1 for item in active_sessions if str(item.get("name", "")) == vpn_user
                    )
                except RouterOSError:
                    active_for_user = None
                self._json({
                    "device": device_name,
                    "vpn_user": vpn_user,
                    "certificate": str(certificate.get("name", "")),
                    "certificate_state": "active_on_routeros",
                    "active_sessions_for_user": active_for_user,
                "active_sessions_scope": "user-wide; not attributable to this individual certificate",
                "effect": "RouterOS certificate revocation; active sessions are not terminated by this action",
                    "reason": reason,
                    "review_token": review_token,
                })
                return
            supplied_review_token = str(data.get("review_token", ""))
            if not self.server.review_receipts.consume(
                supplied_review_token, session.session_id, intent_digest,
            ):
                self.server.context.store.audit(
                    actor=session.username, action="device.revoke", target=device_name,
                    status="failed", details={"reason": "stale_or_missing_review"},
                )
                self._json({
                    "error": "The device, certificate state, or reviewed intent has changed. Review this revocation again."
                }, status=HTTPStatus.CONFLICT)
                return
            if not self._checkpoint(session, "device.revoke"):
                return
            mutation_response = "ok"
            try:
                self.server.context.router.revoke_certificate(credentials, certificate_id=certificate_id)
            except RouterOSError as error:
                # A lost REST response does not tell us whether RouterOS
                # committed the revocation. The exact certificate read-back is
                # authoritative before changing local device state.
                mutation_response = "lost" if error.status is None else "error"
            try:
                certificates = self.server.context.router.list_ovpn_client_certificates(
                    credentials, include_legacy=True
                )
            except RouterOSError as error:
                self.server.context.store.audit(
                    actor=session.username,
                    action="device.revoke",
                    target=device_name,
                    status="unknown",
                    details={"verification": "unavailable", "reason": type(error).__name__},
                )
                self._json(
                    {
                        "code": "routeros.mutation_verification_unavailable",
                        "error": (
                            "The certificate revocation request may have reached RouterOS, "
                            "but its state could not be verified. Check Device Profiles before retrying."
                        ),
                        "verified": False,
                        "verification": "unknown",
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return
            certificate = next(
                (item for item in certificates if str(item.get("id", "")) == str(certificate.get("id", ""))),
                None,
            )
            if not certificate or not certificate.get("revoked"):
                self.server.context.store.audit(
                    actor=session.username,
                    action="device.revoke",
                    target=device_name,
                    status="failed",
                    details={
                        "verification": "mismatch",
                        "mutation_response": mutation_response,
                    },
                )
                self._json(
                    {
                        "code": "routeros.mutation_verification_failed",
                        "error": (
                            "RouterOS read-back did not confirm this certificate as revoked. "
                            "The local device remains active; inspect RouterOS before retrying."
                        ),
                        "verified": False,
                        "verification": "mismatch",
                    },
                    status=HTTPStatus.BAD_GATEWAY,
                )
                return
            if migration:
                verified_replacement = next(
                    (
                        item for item in certificates
                        if str(item.get("name", ""))
                        == str(migration.get("replacement_certificate_name", ""))
                    ),
                    None,
                )
                replacement_problem = _migration_replacement_problem(
                    verified_replacement,
                    vpn_user=vpn_user,
                    current_ca=str(getattr(self.server.context.router, "ovpn_ca", "")),
                    require_unexpired=True,
                )
                replacement_matches_review = bool(
                    replacement
                    and verified_replacement
                    and str(verified_replacement.get("id", "")) == str(replacement.get("id", ""))
                    and str(verified_replacement.get("fingerprint", ""))
                    == str(replacement.get("fingerprint", ""))
                    and str(verified_replacement.get("common_name", ""))
                    == str(replacement.get("common_name", ""))
                    and str(verified_replacement.get("certificate_authority", ""))
                    == str(replacement.get("certificate_authority", ""))
                    and str(verified_replacement.get("invalid_after", ""))
                    == str(replacement.get("invalid_after", ""))
                )
                if replacement_problem or not replacement_matches_review:
                    # The old identity is confirmed revoked, so keep local
                    # state truthful even when replacement verification fails.
                    if device:
                        self.server.context.store.mark_revoked(device_id)
                    self.server.context.store.record_profile_migration_retirement(
                        legacy_certificate_name=certificate_name,
                        state="partial",
                    )
                    self.server.context.store.audit(
                        actor=session.username,
                        action="device.revoke",
                        target=device_name,
                        status="partial",
                        details={
                            "verification": "source_revoked_replacement_unverified",
                            "reason": replacement_problem or "replacement_changed_after_review",
                            "mutation_response": mutation_response,
                        },
                    )
                    self._json(
                        {
                            "code": "routeros.replacement_verification_failed",
                            "error": (
                                "RouterOS confirmed the old certificate is revoked, but the reviewed replacement "
                                "could not be confirmed unchanged, active, and unexpired. The old identity remains "
                                "retired; inspect Device Profiles and verify the replacement before reconnecting."
                            ),
                            "verified": False,
                            "verification": "partial",
                            "old_certificate_revoked": True,
                            "replacement_verified": False,
                        },
                        status=HTTPStatus.BAD_GATEWAY,
                    )
                    return
            if device:
                self.server.context.store.mark_revoked(device_id)
            if migration:
                self.server.context.store.record_profile_migration_retirement(
                    legacy_certificate_name=certificate_name,
                    state="verified",
                )
            self.server.context.store.audit(
                actor=session.username,
                action="device.revoke",
                target=device_name,
                status="success",
                details={
                    "reason_provided": True,
                    "vpn_user": vpn_user,
                    "certificate": certificate_name,
                    "verification": "routeros_revoked",
                    "mutation_response": mutation_response,
                    "active_session_termination_verified": False,
                    "client_rejection_verified": False,
                },
            )
            self._json(
                {
                    "ok": True,
                    "device": device_name,
                    "verified": True,
                    "verification": "routeros_revoked",
                    "active_session_termination_verified": False,
                    "client_rejection_verified": False,
                }
            )
        except RouterOSError as error:
            self.server.context.store.audit(
                actor=session.username, action=audit_action, target=device_id,
                status="unknown", details={"reason": type(error).__name__},
            )
            self._json({
                "error": "RouterOS certificate state could not be verified. No revocation was sent; try the review again."
            }, status=HTTPStatus.BAD_GATEWAY)
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _terminate_session(self, session_id: str, *, preview: bool = False) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "session.manage"):
            return
        credentials = self._credentials(session)
        try:
            data = self._read_json()
            reason = str(data.get("reason", "")).strip()
            if not 12 <= len(reason) <= 240 or any(ord(character) < 32 for character in reason):
                raise ValueError("Provide a reason between 12 and 240 printable characters")
            active = self._find_session(credentials, session_id)
            reviewed_state = {
                key: str(active.get(key, ""))
                for key in ("id", "name", "session_id", "source_address", "vpn_address", "interface", "comment")
            }
            reviewed_state["reason"] = reason
            intent_digest = hashlib.sha256(json.dumps(
                reviewed_state, sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
            if preview:
                self._json({
                    "username": str(active["name"]),
                    "source_address": str(active.get("source_address", "")),
                    "vpn_address": str(active.get("vpn_address", "")),
                    "reason": reason,
                    "review_token": self.server.review_receipts.issue(session.session_id, intent_digest),
                })
                return
            if not self._require_target_confirmation(data, str(active["name"])):
                return
            if not self.server.review_receipts.consume(
                str(data.get("review_token", "")), session.session_id, intent_digest,
            ):
                self.server.context.store.audit(
                    actor=session.username, action="session.terminate", target=str(active["name"]),
                    status="failed", details={"reason": "stale_or_missing_review", "rationale": reason},
                )
                self._json({
                    "code": "routeros.review_stale",
                    "error": "The active session changed since review. Review the current connection before terminating it.",
                }, status=HTTPStatus.CONFLICT)
                return
            if not self._checkpoint(session, "session.terminate"):
                return
            mutation_error: RouterOSError | None = None
            try:
                self.server.context.router.terminate_session(
                    credentials, session_id=session_id
                )
            except RouterOSError as error:
                # RouterOS may have committed the disconnect even when its response
                # was lost. Reconcile the exact reviewed session before reporting it.
                mutation_error = error
            original_router_session_id = str(active.get("session_id", ""))
            verify_deadline = time.monotonic() + SESSION_TERMINATION_VERIFY_TIMEOUT_SECONDS
            session_still_active = False
            while True:
                try:
                    remaining = self.server.context.router.list_active_ovpn_sessions(credentials)
                except RouterOSError as error:
                    self.server.context.store.audit(
                        actor=session.username,
                        action="session.terminate",
                        target=str(active["name"]),
                        status="unknown",
                        details={
                            "verification": "unavailable",
                            "reason": type(error).__name__,
                            "rationale": reason,
                            **({"mutation_response": "unknown"} if mutation_error else {}),
                        },
                    )
                    self._json(
                        {
                            "code": "routeros.mutation_verification_unavailable",
                            "error": (
                                "The session termination outcome could not be verified. Check "
                                "Connections before retrying."
                            ),
                            "verified": False,
                        },
                        status=HTTPStatus.BAD_GATEWAY,
                    )
                    return
                session_still_active = any(
                    str(item.get("id", "")) == session_id
                    and (
                        not original_router_session_id
                        or str(item.get("session_id", "")) == original_router_session_id
                    )
                    for item in remaining
                )
                if not session_still_active:
                    break
                remaining_time = verify_deadline - time.monotonic()
                if remaining_time <= 0:
                    break
                time.sleep(min(SESSION_TERMINATION_VERIFY_POLL_INTERVAL_SECONDS, remaining_time))
            if session_still_active:
                self.server.context.store.audit(
                    actor=session.username,
                    action="session.terminate",
                    target=str(active["name"]),
                    status="failed",
                    details={
                        "verification": "session_still_active",
                        "rationale": reason,
                        **({"mutation_response": "error"} if mutation_error else {}),
                    },
                )
                self._json(
                    {
                        "code": "routeros.mutation_verification_failed",
                        "error": (
                            "RouterOS still reports this session as active. Check its current "
                            "state before retrying."
                        ),
                        "verified": False,
                    },
                    status=HTTPStatus.CONFLICT,
                )
                return
            self.server.context.store.audit(
                actor=session.username,
                action="session.terminate",
                target=str(active["name"]),
                status="success",
                details={
                    "verification": "session_absent",
                    "rationale": reason,
                    **({"mutation_response": "lost"} if mutation_error else {}),
                },
            )
            self._json({"ok": True, "verified": True})
        except RouterOSError as error:
            if preview:
                self.server.context.store.audit(
                    actor=session.username, action="session.terminate.preview", target=session_id,
                    status="unknown", details={"reason": type(error).__name__},
                )
                self._json({
                    "code": "routeros.review_unavailable",
                    "error": "The live session could not be verified. Refresh Connections and review its current state.",
                }, status=HTTPStatus.BAD_GATEWAY)
                return
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)
        except ValueError as error:
            self._json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)

    def _ack_alert(self, alert_id: int) -> None:
        session = self._require_session(api=True)
        if not session or not self._require_csrf(session) or not self._require_capability(session, "alert.manage"):
            return
        self.server.context.store.acknowledge_alert(alert_id)
        self.server.context.store.audit(
            actor=session.username,
            action="alert.acknowledge",
            target=str(alert_id),
            status="success",
        )
        self._json({"ok": True})


class RedirectHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    public_origin = "http://localhost"

    def do_GET(self) -> None:
        request_target = self.path
        if any(ord(char) < 32 or ord(char) == 127 for char in request_target):
            self.send_error(HTTPStatus.BAD_REQUEST)
            return
        path = urllib.parse.urlsplit(request_target).path
        if any(ord(char) < 32 or ord(char) == 127 for char in path):
            self.send_error(HTTPStatus.BAD_REQUEST)
            return
        # Keep newline removal at the HTTP sink as a defense in depth.
        target = (self.public_origin.rstrip("/") + path).replace("\n", "").replace("\r", "")
        self.send_response(HTTPStatus.PERMANENT_REDIRECT)
        self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def log_message(self, message: str, *args: Any) -> None:
        return


def build_context() -> AppContext:
    config = RuntimeConfig.from_environ()
    store = MetadataStore(config.database_path)
    redis_publisher = (
        RedisStreamPublisher(
            config.redis_stream_url,
            config.redis_stream_key,
            maxlen=config.redis_stream_maxlen,
        )
        if config.redis_stream_url
        else None
    )
    review_coordinator = (
        redis_publisher.review_coordinator()
        if redis_publisher is not None
        else None
    )
    integration_dispatcher = WebhookDispatcher(
        config.webhook_url,
        config.webhook_secret,
        store=store,
        redis_publisher=redis_publisher,
    )
    if integration_dispatcher.enabled:
        store.set_audit_hook(integration_dispatcher.publish)
    store.prune_history(before=int(time.time()) - config.history_retention_days * 86400)
    router = RouterOSClient(
        config.routeros_rest_url,
        ca_file=config.routeros_ca_file,
        insecure_tls=config.routeros_insecure_tls,
        topology=config.topology,
        api_ssl_port=config.routeros_api_ssl_port,
    )
    context = AppContext(
        router=router,
        store=store,
        sessions=SessionStore(),
        limiter=LoginRateLimiter(),
        config=config,
        release_version=baked_release_value("VERSION"),
        release_revision=baked_release_value("REVISION"),
        integration_dispatcher=integration_dispatcher,
        review_coordinator=review_coordinator,
    )
    # Keep a local, non-secret release breadcrumb so the UI can show what is
    # actually running and whether a previous immutable release is available
    # for rollback. This does not contact RouterOS or alter any VPN state.
    store.record_deployment_event(
        version=context.release_version,
        revision=context.release_revision,
        status="running",
        channel="runtime",
        details={"source": "container-start"},
    )
    return context


def drop_runtime_privileges(database_path: Path) -> None:
    """Prepare writable state as root, then run the network service as an unprivileged UID."""
    if os.name != "posix" or os.environ.get("DROP_PRIVILEGES", "false").lower() != "true":
        return
    if os.geteuid() != 0:
        return
    uid = int(os.environ.get("RUN_UID", "65534"))
    gid = int(os.environ.get("RUN_GID", "65534"))
    targets = [database_path.parent, database_path]
    targets.extend(database_path.parent.glob(f"{database_path.name}-*"))
    for target in targets:
        if target.exists():
            os.chown(target, uid, gid)
    os.chmod(database_path.parent, 0o700)
    os.chmod(database_path, 0o600)
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)


def main() -> None:
    disable_process_core_dumps()
    listen = os.environ.get("LISTEN_ADDRESS", "0.0.0.0")
    app_port = int(os.environ.get("APP_PORT", "8080"))
    redirect_port = int(os.environ.get("REDIRECT_PORT", "8081"))
    context = build_context()
    drop_runtime_privileges(context.store.path)
    RedirectHandler.public_origin = context.public_origin
    app_server = DashboardServer((listen, app_port), context)
    redirect_server = ThreadingHTTPServer((listen, redirect_port), RedirectHandler)
    threading.Thread(target=redirect_server.serve_forever, daemon=True).start()
    print(f"vpn-dashboard ready app={listen}:{app_port} redirect={listen}:{redirect_port}")
    try:
        app_server.serve_forever()
    finally:
        redirect_server.shutdown()
        app_server.close()


if __name__ == "__main__":
    main()
