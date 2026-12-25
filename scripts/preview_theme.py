#!/usr/bin/env python3
"""Loopback-only visual preview. Synthetic data, no router/production access."""
import argparse
from datetime import datetime, timedelta, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

STATIC = Path(__file__).resolve().parents[1] / "static"
NOW = int(datetime.now(timezone.utc).timestamp())
USERS = [
    {"username": "maya", "profile": "team", "enabled": True, "active": True, "managed_by_portal": True},
    {"username": "studio", "profile": "team", "enabled": True, "active": True, "managed_by_portal": True},
    {"username": "travel-phone", "profile": "mobile", "enabled": False, "active": False, "managed_by_portal": True},
]
SESSIONS = [{"username": name, "service": "ovpn", "uptime": uptime, "address": address,
             "caller_id": "192.0.2.10", "encoding": "AES-128-GCM", "upload_bytes": upload, "download_bytes": download}
            for name, uptime, address, upload, download in [
                ("maya", "2h 18m", "10.88.0.10", "860000000", "12400000000"),
                ("studio", "47m", "10.88.0.11", "320000000", "5800000000")]]


class Preview(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC), **kwargs)

    def log_message(self, *_):
        pass

    def role(self):
        cookie = self.headers.get("Cookie", "")
        return next((role for role in ("owner", "operator", "viewer", "client")
                     if f"preview_role={role}" in cookie), None)

    def identity(self, role):
        return "maya" if role == "client" else f"{role}@example.test" if role else None

    def json(self, data, status=200, cookie=None):
        self.payload(json.dumps(data).encode(), "application/json", status, cookie)

    def payload(self, data, content_type, status=200, cookie=None):
        if cookie is not None and cookie not in ("", "owner", "operator", "viewer", "client"):
            raise ValueError("Invalid preview role")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        if cookie == "owner":
            self.send_header("Set-Cookie", "preview_role=owner; Path=/; SameSite=Strict; HttpOnly")
        elif cookie == "operator":
            self.send_header("Set-Cookie", "preview_role=operator; Path=/; SameSite=Strict; HttpOnly")
        elif cookie == "viewer":
            self.send_header("Set-Cookie", "preview_role=viewer; Path=/; SameSite=Strict; HttpOnly")
        elif cookie == "client":
            self.send_header("Set-Cookie", "preview_role=client; Path=/; SameSite=Strict; HttpOnly")
        elif cookie == "":
            self.send_header("Set-Cookie", "preview_role=; Path=/; SameSite=Strict; HttpOnly")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlsplit(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        if path in ("/", "/index.html"):
            screen = query.get("screen", [""])[0]
            role = screen if screen in ("owner", "operator", "viewer", "client") else "" if screen == "login" else self.role()
            html = (STATIC / "index.html").read_text(encoding="utf-8")
            toolbar = '''<nav aria-label="Design preview screens" style="position:fixed;z-index:10000;bottom:14px;left:50%;transform:translateX(-50%);display:flex;align-items:center;gap:12px;padding:10px 16px;border:1px solid #7283a050;border-radius:30px;background:#0b1124ed;box-shadow:0 6px 30px #0005;color:#bacce5;font:12px system-ui;white-space:nowrap;max-width:96vw"><strong style="font-size:10px;letter-spacing:1px;color:#95e4ff">SAMPLE DATA</strong><a href="/?screen=login">Sign in</a><a href="/?screen=client">Client</a><a href="/?screen=owner">Owner</a></nav>'''
            html = html.replace("</body>", toolbar + "</body>")
            return self.payload(html.encode(), "text/html; charset=utf-8", cookie=role)
        if path == "/api/branding":
            return self.json({"enabled": False})
        if path == "/api/setup":
            return self.json({"setup_required": False})
        if path in ("/healthz", "/readyz"):
            return self.json({"status": "ready", "database": "ok", "sessions": "ok", "routeros_configured": True, "routeros_connected": True})
        if path in ("/api/session", "/api/csrf"):
            role = self.role()
            return self.json({"authenticated": bool(role), "role": role, "user_id": self.identity(role), "csrf_token": "preview-only"})
        if path == "/api/owner/security/options":
            return self.json({"passkeys_configured": False})
        if path == "/api/owner/security":
            return self.json({"passkeys_configured": False, "recently_authenticated": True, "passkeys": [], "recovery_codes_remaining": 0, "sessions": [{"id": "preview-session", "device": "Preview desktop", "method": "password", "current": True, "created_at": NOW-3600, "last_seen_at": NOW}]})
        if path == "/api/administrators":
            return self.json([
                {"id": "preview-viewer", "email": "viewer@example.test", "role": "viewer", "enabled": True, "created_at": NOW-86400, "updated_at": NOW-86400},
                {"id": "preview-operator", "email": "operator@example.test", "role": "operator", "enabled": True, "created_at": NOW-86400, "updated_at": NOW-3600},
            ])
        if path == "/api/user-groups":
            return self.json({"groups": [{"id": "preview-team", "name": "Team", "revision": 0, "member_count": 2}, {"id": "preview-guests", "name": "Guests", "revision": 0, "member_count": 1}]})
        if path == "/api/vpn-user-metadata" or path.startswith("/api/vpn-user-metadata/"):
            metadata = [{"account_id": "preview-" + user["username"], "username": user["username"], "group_id": "preview-guests" if user["username"] == "travel-phone" else "preview-team", "group_name": "Guests" if user["username"] == "travel-phone" else "Team", "notes": "Travel device · guest access" if user["username"] == "travel-phone" else "Studio access · managed team account", "revision": 0} for user in USERS]
            if path.startswith("/api/vpn-user-metadata/"):
                return self.json(next((row for row in metadata if row["username"] == path.rsplit("/", 1)[-1]), {}))
            wanted = query.get("q", [""])[0].casefold()
            group = query.get("group_id", [""])[0]
            return self.json({"users": [row for row in metadata if (not wanted or wanted in (row["username"] + row["notes"]).casefold()) and (not group or group == row["group_id"])], "next_after": None})
        if path == "/api/notifications/telegram":
            return self.json({"revision": 0, "enabled": False, "token_configured": False, "bot_username": None, "chat_id": None, "recipient_username": None, "router_alerts": True, "storage_alerts": True, "certificate_alerts": True, "account_expiry_alerts": True, "storage_min_mib": 64, "certificate_days": 30, "account_expiry_days": 7, "cooldown_minutes": 360, "last_delivery_at": None, "last_delivery_status": None, "pending_count": 0})
        if path == "/api/health-diagnostics":
            checks = [
                {"component": "routeros", "status": "ok", "summary": "RouterOS REST responded over verified HTTPS.", "guidance": "Transport trust and this read succeeded. Other write permissions are not tested.", "latency_ms": 18},
                {"component": "redis", "status": "ok", "summary": "Redis answered the session-storage ping.", "guidance": "This checks reachability. Recovery and persistence are separate checks.", "latency_ms": 2},
                {"component": "database", "status": "ok", "summary": "SQLite responds and recorded migrations match this build.", "guidance": "This lightweight read is not an integrity scan, write test or backup verification.", "latency_ms": 3},
                {"component": "storage", "status": "ok", "summary": "The database filesystem reports available space.", "guidance": "Filesystem-wide capacity does not include deployment size or quotas.", "latency_ms": 1, "free_bytes": "20000000000", "total_bytes": "64000000000"},
                {"component": "certificate", "status": "ok", "summary": "The configured leaf certificate is within its validity period.", "guidance": "This checks configured certificate dates, not public trust or the active listener.", "latency_ms": 2, "certificate_expires_at": NOW+90*86400},
            ]
            return self.json({"checked_at": NOW, "cache_seconds": 15, "read_only": True, "checks": checks})
        if path == "/api/connection-history":
            observations = [
                {"id": 3, "username": "maya", "source_ip": "192.0.2.10", "assigned_ip": "10.88.0.10", "first_seen_at": NOW-1800, "last_seen_at": NOW, "estimated_started_at": NOW-8280, "router_reported_uptime_seconds": 8280, "ended_observed_at": None, "end_reason": None, "upload_bytes": "860000000", "download_bytes": "12400000000", "measured_intervals": 60, "excluded_intervals": 1},
                {"id": 2, "username": "studio", "source_ip": "198.51.100.20", "assigned_ip": "10.88.0.11", "first_seen_at": NOW-7200, "last_seen_at": NOW-3600, "estimated_started_at": NOW-7205, "router_reported_uptime_seconds": 3605, "ended_observed_at": NOW-3570, "end_reason": "not_observed", "upload_bytes": "320000000", "download_bytes": "5800000000", "measured_intervals": 120, "excluded_intervals": 1},
                {"id": 1, "username": "travel-phone", "source_ip": "203.0.113.7", "assigned_ip": "10.88.0.12", "first_seen_at": NOW-10800, "last_seen_at": NOW-10500, "estimated_started_at": NOW-10860, "router_reported_uptime_seconds": 360, "ended_observed_at": NOW-10400, "end_reason": "observation_gap", "upload_bytes": "10000000", "download_bytes": "64000000", "measured_intervals": 10, "excluded_intervals": 1},
            ]
            wanted = query.get("username", [""])[0].casefold()
            selected = query.get("state", [""])[0]
            observations = [row for row in observations if (not wanted or row["username"].casefold() == wanted)
                            and (not selected or selected == ("observed" if row["end_reason"] is None else "ended" if row["end_reason"] == "not_observed" else "uncertain"))]
            return self.json({"observations": observations, "next_before": None, "last_sample_at": NOW,
                              "collection_available": True, "sampling_interval_seconds": 30,
                              "coverage_note": "Demonstration observations. First/last seen are samples. Collection gaps and counter resets exclude unmeasured traffic; these are not exact connection events or full session totals."})
        if path == "/api/access-policies":
            return self.json({"routeros_available": True, "base_profiles": ["team", "mobile"], "policies": [{"id": "preview-standard", "name": "Standard", "base_profile": "team", "profile_name": "vp-policy-preview", "upload_mbps": 20, "download_mbps": 100, "session_minutes": None, "status": "active"}]})
        if path == "/api/routeros/inventory":
            return self.json({
                "router": {"model": "RB5009", "architecture": "arm64", "version": "7.25.3", "uptime": "14d 06h 28m", "cpu_usage_percent": 7, "memory_used_bytes": 256000000, "memory_total_bytes": 1024000000, "wan_tx_bytes": "243800000000", "wan_rx_bytes": "786200000000"},
                "vpn_users": USERS, "available_profiles": ["team", "mobile"], "active_sessions": SESSIONS,
                "ovpn_servers": [{"name": "OpenVPN", "enabled": True, "protocol": "udp", "port": "1194", "mode": "ip", "tls_version": "1.2", "auth": "sha256", "cipher": "aes128-gcm", "certificate": "server", "default_profile": "team", "requires_client_certificate": False, "portal_ready": True}],
                "certificate_revocation": {"crl_use": True, "crl_download": True, "crl_http_enabled": False}})
        if path == "/api/me/onboarding":
            return self.json({"account_id": "preview-client-account", "profile_revision": "a" * 64})
        if path == "/api/me/vpn-status":
            return self.json({"connected": True, "uptime": "2h 18m"})
        if path == "/api/routeros/openvpn/setup":
            return self.json({"backend_ready": True, "configured": True, "applicable": False, "plan_id": None, "actions": [], "conflicts": [], "notes": ["Preview only. No router is connected and no changes can be applied."]})
        if path.endswith("/devices") or path == "/api/me/devices":
            return self.json({"devices": [], "device_lifecycle_enabled": False})
        if path == "/api/usage":
            today = datetime.now(timezone.utc).date()
            daily = [{"day": str(today - timedelta(days=13-i)), "username": "maya", "upload_bytes": str((i % 5 + 2)*100000000), "download_bytes": str((i % 4 + 3)*850000000)} for i in range(14)]
            return self.json({"users": [{"username": "maya", "upload_bytes": "8600000000", "download_bytes": "63400000000"}, {"username": "studio", "upload_bytes": "3200000000", "download_bytes": "28500000000"}], "daily": daily, "last_sample_at": NOW, "sampling_interval_seconds": 30, "coverage_start": NOW-14*86400, "days": 30, "period": "day"})
        if path == "/api/audit-history":
            events = [{"id": 10-i, "created_at": datetime.fromtimestamp(NOW-i*3600, timezone.utc).isoformat(), "actor": "owner@example.test", "actor_role": "owner", "action": action, "target": target, "outcome": "success", "metadata": None} for i, (action, target) in enumerate([("create_user", "maya"), ("download_profile", "studio"), ("change_user_password", "maya"), ("suspend_user", "travel-phone"), ("sign_in", "owner@example.test")])]
            return self.json({"events": events, "next_cursor": None})
        if path.startswith("/api/"):
            return self.json({"error": "preview_read_only"}, 405)
        return super().do_GET()

    def do_POST(self):
        if urlsplit(self.path).path == "/api/vpn-users/bulk/preview" and self.role() == "owner":
            length = min(int(self.headers.get("Content-Length", "0")), 16384)
            try: body = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeError): return self.json({"error": "preview_invalid"}, 400)
            rows = [{"username": str(row.get("username", "")), "account_id": "preview-" + str(row.get("username", "")), "valid": True, "error": None} for row in body.get("rows", [])[:25]]
            return self.json({"valid": bool(rows), "rows": rows, "maximum_rows": 25})
        if urlsplit(self.path).path == "/api/session":
            length = min(int(self.headers.get("Content-Length", "0")), 16384)
            try: body = json.loads(self.rfile.read(length))
            except (ValueError, UnicodeError): body = {}
            role = next((name for name in ("owner", "operator", "viewer") if name in str(body.get("identity", ""))), "client")
            return self.json({"authenticated": True, "role": role, "user_id": self.identity(role), "csrf_token": "preview-only"}, cookie=role)
        return self.json({"error": "preview_read_only"}, 405)

    def do_DELETE(self):
        if urlsplit(self.path).path == "/api/session":
            return self.json({"authenticated": False}, cookie="")
        return self.json({"error": "preview_read_only"}, 405)

    def do_PATCH(self):
        return self.json({"error": "preview_read_only"}, 405)

    do_PUT = do_PATCH


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8767)
    args = parser.parse_args()
    print(f"Theme preview: http://127.0.0.1:{args.port}/?screen=login", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), Preview).serve_forever()
