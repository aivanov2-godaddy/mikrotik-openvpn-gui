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
        return "owner" if "preview_role=owner" in cookie else "client" if "preview_role=client" in cookie else None

    def json(self, data, status=200, cookie=None):
        self.payload(json.dumps(data).encode(), "application/json", status, cookie)

    def payload(self, data, content_type, status=200, cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        if cookie is not None:
            self.send_header("Set-Cookie", "preview_role=" + cookie + "; Path=/; SameSite=Strict; HttpOnly")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlsplit(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        if path in ("/", "/index.html"):
            screen = query.get("screen", [""])[0]
            role = screen if screen in ("owner", "client") else "" if screen == "login" else self.role()
            html = (STATIC / "index.html").read_text(encoding="utf-8")
            toolbar = '''<nav aria-label="Design preview screens" style="position:fixed;z-index:10000;bottom:14px;left:50%;transform:translateX(-50%);display:flex;align-items:center;gap:12px;padding:10px 16px;border:1px solid #7283a050;border-radius:30px;background:#0b1124ed;box-shadow:0 6px 30px #0005;color:#bacce5;font:12px system-ui;white-space:nowrap;max-width:96vw"><strong style="font-size:10px;letter-spacing:1px;color:#95e4ff">SAMPLE DATA</strong><a href="/?screen=login">Sign in</a><a href="/?screen=client">Client</a><a href="/?screen=owner">Owner</a></nav>'''
            html = html.replace("</body>", toolbar + "</body>")
            return self.payload(html.encode(), "text/html; charset=utf-8", cookie=role)
        if path == "/api/setup":
            return self.json({"setup_required": False})
        if path in ("/healthz", "/readyz"):
            return self.json({"status": "ready", "database": "ok", "sessions": "ok", "routeros_configured": True, "routeros_connected": True})
        if path in ("/api/session", "/api/csrf"):
            role = self.role()
            return self.json({"authenticated": bool(role), "role": role, "user_id": "owner@example.test" if role == "owner" else "maya" if role else None, "csrf_token": "preview-only"})
        if path == "/api/owner/security/options":
            return self.json({"passkeys_configured": False})
        if path == "/api/owner/security":
            return self.json({"passkeys_configured": False, "recently_authenticated": True, "passkeys": [], "recovery_codes_remaining": 0, "sessions": [{"id": "preview-session", "device": "Preview desktop", "method": "password", "current": True, "created_at": NOW-3600, "last_seen_at": NOW}]})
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
            role = "owner" if "owner" in str(body.get("identity", "")) else "client"
            return self.json({"authenticated": True, "role": role, "user_id": "owner@example.test" if role == "owner" else "maya", "csrf_token": "preview-only"}, cookie=role)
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
