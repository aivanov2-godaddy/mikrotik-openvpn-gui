from __future__ import annotations

import hashlib
import html
import json
import re
import time
from pathlib import Path
from typing import Any

from icons import icon_sprite
from certificate_lifecycle import remaining_seconds as _certificate_remaining_seconds
from security import has_capability, normalize_role, role_label

_VERSIONED_ASSETS = (
    "app.css",
    "app.js",
    "manifest.webmanifest",
    "openvpn-logo.svg",
    "socket.io.min.js",
)


def _asset_version(static_dir: Path | None = None) -> str:
    """Return a content-derived cache key for every versioned UI asset."""
    asset_root = static_dir or Path(__file__).resolve().parent / "static"
    digest = hashlib.sha256()
    for name in _VERSIONED_ASSETS:
        payload = (asset_root / name).read_bytes()
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()[:16]


ASSET_VERSION = _asset_version()


def _icon(name: str, extra_class: str = "") -> str:
    class_name = f"wb-icon {extra_class}".strip()
    return (
        f'<svg class="{html.escape(class_name, quote=True)}" aria-hidden="true" '
        f'focusable="false"><use href="#i-{html.escape(name, quote=True)}"></use></svg>'
    )


def _page(title: str, body: str, *, script: bool = False, csrf: str = "") -> str:
    safe_title = html.escape(title)
    csrf_meta = (
        f'<meta name="csrf-token" content="{html.escape(csrf, quote=True)}">'
        if csrf
        else ""
    )
    script_tag = (
        f'<script src="/static/socket.io.min.js?v={ASSET_VERSION}" defer></script>'
        f'<script src="/static/app.js?v={ASSET_VERSION}" defer></script>'
        if script else ""
    )
    return f"""<!doctype html>
<html lang="en" data-theme="standard">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <meta name="theme-color" content="#121a21">
  <meta name="mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-title" content="VPN Dashboard">
  <link rel="manifest" href="/static/manifest.webmanifest?v={ASSET_VERSION}">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg?v=20260905">
  <link rel="alternate icon" type="image/x-icon" href="/favicon.ico?v=20260905">
  {csrf_meta}
  <title>{safe_title}</title>
  <script>
    (() => {{
      try {{
        const value = localStorage.getItem('vpn-dashboard-theme');
        const theme = ['standard', 'dark', 'light', 'system'].includes(value) ? value : 'standard';
        document.documentElement.dataset.theme = theme;
        document.documentElement.dataset.themeResolved = theme === 'light' || (theme === 'system' && window.matchMedia?.('(prefers-color-scheme: light)').matches) ? 'light' : (theme === 'dark' ? 'dark' : 'standard');
      }} catch (_) {{ /* storage may be disabled; keep the safe default */ }}
    }})();
  </script>
  <link rel="stylesheet" href="/static/app.css?v={ASSET_VERSION}">
  {script_tag}
</head>
<body>{icon_sprite()}{body}</body>
</html>"""


def _bytes(value: Any) -> str:
    amount = max(0, int(value or 0))
    units = ("B", "KB", "MB", "GB", "TB")
    size = float(amount)
    unit = units[0]
    for unit in units:
        if size < 1024 or unit == units[-1]:
            break
        size /= 1024
    precision = 0 if size >= 100 or unit == "B" else 1
    return f"{size:.{precision}f} {unit}"


def _duration(seconds: int) -> str:
    remaining = max(0, int(seconds))
    days, remaining = divmod(remaining, 86400)
    hours, remaining = divmod(remaining, 3600)
    minutes, _ = divmod(remaining, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def _router_uptime(value: Any) -> str:
    raw = str(value or "").strip()
    match = re.fullmatch(
        r"(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?",
        raw,
    )
    if not raw or not match:
        return raw or "unknown"
    weeks, days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    day_total = weeks * 7 + days
    clock = f"{hours:02d}:{minutes:02d}:{seconds:02d}s"
    return f"{day_total}d {clock}" if day_total else clock


def _policy_label(value: Any) -> str:
    return {
        "full-tunnel": "Full tunnel",
        "lan-only": "LAN only",
        "internet-only": "Internet only",
    }.get(str(value), "Full tunnel")


def _expiry_label(value: Any) -> str:
    try:
        timestamp = int(value)
    except (TypeError, ValueError):
        timestamp = 0
    return "Never" if timestamp <= 0 else f"Until {time.strftime('%d %b %H:%M', time.localtime(timestamp))}"


def _quota_label(quota_mb: Any, used_bytes: Any) -> str:
    try:
        quota = int(quota_mb or 0)
    except (TypeError, ValueError):
        quota = 0
    if quota <= 0:
        return "Unlimited"
    quota_label = f"{quota / 1024:g} GB" if quota >= 1024 and quota % 1024 == 0 else f"{quota} MB"
    return f"{_bytes(used_bytes)} / {quota_label}"


def _schedule_label(value: Any) -> str:
    return {
        "always": "Always",
        "weekdays": "Weekdays · 09:00–18:00",
        "daytime": "Every day · 08:00–22:00",
    }.get(str(value), "Always")


def _certificate_expiry(value: Any, now: int | None = None) -> tuple[str, str]:
    """Return a timezone-independent label from RouterOS remaining validity."""
    raw = str(value or "").strip()
    remaining = _certificate_remaining_seconds(raw)
    if remaining is None:
        return ("Expiry unknown", "warning")
    days = (remaining + 86399) // 86400
    if remaining <= 0:
        return ("Expired", "expired")
    if days <= 30:
        return (f"Expires in {days} days", "warning")
    return (f"Valid · {days} days remaining", "")


def evaluate_device_posture(
    devices: list[dict[str, Any]],
    certificates: list[dict[str, Any]],
    current_ca: str,
    *,
    now: int | None = None,
) -> list[dict[str, str]]:
    """Evaluate managed device certificates without changing RouterOS state.

    An inventory match requires the exact certificate identity (RouterOS ID
    and fingerprint) to be present, not revoked, issued by the configured
    current CA, and known to be unexpired.
    This is inventory evidence only; it does not establish CRL enforcement,
    active-session termination, or rejection by a live VPN reconnect.
    """

    certificate_by_name = {
        str(item.get("name", "")): item
        for item in certificates
        if str(item.get("name", "")).strip()
    }
    configured_ca = str(current_ca or "").strip()
    posture: list[dict[str, str]] = []
    for device in devices:
        device_id = str(device.get("id", ""))
        certificate_name = str(device.get("certificate_name", "")).strip()
        certificate = certificate_by_name.get(certificate_name)
        if not certificate:
            state, label, reason = (
                "warning",
                "Needs review",
                "Certificate is not present in the current RouterOS inventory.",
            )
        elif certificate.get("revoked") is True or str(certificate.get("revoked", "")).strip().casefold() in {
            "yes",
            "true",
            "1",
            "on",
        }:
            state, label, reason = "revoked", "Needs review", "Certificate is revoked in RouterOS."
        else:
            authority = str(
                certificate.get("certificate_authority") or certificate.get("ca") or ""
            ).strip()
            if not configured_ca:
                state, label, reason = (
                    "warning",
                    "Needs review",
                    "The configured current CA is unavailable, so the issuer cannot be verified.",
                )
            elif authority != configured_ca:
                issuer = authority or "an unknown CA"
                state, label, reason = (
                    "warning",
                    "Needs review",
                    f"Issued by {issuer}; the configured current CA is {configured_ca}.",
                )
            else:
                expiry_label, _ = _certificate_expiry(certificate.get("expires_after"), now=now)
                if expiry_label == "Expired":
                    state, label, reason = (
                        "expired",
                        "Needs review",
                        "Certificate expiry has passed; live RouterOS rejection was not tested.",
                    )
                elif expiry_label == "Expiry unknown":
                    state, label, reason = (
                        "warning",
                        "Needs review",
                        "Certificate expiry is unavailable or unparseable, so validity cannot be confirmed.",
                    )
                elif expiry_label.startswith("Expires"):
                    state, label, reason = (
                        "warning",
                        "Expiring soon",
                        f"{expiry_label}; issue and test a replacement before retiring this identity.",
                    )
                elif not _certificate_identity_matches(device, certificate):
                    state, label, reason = (
                        "warning",
                        "Needs review",
                        "The stored RouterOS certificate ID or fingerprint does not match the current inventory.",
                    )
                else:
                    state, label, reason = (
                        "approved",
                        "Inventory match",
                        "Present, unrevoked, unexpired, and issued by the configured current CA; live rejection was not tested.",
                    )
        posture.append(
            {
                "device_id": device_id,
                "certificate_name": certificate_name or "—",
                "state": state,
                "label": label,
                "reason": reason,
            }
        )
    return posture


def _certificate_identity_matches(
    device: dict[str, Any], certificate: dict[str, Any]
) -> bool:
    stored_id = str(device.get("certificate_id") or "").strip()
    inventory_id = str(certificate.get("id") or "").strip()
    stored_fingerprint = _normalize_certificate_fingerprint(device.get("fingerprint"))
    inventory_fingerprint = _normalize_certificate_fingerprint(certificate.get("fingerprint"))
    return bool(
        stored_id
        and inventory_id
        and stored_id == inventory_id
        and stored_fingerprint
        and inventory_fingerprint
        and stored_fingerprint == inventory_fingerprint
    )


def _normalize_certificate_fingerprint(value: Any) -> str:
    return "".join(str(value or "").split()).replace(":", "").casefold()


def _used_percent(free: Any, total: Any) -> int:
    total_value = max(0, int(total or 0))
    free_value = max(0, int(free or 0))
    if not total_value:
        return 0
    return max(0, min(100, round((total_value - free_value) * 100 / total_value)))


def _relative_time(timestamp: Any, now: int | None = None) -> str:
    value = int(timestamp or 0)
    if not value:
        return "Never connected"
    seconds = max(0, int(time.time() if now is None else now) - value)
    if seconds < 90:
        return "Just now"
    if seconds < 3600:
        return f"{seconds // 60} minutes ago"
    if seconds < 86400:
        return f"{seconds // 3600} hours ago"
    if seconds < 604800:
        return f"{seconds // 86400} days ago"
    return time.strftime("%d %b %Y", time.localtime(value))


def _session_card(session: dict[str, Any], *, can_terminate: bool = True) -> str:
    session_id = html.escape(str(session.get("id", "")), quote=True)
    session_user = html.escape(str(session.get("name", "Unknown user")) or "Unknown user", quote=True)
    source = html.escape(str(session.get("source_address", "—")) or "—")
    address = html.escape(str(session.get("vpn_address", "—")) or "—")
    uptime = html.escape(str(session.get("uptime", "—")) or "—")
    encoding = html.escape(str(session.get("encoding", "—")) or "—")
    rx_bytes = int(session.get("rx_bytes", 0) or 0)
    tx_bytes = int(session.get("tx_bytes", 0) or 0)
    rx_packets = int(session.get("rx_packets", 0) or 0)
    tx_packets = int(session.get("tx_packets", 0) or 0)
    username = html.escape(str(session.get("name", "Unknown user")) or "Unknown user")
    terminate = (
        f'<button class="terminate-button" type="button" data-terminate data-session-id="{session_id}">{_icon("remove")}<span>Terminate</span></button>'
        if can_terminate
        else '<span class="read-only-note session-read-only">Session control restricted</span>'
    )
    select_session = (
        f'<label class="session-select-control"><input type="checkbox" data-session-select value="{session_id}" aria-label="Select active connection for {session_user}"><span class="sr-only">Select active connection</span></label>'
        if can_terminate and session_id
        else ""
    )
    return f"""
    <article class="session-card" data-session-id="{session_id}" data-session-user="{html.escape(str(session.get('name', '')), quote=True)}" data-rx="{rx_bytes}" data-tx="{tx_bytes}" data-rx-packets="{rx_packets}" data-tx-packets="{tx_packets}">
      <div class="session-main">
        {select_session}
        <div class="live-orb" aria-hidden="true">{_icon('session')}</div>
        <div><strong>{username}</strong><small class="session-state" data-session-state>Connected securely · {encoding}</small></div>
      </div>
      <dl class="session-facts">
        <div><dt>VPN address</dt><dd>{address}</dd></div>
        <div><dt>Source</dt><dd>{source}</dd></div>
        <div><dt>Uptime</dt><dd data-session-uptime>{uptime}</dd></div>
        <div><dt>Traffic</dt><dd><span class="rx-rate" data-rx-rate>↓ 0 bps</span> · <span class="tx-rate" data-tx-rate>↑ 0 bps</span><small class="traffic-totals">↓ {_bytes(rx_bytes)} · ↑ {_bytes(tx_bytes)}</small></dd></div>
      </dl>
      {terminate}
      <div class="session-graphs" data-graph-view="both" aria-label="Live connection traffic">
        <div class="graph-controls" role="group" aria-label="Visible traffic graphs"><span>Show</span><button type="button" data-graph-view="both" aria-pressed="true">Both</button><button type="button" data-graph-view="bytes" aria-pressed="false">Bytes</button><button type="button" data-graph-view="packets" aria-pressed="false">Packets</button></div>
        <section class="traffic-graph" data-graph-type="bytes">
          <header><strong>Byte Graph</strong><span>Live · 5 second samples</span></header>
          <canvas data-byte-graph aria-label="Transmit and receive traffic rate graph">Live byte-rate graph</canvas>
          <div class="graph-legend"><span class="graph-tx"><i></i><strong data-graph-tx-rate>0 bps</strong><small>Tx</small></span><span class="graph-rx"><i></i><strong data-graph-rx-rate>0 bps</strong><small>Rx</small></span></div>
        </section>
        <section class="traffic-graph" data-graph-type="packets">
          <header><strong>Packet Graph</strong><span>Live · 5 second samples</span></header>
          <canvas data-packet-graph aria-label="Transmit and receive packet rate graph">Live packet-rate graph</canvas>
          <div class="graph-legend"><span class="graph-tx"><i></i><strong data-graph-tx-packets>0 p/s</strong><small>Tx Packet</small></span><span class="graph-rx"><i></i><strong data-graph-rx-packets>0 p/s</strong><small>Rx Packet</small></span></div>
        </section>
      </div>
    </article>"""


def login_page(
    error: str = "",
    *,
    dashboard_name: str = "MikroTik OpenVPN GUI",
    router_display_name: str = "RouterOS",
) -> str:
    notice = (
        f'<p class="notice error" role="alert">{html.escape(error)}</p>' if error else ""
    )
    body = f"""
<main class="login-shell">
  <section class="login-card" aria-labelledby="login-title">
    <header class="login-titlebar"><div class="mikrotik-wordmark"><span class="mikrotik-mark">{_icon('logo')}</span><strong>MIKROTIK</strong><span class="brand-host">{html.escape(router_display_name)}</span></div><span>{html.escape(dashboard_name)}</span></header>
    <div class="login-tabs"><span class="active">Connect</span></div>
    <div class="login-content">
    <p class="eyebrow">ROUTEROS CONTROL PLANE</p>
    <h1 id="login-title">Connect to VPN Dashboard</h1>
    <p class="lede">Use the same management credentials as WinBox. Authentication is verified directly by RouterOS.</p>
    {notice}
    <form method="post" action="/login" class="stack">
      <label><span>Login</span><input name="username" autocomplete="username" required maxlength="64" autofocus></label>
      <label><span>Password</span><input type="password" name="password" autocomplete="current-password" required maxlength="256"></label>
      <div class="login-actions"><span class="login-security">{_icon('lock')} Secure RouterOS session</span><button class="primary" type="submit">Connect</button></div>
    </form>
    </div>
    <footer class="login-status"><span class="status-led"></span><span>Secure RouterOS sign-in</span><span>RouterOS 7</span></footer>
  </section>
</main>"""
    return _page(f"{dashboard_name} · Sign in", body)


def dashboard_page(
    *,
    actor: str,
    csrf: str,
    users: list[dict[str, Any]],
    sessions: list[dict[str, Any]],
    admin_sessions: list[dict[str, Any]],
    devices: list[dict[str, Any]],
    connections: list[dict[str, Any]],
    connection_summaries: dict[str, dict[str, Any]],
    certificates: list[dict[str, Any]],
    profile_migrations: dict[str, dict[str, Any]],
    current_ca: str,
    ovpn_server: dict[str, Any],
    warnings: list[str],
    audit: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    policy_templates: list[dict[str, Any]],
    admin_role: str,
    router: dict[str, Any],
    can_reauthenticate: bool = False,
    dashboard_name: str = "MikroTik OpenVPN GUI",
    router_display_name: str = "RouterOS",
    vpn_host: str = "",
    public_ip: str = "",
    router_dns: str = "",
    access_layer_label: str = "Direct HTTPS",
    health: dict[str, Any] | None = None,
    observability: dict[str, Any] | None = None,
) -> str:
    device_counts: dict[str, int] = {}
    for device in devices:
        username = str(device.get("vpn_user", ""))
        device_counts[username] = device_counts.get(username, 0) + 1

    sessions_by_user: dict[str, list[dict[str, Any]]] = {}
    for active in sessions:
        sessions_by_user.setdefault(str(active.get("name", "")), []).append(active)

    normalized_role = normalize_role(admin_role)
    can_manage_users = has_capability(normalized_role, "users.manage")
    can_manage_profiles = has_capability(normalized_role, "profiles.manage")
    can_manage_devices = has_capability(normalized_role, "device.manage")
    can_manage_sessions = has_capability(normalized_role, "session.manage")
    can_manage_alerts = has_capability(normalized_role, "alert.manage")
    can_manage_policies = has_capability(normalized_role, "policies.manage")
    can_manage_security = has_capability(normalized_role, "security.manage")
    can_read_audit = has_capability(normalized_role, "audit.read")
    add_user_button = (
        f'<button class="primary" type="button" data-open-add>{_icon("plus")}<span>Add VPN user</span></button>'
        if can_manage_users
        else '<span class="read-only-note">Read-only RouterOS account</span>'
    )
    add_phone_button = (
        f'<button class="primary wide" type="button" data-open-add>{_icon("plus")} Add a person and phone</button>'
        if can_manage_users
        else '<span class="read-only-note">Read-only RouterOS account · changes are disabled</span>'
    )
    template_options = "".join(
        f'<option value="{html.escape(str(item["id"]), quote=True)}">'
        f'{html.escape(str(item["name"]))} · {html.escape(str(item["group_name"]))}</option>'
        for item in policy_templates
    )
    template_cards = "".join(
        f'''<article class="policy-template" data-policy-template
              data-template-id="{html.escape(str(item["id"]), quote=True)}"
              data-template-name="{html.escape(str(item["name"]), quote=True)}"
              data-template-controls="{html.escape(json.dumps(item["controls"], separators=(",", ":")), quote=True)}">
          <header><div><strong>{html.escape(str(item["name"]))}</strong><small>{html.escape(str(item["group_name"]))}</small></div>
          <span class="{'posture-badge' if item.get("protected") else 'template-custom'}">{'Built in' if item.get("protected") else 'Custom'}</span></header>
          <p>{html.escape(str(item["description"]))}</p>
          <dl><div><dt>Route</dt><dd>{html.escape(_policy_label(item["controls"].get("policy")))}</dd></div><div><dt>Devices</dt><dd>{int(item["controls"].get("max_sessions", 5))}</dd></div><div><dt>Speed</dt><dd>{'Unlimited' if not int(item["controls"].get("rate_limit_kbps", 0)) else str(int(item["controls"].get("rate_limit_kbps", 0)) // 1024) + ' Mbps'}</dd></div></dl>
          <button type="button" class="quiet" data-select-template="{html.escape(str(item["id"]), quote=True)}">Use this template</button>
        </article>'''
        for item in policy_templates
    ) or '<div class="empty"><strong>No policy templates yet</strong></div>'
    rows: list[str] = []
    for user in users:
        name = str(user.get("name", ""))
        user_id = str(user.get("id", ""))
        tags = [str(item) for item in (user.get("tags") or []) if str(item)]
        tags_markup = "".join(f'<span class="user-tag">{html.escape(tag)}</span>' for tag in tags)
        comment = str(user.get("comment", "")) or "No description"
        email = str(user.get("email", "")) or "Email not assigned"
        disabled = bool(user.get("disabled"))
        controls = user.get("controls") or {}
        policy = str(controls.get("policy", "full-tunnel"))
        expiry = int(controls.get("expires_at", 0) or 0)
        max_sessions = max(1, min(5, int(controls.get("max_sessions", 5) or 5)))
        quota_mb = int(controls.get("quota_mb", 0) or 0)
        quota_used = int(controls.get("quota_used_bytes", 0) or 0)
        schedule = str(controls.get("schedule", "always"))
        current_sessions = sessions_by_user.get(name, [])
        connected = bool(current_sessions)
        activity = connection_summaries.get(name, {})
        connection_count = int(activity.get("connection_count", 0) or 0)
        total_bytes = int(activity.get("total_bytes", 0) or 0)
        last_source = str(activity.get("last_source_address", "")) or "No source recorded"
        last_activity = "Connected now" if connected else _relative_time(activity.get("last_seen_at"))
        access_health = "Suspended" if disabled else ("Online" if connected else ("Ready · never used" if not connection_count else "Ready"))
        action_parts = []
        if can_manage_profiles:
            action_parts.extend([
                f'<button type="button" data-profile>{_icon("plus")}<span>Add another device</span></button>',
                f'<button type="button" data-download-profile>{_icon("download")}<span>Issue new profile (.zip)</span></button>',
                f'<button type="button" data-qr-profile>{_icon("qr")}<span>Issue profile by QR</span></button>',
            ])
        if can_manage_users:
            access_action = (
                f'<button type="button" class="restore-item" data-restore>{_icon("enable")}<span>Restore access</span></button>'
                if disabled
                else f'<button type="button" class="danger-item" data-suspend>{_icon("disable")}<span>Suspend access now</span></button>'
            )
            action_parts.extend([
                f'<button type="button" data-duplicate>{_icon("copy")}<span>Add similar user</span></button>',
                access_action,
                f'<button type="button" data-edit>{_icon("edit")}<span>Edit user</span></button>',
                f'<button type="button" class="danger-item" data-delete>{_icon("trash")}<span>Remove user</span></button>',
            ])
        if action_parts:
            action_markup = "".join(action_parts)
        else:
            action_markup = '<span class="read-only-menu">Read-only access</span>'
        rows.append(
            f"""
        <article class="user-card" data-user-id="{html.escape(user_id, quote=True)}" data-user-name="{html.escape(name, quote=True)}" data-user-comment="{html.escape(comment, quote=True)}" data-user-email="{html.escape(email, quote=True)}" data-user-disabled="{'true' if disabled else 'false'}" data-user-connected="{'true' if connected else 'false'}" data-user-tags="{html.escape(','.join(tags), quote=True)}" data-user-policy="{html.escape(policy, quote=True)}" data-user-expires="{expiry}" data-user-max-sessions="{max_sessions}" data-user-rate-limit="{int(controls.get('rate_limit_kbps', 0) or 0)}" data-user-dns="{html.escape(str(controls.get('dns_mode', 'router')), quote=True)}" data-user-notifications="{'true' if controls.get('notifications', True) else 'false'}" data-user-quota="{quota_mb}" data-user-schedule="{html.escape(schedule, quote=True)}" data-user-template-id="{html.escape(str((user.get('template') or {}).get('id', '')), quote=True)}">
           <header class="user-card-header">
             <div class="identity">
               <label class="bulk-user-select"><input type="checkbox" data-user-select aria-label="Select {html.escape(name, quote=True)}"></label>
               <span class="avatar">{html.escape((name[:1] or "?").upper())}</span>
               <div class="identity-copy"><div class="identity-title"><strong>{html.escape(name)}</strong><span class="account-badge {'disabled' if disabled else 'enabled'}" data-account-status>{'Disabled' if disabled else 'Enabled'}</span></div><small>{html.escape(comment)}</small><small class="identity-email">{html.escape(email)}</small>{f'<div class="user-tags">{tags_markup}</div>' if tags_markup else ''}</div>
            </div>
            <button class="connection-badge {'online' if connected else 'offline'}" type="button" data-connection-status {'data-view-target="live-sessions"' if connected else 'disabled'}><i></i><span>{'Connected' if connected else 'Offline'}</span></button>
            <div class="profile-count"><strong>{device_counts.get(name, 0)}</strong><span>managed profile{'s' if device_counts.get(name, 0) != 1 else ''}</span></div>
            <details class="action-menu">
              <summary aria-label="Actions for {html.escape(name, quote=True)}">{_icon('menu')}<span>Actions</span>{_icon('chevron', 'chevron')}</summary>
              <div class="action-popover">
                <button type="button" data-copy-username>{_icon('copy')}<span>Copy username</span></button>
                {action_markup}
              </div>
            </details>
          </header>
          <details class="user-activity-disclosure"><summary>Account details</summary><div class="user-activity" aria-label="Activity summary for {html.escape(name, quote=True)}">
            <div><span>Access health</span><strong class="{'activity-suspended' if disabled else ('activity-online' if connected else '')}">{html.escape(access_health)}</strong></div>
            <div><span>Last activity</span><strong>{html.escape(last_activity)}</strong></div>
            <div><span>Connections</span><strong>{connection_count}</strong></div>
            <div><span>Transferred</span><strong>{html.escape(_bytes(total_bytes))}</strong></div>
            <div><span>Last source</span><strong class="mono-value">{html.escape(last_source)}</strong></div>
            <div><span>Policy</span><strong>{html.escape(_policy_label(policy))}</strong></div>
            <div><span>Access expires</span><strong>{html.escape(_expiry_label(expiry))}</strong></div>
            <div><span>Data quota</span><strong>{html.escape(_quota_label(quota_mb, quota_used))}</strong></div>
            <div><span>Schedule</span><strong>{html.escape(_schedule_label(schedule))}</strong></div>
            <div><span>Concurrent devices</span><strong>{max_sessions}</strong></div>
            <div><span>Policy group</span><strong>{html.escape(str((user.get('template') or {}).get('group_name', 'Custom')))}</strong></div>
          </div></details>
        </article>"""
        )
    user_markup = "".join(rows) or """
      <div class="empty"><span>{_icon('users')}</span><strong>No OpenVPN users yet</strong><p>Create your first identity and download its device profile.</p></div>"""

    live_session_markup = "".join(_session_card(item, can_terminate=can_manage_sessions) for item in sessions)
    if not live_session_markup:
        live_session_markup = f"""
        <div class="empty session-empty"><span>{_icon('session')}</span><strong>No devices connected</strong><p>Connections will appear here automatically. Nothing needs to be refreshed manually.</p></div>"""

    session_bulk_controls = """
        <section class="session-bulk-panel" data-session-bulk-controls aria-label="Bulk connection actions">
          <div class="session-bulk-toolbar">
            <label class="session-select-all"><input type="checkbox" data-session-select-all disabled><span>Select all active connections</span></label>
            <span class="muted-label" data-session-selection-count role="status" aria-live="polite">0 selected</span>
            <button type="button" class="quiet" data-session-selection-clear disabled>Clear selection</button>
            <button type="button" class="quiet" data-session-review-selected disabled>Review selected disconnects</button>
          </div>
          <p class="session-bulk-status" data-session-bulk-status role="status" aria-live="polite">Each selected connection is reviewed and confirmed separately.</p>
          <section class="session-bulk-review" data-session-bulk-review hidden tabindex="-1" aria-label="Sequential connection review">
            <h2>Review selected disconnects one at a time</h2>
            <p>Every connection is rechecked in RouterOS and uses its own reason, typed confirmation, and one-use review. Nothing is disconnected as a batch.</p>
            <ol data-session-bulk-review-list></ol>
            <p data-session-bulk-progress role="status" aria-live="polite"></p>
            <div class="session-bulk-review-actions">
              <button type="button" class="quiet" data-session-review-next disabled>Review next session</button>
              <button type="button" class="quiet" data-session-review-cancel>Cancel remaining reviews</button>
            </div>
          </section>
        </section>""" if can_manage_sessions else ""

    now = int(time.time())
    connection_rows: list[str] = []
    for item in connections:
        connected_at = int(item.get("connected_at", 0) or 0)
        disconnected_at = int(item.get("disconnected_at", 0) or 0)
        live = not disconnected_at
        ended_at = disconnected_at or int(item.get("last_seen_at", now) or now)
        username = str(item.get("vpn_user", "")) or "Unknown"
        source_address = str(item.get("source_address", "")) or "—"
        vpn_address = str(item.get("vpn_address", "")) or "—"
        encoding = str(item.get("encoding", "")) or "—"
        connected_text = time.strftime("%d %b %Y · %H:%M", time.localtime(connected_at))
        end_text = "Connected now" if live else time.strftime("%d %b %Y · %H:%M", time.localtime(disconnected_at))
        traffic = int(item.get("rx_bytes", 0) or 0) + int(item.get("tx_bytes", 0) or 0)
        search_text = f"{username} {source_address} {vpn_address} {encoding} {connected_text} {end_text}"
        session_id = html.escape(str(item.get("session_id", "")), quote=True)
        connection_rows.append(
            f"""<tr data-connection-row data-router-session-id="{session_id}" data-history-live="{'true' if live else 'false'}" data-connected-at="{connected_at}" data-connection-search="{html.escape(search_text.lower(), quote=True)}">
              <td><span class="history-action"><i class="audit-icon{' live' if live else ''}"></i><strong>{html.escape(username)}</strong></span></td>
              <td><time>{html.escape(connected_text)}</time><small class="table-secondary">{html.escape(end_text)}</small></td>
              <td>{html.escape(_duration(ended_at - connected_at))}</td>
              <td><span class="address-pair"><strong>{html.escape(source_address)}</strong><small>{html.escape(vpn_address)} VPN</small></span></td>
              <td>{html.escape(_bytes(traffic))}<small class="table-secondary">{html.escape(encoding)}</small></td>
              <td><span class="history-status{' connected' if live else ''}">{'Connected' if live else 'Ended'}</span></td>
            </tr>"""
        )
    connection_markup = "".join(connection_rows) or '<tr><td colspan="6" class="table-empty">No connection history has been recorded yet.</td></tr>'

    action_labels = {
        "login": "Signed in",
        "user.create": "Created VPN user",
        "user.duplicate": "Copied VPN user",
        "user.update": "Updated VPN user",
        "user.suspend": "Suspended VPN access",
        "user.restore": "Restored VPN access",
        "user.delete": "Removed VPN user",
        "profile.create": "Added device profile",
        "profile.migrate": "Issued replacement profile",
        "session.terminate": "Disconnected device",
        "session.multiple_sources": "Detected multiple active sources",
        "login.failure": "Failed dashboard sign-in",
        "login.denied": "Dashboard sign-in lacks RouterOS permission",
        "login.rate_limited": "Rate-limited dashboard sign-in",
        "role.assigned": "Assigned administrator role",
        "role.denied": "Denied role capability",
        "session.revoked": "Revoked dashboard session",
        "admin-session.reauth.failed": "Failed administrator re-authentication",
        "admin-session.reauth.denied": "Administrator re-authentication lacks RouterOS permission",
        "admin-session.reauth.rate_limited": "Rate-limited administrator re-authentication",
        "admin-session.reauth.success": "Verified administrator re-authentication",
        "admin-session.reauth.unavailable": "Administrator re-authentication unavailable",
        "admin-account-sessions.reauth.failed": "Failed account-session re-authentication",
        "admin-account-sessions.reauth.denied": "Account-session re-authentication lacks RouterOS permission",
        "admin-account-sessions.reauth.rate_limited": "Rate-limited account-session re-authentication",
        "admin-account-sessions.reauth.success": "Verified account-session re-authentication",
        "admin-account-sessions.reauth.unavailable": "Account-session re-authentication unavailable",
        "admin-account-sessions.revoke.denied": "Denied account-session revocation",
        "admin-account-sessions.revoke": "Signed out account dashboard sessions",
        "session.reauth.denied": "Re-authentication lacks RouterOS permission",
        "session.revoke-others.reauth.denied": "Session revocation lacks RouterOS permission",
        "checkpoint.create": "Created safety checkpoint",
        "user.expire": "Expired VPN access",
        "session.limit": "Applied connection limit",
        "user.auto_disable": "Applied automatic access restriction",
        "user.auto_restore": "Restored scheduled access",
        "alert.acknowledge": "Acknowledged alert",
    }
    audit_rows: list[str] = []
    for item in audit:
        when = time.strftime("%d %b %Y · %H:%M", time.localtime(int(item.get("created_at", 0))))
        raw_action = str(item.get("action", ""))
        action = action_labels.get(raw_action, raw_action.replace(".", " ").title())
        status = str(item.get("status", "success"))
        prefix = raw_action.split(".", 1)[0].casefold()
        category = {
            "user": "access",
            "profile": "devices",
            "device": "devices",
            "session": "sessions",
            "admin": "security",
            "auth": "security",
            "security": "security",
            "alert": "alerts",
            "deployment": "system",
            "health": "system",
            "backup": "system",
            "setup": "system",
        }.get(prefix, "other")
        try:
            details = json.loads(str(item.get("details", "{}")))
        except (TypeError, ValueError, json.JSONDecodeError):
            details = {}
        detail_items = "".join(
            f"<li><span>{html.escape(str(key).replace('_', ' ').title())}</span><strong>{html.escape(str(value))}</strong></li>"
            for key, value in details.items()
        ) or "<li><span>Details</span><strong>—</strong></li>"
        target = str(item.get("target", "")) or "—"
        actor_name = str(item.get("actor", "")) or "system"
        search_text = f"{when} {action} {target} {actor_name} {status} {details}"
        audit_rows.append(
            f"""<tr data-history-row data-history-category="{category}" data-history-outcome="{'success' if status.casefold() == 'success' else 'issue'}" data-history-created="{int(item.get('created_at', 0) or 0)}" data-history-search="{html.escape(search_text.lower(), quote=True)}">
              <td><time>{html.escape(when)}</time></td>
              <td><span class="history-action"><i class="audit-icon {html.escape(status, quote=True)}"></i><strong>{html.escape(action)}</strong></span></td>
              <td>{html.escape(target)}</td><td>{html.escape(actor_name)}</td>
              <td><span class="history-status {html.escape(status, quote=True)}">{html.escape(status.title())}</span></td>
              <td><ul class="history-details">{detail_items}</ul></td>
            </tr>"""
        )
    audit_markup = "".join(audit_rows) or '<tr><td colspan="6" class="table-empty">No changes have been recorded yet.</td></tr>'

    alert_rows = []
    for alert in alerts:
        alert_id = int(alert.get("id", 0) or 0)
        severity = str(alert.get("severity", "info"))
        title = str(alert.get("title", "VPN alert"))
        details = str(alert.get("details", ""))
        created_at = int(alert.get("created_at", 0) or 0)
        last_seen_at = int(alert.get("last_seen_at", created_at) or created_at)
        first_seen = time.strftime("%d %b %Y · %H:%M", time.localtime(created_at))
        last_seen = time.strftime("%d %b %Y · %H:%M", time.localtime(last_seen_at))
        last_seen_iso = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(last_seen_at))
        occurrence_count = max(1, int(alert.get("occurrence_count", 1) or 1))
        recurrence = (
            f'<small class="alert-meta">Seen {occurrence_count} times</small>'
            if occurrence_count > 1 else ""
        )
        acknowledge = (
            f'<button type="button" class="table-action" data-alert-ack="{alert_id}">Acknowledge</button>'
            if can_manage_alerts else '<span class="muted-label">Read-only</span>'
        )
        alert_rows.append(
            f'<li class="alert-item {html.escape(severity, quote=True)}" data-alert-id="{alert_id}"><i></i><div><strong>{html.escape(title)}</strong><small>{html.escape(details)}</small>{recurrence}</div><time datetime="{html.escape(last_seen_iso, quote=True)}" aria-label="Last seen {html.escape(last_seen, quote=True)}, first seen {html.escape(first_seen, quote=True)}" title="First seen {html.escape(first_seen, quote=True)}">{html.escape(last_seen)}</time>{acknowledge}</li>'
        )
    alert_markup = "".join(alert_rows) or '<li class="alert-empty">No active alerts. Automated checks will appear here when action is needed.</li>'

    user_ids = {str(item.get("name", "")): str(item.get("id", "")) for item in users}
    device_posture = evaluate_device_posture(devices, certificates, current_ca)
    posture_by_device_id = {item["device_id"]: item for item in device_posture}
    matched_devices = sum(item["state"] == "approved" for item in device_posture)
    review_devices = len(device_posture) - matched_devices
    device_rows: list[str] = []
    for device in devices:
        owner = str(device.get("vpn_user", "")) or "—"
        device_name = str(device.get("device_name", "")) or "Unnamed device"
        certificate = str(device.get("certificate_name", "")) or "—"
        fingerprint = str(device.get("fingerprint", "")) or "—"
        short_fingerprint = fingerprint if len(fingerprint) <= 24 else f"{fingerprint[:12]}…{fingerprint[-8:]}"
        created = time.strftime("%d %b %Y", time.localtime(int(device.get("created_at", 0))))
        posture = posture_by_device_id.get(
            str(device.get("id", "")),
            {
                "state": "warning",
                "label": "Needs review",
                "reason": "Device posture could not be evaluated.",
            },
        )
        posture_class = "" if posture["state"] == "approved" else f" {posture['state']}"
        device_actions = []
        if can_manage_profiles:
            device_actions.append(
                f'<button type="button" class="table-action" data-create-device data-user-id="{html.escape(user_ids.get(owner, ""), quote=True)}" data-user-name="{html.escape(owner, quote=True)}">{_icon("plus")}<span>Add another device</span></button>'
            )
        if can_manage_devices:
            device_actions.append(
                f'<button type="button" class="table-action danger" data-device-revoke data-device-id="{html.escape(str(device.get("id", "")), quote=True)}" data-device-name="{html.escape(device_name, quote=True)}">{_icon("remove")}<span>Revoke device</span></button>'
            )
        device_action_markup = "".join(device_actions) or '<span class="muted-label">Read-only</span>'
        device_rows.append(
            f"""<tr>
              <td><span class="device-name">{_icon('device')}<span><strong>{html.escape(device_name)}</strong><small>{html.escape(owner)}</small></span></span></td>
              <td><span class="device-status{posture_class}" title="{html.escape(posture['reason'], quote=True)}"><i></i>{html.escape(posture['label'])}<small class="table-secondary">{html.escape(posture['reason'])}</small></span></td>
              <td><strong class="certificate-name">{html.escape(certificate)}</strong><small class="fingerprint">{html.escape(short_fingerprint)}</small></td>
              <td>{html.escape(created)}</td>
              <td>{device_action_markup}</td>
            </tr>"""
        )
    device_markup = "".join(device_rows) or f'<tr><td colspan="5" class="table-empty">{_icon("device")}<strong>No dashboard-managed devices yet</strong><span>Add a device from the OpenVPN Users page.</span><button type="button" class="primary" data-view-target="vpn-users">Open users</button></td></tr>'

    posture_panel = f"""<section class="panel posture-overview" aria-label="Device posture summary">
      <div class="panel-heading"><div>{_icon('shield')}<span><strong>Device posture</strong><small>Read-only certificate checks for every managed profile</small></span></div><span class="posture-badge">RouterOS inventory</span></div>
      <div class="posture-metrics"><div class="posture-metric approved"><strong>{matched_devices}</strong><span>Inventory match</span><small>Current CA · not revoked · unexpired</small></div><div class="posture-metric warning"><strong>{review_devices}</strong><span>Needs review</span><small>Missing, revoked, expired, expiring, or unknown</small></div></div>
      <p class="posture-overview-note">An inventory match confirms only that the certificate is present, unrevoked, unexpired, and issued by <strong>{html.escape(current_ca or 'the configured current CA')}</strong>. It does not prove CRL enforcement, disconnect an active VPN session, or verify rejection on reconnect. These posture checks are read-only; any issue or retirement action is separately reviewed and verified.</p>
    </section>"""

    devices_by_certificate = {
        str(item.get("certificate_name", "")): item for item in devices
        if item.get("certificate_name")
    }
    certificate_rows: list[str] = []
    migration_rows: list[str] = []
    replacement_source_count = 0
    tracked_replacement_count = 0
    for certificate in certificates:
        certificate_name = str(certificate.get("name", "")) or "—"
        metadata = devices_by_certificate.get(certificate_name, {})
        common_name = str(certificate.get("common_name", "")) or "—"
        owner = str(metadata.get("vpn_user", ""))
        if not owner:
            owner = next(
                (
                    str(user.get("name", ""))
                    for user in users
                    if common_name.startswith(f"{str(user.get('name', ''))}-")
                ),
                "RouterOS",
            )
        device_label = str(metadata.get("device_name", "")) or "Existing client profile"
        fingerprint = str(certificate.get("fingerprint", "")) or "—"
        short_fingerprint = fingerprint if len(fingerprint) <= 30 else f"{fingerprint[:14]}…{fingerprint[-10:]}"
        expiry = str(certificate.get("invalid_after", "")) or str(certificate.get("expires_after", "")) or "Unknown"
        revoked = bool(certificate.get("revoked"))
        certificate_authority = str(certificate.get("certificate_authority", ""))
        legacy = bool(current_ca and certificate_authority and certificate_authority != current_ca)
        migration = profile_migrations.get(certificate_name)
        lifecycle_label, lifecycle_state = _certificate_expiry(certificate.get("expires_after"))
        managed_expiring_device = bool(
            metadata.get("id")
            and owner in user_ids
            and str(certificate.get("id", "")).strip()
            and str(certificate.get("fingerprint", "")).strip()
            and str(metadata.get("certificate_id", "")) == str(certificate.get("id", ""))
            and str(metadata.get("fingerprint", "")) == str(certificate.get("fingerprint", ""))
            and not revoked
            and (lifecycle_state == "expired" or lifecycle_label.startswith("Expires in "))
        )
        if (legacy and not revoked) or migration or managed_expiring_device:
            replacement_source_count += 1
            if migration:
                tracked_replacement_count += 1
                replacement_name = html.escape(str(migration.get("replacement_certificate_name", "")))
                if revoked:
                    retirement_state = str(migration.get("retirement_state", ""))
                    if retirement_state == "partial":
                        migration_status = "Old identity revoked; replacement needs review"
                        migration_action = '<span class="muted-label">Partial · review required</span>'
                        migration_detail = (
                            f'<small class="table-secondary">Replacement: {replacement_name}. '
                            "RouterOS confirmed the old certificate revoked, but the replacement could not be confirmed at read-back. "
                            "Verify or issue a valid replacement before reconnecting.</small>"
                        )
                    elif retirement_state == "verified":
                        reconnect_result = str(migration.get("reconnect_result", ""))
                        reconnect_actor = html.escape(str(migration.get("reconnect_tested_by") or "operator"))
                        if reconnect_result == "connected":
                            migration_status = "Old profile connected after revocation · investigate"
                            reconnect_detail = (
                                f"Operator {reconnect_actor} reported that the old profile connected on a fresh attempt. "
                                "Treat this as a security warning. RouterOS confirms certificate state but cannot attribute a live session to a certificate."
                            )
                        elif reconnect_result == "rejected":
                            migration_status = "Old profile rejected on reported fresh reconnect"
                            reconnect_detail = (
                                f"Operator {reconnect_actor} reported rejection on a fresh attempt. "
                                "This is not independent proof of CRL enforcement; RouterOS cannot attribute a session to a certificate."
                            )
                        else:
                            migration_status = "Old identity revoked; replacement verified at retirement"
                            reconnect_detail = (
                                "No certificate-specific reconnect result is verified. RouterOS cannot attribute a live session to a certificate."
                            )
                        migration_action = '<span class="muted-label">Reconnect outcome not verifiable here</span>'
                        migration_detail = (
                            f'<small class="table-secondary">Replacement: {replacement_name}. '
                            "RouterOS confirmed the replacement active at revocation read-back. "
                            f'{reconnect_detail} '
                            "Historical reports are operator-provided, not independently verified.</small>"
                        )
                    else:
                        migration_status = "Old identity revoked; replacement status unknown"
                        migration_action = '<span class="muted-label">Review replacement</span>'
                        migration_detail = (
                            f'<small class="table-secondary">Replacement: {replacement_name}. '
                            "RouterOS reports the old certificate revoked; verify the replacement and reconnect behavior separately.</small>"
                        )
                elif migration.get("tested_at") and migration.get("tested_with_active_session"):
                    migration_status = "Replacement test confirmed by operator"
                    migration_detail = (
                        f'<small class="table-secondary">Replacement: {replacement_name}. '
                        f'Test marked by {html.escape(str(migration.get("tested_by") or "operator"))} while RouterOS showed this VPN user connected. '
                        "RouterOS cannot identify which client certificate that session used.</small>"
                    )
                    device_id = str(metadata.get("id", ""))
                    migration_action = (
                        f'<button type="button" class="table-action danger" data-device-revoke '
                        f'data-device-id="{html.escape(device_id, quote=True)}" '
                        f'data-device-name="{html.escape(device_label, quote=True)}">'
                        f'{_icon("remove")}<span>Review old-certificate revocation</span></button>'
                        if can_manage_devices and device_id else (
                            f'<button type="button" class="table-action danger" data-device-revoke '
                            f'data-revoke-kind="legacy" data-device-id="{html.escape(certificate_name, quote=True)}" '
                            f'data-device-name="{html.escape(certificate_name, quote=True)}">'
                            f'{_icon("remove")}<span>Review old-certificate revocation</span></button>'
                            if can_manage_devices else '<span class="muted-label">Read-only</span>'
                        )
                    )
                elif migration.get("imported_at"):
                    migration_status = "Replacement imported; test pending" if not migration.get("tested_at") else "Replacement test needs a live-session check"
                    migration_detail = (
                        f'<small class="table-secondary">Replacement: {replacement_name}. '
                        f'Import marked by {html.escape(str(migration.get("imported_by") or "operator"))}. '
                        "After marking the import, reconnect with the replacement profile, then confirm while RouterOS shows a new session for this VPN user. Existing sessions do not count; RouterOS still cannot identify the session certificate.</small>"
                    )
                    migration_action = (
                        f'<button type="button" class="table-action" data-migration-step="tested" '
                        f'data-legacy-certificate="{html.escape(certificate_name, quote=True)}">'
                        "Confirm live replacement test</button>"
                        if can_manage_profiles else '<span class="muted-label">Read-only</span>'
                    )
                else:
                    migration_status = "Replacement issued; import pending"
                    migration_detail = (
                        f'<small class="table-secondary">New identity: {replacement_name}. '
                        "Import it on the VPN device first; this step does not revoke the existing certificate.</small>"
                    )
                    migration_action = (
                        f'<button type="button" class="table-action" data-migration-step="imported" '
                        f'data-legacy-certificate="{html.escape(certificate_name, quote=True)}">'
                        "Confirm replacement imported</button>"
                        if can_manage_profiles else '<span class="muted-label">Read-only</span>'
                    )
            elif legacy and owner in user_ids:
                migration_status = "Replacement needed"
                migration_action = (
                    f'<button type="button" class="table-action" data-migrate-profile '
                    f'data-user-id="{html.escape(user_ids[owner], quote=True)}" '
                    f'data-user-name="{html.escape(owner, quote=True)}" '
                    f'data-legacy-certificate="{html.escape(certificate_name, quote=True)}" '
                    f'data-legacy-device="{html.escape(device_label, quote=True)}" '
                    'data-replacement-type="migration">'
                    f'{_icon("refresh")}<span>Issue replacement</span></button>'
                    if can_manage_profiles else '<span class="muted-label">Read-only</span>'
                )
                migration_detail = ""
            elif managed_expiring_device:
                migration_status = (
                    "Expired · renewal recommended"
                    if lifecycle_state == "expired" else "Renewal recommended"
                )
                migration_detail = (
                    f'<small class="table-secondary">{html.escape(lifecycle_label)}. '
                    "Issue a replacement under the configured CA, import and test it, then separately review retirement. "
                    "Issuance does not revoke this certificate; an expired certificate may already be unusable.</small>"
                )
                migration_action = (
                    f'<button type="button" class="table-action" data-migrate-profile '
                    f'data-user-id="{html.escape(user_ids[owner], quote=True)}" '
                    f'data-user-name="{html.escape(owner, quote=True)}" '
                    f'data-legacy-certificate="{html.escape(certificate_name, quote=True)}" '
                    f'data-legacy-device="{html.escape(device_label, quote=True)}" '
                    'data-replacement-type="renewal">'
                    f'{_icon("refresh")}<span>Renew certificate</span></button>'
                    if can_manage_profiles else '<span class="muted-label">Read-only</span>'
                )
            else:
                migration_status = "Match owner manually"
                migration_action = '<span class="muted-label">No matching VPN user</span>'
                migration_detail = ""
            status_class = (
                "warning"
                if migration and migration.get("reconnect_result") in {"connected", "rejected"}
                else "approved" if revoked else "warning"
            )
            migration_rows.append(
                f'''<tr><td><strong>{html.escape(certificate_name)}</strong><small class="table-secondary">{html.escape(device_label)}</small></td>
                <td><strong>{html.escape(owner)}</strong><small class="table-secondary">Issued by {html.escape(certificate_authority or 'previous CA')}</small></td>
                <td><span class="device-status {status_class}"><i></i>{html.escape(migration_status)}</span>{migration_detail}</td><td>{migration_action}</td></tr>'''
            )
        certificate_state = "revoked" if revoked else lifecycle_state
        certificate_state_label = "Revoked" if revoked else lifecycle_label
        certificate_rows.append(
            f"""<tr>
              <td><span class="device-name">{_icon('certificate')}<span><strong>{html.escape(certificate_name)}</strong><small>{html.escape(common_name)}</small></span></span></td>
              <td><strong>{html.escape(owner)}</strong><small class="table-secondary">{html.escape(device_label)}</small></td>
              <td><span class="device-status {html.escape(certificate_state, quote=True)}"><i></i>{html.escape(certificate_state_label)}</span></td>
              <td><strong>{html.escape(expiry)}</strong><small class="table-secondary">{html.escape(certificate_state_label)}</small></td>
              <td><span class="fingerprint">{html.escape(short_fingerprint)}</span></td>
            </tr>"""
        )
    certificate_markup = "".join(certificate_rows) or '<tr><td colspan="5" class="table-empty">No OpenVPN client certificates were found.</td></tr>'
    migration_markup = "".join(migration_rows) or '<tr><td colspan="4" class="table-empty">No expiring managed devices or previous-CA profiles need a staged replacement.</td></tr>'

    version = html.escape(str(router.get("version", "unknown")))
    board = html.escape(str(router.get("board-name", "MikroTik")))
    actor_safe = html.escape(actor)
    active_users = len({str(item.get("name", "")) for item in sessions})
    rx_total = sum(int(item.get("rx_bytes", 0) or 0) for item in sessions)
    tx_total = sum(int(item.get("tx_bytes", 0) or 0) for item in sessions)
    cpu_load = max(0, min(100, int(router.get("cpu-load", 0) or 0)))
    memory_used = _used_percent(router.get("free-memory"), router.get("total-memory"))
    storage_used = _used_percent(router.get("free-hdd-space"), router.get("total-hdd-space"))
    uptime = _router_uptime(router.get("uptime", "unknown"))
    server_enabled = bool(ovpn_server.get("enabled"))
    client_certificates = bool(ovpn_server.get("require_client_certificate"))
    strong_cipher = "aes256-gcm" in str(ovpn_server.get("cipher", "")).lower()
    tls_restricted = str(ovpn_server.get("tls_version", "")).lower() == "only-1.2"
    full_tunnel = "def1" in str(ovpn_server.get("redirect_gateway", "")).lower()
    dashboard_name_safe = html.escape(dashboard_name)
    router_display_name_safe = html.escape(router_display_name)
    vpn_host_safe = html.escape(vpn_host or "not configured")
    endpoint_ip = public_ip or "Unavailable"
    endpoint_copy_value = f"Public IP: {endpoint_ip}"
    endpoint_copy = (
        f'<div class="vpn-endpoint"><span>Public IP address</span><code>{html.escape(endpoint_ip)}</code>'
        f'<button type="button" class="table-action" data-copy-vpn-endpoint="{html.escape(endpoint_copy_value, quote=True)}">{_icon("copy")}<span>Copy endpoint</span></button></div>'
        if vpn_host
        else '<div class="vpn-endpoint"><span>Public endpoint</span><strong>Not configured</strong></div>'
    )
    router_dns_safe = html.escape(router_dns or "not configured")
    access_layer = html.escape(access_layer_label)
    backup_action = (
        f'<a class="quiet" href="/api/backups/metadata.zip">{_icon("download")}<span>Download backup</span></a>'
        if has_capability(normalized_role, "backup.manage")
        else '<span class="muted-label">Backup controls restricted</span>'
    )
    warning_markup = ""
    if warnings:
        warning_items = "".join(f"<li>{html.escape(item)}</li>" for item in warnings)
        warning_markup = f"""<section class="degraded-notice" role="status">{_icon('refresh')}<div><strong>You are connected, but some RouterOS data could not be loaded.</strong><ul>{warning_items}</ul><small>Refresh the page to try again. Your login remains active.</small></div></section>"""
    alert_markup_panel = f'<section class="panel alerts-panel" data-alert-panel data-can-manage-alerts="{"true" if can_manage_alerts else "false"}"{" hidden" if not alerts else ""}><div class="panel-heading"><div>{_icon("shield")}<span><strong>Security and access alerts</strong><small>Automated checks from the dashboard control plane</small></span></div><span class="muted-label" data-alert-count>{len(alerts)} open</span></div><ul class="alert-list" data-alert-list>{alert_markup}</ul></section>'
    health = health or {"overall": "unavailable", "checks": []}
    health_checks = list(health.get("checks") or [])
    health_counts = {state: sum(1 for item in health_checks if item.get("status") == state) for state in ("healthy", "warning", "unavailable")}
    health_overall = str(health.get("overall", "unavailable"))
    health_overall_label = {"healthy": "Operational", "warning": "Attention needed", "unavailable": "Unavailable"}.get(health_overall, "Unavailable")
    health_rows = "".join(
        f'''<article class="service-health-check {html.escape(str(item.get("status", "unavailable")), quote=True)}"><span class="health-check-led" aria-hidden="true"></span><div><strong>{html.escape(str(item.get("name", "Health check")))}</strong><small>{html.escape(str(item.get("impact", "")))}</small><p><b>Safe next step:</b> {html.escape(str(item.get("remediation", "No action needed.")))}</p></div></article>'''
        for item in health_checks
    ) or '<div class="empty"><strong>No health data is available yet.</strong><span>Refresh this view to check the current router state.</span></div>'

    observability = observability or {}
    current_release = observability.get("current") or {}
    rollback = observability.get("rollback") or {}
    deployment_events = list(observability.get("deployments") or [])
    deployment_rows = []
    for event in deployment_events:
        event_time = time.strftime("%d %b %Y · %H:%M", time.localtime(int(event.get("created_at", 0) or 0)))
        event_status = str(event.get("status", "unknown"))
        event_revision = str(event.get("revision", "unknown"))
        short_revision = event_revision if len(event_revision) <= 16 else f"{event_revision[:12]}…"
        deployment_rows.append(
            f'<tr><td><time>{html.escape(event_time)}</time></td><td><span class="history-status {html.escape(event_status, quote=True)}">{html.escape(event_status.title())}</span></td><td><strong>{html.escape(str(event.get("version", "unknown")))}</strong><small class="table-secondary mono-value" title="{html.escape(event_revision, quote=True)}">{html.escape(short_revision)}</small></td><td>{html.escape(str(event.get("channel", "runtime")))}</td></tr>'
        )
    deployment_markup = "".join(deployment_rows) or '<tr><td colspan="4" class="table-empty">No runtime release observations yet.</td></tr>'

    operation_log = observability.get("operations_timeline") or {}
    operation_events = list(operation_log.get("events") or [])
    operation_dom_ids = {
        str(event.get("id", "")): f"operation-event-{index}"
        for index, event in enumerate(operation_events)
        if event.get("id")
    }
    operation_event_by_id = {
        str(event.get("id", "")): event
        for event in operation_events
        if event.get("id")
    }
    operation_rows = []
    for event_index, event in enumerate(operation_events):
        occurred_at = int(event.get("occurred_at", 0) or 0)
        when = time.strftime("%d %b %Y · %H:%M:%S", time.localtime(occurred_at))
        future_by = int(event.get("clock_skew_seconds", 0) or 0)
        age_label = f"Timestamp {future_by}s in the future · check clock" if future_by > 0 else f"{int(event.get('age_seconds', 0) or 0)}s ago"
        search = " ".join(str(event.get(key, "")) for key in ("source", "type", "actor", "target", "outcome", "summary", "relationship_summary"))
        relation_labels = {
            "delivery-of": "Delivery status",
            "delivery-status": "Audit change",
            "same-account-near-time": "Same-account context",
            "nearby-context": "Nearby health or deployment context",
        }
        related_links = []
        for relation in event.get("related_events", [])[:5]:
            related_id = str(relation.get("event_id", ""))
            target_dom_id = operation_dom_ids.get(related_id)
            target_event = operation_event_by_id.get(related_id)
            if not target_dom_id or not target_event:
                continue
            relation_label = relation_labels.get(str(relation.get("relation", "")), "Related event")
            target_summary = str(target_event.get("summary", "Event"))
            accessible_label = f"View related event: {relation_label} — {target_summary}"
            related_links.append(
                f'<li><a class="operation-related-link" data-operation-related-link href="#{target_dom_id}" aria-label="{html.escape(accessible_label, quote=True)}">{html.escape(relation_label)} · {html.escape(target_summary)}</a></li>'
            )
        related_markup = (
            f'<ul class="operation-related-events" aria-label="Related events">{"".join(related_links)}</ul>'
            if related_links else ""
        )
        operation_rows.append(
            f'<tr id="operation-event-{event_index}" tabindex="-1" data-operation-row data-operation-type="{html.escape(str(event.get("type", "other")), quote=True)}" data-operation-outcome="{html.escape(str(event.get("outcome", "unknown")), quote=True)}" data-operation-severity="{html.escape(str(event.get("severity", "info")), quote=True)}" data-operation-created="{occurred_at}" data-operation-search="{html.escape(search.casefold(), quote=True)}"><td><time>{html.escape(when)}</time><small class="table-secondary">{html.escape(age_label)}</small></td><td><strong>{html.escape(str(event.get("summary", "Event")))}</strong><small class="table-secondary">{html.escape(str(event.get("source", "unknown")))}</small>{f'<small class="table-secondary">{html.escape(str(event.get("relationship_summary", "")))}</small>' if event.get("relationship_summary") else ""}{related_markup}</td><td>{html.escape(str(event.get("target", "—")) or "—")}</td><td>{html.escape(str(event.get("actor", "—")) or "—")}</td><td><span class="history-status {html.escape(str(event.get("severity", "info")), quote=True)}">{html.escape(str(event.get("outcome", "unknown")).title())}</span></td></tr>'
        )
    operation_markup = "".join(operation_rows) or '<tr><td colspan="5" class="table-empty">No operations have been observed yet.</td></tr>'
    operation_coverage = str((operation_log.get("coverage") or {}).get("message", "Bounded observations only; gaps are possible."))

    timeline_rows = []
    for snapshot in list(observability.get("health_timeline") or []):
        checked = time.strftime("%d %b %Y · %H:%M", time.localtime(int(snapshot.get("created_at", 0) or 0)))
        overall = str(snapshot.get("overall", "unavailable"))
        timeline_rows.append(
            f'<li class="health-timeline-item {html.escape(overall, quote=True)}"><i></i><time>{html.escape(checked)}</time><strong>{html.escape(overall.title())}</strong><span>{int(snapshot.get("healthy_count", 0) or 0)} healthy · {int(snapshot.get("warning_count", 0) or 0)} review · {int(snapshot.get("unavailable_count", 0) or 0)} unavailable</span></li>'
        )
    timeline_markup = "".join(timeline_rows) or '<li class="timeline-empty">No health observations yet. Refresh checks to start the timeline.</li>'
    rollback_revision = str(rollback.get("revision") or "")
    rollback_short = rollback_revision if len(rollback_revision) <= 16 else f"{rollback_revision[:12]}…"
    rollback_label = "Ready" if rollback.get("available") else "Not yet available"
    rollback_class = "healthy" if rollback.get("available") else "warning"

    admin_session_rows = []
    admin_accounts_with_revoke_action: set[str] = set()
    own_other_session_count = sum(
        1 for item in admin_sessions
        if not item.get("current")
        and str(item.get("username", "")).casefold() == str(actor).casefold()
    )
    for item in admin_sessions:
        session_id = html.escape(str(item.get("id", "")), quote=True)
        role = html.escape(role_label(str(item.get("role", "read_only"))))
        raw_username = str(item.get("username", "unknown"))
        username = html.escape(raw_username)
        source = html.escape(str(item.get("source_address", "unknown")))
        created = time.strftime("%d %b %Y · %H:%M", time.localtime(int(item.get("created_at", 0) or 0)))
        last_seen = time.strftime("%d %b %Y · %H:%M", time.localtime(int(item.get("last_seen", 0) or 0)))
        if item.get("current"):
            current_label = '<span class="posture-badge healthy">Current session</span>'
        elif not can_manage_sessions:
            current_label = '<span class="muted-label">Read-only</span>'
        else:
            buttons = [
                f'<button class="table-action danger" type="button" data-admin-session-revoke data-session-id="{session_id}">{_icon("remove")}<span>Revoke</span></button>'
            ]
            account_key = raw_username.casefold()
            if (
                item.get("auth_method", "routeros") == "routeros"
                and account_key != str(actor).casefold()
                and account_key not in admin_accounts_with_revoke_action
            ):
                safe_username = html.escape(raw_username, quote=True)
                buttons.append(
                    f'<button class="table-action danger" type="button" data-admin-account-revoke data-username="{safe_username}" aria-label="End all dashboard sessions for {safe_username}"><span>End all</span></button>'
                )
                admin_accounts_with_revoke_action.add(account_key)
            current_label = f'<div class="table-action-group">{"".join(buttons)}</div>'
        admin_session_rows.append(
            f'<tr data-admin-session-row data-session-id="{session_id}"><td><strong>{username}</strong><small>{role}</small></td><td>{source}<small>{html.escape(str(item.get("auth_method", "routeros")))}</small></td><td><time>{html.escape(created)}</time><small>Last activity {html.escape(last_seen)}</small></td><td><span>{int(item.get("idle_remaining", 0) or 0) // 60}m idle remaining</span><small>{int(item.get("absolute_remaining", 0) or 0) // 3600}h absolute remaining</small></td><td>{current_label}</td></tr>'
        )
    admin_session_markup = "".join(admin_session_rows) or '<tr><td colspan="5" class="table-empty">No active administrator sessions.</td></tr>'
    api_token_panel = "" if not can_manage_security else f"""
        <section class="panel token-panel"><div class="panel-heading"><div>{_icon('lock')}<span><strong>Scoped API tokens</strong><small>Read-only automation credentials. Plaintext is shown once and never stored.</small></span></div></div><form class="token-form" data-token-form><label><span>Token label</span><input name="label" required minlength="2" maxlength="80" placeholder="Metrics collector"></label><label><span>Scopes</span><select name="scopes" multiple size="4"><option value="health.read" selected>Health and metrics</option><option value="audit.read">Audit reports</option><option value="sessions.read">Sessions and saved views</option><option value="policies.read">Policy templates</option></select></label><label><span>Expires</span><select name="expires_in"><option value="1h">1 hour</option><option value="1d">1 day</option><option value="7d">7 days</option><option value="30d" selected>30 days</option></select></label><p class="form-status" role="status"></p><button type="submit" class="primary">Create scoped token</button></form><div class="token-result" data-token-result hidden><strong>Copy this token now</strong><code data-created-token></code><button type="button" class="quiet" data-copy-created-token>{_icon('copy')}<span>Copy token</span></button></div><div class="responsive-table"><table class="token-table"><thead><tr><th>Label</th><th>Scopes</th><th>Expires</th><th>Action</th></tr></thead><tbody data-token-list><tr><td colspan="4" class="table-empty">Loading token inventory…</td></tr></tbody></table></div></section>
    """

    body = f"""
<div class="winbox-shell" data-can-manage-sessions="{'true' if can_manage_sessions else 'false'}">
  <header class="winbox-menubar">
    <a class="mikrotik-wordmark" href="/dashboard"><span class="mikrotik-mark">{_icon('logo')}</span><strong>MIKROTIK</strong><span class="brand-host">{router_display_name_safe}</span></a>
    <div class="menubar-spacer"></div>
    <span class="safe-mode">{_icon('shield')} Access protected</span>
    <span class="router-pill"><i></i><span>{board}</span><small>RouterOS {version} · {html.escape(role_label(normalized_role))}</small></span>
    <details class="theme-menu">
      <summary aria-label="Choose appearance">{_icon('appearance')}<span>Theme</span></summary>
      <div class="theme-popover" role="group" aria-label="Theme options">
        <p>Appearance</p>
        <button type="button" data-theme-choice="standard" aria-pressed="true"><strong>Standard</strong><small>Slate dashboard</small></button>
        <button type="button" data-theme-choice="dark" aria-pressed="false"><strong>Dark</strong><small>Low-light contrast</small></button>
        <button type="button" data-theme-choice="light" aria-pressed="false"><strong>Light</strong><small>Bright workspace</small></button>
        <button type="button" data-theme-choice="system" aria-pressed="false"><strong>System</strong><small>Follow device setting</small></button>
      </div>
    </details>
    <form method="post" action="/logout" class="top-logout"><input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}"><button type="submit" title="Sign out {actor_safe}">{_icon('logout')}<span>Sign out</span></button></form>
  </header>

  <aside class="winbox-sidebar" aria-label="VPN Dashboard navigation">
    <span class="nav-section-title">MONITOR</span>
    <a href="#overview" class="active" data-view-target="overview" aria-label="Dashboard" title="Dashboard">{_icon('dashboard')}<span>Dashboard</span></a>
    <a href="#live-sessions" data-view-target="live-sessions" aria-label="Connections" title="Connections">{_icon('session')}<span>Connections</span><strong class="nav-count" data-nav-session-count>{len(sessions)}</strong></a>
    <a href="#service-health" data-view-target="service-health" aria-label="Service Health" title="Service Health">{_icon('health')}<span>Service Health</span></a>
    <a href="#connection-doctor" data-view-target="connection-doctor" aria-label="Connection Doctor" title="Connection Doctor">{_icon('health')}<span>Connection Doctor</span></a>
    <span class="nav-section-title">MANAGE</span>
    <a href="#vpn-users" data-view-target="vpn-users" aria-label="VPN Users" title="VPN Users">{_icon('users')}<span>VPN Users</span></a>
    <a href="#profile-security" data-view-target="profile-security" aria-label="Device Profiles" title="Device Profiles">{_icon('device')}<span>Device Profiles</span></a>
    <a href="#policy-templates" data-view-target="policy-templates" aria-label="Policy Templates" title="Policy Templates">{_icon('template')}<span>Policy Templates</span></a>
    <span class="nav-section-title">ADMINISTRATION</span>
    {f'<a href="#audit-log" class="nav-subitem" data-view-target="audit-log" aria-label="Change History" title="Change History">{_icon("log")}<span>Change History</span></a>' if can_read_audit else ''}
    <a href="#admin-sessions" class="nav-subitem" data-view-target="admin-sessions" aria-label="Administrator Sessions" title="Administrator Sessions">{_icon('shield')}<span>Admin sessions</span></a>
    <span class="nav-section-title">SETUP</span>
    <a href="#setup-planner" class="nav-subitem" data-view-target="setup-planner" aria-label="Setup Planner" title="Setup Planner">{_icon('plan')}<span>Setup Planner</span></a>
  </aside>

  <section class="winbox-main">
    <main class="workspace-content">
      {warning_markup}
      <section class="app-view" id="overview" data-view="overview">
        <header class="view-heading"><div class="dashboard-heading-brand"><div><p class="eyebrow">VPN DASHBOARD</p><h1>VPN at a glance</h1></div><img class="dashboard-openvpn-logo" src="/static/openvpn-logo.svg?v={ASSET_VERSION}" alt="OpenVPN"></div><div class="heading-actions"><span class="live-refresh" data-live-indicator><i></i><span data-live-label>Live · updated now</span><small data-live-age></small></span><button type="button" class="quiet" data-view-target="live-sessions">{_icon('session')}<span>View connections</span></button>{add_user_button}</div></header>
        <section class="metric-grid" aria-label="VPN overview">
          <button class="metric" type="button" data-view-target="vpn-users"><div class="metric-icon" aria-hidden="true">{_icon('users')}</div><div><small>VPN users</small><strong data-user-total>{len(users)}</strong><span>{sum(1 for user in users if not user.get('disabled'))} ready to connect</span></div></button>
          <button class="metric live-metric" type="button" data-view-target="live-sessions"><div class="metric-icon pulse-icon" aria-hidden="true">{_icon('session')}</div><div><small>Connected now</small><strong data-session-total>{len(sessions)}</strong><span data-active-users>{active_users} connected user{'s' if active_users != 1 else ''}</span></div></button>
          <button class="metric" type="button" data-view-target="profile-security"><div class="metric-icon" aria-hidden="true">{_icon('device')}</div><div><small>Device profiles</small><strong>{len(devices)}</strong><span>Protected individually</span></div></button>
          <article class="metric"><div class="metric-icon" aria-hidden="true">{_icon('traffic')}</div><div><small>Traffic this connection</small><strong class="traffic-total" data-traffic-total>↓ {_bytes(rx_total)} · ↑ {_bytes(tx_total)}</strong><span>Internet and home network protected</span></div></article>
        </section>
        {alert_markup_panel}
        <section class="enterprise-grid" aria-label="Service health and security posture">
          <article class="panel operations-panel"><div class="panel-heading"><div>{_icon('health')}<span><strong>Service health</strong><small>Live MikroTik capacity and VPN availability</small></span></div><div class="panel-heading-actions"><span class="posture-badge">{health_overall_label}</span><button type="button" class="quiet" data-view-target="service-health">Open checks</button></div></div><div class="health-grid">
            <div class="health-item"><span>VPN service</span><strong class="health-state {'good' if server_enabled else 'bad'}"><i></i>{'Online' if server_enabled else 'Offline'}</strong><div class="vpn-protocol"><span>{html.escape(str(ovpn_server.get('protocol', '')).upper())}</span><code>{int(ovpn_server.get('port', 0) or 0)}</code></div>{endpoint_copy}</div>
            <div class="health-item"><span>Router CPU</span><strong data-router-cpu>{cpu_load}%</strong><progress data-router-cpu-progress max="100" value="{cpu_load}"></progress></div>
            <div class="health-item"><span>Memory used</span><strong data-router-memory>{memory_used}%</strong><progress data-router-memory-progress max="100" value="{memory_used}"></progress></div>
            <div class="health-item"><span>Storage used</span><strong data-router-storage>{storage_used}%</strong><progress data-router-storage-progress max="100" value="{storage_used}"></progress></div>
            <div class="health-item"><span>Router uptime</span><strong data-router-uptime>{html.escape(uptime)}</strong><small>No bad storage blocks detected</small></div>
          </div></article>
          <article class="panel security-posture-panel"><div class="panel-heading"><div>{_icon('shield')}<span><strong>Security posture</strong><small>Controls verified against RouterOS now</small></span></div><span class="posture-score">{sum((server_enabled, client_certificates, strong_cipher, tls_restricted, full_tunnel))}/5 enforced</span></div><ul class="posture-list"><li class="{'pass' if client_certificates else 'fail'}"><i></i><span><strong>Device certificate required</strong></span></li><li class="{'pass' if strong_cipher else 'fail'}"><i></i><span><strong>AES-256-GCM encryption</strong></span></li><li class="{'pass' if tls_restricted else 'fail'}"><i></i><span><strong>TLS restricted · {html.escape(str(ovpn_server.get('tls_version', 'Unknown')))}</strong></span></li><li class="{'pass' if full_tunnel else 'fail'}"><i></i><span><strong>Full-tunnel routing</strong></span></li><li class="pass"><i></i><span><strong>HTTPS dashboard access · {access_layer}</strong></span></li></ul><div class="panel-footer-link"><button type="button" class="quiet" data-view-target="profile-security">View security details</button></div></article>
        </section>
        <section class="overview-actions" aria-label="Quick actions"><button type="button" class="quiet" data-view-target="profile-security">{_icon('device')}<span>Manage devices</span></button><button type="button" class="quiet" data-view-target="service-health">{_icon('health')}<span>Check service health</span></button><button type="button" class="quiet" data-view-target="connection-doctor">{_icon('health')}<span>Diagnose a connection</span></button></section>
        <details class="dashboard-reference"><summary>How this dashboard works</summary><div class="dashboard-reference-content">
        <section class="panel architecture-panel"><div class="panel-heading"><div>{_icon('traffic')}<span><strong>What happens under the hood</strong><small>Two separate paths keep administration and VPN traffic simple and secure</small></span></div><span class="posture-badge">Automatic</span></div><div class="architecture-paths">
          <article><header>{_icon('lock')}<span><strong>Managing the VPN website</strong><small>Control plane</small></span></header><ol><li><b>1</b><span>{access_layer} protects the dashboard.</span></li><li><b>2</b><span>RouterOS verifies the same credentials as WinBox.</span></li><li><b>3</b><span>The dashboard applies changes through the private RouterOS REST service.</span></li></ol></article>
          <article><header>{_icon('device')}<span><strong>A phone using the VPN</strong><small>Encrypted data plane</small></span></header><ol><li><b>1</b><span>The phone connects directly to {vpn_host_safe} on the configured OpenVPN port.</span></li><li><b>2</b><span>RouterOS requires its device certificate and VPN username/password.</span></li><li><b>3</b><span>RouterOS routes LAN and internet traffic through the encrypted tunnel.</span></li></ol></article>
        </div><footer><strong>Important:</strong> The dashboard and VPN data plane are separate. OpenVPN phone traffic goes directly to MikroTik.</footer></section></div></details>
      </section>

       <section class="app-view" id="vpn-users" data-view="vpn-users" hidden>
         <header class="view-heading"><div><p class="eyebrow">ACCESS</p><h1>VPN Users</h1><p>Add people, update their access, or create a profile for another device.</p></div><div class="heading-actions"><label class="page-search">{_icon('search')}<input type="search" data-user-search placeholder="Find a user" aria-label="Find VPN user"></label>{add_user_button}</div></header>
         <section class="panel bulk-operations-panel" data-bulk-operations data-can-bulk-users="{'true' if can_manage_users else 'false'}" data-can-bulk-revoke="{'true' if can_manage_devices else 'false'}"><div class="panel-heading"><div>{_icon('template')}<span><strong>Filter users</strong><small>Reviewed actions appear when you select users.</small></span></div><span class="muted-label" data-bulk-selection>0 selected</span></div><div class="bulk-controls"><label><span>Status</span><select data-bulk-status><option value="all">All users</option><option value="online">Connected</option><option value="offline">Offline</option><option value="suspended">Suspended</option></select></label><label><span>Tag</span><select data-bulk-tag><option value="">All tags</option></select></label><button type="button" class="quiet" data-bulk-select-visible>Select visible</button><button type="button" class="quiet" data-bulk-clear>Clear selection</button></div><div class="bulk-action-row" data-bulk-action-controls hidden><label><span>Reviewed action</span><select data-bulk-action><option value="">Choose an action</option>{'<option value="suspend">Suspend access</option>' if can_manage_users else ''}{'<option value="revoke">Revoke managed profiles</option>' if can_manage_devices else ''}{'<option value="tag">Add a tag</option>' if can_manage_users else ''}</select></label><label data-bulk-tag-input hidden><span>Tag name</span><input type="text" data-bulk-tag-value maxlength="32" placeholder="e.g. contractors"></label><label data-bulk-reason-input hidden><span>Reason for bulk change</span><input type="text" data-bulk-reason maxlength="240" minlength="12" placeholder="e.g. Quarterly access review"></label><button type="button" class="quiet" data-bulk-preview disabled>Preview selected</button></div><div class="bulk-review" data-bulk-review hidden></div><details class="saved-view-tools"><summary>Saved views</summary><div class="saved-view-row"><label><span>Saved view</span><select data-saved-view><option value="">Load a saved view</option></select></label><label><span>Save current filters as</span><input type="text" data-saved-view-name maxlength="64" placeholder="e.g. Online contractors"></label><button type="button" class="quiet" data-save-view>Save view</button><button type="button" class="quiet" data-delete-view disabled>Delete view</button></div></details><p class="form-status" data-bulk-status-message role="status"></p></section>
         <section class="panel user-panel"><div class="panel-heading"><div>{_icon('users')}<span><strong>OpenVPN Users</strong><small>Name, owner, connection status, and managed devices</small></span></div><div class="legend"><span><i class="online-dot"></i>Connected</span><span><i></i>Offline</span></div></div><div class="user-table-head"><span>Name / owner</span><span>Status</span><span>Devices</span><span>Actions</span></div><div class="user-list" data-user-list>{user_markup}<div class="empty user-filter-empty" data-user-filter-empty hidden><span>{_icon('search')}</span><strong>No users match these filters</strong><p>Try a different name or status.</p></div></div></section>
      </section>

      <section class="app-view" id="live-sessions" data-view="live-sessions" hidden>
        <header class="view-heading"><div><p class="eyebrow">LIVE</p><h1>Connected Devices</h1><p>See who is online. Traffic graphs update automatically every five seconds.</p></div><div class="heading-actions"><span class="live-refresh" data-live-indicator><i></i><span data-live-label>Live · updated now</span><small data-live-age></small></span><a class="quiet" href="/api/usage.csv">{_icon('download')}<span>Monthly usage</span></a><a class="quiet" href="/api/connections.csv">{_icon('download')}<span>Export history</span></a></div></header>
        <section class="connection-summary"><span class="connection-summary-icon">{_icon('session')}</span><div><strong><span data-session-total>{len(sessions)}</span> connected device{'s' if len(sessions) != 1 else ''}</strong><small>Disconnecting asks for confirmation. A user can reconnect while their account remains enabled.</small></div></section>
        {session_bulk_controls}
        <section class="standalone-session-list" data-active-session-list data-can-manage-sessions="{'true' if can_manage_sessions else 'false'}" aria-label="Active VPN connections" tabindex="-1">{live_session_markup}</section>
        <section class="panel table-panel history-panel" data-connection-history data-open-count="{sum(1 for item in connections if not item.get('disconnected_at'))}"><div class="panel-heading"><div>{_icon('log')}<span><strong>Connection history</strong><small>Active and recently ended tunnels · up to 50 shown</small></span></div><div class="heading-actions"><label class="page-search compact-search">{_icon('search')}<input type="search" data-connection-search placeholder="Find a connection" aria-label="Find a connection"></label><label class="compact-filter"><span class="sr-only">Connection status</span><select data-connection-status-filter aria-label="Connection status"><option value="all">All statuses</option><option value="active">Active</option><option value="ended">Ended</option></select></label></div></div><div class="responsive-table" tabindex="0" aria-label="Scrollable connection history"><table class="history-table connection-history-table"><thead><tr><th>User</th><th>Connected / ended</th><th>Duration</th><th>Source / VPN address</th><th>Traffic / encryption</th><th>Status</th></tr></thead><tbody>{connection_markup}</tbody></table></div></section>
      </section>

      <section class="app-view" id="admin-sessions" data-view="admin-sessions" hidden>
        <header class="view-heading"><div><p class="eyebrow">SECURITY</p><h1>Administrator sessions</h1><p>Review dashboard logins and revoke sessions without touching VPN connections.</p></div><div class="heading-actions">{'<button type="button" class="danger" data-own-session-revoke-others>Sign out my other sessions</button>' if can_reauthenticate else ''}{'<button type="button" class="quiet" data-open-session-reauth>Re-authenticate this session</button>' if can_reauthenticate else ''}<button type="button" class="quiet" data-admin-session-refresh>{_icon('refresh')}<span>Refresh</span></button></div></header>
        <section class="history-notice">{_icon('shield')}<span><strong>Credentials stay in memory only.</strong><small>Session inventory shows safe metadata. Revoking a dashboard session does not disconnect an OpenVPN device.</small></span></section>
        {'<section class="history-notice"><span><strong>Sign out your other logins</strong><small data-own-session-count>' + str(own_other_session_count) + ' other dashboard sessions for your RouterOS account. This leaves the current login and every VPN tunnel active.</small></span></section>' if can_reauthenticate else ''}
        <section class="panel table-panel"><div class="panel-heading"><div>{_icon('users')}<span><strong>Active administrator sessions</strong><small>Idle timeout: <span data-session-idle-timeout>30 minutes</span> · absolute timeout: <span data-session-absolute-timeout>8 hours</span></small></span></div><span class="muted-label" data-admin-session-count>{len(admin_sessions)} active</span></div><div class="responsive-table"><table class="history-table admin-session-table"><thead><tr><th>Administrator</th><th>Source</th><th>Created / last activity</th><th>Expiry</th><th>Action</th></tr></thead><tbody data-admin-session-list>{admin_session_markup}</tbody></table></div></section>
        {api_token_panel}
      </section>

      <section class="app-view" id="profile-security" data-view="profile-security" hidden>
         <header class="view-heading"><div><p class="eyebrow">DEVICES</p><h1>Device Profiles</h1><p>Each phone gets its own protected OpenVPN profile.</p></div>{f'<button class="primary" type="button" data-view-target="vpn-users">{_icon("plus")}<span>Add a device</span></button>' if can_manage_profiles else ''}</header>
        <details class="panel profile-onboarding"><summary><strong>First time adding a phone?</strong><span>See the three-step setup</span></summary><div class="profile-onboarding-content"><ol class="simple-steps"><li><strong>1</strong><span><b>Add the person</b><small>The dashboard creates everything automatically.</small></span></li><li><strong>2</strong><span><b>Download the profile</b><small>Send the downloaded file to the phone.</small></span></li><li><strong>3</strong><span><b>Open it with OpenVPN</b><small>Enter the VPN username and password, then connect.</small></span></li></ol>{add_phone_button}</div></details>
        {posture_panel}
         <section class="panel table-panel migration-panel"><div class="panel-heading"><div>{_icon('refresh')}<span><strong>Certificate replacement</strong><small>Renew expiring devices or replace profiles from a previous CA.</small></span></div><span class="posture-badge">{tracked_replacement_count}/{replacement_source_count} tracked</span></div><div class="migration-guidance"><strong>Safe order:</strong> issue the replacement, import and test it, then separately review retirement of the existing certificate. Import and connection-test steps are operator attestations; RouterOS cannot identify which certificate a session used. Issuing a replacement never changes CA-wide policy or interrupts the existing profile.</div><div class="responsive-table" tabindex="0" aria-label="Scrollable certificate replacement table"><table class="migration-table"><thead><tr><th>Existing certificate / device</th><th>Owner / issuer</th><th>Replacement state</th><th>Action</th></tr></thead><tbody>{migration_markup}</tbody></table></div></section>
        <section class="panel table-panel"><div class="panel-heading"><div>{_icon('device')}<span><strong>Managed devices</strong><small>Profiles created by this dashboard</small></span></div><span class="posture-badge">Protected automatically</span></div><div class="responsive-table" tabindex="0" aria-label="Scrollable managed devices table"><table class="device-table"><thead><tr><th>Device / owner</th><th>Status</th><th>Protection ID</th><th>Created</th><th>Action</th></tr></thead><tbody>{device_markup}</tbody></table></div></section>
        <section class="panel table-panel"><div class="panel-heading"><div>{_icon('certificate')}<span><strong>RouterOS certificate inventory</strong><small>Current and legacy OpenVPN client identities discovered on this router</small></span></div><span class="muted-label">{len(certificates)} certificates</span></div><div class="responsive-table" tabindex="0" aria-label="Scrollable RouterOS certificate inventory"><table class="certificate-table"><thead><tr><th>Certificate / identity</th><th>Owner / device</th><th>Status</th><th>Expires</th><th>Fingerprint</th></tr></thead><tbody>{certificate_markup}</tbody></table></div></section>
        <details class="panel crl-configuration-panel" data-crl-settings>
          <summary><strong>RouterOS CRL configuration</strong><span data-crl-settings-state role="status" aria-live="polite">Updates when Device Profiles is open</span></summary>
          <dl class="crl-settings-grid">
            <div><dt>CRL download</dt><dd data-crl-download>Not loaded</dd></div>
            <div><dt>CRL use</dt><dd data-crl-use>Not loaded</dd></div>
            <div><dt>CRL storage</dt><dd data-crl-store>Not loaded</dd></div>
            <div><dt>Current downloaded OpenVPN CA CRL</dt><dd data-downloaded-ca-crl>Not loaded</dd></div>
            <div><dt>Router-hosted CA CRL configured</dt><dd data-router-hosted-crl>Not loaded</dd></div>
          </dl>
          <p class="crl-configuration-note">Read-only settings and inventory observation. A Router-hosted entry does not verify URL reachability or freshness; neither observation proves that revoked certificates are rejected on a new connection or ends an existing VPN session.</p>
        </details>
        <section class="panel profile-diagnostics-panel"><div class="panel-heading"><div>{_icon('shield')}<span><strong>Profile diagnostics</strong><small>Validate a downloaded .ovpn file in memory before importing it.</small></span></div><span class="posture-badge">Read-only</span></div><form data-profile-diagnostics><label><span>OpenVPN profile</span><input type="file" name="profile" accept=".ovpn,.txt" required><small>Only structural checks are performed. The file is not stored and certificate/key contents are never returned.</small></label><p class="form-status" role="status"></p><button type="submit" class="quiet">Run diagnostics</button><div class="diagnostic-result" data-diagnostic-result hidden></div></form></section>
        <section class="panel protection-summary"><div class="panel-heading compact"><div>{_icon('shield')}<span><strong>Protection handled for you</strong><small>No certificate knowledge required</small></span></div></div><ul class="checks"><li><span>{_icon('check')}</span><div><strong>Separate protection per device</strong><small>Each downloaded profile receives a separate certificate.</small></div></li><li><span>{_icon('check')}</span><div><strong>Private key encrypted</strong><small>The password you choose protects the downloaded profile.</small></div></li><li><span>{_icon('check')}</span><div><strong>Correct server verified</strong><small>The profile accepts only {vpn_host_safe}.</small></div></li><li><span>{_icon('check')}</span><div><strong>Temporary files removed</strong><small>Setup files are cleaned automatically after download.</small></div></li></ul></section>
      </section>

      <section class="app-view" id="service-health" data-view="service-health" hidden>
        <header class="view-heading"><div><p class="eyebrow">OPERATIONS</p><h1>Service health</h1><p>Read-only checks with clear impact and safe next steps. Nothing is repaired automatically.</p></div><div class="heading-actions"><button type="button" class="quiet" data-service-health-refresh>{_icon('refresh')}<span>Refresh checks</span></button></div></header>
        <section class="metric-grid service-health-summary" aria-label="Service health summary">
          <article class="metric"><div class="metric-icon">{_icon('health')}</div><div><small>Overall state</small><strong data-service-health-overall role="status" aria-live="polite">{health_overall_label}</strong><span data-service-health-checked>{len(health_checks)} checks completed</span></div></article>
          <article class="metric"><div class="metric-icon">{_icon('enable')}</div><div><small>Healthy</small><strong data-service-health-count="healthy">{health_counts['healthy']}</strong><span>Operating as expected</span></div></article>
          <article class="metric"><div class="metric-icon">{_icon('shield')}</div><div><small>Needs review</small><strong data-service-health-count="warning">{health_counts['warning']}</strong><span>Review before changing RouterOS</span></div></article>
          <article class="metric"><div class="metric-icon">{_icon('disable')}</div><div><small>Unavailable</small><strong data-service-health-count="unavailable">{health_counts['unavailable']}</strong><span>Could not be verified</span></div></article>
        </section>
        <section class="panel service-health-panel"><div class="panel-heading"><div>{_icon('health')}<span><strong>Current checks</strong><small>Fresh RouterOS and dashboard readiness, without configuration changes</small></span></div></div><div class="service-health-list" data-service-health-list>{health_rows}</div></section>
        <section class="observability-grid" aria-label="Deployment observability">
           <article class="panel observability-panel"><div class="panel-heading"><div>{_icon('log')}<span><strong>Deployment history</strong><small>Local, non-secret release observations</small></span></div><span class="muted-label" data-deployment-count>{len(deployment_events)} recorded</span></div><div class="responsive-table" tabindex="0" aria-label="Scrollable deployment history"><table class="observability-table"><thead><tr><th>When</th><th>State</th><th>Release</th><th>Channel</th></tr></thead><tbody data-deployment-history>{deployment_markup}</tbody></table></div></article>
           <article class="panel observability-panel"><div class="panel-heading"><div>{_icon('refresh')}<span><strong>Health timeline</strong><small>Recent read-only check outcomes</small></span></div></div><ol class="health-timeline" data-health-timeline tabindex="0" aria-label="Scrollable health timeline">{timeline_markup}</ol></article>
        </section>
        <section class="panel rollback-panel"><div class="panel-heading"><div>{_icon('shield')}<span><strong>Rollback visibility</strong><small>Immutable image identity and data-safety boundary</small></span></div><span class="posture-badge {rollback_class}" data-rollback-state>{rollback_label}</span></div><div class="rollback-summary"><div><span>Running release</span><strong data-observability-current>{html.escape(str(current_release.get("version", "unknown")))}</strong><small class="mono-value" data-observability-revision>{html.escape(str(current_release.get("revision", "unknown")))}</small></div><div><span>Previous known release</span><strong data-observability-previous>{html.escape(str(rollback.get("version") or "Not recorded"))}</strong><small class="mono-value">{html.escape(rollback_short or "—")}</small></div><p>{html.escape(str(rollback.get("message", "Rollback state is local to the router.")))}</p></div></section>
      </section>

      <section class="app-view" id="connection-doctor" data-view="connection-doctor" hidden>
        <header class="view-heading"><div><p class="eyebrow">READ-ONLY DIAGNOSTICS</p><h1>Connection Doctor</h1><p>Check the RouterOS server, account, session, and documented capabilities. This page never changes router settings.</p></div></header>
        <section class="panel doctor-panel"><form data-connection-doctor-form><label><span>OpenVPN username</span><input name="username" required maxlength="64" pattern="[A-Za-z0-9_.@-]+" autocomplete="off" placeholder="Enter the account to check"></label><button type="submit" class="primary">{_icon('health')}<span>Run read-only checks</span></button></form><p class="doctor-privacy">Results omit usernames, addresses, credentials, profile contents, and private keys. Client-side DNS and destination reachability must still be checked on the device.</p><p class="form-status" data-doctor-status role="status" aria-live="polite"></p><div class="doctor-results" data-doctor-results></div></section>
        <section class="panel doctor-panel exposure-doctor-panel"><div class="panel-heading"><div>{_icon('shield')}<span><strong>RouterOS access and exposure</strong><small>Read-only review of this signed-in account and management services</small></span></div><button type="button" class="quiet" data-exposure-doctor>{_icon('health')}<span>Check access</span></button></div><p class="doctor-privacy">Shows derived policy and exposure findings only; no account names, source ranges, service ports, certificate names, or raw RouterOS configuration are returned. Firewall enforcement remains a separate manual check.</p><p class="form-status" data-exposure-doctor-status role="status" aria-live="polite"></p><div class="doctor-results" data-exposure-doctor-results></div></section>
        <section class="overview-actions" aria-label="Related diagnostics"><button type="button" class="quiet" data-view-target="live-sessions">{_icon('session')}<span>View live connections</span></button><button type="button" class="quiet" data-view-target="service-health">{_icon('health')}<span>Open service health</span></button><button type="button" class="quiet" data-view-target="profile-security">{_icon('device')}<span>Check device profiles</span></button></section>
      </section>

      <section class="app-view" id="policy-templates" data-view="policy-templates" hidden>
         <header class="view-heading"><div><p class="eyebrow">ACCESS GOVERNANCE</p><h1>Policy Templates</h1><p>Apply repeatable access settings to selected users after reviewing the exact differences.</p></div>{f'<button type="button" class="primary" data-open-template-create>{_icon("plus")}<span>New custom template</span></button>' if can_manage_policies else ''}</header>
        <section class="policy-intro"><span>{_icon('template')}</span><div><strong>Nothing changes until you apply it.</strong><small>Templates group users for easy management. Applying one creates a RouterOS checkpoint, updates the selected accounts only, and records the change history.</small></div></section>
        <section class="policy-template-grid">{template_cards}</section>
        <section class="panel template-apply-panel"><div class="panel-heading"><div>{_icon('template')}<span><strong>Preview and apply</strong><small>Select a template and the people it should affect. Direct user edits remain visible as overrides.</small></span></div></div><form data-template-apply><label><span>Template</span><select name="template_id" required><option value="">Select a template</option>{template_options}</select></label><fieldset><legend>Selected VPN users</legend><div class="template-user-list">{''.join(f'<label><input type="checkbox" name="user_ids" value="{html.escape(str(user.get("id", "")), quote=True)}"><span><strong>{html.escape(str(user.get("name", "")))}</strong><small>{html.escape(str((user.get("template") or {}).get("group_name", "No group")))}</small></span></label>' for user in users)}</div></fieldset><label><span>Reason for applying this policy</span><input name="reason" required minlength="12" maxlength="240" autocomplete="off" placeholder="e.g. Approved contractor network restrictions"></label><p class="form-status" role="status"></p><div class="template-preview" hidden data-template-preview></div><footer><button type="button" class="quiet" data-template-preview-button>Preview changes</button><button type="submit" class="primary" disabled data-template-apply-button>Apply to selected users</button></footer></form></section>
      </section>

      <section class="app-view" id="audit-log" data-view="audit-log" hidden>
        <header class="view-heading"><div><p class="eyebrow">AUDIT LOG</p><h1>Change History</h1><p>Correlated dashboard observations; RouterOS live telemetry is not a complete durable history.</p></div><div class="heading-actions"><label class="page-search">{_icon('search')}<input type="search" data-history-search placeholder="Find a change" aria-label="Find a history entry"></label><form class="report-export" method="get" action="/api/audit.csv"><label>From<input type="date" name="from" aria-label="Report start date" data-history-from></label><label>To<input type="date" name="to" aria-label="Report end date" data-history-to></label><button class="quiet" type="submit">{_icon('download')}<span>Export CSV</span></button><button class="quiet" type="submit" formaction="/api/audit.json">{_icon('download')}<span>JSON</span></button><button class="quiet" type="submit" formaction="/api/operations-timeline.json">{_icon('download')}<span>Timeline JSON</span></button><button class="quiet" type="submit" formaction="/api/reports/compliance.zip">{_icon('download')}<span>Compliance ZIP</span></button></form></div></header>
        <section class="history-notice">{_icon('shield')}<span><strong>Passwords and private keys are never written here.</strong><small>History records the action, target, operator, result, and safe details only. Exports honour the selected inclusive date range.</small></span></section>
        <section class="panel table-panel operations-timeline-panel"><div class="panel-heading"><div>{_icon('log')}<span><strong>Operations timeline</strong><small>Changes, sessions, service health, and deployment observations · newest first</small></span></div><span class="muted-label" data-operation-count aria-live="polite">{len(operation_events)} shown</span></div><p class="history-coverage-note">{html.escape(operation_coverage)}</p><div class="history-filter-row"><label><span>Type</span><select data-operation-type-filter aria-label="Filter timeline by event type"><option value="all">All types</option><option value="change">Changes</option><option value="session">Sessions</option><option value="deployment">Deployments</option><option value="health">Health</option><option value="integration">Integrations</option></select></label><label><span>Outcome</span><select data-operation-outcome-filter aria-label="Filter timeline by outcome"><option value="all">All outcomes</option><option value="success">Successful</option><option value="healthy">Healthy</option><option value="warning">Warnings</option><option value="failed">Failed</option><option value="denied">Denied</option><option value="unknown">Unknown</option><option value="unavailable">Unavailable</option><option value="partial">Partial</option><option value="delivered">Delivered</option><option value="pending">Pending delivery</option><option value="dead-lettered">Dead-lettered</option></select></label><label class="page-search">{_icon('search')}<input type="search" data-operation-search placeholder="Search source, action, actor, or target" aria-label="Search operations timeline"></label></div><div class="responsive-table" tabindex="0" aria-label="Scrollable operations timeline"><table class="history-table"><thead><tr><th>When / age</th><th>Event / source</th><th>Target</th><th>Actor</th><th>Outcome</th></tr></thead><tbody data-operations-timeline>{operation_markup}</tbody></table></div></section>
        <section class="panel diagnostic-export-panel" aria-labelledby="diagnostic-export-title">
          <div class="panel-heading"><div>{_icon('download')}<span><strong id="diagnostic-export-title">Redacted diagnostic bundle</strong><small>Review its contents before choosing to download.</small></span></div><span class="posture-badge">Read-only</span></div>
          <details class="diagnostic-export-preview">
            <summary>Preview what the ZIP contains</summary>
            <div class="diagnostic-export-content">
              <p>The preview is a fixed description; it does not inspect RouterOS. The export uses the latest saved dashboard health summary and the dashboard's current aggregate telemetry status, without making a RouterOS request.</p>
              <h2>Included</h2>
              <ul><li>Dashboard version, source revision, and bundle creation time.</li><li>Aggregate health state, check IDs and outcomes, and the saved health-check time.</li><li>Aggregate telemetry transport/state, event and reconciliation times, event age, reconnect counts, and supervisor counters/status.</li></ul>
              <h2>Never included</h2>
              <ul><li>RouterOS credentials or tokens; usernames, identities, IP addresses, or hostnames.</li><li>VPN profiles, certificates, private keys, or other key material.</li><li>Raw RouterOS configuration or records, logs, event payloads, or other private data.</li></ul>
              <p class="diagnostic-export-boundary">The ZIP contains only the fixed-schema <code>diagnostics.json</code>. No download starts until you activate the link below.</p>
              <a class="quiet" href="/api/reports/diagnostics.zip" download="vpn-diagnostic-bundle.zip">Download redacted diagnostic ZIP</a>
            </div>
          </details>
        </section>
        <section class="panel capability-panel"><div class="panel-heading"><div>{_icon('users')}<span><strong>Administrator capabilities</strong><small>Permissions come directly from the signed-in RouterOS account.</small></span></div></div><div class="responsive-table" tabindex="0" aria-label="Scrollable administrator capabilities"><table class="capability-table"><thead><tr><th>Role</th><th>Inspect and export</th><th>Manage access</th><th>Destructive actions</th></tr></thead><tbody><tr><td><strong>Read-only</strong></td><td>Allowed</td><td>Not allowed</td><td>Not allowed</td></tr><tr><td><strong>Operator</strong></td><td>Allowed</td><td>Allowed</td><td>Exact target confirmation</td></tr><tr><td><strong>Owner</strong></td><td>Allowed</td><td>Allowed</td><td>Exact target confirmation</td></tr></tbody></table></div></section>
        <section class="panel table-panel"><div class="panel-heading"><div>{_icon('log')}<span><strong>System history</strong><small>Newest changes first · up to 100 entries · audit only</small></span></div><span class="muted-label" data-history-count role="status">{len(audit)} shown · {len(audit)} loaded</span></div><div class="history-filter-row"><label><span>Event</span><select data-history-category aria-label="Filter history by event"><option value="all">All events</option><option value="access">Access</option><option value="devices">Devices and profiles</option><option value="sessions">Sessions</option><option value="security">Sign-in and security</option><option value="alerts">Alerts</option><option value="system">System and backups</option><option value="other">Other</option></select></label><label><span>Outcome</span><select data-history-outcome aria-label="Filter history by outcome"><option value="all">All outcomes</option><option value="success">Successful</option><option value="issue">Needs attention</option></select></label><small>Search actor, target, event, or safe details. Dates also apply to exports.</small></div><div class="responsive-table" tabindex="0" aria-label="Scrollable system history"><table class="history-table"><thead><tr><th>When</th><th>Change</th><th>Target</th><th>By</th><th>Result</th><th>Details</th></tr></thead><tbody>{audit_markup}</tbody></table></div></section>
      </section>

      <section class="app-view" id="setup-planner" data-view="setup-planner" hidden>
        <header class="view-heading"><div><p class="eyebrow">REVIEW-FIRST SETUP</p><h1>Installation planner</h1><p>Create a safe, non-secret RouterOS plan. Nothing is applied from this page.</p></div></header>
        <section class="panel setup-planner-panel"><div class="panel-heading"><div>{_icon('shield')}<span><strong>Post-install verification</strong><small>One read-only go/no-go summary of the connected router. It never changes RouterOS or the container.</small></span></div><button type="button" class="primary" data-post-install-verify>{_icon('refresh')}<span>Run verification</span></button></div><div class="post-install-summary" data-post-install-summary hidden><i></i><span><strong></strong><small></small></span></div><ul class="setup-checks" data-post-install-checks><li><i></i><span>Run verification after installation or an immutable-image update to get a concise readiness summary.</span></li></ul><div class="post-install-next" data-post-install-next hidden><div><strong>Safe next steps</strong><ol data-post-install-actions></ol></div><div class="post-install-actions"><a class="quiet" href="https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/blob/main/docs/INSTALLATION_PLAYBOOK.md" target="_blank" rel="noreferrer">Open install guide</a><button type="button" class="quiet" data-copy-post-install>{_icon('copy')}<span>Copy next steps</span></button></div></div></section>
        <section class="panel setup-planner-panel"><div class="panel-heading"><div>{_icon('shield')}<span><strong>Read-only preflight</strong><small>Checks router reachability and OpenVPN availability; package, device-mode, storage, DNS, and TLS gates remain explicit manual checks.</small></span></div><button type="button" class="quiet" data-setup-preflight>{_icon('refresh')}<span>Run preflight</span></button></div><ul class="setup-checks" data-setup-checks><li><i></i><span>Run preflight to check the currently connected router. No configuration is read or changed beyond the normal dashboard status calls.</span></li></ul></section>
        <section class="panel setup-planner-panel"><div class="panel-heading"><div>{_icon('plan')}<span><strong>Generate a review plan</strong><small>Use an immutable published image and a dedicated external-storage path.</small></span></div><span class="posture-badge">No apply action</span></div><form class="setup-form" data-setup-plan><label><span>Dashboard URL</span><input name="origin" required value="{html.escape(str(dashboard_name and 'https://dashboard.example.com'), quote=True)}" placeholder="https://vpn.example.com"><small>HTTPS is required for public access. Private/local HTTP is accepted only for RFC1918 or localhost setup.</small></label><label><span>Immutable image</span><input name="image" required placeholder="ghcr.io/owner/mikrotik-openvpn-gui:sha-&lt;commit&gt;-arm64"><small>Only full immutable <code>sha-</code> tags are accepted.</small></label><label><span>Dedicated external storage</span><input name="storage" required value="/disk1/vpn-dashboard" placeholder="/disk1/vpn-dashboard"><small>Never use <code>/flash</code> or a shared root.</small></label><label><span>Container subnet</span><input name="subnet" required value="172.31.250.0/30" placeholder="172.31.250.0/30"></label><label><span>Existing LAN CIDR</span><input name="lan" required value="{html.escape(str(router.get('local-address', '') or '192.168.88.0/24'), quote=True)}" placeholder="192.168.88.0/24"><small>The generator rejects overlap with the container subnet.</small></label><p class="form-status" role="status"></p><footer><button type="submit" class="primary">Generate review plan</button></footer></form></section>
        <section class="panel setup-planner-panel"><div class="panel-heading"><div>{_icon('shield')}<span><strong>OpenVPN foundations · advanced</strong><small>Optional only. Generates a reviewable CA, server, address-pool, and PPP plan for a router with no existing OpenVPN server.</small></span></div><span class="posture-badge">Review first</span></div><form class="setup-form" data-foundation-plan><label><span>Public VPN endpoint</span><input name="endpoint" required value="{html.escape(str(vpn_host or 'vpn.example.com'), quote=True)}" placeholder="vpn.example.com"><small>A DNS name or IP only. Do not include <code>https://</code>.</small></label><label><span>Existing LAN CIDR</span><input name="lan" required value="{html.escape(str(router.get('local-address', '') or '192.168.88.0/24'), quote=True)}" placeholder="192.168.88.0/24"></label><label><span>New VPN client subnet</span><input name="vpn_subnet" required value="10.254.0.0/24" placeholder="10.254.0.0/24"><small>Must not overlap the LAN.</small></label><label><span>VPN DNS server</span><input name="dns_server" required value="{html.escape(str(router_dns or '192.168.88.1'), quote=True)}" placeholder="192.168.88.1"></label><label><span>UDP port</span><input name="port" required inputmode="numeric" value="1194" pattern="[0-9]+"></label><label><span>CA name</span><input name="ca_name" required value="ovpn-bootstrap-ca" pattern="[A-Za-z0-9_.-]+"></label><label><span>Server certificate</span><input name="server_certificate" required value="ovpn-bootstrap-server" pattern="[A-Za-z0-9_.-]+"></label><label><span>OpenVPN server</span><input name="server_name" required value="ovpn-bootstrap" pattern="[A-Za-z0-9_.-]+"></label><label><span>PPP profile</span><input name="ppp_profile" required value="ovpn-bootstrap" pattern="[A-Za-z0-9_.-]+"></label><label><span>Address-pool name</span><input name="pool_name" required value="ovpn-bootstrap-pool" pattern="[A-Za-z0-9_.-]+"></label><p class="form-status" role="status"></p><footer><button type="submit" class="primary">Generate OpenVPN foundation plan</button></footer></form></section>
        <section class="panel setup-planner-panel"><div class="panel-heading"><div>{_icon('shield')}<span><strong>Dashboard metadata backup</strong><small>Download a local, checksummed recovery archive before upgrades. It contains dashboard metadata only.</small></span></div>{backup_action}</div><p class="backup-safety-note">Never includes RouterOS configuration, VPN passwords, private keys, issued profiles, or active sessions. Verify an archive locally before considering a review-first restore.</p><form class="backup-verify" data-backup-verify><label><span>Verify an existing backup</span><input type="file" name="backup" accept=".zip,application/zip" required><small>The archive is checked in memory and never stored or restored automatically.</small></label><p class="form-status" role="status"></p><button class="quiet" type="submit">Verify backup</button><button class="quiet" type="button" data-backup-plan disabled>Generate restore plan</button><div class="backup-plan" data-backup-plan-output hidden></div></form></section>
        <section class="panel setup-planner-panel" hidden data-setup-output><div class="panel-heading"><div>{_icon('log')}<span><strong>Reviewable RouterOS plan</strong><small>Copy only after completing the manual gates above.</small></span></div><button type="button" class="quiet" data-copy-setup>{_icon('copy')}<span>Copy plan</span></button></div><pre class="setup-plan-output" data-setup-plan-output></pre></section>
      </section>

      <footer class="app-footer"><span>{dashboard_name_safe}</span><span>RouterOS authentication</span></footer>
    </main>

    <footer class="winbox-statusbar" id="system-status" tabindex="0" aria-label="Router connection status"><span class="status-led"></span><strong>{router_display_name_safe}</strong><span>{board} / arm64 / RouterOS {version}</span><span class="status-spacer"></span><span>{len(users)} users</span><span><span data-session-total>{len(sessions)}</span> active</span><span>{actor_safe}</span><time>{time.strftime('%Y-%m-%d %H:%M')}</time></footer>
  </section>
</div>

<div class="toast-region" aria-live="polite" aria-atomic="true"></div>

<dialog id="admin-session-reauth-dialog" aria-labelledby="admin-session-reauth-title"><form id="admin-session-reauth-form" method="dialog" class="dialog-card"><header><div><p class="eyebrow">SECURITY CONFIRMATION</p><h2 id="admin-session-reauth-title">Revoke administrator session</h2><p id="admin-session-reauth-description">Confirm your RouterOS account password to end this dashboard login.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><div class="dialog-fields"><label id="admin-session-reauth-confirmation-field" hidden><span>Type SIGN OUT MY OTHER SESSIONS</span><input id="admin-session-reauth-confirmation" name="confirmation" maxlength="192" autocomplete="off"><small>This signs out dashboard sessions only; it does not disconnect any VPN tunnel.</small></label><label><span>RouterOS password</span><input id="admin-session-reauth-password" name="password" type="password" required maxlength="256" autocomplete="current-password"><small>Used for a fresh RouterOS check only; it is not saved. This does not disconnect any VPN client.</small></label></div><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button id="admin-session-reauth-submit" type="submit" class="danger">Verify and revoke session</button></footer></form></dialog>

{'<dialog id="session-reauthenticate-dialog" aria-labelledby="session-reauthenticate-title"><form id="session-reauthenticate-form" class="dialog-card"><header><div><p class="eyebrow">SESSION SECURITY</p><h2 id="session-reauthenticate-title">Re-authenticate this session</h2><p>Verify your RouterOS account password to rotate this dashboard session token. Your current live view stays open.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><div class="dialog-fields"><label><span>RouterOS password</span><input id="session-reauthenticate-password" name="password" type="password" required maxlength="256" autocomplete="current-password"><small>Cleared from this form after the check; retained only in the existing in-memory RouterOS session.</small></label></div><p class="form-status" role="status" aria-live="polite"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button type="submit" class="primary">Re-authenticate session</button></footer></form></dialog>' if can_reauthenticate else ''}

<dialog id="add-dialog" aria-labelledby="add-dialog-title"><form id="add-form" method="dialog" class="dialog-card"><header><div><p class="eyebrow">NEW ACCESS</p><h2 id="add-dialog-title">Add a person and phone</h2><p>The dashboard prepares the secure profile automatically.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><input type="hidden" name="review_token"><div class="dialog-fields"><label><span>VPN username</span><input name="username" required maxlength="64" pattern="[A-Za-z0-9_.@-]+" placeholder="e.g. maria"></label><label><span>Owner email</span><input type="email" name="email" required maxlength="254" autocomplete="email" placeholder="maria@example.com"><small>Used to identify who owns this access.</small></label><label><span>VPN password</span><input type="password" name="password" required minlength="8" maxlength="256" autocomplete="new-password"><small>Used only for the VPN username login.</small></label><label><span>Private-key passphrase</span><input type="password" name="key_passphrase" required minlength="8" maxlength="256" autocomplete="new-password"><small>Separate password used to protect the downloaded profile during import. It is never stored.</small></label><label><span>Phone or device</span><input name="device_name" required maxlength="64" placeholder="Pixel 10 Pro XL"></label><label><span>Reason for creating access</span><input name="reason" required minlength="12" maxlength="240" autocomplete="off" placeholder="e.g. Owner requested remote access"></label><label><span>Note <i>Optional</i></span><input name="comment" maxlength="96" placeholder="Owner or purpose"></label></div><p data-create-review hidden role="status"></p><p data-add-init-status role="status">The form is loading. If this message remains, refresh the dashboard before creating access.</p><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button type="submit" class="quiet" data-delivery="qr" disabled>Review QR</button><button type="submit" class="primary" data-delivery="zip" disabled>Review ZIP</button></footer></form></dialog>

<dialog id="profile-dialog"><form id="profile-form" method="dialog" class="dialog-card"><header><div><p class="eyebrow">NEW DEVICE</p><h2 data-profile-title>Add another device</h2><p data-profile-description>A ready-to-import OpenVPN file will download automatically.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><input type="hidden" name="user_id"><input type="hidden" name="delivery" value="zip"><input type="hidden" name="legacy_certificate"><input type="hidden" name="review_token"><div class="selected-user">Adding a device for <strong data-profile-user></strong></div><p class="migration-dialog-note" data-migration-note hidden></p><p class="migration-dialog-note" data-profile-review hidden role="status"></p><div class="dialog-fields"><label><span>Phone or device</span><input name="device_name" required maxlength="64" placeholder="Work tablet"></label><label><span>Reason for issuing access</span><input name="reason" required minlength="12" maxlength="240" autocomplete="off" placeholder="e.g. Owner requested a second device"></label><label><span>Protect file with</span><input type="password" name="key_passphrase" required minlength="8" maxlength="256" autocomplete="new-password"><small>OpenVPN asks for this password when the file is imported. It is never stored or included in the review.</small></label></div><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button type="submit" class="primary" data-profile-submit>Review profile request</button></footer></form></dialog>

<dialog id="duplicate-dialog"><form id="duplicate-form" method="dialog" class="dialog-card"><header><div><p class="eyebrow">COPY ACCESS</p><h2>Add someone with the same access</h2><p>The new person receives separate credentials and a separate device file.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><input type="hidden" name="source_id"><input type="hidden" name="review_token"><div class="selected-user">Using the same settings as <strong data-duplicate-source></strong></div><div class="dialog-fields"><label><span>New username</span><input name="username" required maxlength="64" pattern="[A-Za-z0-9_.@-]+"></label><label><span>Owner email</span><input type="email" name="email" required maxlength="254" autocomplete="email"></label><label><span>VPN password</span><input type="password" name="password" required minlength="8" maxlength="256" autocomplete="new-password"></label><label><span>Private-key passphrase</span><input type="password" name="key_passphrase" required minlength="8" maxlength="256" autocomplete="new-password"><small>Separate from the VPN password; never stored.</small></label><label><span>Phone or device</span><input name="device_name" required maxlength="64"></label><label><span>Reason for creating access</span><input name="reason" required minlength="12" maxlength="240" autocomplete="off" placeholder="e.g. Approved access for a new team member"></label><label><span>Note <i>Optional</i></span><input name="comment" maxlength="96"></label></div><p data-create-review hidden role="status"></p><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button type="submit" class="primary">Review account</button></footer></form></dialog>

<dialog id="edit-dialog"><form id="edit-form" method="dialog" class="dialog-card"><header><div><p class="eyebrow">VPN ACCESS</p><h2>Edit VPN user</h2><p>Simple presets apply safely through RouterOS and new device profiles.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><input type="hidden" name="user_id"><div class="selected-user">Editing <strong data-edit-user></strong></div><div class="dialog-fields"><label><span>Owner email</span><input type="email" name="email" required maxlength="254" autocomplete="email"></label><label><span>New password <i>Optional</i></span><input type="password" name="password" minlength="8" maxlength="256" autocomplete="new-password"><small>Leave blank to keep the current password. Changing it requires fresh sign-in confirmation and disconnects active VPN devices.</small></label><label><span>Note</span><input name="comment" maxlength="96"></label><label><span>Traffic policy</span><select name="policy"><option value="full-tunnel">Full tunnel</option><option value="lan-only">LAN only</option><option value="internet-only">Internet only</option></select><small>New profiles use this route policy. Existing files continue using their original policy.</small></label><label><span>Access expires</span><select name="expiry"><option value="never">Never</option><option value="1h">In 1 hour</option><option value="1d">In 1 day</option><option value="7d">In 7 days</option><option value="30d">In 30 days</option></select></label><label><span>Concurrent devices</span><select name="max_sessions"><option value="1">1 device</option><option value="2">2 devices</option><option value="3">3 devices</option><option value="4">4 devices</option><option value="5" selected>5 devices (default)</option></select><small>Additional devices are disconnected automatically when the limit is reached.</small></label><label><span>Speed limit</span><select name="rate_limit_kbps"><option value="0">Unlimited</option><option value="5120">5 Mbps</option><option value="10240">10 Mbps</option><option value="25600">25 Mbps</option><option value="51200">50 Mbps</option><option value="102400">100 Mbps</option></select></label><label><span>Data quota</span><select name="quota_mb"><option value="0">Unlimited</option><option value="1024">1 GB / month</option><option value="5120">5 GB / month</option><option value="10240">10 GB / month</option><option value="25600">25 GB / month</option><option value="51200">50 GB / month</option><option value="102400">100 GB / month</select><small>Usage is counted from the first day of each month.</small></label><label><span>Access schedule</span><select name="schedule"><option value="always">Always allowed</option><option value="weekdays">Weekdays · 09:00–18:00</option><option value="daytime">Every day · 08:00–22:00</option></select><small>Router local time is used. Access outside the window is blocked automatically.</small></label><label><span>VPN DNS</span><select name="dns_mode"><option value="router">RouterOS DNS (10.10.10.1)</option><option value="cloudflare">Cloudflare DNS (1.1.1.1)</option></select></label><label class="toggle"><input type="checkbox" name="notifications" checked><span><strong>Show automated alerts</strong><small>Keep access, quota, and schedule notices visible in the dashboard.</small></span></label><label class="toggle"><input type="checkbox" name="disabled"><span><strong>Block new connections</strong><small>A currently connected device stays online until you disconnect it.</small></span></label></div><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button type="submit" class="primary">Save changes</button></footer></form></dialog>

<dialog id="terminate-dialog"><form id="terminate-form" method="dialog" class="dialog-card warning-dialog"><header><div><p class="eyebrow danger-text">LIVE SESSION</p><h2>Terminate connection?</h2><p>The device will be disconnected immediately. It can reconnect while the account remains enabled.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><input type="hidden" name="session_id"><input type="hidden" name="review_token"><div class="warning-summary"><span class="warning-symbol">!</span><div><strong data-terminate-user></strong><small data-terminate-detail></small></div></div><label><span>Reason for disconnecting</span><input name="reason" required minlength="12" maxlength="240" autocomplete="off" placeholder="e.g. User requested disconnect"></label><label class="confirmation-input"><span>Type <b data-confirm-target></b> to confirm</span><input name="confirmation" required autocomplete="off" spellcheck="false"></label><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Keep connected</button><button type="button" class="quiet" data-terminate-review>Review impact</button><button type="submit" class="danger" disabled>Terminate session</button></footer></form></dialog>

<dialog id="suspend-dialog"><form id="suspend-form" method="dialog" class="dialog-card warning-dialog"><header><div><p class="eyebrow danger-text">EMERGENCY ACCESS CONTROL</p><h2>Suspend VPN access now?</h2><p>RouterOS will block new logins and disconnect every active tunnel for this user.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><input type="hidden" name="user_id"><input type="hidden" name="review_token"><div class="warning-summary"><span class="warning-symbol">!</span><div><strong data-suspend-user></strong><small>Device profiles remain available and can be restored later.</small></div></div><p data-suspend-impact role="status">Enter a reason, then review the current account and sessions.</p><ul class="confirmation-steps"><li>Disable the PPP/OpenVPN account on MikroTik.</li><li>Terminate every currently active session for this username.</li><li>Verify remaining sessions and write the result to Change History.</li></ul><label><span>Reason for suspending access</span><input name="reason" required minlength="12" maxlength="240" autocomplete="off" placeholder="e.g. Security review pending"></label><label class="confirmation-input"><span>Type <b data-confirm-target></b> to confirm</span><input name="confirmation" required autocomplete="off" spellcheck="false"></label><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Keep access</button><button type="button" class="quiet" data-suspend-review>Review impact</button><button type="submit" class="danger" disabled>Suspend and disconnect</button></footer></form></dialog>

<dialog id="delete-dialog"><form id="delete-form" method="dialog" class="dialog-card warning-dialog"><header><div><p class="eyebrow danger-text">ACCESS REMOVAL</p><h2>Remove VPN user?</h2><p>This action changes RouterOS and cannot be undone.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><input type="hidden" name="user_id"><input type="hidden" name="review_token"><div class="warning-summary"><span class="warning-symbol">!</span><div><strong data-delete-user></strong><small>User access and dashboard-managed certificates will be retired.</small></div></div><label><span>Reason for removing access</span><input name="reason" required minlength="12" maxlength="240" autocomplete="off" placeholder="e.g. Access no longer required"></label><label class="confirmation-input"><span>Type <b data-confirm-target></b> to permanently remove this access</span><input name="confirmation" required autocomplete="off" spellcheck="false"></label><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button type="button" class="quiet" data-delete-review>Review impact</button><button type="submit" class="danger" disabled>Remove access</button></footer></form></dialog>
<dialog id="revoke-device-dialog"><form id="revoke-device-form" method="dialog" class="dialog-card warning-dialog"><header><div><p class="eyebrow danger-text">DEVICE SECURITY</p><h2>Revoke this certificate?</h2><p>RouterOS will revoke this certificate. This action does not disconnect active VPN sessions; test rejection after reconnect separately.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><input type="hidden" name="device_id"><input type="hidden" name="review_token"><div class="warning-summary"><span class="warning-symbol">!</span><div><strong data-revoke-device-name></strong><small>The downloaded profile will no longer authenticate after certificate revocation is enforced.</small></div></div><label><span>Reason for revocation</span><input name="reason" required minlength="12" maxlength="240" autocomplete="off" placeholder="e.g. Device lost; replacement verified"></label><label class="confirmation-input"><span>Type <b data-confirm-target></b> to confirm</span><input name="confirmation" required autocomplete="off" spellcheck="false"></label><div class="warning-summary" data-revoke-summary hidden><span class="warning-symbol">i</span><div><strong>RouterOS read-back</strong><small data-revoke-preview-text></small></div></div><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button type="button" class="quiet" data-revoke-review>Review impact</button><button type="submit" class="danger" data-revoke-apply disabled>Revoke certificate</button></footer></form></dialog>
<dialog id="qr-dialog"><form method="dialog" class="dialog-card qr-dialog"><header><div><p class="eyebrow">SECURE PROFILE</p><h2>Scan to download</h2><p data-qr-description>Scan this code to open the private download page. Enter the passcode shared separately.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><div class="qr-code-frame"><img data-qr-image alt="OpenVPN profile download QR code"></div><label class="share-link"><span>Download link</span><input type="text" data-qr-url readonly></label><label class="share-link"><span>Passcode · share through a separate channel</span><input type="text" data-qr-access-code readonly autocomplete="off" spellcheck="false"></label><p class="qr-help">The QR contains only the link. The 12-digit passcode is not in the URL or QR. Share it separately; clipboard history may retain a copied code. The link expires in 10 minutes, permits three downloads, and triggers a 60-second cooldown after five incorrect passcodes. The archive contains the encrypted OpenVPN profile.</p><footer><button type="button" class="quiet" data-copy-share>{_icon('copy')}<span>Copy link</span></button><button type="button" class="quiet" data-copy-share-code>{_icon('copy')}<span>Copy passcode</span></button><button type="button" class="primary" data-close>Done</button></footer></form></dialog>
<dialog id="template-dialog"><form id="template-form" method="dialog" class="dialog-card"><header><div><p class="eyebrow">ACCESS GOVERNANCE</p><h2>Create custom policy template</h2><p>Save a reusable set of VPN access controls. It does not alter users yet.</p></div><button type="button" class="icon" data-close aria-label="Close">×</button></header><div class="dialog-fields"><label><span>Template name</span><input name="name" required minlength="2" maxlength="48" placeholder="e.g. Field team"></label><label><span>Group name</span><input name="group_name" required minlength="2" maxlength="48" placeholder="e.g. Contractors"></label><label><span>Description</span><input name="description" required minlength="1" maxlength="180" placeholder="Explain who this policy is for"></label><label><span>Traffic policy</span><select name="policy"><option value="full-tunnel">Full tunnel</option><option value="lan-only">LAN only</option><option value="internet-only">Internet only</option></select></label><label><span>Concurrent devices</span><select name="max_sessions"><option value="1">1 device</option><option value="2">2 devices</option><option value="3">3 devices</option><option value="4">4 devices</option><option value="5" selected>5 devices</option></select></label><label><span>Speed limit</span><select name="rate_limit_kbps"><option value="0">Unlimited</option><option value="5120">5 Mbps</option><option value="10240">10 Mbps</option><option value="25600">25 Mbps</option><option value="51200">50 Mbps</option><option value="102400">100 Mbps</option></select></label><label><span>Data quota</span><select name="quota_mb"><option value="0">Unlimited</option><option value="1024">1 GB / month</option><option value="5120">5 GB / month</option><option value="10240">10 GB / month</option><option value="25600">25 GB / month</option><option value="51200">50 GB / month</option><option value="102400">100 GB / month</option></select></label><label><span>Schedule</span><select name="schedule"><option value="always">Always allowed</option><option value="weekdays">Weekdays · 09:00–18:00</option><option value="daytime">Every day · 08:00–22:00</option></select></label><label><span>VPN DNS</span><select name="dns_mode"><option value="router">RouterOS DNS</option><option value="cloudflare">Cloudflare DNS</option></select></label><label class="toggle"><input type="checkbox" name="notifications" checked><span><strong>Show automated alerts</strong><small>Keep quota, schedule, and access notices visible.</small></span></label></div><p class="form-status" role="status"></p><footer><button type="button" class="quiet" data-close>Cancel</button><button type="submit" class="primary">Save template</button></footer></form></dialog>
"""
    # The edit dialog is an intentionally compact static fragment. Substitute
    # its RouterOS DNS label after construction so it always reflects the
    # configured topology rather than the sample network used in older builds.
    body = body.replace("RouterOS DNS (10.10.10.1)", f"RouterOS DNS ({router_dns_safe})")
    return _page(f"{dashboard_name} · Dashboard", body, script=True, csrf=csrf)
