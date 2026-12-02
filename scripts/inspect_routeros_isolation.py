"""Report bounded, read-only RouterOS isolation observations, never release approval.

This diagnostic does not query environment lists, keys or values. Paths, identifiers,
credentials and raw RouterOS records stay in memory and are not reported.
Two equal observations do not prove inventory visibility, path independence,
concurrent-writer exclusion, application isolation or target-bound readiness.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, Iterable

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routeros_binary import RouterOSBinaryConnection, RouterOSReply


FORMAT = "vpn-dashboard-isolation-observations-v2"
MAX_RECORDS = 1024
MAX_FIELD_CHARS = 4096
MAX_REPORT_BYTES = 1536
ID = re.compile(r"^\*[0-9A-Fa-f]{1,32}$")
MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
VERSION = frozenset({"7.25.2", "7.25.2 (stable)"})
MENUS = {
    "container": ("/container/print", (".id", "name", "interface", "root-dir", "layer-dir", "mountlists", "mount")),
    "mounts": ("/container/mounts/print", (".id", "list", "src", "dst", "mode", "disabled")),
    "veth": (
        "/interface/veth/print",
        (
            ".id", "name", "disabled", "address", "gateway", "gateway6", "dhcp",
            "dhcp-address", "mac-address", "container-mac-address",
        ),
    ),
    "bridge_ports": ("/interface/bridge/port/print", (".id", "interface", "bridge", "disabled")),
    # This bounded projection is compared in RouterOS reply order so policy
    # reordering is visible. It does not cover every matcher or prove isolation.
    "filter_rules": (
        "/ip/firewall/filter/print",
        (
            ".id", "chain", "action", "disabled", "src-address", "dst-address",
            "src-address-list", "dst-address-list", "in-interface", "out-interface",
            "in-interface-list", "out-interface-list", "connection-state",
            "connection-nat-state", "jump-target",
        ),
    ),
}
TARGETS = ("vpn-dashboard-canary", "vpn-dashboard-production")
READ_STAGES = (
    "initial_version", "first_container", "first_mounts", "first_veth", "first_bridge_ports",
    "first_filter_rules", "second_container", "second_mounts", "second_veth", "second_bridge_ports",
    "second_filter_rules", "final_version",
)
RESOURCE_FAILURES = frozenset({
    "request_failed", "reply_shape", "missing_requested_field", "unexpected_field", "invalid_field_type",
    "unsupported_version", "extra_fields_observed", "projection_status_unverified",
})


class ResourceFailure(Exception):
    def __init__(self, category: str):
        self.category = category if category in RESOURCE_FAILURES else "reply_shape"
        super().__init__(self.category)


def _report() -> dict[str, Any]:
    return {
        "format": FORMAT,
        "collected": False,
        "isolation_unverified": True,
        "visibility_unverified": True,
        "physical_path_identity_unverified": True,
        "environment_values_unobserved": True,
        "environment_groups_unobserved": True,
        "network_policy_unobserved": True,
        "forward_policy_projection_observed": False,
        "forward_policy_projection_drift": None,
        "duplicate_reply_fields_unverified": True,
        "concurrent_changes_unexcluded": True,
        "target_readiness_unverified": True,
        "unknown_fields": True,
        "direct_mounts_unassessed": True,
        "observed_drift": None,
        "potential_lexical_overlap": None,
        "potential_other_container_overlap": None,
        "potential_shared_layer": None,
        "potential_other_container_layer": None,
        "potential_shared_interface": None,
        "potential_other_container_interface": None,
        "potential_shared_bridge": None,
        "potential_other_container_bridge": None,
        "potential_shared_veth_subnet": None,
        "potential_other_container_veth_subnet": None,
        # IPv6 Router Advertisements/SLAAC are not part of this bounded
        # projection, so configured IPv4 and DHCP fields cannot account for
        # every address a container may receive on its bridge.
        "ipv6_neighbor_discovery_unassessed": True,
        "veth_addressing_unassessed": True,
        "failure_category": None,
        "failure_stage": None,
        "failure_reason": None,
    }


def _records(
    replies: Iterable[RouterOSReply], fields: tuple[str, ...], *, preserve_order: bool = False,
) -> list[dict[str, str]]:
    response = list(replies)
    if not response or response[-1].kind not in {"done", "empty"}:
        raise ValueError("incomplete response")
    if any(reply.kind != "re" or reply.dead for reply in response[:-1]):
        raise ValueError("invalid response")
    if response[-1].kind == "empty" and len(response) != 1:
        raise ValueError("invalid empty response")
    records: list[dict[str, str]] = []
    seen: set[str] = set()
    for reply in response[:-1]:
        if set(reply.attributes) - set(fields) - {".tag"}:
            raise ValueError("unexpected field")
        row = {key: value for key, value in reply.attributes.items() if key != ".tag"}
        identifier = row.get(".id")
        if not isinstance(identifier, str) or not ID.fullmatch(identifier) or identifier in seen:
            raise ValueError("ambiguous identity")
        if any(not isinstance(value, str) or len(value) > MAX_FIELD_CHARS or "\ufffd" in value or not value.isprintable()
               for value in row.values() if value):
            raise ValueError("invalid value")
        if any(not isinstance(value, str) for value in row.values()):
            raise ValueError("invalid value")
        seen.add(identifier)
        records.append(row)
        if len(records) > MAX_RECORDS:
            raise ValueError("inventory too large")
    return records if preserve_order else sorted(records, key=lambda row: row[".id"])


def _path(value: Any) -> tuple[str, ...] | None:
    if not isinstance(value, str) or not value or len(value) > MAX_FIELD_CHARS or "\\" in value:
        return None
    parts = value.removeprefix("/").split("/")
    if any(not part or part in {".", ".."} or not part.isprintable() for part in parts):
        return None
    return tuple(parts)


def _members(value: Any) -> set[str] | None:
    if not isinstance(value, str) or len(value) > MAX_FIELD_CHARS:
        return None
    if not value:
        return set()
    values = value.split(",")
    if any(not part or part != part.strip() or not part.isprintable() for part in values):
        return None
    return set(values) if len(values) == len(set(values)) else None


def _enabled(value: Any) -> bool | None:
    if value in {"false", "no"}:
        return True
    if value in {"true", "yes"}:
        return False
    return None


def _boolean(value: Any) -> bool | None:
    if value in {"false", "no"}:
        return False
    if value in {"true", "yes"}:
        return True
    return None


def _address_networks(value: Any) -> set[Any] | None:
    """Parse RouterOS VETH address properties without retaining raw values."""
    if not isinstance(value, str) or len(value) > MAX_FIELD_CHARS:
        return None
    if not value:
        return set()
    networks: set[Any] = set()
    for raw in value.split(","):
        if not raw or raw != raw.strip() or not raw.isprintable():
            return None
        try:
            networks.add(ipaddress.ip_interface(raw).network)
        except ValueError:
            return None
    return networks


def _veth_networks(row: dict[str, str]) -> set[Any] | None:
    """Return assigned container-side networks only when address mode is known."""
    required = {
        ".id", "name", "disabled", "address", "gateway", "gateway6", "dhcp",
        "dhcp-address", "mac-address", "container-mac-address",
    }
    if not required.issubset(row):
        return None
    if _enabled(row["disabled"]) is not True:
        return None
    for field in ("mac-address", "container-mac-address"):
        mac = row[field]
        if not MAC.fullmatch(mac) or mac.casefold() == "00:00:00:00:00:00":
            return None
    for field, version in (("gateway", 4), ("gateway6", 6)):
        if not row[field]:
            continue
        try:
            if ipaddress.ip_address(row[field].split("%", 1)[0]).version != version:
                return None
        except ValueError:
            return None
    static = _address_networks(row["address"])
    leased = _address_networks(row["dhcp-address"])
    dhcp = _boolean(row["dhcp"])
    if static is None or leased is None or dhcp is None:
        return None
    networks = static | leased
    if not networks or (dhcp and not leased):
        return None
    return networks


def _networks_overlap(first: set[Any], second: set[Any]) -> bool:
    return any(a.version == b.version and a.overlaps(b) for a in first for b in second)


def _overlap(first: tuple[str, ...], second: tuple[str, ...]) -> bool:
    return first[:len(second)] == second or second[:len(first)] == first


def _version(read: Callable[[str, tuple[str, ...]], list[dict[str, str]]]) -> str:
    records = read("/system/resource/print", ("version",))
    if len(records) != 1 or set(records[0]) != {"version"} or records[0]["version"] not in VERSION:
        raise ResourceFailure("unsupported_version")
    return records[0]["version"]


def _snapshot(read: Callable[[str, tuple[str, ...]], list[dict[str, str]]]) -> dict[str, list[dict[str, str]]]:
    return {name: read(path, fields) for name, (path, fields) in MENUS.items()}


def observe(read: Callable[[str, tuple[str, ...]], list[dict[str, str]]]) -> dict[str, Any]:
    """Classify narrow observations; even a clean result remains unverified."""
    result = _report()
    stage = "analysis"
    index = 0

    def staged_read(path: str, fields: tuple[str, ...]) -> list[dict[str, str]]:
        nonlocal stage, index
        if index >= len(READ_STAGES):
            stage = "analysis"
            raise ValueError("unexpected read count")
        stage = READ_STAGES[index]
        index += 1
        return read(path, fields)

    try:
        before_version = _version(staged_read)
        before = _snapshot(staged_read)
        after = _snapshot(staged_read)
        if _version(staged_read) != before_version:
            raise ValueError("version changed")
        stage = "analysis"
        result["observed_drift"] = [name for name in MENUS if before[name] != after[name]]
        result["forward_policy_projection_observed"] = True
        result["forward_policy_projection_drift"] = before["filter_rules"] != after["filter_rules"]
        # Environment groups are not queried, so the overall observation
        # always has unknown fields even when all requested fields are present.
        result["unknown_fields"] = True
        result["direct_mounts_unassessed"] = False
        containers = after["container"]
        selected = []
        for name in TARGETS:
            found = [row for row in containers if row.get("name") == name]
            if len(found) != 1:
                raise ValueError("ambiguous targets")
            selected.append(found[0])
        if selected[0][".id"] == selected[1][".id"]:
            raise ValueError("ambiguous targets")
        paths: dict[str, list[tuple[str, ...]]] = {}
        layers: dict[str, tuple[str, ...] | None] = {}
        bridges: dict[str, str | None] = {}
        veth_networks: dict[str, set[Any] | None] = {}
        for container in containers:
            identifier = container[".id"]
            values: list[tuple[str, ...]] = []
            for key in ("root-dir", "layer-dir"):
                value = _path(container.get(key))
                if value is None:
                    result["unknown_fields"] = True
                else:
                    values.append(value)
                if key == "layer-dir":
                    layers[identifier] = value
            groups = _members(container.get("mountlists"))
            if groups is None:
                result["unknown_fields"] = True
                groups = set()
            resolved: set[str] = set()
            for mount in after["mounts"]:
                if mount.get("list") not in groups:
                    continue
                resolved.add(mount["list"])
                enabled = _enabled(mount.get("disabled"))
                source = _path(mount.get("src"))
                if enabled is None or source is None or _path(mount.get("dst")) is None or mount.get("mode") not in {
                    "ro", "rw", "ro,noexec", "rw,noexec"
                }:
                    result["unknown_fields"] = True
                if enabled is not False and source is not None:
                    values.append(source)
            if resolved != groups:
                result["unknown_fields"] = True
            direct = container.get("mount")
            if direct is None:
                result["unknown_fields"] = True
                result["direct_mounts_unassessed"] = True
            elif direct:
                result["direct_mounts_unassessed"] = True
                result["unknown_fields"] = True
            interface = container.get("interface")
            bridges[identifier] = None
            if not isinstance(interface, str) or not interface:
                result["unknown_fields"] = True
            else:
                matches = [row for row in after["veth"] if row.get("name") == interface]
                ports = [row for row in after["bridge_ports"] if row.get("interface") == interface]
                if (len(matches) != 1 or len(ports) != 1 or _enabled(matches[0].get("disabled")) is not True
                        or _enabled(ports[0].get("disabled")) is not True
                        or not isinstance(ports[0].get("bridge"), str)
                        or not ports[0]["bridge"].strip()):
                    result["unknown_fields"] = True
                else:
                    bridges[identifier] = ports[0]["bridge"]
                if len(matches) == 1:
                    veth_networks[identifier] = _veth_networks(matches[0])
                    if veth_networks[identifier] is None:
                        result["veth_addressing_unassessed"] = True
            if not isinstance(interface, str) or not interface or len([row for row in after["veth"] if row.get("name") == interface]) != 1:
                veth_networks[identifier] = None
            paths[identifier] = values
        canary, production = selected
        cid, pid = canary[".id"], production[".id"]
        result["potential_lexical_overlap"] = any(_overlap(a, b) for a in paths[cid] for b in paths[pid])
        others = [row for row in containers if row[".id"] not in {cid, pid}]
        result["potential_other_container_overlap"] = any(
            _overlap(a, b) for row in others for a in paths[cid] for b in paths[row[".id"]]
        )
        result["potential_shared_layer"] = layers[cid] is not None and layers[cid] == layers[pid]
        result["potential_other_container_layer"] = layers[cid] is not None and any(
            layers[cid] == layers[row[".id"]] for row in others
        )
        result["potential_shared_interface"] = bool(
            canary.get("interface") and canary.get("interface") == production.get("interface")
        )
        result["potential_other_container_interface"] = bool(canary.get("interface")) and any(
            canary.get("interface") == row.get("interface") for row in others
        )
        result["potential_shared_bridge"] = bridges[cid] is not None and bridges[cid] == bridges[pid]
        result["potential_other_container_bridge"] = bridges[cid] is not None and any(
            bridges[cid] == bridges[row[".id"]] for row in others
        )
        canary_networks = veth_networks.get(cid)
        production_networks = veth_networks.get(pid)
        if canary_networks is not None and production_networks is not None:
            result["potential_shared_veth_subnet"] = _networks_overlap(canary_networks, production_networks)
        other_networks = [veth_networks.get(row[".id"]) for row in others]
        if canary_networks is not None and all(networks is not None for networks in other_networks):
            result["potential_other_container_veth_subnet"] = any(
                _networks_overlap(canary_networks, networks) for networks in other_networks if networks is not None
            )
        # Keep this unknown even when all static/DHCP fields parse: bridge
        # Router Advertisement and SLAAC state are not observed here.
        result["ipv6_neighbor_discovery_unassessed"] = True
        result["veth_addressing_unassessed"] = True
        result["collected"] = True
    except Exception as error:
        result = _report()
        result["failure_category"] = "collection_unavailable_or_ambiguous"
        result["failure_stage"] = stage
        if isinstance(error, ResourceFailure) and stage in {"initial_version", "final_version"}:
            result["failure_reason"] = error.category if error.category in RESOURCE_FAILURES else None
    return result


def collect(connection: RouterOSBinaryConnection) -> dict[str, Any]:
    def read(path: str, fields: tuple[str, ...]) -> list[dict[str, str]]:
        try:
            replies = connection.execute(path, query=(".proplist=" + ",".join(fields),))
        except Exception:
            if path == "/system/resource/print":
                raise ResourceFailure("request_failed") from None
            raise
        replies = list(replies)
        # A missing/unknown signal is ambiguous. Check every record and
        # terminal reply without accessing the stripped fields themselves.
        signals = [getattr(reply, "extra_fields_observed", None) for reply in replies]
        if any(signal is not False for signal in signals):
            if path == "/system/resource/print":
                reason = "extra_fields_observed" if any(signal is True for signal in signals) else "projection_status_unverified"
                raise ResourceFailure(reason)
            raise ValueError("unexpected response fields")
        if path == "/system/resource/print":
            response = replies
            if len(response) != 2 or response[0].kind != "re" or response[0].dead or response[1].kind != "done":
                raise ResourceFailure("reply_shape")
            values = {k: v for k, v in response[0].attributes.items() if k != ".tag"}
            if "version" not in values:
                raise ResourceFailure("missing_requested_field")
            if set(values) != {"version"}:
                raise ResourceFailure("unexpected_field")
            if not isinstance(values["version"], str):
                raise ResourceFailure("invalid_field_type")
            return [values]
        return _records(replies, fields, preserve_order=path == "/ip/firewall/filter/print")

    return observe(read)


def main() -> int:
    connection: RouterOSBinaryConnection | None = None
    try:
        host = os.environ.get("ROUTEROS_INVENTORY_HOST", "")
        username = os.environ.get("ROUTEROS_INVENTORY_USERNAME", "")
        password = os.environ.get("ROUTEROS_INVENTORY_PASSWORD", "")
        port = int(os.environ.get("ROUTEROS_INVENTORY_PORT", "8729"))
        if not host or not username or not password or not 1 <= port <= 65535:
            raise ValueError("configuration")
        connection = RouterOSBinaryConnection(
            host, port=port, ca_file=os.environ.get("ROUTEROS_INVENTORY_CA_FILE") or None, timeout=10,
        )
        connection.connect(username, password)
        report = collect(connection)
    except Exception:
        report = _report()
        report["failure_category"] = "configuration_or_transport_unavailable"
        report["failure_stage"] = "configuration_or_transport"
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                report = _report()
                report["failure_category"] = "configuration_or_transport_unavailable"
                report["failure_stage"] = "connection_close"
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":"))
    if len(encoded.encode("utf-8")) + 1 > MAX_REPORT_BYTES:
        report = _report()
        report["failure_category"] = "configuration_or_transport_unavailable"
        report["failure_stage"] = "output_limit"
        encoded = json.dumps(report, sort_keys=True, separators=(",", ":"))
    print(encoded)
    return 0 if report["collected"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
