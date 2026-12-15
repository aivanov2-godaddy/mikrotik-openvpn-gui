"""Fail closed on uncovered HIGH/CRITICAL findings; retain the unfiltered report."""

import argparse
import datetime as dt
import json
from pathlib import Path
import sys


def evaluate(subject, report, exceptions, today, expected_config=None):
    if report.get("SchemaVersion") != 2 or not report.get("Results"):
        raise ValueError("Missing or unsupported scanner report")
    results = report["Results"]
    metadata = report["Metadata"]
    if expected_config and metadata.get("ImageID") != expected_config:
        raise ValueError("Scanner report does not match the candidate config digest")
    image = metadata["ImageConfig"]
    if image.get("os") != "linux" or image.get("architecture") != "arm64":
        raise ValueError("Report must describe the Linux ARM64 image")
    if metadata["OS"].get("EOSL"):
        raise ValueError("Image operating system has reached end of support")
    config = image["config"]
    if subject == "portal" and (config.get("User") != "10001:10001" or
                                config.get("Entrypoint") != ["/usr/local/bin/docker-entrypoint.sh"]):
        raise ValueError("Portal runtime identity changed")
    if subject == "redis" and (config.get("Entrypoint") != ["docker-entrypoint.sh"] or
                               config.get("Cmd") != ["redis-server"]):
        raise ValueError("Reviewed Redis entrypoint changed")
    os_results = [result for result in results if result.get("Class") == "os-pkgs"]
    if not os_results or not any(result.get("Packages") for result in os_results):
        raise ValueError("OS package inventory is missing")
    if subject == "portal" and not any(
        result.get("Type") == "rustbinary"
        and result.get("Target", "").lstrip("/") == "usr/local/bin/vpn-portal"
        and any(package.get("Name") == "mikrotik-openvpn-portal"
                for package in result.get("Packages", []))
        for result in results
    ):
        raise ValueError("Auditable Rust binary inventory is missing")
    packages = {package["Name"] for result in results for package in result.get("Packages", [])}
    denied_packages = {
        "portal": {"minizip", "libminizip1", "systemd-homed", "perl-modules-5.36", "dpkg-dev", "libdpkg-perl"},
        "redis": {"openrc", "busybox-extras-openrc"},
    }[subject]
    if packages & denied_packages:
        raise ValueError("Reviewed exception prerequisites changed: " + ", ".join(sorted(packages & denied_packages)))
    applicable = [entry for entry in exceptions if entry["subject"] == subject]
    for entry in applicable:
        if entry.get("status") not in {"not_affected", "accepted_risk"}:
            raise ValueError("Unknown exception status: " + entry["id"])
        if dt.date.fromisoformat(entry["expires"]) < today:
            raise ValueError("Expired exception: " + entry["id"])
        if not entry.get("reason") or not entry.get("reference", "").startswith("https://"):
            raise ValueError("Exception needs its rationale and source")
    blocked, accepted = [], []
    counts = {}
    for result in results:
        for finding in result.get("Vulnerabilities", []):
            severity = finding.get("Severity", "UNKNOWN")
            counts[severity] = counts.get(severity, 0) + 1
            if severity not in {"HIGH", "CRITICAL"}:
                continue
            match = next((entry for entry in applicable if
                          entry["id"] == finding["VulnerabilityID"]
                          and entry["packages"].get(finding["PkgName"]) == finding["InstalledVersion"]
                          and entry["os"] == metadata["OS"]["Family"]
                          and entry["os_version"] == metadata["OS"]["Name"]), None)
            record = {key: finding.get(key) for key in (
                "VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity")}
            if match and (not finding.get("FixedVersion") or match["status"] == "not_affected"):
                accepted.append({**record, "status": match["status"], "reason": match["reason"], "expires": match["expires"]})
            else:
                blocked.append(record)
    return {"subject": subject, "date": today.isoformat(), "occurrences": counts,
            "accepted": accepted, "blocked": blocked, "passed": not blocked}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("subject", choices=["portal", "redis"])
    parser.add_argument("report", type=Path)
    parser.add_argument("--exceptions", type=Path, default=Path("scripts/security/exceptions.json"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-config", required=True)
    args = parser.parse_args()
    try:
        import re
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", args.expected_config):
            raise ValueError("Expected config must be a SHA-256 digest")
        result = evaluate(args.subject, json.loads(args.report.read_text(encoding="utf-8-sig")),
                          json.loads(args.exceptions.read_text(encoding="utf-8")),
                          dt.datetime.now(dt.timezone.utc).date(), args.expected_config)
    except (ValueError, KeyError, TypeError) as error:
        result = {"passed": False, "error": str(error)}
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
