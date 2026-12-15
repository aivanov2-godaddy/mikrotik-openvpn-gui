#!/usr/bin/env python3
"""Fail-closed assessment of the complete locked cargo-audit report.

No findings are removed or ignored by cargo-audit. The sole conditional assessment
is an exact, inactive, unmaintained optional dependency retained by Cargo #10801.
The raw report and command inventories remain independent release artifacts.
"""
import argparse
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
ADVISORY = "RUSTSEC-2026-0543"
CHECKSUM = "5431821880927e54cba8ee9780c01a498b96e7ae3e8fc9916bdd85c073c1e8cb"
PARENT_CHECKSUM = "56cb1ca7c93ae63d6439b5250f6b6b040f7e121f32e5dd2f5d523dd4149b3204"
ROOT = "mikrotik-openvpn-portal"
REQUIRED = {ROOT, "webauthn-rs", "serde_with"}
SHA = re.compile(r"[0-9a-f]{64}")
TREE_LINE = re.compile(r"([A-Za-z0-9][A-Za-z0-9_-]*) v([^\s()]+)(?: \([^\r\n]*\))?(?: \(\*\))?")


class Rejected(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical_inventory(inventory, lock, metadata):
    """Strictly parse full cargo-tree output and bind identities to lock/metadata.

    Metadata's resolve graph also contains Cargo's weak-dependency false positives,
    so it corroborates declarations only. Cargo tree is the active inventory.
    The version-controlled canonical identity digest detects omissions/truncation.
    """
    require(isinstance(metadata, dict) and metadata.get("version") == 1, "metadata_schema_invalid")
    packages = metadata.get("packages")
    require(isinstance(packages, list) and packages and all(isinstance(p, dict) for p in packages), "metadata_packages_missing")
    members = metadata.get("workspace_members")
    require(isinstance(members, list) and members, "metadata_workspace_missing")
    locked = lock.get("package")
    require(isinstance(locked, list) and locked and all(isinstance(p, dict) for p in locked), "lock_packages_missing")
    pairs = set()
    for line in inventory.splitlines():
        if line in ("", "[build-dependencies]", "[dev-dependencies]"):
            continue
        match = TREE_LINE.fullmatch(line)
        require(match is not None, "inventory_line_invalid")
        pairs.add((match[1], match[2]))
    require(len(pairs) >= 25, "inventory_empty_or_incomplete")
    require(REQUIRED <= {name for name, _ in pairs}, "inventory_required_packages_missing")
    identities = []
    for name, version in sorted(pairs):
        matches = [p for p in locked if p.get("name") == name and p.get("version") == version]
        require(len(matches) == 1, "inventory_identity_not_unique_in_lock")
        package = matches[0]
        declarations = [p for p in packages if p.get("name") == name and p.get("version") == version
                        and p.get("source") == package.get("source")]
        require(len(declarations) == 1, "inventory_identity_not_in_metadata")
        source = package.get("source")
        checksum = package.get("checksum")
        if source is None:
            require(declarations[0].get("id") in members, "unbound_local_package")
            source = "workspace"  # Deliberately excludes clone-specific host paths.
            checksum = ""
        elif source.startswith("registry+"):
            require(isinstance(checksum, str) and SHA.fullmatch(checksum), "registry_checksum_missing")
        else:
            require(source.startswith("git+") and re.search(r"#[0-9a-f]{40}$", source), "source_identity_unpinned")
            checksum = ""
        identities.append({"name": name, "version": version, "source": source, "checksum": checksum})
    for member in members:
        matches = [p for p in packages if p.get("id") == member]
        require(len(matches) == 1 and (matches[0]["name"], matches[0]["version"]) in pairs,
                "inventory_workspace_member_missing")
    encoded = json.dumps(identities, sort_keys=True, separators=(",", ":")).encode()
    return pairs, sha256(encoded)


def prove_weak_optional(lock, metadata):
    packages = lock["package"]
    chrono = [p for p in packages if p.get("name") == "chrono"]
    require(len(chrono) == 1 and chrono[0].get("version") == "0.4.46"
            and chrono[0].get("source") == REGISTRY and chrono[0].get("checksum") == CHECKSUM,
            "chrono_locked_identity_changed")
    parents = [p for p in packages if any(d.split()[0] == "chrono" for d in p.get("dependencies", []))]
    require(len(parents) == 1, "chrono_lock_parent_changed")
    parent = parents[0]
    require((parent.get("name"), parent.get("version"), parent.get("source"), parent.get("checksum"))
            == ("serde_with", "3.25.0", REGISTRY, PARENT_CHECKSUM), "chrono_lock_parent_changed")
    matches = [p for p in metadata["packages"] if (p.get("name"), p.get("version"), p.get("source"))
               == ("serde_with", "3.25.0", REGISTRY)]
    require(len(matches) == 1, "serde_with_metadata_missing")
    parent = matches[0]
    declarations = [d for d in parent.get("dependencies", []) if d.get("name") == "chrono"]
    require(len(declarations) == 1, "chrono_optional_declaration_changed")
    dependency = declarations[0]
    require(dependency.get("optional") is True and dependency.get("rename") == "chrono_0_4"
            and dependency.get("uses_default_features") is False
            and dependency.get("features") == ["serde"], "chrono_optional_declaration_changed")
    resolve = metadata.get("resolve")
    require(isinstance(resolve, dict) and isinstance(resolve.get("nodes"), list), "metadata_resolve_missing")
    nodes = [n for n in resolve["nodes"] if n.get("id") == parent.get("id")]
    require(len(nodes) == 1 and isinstance(nodes[0].get("features"), list), "serde_with_features_missing")
    enabled = nodes[0]["features"]
    require(set(enabled) <= {"alloc", "base64", "default", "macros", "std"}
            and {"alloc", "std"} <= set(enabled), "serde_with_enabled_features_changed")
    features = parent.get("features")
    require(isinstance(features, dict), "serde_with_feature_map_missing")
    require("chrono_0_4?/alloc" in features.get("alloc", [])
            and {"chrono_0_4?/clock", "chrono_0_4?/std"} <= set(features.get("std", [])),
            "chrono_weak_feature_proof_missing")
    for feature in enabled:
        values = features.get(feature)
        require(isinstance(values, list), "serde_with_feature_definition_missing")
        require(not any(value in {"chrono", "chrono_0_4", "dep:chrono_0_4"}
                        or value.startswith("chrono_0_4/") for value in values),
                "chrono_strong_feature_enabled")


def assess(report, inventory, lock_bytes, metadata, exceptions, audit_exit, tree_exit,
           metadata_exit, lock_before, lock_after, today=None):
    today = today or datetime.now(timezone.utc).date()
    require(all(type(value) is int for value in (audit_exit, tree_exit, metadata_exit))
            and audit_exit in (0, 1) and tree_exit == 0 and metadata_exit == 0, "audit_or_inventory_command_failed")
    lock_hash = sha256(lock_bytes)
    require(isinstance(lock_before, str) and SHA.fullmatch(lock_before)
            and lock_before == lock_after == lock_hash, "lock_changed_or_unbound")
    lock = tomllib.loads(lock_bytes.decode("utf-8"))
    require(isinstance(report, dict), "audit_report_invalid")
    required = {"database", "lockfile", "settings", "vulnerabilities", "warnings"}
    require(required <= report.keys() and report.keys() <= required | {"errors", "error"}, "audit_report_schema_invalid")
    require(not report.get("error") and not report.get("errors"), "audit_report_contains_errors")
    database = report["database"]
    require(isinstance(database, dict) and type(database.get("advisory-count")) is int
            and database["advisory-count"] > 0 and re.fullmatch(r"[0-9a-f]{40}", database.get("last-commit", "")), "advisory_database_identity_missing")
    require(isinstance(report["lockfile"], dict)
            and report["lockfile"].get("dependency-count") == len(lock.get("package", [])), "raw_lock_inventory_incomplete")
    settings = report["settings"]
    require(isinstance(settings, dict) and settings.get("ignore") == []
            and settings.get("target_arch") == [] and settings.get("target_os") == []
            and settings.get("severity") is None
            and set(settings.get("informational_warnings", [])) == {"unmaintained", "unsound", "notice"}, "audit_settings_weakened")
    vulnerabilities = report["vulnerabilities"]
    require(isinstance(vulnerabilities, dict) and vulnerabilities.get("found") is False
            and type(vulnerabilities.get("count")) is int and vulnerabilities["count"] == 0
            and vulnerabilities.get("list") == [], "vulnerability_is_blocking")
    pairs, inventory_hash = canonical_inventory(inventory, lock, metadata)
    warnings = report["warnings"]
    require(isinstance(warnings, dict) and warnings.keys() <= {"unmaintained", "unsound", "notice", "yanked"}, "warning_schema_invalid")
    findings = []
    for kind, values in warnings.items():
        require(isinstance(values, list), "warning_list_invalid")
        for finding in values:
            require(kind == "unmaintained" and isinstance(finding, dict), "other_warning_is_blocking")
            findings.append(finding)
    require((audit_exit == 1) == bool(findings), "audit_exit_report_mismatch")
    require(isinstance(exceptions, dict) and exceptions.get("schema") == "locked-dependency-assessments/v1"
            and isinstance(exceptions.get("exceptions"), list), "assessment_configuration_invalid")
    accepted = []
    if findings:
        require(len(findings) == 1 and len(exceptions["exceptions"]) == 1, "unreviewed_warning_is_blocking")
        finding, exception = findings[0], exceptions["exceptions"][0]
        require(isinstance(exception, dict), "assessment_configuration_invalid")
        package, advisory = finding.get("package", {}), finding.get("advisory", {})
        require(isinstance(package, dict) and isinstance(advisory, dict), "warning_schema_invalid")
        require(finding.get("kind") == "unmaintained" and finding.get("denied") is True
                and advisory.get("id") == ADVISORY and advisory.get("package") == "chrono"
                and advisory.get("informational") == "unmaintained"
                and (package.get("name"), package.get("version"), package.get("source"), package.get("checksum"))
                == ("chrono", "0.4.46", REGISTRY, CHECKSUM), "unreviewed_warning_is_blocking")
        require((exception.get("advisory"), exception.get("kind"), exception.get("package"), exception.get("version"), exception.get("source"), exception.get("checksum"))
                == (ADVISORY, "unmaintained", "chrono", "0.4.46", REGISTRY, CHECKSUM), "assessment_identity_changed")
        require(exception.get("parent") == {"package": "serde_with", "version": "3.25.0", "checksum": PARENT_CHECKSUM}, "assessment_parent_changed")
        require(exception.get("expires") == "2027-01-15" and today < date.fromisoformat(exception["expires"]), "assessment_expired")
        require(isinstance(exception.get("reason"), str) and exception["reason"].strip()
                and "https://github.com/rust-lang/cargo/issues/10801" in exception.get("evidence", []), "assessment_rationale_missing")
        require(not any(name == "chrono" for name, _ in pairs), "chrono_is_active")
        require(exception.get("active_inventory_sha256") == inventory_hash, "reviewed_active_inventory_changed")
        prove_weak_optional(lock, metadata)
        accepted.append({"advisory": ADVISORY, "package": "chrono", "version": "0.4.46",
                         "classification": "inactive_optional_unmaintained_dependency", "expires": exception["expires"],
                         "raw_warning_retained": True, "evidence": exception["evidence"]})
    return {"schema": "locked-audit-policy/v1", "allowed": True, "assessed_on": today.isoformat(),
            "lock_sha256": lock_hash, "active_inventory_sha256": inventory_hash,
            "active_packages": len(pairs), "audit_exit": audit_exit, "tree_exit": tree_exit,
            "metadata_exit": metadata_exit, "vulnerability_exemptions": 0, "assessments": accepted}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("report", "inventory", "metadata", "lockfile", "exceptions", "output", "lock-before", "lock-after"):
        parser.add_argument("--" + name, required=True)
    for name in ("audit-exit", "tree-exit", "metadata-exit"):
        parser.add_argument("--" + name, required=True, type=int)
    args = parser.parse_args()
    receipt = {"schema": "locked-audit-policy/v1", "allowed": False}
    try:
        report_bytes = Path(args.report).read_bytes()
        inventory_bytes = Path(args.inventory).read_bytes()
        metadata_bytes = Path(args.metadata).read_bytes()
        receipt = assess(json.loads(report_bytes), inventory_bytes.decode("utf-8"), Path(args.lockfile).read_bytes(),
                         json.loads(metadata_bytes), json.loads(Path(args.exceptions).read_bytes()), args.audit_exit,
                         args.tree_exit, args.metadata_exit, args.lock_before, args.lock_after)
        receipt.update(raw_audit_sha256=sha256(report_bytes), raw_inventory_sha256=sha256(inventory_bytes),
                       metadata_sha256=sha256(metadata_bytes))
    except (Rejected, ValueError, TypeError, KeyError, AttributeError, OSError) as error:
        receipt["reason"] = str(error)
    Path(args.output).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print("Locked dependency audit: " + ("PASS" if receipt["allowed"] else "FAIL: " + receipt.get("reason", "unknown")))
    return 0 if receipt["allowed"] else 1


if __name__ == "__main__":
    sys.exit(main())
