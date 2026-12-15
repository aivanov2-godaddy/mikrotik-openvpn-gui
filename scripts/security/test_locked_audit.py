import copy
from datetime import date
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("locked_audit", Path(__file__).with_name("check-locked-audit.py"))
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


def fixture():
    # Synthetic complete graph; no real repository/build acceptance is claimed.
    packages = [(policy.ROOT, "0.1.0"), ("webauthn-rs", "0.6.3"), ("serde_with", "3.25.0")]
    packages += [("fixture-dependency-" + str(i), "1.0.0") for i in range(27)]
    all_packages = packages + [("chrono", "0.4.46")]
    toml, metadata_packages, nodes = [], [], []
    for name, version in all_packages:
        root = name == policy.ROOT
        checksum = (policy.CHECKSUM if name == "chrono" else policy.PARENT_CHECKSUM if name == "serde_with"
                    else policy.sha256(name.encode()))
        entry = ["[[package]]", "name = " + json.dumps(name), "version = " + json.dumps(version)]
        if not root:
            entry += ["source = " + json.dumps(policy.REGISTRY), "checksum = " + json.dumps(checksum)]
        if name == "serde_with":
            entry += ['dependencies = ["chrono"]']
        toml.append("\n".join(entry))
        package = {"id": "fixture:" + name, "name": name, "version": version,
                   "source": None if root else policy.REGISTRY, "dependencies": [], "features": {}}
        features = []
        if name == "serde_with":
            package["dependencies"] = [{"name": "chrono", "rename": "chrono_0_4", "optional": True,
                                        "uses_default_features": False, "features": ["serde"]}]
            package["features"] = {"alloc": ["chrono_0_4?/alloc"], "std": ["alloc", "chrono_0_4?/clock", "chrono_0_4?/std"],
                                   "default": ["std", "macros"], "base64": [], "macros": [],
                                   "chrono": ["chrono_0_4"], "chrono_0_4": ["dep:chrono_0_4"]}
            features = ["alloc", "std", "default", "base64", "macros"]
        metadata_packages.append(package)
        nodes.append({"id": package["id"], "features": features})
    lock_bytes = ("version = 4\n\n" + "\n\n".join(toml) + "\n").encode()
    metadata = {"version": 1, "workspace_members": ["fixture:" + policy.ROOT], "packages": metadata_packages,
                "resolve": {"nodes": nodes}}
    inventory = "\n".join(name + " v" + version + (" (/different/clone/path)" if name == policy.ROOT else "")
                          for name, version in packages) + "\n"
    package = {"name": "chrono", "version": "0.4.46", "source": policy.REGISTRY, "checksum": policy.CHECKSUM}
    finding = {"kind": "unmaintained", "denied": True, "package": package,
               "advisory": {"id": policy.ADVISORY, "package": "chrono", "informational": "unmaintained"}}
    report = {"database": {"advisory-count": 1650, "last-commit": "a" * 40},
              "lockfile": {"dependency-count": len(all_packages)},
              "settings": {"ignore": [], "target_arch": [], "target_os": [], "severity": None,
                           "informational_warnings": ["unmaintained", "unsound", "notice"]},
              "vulnerabilities": {"found": False, "count": 0, "list": []}, "warnings": {"unmaintained": [finding]}}
    lock = policy.tomllib.loads(lock_bytes.decode())
    _, active_hash = policy.canonical_inventory(inventory, lock, metadata)
    exception = {"advisory": policy.ADVISORY, "kind": "unmaintained", "package": "chrono", "version": "0.4.46",
                 "source": policy.REGISTRY, "checksum": policy.CHECKSUM,
                 "parent": {"package": "serde_with", "version": "3.25.0", "checksum": policy.PARENT_CHECKSUM},
                 "expires": "2027-01-15", "active_inventory_sha256": active_hash,
                 "reason": "Fixture proves only inactive optional warning assessment.",
                 "evidence": ["https://github.com/rust-lang/cargo/issues/10801"]}
    return {"report": report, "inventory": inventory, "lock_bytes": lock_bytes, "metadata": metadata,
            "exceptions": {"schema": "locked-dependency-assessments/v1", "exceptions": [exception]},
            "audit_exit": 1, "tree_exit": 0, "metadata_exit": 0,
            "lock_before": policy.sha256(lock_bytes), "lock_after": policy.sha256(lock_bytes), "today": date(2026, 12, 15)}


class LockedAuditTests(unittest.TestCase):
    def rejected(self, changes):
        data = fixture()
        changes(data)
        with self.assertRaises((policy.Rejected, ValueError, TypeError)):
            policy.assess(**data)

    def test_exact_inactive_warning_remains_visible_and_clone_paths_do_not_bind(self):
        data = fixture()
        result = policy.assess(**data)
        self.assertTrue(result["allowed"])
        self.assertTrue(result["assessments"][0]["raw_warning_retained"])
        self.assertEqual(result["vulnerability_exemptions"], 0)
        self.assertEqual(len(data["report"]["warnings"]["unmaintained"]), 1)
        data["inventory"] = data["inventory"].replace("/different/clone/path", r"C:\Users\someone\repo")
        self.assertEqual(policy.assess(**data)["active_inventory_sha256"], result["active_inventory_sha256"])

    def test_clean_report_requires_successful_audit_exit(self):
        data = fixture()
        data["report"]["warnings"] = {}
        data["audit_exit"] = 0
        self.assertEqual(policy.assess(**data)["assessments"], [])
        data["audit_exit"] = 1
        with self.assertRaises(policy.Rejected):
            policy.assess(**data)

    def test_every_vulnerability_remains_blocking(self):
        self.rejected(lambda d: d["report"].update(vulnerabilities={"found": True, "count": 1, "list": [{"advisory": "fixture"}]}))
        self.rejected(lambda d: d["report"]["vulnerabilities"].update(list=[{}]))
        self.rejected(lambda d: d["report"]["vulnerabilities"].update(found=True))

    def test_active_chrono_is_rejected_even_with_a_rebound_exception_hash(self):
        data = fixture()
        data["inventory"] += "chrono v0.4.46\n"
        lock = policy.tomllib.loads(data["lock_bytes"].decode())
        _, digest = policy.canonical_inventory(data["inventory"], lock, data["metadata"])
        data["exceptions"]["exceptions"][0]["active_inventory_sha256"] = digest
        with self.assertRaisesRegex(policy.Rejected, "chrono_is_active"):
            policy.assess(**data)

    def test_other_advisories_warning_kinds_versions_and_expiry_are_blocking(self):
        self.rejected(lambda d: d["report"]["warnings"]["unmaintained"][0]["advisory"].update(id="RUSTSEC-2099-0001"))
        self.rejected(lambda d: d["report"]["warnings"].update(unsound=[{}]))
        self.rejected(lambda d: d["report"]["warnings"]["unmaintained"][0]["package"].update(version="0.4.47"))
        self.rejected(lambda d: d.update(today=date(2027, 1, 15)))
        self.rejected(lambda d: d.update(today=date(2027, 1, 16)))
        self.rejected(lambda d: d["exceptions"]["exceptions"][0].update(expires="2028-01-15"))

    def test_command_errors_malformed_reports_and_hidden_audit_filters_fail_closed(self):
        for field, value in [("audit_exit", 2), ("audit_exit", 101), ("audit_exit", 0), ("tree_exit", 1), ("metadata_exit", 1)]:
            with self.subTest(field=field, value=value):
                self.rejected(lambda d: d.update({field: value}))
        self.rejected(lambda d: d["report"].update(error="registry or advisory database failed"))
        self.rejected(lambda d: d["report"].pop("vulnerabilities"))
        self.rejected(lambda d: d["report"]["settings"].update(ignore=[policy.ADVISORY]))
        self.rejected(lambda d: d["report"]["settings"].update(target_os=["linux"]))
        self.rejected(lambda d: d["report"]["settings"].update(severity="critical"))

    def test_inventory_omission_empty_graph_malformed_lines_and_lock_changes_are_blocking(self):
        self.rejected(lambda d: d.update(inventory=""))
        self.rejected(lambda d: d.update(inventory=d["inventory"] + "not a cargo-tree package\n"))
        self.rejected(lambda d: d.update(inventory="\n".join(d["inventory"].splitlines()[:-1])))
        self.rejected(lambda d: d.update(lock_after="0" * 64))
        self.rejected(lambda d: d.update(lock_before="0" * 64, lock_after="0" * 64))
        self.rejected(lambda d: d["report"]["lockfile"].update({"dependency-count": 1}))

    def test_weak_optional_metadata_and_exact_lock_parent_are_required(self):
        def declaration(data):
            return next(p for p in data["metadata"]["packages"] if p["name"] == "serde_with")["dependencies"][0]
        self.rejected(lambda d: declaration(d).update(optional=False))
        self.rejected(lambda d: declaration(d).update(rename="chrono"))
        def activate(data):
            node = next(n for n in data["metadata"]["resolve"]["nodes"] if n["id"] == "fixture:serde_with")
            node["features"].append("chrono_0_4")
        self.rejected(activate)
        def change_parent(data):
            data["lock_bytes"] = data["lock_bytes"].replace(policy.PARENT_CHECKSUM.encode(), b"0" * 64)
            data["lock_before"] = data["lock_after"] = policy.sha256(data["lock_bytes"])
            lock = policy.tomllib.loads(data["lock_bytes"].decode())
            _, digest = policy.canonical_inventory(data["inventory"], lock, data["metadata"])
            data["exceptions"]["exceptions"][0]["active_inventory_sha256"] = digest
        self.rejected(change_parent)


if __name__ == "__main__":
    unittest.main()
