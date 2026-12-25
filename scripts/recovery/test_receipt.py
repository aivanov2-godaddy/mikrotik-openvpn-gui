import importlib.util
import datetime as dt
import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("recovery_receipt", Path(__file__).with_name("receipt.py"))
receipt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipt)


class RecoveryReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="mikrotik-recovery-test-")
        self.addCleanup(self.temporary.cleanup)
        self.bundle = Path(self.temporary.name) / "bundle"
        self.bundle.mkdir()
        self.files = {
            "routeros/backup.backup": b"synthetic-binary-backup",
            "routeros/export.rsc": b"synthetic-sensitive-export",
            "routeros/certificates.p12": b"synthetic-encrypted-certificate-bundle",
            "portal/portal.sqlite": b"synthetic-sqlite-snapshot",
        }
        for relative, content in self.files.items():
            path = self.bundle / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.metadata = {
            "bundle": self.bundle,
            "target_label": "lab-router-a",
            "board_name": "RB5009UG+S+",
            "architecture": "arm64",
            "routeros_version": "7.22.3",
            "portal_image_digest": "sha256:" + "a" * 64,
            "source_revision": "b" * 40,
            "profile_key_required": False,
        }

    def create_args(self, **overrides):
        values = {**self.metadata, **overrides}
        values["command"] = "create"
        values["captured_utc"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat()
        values["artifact"] = [
            "routeros_backup=routeros/backup.backup",
            "routeros_export=routeros/export.rsc",
            "routeros_certificates=routeros/certificates.p12",
            "portal_sqlite=portal/portal.sqlite",
        ]
        return receipt.argparse.Namespace(**values)

    def verify_args(self, **overrides):
        return receipt.argparse.Namespace(
            **{"command": "verify", "max_age_hours": 24, **self.metadata, **overrides}
        )

    def replace_receipt(self, value):
        (self.bundle / "receipt.json").write_text(receipt.json.dumps(value), encoding="utf-8")

    def read_receipt(self):
        return receipt.json.loads((self.bundle / "receipt.json").read_text(encoding="utf-8"))

    def portal_args(self, command, **overrides):
        portal = Path(self.temporary.name) / "portal-only"
        portal.mkdir(exist_ok=True)
        database = portal / "portal.sqlite"
        if not database.exists():
            database.write_bytes(b"synthetic-portal-database")
        values = {**self.metadata, "bundle": portal, "scope": "portal", **overrides}
        values.update(command=command, max_age_hours=24)
        if command == "create":
            values.update(captured_utc=(dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1)).isoformat(),
                          artifact=["portal_sqlite=portal.sqlite"])
        return receipt.argparse.Namespace(**values)

    def test_portal_only_receipt_verifies_without_router_artifacts(self):
        args = self.portal_args("create")
        created = receipt.create(args)
        verified = receipt.verify(self.portal_args("verify"))
        self.assertEqual(verified["result"], "verified")
        for result in (created, verified):
            self.assertEqual(result["scope"], "portal")
            self.assertIs(result["routeros_restore_tested"], False)
        value = receipt.json.loads((args.bundle / "receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(value["format"], "mikrotik-openvpn-gui-portal-recovery-receipt-v1")
        self.assertEqual(set(value["artifacts"]), {"portal_sqlite"})
        with self.assertRaisesRegex(receipt.ReceiptError, "scope"):
            receipt.verify(self.portal_args("verify", scope="full"))

    def test_full_receipt_cannot_be_verified_as_portal_only(self):
        receipt.create(self.create_args())
        with self.assertRaisesRegex(receipt.ReceiptError, "scope"):
            receipt.verify(self.verify_args(scope="portal"))

    def test_portal_only_receipt_detects_tampering(self):
        args = self.portal_args("create")
        receipt.create(args)
        (args.bundle / "portal.sqlite").write_bytes(b"changed")
        with self.assertRaisesRegex(receipt.ReceiptError, "differs from the receipt"):
            receipt.verify(self.portal_args("verify"))

    def test_portal_scope_requires_database_and_conditional_profile_key(self):
        args = self.portal_args("create", profile_key_required=True)
        with self.assertRaisesRegex(receipt.ReceiptError, "requires a labelled key"):
            receipt.create(args)
        (args.bundle / "profile-key").write_bytes(b"synthetic-profile-key")
        args.artifact.append("portal_profile_key=profile-key")
        receipt.create(args)
        self.assertEqual(receipt.verify(self.portal_args("verify", profile_key_required=True))["result"], "verified")
        with self.assertRaisesRegex(receipt.ReceiptError, "requirement does not match"):
            receipt.verify(self.portal_args("verify"))

    def test_portal_scope_rejects_router_roles_and_missing_database(self):
        args = self.portal_args("create")
        args.artifact = []
        with self.assertRaisesRegex(receipt.ReceiptError, "required artifacts"):
            receipt.create(args)
        args.artifact = ["portal_sqlite=portal.sqlite", "routeros_backup=portal.sqlite"]
        with self.assertRaisesRegex(receipt.ReceiptError, "known names"):
            receipt.create(args)

    def test_create_and_verify_keeps_receipt_non_sensitive_and_target_bound(self):
        result = receipt.create(self.create_args())
        self.assertEqual(result["result"], "created")
        contents = (self.bundle / "receipt.json").read_text(encoding="utf-8")
        self.assertNotIn("synthetic-sensitive-export", contents)
        self.assertNotIn("password", contents.lower())
        self.assertEqual(receipt.verify(self.verify_args())["result"], "verified")

    def test_existing_receipt_is_never_overwritten(self):
        receipt.create(self.create_args())
        original = (self.bundle / "receipt.json").read_bytes()
        with self.assertRaisesRegex(receipt.ReceiptError, "already exists"):
            receipt.create(self.create_args())
        self.assertEqual((self.bundle / "receipt.json").read_bytes(), original)

    def test_tampered_or_partial_artifact_is_rejected(self):
        receipt.create(self.create_args())
        (self.bundle / "portal/portal.sqlite").write_bytes(b"partial")
        with self.assertRaisesRegex(receipt.ReceiptError, "differs from the receipt"):
            receipt.verify(self.verify_args())

    def test_missing_and_unexpected_files_are_rejected(self):
        receipt.create(self.create_args())
        (self.bundle / "routeros/certificates.p12").unlink()
        with self.assertRaisesRegex(receipt.ReceiptError, "differs from the receipt"):
            receipt.verify(self.verify_args())

    def test_extra_file_is_rejected(self):
        receipt.create(self.create_args())
        (self.bundle / "partial.transfer").write_bytes(b"unfinished")
        with self.assertRaisesRegex(receipt.ReceiptError, "differs from the receipt"):
            receipt.verify(self.verify_args())

    def test_unfinished_transfer_file_is_rejected_before_receipt_creation(self):
        (self.bundle / "routeros/backup.backup.partial").write_bytes(b"incomplete")
        with self.assertRaisesRegex(receipt.ReceiptError, "unfinished transfer"):
            receipt.create(self.create_args())

    def test_wrong_target_version_image_or_source_is_rejected(self):
        receipt.create(self.create_args())
        for change in (
            {"target_label": "lab-router-b"},
            {"routeros_version": "7.22.2"},
            {"portal_image_digest": "sha256:" + "c" * 64},
            {"source_revision": "d" * 40},
        ):
            with self.subTest(change=change), self.assertRaisesRegex(receipt.ReceiptError, "does not match"):
                receipt.verify(self.verify_args(**change))

    def test_enabled_profile_key_must_be_present_and_is_hashed(self):
        with self.assertRaisesRegex(receipt.ReceiptError, "requires a labelled key"):
            receipt.create(self.create_args(profile_key_required=True))
        key_path = self.bundle / "portal/profile-encryption-key"
        key_path.write_bytes(b"synthetic-key-material")
        args = self.create_args(profile_key_required=True)
        args.artifact.append("portal_profile_key=portal/profile-encryption-key")
        receipt.create(args)
        self.assertEqual(receipt.verify(self.verify_args(profile_key_required=True))["result"], "verified")

    def test_receipt_rejects_addresses_and_never_echoes_artifact_bytes(self):
        args = self.create_args(target_label="192.0.2.10")
        with self.assertRaisesRegex(receipt.ReceiptError, "not an address"):
            receipt.create(args)
        self.assertNotIn("synthetic-sensitive-export", str(args))

    def test_stale_receipt_is_rejected(self):
        receipt.create(self.create_args())
        path = self.bundle / "receipt.json"
        data = receipt.json.loads(path.read_text(encoding="utf-8"))
        data["captured_utc"] = "2000-01-01T00:00:00+00:00"
        path.write_text(receipt.json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(receipt.ReceiptError, "stale"):
            receipt.verify(self.verify_args())

    def test_receipt_schema_does_not_accept_unknown_artifact_roles(self):
        args = self.create_args()
        args.artifact.append("routeros_password=routeros/export.rsc")
        with self.assertRaisesRegex(receipt.ReceiptError, "unique known names"):
            receipt.create(args)

    def test_symlinks_are_rejected(self):
        receipt.create(self.create_args())
        link = self.bundle / "portal/linked"
        try:
            link.symlink_to(self.bundle / "portal/portal.sqlite")
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are unavailable on this filesystem")
        with self.assertRaisesRegex(receipt.ReceiptError, "symbolic links"):
            receipt.verify(self.verify_args())

    def test_receipt_output_in_working_tree_is_rejected(self):
        args = self.create_args()
        work = Path(__file__).resolve().parents[2] / "work"
        work.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="recovery-receipt-test-", dir=work) as private:
            args.bundle = Path(private)
            (args.bundle / "routeros").mkdir()
            (args.bundle / "portal").mkdir()
            for relative, content in self.files.items():
                path = args.bundle / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            with self.assertRaisesRegex(receipt.ReceiptError, "private recovery bundle"):
                receipt.create(args)

    def test_malformed_receipt_shapes_fail_with_controlled_errors(self):
        receipt.create(self.create_args())
        original = self.read_receipt()
        malformed = [None, [], True, 123, "synthetic-private-marker"]
        for field in ("created_utc", "captured_utc", "metadata", "artifacts", "files"):
            value = copy.deepcopy(original)
            value[field] = ["synthetic-private-marker"]
            malformed.append(value)
        for value in malformed:
            with self.subTest(value_type=type(value).__name__):
                self.replace_receipt(value)
                with self.assertRaises(receipt.ReceiptError) as error:
                    receipt.verify(self.verify_args())
                self.assertNotIn("synthetic-private-marker", str(error.exception))

    def test_non_boolean_profile_key_requirement_is_rejected(self):
        receipt.create(self.create_args())
        for invalid in ("false", "true", 0, 1, None, []):
            with self.subTest(value=invalid):
                value = self.read_receipt()
                value["profile_key_required"] = invalid
                self.replace_receipt(value)
                with self.assertRaisesRegex(receipt.ReceiptError, "requirement does not match"):
                    receipt.verify(self.verify_args())

    def test_aliased_role_paths_are_rejected_even_when_inventory_matches(self):
        receipt.create(self.create_args())
        value = self.read_receipt()
        value["artifacts"]["portal_sqlite"] = value["artifacts"]["routeros_backup"]
        self.replace_receipt(value)
        with self.assertRaisesRegex(receipt.ReceiptError, "separate files"):
            receipt.verify(self.verify_args())

    def test_malformed_and_noncanonical_role_paths_are_rejected(self):
        receipt.create(self.create_args())
        original = self.read_receipt()
        for invalid in ([], {}, 123, None, "../outside", "/outside", "C:/outside", "portal/../outside", "portal//portal.sqlite", "portal\\portal.sqlite"):
            with self.subTest(path_type=type(invalid).__name__):
                value = copy.deepcopy(original)
                value["artifacts"]["portal_sqlite"] = invalid
                self.replace_receipt(value)
                with self.assertRaisesRegex(receipt.ReceiptError, "relative bundle paths"):
                    receipt.verify(self.verify_args())

    def test_duplicate_json_fields_are_rejected_before_interpretation(self):
        receipt.create(self.create_args())
        path = self.bundle / "receipt.json"
        contents = path.read_text(encoding="utf-8")
        path.write_text('{"format":"synthetic-private-marker",' + contents[1:], encoding="utf-8")
        with self.assertRaisesRegex(receipt.ReceiptError, "duplicate object fields") as error:
            receipt.verify(self.verify_args())
        self.assertNotIn("synthetic-private-marker", str(error.exception))

    def test_malformed_file_inventory_is_rejected(self):
        receipt.create(self.create_args())
        original = self.read_receipt()
        mutations = (
            lambda files: files.append(copy.deepcopy(files[0])),
            lambda files: files[0].update(bytes=True),
            lambda files: files[0].update(bytes=-1),
            lambda files: files[0].update(sha256=[]),
            lambda files: files[0].update(sha256="bad"),
            lambda files: files[0].update(path="receipt.json"),
            lambda files: files[0].update(extra="synthetic-private-marker"),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(mutation=index):
                value = copy.deepcopy(original)
                mutate(value["files"])
                self.replace_receipt(value)
                with self.assertRaises(receipt.ReceiptError) as error:
                    receipt.verify(self.verify_args())
                self.assertNotIn("synthetic-private-marker", str(error.exception))

    def test_profile_key_role_cannot_be_added_under_false_requirement(self):
        (self.bundle / "portal/profile-key").write_bytes(b"synthetic-key")
        receipt.create(self.create_args())
        value = self.read_receipt()
        value["artifacts"]["portal_profile_key"] = "portal/profile-key"
        self.replace_receipt(value)
        with self.assertRaisesRegex(receipt.ReceiptError, "requires --profile-key-required"):
            receipt.verify(self.verify_args())

    def test_non_utc_creation_time_is_rejected(self):
        receipt.create(self.create_args())
        value = self.read_receipt()
        value["created_utc"] = "2000-01-01T02:00:00+02:00"
        self.replace_receipt(value)
        with self.assertRaisesRegex(receipt.ReceiptError, "creation time is invalid"):
            receipt.verify(self.verify_args())

    def test_invalid_maximum_age_is_rejected(self):
        receipt.create(self.create_args())
        for invalid in (0, -1, True):
            with self.subTest(value=invalid), self.assertRaisesRegex(receipt.ReceiptError, "positive number"):
                receipt.verify(self.verify_args(max_age_hours=invalid))

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires Unix FIFO support")
    def test_fifo_replacement_between_stat_and_open_cannot_block(self):
        target = self.bundle / "portal/portal.sqlite"
        code = '''
import importlib.util,os,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location("receipt",sys.argv[1])
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
target=Path(sys.argv[2]);original_open=r.os.open
def replace_then_open(path,flags,*args,**kwargs):
    if Path(path)==target:
        target.unlink();os.mkfifo(target)
    return original_open(path,flags,*args,**kwargs)
r.os.open=replace_then_open
try:r._hash_file(target)
except r.ReceiptError:sys.exit(0)
sys.exit(1)
'''
        result = subprocess.run(
            [sys.executable, "-c", code, str(Path(receipt.__file__).resolve()), str(target)],
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, "FIFO replacement did not fail safely")

    @unittest.skipUnless(os.name == "nt", "requires Windows junction support")
    def test_windows_junction_in_bundle_is_rejected(self):
        target = Path(self.temporary.name) / "outside"
        target.mkdir()
        (target / "synthetic-secret").write_bytes(b"private-marker")
        junction = self.bundle / "junction"
        result = subprocess.run(
            ["cmd", "/d", "/c", "mklink", "/J", str(junction), str(target)],
            capture_output=True, timeout=5,
        )
        if result.returncode:
            self.skipTest("junction creation is unavailable")
        try:
            with self.assertRaisesRegex(receipt.ReceiptError, "reparse points"):
                receipt.create(self.create_args())
        finally:
            junction.rmdir()
        self.assertEqual((target / "synthetic-secret").read_bytes(), b"private-marker")

    @unittest.skipUnless(os.name == "nt", "requires Windows junction support")
    def test_windows_junction_ancestor_of_bundle_is_rejected(self):
        junction = Path(self.temporary.name) / "bundle-alias"
        result = subprocess.run(
            ["cmd", "/d", "/c", "mklink", "/J", str(junction), str(self.bundle)],
            capture_output=True, timeout=5,
        )
        if result.returncode:
            self.skipTest("junction creation is unavailable")
        try:
            with self.assertRaisesRegex(receipt.ReceiptError, "reparse points"):
                receipt._validate_bundle(junction / "portal")
        finally:
            junction.rmdir()


if __name__ == "__main__":
    unittest.main()
