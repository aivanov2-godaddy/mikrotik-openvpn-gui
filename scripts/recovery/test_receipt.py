import importlib.util
import datetime as dt
from pathlib import Path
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
            command="verify", max_age_hours=24, **{**self.metadata, **overrides}
        )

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


if __name__ == "__main__":
    unittest.main()
