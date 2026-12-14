import hashlib
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

import local_restore as restore
from receipt import ReceiptError


class LocalRestoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source.sqlite"
        self.destination = self.root / "restored"
        self.migration_dir = self.root / "migrations"
        self.migration_dir.mkdir()
        sql = (
            "CREATE TABLE owner_account(id INTEGER PRIMARY KEY, password_hash TEXT);\n"
            "CREATE TABLE vpn_account(account_id TEXT PRIMARY KEY, owner_id INTEGER REFERENCES owner_account(id));\n"
        )
        (self.migration_dir / "0001_initial.sql").write_bytes(sql.encode())
        with closing(sqlite3.connect(self.source)) as db, db:
            db.executescript(sql)
            db.execute("CREATE TABLE _sqlx_migrations(version INTEGER PRIMARY KEY, success INTEGER, checksum BLOB)")
            db.execute("INSERT INTO _sqlx_migrations VALUES(1,1,?)", (hashlib.sha384(sql.encode()).digest(),))
            db.execute("INSERT INTO owner_account VALUES(1,'synthetic-hash')")
            db.execute("INSERT INTO vpn_account VALUES('fixture',1)")

    def run_check(self, expected=None):
        return restore.check(self.source, expected or self.digest(), self.destination, self.migration_dir)

    def digest(self):
        return hashlib.sha256(self.source.read_bytes()).hexdigest()

    def test_real_copy_integrity_and_records_without_values(self):
        before = self.digest()
        result = self.run_check()
        self.assertTrue(result["account_records_preserved"])
        self.assertFalse(result["routeros_restore_tested"])
        self.assertFalse(result["physical_power_loss_tested"])
        self.assertNotIn("synthetic-hash", repr(result))
        self.assertEqual(self.digest(), before)
        self.assertEqual(hashlib.sha256((self.destination / "portal.sqlite").read_bytes()).hexdigest(), before)

    def test_existing_destination_is_retained(self):
        self.destination.mkdir()
        marker = self.destination / "keep"
        marker.write_text("retain")
        with self.assertRaises(ReceiptError):
            self.run_check()
        self.assertEqual(marker.read_text(), "retain")

    def test_wrong_expected_hash_rejected_before_destination(self):
        with self.assertRaises(ReceiptError):
            self.run_check("0" * 64)
        self.assertFalse(self.destination.exists())

    def test_truncated_sqlite_rejected_even_with_matching_hash(self):
        self.source.write_bytes(self.source.read_bytes()[:100])
        with self.assertRaises(ReceiptError):
            self.run_check()
        self.assertFalse(self.destination.exists())

    def test_missing_and_failed_migrations_rejected(self):
        with closing(sqlite3.connect(self.source)) as db, db:
            db.execute("UPDATE _sqlx_migrations SET success=0")
        with self.assertRaises(ReceiptError):
            self.run_check()
        with closing(sqlite3.connect(self.source)) as db, db:
            db.execute("DELETE FROM _sqlx_migrations")
        with self.assertRaises(ReceiptError):
            self.run_check()

    def test_foreign_key_violation_rejected(self):
        with closing(sqlite3.connect(self.source)) as db, db:
            db.execute("UPDATE vpn_account SET owner_id=999")
        with self.assertRaises(ReceiptError):
            self.run_check()

    def test_duplicate_ledger_version_cannot_replace_missing_version(self):
        (self.migration_dir / "0002_next.sql").write_bytes(b"-- next migration\n")
        with closing(sqlite3.connect(self.source)) as db, db:
            row = db.execute("SELECT version, success, checksum FROM _sqlx_migrations").fetchone()
            db.execute("DROP TABLE _sqlx_migrations")
            db.execute("CREATE TABLE _sqlx_migrations(version INTEGER, success INTEGER, checksum BLOB)")
            db.executemany("INSERT INTO _sqlx_migrations VALUES(?,?,?)", [row, row])
        with self.assertRaises(ReceiptError):
            self.run_check()

    def test_source_revision_checksum_mismatch_rejected(self):
        path = self.migration_dir / "0001_initial.sql"
        path.write_bytes(path.read_bytes() + b"-- changed source\n")
        with self.assertRaises(ReceiptError):
            self.run_check()

    def test_windows_checkout_line_endings_match_linux_release(self):
        path = self.migration_dir / "0001_initial.sql"
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        self.assertTrue(self.run_check()["migration_checksums_matched"])

    def test_wal_or_journal_fixture_rejected(self):
        sidecar = Path(str(self.source) + "-wal")
        sidecar.write_bytes(b"pending")
        with self.assertRaises(ReceiptError):
            self.run_check()

    def test_repository_destination_rejected(self):
        (self.root / ".git").mkdir()
        with self.assertRaises(ReceiptError):
            self.run_check()


if __name__ == "__main__":
    unittest.main()
