from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from store import MetadataStore


class SQLiteRecoveryTests(unittest.TestCase):
    def test_wal_initialization_retries_transient_lock_contention(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            attempts = 0
            set_wal_mode_once = MetadataStore._set_wal_mode_once

            def lock_once(store: MetadataStore) -> None:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise sqlite3.OperationalError("database is locked")
                set_wal_mode_once(store)

            with mock.patch.object(MetadataStore, "_set_wal_mode_once", new=lock_once):
                store = MetadataStore(str(database))

            self.assertEqual(attempts, 2)
            store.audit(actor="test", action="wal.retry", target="local", status="success")
            connection = sqlite3.connect(database)
            try:
                self.assertEqual(
                    connection.execute("PRAGMA journal_mode").fetchone()[0].lower(),
                    "wal",
                )
            finally:
                connection.close()

    def test_wal_initialization_does_not_retry_unrelated_operational_errors(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            with mock.patch.object(
                MetadataStore,
                "_set_wal_mode_once",
                side_effect=sqlite3.OperationalError("disk I/O error"),
            ) as set_wal_mode_once:
                with self.assertRaisesRegex(sqlite3.OperationalError, "disk I/O error"):
                    MetadataStore(str(database))

            set_wal_mode_once.assert_called_once()

    def test_concurrent_connections_do_not_reconfigure_database_wal_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            statements: list[str] = []
            real_connect = sqlite3.connect

            def traced_connect(*args, **kwargs):
                connection = real_connect(*args, **kwargs)
                connection.set_trace_callback(statements.append)
                return connection

            with mock.patch("store.sqlite3.connect", side_effect=traced_connect):
                store = MetadataStore(str(database))
                worker_count = 12
                start = threading.Barrier(worker_count + 1)
                errors: list[BaseException] = []

                def open_connection() -> None:
                    try:
                        start.wait(timeout=5)
                        with store._connection() as connection:
                            self.assertEqual(
                                connection.execute("SELECT 1").fetchone()[0], 1
                            )
                    except BaseException as error:
                        errors.append(error)

                workers = [threading.Thread(target=open_connection) for _ in range(worker_count)]
                for worker in workers:
                    worker.start()
                start.wait(timeout=5)
                for worker in workers:
                    worker.join(timeout=10)
                    self.assertFalse(worker.is_alive(), "SQLite connection worker did not finish")

            self.assertFalse(errors, str(errors))
            wal_mode_changes = [
                statement
                for statement in statements
                if statement.strip().lower() == "pragma journal_mode=wal"
            ]
            self.assertEqual(wal_mode_changes, ["PRAGMA journal_mode=WAL"])

    def test_profile_migration_lifecycle_fields_add_safely_to_existing_database(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            connection = sqlite3.connect(database)
            connection.execute(
                """
                CREATE TABLE profile_migrations (
                    legacy_certificate_name TEXT PRIMARY KEY,
                    vpn_user TEXT NOT NULL,
                    replacement_certificate_name TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )
            connection.execute(
                "INSERT INTO profile_migrations VALUES (?, ?, ?, ?)",
                ("legacy-device", "vpn-user", "replacement-device", 123),
            )
            connection.commit()
            connection.close()

            store = MetadataStore(str(database))
            migration = store.profile_migrations()["legacy-device"]
            self.assertEqual(migration["retirement_state"], "")
            self.assertEqual(migration["reconnect_result"], "")
            self.assertIsNone(migration["reconnect_tested_at"])
            store.record_profile_migration_retirement(
                legacy_certificate_name="legacy-device", state="partial",
            )
            self.assertEqual(store.profile_migrations()["legacy-device"]["retirement_state"], "partial")
            with store._lock, store._connection() as migrated_connection:
                migrated_connection.execute(
                    "UPDATE profile_migrations SET reconnect_tested_at=?, reconnect_tested_by=?, reconnect_result=? WHERE legacy_certificate_name=?",
                    (456, "historical-operator", "rejected", "legacy-device"),
                )
            reopened_store = MetadataStore(str(database))
            historical = reopened_store.profile_migrations()["legacy-device"]
            self.assertEqual(historical["reconnect_result"], "rejected")
            self.assertEqual(historical["reconnect_tested_by"], "historical-operator")
            self.assertEqual(historical["reconnect_tested_at"], 456)

    def test_write_lock_contention_times_out_and_store_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            store = MetadataStore(str(database))
            store.audit(actor="test", action="before.lock", target="local", status="success")
            lock_holder = sqlite3.connect(database, timeout=1, isolation_level=None)
            try:
                lock_holder.execute("BEGIN IMMEDIATE")
                started = time.monotonic()
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    store.audit(
                        actor="test",
                        action="contended.write",
                        target="local",
                        status="success",
                    )
                elapsed = time.monotonic() - started
                self.assertGreaterEqual(elapsed, 4.5)
                self.assertLess(elapsed, 8)
            finally:
                lock_holder.rollback()
                lock_holder.close()

            store.verify_readiness()
            store.audit(actor="test", action="after.lock", target="local", status="success")
            actions = {item["action"] for item in store.recent_audit(10)}
            self.assertIn("before.lock", actions)
            self.assertIn("after.lock", actions)
            self.assertNotIn("contended.write", actions)

    def test_passive_checkpoint_respects_reader_and_completes_after_reader_closes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            store = MetadataStore(str(database))
            reader = sqlite3.connect(database, isolation_level=None)
            try:
                reader.execute("BEGIN")
                reader.execute("SELECT COUNT(*) FROM audit").fetchone()
                for index in range(20):
                    store.audit(
                        actor="checkpoint-test",
                        action="checkpoint.write",
                        target=f"row-{index}",
                        status="success",
                        details={"index": index},
                    )

                while_reader_open = store.checkpoint_wal("PASSIVE")
                self.assertEqual(while_reader_open["mode"], "PASSIVE")
                self.assertGreaterEqual(while_reader_open["log_frames"], 0)
                self.assertGreaterEqual(while_reader_open["checkpointed_frames"], 0)
                self.assertLessEqual(
                    while_reader_open["checkpointed_frames"], while_reader_open["log_frames"]
                )
            finally:
                reader.rollback()
                reader.close()

            after_reader_close = store.checkpoint_wal("PASSIVE")
            self.assertEqual(after_reader_close["mode"], "PASSIVE")
            self.assertEqual(after_reader_close["busy"], 0)
            self.assertEqual(
                after_reader_close["checkpointed_frames"], after_reader_close["log_frames"]
            )
            store.verify_readiness()

    def test_backup_rejects_live_database_and_wal_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            store = MetadataStore(str(database))
            store.audit(actor="test", action="preserve.me", target="local", status="success")

            for destination in (database, Path(f"{database}-wal"), Path(f"{database}-shm")):
                with self.subTest(destination=destination.name):
                    original = destination.read_bytes() if destination.exists() else None
                    with self.assertRaisesRegex(ValueError, "live database or its sidecars"):
                        store.backup_database(str(destination))
                    if original is not None:
                        self.assertEqual(destination.read_bytes(), original)

            store.verify_readiness()
            self.assertEqual(store.recent_audit(1)[0]["action"], "preserve.me")

    def test_failed_atomic_replace_preserves_previous_backup_and_cleans_temp(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = MetadataStore(str(root / "dashboard.sqlite"))
            destination = root / "backups" / "dashboard.sqlite"
            destination.parent.mkdir()
            previous_backup = b"previous verified backup"
            destination.write_bytes(previous_backup)

            with mock.patch("store.os.replace", side_effect=OSError("injected replace failure")):
                with self.assertRaisesRegex(OSError, "injected replace failure"):
                    store.backup_database(str(destination))

            self.assertEqual(destination.read_bytes(), previous_backup)
            self.assertEqual(list(destination.parent.glob(f".{destination.name}.*.tmp")), [])
            store.verify_readiness()

    def test_no_overwrite_backup_is_valid_and_preserves_existing_destination(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = MetadataStore(str(root / "live.sqlite"))
            store.audit(actor="test", action="backup.saved", target="local", status="success")
            destination = root / "saved.sqlite"

            result = store.backup_database(str(destination), no_overwrite=True)
            self.assertGreater(result["bytes"], 0)
            saved = destination.read_bytes()
            backup = sqlite3.connect(destination)
            try:
                self.assertEqual(backup.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(backup.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 1)
            finally:
                backup.close()

            store.audit(actor="test", action="later.change", target="local", status="success")
            with self.assertRaises(FileExistsError):
                store.backup_database(str(destination), no_overwrite=True)
            self.assertEqual(destination.read_bytes(), saved)
            self.assertEqual(list(root.glob(f".{destination.name}.*.tmp")), [])

    def test_no_overwrite_race_preserves_competing_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = MetadataStore(str(root / "live.sqlite"))
            destination = root / "saved.sqlite"
            real_link = os.link

            def competing_create(source: str | Path, target: str | Path) -> None:
                destination.write_bytes(b"competing backup")
                real_link(source, target)

            with mock.patch("store.os.link", side_effect=competing_create):
                with self.assertRaises(FileExistsError):
                    store.backup_database(str(destination), no_overwrite=True)
            self.assertEqual(destination.read_bytes(), b"competing backup")
            self.assertEqual(list(root.glob(f".{destination.name}.*.tmp")), [])

    def test_no_overwrite_never_falls_back_when_hard_links_fail(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = MetadataStore(str(root / "live.sqlite"))
            destination = root / "saved.sqlite"
            with mock.patch("store.os.link", side_effect=OSError("hard links unavailable")), \
                 mock.patch("store.os.replace") as replace:
                with self.assertRaisesRegex(OSError, "hard links unavailable"):
                    store.backup_database(str(destination), no_overwrite=True)
            replace.assert_not_called()
            self.assertFalse(destination.exists())
            self.assertEqual(list(root.glob(f".{destination.name}.*.tmp")), [])

    def test_no_overwrite_rejects_existing_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = MetadataStore(str(root / "live.sqlite"))
            existing = root / "existing.sqlite"
            existing.write_bytes(b"existing backup")
            destination = root / "saved.sqlite"
            try:
                destination.symlink_to(existing)
            except (OSError, NotImplementedError) as error:
                self.skipTest(f"symlink creation unavailable: {type(error).__name__}")
            with self.assertRaises(FileExistsError):
                store.backup_database(str(destination), no_overwrite=True)
            self.assertTrue(destination.is_symlink())
            self.assertEqual(existing.read_bytes(), b"existing backup")
            self.assertEqual(list(root.glob(f".{destination.name}.*.tmp")), [])

    def test_no_overwrite_cli_fails_on_existing_destination(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "live.sqlite"
            destination = root / "saved.sqlite"
            MetadataStore(str(database))
            destination.write_bytes(b"previous backup")
            command = [sys.executable, "scripts/backup_sqlite.py", "--database", str(database),
                       "--destination", str(destination), "--no-overwrite"]
            result = subprocess.run(command, capture_output=True, timeout=30, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(destination.read_bytes(), b"previous backup")
            self.assertEqual(list(root.glob(f".{destination.name}.*.tmp")), [])

    def test_no_overwrite_cleanup_failure_retains_published_backup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = MetadataStore(str(root / "live.sqlite"))
            store.audit(actor="test", action="backup.saved", target="local", status="success")
            destination = root / "saved.sqlite"

            with mock.patch.object(Path, "unlink", side_effect=OSError("injected cleanup failure")):
                with self.assertRaisesRegex(OSError, "injected cleanup failure"):
                    store.backup_database(str(destination), no_overwrite=True)
            leaked = list(root.glob(f".{destination.name}.*.tmp"))
            self.assertEqual(len(leaked), 1)
            published = destination.read_bytes()
            connection = sqlite3.connect(destination)
            try:
                self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 1)
            finally:
                connection.close()
            store.audit(actor="test", action="later.change", target="local", status="success")
            with self.assertRaises(FileExistsError):
                store.backup_database(str(destination), no_overwrite=True)
            self.assertEqual(destination.read_bytes(), published)
            leaked[0].unlink()
            self.assertEqual(list(root.glob(f".{destination.name}.*.tmp")), [])

    def test_backup_storage_failure_preserves_previous_backup_and_cleans_temp(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "dashboard.sqlite"
            store = MetadataStore(str(database))
            store.audit(actor="test", action="backup.before.failure", target="local", status="success")
            destination = root / "backups" / "dashboard.sqlite"
            destination.parent.mkdir()
            previous_backup = b"previous verified backup"
            destination.write_bytes(previous_backup)

            sqlite_connect = sqlite3.connect

            def fail_backup_target(path: str | Path, *args: object, **kwargs: object) -> sqlite3.Connection:
                if Path(path).parent == destination.parent:
                    raise sqlite3.OperationalError("database or disk is full")
                return sqlite_connect(path, *args, **kwargs)

            with mock.patch("store.sqlite3.connect", side_effect=fail_backup_target):
                with self.assertRaisesRegex(sqlite3.OperationalError, "disk is full"):
                    store.backup_database(str(destination))

            self.assertEqual(destination.read_bytes(), previous_backup)
            self.assertEqual(list(destination.parent.glob(f".{destination.name}.*.tmp")), [])
            store.verify_readiness()
            self.assertEqual(store.recent_audit(1)[0]["action"], "backup.before.failure")

    def test_backup_is_consistent_while_an_independent_writer_is_active(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            backup = Path(temporary) / "backup" / "dashboard.sqlite"
            store = MetadataStore(str(database))
            writer = MetadataStore(str(database))
            started = threading.Event()
            errors: list[BaseException] = []

            def write_rows() -> None:
                try:
                    for index in range(400):
                        writer.audit(
                            actor="backup-test",
                            action="backup.concurrent",
                            target=f"row-{index}",
                            status="success",
                            details={"index": index},
                        )
                        if index == 0:
                            started.set()
                        if index % 5 == 0:
                            time.sleep(0.002)
                except BaseException as error:
                    errors.append(error)

            thread = threading.Thread(target=write_rows)
            thread.start()
            self.assertTrue(started.wait(5))
            result = store.backup_database(str(backup))
            thread.join(10)
            self.assertFalse(thread.is_alive(), "writer thread did not finish")
            self.assertFalse(errors, str(errors))
            self.assertGreater(result["bytes"], 0)

            connection = sqlite3.connect(backup)
            try:
                self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                count = connection.execute(
                    "SELECT COUNT(*) FROM audit WHERE action='backup.concurrent'"
                ).fetchone()[0]
                self.assertGreater(count, 0)
                self.assertLessEqual(count, 400)
            finally:
                connection.close()

    def test_repeated_backups_and_checkpoints_remain_consistent_under_multiple_writers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "dashboard.sqlite"
            backup = root / "backups" / "dashboard.sqlite"
            store = MetadataStore(str(database))
            writer_count = 3
            writes_per_writer = 80
            writer_stores = [MetadataStore(str(database)) for _ in range(writer_count)]
            start = threading.Barrier(writer_count + 1)
            errors: list[BaseException] = []

            def write_rows(writer_index: int, writer: MetadataStore) -> None:
                try:
                    start.wait(timeout=5)
                    for row_index in range(writes_per_writer):
                        writer.audit(
                            actor="sqlite-stress-test",
                            action="sqlite.stress",
                            target=f"writer-{writer_index}-row-{row_index}",
                            status="success",
                            details={"writer": writer_index, "row": row_index},
                        )
                        if row_index % 10 == 0:
                            time.sleep(0.002)
                except BaseException as error:
                    errors.append(error)

            writers = [
                threading.Thread(target=write_rows, args=(writer_index, writer_stores[writer_index]))
                for writer_index in range(writer_count)
            ]
            for writer in writers:
                writer.start()

            start.wait(timeout=5)
            expected_writes = writer_count * writes_per_writer
            for _ in range(5):
                checkpoint = store.checkpoint_wal("PASSIVE")
                # Concurrent writers can auto-checkpoint and remove the WAL
                # between transactions. SQLite reports -1 for both frame
                # counts when there is no WAL to inspect.
                if checkpoint["log_frames"] == -1:
                    self.assertEqual(checkpoint["checkpointed_frames"], -1)
                else:
                    self.assertGreaterEqual(checkpoint["log_frames"], 0)
                    self.assertGreaterEqual(checkpoint["checkpointed_frames"], 0)
                    self.assertLessEqual(
                        checkpoint["checkpointed_frames"], checkpoint["log_frames"]
                    )

                result = store.backup_database(str(backup))
                self.assertGreater(result["bytes"], 0)
                connection = sqlite3.connect(backup)
                try:
                    self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                    snapshot_count = connection.execute(
                        "SELECT COUNT(*) FROM audit WHERE action='sqlite.stress'"
                    ).fetchone()[0]
                    self.assertGreaterEqual(snapshot_count, 0)
                    self.assertLessEqual(snapshot_count, expected_writes)
                finally:
                    connection.close()

            for writer in writers:
                writer.join(timeout=10)
                self.assertFalse(writer.is_alive(), "SQLite stress writer did not finish")
            self.assertFalse(errors, str(errors))

            store.checkpoint_wal("PASSIVE")
            store.backup_database(str(backup))
            restored = MetadataStore(str(backup))
            restored.verify_readiness()
            connection = sqlite3.connect(backup)
            try:
                self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM audit WHERE action='sqlite.stress'"
                    ).fetchone()[0],
                    expected_writes,
                )
            finally:
                connection.close()

    def test_backup_restore_rehearsal_recovers_a_consistent_point_in_time_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_path = root / "dashboard.sqlite"
            backup_path = root / "backup" / "dashboard.sqlite"
            source = MetadataStore(str(source_path))
            source.audit(actor="restore-test", action="before.backup", target="local", status="success")

            result = source.backup_database(str(backup_path))
            self.assertGreater(result["bytes"], 0)

            # Continue writing after the snapshot, then open the backup as a
            # separate database to rehearse restore without replacing the live
            # source or copying WAL/SHM sidecars by hand.
            source.audit(actor="restore-test", action="after.backup", target="local", status="success")
            restored = MetadataStore(str(backup_path))
            restored.verify_readiness()
            actions = {item["action"] for item in restored.recent_audit(10)}
            self.assertIn("before.backup", actions)
            self.assertNotIn("after.backup", actions)

            connection = sqlite3.connect(backup_path)
            try:
                self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            finally:
                connection.close()
            source.verify_readiness()

    def test_process_death_during_transaction_rolls_back_and_store_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            store = MetadataStore(str(database))
            store.audit(actor="test", action="before.crash", target="local", status="success")
            crashing_writer = (
                "import os, sqlite3, sys; "
                "db=sqlite3.connect(sys.argv[1]); "
                "db.execute('PRAGMA journal_mode=WAL'); "
                "db.execute('BEGIN IMMEDIATE'); "
                "db.execute(\"INSERT INTO audit(actor,action,target,status,details,created_at) "
                "VALUES ('test','interrupted.write','local','success','{}',1)\"); "
                "os._exit(73)"
            )
            result = subprocess.run(
                [sys.executable, "-c", crashing_writer, str(database)],
                check=False,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 73)

            recovered = MetadataStore(str(database))
            recovered.verify_readiness()
            actions = [item["action"] for item in recovered.recent_audit(20)]
            self.assertIn("before.crash", actions)
            self.assertNotIn("interrupted.write", actions)
            recovered.audit(actor="test", action="after.recovery", target="local", status="success")
            self.assertEqual(recovered.recent_audit(1)[0]["action"], "after.recovery")

    def test_page_limit_disk_full_error_leaves_database_recoverable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "dashboard.sqlite"
            store = MetadataStore(str(database))
            store.audit(actor="test", action="before.full", target="local", status="success")
            connection = sqlite3.connect(database)
            try:
                page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
                connection.execute(f"PRAGMA max_page_count={page_count}")
                with self.assertRaisesRegex(sqlite3.OperationalError, "full"):
                    connection.execute(
                        "INSERT INTO audit(actor,action,target,status,details,created_at) VALUES (?,?,?,?,?,?)",
                        ("test", "disk.full", "local", "success", "x" * 500_000, 1),
                    )
            finally:
                connection.close()

            recovered = MetadataStore(str(database))
            recovered.verify_readiness()
            self.assertEqual(recovered.recent_audit(1)[0]["action"], "before.full")

    def test_database_metrics_report_sizes_without_paths_or_contents(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = MetadataStore(str(Path(temporary) / "dashboard.sqlite"))
            metrics = store.database_metrics()

            self.assertGreater(metrics["database_bytes"], 0)
            self.assertGreaterEqual(metrics["wal_bytes"], 0)
            self.assertGreaterEqual(metrics["shm_bytes"], 0)
            self.assertGreater(metrics["volume_free_bytes"], 0)
            self.assertNotIn("path", metrics)
            self.assertNotIn("payload", metrics)


if __name__ == "__main__":
    unittest.main()
