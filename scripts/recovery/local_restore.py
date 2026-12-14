#!/usr/bin/env python3
"""Check a quiescent SQLite recovery fixture in a new private local directory.

This never connects to RouterOS, starts the portal or proves hardware/power-loss
recovery. The caller must independently obtain the expected source-file hash.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys

from receipt import ReceiptError, _hash_file, _safe_regular_file


def private_path(path: Path) -> None:
    for parent in (path, *path.parents):
        if parent.is_symlink() or (hasattr(parent, "is_junction") and parent.is_junction()):
            raise ReceiptError("restore paths may not traverse links or junctions")
        if (parent / ".git").exists():
            raise ReceiptError("recovery fixtures must remain outside repository checkouts")


def migrations(directory: Path) -> dict[int, bytes]:
    result = {}
    for path in sorted(directory.glob("*.sql")):
        match = re.fullmatch(r"([0-9]+)_[A-Za-z0-9_]+\.sql", path.name)
        if not match or path.is_symlink():
            raise ReceiptError("migration source is invalid")
        version = int(match[1])
        if version in result:
            raise ReceiptError("migration versions must be unique")
        # Published Linux images use Git's LF source bytes. Windows checkouts
        # may materialize CRLF even when the selected Git object contains LF.
        result[version] = hashlib.sha384(path.read_bytes().replace(b"\r\n", b"\n")).digest()
    if not result:
        raise ReceiptError("migration source is empty")
    return result


def database_checks(path: Path, expected: dict[int, bytes]) -> bytes:
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ReceiptError("SQLite integrity check failed")
            if db.execute("PRAGMA foreign_key_check").fetchall():
                raise ReceiptError("SQLite foreign-key check failed")
            rows = db.execute("SELECT version, success, checksum FROM _sqlx_migrations").fetchall()
            if len(rows) != len(expected) or {row[0] for row in rows} != set(expected) or any(
                type(version) is not int or type(success) is not int or success != 1 or version not in expected or checksum != expected[version]
                for version, success, checksum in rows
            ):
                raise ReceiptError("SQLite migrations do not match the selected source")
            # Compare credential-bearing records only in memory. Emit no values
            # or derived account hashes in the receipt or error output.
            records = [
                db.execute("SELECT * FROM owner_account ORDER BY id").fetchall(),
                db.execute("SELECT * FROM vpn_account ORDER BY account_id").fetchall(),
            ]
            return hashlib.sha256(repr(records).encode()).digest()
    except sqlite3.Error as error:
        raise ReceiptError("SQLite recovery fixture is invalid or unreadable") from error


def check(source: Path, expected_hash: str, destination: Path, migration_dir: Path) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
        raise ReceiptError("an independently recorded SHA-256 is required")
    private_path(source.parent)
    private_path(destination)
    for suffix in ("-wal", "-shm", "-journal"):
        if Path(str(source) + suffix).exists():
            raise ReceiptError("fixture must be quiescent with no SQLite sidecars")
    original = _hash_file(source)
    if original["sha256"] != expected_hash:
        raise ReceiptError("source fixture does not match the expected hash")
    expected_migrations = migrations(migration_dir)
    source_records = database_checks(source, expected_migrations)
    # mkdir is exclusive: existing destinations, including failed attempts,
    # are retained and never overwritten or recursively deleted.
    try:
        destination.mkdir(mode=0o700)
    except OSError as error:
        raise ReceiptError("choose a new private restore destination") from error
    target = destination / "portal.sqlite"
    try:
        info = _safe_regular_file(source)
        descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as reader, target.open("xb") as writer:
            opened = os.fstat(reader.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise ReceiptError("restore fixture changed before copying")
            os.chmod(target, 0o600)
            for block in iter(lambda: reader.read(1024 * 1024), b""):
                writer.write(block)
            writer.flush()
            os.fsync(writer.fileno())
        if _hash_file(source) != original or _hash_file(target) != original:
            raise ReceiptError("fixture changed during copy or copy integrity failed")
        if database_checks(target, expected_migrations) != source_records:
            raise ReceiptError("restored account records differ from the source")
    except OSError as error:
        raise ReceiptError("restore copy failed; retain the partial private destination") from error
    return {
        "format": "portal-local-sqlite-restore-v1",
        "scope": "local-file-only",
        "source_hash_matched": True,
        "copy_hash_matched": True,
        "integrity_check": True,
        "foreign_key_check": True,
        "migration_checksums_matched": True,
        "account_records_preserved": True,
        "routeros_restore_tested": False,
        "physical_power_loss_tested": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--migration-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = check(args.source, args.expected_sha256, args.destination, args.migration_dir)
    except (ReceiptError, OSError):
        print(json.dumps({"result": "rejected", "reason": "local recovery validation failed; private paths and contents suppressed"}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
