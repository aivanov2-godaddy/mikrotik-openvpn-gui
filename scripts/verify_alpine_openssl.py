"""Verify the installed Alpine OpenSSL backport without relying on apk CLI output."""

from __future__ import annotations

from pathlib import Path
import sys


EXPECTED = {"libcrypto3": "3.5.9-r2", "libssl3": "3.5.9-r2"}
MAX_DATABASE_BYTES = 2_000_000


def verify_installed_database(text: str) -> None:
    found: dict[str, str] = {}
    for record in text.split("\n\n"):
        names = [line[2:] for line in record.splitlines() if line.startswith("P:")]
        relevant = [name for name in names if name in EXPECTED]
        if not relevant:
            continue
        versions = [line[2:] for line in record.splitlines() if line.startswith("V:")]
        if len(names) != 1 or len(versions) != 1 or names[0] in found:
            raise ValueError("ambiguous installed package record")
        found[names[0]] = versions[0]
    if found != EXPECTED:
        raise ValueError("expected OpenSSL package versions are not installed")


def main() -> int:
    try:
        with Path('/lib/apk/db/installed').open('rb') as database:
            content = database.read(MAX_DATABASE_BYTES + 1)
        if len(content) > MAX_DATABASE_BYTES:
            raise ValueError('package database exceeds size limit')
        verify_installed_database(content.decode('utf-8'))
    except (OSError, UnicodeError, ValueError):
        print('OpenSSL package verification failed', file=sys.stderr)
        return 1
    print('OpenSSL package versions verified')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
