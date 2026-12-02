"""Verify pinned Alpine security package versions without relying on apk output."""

from __future__ import annotations

from pathlib import Path
import sys


EXPECTED = {
    "busybox": "1.37.0-r32",
    "busybox-binsh": "1.37.0-r32",
    "ssl_client": "1.37.0-r32",
    "libcrypto3": "3.5.10-r0",
    "libssl3": "3.5.10-r0",
    "openssl": "3.5.10-r0",
}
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
        raise ValueError("expected Alpine security package versions are not installed")


def main() -> int:
    try:
        with Path('/lib/apk/db/installed').open('rb') as database:
            content = database.read(MAX_DATABASE_BYTES + 1)
        if len(content) > MAX_DATABASE_BYTES:
            raise ValueError('package database exceeds size limit')
        verify_installed_database(content.decode('utf-8'))
    except (OSError, UnicodeError, ValueError):
        print('Alpine security package verification failed', file=sys.stderr)
        return 1
    print('Alpine security package versions verified')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
