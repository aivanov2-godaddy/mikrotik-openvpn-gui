#!/usr/bin/env python3
"""Create or verify a non-sensitive manifest for a private recovery bundle."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
from typing import BinaryIO


REQUIRED_ROLES = {
    "routeros_backup",
    "routeros_export",
    "routeros_certificates",
    "portal_sqlite",
}
OPTIONAL_ROLES = {"portal_profile_key"}
ROLES = REQUIRED_ROLES | OPTIONAL_ROLES
PORTAL_REQUIRED_ROLES = {"portal_sqlite"}
PORTAL_ROLES = PORTAL_REQUIRED_ROLES | OPTIONAL_ROLES
RECEIPT_FORMATS = {
    "full": "mikrotik-openvpn-gui-recovery-receipt-v1",
    "portal": "mikrotik-openvpn-gui-portal-recovery-receipt-v1",
}
IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
REVISION = re.compile(r"[0-9a-f]{40,64}\Z")
TARGET_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,30}\Z")
ROUTEROS_VERSION = re.compile(r"[0-9][A-Za-z0-9.+_-]{0,63}\Z")


class ReceiptError(ValueError):
    """Invalid input or recovery bundle; messages never include file contents."""


def _reject_link_or_reparse(info: os.stat_result) -> None:
    # Junctions and other Windows reparse points are not necessarily symlinks.
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
    ):
        raise ReceiptError("recovery bundles may not contain symbolic links or reparse points")


def _reject_path_link(path: Path) -> None:
    try:
        _reject_link_or_reparse(path.lstat())
    except OSError as error:
        raise ReceiptError("a bundle entry changed or became unreadable") from error


def _validate_bundle(bundle: Path) -> None:
    try:
        for component in (bundle.absolute(), *bundle.absolute().parents):
            _reject_link_or_reparse(component.lstat())
        if not bundle.is_dir():
            raise ReceiptError("bundle path must be a real directory")
    except OSError as error:
        raise ReceiptError("bundle path must be a real directory") from error


def _safe_regular_file(path: Path) -> os.stat_result:
    try:
        info = path.lstat()
    except OSError as error:
        raise ReceiptError("a listed artifact is missing or unreadable") from error
    _reject_link_or_reparse(info)
    if not stat.S_ISREG(info.st_mode):
        raise ReceiptError("recovery bundles may contain regular files only")
    return info


def _open_regular_file(path: Path) -> BinaryIO:
    original = _safe_regular_file(path)
    flags = (
        os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ReceiptError("an artifact could not be opened safely") from error
    try:
        opened = os.fstat(descriptor)
        _reject_link_or_reparse(opened)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (original.st_dev, original.st_ino):
            raise ReceiptError("an artifact changed while it was being inventoried")
        return os.fdopen(descriptor, "rb", closefd=True)
    except BaseException:
        os.close(descriptor)
        raise


def _hash_file(path: Path) -> dict[str, int | str]:
    digest = hashlib.sha256()
    size = 0
    try:
        with _open_regular_file(path) as artifact:
            opened = os.fstat(artifact.fileno())
            for block in iter(lambda: artifact.read(1024 * 1024), b""):
                digest.update(block)
                size += len(block)
            completed = os.fstat(artifact.fileno())
        if size != opened.st_size or (completed.st_size, completed.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns):
            raise ReceiptError("an artifact changed while it was being hashed")
    except OSError as error:
        raise ReceiptError("an artifact could not be read completely") from error
    return {"bytes": size, "sha256": digest.hexdigest()}


def _inventory(bundle: Path) -> list[dict[str, int | str]]:
    _validate_bundle(bundle)
    items: list[dict[str, int | str]] = []
    for root, dirs, files in os.walk(bundle, followlinks=False):
        current = Path(root)
        for directory in list(dirs):
            candidate = current / directory
            _reject_path_link(candidate)
        dirs.sort()
        for name in sorted(files):
            candidate = current / name
            relative = candidate.relative_to(bundle).as_posix()
            if relative == "receipt.json":
                continue
            _reject_path_link(candidate)
            _relative_path(relative)
            if any(marker in name.lower() for marker in (".partial", ".part", ".tmp", ".download")):
                raise ReceiptError("bundle contains an unfinished transfer file")
            items.append({"path": relative, **_hash_file(candidate)})
    if not items:
        raise ReceiptError("recovery bundle is empty")
    return items


def _relative_path(relative: object) -> str:
    if not isinstance(relative, str) or not relative or "\\" in relative or ":" in relative:
        raise ReceiptError("artifact paths must be relative bundle paths")
    path = PurePosixPath(relative)
    if path.is_absolute() or ".." in path.parts or path.as_posix() != relative or relative == ".":
        raise ReceiptError("artifact paths must be relative bundle paths")
    return relative


def _validate_artifact_roles(artifacts: object, scope: str = "full") -> dict[str, str]:
    required = PORTAL_REQUIRED_ROLES if scope == "portal" else REQUIRED_ROLES
    allowed = PORTAL_ROLES if scope == "portal" else ROLES
    if scope not in RECEIPT_FORMATS:
        raise ReceiptError("receipt scope is invalid")
    if not isinstance(artifacts, dict) or not required.issubset(artifacts):
        raise ReceiptError("receipt does not identify all required artifact classes")
    if not set(artifacts).issubset(allowed):
        raise ReceiptError("receipt contains an unknown artifact role")
    paths = [_relative_path(value) for value in artifacts.values()]
    if len(set(paths)) != len(paths):
        raise ReceiptError("artifact roles must point to separate files")
    return dict(sorted(artifacts.items()))


def _artifact_map(values: list[str], bundle: Path, scope: str = "full") -> dict[str, str]:
    required = PORTAL_REQUIRED_ROLES if scope == "portal" else REQUIRED_ROLES
    allowed = PORTAL_ROLES if scope == "portal" else ROLES
    if scope not in RECEIPT_FORMATS:
        raise ReceiptError("receipt scope is invalid")
    result: dict[str, str] = {}
    for item in values:
        role, separator, relative = item.partition("=")
        if not separator or role not in allowed or role in result:
            raise ReceiptError("artifact roles must be unique known names")
        _relative_path(relative)
        _safe_regular_file(bundle.joinpath(*PurePosixPath(relative).parts))
        result[role] = relative
    if not required.issubset(result):
        raise ReceiptError("bundle does not label all required artifacts for its scope")
    return _validate_artifact_roles(result, scope)


def _metadata(args: argparse.Namespace) -> dict[str, str]:
    try:
        ipaddress.ip_address(args.target_label)
    except ValueError:
        pass
    else:
        raise ReceiptError("target label must be a local alias, not an address")
    if not TARGET_LABEL.fullmatch(args.target_label):
        raise ReceiptError("target label must be a short local alias using letters, digits, _ or -")
    if not args.board_name or len(args.board_name) > 64 or any(ord(c) < 32 for c in args.board_name):
        raise ReceiptError("board name is invalid")
    if not ROUTEROS_VERSION.fullmatch(args.routeros_version):
        raise ReceiptError("RouterOS version is invalid")
    if not IMAGE_DIGEST.fullmatch(args.portal_image_digest):
        raise ReceiptError("portal image must be an immutable SHA-256 digest")
    if not REVISION.fullmatch(args.source_revision):
        raise ReceiptError("source revision must be a full Git object ID")
    return {
        "target_label": args.target_label,
        "board_name": args.board_name,
        "architecture": args.architecture,
        "routeros_version": args.routeros_version,
        "portal_image_digest": args.portal_image_digest,
        "source_revision": args.source_revision,
    }


def _parse_utc(value: str, label: str) -> dt.datetime:
    if not isinstance(value, str):
        raise ReceiptError(f"{label} must be an ISO-8601 UTC timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as error:
        raise ReceiptError(f"{label} must be an ISO-8601 UTC timestamp") from error
    if parsed.tzinfo is None or parsed.utcoffset() != dt.timedelta(0):
        raise ReceiptError(f"{label} must be an ISO-8601 UTC timestamp")
    return parsed.astimezone(dt.timezone.utc)


def _write_exclusive(path: Path, data: bytes) -> None:
    resolved_parent = path.parent.resolve()
    if path.name != "receipt.json" or any(
        (ancestor / ".git").exists() for ancestor in (resolved_parent, *resolved_parent.parents)
    ):
        # Recovery evidence and private bundles must never be written into a
        # repository working tree, even when a subdirectory is gitignored.
        raise ReceiptError("receipt must be written inside a private recovery bundle")
    descriptor = -1
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        )
        with os.fdopen(descriptor, "wb", closefd=True) as output:
            descriptor = -1
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except FileExistsError as error:
        raise ReceiptError("receipt already exists; choose a fresh bundle name") from error
    except OSError as error:
        raise ReceiptError("receipt could not be written completely") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def create(args: argparse.Namespace) -> dict[str, object]:
    bundle = Path(args.bundle)
    scope = getattr(args, "scope", "full")
    _validate_bundle(bundle)
    metadata = _metadata(args)
    captured = _parse_utc(args.captured_utc, "backup capture time")
    if captured > dt.datetime.now(dt.timezone.utc):
        raise ReceiptError("backup capture time is in the future")
    artifacts = _artifact_map(args.artifact, bundle, scope)
    inventory = _inventory(bundle)
    if "portal_profile_key" in artifacts and not args.profile_key_required:
        raise ReceiptError("profile-key artifact requires --profile-key-required")
    if args.profile_key_required and "portal_profile_key" not in artifacts:
        raise ReceiptError("enabled profile encryption requires a labelled key artifact")
    listed_paths = {item["path"] for item in inventory}
    if not set(artifacts.values()).issubset(listed_paths):
        raise ReceiptError("a labelled artifact is missing from the bundle")
    receipt = {
        "format": RECEIPT_FORMATS[scope],
        "created_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "captured_utc": captured.isoformat(),
        "metadata": metadata,
        "profile_key_required": args.profile_key_required,
        "artifacts": artifacts,
        "files": inventory,
    }
    output = json.dumps(receipt, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    _write_exclusive(bundle / "receipt.json", output)
    result = {"result": "created", "files": len(inventory), "receipt": "receipt.json"}
    if scope == "portal":
        result.update(scope="portal", routeros_restore_tested=False)
    return result


def _unique_json_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptError("receipt contains duplicate object fields")
        result[key] = value
    return result


def _validate_receipt_files(files: object) -> None:
    if not isinstance(files, list) or not files:
        raise ReceiptError("receipt file inventory is invalid")
    paths: set[str] = set()
    for item in files:
        if not isinstance(item, dict) or set(item) != {"path", "bytes", "sha256"}:
            raise ReceiptError("receipt file inventory is invalid")
        relative = _relative_path(item["path"])
        if relative == "receipt.json" or relative in paths:
            raise ReceiptError("receipt file inventory has duplicate or reserved paths")
        paths.add(relative)
        if type(item["bytes"]) is not int or item["bytes"] < 0:
            raise ReceiptError("receipt file size is invalid")
        if not isinstance(item["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]):
            raise ReceiptError("receipt file digest is invalid")


def verify(args: argparse.Namespace) -> dict[str, object]:
    bundle = Path(args.bundle)
    scope = getattr(args, "scope", "full")
    if scope not in RECEIPT_FORMATS:
        raise ReceiptError("receipt scope is invalid")
    _validate_bundle(bundle)
    metadata_expected = _metadata(args)
    receipt_path = bundle / "receipt.json"
    try:
        with _open_regular_file(receipt_path) as source:
            receipt = json.load(source, object_pairs_hook=_unique_json_fields)
    except ReceiptError:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        raise ReceiptError("receipt is missing or invalid JSON") from error
    if not isinstance(receipt, dict) or receipt.get("format") != RECEIPT_FORMATS[scope]:
        raise ReceiptError("receipt format or expected scope does not match")
    if set(receipt) != {
        "format", "created_utc", "captured_utc", "metadata", "profile_key_required", "artifacts", "files"
    }:
        raise ReceiptError("receipt fields are invalid")
    try:
        created = _parse_utc(receipt["created_utc"], "receipt creation time")
        captured = _parse_utc(receipt["captured_utc"], "backup capture time")
    except (KeyError, TypeError, ValueError) as error:
        raise ReceiptError("receipt creation time is invalid") from error
    now = dt.datetime.now(dt.timezone.utc)
    if type(args.max_age_hours) is not int or args.max_age_hours <= 0:
        raise ReceiptError("maximum backup age must be a positive number of hours")
    if (
        created > now
        or captured > now
        or (now - captured).total_seconds() > args.max_age_hours * 3600
    ):
        raise ReceiptError("receipt is stale or has a future timestamp")
    if receipt.get("metadata") != metadata_expected:
        raise ReceiptError("receipt target, RouterOS version, source, or image does not match expected values")
    if type(receipt["profile_key_required"]) is not bool or receipt["profile_key_required"] != args.profile_key_required:
        raise ReceiptError("profile-key recovery requirement does not match")
    artifacts = _validate_artifact_roles(receipt["artifacts"], scope)
    if args.profile_key_required and "portal_profile_key" not in artifacts:
        raise ReceiptError("receipt is missing the required profile-encryption key")
    if not args.profile_key_required and "portal_profile_key" in artifacts:
        raise ReceiptError("profile-key artifact requires --profile-key-required")
    _validate_receipt_files(receipt["files"])
    actual = _inventory(bundle)
    if actual != receipt.get("files"):
        raise ReceiptError("artifact inventory differs from the receipt")
    paths = {item["path"] for item in actual}
    if not set(artifacts.values()).issubset(paths):
        raise ReceiptError("a required artifact is missing")
    result = {"result": "verified", "files": len(actual), "receipt": "receipt.json"}
    if scope == "portal":
        result.update(scope="portal", routeros_restore_tested=False)
    return result


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    for name in ("create", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--scope", choices=("full", "portal"), default="full", help="expected recovery scope (default: full)")
        command.add_argument("--bundle", required=True, type=Path)
        command.add_argument("--target-label", required=True)
        command.add_argument("--board-name", required=True)
        command.add_argument("--architecture", choices=("arm64", "arm", "x86_64"), required=True)
        command.add_argument("--routeros-version", required=True)
        command.add_argument("--portal-image-digest", required=True)
        command.add_argument("--source-revision", required=True)
        command.add_argument("--profile-key-required", action="store_true")
        if name == "verify":
            command.add_argument("--max-age-hours", type=int, default=24)
        if name == "create":
            command.add_argument("--captured-utc", required=True, help="UTC time the backup was captured")
            command.add_argument("--artifact", action="append", default=[], metavar="ROLE=PATH")
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        result = create(args) if args.command == "create" else verify(args)
    except ReceiptError as error:
        print(json.dumps({"result": "rejected", "reason": str(error)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
