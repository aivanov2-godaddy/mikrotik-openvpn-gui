"""Record public build inputs and report hashes, without claiming signed provenance."""

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

image, config, directory = sys.argv[1:]
if not re.fullmatch(r"ghcr\.io/[^@]+@sha256:[0-9a-f]{64}", image):
    raise SystemExit("Immutable image reference required")
if not re.fullmatch(r"sha256:[0-9a-f]{64}", config):
    raise SystemExit("Image config digest required")
reports = Path(directory)
files = [Path("Cargo.lock"), Path("Dockerfile"), Path("rust-toolchain.toml"),
         Path("scripts/security/exceptions.json"), *sorted(reports.glob("*"))]
record = {
    "schema": "portal-build-record/v1",
    "created": dt.datetime.now(dt.timezone.utc).isoformat(),
    "source": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    "repository": os.environ.get("GITHUB_REPOSITORY"),
    "run": os.environ.get("GITHUB_RUN_ID"),
    "image": image,
    "config": config,
    "provenance": "Unsigned CI build record; not SLSA or external certification",
    "rebuild_limit": "Base digests and tool versions are pinned; live apt and advisory databases can change",
    "sha256": {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
               for path in files if path.is_file() and path.name != "build-record.json"},
}
(reports / "build-record.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
