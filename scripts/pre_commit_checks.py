"""Run the repository's fast, dependency-free pre-commit checks."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PYTHON_FILES = [
    "app.py",
    "asgi.py",
    "entrypoint.py",
    "automation.py",
    "cloudflare.py",
    "error_guidance.py",
    "diagnostic_bundle.py",
    "exposure_doctor.py",
    "deploy_routeros_canary.py",
    "deployment.py",
    "favicon.py",
    "icons.py",
    "install_routeros.py",
    "qr.py",
    "profile_crypto.py",
    "routeros.py",
    "security.py",
    "store.py",
    "templates.py",
    "telemetry_broker.py",
    "telemetry_canary.py",
    "telemetry_gateway.py",
    "telemetry_runtime.py",
    "telemetry_socketio_polling.py",
    "telemetry_state.py",
    "telemetry_supervisor.py",
    "routeros_binary.py",
    "update_routeros_app.py",
    "scripts/check-secrets.py",
    "scripts/deploy_routeros_release.py",
    "scripts/routeros_container_state.py",
    "scripts/stage_routeros_canary.py",
    "scripts/recover_routeros_canary_baseline.py",
    "scripts/pre_commit_checks.py",
    "scripts/telemetry_canary.py",
    "scripts/telemetry_acceptance.py",
    "scripts/telemetry_stream_observer.py",
    "scripts/collect_release_acceptance.py",
    "scripts/oci_registry_identity.py",
    "scripts/collect_routeros_acceptance.py",
    "scripts/collect_rollback_acceptance.py",
    "scripts/certificate_lifecycle_acceptance.py",
    "scripts/stream_acceptance.py",
    "scripts/redis_recovery_acceptance.py",
    "scripts/rollback_acceptance.py",
    "scripts/collect_routeros_acceptance.py",
    "scripts/release_acceptance.py",
    "scripts/sqlite_restore_verifier.py",
    "scripts/validate_release.py",
    "tests/mock_routeros.py",
    "tests/test_routeros_binary.py",
    "tests/test_telemetry_broker.py",
    "tests/test_telemetry_canary.py",
    "tests/test_telemetry_acceptance.py",
    "tests/test_release_acceptance.py",
    "tests/test_sqlite_restore_verifier.py",
    "tests/test_collect_release_acceptance.py",
    "tests/test_collect_rollback_acceptance.py",
    "tests/test_stream_acceptance.py",
    "tests/test_redis_recovery_acceptance.py",
    "tests/test_rollback_acceptance.py",
    "tests/test_stage_routeros_canary.py",
    "tests/test_recover_routeros_canary_baseline.py",
    "tests/test_telemetry_stream_observer.py",
    "tests/test_collect_routeros_acceptance.py",
    "tests/test_oci_registry_identity.py",
    "tests/test_asgi_contract.py",
    "tests/test_error_guidance.py",
    "tests/test_exposure_doctor.py",
    "tests/test_diagnostic_bundle.py",
    "tests/test_telemetry_gateway.py",
    "tests/test_telemetry_socketio_polling.py",
    "tests/test_telemetry_supervisor.py",
    "tests/test_telemetry_runtime.py",
]


def run(label: str, *command: str) -> None:
    print(f"== {label} ==")
    subprocess.run(command, cwd=ROOT, check=True)


def main() -> int:
    run("secret-pattern scan", sys.executable, "scripts/check-secrets.py")
    run("Python compilation", sys.executable, "-m", "compileall", "-q", *PYTHON_FILES)
    run("Python unit and mock integration tests", sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v")
    node = "node"
    try:
        run("JavaScript syntax", node, "--check", "static/app.js")
    except FileNotFoundError:
        print("node is not installed; JavaScript syntax check must run in CI", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
