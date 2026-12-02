from __future__ import annotations

from contextlib import redirect_stderr
from dataclasses import replace
import io
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.deploy_routeros_release import DeploymentError
from scripts.recover_routeros_canary_baseline import (
    CANARY_CONTAINER,
    PRODUCTION_CONTAINER,
    CanaryRecoveryFailure,
    CanaryRecoverySettings,
    RuntimeObservation,
    _settings_from_environment,
    main,
    recover_canary_baseline,
)
from scripts.release_images import parse_project_image
from scripts.routeros_container_state import healthcheck_status_categories, normalize_container_status


IMAGE_REPOSITORY = "ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui"
CANDIDATE_DIGEST = "sha256:" + "d" * 64
OLD_DIGEST = "sha256:" + "e" * 64
CONFIG_DIGEST = "sha256:" + "c" * 64
LAYER_DIGESTS = ["sha256:" + "f" * 64, "sha256:" + "a" * 64]
CANDIDATE_IMAGE = f"{IMAGE_REPOSITORY}:sha-{'a' * 40}-arm64@{CANDIDATE_DIGEST}"
PRODUCTION_IMAGE = f"{IMAGE_REPOSITORY}:sha-{'a' * 40}-arm64"
PRIOR_CANARY_IMAGE = f"{IMAGE_REPOSITORY}:sha-{'b' * 40}-arm64@{OLD_DIGEST}"
DRIFTED_PRODUCTION_IMAGE = f"{IMAGE_REPOSITORY}:sha-{'b' * 40}-arm64"


def settings() -> CanaryRecoverySettings:
    return CanaryRecoverySettings(
        rest_url="https://router.example.test/rest",
        deploy_username="existing-deploy-operator",
        deploy_password="not-used-by-fake",
        candidate_image=CANDIDATE_IMAGE,
        canary_ready_url="http://192.168.250.2:8080/readyz",
        production_ready_url="http://192.168.251.2:8080/readyz",
        inventory_host="router.example.test",
        inventory_username="existing-read-only-inventory",
        inventory_password="not-used-by-fake",
        timeout_seconds=30,
        poll_seconds=0.001,
    )


def candidate_identity() -> dict[str, object]:
    return {
        "manifest_digest": CANDIDATE_DIGEST,
        "config_digest": CONFIG_DIGEST,
        "layer_digests": LAYER_DIGESTS,
        "os": "linux",
        "architecture": "arm64",
        "image_healthcheck_profile": "exec_wget_local_readyz_v1",
    }


def old_identity() -> dict[str, object]:
    return {
        "manifest_digest": OLD_DIGEST,
        "config_digest": "sha256:" + "b" * 64,
        "layer_digests": ["sha256:" + "1" * 64],
        "os": "linux",
        "architecture": "arm64",
        "image_healthcheck_profile": "shell_timeout_wget_readyz_v1",
    }


class FakeRouterOS:
    def __init__(
        self,
        *,
        canary_status: str = "unhealthy",
        canary_healthcheck: str = "failed: segmentation fault",
        production_healthcheck: str = "good",
        canary_fails_after_start: bool = False,
        production_drifts_after_start: bool = False,
        canary_identity_replaced_after_stop: bool = False,
    ) -> None:
        self.records: dict[str, dict[str, object]] = {
            "*1": {
                ".id": "*1",
                "name": CANARY_CONTAINER,
                "status": canary_status,
                "healthy": "true" if canary_status == "running" and canary_healthcheck == "good" else "false",
                "healthcheck-status": canary_healthcheck,
                "remote-image": PRIOR_CANARY_IMAGE,
            },
            "*2": {
                ".id": "*2",
                "name": PRODUCTION_CONTAINER,
                "status": "running" if production_healthcheck == "good" else "unhealthy",
                "healthy": "true" if production_healthcheck == "good" else "false",
                "healthcheck-status": production_healthcheck,
                "remote-image": PRODUCTION_IMAGE,
            },
        }
        self.calls: list[tuple[str, str, object]] = []
        self.canary_fails_after_start = canary_fails_after_start
        self.production_drifts_after_start = production_drifts_after_start
        self.canary_identity_replaced_after_stop = canary_identity_replaced_after_stop
        self.replaced_ids: dict[str, str] = {}

    def containers(self) -> list[dict[str, object]]:
        return [dict(record) for record in self.records.values()]

    def container(self, container_id: str) -> dict[str, object]:
        return dict(self.records[self.replaced_ids.get(container_id, container_id)])

    def patch_container(self, container_id: str, values: dict[str, object]) -> None:
        self.calls.append(("patch", container_id, dict(values)))
        self.records[container_id].update(values)

    def command(self, command: str, container_id: str) -> None:
        self.calls.append(("command", command, container_id))
        record = self.records[container_id]
        if command == "stop":
            record.update({"status": "stopped", "healthy": "false"})
            if container_id == "*1" and self.canary_identity_replaced_after_stop:
                replacement = dict(record)
                replacement[".id"] = "*replacement"
                del self.records[container_id]
                self.records["*replacement"] = replacement
                self.replaced_ids[container_id] = "*replacement"
        elif command == "start":
            if self.canary_fails_after_start:
                record.update(
                    {
                        "status": "unhealthy",
                        "healthy": "false",
                        "healthcheck-status": "failed: segmentation fault",
                    }
                )
            else:
                record.update(
                    {"status": "running", "healthy": "true", "healthcheck-status": "good"}
                )
            if self.production_drifts_after_start:
                self.records["*2"]["remote-image"] = DRIFTED_PRODUCTION_IMAGE


def fake_runtime_reader(
    router: FakeRouterOS,
    *,
    production_image_id: str | None = None,
    canary_image_override: str | None = None,
):
    def read(_settings: CanaryRecoverySettings) -> dict[str, RuntimeObservation]:
        result = {}
        for container_id, record in router.records.items():
            name = str(record["name"])
            image = str(record["remote-image"]).removeprefix("ghcr.io/")
            parsed = parse_project_image(image, require_digest=False, architecture="arm64")
            candidate_reference = CANDIDATE_IMAGE.removeprefix("ghcr.io/").split("@", 1)[0]
            production_reference = PRODUCTION_IMAGE.removeprefix("ghcr.io/")
            current_identity = (
                candidate_identity()
                if image.split("@", 1)[0] in {candidate_reference, production_reference}
                else old_identity()
            )
            if name == PRODUCTION_CONTAINER and production_image_id is not None:
                image_id = production_image_id
            else:
                image_id = str(current_identity["config_digest"]).removeprefix("sha256:")
            if name == CANARY_CONTAINER and canary_image_override is not None:
                image = canary_image_override
                parsed = parse_project_image(image, require_digest=False, architecture="arm64")
            result[name] = RuntimeObservation(
                name=name,
                container_id=container_id,
                image=image,
                revision=parsed.revision,
                lifecycle=normalize_container_status(dict(record)),
                healthcheck_categories=tuple(healthcheck_status_categories(record)),
                image_id=image_id,
                layer_digests=tuple(
                    str(value).removeprefix("sha256:")
                    for value in current_identity["layer_digests"]
                ),
            )
        return result

    return read


def fake_resolver(image: str, *, timeout: float = 8.0) -> dict[str, object] | None:
    del timeout
    relative = image.removeprefix("ghcr.io/")
    if relative in {CANDIDATE_IMAGE.removeprefix("ghcr.io/"), PRODUCTION_IMAGE.removeprefix("ghcr.io/")}:
        return candidate_identity()
    return None


class RecoveryIsolationGateTests(unittest.TestCase):
    def test_check_only_and_apply_block_unverified_isolation_without_writes(self) -> None:
        for check_only in (False, True):
            with self.subTest(check_only=check_only):
                router = FakeRouterOS()
                router.records["*1"]["interface"] = "production-interface"
                with self.assertRaises(CanaryRecoveryFailure) as caught:
                    recover_canary_baseline(settings(), client=router,
                                            runtime_reader=fake_runtime_reader(router),
                                            identity_resolver=fake_resolver,
                                            ready_probe=lambda *_: True,
                                            check_only=check_only)
                diagnostic = caught.exception.diagnostic
                self.assertEqual(diagnostic.result, "preflight_blocked")
                self.assertEqual(diagnostic.code, "isolation_unverified")
                self.assertFalse(diagnostic.router_writes_may_have_started)
                self.assertEqual(router.calls, [])
                self.assertNotIn("production-interface", str(caught.exception))


class RecoveryTrustedBackupGateTests(unittest.TestCase):
    def test_legacy_receipt_cannot_authorize_recovery_or_check_only(self) -> None:
        for check_only in (False, True):
            with self.subTest(check_only=check_only):
                router = FakeRouterOS()
                with patch("scripts.recover_routeros_canary_baseline._assert_isolation_verified"), \
                     patch("scripts.stage_routeros_canary._verify_backup_receipt", return_value=None) as legacy:
                    with self.assertRaises(CanaryRecoveryFailure) as caught:
                        recover_canary_baseline(
                            settings(), client=router, runtime_reader=fake_runtime_reader(router),
                            identity_resolver=fake_resolver, ready_probe=lambda *_: True,
                            backup_verifier=legacy, check_only=check_only,
                        )
                self.assertEqual(caught.exception.diagnostic.code, "backup_verification_unavailable")
                self.assertFalse(caught.exception.diagnostic.router_writes_may_have_started)
                self.assertEqual(router.calls, [])
                legacy.assert_not_called()


class CanaryRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        isolation = patch("scripts.recover_routeros_canary_baseline._assert_isolation_verified")
        isolation.start()
        self.addCleanup(isolation.stop)
        self.backup = patch("scripts.recover_routeros_canary_baseline._assert_trusted_backup_verified")
        self.backup_mock = self.backup.start()
        self.addCleanup(self.backup.stop)

    def run_recovery(
        self,
        router: FakeRouterOS,
        *,
        runtime_reader=None,
        resolver=fake_resolver,
        readiness=None,
        check_only: bool = False,
    ):
        return recover_canary_baseline(
            settings(),
            client=router,
            runtime_reader=runtime_reader or fake_runtime_reader(router),
            identity_resolver=resolver,
            ready_probe=readiness or (lambda *_: True),
            check_only=check_only,
        )

    def test_second_backup_verification_failure_is_reported_without_writes(self) -> None:
        router = FakeRouterOS()
        self.backup_mock.side_effect = [None, DeploymentError("private backup sentinel")]
        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router)
        self.assertEqual(caught.exception.diagnostic.phase, "backup")
        self.assertEqual(caught.exception.diagnostic.code, "backup_verification_unavailable")
        self.assertFalse(caught.exception.diagnostic.router_writes_may_have_started)
        self.assertTrue(caught.exception.diagnostic.production_unchanged_verified)
        self.assertNotIn("private backup sentinel", str(caught.exception))
        self.assertEqual(router.calls, [])

    def test_check_only_validates_current_baselines_and_backup_without_writes(self) -> None:
        router = FakeRouterOS()

        result = self.run_recovery(router, check_only=True)

        self.assertTrue(result["preflight_passed"])
        self.assertFalse(result["writes_may_have_started"])
        self.assertTrue(result["new_backup_receipt_required_before_staging"])
        self.assertEqual(router.calls, [])
        self.assertEqual(self.backup_mock.call_count, 2)
        self.backup_mock.assert_called_with(
            router,
            prior_canary_image=PRIOR_CANARY_IMAGE.removeprefix("ghcr.io/"),
        )

    def test_check_only_rest_client_always_uses_the_read_only_identity(self) -> None:
        router = FakeRouterOS()
        observed_credentials: list[tuple[str, str]] = []

        def rest_client(client_settings):
            observed_credentials.append((client_settings.username, client_settings.password))
            return router

        configured = replace_settings(
            settings(),
            deploy_username="existing-deploy-operator",
            deploy_password="privileged-password",
            inventory_username="existing-read-only-inventory",
            inventory_password="read-only-password",
        )
        with patch("scripts.recover_routeros_canary_baseline.RouterOSRest", side_effect=rest_client):
            result = recover_canary_baseline(
                configured,
                runtime_reader=fake_runtime_reader(router),
                identity_resolver=fake_resolver,
                ready_probe=lambda *_: True,
                check_only=True,
            )

        self.assertTrue(result["preflight_passed"])
        self.assertEqual(observed_credentials, [("existing-read-only-inventory", "read-only-password")])
        self.assertEqual(router.calls, [])

    def test_success_writes_only_fixed_canary_and_never_rolls_back_unhealthy_image(self) -> None:
        router = FakeRouterOS()
        production_before = dict(router.records["*2"])

        result = self.run_recovery(router)

        self.assertTrue(result["recovered"])
        self.assertTrue(result["production_unchanged_verified"])
        self.assertEqual(router.records["*1"]["remote-image"], CANDIDATE_IMAGE.removeprefix("ghcr.io/"))
        self.assertEqual(router.records["*2"], production_before)
        self.assertEqual(
            router.calls,
            [
                ("command", "stop", "*1"),
                ("patch", "*1", {"remote-image": CANDIDATE_IMAGE.removeprefix("ghcr.io/")}),
                ("command", "update", "*1"),
                ("command", "start", "*1"),
            ],
        )
        self.assertTrue(all(call[1] != "*2" for call in router.calls))

    def test_canary_identity_replacement_after_stop_blocks_candidate_writes(self) -> None:
        router = FakeRouterOS(canary_identity_replaced_after_stop=True)

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router)

        diagnostic = caught.exception.diagnostic
        self.assertEqual(diagnostic.result, "recovery_unverified")
        self.assertEqual(diagnostic.code, "candidate_update_failed")
        self.assertTrue(diagnostic.router_writes_may_have_started)
        self.assertTrue(diagnostic.manual_recovery_required)
        self.assertEqual(router.calls, [("command", "stop", "*1")])
        self.assertTrue(all(call[1] != "*2" for call in router.calls))

    def test_stopped_canary_passes_check_only_without_writes(self) -> None:
        router = FakeRouterOS(canary_status="stopped", canary_healthcheck="")

        result = self.run_recovery(router, check_only=True)

        self.assertTrue(result["preflight_passed"])
        self.assertFalse(result["writes_may_have_started"])
        self.assertTrue(result["new_backup_receipt_required_before_staging"])
        self.assertEqual(router.calls, [])
        self.assertEqual(self.backup_mock.call_count, 2)

    def test_stopped_canary_recovery_skips_stop_and_changes_only_canary(self) -> None:
        router = FakeRouterOS(canary_status="stopped", canary_healthcheck="")
        production_before = dict(router.records["*2"])

        result = self.run_recovery(router)

        self.assertTrue(result["recovered"])
        self.assertTrue(result["production_unchanged_verified"])
        self.assertEqual(router.records["*1"]["remote-image"], CANDIDATE_IMAGE.removeprefix("ghcr.io/"))
        self.assertEqual(router.records["*2"], production_before)
        self.assertEqual(
            router.calls,
            [
                ("patch", "*1", {"remote-image": CANDIDATE_IMAGE.removeprefix("ghcr.io/")}),
                ("command", "update", "*1"),
                ("command", "start", "*1"),
            ],
        )
        self.assertTrue(all(call[1] != "*2" for call in router.calls))

    def test_stopped_canary_with_any_healthcheck_result_other_than_unavailable_blocks(self) -> None:
        for healthcheck in ("good", "failed: prior fault", "unclassified text"):
            with self.subTest(healthcheck=healthcheck):
                self.backup_mock.reset_mock()
                router = FakeRouterOS(canary_status="stopped", canary_healthcheck=healthcheck)

                with self.assertRaises(CanaryRecoveryFailure) as caught:
                    self.run_recovery(router, check_only=True)

                self.assertEqual(caught.exception.diagnostic.code, "canary_baseline_not_recoverable")
                self.assertEqual(router.calls, [])
                self.backup_mock.assert_not_called()

    def test_unhealthy_canary_still_requires_failed_healthcheck_category(self) -> None:
        router = FakeRouterOS(canary_healthcheck="")

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router, check_only=True)

        self.assertEqual(caught.exception.diagnostic.code, "canary_baseline_not_recoverable")
        self.assertEqual(router.calls, [])
        self.backup_mock.assert_not_called()

    def test_rest_binary_lifecycle_disagreement_blocks_stopped_canary_before_backup(self) -> None:
        router = FakeRouterOS(canary_status="stopped", canary_healthcheck="")
        reader = fake_runtime_reader(router)

        def running_binary_view(_settings: CanaryRecoverySettings):
            records = reader(_settings)
            records[CANARY_CONTAINER] = replace(records[CANARY_CONTAINER], lifecycle="running")
            return records

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router, runtime_reader=running_binary_view, check_only=True)

        self.assertEqual(caught.exception.diagnostic.code, "canary_baseline_not_recoverable")
        self.assertEqual(router.calls, [])
        self.backup_mock.assert_not_called()

    def test_rest_binary_healthcheck_disagreement_blocks_stopped_canary_before_backup(self) -> None:
        router = FakeRouterOS(canary_status="stopped", canary_healthcheck="")
        reader = fake_runtime_reader(router)

        def non_unavailable_binary_view(_settings: CanaryRecoverySettings):
            records = reader(_settings)
            records[CANARY_CONTAINER] = replace(
                records[CANARY_CONTAINER], healthcheck_categories=("other",)
            )
            return records

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router, runtime_reader=non_unavailable_binary_view, check_only=True)

        self.assertEqual(caught.exception.diagnostic.code, "canary_baseline_not_recoverable")
        self.assertEqual(router.calls, [])
        self.backup_mock.assert_not_called()

    def test_stopped_canary_that_changes_state_before_write_blocks_apply(self) -> None:
        router = FakeRouterOS(canary_status="stopped", canary_healthcheck="")
        read_count = 0

        def running_before_write(_settings: CanaryRecoverySettings):
            nonlocal read_count
            read_count += 1
            if read_count == 2:
                router.records["*1"].update(
                    {"status": "running", "healthy": "true", "healthcheck-status": "good"}
                )
            return fake_runtime_reader(router)(_settings)

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router, runtime_reader=running_before_write)

        self.assertEqual(caught.exception.diagnostic.code, "canary_baseline_not_recoverable")
        self.assertEqual(router.calls, [])
        self.assertEqual(self.backup_mock.call_count, 1)

    def test_production_healthcheck_missing_or_failed_blocks_before_backup_or_writes(self) -> None:
        router = FakeRouterOS(production_healthcheck="failed: old check")

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router)

        self.assertEqual(caught.exception.diagnostic.code, "production_unhealthy")
        self.assertFalse(caught.exception.diagnostic.router_writes_may_have_started)
        self.assertEqual(router.calls, [])
        self.backup_mock.assert_not_called()

    def test_running_production_without_explicit_good_healthcheck_blocks(self) -> None:
        router = FakeRouterOS()
        router.records["*2"].pop("healthcheck-status")

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router)

        self.assertEqual(caught.exception.diagnostic.code, "production_unhealthy")
        self.assertEqual(router.calls, [])
        self.backup_mock.assert_not_called()

    def test_explicitly_healthy_canary_blocks_recovery_without_backup_or_writes(self) -> None:
        router = FakeRouterOS(canary_status="running", canary_healthcheck="good")

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router)

        self.assertEqual(caught.exception.diagnostic.code, "canary_baseline_not_recoverable")
        self.assertEqual(router.calls, [])
        self.backup_mock.assert_not_called()

    def test_canary_health_recovery_before_write_blocks_apply(self) -> None:
        router = FakeRouterOS()
        read_count = 0

        def healthy_before_write(_settings: CanaryRecoverySettings):
            nonlocal read_count
            read_count += 1
            if read_count == 2:
                router.records["*1"].update(
                    {"status": "running", "healthy": "true", "healthcheck-status": "good"}
                )
            return fake_runtime_reader(router)(_settings)

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router, runtime_reader=healthy_before_write)

        self.assertEqual(caught.exception.diagnostic.code, "canary_baseline_not_recoverable")
        self.assertEqual(router.calls, [])
        self.assertEqual(self.backup_mock.call_count, 1)

    def test_runtime_config_or_layer_mismatch_blocks_before_write(self) -> None:
        router = FakeRouterOS()
        reader = fake_runtime_reader(router, production_image_id="0" * 64)

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router, runtime_reader=reader)

        self.assertEqual(caught.exception.diagnostic.code, "production_identity_unverified")
        self.assertEqual(router.calls, [])

    def test_bad_digest_resolution_blocks_before_write(self) -> None:
        router = FakeRouterOS()

        def wrong_digest(_image: str, *, timeout: float = 8.0):
            del timeout
            return {**candidate_identity(), "manifest_digest": OLD_DIGEST}

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router, resolver=wrong_digest)

        self.assertEqual(caught.exception.diagnostic.code, "candidate_identity_unverified")
        self.assertEqual(router.calls, [])

    def test_invalid_backup_blocks_before_write(self) -> None:
        router = FakeRouterOS()
        self.backup_mock.side_effect = DeploymentError("private backup receipt details")

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router)

        self.assertEqual(caught.exception.diagnostic.phase, "backup")
        self.assertEqual(caught.exception.diagnostic.code, "backup_verification_unavailable")
        self.assertFalse(caught.exception.diagnostic.router_writes_may_have_started)
        self.assertEqual(router.calls, [])

    def test_canary_state_drift_blocks_before_write(self) -> None:
        router = FakeRouterOS()
        read_count = 0

        def drifting_reader(_settings: CanaryRecoverySettings):
            nonlocal read_count
            read_count += 1
            if read_count == 2:
                router.records["*1"]["remote-image"] = DRIFTED_PRODUCTION_IMAGE
            return fake_runtime_reader(router)(_settings)

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router, runtime_reader=drifting_reader)

        self.assertEqual(caught.exception.diagnostic.code, "prewrite_state_drift")
        self.assertEqual(router.calls, [])

    def test_failed_candidate_healthcheck_requires_manual_recovery_without_rollback(self) -> None:
        router = FakeRouterOS(
            canary_status="stopped",
            canary_healthcheck="",
            canary_fails_after_start=True,
        )

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router)

        diagnostic = caught.exception.diagnostic
        self.assertEqual(diagnostic.result, "recovery_unverified")
        self.assertEqual(diagnostic.code, "candidate_healthcheck_failed")
        self.assertTrue(diagnostic.router_writes_may_have_started)
        self.assertTrue(diagnostic.manual_recovery_required)
        self.assertIsNone(diagnostic.production_unchanged_verified)
        self.assertEqual(
            [(call[0], call[1], call[2]) for call in router.calls],
            [
                ("patch", "*1", {"remote-image": CANDIDATE_IMAGE.removeprefix("ghcr.io/")}),
                ("command", "update", "*1"),
                ("command", "start", "*1"),
            ],
        )

    def test_production_drift_after_start_is_reported_and_never_written(self) -> None:
        router = FakeRouterOS(production_drifts_after_start=True)

        with self.assertRaises(CanaryRecoveryFailure) as caught:
            self.run_recovery(router)

        diagnostic = caught.exception.diagnostic
        self.assertEqual(diagnostic.result, "recovery_unverified")
        self.assertEqual(diagnostic.code, "production_changed")
        self.assertTrue(diagnostic.router_writes_may_have_started)
        self.assertFalse(diagnostic.production_unchanged_verified)
        self.assertTrue(all(call[1] != "*2" for call in router.calls))

    def test_endpoint_mismatch_is_rejected(self) -> None:
        invalid = replace_settings(settings(), inventory_host="different-router.example.test")

        with self.assertRaises(DeploymentError):
            invalid.validate()

    def test_cli_requires_explicit_check_or_apply_mode(self) -> None:
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            main([])

        self.assertEqual(caught.exception.code, 2)

    def test_cli_emits_only_allowlisted_failure_details(self) -> None:
        stderr = io.StringIO()
        with patch(
            "scripts.recover_routeros_canary_baseline._settings_from_environment",
            return_value=settings(),
        ), patch(
            "scripts.recover_routeros_canary_baseline.recover_canary_baseline",
            side_effect=RuntimeError("private-host.example.test private-router-sentinel"),
        ), redirect_stderr(stderr):
            exit_code = main(["--apply"])
        self.assertEqual(exit_code, 2)
        self.assertNotIn("private-host", stderr.getvalue())
        self.assertNotIn("private-router", stderr.getvalue())
        self.assertIn("unclassified_preflight_failure", stderr.getvalue())


class CanaryRecoveryCredentialTests(unittest.TestCase):
    def environment(self, **overrides: str) -> dict[str, str]:
        return {
            "ROUTEROS_REST_URL": "https://router.example.test/rest",
            "ROUTEROS_INVENTORY_HOST": "router.example.test",
            "ROUTEROS_INVENTORY_USERNAME": "existing-read-only-inventory",
            "RELEASE_IMAGE": CANDIDATE_IMAGE,
            "ROUTEROS_CANARY_READY_URL": "http://192.168.250.2:8080/readyz",
            "ROUTEROS_PRODUCTION_READY_URL": "http://192.168.251.2:8080/readyz",
            **overrides,
        }

    def test_check_only_reuses_read_only_identity_without_prompting_for_deploy_credentials(self) -> None:
        args = SimpleNamespace(check_only=True, image=None, timeout=600)
        with patch.dict(os.environ, self.environment(), clear=True), patch(
            "scripts.recover_routeros_canary_baseline.getpass.getpass",
            return_value="read-only-password",
        ) as prompt:
            configured = _settings_from_environment(args)

        self.assertEqual(configured.deploy_username, "existing-read-only-inventory")
        self.assertEqual(configured.inventory_username, "existing-read-only-inventory")
        self.assertEqual(configured.deploy_password, "read-only-password")
        self.assertEqual(configured.inventory_password, "read-only-password")
        prompt.assert_called_once_with("Existing read-only RouterOS REST/Binary API password: ")
        configured.validate(check_only=True)

    def test_check_only_ignores_configured_deployment_identity_and_password(self) -> None:
        args = SimpleNamespace(check_only=True, image=None, timeout=600)
        env = self.environment(
            ROUTEROS_DEPLOY_USERNAME="existing-deploy-operator",
            ROUTEROS_DEPLOY_PASSWORD="privileged-deploy-password",
            ROUTEROS_INVENTORY_PASSWORD="read-only-password",
        )
        with patch.dict(os.environ, env, clear=True), patch(
            "scripts.recover_routeros_canary_baseline.getpass.getpass"
        ) as prompt:
            configured = _settings_from_environment(args)

        self.assertEqual(configured.deploy_username, "existing-read-only-inventory")
        self.assertEqual(configured.deploy_password, "read-only-password")
        self.assertEqual(configured.inventory_password, "read-only-password")
        prompt.assert_not_called()

    def test_apply_keeps_distinct_deployment_and_inventory_credentials(self) -> None:
        args = SimpleNamespace(check_only=False, image=None, timeout=600)
        env = self.environment(ROUTEROS_DEPLOY_USERNAME="existing-deploy-operator")
        with patch.dict(os.environ, env, clear=True), patch(
            "scripts.recover_routeros_canary_baseline.getpass.getpass",
            side_effect=["deployment-password", "read-only-password"],
        ) as prompt:
            configured = _settings_from_environment(args)

        self.assertEqual(configured.deploy_username, "existing-deploy-operator")
        self.assertEqual(configured.inventory_username, "existing-read-only-inventory")
        self.assertEqual(configured.deploy_password, "deployment-password")
        self.assertEqual(configured.inventory_password, "read-only-password")
        self.assertEqual(prompt.call_count, 2)
        configured.validate()

    def test_apply_rejects_reuse_of_read_only_identity(self) -> None:
        configured = replace_settings(
            settings(),
            deploy_username="existing-read-only-inventory",
            inventory_username="existing-read-only-inventory",
        )

        with self.assertRaisesRegex(DeploymentError, "separate RouterOS deployment and inventory identities"):
            configured.validate()


def replace_settings(value: CanaryRecoverySettings, **changes: object) -> CanaryRecoverySettings:
    current = {name: getattr(value, name) for name in value.__dataclass_fields__}
    current.update(changes)
    return CanaryRecoverySettings(**current)


if __name__ == "__main__":
    unittest.main()
