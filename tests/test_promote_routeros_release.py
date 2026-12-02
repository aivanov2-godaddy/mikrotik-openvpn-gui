from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from scripts.deploy_routeros_release import DeploymentError
from scripts.release_security_assurance import SecurityAssuranceError
from scripts.promote_routeros_release import (
    PromotionSettings,
    _safe_ready_url,
    _write_last_good,
    _write_quarantine,
    promote,
)


IMAGE_REPOSITORY = "ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui"
PRIOR_IMAGE = f"{IMAGE_REPOSITORY}:sha-{'a' * 40}-arm64"
PRIOR_DIGEST = "sha256:" + "e" * 64
CANDIDATE_DIGEST = "sha256:" + "c" * 64
CANDIDATE_IMAGE = f"{IMAGE_REPOSITORY}:sha-{'b' * 40}-arm64@{CANDIDATE_DIGEST}"
NOW = datetime(2026, 10, 6, 9, 0, tzinfo=timezone.utc)
REPORT = {
    "promotion_eligible": True,
    "deployments": [
        {"environment": "canary", "image": CANDIDATE_IMAGE, "digest": CANDIDATE_DIGEST},
        {"environment": "production", "image": PRIOR_IMAGE, "digest": PRIOR_DIGEST},
    ],
}


class FakeRouterOS:
    def __init__(self, production_image: str = PRIOR_IMAGE, canary_image: str = CANDIDATE_IMAGE) -> None:
        self.records = {
            "*1": {".id": "*1", "name": "vpn-dashboard-canary", "status": "running", "remote-image": canary_image},
            "*2": {".id": "*2", "name": "vpn-dashboard-production", "status": "running", "remote-image": production_image},
        }
        self.calls: list[tuple[str, str, object]] = []

    def request(self, method: str, path: str, body: dict[str, object] | None = None) -> object:
        if method == "POST" and path == "/file/print":
            return []
        raise AssertionError(f"unexpected metadata REST operation: {method} {path}")

    def containers(self) -> list[dict[str, str]]:
        return [dict(record) for record in self.records.values()]

    def container(self, container_id: str) -> dict[str, str]:
        return dict(self.records[container_id])

    def patch_container(self, container_id: str, values: dict[str, str]) -> None:
        self.calls.append(("patch", container_id, dict(values)))
        self.records[container_id].update(values)

    def command(self, command: str, container_id: str) -> None:
        self.calls.append(("command", command, container_id))
        if command == "stop":
            self.records[container_id]["status"] = "stopped"
        elif command == "update":
            self.records[container_id]["status"] = "stopped"
        elif command == "start":
            self.records[container_id]["status"] = "running"


class FakeRouterFiles:
    def __init__(self) -> None:
        self.files: dict[str, dict[str, str]] = {
            "*1": {".id": "*1", "name": "disk1/vpn-dashboard/routeros-update-state.txt", "contents": "old-state"}
        }

    def request(self, method: str, path: str, body: dict[str, object] | None = None) -> object:
        if method == "POST" and path == "/file/print":
            assert body is not None
            target = str(body[".query"][0]).partition("=")[2]  # type: ignore[index]
            return [
                {key: value for key, value in record.items() if key in body[".proplist"]}  # type: ignore[operator]
                for record in self.files.values()
                if record["name"] == target
            ]
        if method == "GET" and path.startswith("/file/"):
            identifier = path.removeprefix("/file/")
            return dict(self.files[identifier])
        if method == "POST" and path == "/file/set":
            assert body is not None
            self.files[str(body["numbers"])]["contents"] = str(body["contents"])
            return []
        if method == "PUT" and path == "/file":
            assert body is not None
            identifier = f"*{len(self.files) + 1}"
            self.files[identifier] = {
                ".id": identifier,
                "name": str(body["name"]),
                "contents": str(body["contents"]),
            }
            return dict(self.files[identifier])
        raise AssertionError(f"unexpected file REST operation: {method} {path}")


def settings() -> PromotionSettings:
    return PromotionSettings(
        rest_url="https://router.example.test/rest",
        username="operator",
        password="not-used-by-fake",
        canary_container="vpn-dashboard-canary",
        production_container="vpn-dashboard-production",
        canary_ready_url="http://192.168.250.2:8080/readyz",
        production_ready_url="http://192.168.251.2:8080/readyz",
        timeout_seconds=30,
        poll_seconds=0,
    )


class PromotionIsolationGateTests(unittest.TestCase):
    def test_check_only_and_apply_block_unverified_isolation_without_writes(self) -> None:
        for check_only in (False, True):
            with self.subTest(check_only=check_only):
                router = FakeRouterOS()
                router.records["*2"]["interface"] = "different-interface"
                with self.assertRaisesRegex(DeploymentError, "isolation_unverified"):
                    promote({}, settings(), client=router, ready_probe=lambda *_: True,
                            clock=lambda: NOW, check_only=check_only)
                self.assertEqual(router.calls, [])


class PromotionTests(unittest.TestCase):
    def setUp(self) -> None:
        isolation = patch("scripts.promote_routeros_release._assert_isolation_verified")
        isolation.start()
        self.addCleanup(isolation.stop)

        def resolve(image: str, *, timeout: float) -> str | None:
            self.assertGreater(timeout, 0)
            if image in (PRIOR_IMAGE, PRIOR_IMAGE.removeprefix("ghcr.io/")):
                return PRIOR_DIGEST
            if image in (CANDIDATE_IMAGE, CANDIDATE_IMAGE.removeprefix("ghcr.io/")):
                return CANDIDATE_DIGEST
            return None

        self.digest_patcher = patch("scripts.promote_routeros_release._registry_digest", side_effect=resolve)
        self.digest_patcher.start()
        self.addCleanup(self.digest_patcher.stop)
        self.assurance_patcher = patch(
            "scripts.promote_routeros_release.verify_promotion_security_assurance",
            return_value={"candidate_digest": CANDIDATE_DIGEST},
        )
        self.assurance_patcher.start()
        self.addCleanup(self.assurance_patcher.stop)

    def test_settings_repr_does_not_expose_password(self) -> None:
        self.assertNotIn("not-used-by-fake", repr(settings()))
        self.assertNotIn(
            "private-report-location",
            repr(replace(settings(), external_review_report="C:/private-report-location/review.pdf")),
        )

    def test_promotion_rejects_noncanonical_container_names_before_evidence_or_router_access(self) -> None:
        router = FakeRouterOS()
        with patch("scripts.promote_routeros_release.evaluate") as evaluator:
            with self.assertRaisesRegex(DeploymentError, "fixed RouterOS canary and production targets"):
                promote(
                    {},
                    replace(settings(), production_container="vpn-dashboard-production-copy"),
                    client=router,
                    ready_probe=lambda *_: True,
                    clock=lambda: NOW,
                )
        evaluator.assert_not_called()
        self.assertEqual(router.calls, [])

    def test_promotion_binds_deployment_to_the_checked_production_id(self) -> None:
        router = FakeRouterOS()
        with (
            patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))),
            patch("scripts.promote_routeros_release._verify_staged_record"),
            patch("scripts.promote_routeros_release._write_last_good"),
            patch("scripts.promote_routeros_release._deploy", return_value="b" * 40) as deploy_candidate,
        ):
            revision = promote(
                {"private": "evidence"},
                settings(),
                client=router,
                ready_probe=lambda *_: True,
                clock=lambda: NOW,
            )

        self.assertEqual(revision, "b" * 40)
        self.assertEqual(deploy_candidate.call_args.kwargs["expected_container_id"], "*2")
        self.assertIs(deploy_candidate.call_args.kwargs["managed_controller"], True)

    def test_passing_fresh_evidence_and_matching_router_promotes_candidate(self) -> None:
        router = FakeRouterOS()
        with (
            patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))) as evaluator,
            patch("scripts.promote_routeros_release._verify_staged_record"),
            patch("scripts.promote_routeros_release._write_last_good"),
        ):
            revision = promote(
                {"private": "evidence"},
                settings(),
                client=router,
                ready_probe=lambda *_: True,
                clock=lambda: NOW,
                sleep=lambda _: None,
            )

        self.assertEqual(revision, "b" * 40)
        self.assertEqual(router.records["*2"]["remote-image"], CANDIDATE_IMAGE.removeprefix("ghcr.io/"))
        self.assertTrue(any(call[0] == "patch" and call[1] == "*2" for call in router.calls))
        evaluator.assert_called_once_with({"private": "evidence"}, now=NOW, phase="canary-prepromotion")

    def test_failed_acceptance_evidence_causes_zero_router_writes(self) -> None:
        router = FakeRouterOS()
        with patch(
            "scripts.promote_routeros_release.evaluate",
            return_value=(1, {"promotion_eligible": False, "deployments": []}),
        ):
            with self.assertRaisesRegex(DeploymentError, "acceptance did not pass"):
                promote({}, settings(), client=router, ready_probe=lambda *_: True, clock=lambda: NOW)
        self.assertEqual(router.calls, [])

    def test_missing_security_assurance_blocks_before_registry_or_router_access(self) -> None:
        router = FakeRouterOS()
        with (
            patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))),
            patch(
                "scripts.promote_routeros_release.verify_promotion_security_assurance",
                side_effect=SecurityAssuranceError("missing review"),
            ) as assurance,
            patch("scripts.promote_routeros_release._registry_digest") as digest_resolver,
        ):
            with self.assertRaisesRegex(DeploymentError, "external security review and owner risk decision"):
                promote({}, settings(), client=router, ready_probe=lambda *_: True, clock=lambda: NOW)

        assurance.assert_called_once_with(CANDIDATE_DIGEST, now=NOW, report_path=None)
        digest_resolver.assert_not_called()
        self.assertEqual(router.calls, [])

    def test_candidate_or_production_drift_causes_zero_router_writes(self) -> None:
        cases = (
            FakeRouterOS(canary_image=PRIOR_IMAGE),
            FakeRouterOS(production_image=CANDIDATE_IMAGE),
        )
        for router in cases:
            with self.subTest(router=router.records):
                with patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))):
                    with self.assertRaises(DeploymentError):
                        promote({}, settings(), client=router, ready_probe=lambda *_: True, clock=lambda: NOW)
                self.assertEqual(router.calls, [])

    def test_staged_record_failures_before_deploy_cause_zero_router_writes(self) -> None:
        for failure_call in (1, 2):
            router = FakeRouterOS()
            staged_record = patch(
                "scripts.promote_routeros_release._verify_staged_record",
                side_effect=[None, DeploymentError("staged record mismatch")]
                if failure_call == 2
                else DeploymentError("staged record mismatch"),
            )
            with (
                patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))),
                staged_record,
            ):
                with self.assertRaisesRegex(DeploymentError, "staged record mismatch"):
                    promote({}, settings(), client=router, ready_probe=lambda *_: True, clock=lambda: NOW)
            self.assertEqual(router.calls, [])

    def test_each_predeployment_readiness_failure_causes_zero_router_writes(self) -> None:
        for failed_url in (settings().canary_ready_url, settings().production_ready_url):
            router = FakeRouterOS()

            def probe(url: str, _revision: str, _timeout: float, _ca: str | None) -> bool:
                return url != failed_url

            with (
                self.subTest(failed_url=failed_url),
                patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))),
                patch("scripts.promote_routeros_release._verify_staged_record"),
            ):
                with self.assertRaisesRegex(DeploymentError, "readiness"):
                    promote({}, settings(), client=router, ready_probe=probe, clock=lambda: NOW)
            self.assertEqual(router.calls, [])

    def test_check_only_verifies_without_mutating_router(self) -> None:
        router = FakeRouterOS()
        with (
            patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))),
            patch("scripts.promote_routeros_release._verify_staged_record"),
        ):
            revision = promote(
                {}, settings(), client=router, ready_probe=lambda *_: True, clock=lambda: NOW, check_only=True
            )
        self.assertEqual(revision, "b" * 40)
        self.assertEqual(router.calls, [])

    def test_postpromotion_readiness_failure_restores_previous_image(self) -> None:
        router = FakeRouterOS()
        with (
            patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))),
            patch("scripts.promote_routeros_release._verify_staged_record"),
            patch("scripts.promote_routeros_release._write_last_good"),
            patch("scripts.promote_routeros_release._write_quarantine"),
        ):
            def probe(_url: str, revision: str, _timeout: float, _ca: str | None) -> bool:
                production_image = router.records["*2"]["remote-image"]
                if revision == "b" * 40 and production_image == CANDIDATE_IMAGE.removeprefix("ghcr.io/"):
                    return False
                return True

            with self.assertRaisesRegex(DeploymentError, "prior production image was restored"):
                promote({}, settings(), client=router, ready_probe=probe, clock=lambda: NOW, sleep=lambda _: None)
        self.assertEqual(
            router.records["*2"]["remote-image"],
            (PRIOR_IMAGE + "@" + PRIOR_DIGEST).removeprefix("ghcr.io/"),
        )

    def test_last_good_journal_failure_rolls_back_and_resets_previous_state(self) -> None:
        router = FakeRouterOS()
        with (
            patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))),
            patch("scripts.promote_routeros_release._verify_staged_record"),
            patch(
                "scripts.promote_routeros_release._write_last_good",
                side_effect=[DeploymentError("journal verification failed"), None],
            ) as write_last_good,
            patch("scripts.promote_routeros_release._write_quarantine"),
        ):
            with self.assertRaisesRegex(DeploymentError, "prior production image was restored"):
                promote({}, settings(), client=router, ready_probe=lambda *_: True, clock=lambda: NOW)

        self.assertTrue(router.records["*2"]["remote-image"].endswith("@" + PRIOR_DIGEST))
        self.assertEqual(
            write_last_good.call_args_list[-1].args[2:4],
            (PRIOR_IMAGE + "@" + PRIOR_DIGEST, "a" * 40),
        )

    def test_failed_promotion_does_not_carry_a_stale_previous_rollback_target(self) -> None:
        router = FakeRouterOS()
        with (
            patch("scripts.promote_routeros_release.evaluate", return_value=(0, deepcopy(REPORT))),
            patch("scripts.promote_routeros_release._verify_staged_record"),
            patch(
                "scripts.promote_routeros_release._read_state_image",
                side_effect=[CANDIDATE_IMAGE, PRIOR_IMAGE + "@" + PRIOR_DIGEST],
            ),
            patch(
                "scripts.promote_routeros_release._write_last_good",
                side_effect=[DeploymentError("journal verification failed"), None],
            ) as write_last_good,
            patch("scripts.promote_routeros_release._write_quarantine"),
        ):
            with self.assertRaisesRegex(DeploymentError, "prior production image was restored"):
                promote({}, settings(), client=router, ready_probe=lambda *_: True, clock=lambda: NOW)

        self.assertIsNone(write_last_good.call_args_list[-1].kwargs["previous_image"])

    def test_plain_http_readiness_is_private_ipv4_only(self) -> None:
        _safe_ready_url("http://10.20.30.40:8080/readyz")
        for url in (
            "http://public.example:8080/readyz",
            "http://192.168.1.2/readyz",
            "http://127.0.0.1:8080/readyz",
            "http://192.168.1.2:8080/readyz?token=x",
        ):
            with self.subTest(url=url), self.assertRaises(DeploymentError):
                _safe_ready_url(url)

    def test_last_good_and_failure_journal_are_written_only_to_named_metadata_files(self) -> None:
        router = FakeRouterFiles()
        _write_last_good(
            router,
            "disk1/vpn-dashboard/routeros-update-state.txt",
            CANDIDATE_IMAGE,
            "b" * 40,
            NOW,
            previous_image=PRIOR_IMAGE + "@" + PRIOR_DIGEST,
        )
        _write_quarantine(router, "disk1/vpn-dashboard/routeros-update-state.txt.failed", CANDIDATE_IMAGE, NOW)

        self.assertIn(f"last-good-image={CANDIDATE_IMAGE}", router.files["*1"]["contents"])
        self.assertIn(f"previous-good-image={PRIOR_IMAGE}@{PRIOR_DIGEST}", router.files["*1"]["contents"])
        self.assertIn(f"failed-image={CANDIDATE_IMAGE}", router.files["*2"]["contents"])
        self.assertIn("failure-count=3", router.files["*2"]["contents"])


if __name__ == "__main__":
    unittest.main()
