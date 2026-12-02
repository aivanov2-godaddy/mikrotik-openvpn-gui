"""Recover only the RouterOS canary onto the verified healthy production image.

This is deliberately separate from the ordinary stage controller: an unhealthy
canary cannot be used as its own rollback baseline. The recovery path requires a
fresh encrypted backup of that canary and never rolls back to its unhealthy image.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import getpass
import json
import math
import os
import re
import sys
import time
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

if __package__ in {None, ""}:
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from routeros_binary import RouterOSBinaryConnection, RouterOSReply
    from scripts.collect_routeros_acceptance import _runtime_layer_names, _single_record
    from scripts.deploy_routeros_release import (
        DeploymentError,
        DeploymentSettings,
        _assert_isolation_verified,
        _assert_target_state,
        RouterOSRest,
        _find_target,
        _image,
        _registry_relative_image,
        _status,
    )
    from scripts.oci_registry_identity import resolve_image_identity, runtime_identity_matches
    from scripts.promote_routeros_release import _distinct_ready_urls, _ready_probe
    from scripts.release_images import ImageIdentity, parse_project_image
    from scripts.routeros_container_state import (
        RUNTIME_IDENTITY_CONTAINER_PROPLIST,
        container_proplist_for_version,
        healthcheck_status_categories,
        normalize_container_status,
    )
    from scripts.stage_routeros_canary import _assert_trusted_backup_verified
else:
    from routeros_binary import RouterOSBinaryConnection, RouterOSReply
    from .collect_routeros_acceptance import _runtime_layer_names, _single_record
    from .deploy_routeros_release import (
        DeploymentError,
        DeploymentSettings,
        _assert_isolation_verified,
        _assert_target_state,
        RouterOSRest,
        _find_target,
        _image,
        _registry_relative_image,
        _status,
    )
    from .oci_registry_identity import resolve_image_identity, runtime_identity_matches
    from .promote_routeros_release import _distinct_ready_urls, _ready_probe
    from .release_images import ImageIdentity, parse_project_image
    from .routeros_container_state import (
        RUNTIME_IDENTITY_CONTAINER_PROPLIST,
        container_proplist_for_version,
        healthcheck_status_categories,
        normalize_container_status,
    )
    from .stage_routeros_canary import _assert_trusted_backup_verified


CANARY_CONTAINER = "vpn-dashboard-canary"
PRODUCTION_CONTAINER = "vpn-dashboard-production"
RESOURCE_PROPLIST = "version"
LAYER_PROPLIST = "name,type,containers"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_FAILURE_RESULTS = frozenset({"preflight_blocked", "recovery_unverified"})
_FAILURE_PHASES = frozenset(
    {"configuration", "baseline", "production", "backup", "prewrite", "candidate", "recovery"}
)
_FAILURE_CODES = frozenset(
    {
        "configuration_invalid",
        "canary_baseline_not_recoverable",
        "runtime_readback_failed",
        "container_readback_failed",
        "image_reference_invalid",
        "production_unhealthy",
        "production_identity_unverified",
        "candidate_identity_unverified",
        "production_readiness_failed",
        "backup_receipt_invalid",
        "backup_verification_unavailable",
        "prewrite_state_drift",
        "isolation_unverified",
        "canary_stop_failed",
        "candidate_update_failed",
        "candidate_healthcheck_failed",
        "candidate_readiness_failed",
        "candidate_readback_failed",
        "production_changed",
        "unclassified_preflight_failure",
        "unclassified_recovery_failure",
    }
)


@dataclass(frozen=True, slots=True)
class CanaryRecoverySettings:
    rest_url: str
    deploy_username: str
    deploy_password: str = field(repr=False)
    candidate_image: str = ""
    canary_ready_url: str = ""
    production_ready_url: str = ""
    inventory_host: str = ""
    inventory_username: str = ""
    inventory_password: str = field(default="", repr=False)
    rest_ca_pem: str | None = None
    binary_ca_file: str | None = None
    ready_ca_pem: str | None = None
    binary_port: int = 8729
    timeout_seconds: int = 600
    poll_seconds: float = 2.0

    @property
    def candidate_identity(self) -> ImageIdentity:
        try:
            return parse_project_image(
                self.candidate_image,
                require_digest=True,
                architecture="arm64",
            )
        except ValueError as error:
            raise DeploymentError("candidate must be this project's immutable ARM64 image") from error

    def validate(self, *, check_only: bool = False) -> None:
        DeploymentSettings(
            rest_url=self.rest_url,
            username=self.deploy_username,
            password=self.deploy_password,
            container_name=CANARY_CONTAINER,
            release_image=self.candidate_image,
            timeout_seconds=self.timeout_seconds,
            poll_seconds=self.poll_seconds,
            ca_pem=self.rest_ca_pem,
        ).validate()
        _distinct_ready_urls(self.canary_ready_url, self.production_ready_url)
        self.candidate_identity
        rest_host = urlsplit(self.rest_url).hostname
        try:
            normalized_inventory_host = self.inventory_host.encode("idna").decode("ascii").lower()
            normalized_rest_host = rest_host.encode("idna").decode("ascii").lower() if rest_host else ""
        except UnicodeError as error:
            raise DeploymentError("RouterOS endpoint hostname is invalid") from error
        if not normalized_rest_host or normalized_rest_host != normalized_inventory_host:
            raise DeploymentError("REST and Binary API endpoints must name the same RouterOS device")
        if (
            not self.inventory_host
            or any(character.isspace() or character in "/\\" for character in self.inventory_host)
            or not self.inventory_username
            or not self.inventory_password
        ):
            raise DeploymentError("read-only RouterOS inventory credentials are required")
        if not check_only and self.deploy_username == self.inventory_username:
            raise DeploymentError("recovery apply requires separate RouterOS deployment and inventory identities")
        if not 1 <= self.binary_port <= 65535:
            raise DeploymentError("RouterOS Binary API port is invalid")
        if not 30 <= self.timeout_seconds <= 1800:
            raise DeploymentError("recovery timeout is outside the allowed range")
        if not math.isfinite(self.poll_seconds) or not 0 < self.poll_seconds <= 30:
            raise DeploymentError("recovery poll interval is outside the allowed range")


@dataclass(frozen=True, slots=True)
class RecoveryDiagnostic:
    result: str
    phase: str
    code: str
    router_writes_may_have_started: bool
    production_unchanged_verified: bool | None
    manual_recovery_required: bool
    review_before_retry: bool = True

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "mikrotik-canary-baseline-recovery-diagnostic-v1",
            "result": self.result,
            "phase": self.phase,
            "code": self.code,
            "router_writes_may_have_started": self.router_writes_may_have_started,
            "production_unchanged_verified": self.production_unchanged_verified,
            "manual_recovery_required": self.manual_recovery_required,
            "review_before_retry": self.review_before_retry,
        }


class CanaryRecoveryFailure(DeploymentError):
    """Closed diagnostic for failures without raw RouterOS or URL details."""

    def __init__(self, diagnostic: RecoveryDiagnostic) -> None:
        if (
            diagnostic.result not in _FAILURE_RESULTS
            or diagnostic.phase not in _FAILURE_PHASES
            or diagnostic.code not in _FAILURE_CODES
        ):
            raise ValueError("invalid canary recovery diagnostic")
        self.diagnostic = diagnostic
        super().__init__(diagnostic.code)


def _failure(
    result: str,
    phase: str,
    code: str,
    *,
    writes_may_have_started: bool = False,
    production_unchanged_verified: bool | None = None,
    manual_recovery_required: bool = False,
) -> CanaryRecoveryFailure:
    return CanaryRecoveryFailure(
        RecoveryDiagnostic(
            result=result,
            phase=phase,
            code=code,
            router_writes_may_have_started=writes_may_have_started,
            production_unchanged_verified=production_unchanged_verified,
            manual_recovery_required=manual_recovery_required,
        )
    )


@dataclass(frozen=True, slots=True)
class RuntimeObservation:
    name: str
    container_id: str = field(repr=False)
    image: str
    revision: str
    lifecycle: str
    healthcheck_categories: tuple[str, ...]
    image_id: str = field(repr=False)
    layer_digests: tuple[str, ...] = field(repr=False)


def _reply_records(replies: list[RouterOSReply]) -> list[dict[str, Any]]:
    return [dict(reply.attributes) for reply in replies if reply.kind == "re" and not reply.dead]


def _read_runtime_observations(settings: CanaryRecoverySettings) -> dict[str, RuntimeObservation]:
    connection = RouterOSBinaryConnection(
        settings.inventory_host,
        port=settings.binary_port,
        ca_file=settings.binary_ca_file,
        timeout=10,
    )
    try:
        connection.connect(settings.inventory_username, settings.inventory_password)
        resource = _single_record(
            connection.execute("/system/resource/print", query=(f".proplist={RESOURCE_PROPLIST}",))
        )
        proplist = container_proplist_for_version(
            str(resource.get("version", "")), include_runtime_identity=True
        )
        if proplist != RUNTIME_IDENTITY_CONTAINER_PROPLIST:
            raise DeploymentError("RouterOS does not expose the runtime identity fields required for recovery")
        rows = _reply_records(
            connection.execute("/container/print", query=(f".proplist={proplist}",))
        )
        layer_rows = _reply_records(
            connection.execute("/container/layers/print", query=(f".proplist={LAYER_PROPLIST}",))
        )
        observations: dict[str, RuntimeObservation] = {}
        identifiers: set[str] = set()
        for name in (CANARY_CONTAINER, PRODUCTION_CONTAINER):
            matches = [row for row in rows if row.get("name") == name]
            if len(matches) != 1:
                raise DeploymentError("RouterOS container records are missing or ambiguous")
            row = matches[0]
            container_id = row.get(".id")
            image = _registry_relative_image(_image(row))
            try:
                parsed_image = parse_project_image(
                    image,
                    require_digest=False,
                    architecture="arm64",
                )
            except ValueError as error:
                raise DeploymentError("RouterOS container image reference is invalid") from error
            layer_digests = _runtime_layer_names(name, row, layer_rows)
            image_id = row.get("image-id")
            if (
                not isinstance(container_id, str)
                or not container_id
                or container_id in identifiers
                or layer_digests is None
                or not isinstance(image_id, str)
                or not image_id
            ):
                raise DeploymentError("RouterOS runtime identity read-back is incomplete")
            identifiers.add(container_id)
            observations[name] = RuntimeObservation(
                name=name,
                container_id=container_id,
                image=image,
                revision=parsed_image.revision,
                lifecycle=normalize_container_status(dict(row)),
                healthcheck_categories=tuple(healthcheck_status_categories(row)),
                image_id=image_id,
                layer_digests=tuple(layer_digests),
            )
        if len(identifiers) != 2:
            raise DeploymentError("RouterOS canary and production containers are not distinct")
        return observations
    finally:
        connection.close()


def _rest_pair(client: RouterOSRest) -> tuple[dict[str, Any], dict[str, Any]]:
    canary = _find_target(client, CANARY_CONTAINER)
    production = _find_target(client, PRODUCTION_CONTAINER)
    if canary.get(".id") == production.get(".id"):
        raise DeploymentError("RouterOS canary and production containers are not distinct")
    return canary, production


def _assert_view_match(record: Mapping[str, Any], observation: RuntimeObservation) -> None:
    image = _registry_relative_image(_image(dict(record)))
    if str(record.get(".id", "")) != observation.container_id or image != observation.image:
        raise DeploymentError("RouterOS Binary API and REST container state did not match")


def _assert_healthy(record: Mapping[str, Any], observation: RuntimeObservation) -> None:
    if (
        _status(dict(record)) != "running"
        or observation.lifecycle != "running"
        or healthcheck_status_categories(record) != ["good"]
        or observation.healthcheck_categories != ("good",)
    ):
        raise DeploymentError("RouterOS healthcheck evidence is not explicitly healthy")


def _assert_canary_recoverable_baseline(
    record: Mapping[str, Any],
    observation: RuntimeObservation,
) -> None:
    """Require matching explicit unhealthy or stopped state in both APIs."""

    rest_lifecycle = _status(dict(record))
    rest_categories = healthcheck_status_categories(record)
    explicitly_unhealthy = (
        rest_lifecycle == "unhealthy"
        and observation.lifecycle == "unhealthy"
        and "failed" in rest_categories
        and "failed" in observation.healthcheck_categories
    )
    explicitly_stopped = (
        rest_lifecycle == "stopped"
        and observation.lifecycle == "stopped"
        and rest_categories == ["unavailable"]
        and observation.healthcheck_categories == ("unavailable",)
    )
    if not (explicitly_unhealthy or explicitly_stopped):
        raise DeploymentError(
            "canary must be explicitly unhealthy or stopped in REST and Binary API before recovery"
        )


def _identity_matches_runtime(
    observation: RuntimeObservation,
    identity: Any,
) -> bool:
    if (
        not isinstance(identity, dict)
        or identity.get("manifest_digest") is None
        or not isinstance(identity.get("manifest_digest"), str)
        or _DIGEST.fullmatch(identity["manifest_digest"]) is None
        or identity.get("architecture") != "arm64"
        or identity.get("os") != "linux"
    ):
        return False
    return runtime_identity_matches(
        observation.image_id,
        list(observation.layer_digests),
        identity,
    )


def _wait_stopped_after_command(
    client: RouterOSRest,
    container_id: str,
    settings: CanaryRecoverySettings,
) -> None:
    deadline = time.monotonic() + settings.timeout_seconds
    while time.monotonic() < deadline:
        record = client.container(container_id)
        if _status(record) == "stopped":
            return
        time.sleep(settings.poll_seconds)
    raise DeploymentError("RouterOS did not confirm the canary stopped")


def _wait_candidate_healthy(
    client: RouterOSRest,
    settings: CanaryRecoverySettings,
    expected_container_id: str,
    runtime_reader: Callable[[CanaryRecoverySettings], dict[str, RuntimeObservation]],
    candidate_image: str,
    candidate_revision: str,
    candidate_identity: Mapping[str, Any],
    ready_probe: Callable[[str, str, float, str | None], bool],
) -> dict[str, Any]:
    deadline = time.monotonic() + settings.timeout_seconds
    while time.monotonic() < deadline:
        canary, _production = _rest_pair(client)
        if str(canary.get(".id", "")) != expected_container_id:
            raise DeploymentError("RouterOS canary target identity changed during recovery")
        runtime = runtime_reader(settings)
        observation = runtime[CANARY_CONTAINER]
        if observation.container_id != expected_container_id:
            raise DeploymentError("RouterOS canary runtime identity changed during recovery")
        _assert_view_match(canary, observation)
        if (
            _registry_relative_image(_image(canary)) == candidate_image
            and _identity_matches_runtime(observation, candidate_identity)
            and _status(canary) == "running"
            and observation.lifecycle == "running"
            and healthcheck_status_categories(canary) == ["good"]
            and observation.healthcheck_categories == ("good",)
        ):
            if ready_probe(
                settings.canary_ready_url,
                candidate_revision,
                min(30.0, float(settings.timeout_seconds)),
                settings.ready_ca_pem,
            ):
                return canary
        elif (
            _status(canary) in {"failed", "invalid", "error", "unhealthy"}
            or observation.lifecycle in {"failed", "invalid", "error", "unhealthy"}
            or any(
                category not in {"good", "unavailable"}
                for category in (*healthcheck_status_categories(canary), *observation.healthcheck_categories)
            )
        ):
            raise DeploymentError("RouterOS explicitly reported a failed candidate healthcheck")
        time.sleep(settings.poll_seconds)
    raise DeploymentError("RouterOS candidate did not pass lifecycle, healthcheck, and readiness")


def recover_canary_baseline(
    settings: CanaryRecoverySettings,
    *,
    client: RouterOSRest | None = None,
    runtime_reader: Callable[[CanaryRecoverySettings], dict[str, RuntimeObservation]] = _read_runtime_observations,
    identity_resolver: Callable[..., Mapping[str, Any] | None] = resolve_image_identity,
    ready_probe: Callable[[str, str, float, str | None], bool] = _ready_probe,
    backup_verifier: Callable[..., None] | None = None,
    check_only: bool = False,
) -> dict[str, object]:
    """Replace only an unhealthy or stopped canary with the verified production image.

    This path intentionally does not call the general deployer: that deployer's
    automatic rollback would restore the known-unhealthy prior canary image.
    """

    writes_may_have_started = False
    phase = "configuration"
    code = "configuration_invalid"
    production_unchanged_verified: bool | None = None
    try:
        settings.validate(check_only=check_only)
        phase = "prewrite"
        code = "isolation_unverified"
        _assert_isolation_verified()
        phase = "configuration"
        code = "configuration_invalid"
        candidate = _registry_relative_image(settings.candidate_image)
        candidate_parsed = settings.candidate_identity
        deploy_settings = DeploymentSettings(
            rest_url=settings.rest_url,
            username=settings.inventory_username if check_only else settings.deploy_username,
            password=settings.inventory_password if check_only else settings.deploy_password,
            container_name=CANARY_CONTAINER,
            release_image=candidate,
            timeout_seconds=settings.timeout_seconds,
            poll_seconds=settings.poll_seconds,
            ca_pem=settings.rest_ca_pem,
        )
        client = client or RouterOSRest(deploy_settings)

        phase = "baseline"
        code = "runtime_readback_failed"
        canary_before, production_before = _rest_pair(client)
        runtime_before = runtime_reader(settings)
        runtime_canary = runtime_before[CANARY_CONTAINER]
        runtime_production = runtime_before[PRODUCTION_CONTAINER]
        _assert_view_match(canary_before, runtime_canary)
        _assert_view_match(production_before, runtime_production)
        code = "canary_baseline_not_recoverable"
        _assert_canary_recoverable_baseline(canary_before, runtime_canary)
        canary_image = _registry_relative_image(_image(canary_before))
        try:
            parse_project_image(canary_image, require_digest=False, architecture="arm64")
        except ValueError as error:
            raise DeploymentError("current canary image is not an approved ARM64 project image") from error

        phase = "production"
        code = "production_unhealthy"
        _assert_healthy(production_before, runtime_production)
        code = "production_identity_unverified"
        production_parsed = parse_project_image(
            runtime_production.image,
            require_digest=False,
            architecture="arm64",
        )
        if production_parsed.revision != candidate_parsed.revision:
            raise DeploymentError("candidate revision differs from the fresh production baseline")
        code = "candidate_identity_unverified"
        candidate_identity = identity_resolver(settings.candidate_image, timeout=8.0)
        if (
            not isinstance(candidate_identity, Mapping)
            or candidate_identity.get("manifest_digest") != candidate_parsed.digest
        ):
            raise DeploymentError("immutable candidate digest does not resolve to its registry manifest")
        code = "production_identity_unverified"
        production_identity = identity_resolver(
            f"ghcr.io/{runtime_production.image}",
            timeout=8.0,
        )
        if (
            not isinstance(production_identity, Mapping)
            or production_identity.get("manifest_digest") != candidate_parsed.digest
            or candidate_identity.get("config_digest") != production_identity.get("config_digest")
            or candidate_identity.get("layer_digests") != production_identity.get("layer_digests")
            or not _identity_matches_runtime(runtime_production, production_identity)
        ):
            raise DeploymentError("production running image does not verify as the immutable recovery candidate")
        if not ready_probe(
            settings.production_ready_url,
            production_parsed.revision,
            min(30.0, float(settings.timeout_seconds)),
            settings.ready_ca_pem,
        ):
            phase = "production"
            code = "production_readiness_failed"
            raise DeploymentError("production readiness does not match the running source revision")
        production_unchanged_verified = True

        phase = "backup"
        code = "backup_verification_unavailable"
        _assert_trusted_backup_verified(client, prior_canary_image=canary_image)
        if backup_verifier is not None:
            backup_verifier(client, prior_canary_image=canary_image)

        phase = "prewrite"
        code = "prewrite_state_drift"
        canary_prewrite, production_prewrite = _rest_pair(client)
        runtime_prewrite = runtime_reader(settings)
        runtime_canary_prewrite = runtime_prewrite[CANARY_CONTAINER]
        runtime_production_prewrite = runtime_prewrite[PRODUCTION_CONTAINER]
        _assert_view_match(canary_prewrite, runtime_canary_prewrite)
        _assert_view_match(production_prewrite, runtime_production_prewrite)
        if (
            _registry_relative_image(_image(canary_prewrite)) != canary_image
            or runtime_canary_prewrite.container_id != runtime_canary.container_id
            or _registry_relative_image(_image(production_prewrite)) != runtime_production.image
            or runtime_production_prewrite.container_id != runtime_production.container_id
        ):
            raise DeploymentError("RouterOS state drifted before the first write")
        code = "canary_baseline_not_recoverable"
        _assert_canary_recoverable_baseline(canary_prewrite, runtime_canary_prewrite)
        _assert_healthy(production_prewrite, runtime_production_prewrite)
        production_prewrite_identity = identity_resolver(
            f"ghcr.io/{runtime_production_prewrite.image}",
            timeout=8.0,
        )
        if (
            not _identity_matches_runtime(runtime_production_prewrite, production_prewrite_identity)
            or production_prewrite_identity.get("manifest_digest") != candidate_parsed.digest
            or not ready_probe(
                settings.production_ready_url,
                production_parsed.revision,
                min(30.0, float(settings.timeout_seconds)),
                settings.ready_ca_pem,
            )
        ):
            raise DeploymentError("fresh production read-back no longer matches the recovery candidate")
        phase = "backup"
        code = "backup_verification_unavailable"
        _assert_trusted_backup_verified(client, prior_canary_image=canary_image)
        if backup_verifier is not None:
            backup_verifier(client, prior_canary_image=canary_image)
        if check_only:
            return {
                "preflight_passed": True,
                "writes_may_have_started": False,
                "would_recover_revision": candidate_parsed.revision,
                "would_recover_digest": candidate_parsed.digest,
                "new_backup_receipt_required_before_staging": True,
            }

        phase = "candidate"
        code = "canary_stop_failed"
        canary_id = str(canary_prewrite.get(".id", ""))
        if not canary_id or canary_id == str(production_prewrite.get(".id", "")):
            raise DeploymentError("RouterOS canary target identity is missing or ambiguous")
        writes_may_have_started = True
        production_unchanged_verified = None
        if _status(canary_prewrite) != "stopped":
            _assert_target_state(
                client,
                container_name=CANARY_CONTAINER,
                expected_container_id=canary_id,
                expected_image=canary_image,
                expected_status=_status(canary_prewrite),
                isolation_guard=_assert_isolation_verified,
            )
            client.command("stop", canary_id)
            _wait_stopped_after_command(client, canary_id, settings)

        code = "candidate_update_failed"
        _assert_target_state(
            client,
            container_name=CANARY_CONTAINER,
            expected_container_id=canary_id,
            expected_image=canary_image,
            expected_status="stopped",
            isolation_guard=_assert_isolation_verified,
            allow_confirmed_empty_stop=True,
        )
        client.patch_container(canary_id, {"remote-image": candidate})
        _assert_target_state(
            client,
            container_name=CANARY_CONTAINER,
            expected_container_id=canary_id,
            expected_image=candidate,
            expected_status="stopped",
            isolation_guard=_assert_isolation_verified,
            allow_confirmed_empty_stop=True,
        )
        client.command("update", canary_id)
        _wait_stopped_after_command(client, canary_id, settings)
        updated = client.container(canary_id)
        if _registry_relative_image(_image(updated)) != candidate:
            raise DeploymentError("RouterOS did not configure the exact immutable candidate")

        _assert_target_state(
            client,
            container_name=CANARY_CONTAINER,
            expected_container_id=canary_id,
            expected_image=candidate,
            expected_status="stopped",
            isolation_guard=_assert_isolation_verified,
            allow_confirmed_empty_stop=True,
        )
        client.command("start", canary_id)
        code = "candidate_healthcheck_failed"
        ready_record = _wait_candidate_healthy(
            client,
            settings,
            canary_id,
            runtime_reader,
            candidate,
            candidate_parsed.revision,
            candidate_identity,
            ready_probe,
        )
        if _registry_relative_image(_image(ready_record)) != candidate:
            code = "candidate_readback_failed"
            raise DeploymentError("RouterOS candidate reference changed after start")

        phase = "production"
        code = "production_changed"
        canary_after, production_after = _rest_pair(client)
        runtime_after = runtime_reader(settings)
        runtime_canary_after = runtime_after[CANARY_CONTAINER]
        runtime_production_after = runtime_after[PRODUCTION_CONTAINER]
        phase = "production"
        code = "production_changed"
        try:
            _assert_view_match(production_after, runtime_production_after)
        except Exception:
            production_unchanged_verified = False
            raise
        if (
            _registry_relative_image(_image(production_after)) != runtime_production.image
            or runtime_production_after.container_id != runtime_production.container_id
        ):
            production_unchanged_verified = False
            raise DeploymentError("RouterOS production image or container identity changed")
        try:
            _assert_healthy(production_after, runtime_production_after)
        except Exception:
            production_unchanged_verified = False
            raise
        after_identity = identity_resolver(
            f"ghcr.io/{runtime_production_after.image}",
            timeout=8.0,
        )
        if (
            _registry_relative_image(_image(canary_after)) != candidate
            or not _identity_matches_runtime(runtime_canary_after, candidate_identity)
            or not _identity_matches_runtime(runtime_production_after, after_identity)
            or after_identity.get("manifest_digest") != candidate_parsed.digest
        ):
            production_unchanged_verified = False
            raise DeploymentError("RouterOS production or canary state changed during recovery")
        if not ready_probe(
            settings.production_ready_url,
            production_parsed.revision,
            min(30.0, float(settings.timeout_seconds)),
            settings.ready_ca_pem,
        ):
            production_unchanged_verified = False
            raise DeploymentError("production readiness changed during recovery")
        production_unchanged_verified = True

        phase = "candidate"
        code = "candidate_readback_failed"
        _assert_view_match(canary_after, runtime_canary_after)
        if (
            _registry_relative_image(_image(canary_after)) != candidate
            or runtime_canary_after.container_id != runtime_canary_prewrite.container_id
            or not _identity_matches_runtime(runtime_canary_after, candidate_identity)
        ):
            raise DeploymentError("RouterOS canary runtime did not retain the exact candidate")
        code = "candidate_healthcheck_failed"
        _assert_healthy(canary_after, runtime_canary_after)
        code = "candidate_readiness_failed"
        if not ready_probe(
            settings.canary_ready_url,
            candidate_parsed.revision,
            min(30.0, float(settings.timeout_seconds)),
            settings.ready_ca_pem,
        ):
            raise DeploymentError("RouterOS canary readiness changed during recovery")
        return {
            "recovered": True,
            "writes_may_have_started": True,
            "canary_revision": candidate_parsed.revision,
            "canary_digest": candidate_parsed.digest,
            "canary_healthcheck_good": True,
            "canary_readiness_matches": True,
            "production_unchanged_verified": True,
            "new_backup_receipt_required_before_staging": True,
        }
    except CanaryRecoveryFailure:
        raise
    except Exception as error:
        if writes_may_have_started:
            raise _failure(
                "recovery_unverified",
                phase if phase in _FAILURE_PHASES else "recovery",
                code if code in _FAILURE_CODES else "unclassified_recovery_failure",
                writes_may_have_started=True,
                production_unchanged_verified=production_unchanged_verified,
                manual_recovery_required=True,
            ) from error
        raise _failure(
            "preflight_blocked",
            phase if phase in _FAILURE_PHASES else "configuration",
            code if code in _FAILURE_CODES else "unclassified_preflight_failure",
            writes_may_have_started=False,
            production_unchanged_verified=production_unchanged_verified,
            manual_recovery_required=False,
        ) from error


def _settings_from_environment(args: argparse.Namespace) -> CanaryRecoverySettings:
    inventory_username = os.environ.get("ROUTEROS_INVENTORY_USERNAME", "")
    if args.check_only:
        # Check-only never needs a deployment-capable account. Reuse the
        # existing read-only identity for its REST reads and Binary API reads.
        inventory_password = os.environ.get("ROUTEROS_INVENTORY_PASSWORD", "") or getpass.getpass(
            "Existing read-only RouterOS REST/Binary API password: "
        )
        deploy_username = inventory_username
        deploy_password = inventory_password
    else:
        deploy_username = os.environ.get("ROUTEROS_DEPLOY_USERNAME", "")
        deploy_password = os.environ.get("ROUTEROS_DEPLOY_PASSWORD", "") or getpass.getpass(
            "Existing authorized RouterOS deployment REST password: "
        )
        inventory_password = os.environ.get("ROUTEROS_INVENTORY_PASSWORD", "") or getpass.getpass(
            "Existing read-only RouterOS inventory API password: "
        )
    return CanaryRecoverySettings(
        rest_url=os.environ.get("ROUTEROS_REST_URL", ""),
        deploy_username=deploy_username,
        deploy_password=deploy_password,
        candidate_image=args.image or os.environ.get("RELEASE_IMAGE", ""),
        canary_ready_url=os.environ.get("ROUTEROS_CANARY_READY_URL", ""),
        production_ready_url=os.environ.get("ROUTEROS_PRODUCTION_READY_URL", ""),
        inventory_host=os.environ.get("ROUTEROS_INVENTORY_HOST", ""),
        inventory_username=inventory_username,
        inventory_password=inventory_password,
        rest_ca_pem=os.environ.get("ROUTEROS_REST_CA_PEM") or None,
        binary_ca_file=os.environ.get("ROUTEROS_INVENTORY_CA_FILE") or None,
        ready_ca_pem=os.environ.get("ROUTEROS_READY_CA_PEM") or None,
        binary_port=int(os.environ.get("ROUTEROS_INVENTORY_PORT", "8729")),
        timeout_seconds=args.timeout,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Recover only the fixed RouterOS canary from a verified healthy production image"
    )
    parser.add_argument("--image", help="full immutable ARM64 digest of the current healthy production image")
    parser.add_argument("--timeout", type=int, default=600, help="bounded recovery timeout in seconds")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check-only",
        action="store_true",
        help="verify current production identity, readiness, and canary backup without changing RouterOS",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="after preflight, replace only an unhealthy or stopped canary with the verified production image",
    )
    args = parser.parse_args(argv)
    try:
        settings = _settings_from_environment(args)
        result = recover_canary_baseline(settings, check_only=args.check_only)
    except CanaryRecoveryFailure as error:
        print(json.dumps(error.diagnostic.as_dict(), separators=(",", ":")), file=sys.stderr)
        return 2
    except Exception:
        diagnostic = RecoveryDiagnostic(
            result="preflight_blocked",
            phase="configuration",
            code="unclassified_preflight_failure",
            router_writes_may_have_started=False,
            production_unchanged_verified=None,
            manual_recovery_required=False,
        )
        print(json.dumps(diagnostic.as_dict(), separators=(",", ":")), file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
