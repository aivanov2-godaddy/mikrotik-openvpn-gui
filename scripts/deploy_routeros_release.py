"""Safely roll a published immutable GHCR image on a RouterOS container.

An operator runs this local client after selecting a validated release image.
It uses the RouterOS REST API only; no source files or credentials are uploaded
to the router. The existing container is updated in place so its network,
mounts, environment, and persistent data remain unchanged. If the new image
cannot start, the previous image is restored automatically.
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

if __package__ in {None, ""}:
    from routeros_container_state import (
        STATUS_FAILURES as _STATUS_FAILURES,
        container_proplist_for_version,
        healthcheck_status_categories,
        has_container_lifecycle_signal as _has_lifecycle_signal,
        normalize_container_status as _status,
    )
    from release_images import parse_project_image, pin_project_image, registry_relative_image
    from collect_release_acceptance import _registry_digest
else:
    from .routeros_container_state import (
        STATUS_FAILURES as _STATUS_FAILURES,
        container_proplist_for_version,
        healthcheck_status_categories,
        has_container_lifecycle_signal as _has_lifecycle_signal,
        normalize_container_status as _status,
    )
    from .release_images import parse_project_image, pin_project_image, registry_relative_image
    from .collect_release_acceptance import _registry_digest


_EMPTY_STOP_CONFIRMATIONS = 2
MAX_REST_RESPONSE_BYTES = 1_048_576
CANARY_CONTAINER_NAME = "vpn-dashboard-canary"
PRODUCTION_CONTAINER_NAME = "vpn-dashboard-production"
MANAGED_CONTAINER_NAMES = frozenset({CANARY_CONTAINER_NAME, PRODUCTION_CONTAINER_NAME})


class DeploymentError(RuntimeError):
    """Raised when a guarded RouterOS deployment gate fails."""


class PrewriteGuardError(DeploymentError):
    """Raised when trusted evidence fails immediately before a managed write."""


def _assert_isolation_verified() -> None:
    """Block managed deployment until isolation dependencies are verified (issue #1019)."""
    raise DeploymentError("isolation_unverified: container isolation evidence is not established")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Do not forward RouterOS Basic credentials to a redirect target."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


@dataclass(frozen=True, slots=True)
class DeploymentSettings:
    rest_url: str
    username: str
    password: str = field(repr=False)
    container_name: str
    release_image: str
    timeout_seconds: int = 600
    poll_seconds: float = 2.0
    ca_pem: str | None = None

    @property
    def revision(self) -> str:
        try:
            return parse_project_image(self.release_image, require_digest=True).revision
        except ValueError as error:
            raise DeploymentError("release image must be this project's immutable SHA-256-pinned reference") from error

    def validate(self) -> None:
        parsed = urllib.parse.urlsplit(self.rest_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise DeploymentError("RouterOS REST URL must be credential-free HTTPS")
        if parsed.query or parsed.fragment or not parsed.path.rstrip("/").endswith("/rest"):
            raise DeploymentError("RouterOS REST URL must end in /rest without query or fragment")
        if not self.username or not self.password:
            raise DeploymentError("RouterOS deploy credentials are required")
        if not self.container_name or any(ch in self.container_name for ch in '"\\\r\n'):
            raise DeploymentError("container name must be a single safe RouterOS identifier")
        if self.timeout_seconds < 30 or self.timeout_seconds > 1800:
            raise DeploymentError("timeout must be between 30 and 1800 seconds")
        self.revision  # validate image


class RouterOSRest:
    """Small, redacting REST client for the RouterOS container menu."""

    def __init__(self, settings: DeploymentSettings) -> None:
        self.base_url = settings.rest_url.rstrip("/")
        self.auth = (settings.username, settings.password)
        self.timeout = 20
        self._container_proplist: str | None = None
        if settings.ca_pem:
            self.ssl_context = ssl.create_default_context(cadata=settings.ca_pem)
        else:
            self.ssl_context = ssl.create_default_context()
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=self.ssl_context),
        )

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        query: dict[str, str] | None = None,
    ) -> Any:
        safe_path = "/" + path.lstrip("/")
        url = self.base_url + safe_path
        if query:
            if method != "GET":
                raise DeploymentError("RouterOS query parameters are limited to read-only requests")
            url += "?" + urllib.parse.urlencode(query, safe=".,")
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            headers={
                "Authorization": "Basic "
                + base64.b64encode(f"{self.auth[0]}:{self.auth[1]}".encode()).decode(),
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "mikrotik-openvpn-gui-deployer/1",
            },
            method=method,
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw_payload = response.read(MAX_REST_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            raise DeploymentError(f"RouterOS REST {method} {safe_path} failed ({status})") from None
        except (urllib.error.URLError, TimeoutError) as error:
            raise DeploymentError(f"RouterOS REST {method} {safe_path} was unreachable") from error
        if len(raw_payload) > MAX_REST_RESPONSE_BYTES:
            raise DeploymentError(f"RouterOS REST {method} {safe_path} exceeded the response limit")
        try:
            payload = raw_payload.decode("utf-8")
        except UnicodeDecodeError as error:
            raise DeploymentError(f"RouterOS REST {method} {safe_path} returned invalid text") from error
        if not payload:
            return []
        try:
            return json.loads(payload)
        except json.JSONDecodeError as error:
            raise DeploymentError(f"RouterOS REST {method} {safe_path} returned invalid JSON") from error

    def _container_fields(self) -> tuple[str, ...]:
        if self._container_proplist is None:
            result = self.request(
                "GET", "/system/resource", query={".proplist": "version"}
            )
            if isinstance(result, dict):
                records = [result]
            elif isinstance(result, list) and len(result) == 1 and isinstance(result[0], dict):
                records = result
            else:
                raise DeploymentError("RouterOS returned an unexpected version record")
            version = records[0].get("version")
            if not isinstance(version, str):
                raise DeploymentError("RouterOS version is missing or malformed")
            try:
                lifecycle_fields = container_proplist_for_version(version)
            except ValueError as error:
                raise DeploymentError("RouterOS container state format is unsupported") from error
            self._container_proplist = ".id," + lifecycle_fields
        return tuple(self._container_proplist.split(","))

    def _container_query(self) -> dict[str, str]:
        return {".proplist": ",".join(self._container_fields())}

    def _project_container(self, record: dict[str, Any]) -> dict[str, Any]:
        projected = {
            key: value
            for key, value in record.items()
            if key in self._container_fields()
            and key not in {"healthcheck-status", "download/extract failed"}
        }
        raw_pull_failure = record.get("download/extract failed")
        if "download/extract failed" in self._container_fields() and raw_pull_failure is not None:
            normalized_pull_failure = str(raw_pull_failure).casefold()
            if normalized_pull_failure in {"true", "yes", "1"}:
                projected["download/extract failed"] = "true"
            elif normalized_pull_failure in {"false", "no", "0"}:
                projected["download/extract failed"] = "false"
            else:
                # An unrecognized value is a failure signal; never allow a
                # malformed pull result to become a stopped/success state.
                projected["download/extract failed"] = "true"
        raw_healthcheck_status = record.get("healthcheck-status")
        if "healthcheck-status" in self._container_fields() and raw_healthcheck_status is not None:
            if isinstance(raw_healthcheck_status, str):
                categories = healthcheck_status_categories(
                    {"healthcheck-status": raw_healthcheck_status}
                )
                if categories == ["good"]:
                    projected["healthcheck-status"] = "good"
                elif categories != ["unavailable"]:
                    projected["healthcheck-status"] = "failed"
            else:
                projected["healthcheck-status"] = "failed"
        return projected

    def containers(self) -> list[dict[str, Any]]:
        result = self.request("GET", "/container", query=self._container_query())
        if isinstance(result, dict):
            return [self._project_container(result)]
        if not isinstance(result, list):
            raise DeploymentError("RouterOS returned an unexpected container list")
        if any(not isinstance(item, dict) for item in result):
            raise DeploymentError("RouterOS returned an unexpected container list")
        return [self._project_container(item) for item in result]

    def container(self, container_id: str) -> dict[str, Any]:
        encoded = urllib.parse.quote(container_id, safe="*")
        result = self.request(
            "GET", f"/container/{encoded}", query=self._container_query()
        )
        if isinstance(result, list):
            if len(result) != 1 or not isinstance(result[0], dict):
                raise DeploymentError("RouterOS returned an unexpected container record")
            return self._project_container(result[0])
        if isinstance(result, dict):
            return self._project_container(result)
        raise DeploymentError("RouterOS returned an unexpected container record")

    def patch_container(self, container_id: str, values: dict[str, Any]) -> None:
        encoded = urllib.parse.quote(container_id, safe="*")
        self.request("PATCH", f"/container/{encoded}", values)

    def command(self, command: str, container_id: str) -> None:
        # RouterOS command endpoints normally select records with the
        # `numbers` argument, which is the REST equivalent of the CLI
        # positional id.  The container `update` command is an exception on
        # RouterOS 7.24: it rejects `numbers` and accepts the singular
        # `number` (or `.id`) selector instead.  Keep the selector scoped to
        # that command so start/stop retain their known-compatible shape.
        selector = {"number": container_id} if command == "update" else {"numbers": container_id}
        self.request("POST", f"/container/{command}", selector)


def _find_target(client: RouterOSRest, name: str) -> dict[str, Any]:
    matches = [item for item in client.containers() if str(item.get("name", "")) == name]
    if len(matches) != 1:
        raise DeploymentError(f"expected exactly one RouterOS container named {name!r}")
    container_id = matches[0].get(".id")
    if not isinstance(container_id, str) or not container_id.strip():
        raise DeploymentError("RouterOS container record did not include an id")
    record = client.container(container_id)
    if not isinstance(record.get(".id"), str) or record[".id"] != container_id:
        raise DeploymentError("RouterOS container read-back identity did not match")
    if record.get("name") != name:
        raise DeploymentError("RouterOS container read-back name did not match")
    return record


def _assert_target_state(
    client: RouterOSRest,
    *,
    container_name: str,
    expected_container_id: str,
    expected_image: str,
    expected_status: str,
    isolation_guard: Callable[[], None] | None = None,
    prewrite_guard: Callable[[], None] | None = None,
    allow_confirmed_empty_stop: bool = False,
) -> dict[str, Any]:
    """Re-read a fixed target before each container mutation.

    RouterOS does not provide an atomic compare-and-write selector. Verify
    potentially slow prewrite evidence first, then recheck isolation, target
    identity, image, and lifecycle immediately before the command. The
    residual read/write race remains explicit.
    """

    if container_name not in MANAGED_CONTAINER_NAMES:
        raise DeploymentError("target is not a fixed managed RouterOS container")
    if not expected_container_id or not expected_container_id.strip():
        raise DeploymentError("managed RouterOS container identity is required")
    if isolation_guard is None:
        raise DeploymentError("managed RouterOS mutation requires an isolation guard")
    if prewrite_guard is not None:
        try:
            prewrite_guard()
        except Exception as error:
            raise PrewriteGuardError("trusted prewrite evidence could not be verified") from error
    isolation_guard()
    record = _find_target(client, container_name)
    if record.get(".id") != expected_container_id:
        raise DeploymentError("RouterOS container target changed before mutation")
    if _registry_relative_image(_image(record)) != _registry_relative_image(expected_image):
        raise DeploymentError("RouterOS container image changed before mutation")
    observed_status = _status(record)
    if observed_status != expected_status and not (
        expected_status == "stopped"
        and allow_confirmed_empty_stop
        and observed_status == ""
        and not _has_lifecycle_signal(record)
    ):
        raise DeploymentError("RouterOS container lifecycle changed before mutation")
    return record


def _wait_for(
    client: RouterOSRest,
    container_id: str,
    desired: str,
    settings: DeploymentSettings,
    *,
    allow_empty_stopped: bool = False,
) -> dict[str, Any]:
    deadline = time.monotonic() + settings.timeout_seconds
    last = "unknown"
    empty_stop_observations = 0
    while time.monotonic() < deadline:
        record = client.container(container_id)
        last = _status(record)
        if last in _STATUS_FAILURES:
            # A failed download marker can remain after a stop and while the
            # lifecycle/probe fields are temporarily omitted.  The explicit
            # stop command plus the bounded empty-record confirmation below
            # is the only case where that stale marker is ignored.
            if not (
                desired == "stopped"
                and allow_empty_stopped
                and last == "failed"
                and not _has_lifecycle_signal(record)
            ):
                raise DeploymentError(f"RouterOS container entered failure state {last!r}")
            last = ""
        if last == desired:
            return record
        # RouterOS 7.24 briefly returns a record with no lifecycle or probe
        # fields while a stop is completing.  Once the explicit stop command
        # has been issued, two consecutive empty observations are sufficient
        # confirmation to continue; an empty response is never accepted for
        # the running/healthy gate.
        if (
            desired == "stopped"
            and allow_empty_stopped
            and last == ""
            and not _has_lifecycle_signal(record)
        ):
            empty_stop_observations += 1
            if empty_stop_observations >= _EMPTY_STOP_CONFIRMATIONS:
                return record
        else:
            empty_stop_observations = 0
        time.sleep(settings.poll_seconds)
    raise DeploymentError(f"timed out waiting for RouterOS container status {desired!r} (last {last!r})")


def _image(record: dict[str, Any]) -> str:
    return str(record.get("remote-image") or record.get("tag") or "")


def _registry_relative_image(image: str) -> str:
    """Return the image form expected by RouterOS container registry config."""

    try:
        return registry_relative_image(image)
    except ValueError as error:
        raise DeploymentError("image must be this project's architecture-specific immutable reference") from error


def current_image(settings: DeploymentSettings, client: RouterOSRest | None = None) -> str:
    """Read and validate the installed immutable image without mutating RouterOS."""

    settings.validate()
    client = client or RouterOSRest(settings)
    image = _registry_relative_image(_image(_find_target(client, settings.container_name)))
    try:
        parse_project_image(image, require_digest=False)
    except ValueError:
        raise DeploymentError("target container does not use a supported immutable GHCR image")
    return image


def _deploy(
    settings: DeploymentSettings,
    client: RouterOSRest | None = None,
    *,
    rollback_image: str | None = None,
    digest_resolver: Callable[..., str | None] | None = None,
    expected_container_id: str | None = None,
    auto_rollback: bool = True,
    managed_controller: bool = False,
    isolation_guard: Callable[[], None] | None = None,
    prewrite_guard: Callable[[], None] | None = None,
) -> str:
    settings.validate()
    managed = settings.container_name in MANAGED_CONTAINER_NAMES
    if managed and not managed_controller:
        raise DeploymentError(
            "managed canary and production containers require the guarded stage/recovery or promotion controller"
        )
    if managed_controller and not managed:
        raise DeploymentError("managed controller cannot deploy to an unrecognized RouterOS container")
    if managed_controller and (expected_container_id is None or isolation_guard is None):
        raise DeploymentError("managed deployment requires a checked target identity and isolation guard")
    if (
        managed_controller
        and settings.container_name == CANARY_CONTAINER_NAME
        and prewrite_guard is None
    ):
        raise DeploymentError("canary staging requires a trusted-backup prewrite guard")
    client = client or RouterOSRest(settings)
    target = _find_target(client, settings.container_name)
    container_id = str(target[".id"])
    if expected_container_id is not None and container_id != expected_container_id:
        raise DeploymentError("RouterOS container target changed before deployment")
    # RouterOS resolves `remote-image` relative to `/container/config
    # registry-url`.  Normalize legacy fully qualified references before
    # comparing, patching, or rolling back so a previous deployment cannot
    # reintroduce the GHCR auth failure seen with `ghcr.io/...` on RouterOS
    # 7.24.
    previous_image = _registry_relative_image(_image(target))
    if not previous_image:
        raise DeploymentError("target container has no remote image/tag; refusing update")
    try:
        previous_identity = parse_project_image(previous_image, require_digest=False)
    except ValueError as error:
        raise DeploymentError("target container image is not an approved project image") from error
    if previous_identity.digest:
        installed_rollback_image = previous_image
    else:
        resolver = digest_resolver or _registry_digest
        resolved = resolver(previous_image, timeout=min(30.0, float(settings.timeout_seconds)))
        if not resolved:
            raise DeploymentError("could not resolve the existing image to an exact rollback digest")
        try:
            installed_rollback_image = pin_project_image(previous_image, resolved)
        except ValueError as error:
            raise DeploymentError("existing image rollback digest could not be validated") from error
    if rollback_image is None:
        rollback_image = installed_rollback_image
    else:
        try:
            rollback_image = _registry_relative_image(rollback_image)
            rollback_identity = parse_project_image(rollback_image, require_digest=True)
            installed_identity = parse_project_image(installed_rollback_image, require_digest=True)
        except ValueError as error:
            raise DeploymentError("rollback image must be an immutable project digest reference") from error
        if (
            rollback_identity.revision != previous_identity.revision
            or rollback_identity.architecture != previous_identity.architecture
            or rollback_identity.digest != installed_identity.digest
        ):
            raise DeploymentError("rollback reference does not match the exact currently installed image")
    current_status = _status(target)
    release_image = _registry_relative_image(settings.release_image)
    changed = previous_image != release_image
    print(f"Deploying revision {settings.revision} to container {settings.container_name!r}")
    if not changed and current_status == "running":
        print("Container already runs the requested immutable image")
        return settings.revision

    prewrite_verified = False

    def verify_prewrite_evidence_once() -> None:
        nonlocal prewrite_verified
        if prewrite_verified or prewrite_guard is None:
            return
        prewrite_guard()
        prewrite_verified = True

    def assert_before_mutation(image: str, status: str, *, allow_confirmed_empty_stop: bool = False) -> None:
        if managed_controller:
            _assert_target_state(
                client,
                container_name=settings.container_name,
                expected_container_id=container_id,
                expected_image=image,
                expected_status=status,
                isolation_guard=isolation_guard,
                prewrite_guard=verify_prewrite_evidence_once if prewrite_guard is not None else None,
                allow_confirmed_empty_stop=allow_confirmed_empty_stop,
            )
            return
        record = _find_target(client, settings.container_name)
        if record.get(".id") != container_id:
            raise DeploymentError("RouterOS container target changed before mutation")
        if _registry_relative_image(_image(record)) != _registry_relative_image(image):
            raise DeploymentError("RouterOS container image changed before mutation")
        observed_status = _status(record)
        if observed_status != status and not (
            status == "stopped"
            and allow_confirmed_empty_stop
            and observed_status == ""
            and not _has_lifecycle_signal(record)
        ):
            raise DeploymentError("RouterOS container lifecycle changed before mutation")

    try:
        if current_status != "stopped":
            assert_before_mutation(previous_image, current_status)
            client.command("stop", container_id)
            _wait_for(client, container_id, "stopped", settings, allow_empty_stopped=True)
        if changed:
            assert_before_mutation(previous_image, "stopped", allow_confirmed_empty_stop=True)
            client.patch_container(container_id, {"remote-image": release_image})
            assert_before_mutation(release_image, "stopped", allow_confirmed_empty_stop=True)
            client.command("update", container_id)
            updated = _wait_for(client, container_id, "stopped", settings)
            observed = _registry_relative_image(_image(updated))
            if observed and observed != release_image:
                raise DeploymentError("RouterOS reported a different image after update")
        assert_before_mutation(release_image, "stopped", allow_confirmed_empty_stop=True)
        client.command("start", container_id)
        started = _wait_for(client, container_id, "running", settings)
        observed = _registry_relative_image(_image(started))
        if observed and observed != release_image:
            raise DeploymentError("RouterOS started a different image than requested")
    except Exception as error:
        if changed and auto_rollback:
            print("Release failed; attempting automatic rollback to the previous immutable image", file=sys.stderr)
            try:
                record = client.container(container_id)
                if _status(record) != "stopped":
                    assert_before_mutation(_registry_relative_image(_image(record)), _status(record))
                    client.command("stop", container_id)
                    _wait_for(client, container_id, "stopped", settings, allow_empty_stopped=True)
                assert_before_mutation(
                    _registry_relative_image(_image(client.container(container_id))),
                    "stopped",
                    allow_confirmed_empty_stop=True,
                )
                client.patch_container(container_id, {"remote-image": rollback_image})
                assert_before_mutation(rollback_image, "stopped", allow_confirmed_empty_stop=True)
                client.command("update", container_id)
                _wait_for(client, container_id, "stopped", settings)
                assert_before_mutation(rollback_image, "stopped", allow_confirmed_empty_stop=True)
                client.command("start", container_id)
                _wait_for(client, container_id, "running", settings)
                print("Automatic rollback completed", file=sys.stderr)
            except Exception as rollback_error:
                raise DeploymentError(
                    f"release failed and rollback also failed: {rollback_error}"
                ) from error
        if isinstance(error, DeploymentError):
            raise
        raise DeploymentError("release failed") from error
    print("Deployment completed and the container is running")
    return settings.revision


def deploy(
    settings: DeploymentSettings,
    client: RouterOSRest | None = None,
    *,
    rollback_image: str | None = None,
    digest_resolver: Callable[..., str | None] | None = None,
    expected_container_id: str | None = None,
    auto_rollback: bool = True,
) -> str:
    """Deploy a non-managed container; fixed targets require their controllers."""

    if settings.container_name in MANAGED_CONTAINER_NAMES:
        raise DeploymentError(
            "managed canary and production containers require the guarded stage/recovery or promotion controller"
        )
    return _deploy(
        settings,
        client,
        rollback_image=rollback_image,
        digest_resolver=digest_resolver,
        expected_container_id=expected_container_id,
        auto_rollback=auto_rollback,
    )


def _settings_from_environment(arguments: argparse.Namespace) -> DeploymentSettings:
    values = {
        "rest_url": os.environ.get("ROUTEROS_REST_URL", ""),
        "username": os.environ.get("ROUTEROS_DEPLOY_USERNAME", ""),
        "password": os.environ.get("ROUTEROS_DEPLOY_PASSWORD", ""),
        "container_name": arguments.container_name or os.environ.get("ROUTEROS_CONTAINER_NAME", ""),
        "release_image": arguments.image or os.environ.get("RELEASE_IMAGE", ""),
        "ca_pem": os.environ.get("ROUTEROS_REST_CA_PEM") or None,
    }
    if not all(values[key] for key in ("rest_url", "username", "password", "container_name", "release_image")):
        raise DeploymentError(
            "ROUTEROS_REST_URL, ROUTEROS_DEPLOY_USERNAME, ROUTEROS_DEPLOY_PASSWORD, "
            "ROUTEROS_CONTAINER_NAME, and RELEASE_IMAGE are required"
        )
    return DeploymentSettings(**values, timeout_seconds=arguments.timeout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deploy one immutable GHCR image to a RouterOS container")
    parser.add_argument("--image", help="full immutable GHCR image; defaults to RELEASE_IMAGE")
    parser.add_argument("--container-name", help="exact RouterOS container name")
    parser.add_argument("--current-image", action="store_true", help="print the installed immutable image without changing RouterOS")
    parser.add_argument("--timeout", type=int, default=600, help="per-operation timeout in seconds")
    arguments = parser.parse_args(argv)
    try:
        settings = _settings_from_environment(arguments)
        if arguments.current_image:
            print(current_image(settings))
        else:
            if settings.container_name in {"vpn-dashboard-canary", "vpn-dashboard-production"}:
                raise DeploymentError(
                    "managed canary and production containers require the guarded "
                    "stage/recovery or promotion controller"
                )
            deploy(settings)
    except DeploymentError as error:
        print(f"deployment blocked: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
