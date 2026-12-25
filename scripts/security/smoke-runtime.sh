#!/usr/bin/env bash
# Fixtures only. Never pass an operator Redis URL, key, credential or volume.
set +x
set -euo pipefail
umask 077

if [[ $# != 1 || ! "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._:/@-]+$ ]]; then
  printf 'Usage: smoke-runtime.sh <local-candidate-image>\n' >&2
  exit 2
fi
for command in docker curl python3; do
  command -v "$command" >/dev/null || { printf 'Runtime smoke prerequisite unavailable.\n' >&2; exit 1; }
done

image="$1"
config="$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null)"
[[ "$config" =~ ^sha256:[0-9a-f]{64}$ ]] || { printf 'Candidate image identity unavailable.\n' >&2; exit 1; }
[[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$config")" == linux/arm64 ]]
[[ "$(docker image inspect --format '{{.Config.User}}' "$config")" == 10001:10001 ]]

run_id="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
owner_label='io.vpn-portal.runtime-smoke'
network="vpn-smoke-net-$run_id"
volume="vpn-smoke-data-$run_id"
app="vpn-smoke-app-$run_id"
redis="vpn-smoke-redis-$run_id"
bootstrap="vpn-smoke-init-$run_id"
temp_root="$(cd "${RUNNER_TEMP:-${TMPDIR:-/tmp}}" && pwd -P)"
work="$(mktemp -d "$temp_root/portal-runtime-smoke.XXXXXXXX")"
network_attempted=0
volume_attempted=0
bootstrap_attempted=0
redis_attempted=0
app_attempted=0
stage='fixture setup'
runtime_checks_passed=0

owned() {
  [[ "$(docker "$1" inspect --format "{{index .Labels \"$owner_label\"}}" "$2" 2>/dev/null)" == "$run_id" ]]
}
owned_container() {
  [[ "$(docker container inspect --format "{{index .Config.Labels \"$owner_label\"}}" "$1" 2>/dev/null)" == "$run_id" ]]
}
cleanup() {
  result=$?
  trap - EXIT INT TERM
  set +e
  for item in "$app:$app_attempted" "$bootstrap:$bootstrap_attempted" "$redis:$redis_attempted"; do
    name="${item%:*}"
    attempted="${item##*:}"
    if [[ "$attempted" == 1 ]] && owned_container "$name"; then
      docker container rm --force --volumes "$name" >/dev/null 2>&1 || result=1
    elif [[ "$attempted" == 1 ]] && docker container inspect "$name" >/dev/null 2>&1; then
      result=1
    fi
  done
  if [[ "$volume_attempted" == 1 ]] && owned volume "$volume"; then
    docker volume rm "$volume" >/dev/null 2>&1 || result=1
  elif [[ "$volume_attempted" == 1 ]] && docker volume inspect "$volume" >/dev/null 2>&1; then
    result=1
  fi
  if [[ "$network_attempted" == 1 ]] && owned network "$network"; then
    docker network rm "$network" >/dev/null 2>&1 || result=1
  elif [[ "$network_attempted" == 1 ]] && docker network inspect "$network" >/dev/null 2>&1; then
    result=1
  fi
  # Failed inspection must not be mistaken for absence if the daemon is down.
  docker info >/dev/null 2>&1 || result=1
  case "$work" in
    "$temp_root"/portal-runtime-smoke.*)
      rm -rf -- "$work" || result=1
      [[ ! -e "$work" ]] || result=1
      ;;
    *) result=1 ;;
  esac
  mkdir -p security-reports || result=1
  python3 - "$config" "$runtime_checks_passed" "$result" "$stage" <<'PY'
import json,sys
from pathlib import Path
checks=sys.argv[2]=="1"
cleanup_ok=sys.argv[3]=="0"
report={"schema":"portal-runtime-smoke/v1","image_config":sys.argv[1],
        "passed":checks and cleanup_ok,"runtime_checks_passed":checks,
        "cleanup_verified":cleanup_ok,"last_stage":sys.argv[4]}
if checks:
    report.update(actual_entrypoint_health=True,uid=10001,legacy_sqlite_mode="0600",
                  code_static_nonwritable=True,same_uid_proc_environ_denied=True,
                  dpkg_source_components_absent=True,
                  fixture_sqlite_redis_healthy=True,routeros_unconfigured=True,
                  verbose_request_and_fixture_credential_markers_absent=True)
Path("security-reports/runtime-smoke.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
PY
  if [[ $? != 0 ]]; then result=1; fi
  if [[ "$result" != 0 ]]; then
    printf 'Runtime smoke failed during %s; raw logs and fixture values suppressed.\n' "$stage" >&2
  else
    printf 'PASS exact-image startup, private SQLite, immutable application files, process isolation, bounded verbose logs and scoped cleanup\n'
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Refuse collisions before requesting any resource. Cleanup also checks the
# unique ownership label, including ambiguous failed-create outcomes.
for name in "$app" "$redis" "$bootstrap"; do
  if docker container inspect "$name" >/dev/null 2>&1; then exit 1; fi
done
if docker network inspect "$network" >/dev/null 2>&1 || docker volume inspect "$volume" >/dev/null 2>&1; then exit 1; fi

redis_reference="$(python3 scripts/security/redis-reference.py)"
[[ "$redis_reference" =~ ^(docker\.io/library/redis|ghcr\.io/aivanov2-godaddy/mikrotik-openvpn-redis)@sha256:[0-9a-f]{64}$ ]]
docker pull --platform linux/arm64 "$redis_reference" >/dev/null 2>&1
redis_config="$(docker image inspect --format '{{.Id}}' "$redis_reference")"
[[ "$redis_config" =~ ^sha256:[0-9a-f]{64}$ ]]

network_attempted=1
docker network create --internal --label "$owner_label=$run_id" "$network" >/dev/null 2>&1
owned network "$network"
volume_attempted=1
docker volume create --label "$owner_label=$run_id" "$volume" >/dev/null 2>&1
owned volume "$volume"

# Pre-existing legacy mode is deliberately insecure. The actual portal startup
# must fix it before migrations or owner/client credentials can be stored.
bootstrap_attempted=1
docker run --rm --pull=never --name "$bootstrap" --label "$owner_label=$run_id" \
  --network none --user 10001:10001 --entrypoint /bin/sh \
  --mount "type=volume,source=$volume,target=/data" "$config" \
  -c ': > /data/portal.sqlite; chmod 0644 /data/portal.sqlite; test "$(stat -c %a /data/portal.sqlite)" = 644' >/dev/null 2>&1

redis_password="SmokeRedis-$run_id"
redis_attempted=1
docker run --detach --pull=never --name "$redis" --label "$owner_label=$run_id" \
  --network "$network" --network-alias smoke-redis --tmpfs /data:rw,nosuid,nodev,size=16m \
  "$redis_config" redis-server --save '' --appendonly no --requirepass "$redis_password" >/dev/null 2>&1
owned_container "$redis"
for attempt in $(seq 1 30); do
  if docker exec --env "REDISCLI_AUTH=$redis_password" "$redis" redis-cli ping >"$work/redis-health" 2>/dev/null \
    && grep -qx PONG "$work/redis-health"; then break; fi
  [[ "$attempt" != 30 ]] || exit 1
  sleep 1
done

stage='actual entrypoint startup'
setup_token="SmokeSetup-$run_id-$run_id"
app_attempted=1
docker run --detach --pull=never --name "$app" --label "$owner_label=$run_id" \
  --network "$network" \
  --mount "type=volume,source=$volume,target=/data" \
  --env LISTEN_ADDR=0.0.0.0:8080 --env DATABASE_URL=sqlite:///data/portal.sqlite?mode=rwc \
  --env "REDIS_URL=redis://:$redis_password@smoke-redis:6379/0" \
  --env OWNER_EMAIL=owner@example.invalid --env "OWNER_SETUP_TOKEN=$setup_token" \
  --env OPENVPN_PUBLIC_HOST=vpn.example.invalid --env LD_BIND_NOW=1 --env RUST_LOG=trace "$config" >/dev/null 2>&1
owned_container "$app"
[[ "$(docker container inspect --format '{{.Image}}' "$app")" == "$config" ]]
# The Linux runner can reach its internal bridge directly. Docker does not
# reliably publish ports for containers attached only to an internal network.
# Keep the fixture isolated and publish no host ports at all.
app_ip="$(docker container inspect --format "{{(index .NetworkSettings.Networks \"$network\").IPAddress}}" "$app")"
python3 - "$app_ip" <<'PY'
import ipaddress,sys
assert ipaddress.IPv4Address(sys.argv[1]).is_private
PY
base="http://$app_ip:8080"
for attempt in $(seq 1 60); do
  if curl --noproxy '*' --fail --silent --show-error --max-time 2 "$base/healthz" >"$work/health" 2>/dev/null; then break; fi
  [[ "$attempt" != 60 ]] || exit 1
  [[ "$(docker container inspect --format '{{.State.Running}}' "$app")" == true ]] || exit 1
  sleep 1
done
python3 - "$work/health" <<'PY'
import json,sys
assert json.load(open(sys.argv[1])) == {"status":"ok"}
PY

stage='process and file protections'
docker exec --user 10001:10001 "$app" /bin/sh -eu -c '
  test "$(id -u)" = 10001
  test "$(cat /proc/1/comm)" = vpn-portal
  grep -q "^Uid:[[:space:]]*10001[[:space:]]" /proc/1/status
  test "$(stat -c %a /data/portal.sqlite)" = 600
  test "$(stat -c %u /data/portal.sqlite)" = 10001
  for path in /data/portal.sqlite-wal /data/portal.sqlite-shm; do
    test ! -e "$path" || test "$(stat -c %a "$path")" = 600
  done
  for path in /app /app/static /app/static/index.html /app/static/app.js /app/static/styles.css /app/static/openvpn-logo.svg /usr/local/bin/vpn-portal /usr/local/bin/docker-entrypoint.sh; do
    test ! -w "$path"
  done
  test -z "$(command -v dpkg-source)"
  for path in /usr/bin/dpkg-source /usr/share/perl5/Dpkg; do
    test ! -e "$path"
    test ! -L "$path"
  done
  test -r /proc/1/status
  if cat /proc/1/environ >/dev/null 2>&1; then exit 1; fi
' >/dev/null 2>&1

# RouterOS is intentionally unconfigured: require actual SQLite/Redis health,
# and the expected degraded RouterOS status rather than inventing readiness.
status="$(curl --noproxy '*' --silent --show-error --max-time 10 --output "$work/readiness" --write-out '%{http_code}' "$base/readyz" 2>/dev/null)"
[[ "$status" == 503 ]]
python3 - "$work/readiness" <<'PY'
import json,sys
body=json.load(open(sys.argv[1]))
assert body["status"]=="degraded"
assert body["database"]=="ok" and body["sessions"]=="ok"
assert body["routeros_configured"] is False and body["routeros_connected"] is False
PY

stage='verbose log redaction'
marker="RequestPrivate-$run_id"
curl --noproxy '*' --silent --show-error --max-time 10 --output /dev/null \
  --header "Authorization: Bearer $marker" --header "Cookie: marker=$marker" \
  "$base/healthz?password=$marker" 2>/dev/null
curl --noproxy '*' --silent --show-error --max-time 10 --output /dev/null "$base/$marker?token=$marker" 2>/dev/null
curl --noproxy '*' --silent --show-error --max-time 10 --output /dev/null --request POST \
  --header 'Content-Type: application/json' --data "{\"identity\":\"$marker\",\"password\":\"$marker\"}" \
  "$base/api/session?token=$marker" 2>/dev/null
docker logs "$app" >"$work/app-logs" 2>&1
if grep -Fq "$marker" "$work/app-logs" || grep -Fq "$redis_password" "$work/app-logs" || grep -Fq "$setup_token" "$work/app-logs"; then exit 1; fi
grep -q 'VPN portal HTTP listener starting' "$work/app-logs"
grep -q 'request' "$work/app-logs"

runtime_checks_passed=1
stage='owned resource cleanup'
