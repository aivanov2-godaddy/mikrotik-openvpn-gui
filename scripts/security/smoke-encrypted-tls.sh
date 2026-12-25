#!/usr/bin/env bash
# Disposable CI fixtures only: never pass operator credentials or data.
set -euo pipefail
set +x
image="${1:?Pass a local candidate image}"
[[ "$image" =~ ^[A-Za-z0-9][A-Za-z0-9._:/@-]+$ ]]
id="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
network="vpn-tls-net-$id"; redis="vpn-tls-redis-$id"; app="vpn-tls-app-$id"; volume="vpn-tls-data-$id"
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/portal-tls-smoke.XXXXXXXX")"
cleanup() {
  result=$?
  trap - EXIT
  set +e
  for name in "$app" "$redis"; do
    if [[ "$(docker container inspect --format '{{index .Config.Labels "io.vpn-portal.tls-smoke"}}' "$name" 2>/dev/null)" == "$id" ]]; then docker rm -f "$name" >/dev/null || result=1
    elif docker container inspect "$name" >/dev/null 2>&1; then result=1; fi
  done
  if [[ "$(docker volume inspect --format '{{index .Labels "io.vpn-portal.tls-smoke"}}' "$volume" 2>/dev/null)" == "$id" ]]; then docker volume rm "$volume" >/dev/null || result=1
  elif docker volume inspect "$volume" >/dev/null 2>&1; then result=1; fi
  if [[ "$(docker network inspect --format '{{index .Labels "io.vpn-portal.tls-smoke"}}' "$network" 2>/dev/null)" == "$id" ]]; then docker network rm "$network" >/dev/null || result=1
  elif docker network inspect "$network" >/dev/null 2>&1; then result=1; fi
  docker info >/dev/null 2>&1 || result=1
  case "$work" in "${RUNNER_TEMP:-/tmp}"/portal-tls-smoke.*) rm -rf -- "$work" || result=1;; *) result=1;; esac
  exit "$result"
}
trap cleanup EXIT
chmod 755 "$work"
printf '%s\n' 'disposable-tls-fixture-password' > "$work/password"
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -subj '/CN=portal.test' -addext 'subjectAltName=DNS:portal.test' \
  -keyout "$work/key.pem" -out "$work/cert.pem" -passout file:"$work/password" >/dev/null 2>&1
chmod 644 "$work/password" "$work/key.pem" "$work/cert.pem"
docker network create --internal --label "io.vpn-portal.tls-smoke=$id" "$network" >/dev/null
docker volume create --label "io.vpn-portal.tls-smoke=$id" "$volume" >/dev/null
redis_image="$(python3 scripts/security/redis-reference.py)"
docker run -d --name "$redis" --label "io.vpn-portal.tls-smoke=$id" --network "$network" --network-alias tls-redis \
  "$redis_image" redis-server --save '' --appendonly no --requirepass disposable-redis-password >/dev/null
for n in {1..30}; do
  if [ "$(docker exec -e REDISCLI_AUTH=disposable-redis-password "$redis" redis-cli ping 2>/dev/null || true)" = PONG ]; then break; fi
  sleep 1
done
test "$(docker exec -e REDISCLI_AUTH=disposable-redis-password "$redis" redis-cli ping)" = PONG
docker run -d --name "$app" --label "io.vpn-portal.tls-smoke=$id" --network "$network" \
  --mount "type=volume,source=$volume,target=/data" --mount "type=bind,source=$work,target=/fixture,readonly" \
  --env LISTEN_ADDR=0.0.0.0:8443 --env DATABASE_URL='sqlite:///data/portal.sqlite?mode=rwc' \
  --env REDIS_URL='redis://:disposable-redis-password@tls-redis:6379/0' \
  --env OWNER_EMAIL=owner@example.invalid --env OWNER_SETUP_TOKEN=disposable-setup-token-fixture-long-enough \
  --env OPENVPN_PUBLIC_HOST=vpn.example.invalid --env TLS_CERT_FILE=/fixture/cert.pem \
  --env TLS_ENCRYPTED_KEY_FILE=/fixture/key.pem --env TLS_KEY_PASSWORD_FILE=/fixture/password "$image" >/dev/null
ip="$(docker container inspect --format "{{(index .NetworkSettings.Networks \"$network\").IPAddress}}" "$app")"
for n in {1..60}; do
  if curl --noproxy '*' --silent --fail --max-time 2 --cacert "$work/cert.pem" --resolve "portal.test:8443:$ip" https://portal.test:8443/healthz >/dev/null 2>&1; then break; fi
  if [ "$(docker container inspect --format '{{.State.Running}}' "$app")" != true ]; then
    echo 'Candidate stopped during TLS startup; fixture-only logs follow.' >&2
    docker logs "$app" 2>&1 | sed -E 's/disposable-[A-Za-z0-9-]+/[fixture]/g' >&2
    exit 1
  fi
  sleep 1
done
curl --noproxy '*' --silent --show-error --fail --max-time 5 --cacert "$work/cert.pem" --resolve "portal.test:8443:$ip" https://portal.test:8443/healthz >/dev/null
status="$(curl --noproxy '*' --silent --show-error --max-time 5 --cacert "$work/cert.pem" --resolve "portal.test:8443:$ip" --output "$work/readiness.json" --write-out '%{http_code}' https://portal.test:8443/readyz)"
test "$status" = 503
python3 - "$work/readiness.json" <<'PY'
import json,sys
with open(sys.argv[1], encoding='utf-8') as file:
    body = json.load(file)
assert body['database'] == 'ok' and body['sessions'] == 'ok'
assert body['routeros_configured'] is False and body['routeros_connected'] is False
PY
echo 'PASS encrypted-key TLS startup with disposable fixtures'
