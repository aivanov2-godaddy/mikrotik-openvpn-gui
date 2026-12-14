# Task 05 — Runtime image and configuration

## Required services

The project uses two containers: `portal` and private `redis`. SQLite is embedded in the portal process and stored on the persistent `/data` mount. Redis stores ephemeral sessions and login rate limits; do not publish its port.

## RouterOS Apps

RouterOS 7.22 or later can fetch the App catalog at `https://raw.githubusercontent.com/aivanov2-godaddy/mikrotik-openvpn-gui/main/routeros/apps.yaml`. Set the App access IP to the router's LAN address. Configure owner email, one-time setup token, public VPN hostname, existing RouterOS REST identity, and TLS secret paths in the App environment. Keep `ROUTEROS_DEVICE_LIFECYCLE_ENABLED=false` for the password-only client profile model. The App publishes only portal TCP port 2053 to the container's HTTPS listener on 8443; Redis remains private on the App network. For direct MikroTik hosting behind a CDN, configure a host-specific origin-port override for the operator's portal hostname and forward that port to this RouterOS mapping. Do not send the portal hostname through a NAS proxy.

The App catalog and Compose file pin immutable registry digests for both the ARM64 portal image and private Redis image. Comments retain their human-readable release versions. When preparing a release, update both portal digests to the exact published manifest and verify the image identity pulled by the target RouterOS architecture.

## Local ARM64 image

Build the image for RouterOS ARM64 with:

    docker buildx build --platform linux/arm64 --load -t mikrotik-openvpn-portal:local .

The image runs as UID/GID 10001, stores SQLite on `/data`, and contains the application/static assets but no credentials or deployment domain.

## Runtime settings

- `OWNER_EMAIL` selects the single owner identity. `OWNER_SETUP_TOKEN` is one-time setup material; remove it from runtime configuration after the owner account is created.
- `OPENVPN_PUBLIC_HOST` is the operator's DNS name for the VPN listener and must match the RouterOS server certificate SAN. The portal hostname can be different.
- `REDIS_URL` points to the private Redis service. The supplied Compose and RouterOS App definitions connect Redis privately.
- Set `ROUTEROS_URL`, `ROUTEROS_USERNAME`, and `ROUTEROS_PASSWORD` together for an existing authorized identity. Use HTTPS and a valid certificate chain. Never create a RouterOS account to make the app work.
- Prefer `ROUTEROS_PASSWORD_FILE` pointing to a read-only mounted secret instead of `ROUTEROS_PASSWORD`; configure only one. For authenticated Redis, prefer `REDIS_URL_FILE` instead of `REDIS_URL`; for initial setup, prefer `OWNER_SETUP_TOKEN_FILE` instead of `OWNER_SETUP_TOKEN`. With Compose, clear the matching environment value in `.env` when selecting its `_FILE` option. Compose now forwards only named application settings from `.env`, rather than passing every `.env` value into the process. Legacy environment values remain supported for compatibility. Mounted files keep those values out of the process environment, but the application must hold them in memory; RouterOS/container administrators can still inspect container configuration or process memory. The entrypoint sets the process core-file size limit to zero; host-level crash collection and RouterOS-specific dump behavior still require private runtime verification.
- The portal needs RouterOS REST access to read system/interface/PPP/OpenVPN state and to create, disable, and remove managed PPP secrets/sessions. A candidate custom RouterOS group for the default password-profile feature is `read,write,api,rest-api,sensitive,ftp,test`, without `policy`, `ssh`, or `reboot`. REST requires both `api` and `rest-api` policies; enabling the separate TCP API service is unnecessary. The app reads PPP secret passwords for ready-import profiles (`sensitive`) and exports/reads temporary public CA/server certificate files (`ftp,test`) even when optional device issuance is disabled. These privileges can expose configuration outside the portal’s managed objects. RouterOS group policies are not per-resource ACLs. This is a documentation-derived candidate, not an experimentally proved minimum. See the [permission assessment](13-permissions-and-process-exposure.md). It has not been tested on an isolated router; validate it there before use and do not broaden production permissions just to satisfy an unverified setup.
- `ROUTEROS_CONNECT_ADDRESS` can pin connection routing to a private router address while TLS continues to validate the hostname in `ROUTEROS_URL`.
- If RouterOS uses a private TLS CA, mount its public root certificate read-only and set `ROUTEROS_CA_CERT` to the in-container path.
- `ROUTEROS_DEVICE_LIFECYCLE_ENABLED` remains `false` for the password-only profile path. A separate profile-encryption key is not needed for this path because no private key/profile is persisted.
- The portal serves HTTPS directly when configured with `TLS_CERT_FILE` and either a plaintext `TLS_KEY_FILE`, or `TLS_ENCRYPTED_KEY_FILE` plus `TLS_KEY_PASSWORD_FILE`. Mount all secret files read-only. The entrypoint decrypts an encrypted key into `/dev/shm` with mode 0600 before launching the portal. Use `LISTEN_ADDR=0.0.0.0:8443`.
- Verify `/healthz` and `/readyz` on the router's private container network and through the configured portal URL. Local health does not prove public CDN/origin TLS health.

Keep secrets out of Git, image layers, URLs, command-line arguments, browser pages, and logs.
