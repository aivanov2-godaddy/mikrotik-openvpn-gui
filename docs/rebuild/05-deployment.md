# Task 05 — Runtime image and configuration

## Required services

The project uses two containers: `portal` and private `redis`. SQLite is embedded in the portal process and stored on the persistent `/data` mount. Redis stores ephemeral sessions and login rate limits; do not publish its port.

## RouterOS Apps

RouterOS 7.22 or later can fetch the App catalog at `https://raw.githubusercontent.com/aivanov2-godaddy/mikrotik-openvpn-gui/main/routeros/apps.yaml`. Set the App access IP to the router's LAN address. Configure owner email, one-time setup token, public VPN hostname, and the existing RouterOS REST identity in the App environment. Keep `ROUTEROS_DEVICE_LIFECYCLE_ENABLED=false` for the password-only client profile model. The App publishes only portal TCP port 18888; Redis remains on the App network. Point the operator's existing reverse proxy at `http://<router-lan-address>:18888`. The repository does not change DNS, Cloudflare, certificates, or proxy settings.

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
- `ROUTEROS_CONNECT_ADDRESS` can pin connection routing to a private router address while TLS continues to validate the hostname in `ROUTEROS_URL`.
- If RouterOS uses a private TLS CA, mount its public root certificate read-only and set `ROUTEROS_CA_CERT` to the in-container path.
- `ROUTEROS_DEVICE_LIFECYCLE_ENABLED` remains `false` for the password-only profile path. A separate profile-encryption key is not needed for this path because no private key/profile is persisted.
- Portal TLS can terminate at the operator's existing reverse proxy. If the app serves HTTPS directly, mount the certificate chain and matching private key read-only, set `TLS_CERT_FILE` and `TLS_KEY_FILE`, and use `LISTEN_ADDR=0.0.0.0:8443`.
- Verify `/healthz` and `/readyz` on the router's private container network and through the configured portal URL. Local health does not prove public proxy/TLS health.

Keep secrets out of Git, image layers, URLs, command-line arguments, browser pages, and logs.
