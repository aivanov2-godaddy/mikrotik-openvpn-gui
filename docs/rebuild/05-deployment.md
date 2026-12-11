# Task 05 — Runtime image and configuration

## Docker Compose

Copy `.env.example` to `.env`, replace the owner email, setup token, and OpenVPN hostname with values for the deployment, then run `docker compose up -d`. The Compose file runs Redis on the private project network without publishing its port and binds the portal to localhost port 18888 for a local reverse proxy.

## RouterOS Apps

RouterOS 7.22 or later can fetch the custom app catalog at `https://raw.githubusercontent.com/aivanov2-godaddy/mikrotik-openvpn-gui/main/routeros/apps.yaml`. Set the App access IP to the router's LAN address. Before enabling the app, enter `OWNER_EMAIL`, a unique high-entropy `OWNER_SETUP_TOKEN`, and `OPENVPN_PUBLIC_HOST` in the App environment. The App's Redis service is private to the app network; only the portal is port-mapped (TCP 18888 to container port 8080). Configure the operator's existing reverse proxy to use `http://<router-lan-address>:18888` as its upstream. The repository does not change DNS, Cloudflare, or reverse-proxy settings.

The runtime consists of two containers: `portal` runs the Rust web app and stores durable SQLite data on its persistent `/data` volume; `redis` is private to the app network and stores only ephemeral sessions, rate limits, and event fan-out. No separate SQL database or public Redis listener is required.

The catalog also exposes optional `ROUTEROS_URL`, `ROUTEROS_CONNECT_ADDRESS`, `ROUTEROS_USERNAME`, `ROUTEROS_PASSWORD`, `ROUTEROS_CA_CERT`, `PROFILE_ENCRYPTION_KEY_FILE`, `TLS_CERT_FILE`, and `TLS_KEY_FILE` values. Leave the RouterOS fields empty to start without a router connection, or set the URL, username, and password together. `ROUTEROS_CONNECT_ADDRESS` optionally pins the connection to a private router address while TLS still verifies the hostname in `ROUTEROS_URL`. Any certificate, key, or profile-encryption path must refer to a separate file mounted read-only inside the portal container; the catalog does not contain owner-specific certificates or keys.

The RouterOS catalog pins the portal to a versioned ARM64 image tag. The release workflow also records the immutable OCI digest in the release job summary. Keep the app catalog's version synchronized with the next published Git tag.

## Local ARM64 image

Build the image for the RB5009's ARM64 Linux environment with:

    docker buildx build --platform linux/arm64 --load -t mikrotik-openvpn-portal:local .

The runtime image runs as UID/GID 10001 and expects a persistent writable volume mounted at /data. SQLite is stored there. The image includes static assets and CA roots; it contains no credentials.

## Runtime configuration

- Set `REDIS_URL` to a private Redis endpoint. The supplied Docker Compose and RouterOS App definitions create a private Redis service for the portal and do not publish its port.
- To enable encrypted profile storage/downloads, mount a separate, read-only secret file containing exactly 32 random bytes and set `PROFILE_ENCRYPTION_KEY_FILE` to its in-container path. Keep the key stable and back it up separately from `/data`; losing it makes stored profiles unrecoverable. Do not place it in Git or image layers. If unset, profile download stays unavailable.
- Set a high-entropy OWNER_SETUP_TOKEN only for first-owner setup. Remove it after the owner is created.
- Set `OWNER_EMAIL` for the deployment owner and `OPENVPN_PUBLIC_HOST` for the public VPN hostname. The VPN hostname must match the RouterOS server certificate identity; generated profiles use it with the verified RouterOS listener port. These values are required and have no production defaults.
- Set ROUTEROS_URL, ROUTEROS_USERNAME, and ROUTEROS_PASSWORD together only when an already-authorized RouterOS identity is available. The URL must use HTTPS and the TLS chain must validate.
- When a container's isolated network cannot route to the RouterOS URL hostname, set `ROUTEROS_CONNECT_ADDRESS` to the router's address on the app's private bridge. The HTTPS URL hostname remains the certificate identity; this setting changes DNS resolution only and does not disable name or CA validation.
- If the RouterOS certificate uses a private CA, mount the matching CA root PEM read-only and set ROUTEROS_CA_CERT to the in-container path. Do not disable certificate validation or trust a leaf certificate as a CA root.
- The portal hostname is selected by the operator's DNS and reverse-proxy configuration. Point that name to the portal service and provide a TLS certificate that covers it. The app uses relative URLs and host-only session cookies; no app `PORTAL_URL` or fixed domain is required. For application-managed HTTPS, mount the certificate chain and matching private key read-only, set `TLS_CERT_FILE` and `TLS_KEY_FILE`, and use `LISTEN_ADDR=0.0.0.0:8443`. Keep private keys out of Git and image layers. Configure the deployment's proxy or RouterOS networking to forward public HTTPS traffic to the portal listener without overwriting unrelated services.
- After deployment, verify `/healthz` and `/readyz` both from the router's private container network and through the operator-configured portal URL. A healthy local container does not establish that the reverse-proxy route or public TLS path works.
- Do not place secrets in the Dockerfile, image layers, Git, command-line arguments, browser pages, or logs.

This Windows build host does not have Docker or Docker Buildx; CI builds the published ARM64 image. Verify RouterOS container health and the configured portal URL separately before declaring a live rollout complete. Canary and production release gates are listed in 08-image-and-rollout.md.
