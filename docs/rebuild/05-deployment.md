# Task 05 — Runtime image and configuration

## Local ARM64 image

Build the image for the RB5009's ARM64 Linux environment with:

    docker buildx build --platform linux/arm64 --load -t mikrotik-openvpn-portal:local .

The runtime image runs as UID/GID 10001 and expects a persistent writable volume mounted at /data. SQLite is stored there. The image includes static assets and CA roots; it contains no credentials.

## Runtime configuration

- Set REDIS_URL to the existing private Redis endpoint from the deployment secret store. Do not rotate or copy its password into this document.
- To enable encrypted profile storage/downloads, mount a separate, read-only secret file containing exactly 32 random bytes and set `PROFILE_ENCRYPTION_KEY_FILE` to its in-container path. Keep the key stable and back it up separately from `/data`; losing it makes stored profiles unrecoverable. Do not place it in Git or image layers. If unset, profile download stays unavailable.
- Set a high-entropy OWNER_SETUP_TOKEN only for first-owner setup. Remove it after the owner is created.
- Set `OWNER_EMAIL` for the deployment owner and `OPENVPN_PUBLIC_HOST` for the public VPN hostname. The VPN hostname must match the RouterOS server certificate identity; generated profiles use it with the verified RouterOS listener port. These values are required and have no production defaults.
- Set ROUTEROS_URL, ROUTEROS_USERNAME, and ROUTEROS_PASSWORD together only when an already-authorized RouterOS identity is available. The URL must use HTTPS and the TLS chain must validate.
- If the RouterOS certificate uses a private CA, mount the matching CA root PEM read-only and set ROUTEROS_CA_CERT to the in-container path. Do not disable certificate validation or trust a leaf certificate as a CA root.
- The portal hostname is selected by the operator's DNS and reverse-proxy configuration. Point that name to the portal service and provide a TLS certificate that covers it. The app uses relative URLs and host-only session cookies; no app `PORTAL_URL` or fixed domain is required. For application-managed HTTPS, mount the certificate chain and matching private key read-only, set `TLS_CERT_FILE` and `TLS_KEY_FILE`, and use `LISTEN_ADDR=0.0.0.0:8443`. Keep private keys out of Git and image layers. Configure the deployment's proxy or RouterOS networking to forward public HTTPS traffic to the portal listener without overwriting unrelated services.
- An earlier live health probe returned HTTP 525 while the portal origin listener was absent. Recheck `/healthz` and `/readyz` on the operator-configured portal URL after deployment; a certificate alone does not create an origin listener or route.
- Do not place secrets in the Dockerfile, image layers, Git, command-line arguments, browser pages, or logs.

No container build or deployment has been completed in this VM; Docker and Docker Buildx are not installed here. Canary and production release gates are listed in 08-image-and-rollout.md.
