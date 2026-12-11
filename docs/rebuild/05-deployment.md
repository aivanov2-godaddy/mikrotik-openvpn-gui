# Task 05 — Runtime image and configuration

## Local ARM64 image

Build the image for the RB5009's ARM64 Linux environment with:

    docker buildx build --platform linux/arm64 --load -t mikrotik-openvpn-portal:local .

The runtime image runs as UID/GID 10001 and expects a persistent writable volume mounted at /data. SQLite is stored there. The image includes static assets and CA roots; it contains no credentials.

## Runtime configuration

- Set REDIS_URL to the existing private Redis endpoint from the deployment secret store. Do not rotate or copy its password into this document.
- To enable encrypted profile storage/downloads, mount a separate, read-only secret file containing exactly 32 random bytes and set `PROFILE_ENCRYPTION_KEY_FILE` to its in-container path. Keep the key stable and back it up separately from `/data`; losing it makes stored profiles unrecoverable. Do not place it in Git or image layers. If unset, profile download stays unavailable.
- Set a high-entropy OWNER_SETUP_TOKEN only for first-owner setup. Remove it after the owner is created.
- Set ROUTEROS_URL, ROUTEROS_USERNAME, and ROUTEROS_PASSWORD together only when an already-authorized RouterOS identity is available. The URL must use HTTPS and the TLS chain must validate.
- If the RouterOS certificate uses a private CA, mount the CA root PEM read-only and set ROUTEROS_CA_CERT to the in-container path. The current RouterOS REST certificate is issued by Cloudflare Origin CA; the portal must trust the matching Cloudflare Origin CA root. Do not disable certificate validation or use the leaf certificate as the root.
- For portal HTTPS, mount the certificate chain and matching private key read-only, set `TLS_CERT_FILE` and `TLS_KEY_FILE`, and use `LISTEN_ADDR=0.0.0.0:8443`. Keep the private key out of Git and image layers. A Cloudflare Origin CA certificate for the exact portal hostname `vpn.wanted.sx` was issued from a router-generated CSR on 2026-12-11 and imported with its matching private key into the RouterOS certificate store; it is not assigned to `www-ssl` or mounted into the portal. The existing `www-ssl` service remains on port 8443 and now selects the approved `server` certificate for RouterOS HTTPS. The portal certificate key must be made available to the container through a protected mount before enabling the app TLS listener. The RouterOS container VETH/firewall setup must forward public origin TCP 443 to the portal container on 8443; leave unrelated Cloudflare/NPM settings unchanged.
- The public `https://vpn.wanted.sx/healthz` probe still returns Cloudflare HTTP 525. The certificate issuance/import did not establish the portal listener or origin route. Do not report the site healthy until Cloudflare can complete TLS to the portal and the portal reports healthy.
- Do not place secrets in the Dockerfile, image layers, Git, command-line arguments, browser pages, or logs.

No container build or deployment has been completed in this VM; Docker and Docker Buildx are not installed here. Canary and production release gates are listed in 08-image-and-rollout.md.
