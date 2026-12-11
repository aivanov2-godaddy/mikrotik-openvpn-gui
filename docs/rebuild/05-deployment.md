# Task 05 — Runtime image and configuration

## Local ARM64 image

Build the image for the RB5009's ARM64 Linux environment with:

    docker buildx build --platform linux/arm64 --load -t mikrotik-openvpn-portal:local .

The runtime image runs as UID/GID 10001 and expects a persistent writable volume mounted at /data. SQLite is stored there. The image includes static assets and CA roots; it contains no credentials.

## Runtime configuration

- Set REDIS_URL to the existing private Redis endpoint from the deployment secret store. Do not rotate or copy its password into this document.
- Set a high-entropy OWNER_SETUP_TOKEN only for first-owner setup. Remove it after the owner is created.
- Set ROUTEROS_URL, ROUTEROS_USERNAME, and ROUTEROS_PASSWORD together only when an already-authorized RouterOS identity is available. The URL must use HTTPS and the TLS chain must validate.
- If the RouterOS certificate uses a private CA, mount its PEM certificate read-only and set ROUTEROS_CA_CERT to the in-container path.
- Do not place secrets in the Dockerfile, image layers, Git, command-line arguments, browser pages, or logs.

No container build or deployment has been completed in this VM; Docker and Docker Buildx are not installed here. Canary and production release gates are listed in 08-image-and-rollout.md.
