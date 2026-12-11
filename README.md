# MikroTik OpenVPN Portal

A single-router Rust portal for managing MikroTik OpenVPN users and client profiles. Clone this repository to run the same application with your own router, owner email, portal hostname, and VPN endpoint. No production domain or router address is baked into the application.

## Configure a clone

- Set `OWNER_EMAIL` to the repository clone owner's email address. First-run setup also needs a unique, high-entropy `OWNER_SETUP_TOKEN`.
- Set `OPENVPN_PUBLIC_HOST` to the public DNS hostname clients should use to reach the VPN server. It must match the RouterOS server certificate identity and resolve to the VPN listener.
- Set `REDIS_URL` to a private Redis service for sessions and login rate limits.
- Configure the RouterOS HTTPS REST endpoint and an existing authorized identity with `ROUTEROS_URL`, `ROUTEROS_USERNAME`, `ROUTEROS_PASSWORD`, and, for a private CA, `ROUTEROS_CA_CERT`.
- Mount a stable 32-byte secret file and set `PROFILE_ENCRYPTION_KEY_FILE` to enable encrypted profile storage.
- Configure DNS, reverse proxy, and the TLS certificate for the portal hostname you control. The web UI uses relative URLs and host-only session cookies, so the app follows the hostname that serves it without a hard-coded portal domain.
- The portal hostname and `OPENVPN_PUBLIC_HOST` can be different domains. Client profiles use `OPENVPN_PUBLIC_HOST` and the RouterOS listener port; issuance fails closed if the server certificate identity does not match the configured VPN hostname.

Keep credentials, private keys, and deployment-specific domains out of Git and image layers. Start from [`.env.example`](.env.example), replace every placeholder, and keep the real `.env` out of Git. See [`docs/rebuild/05-deployment.md`](docs/rebuild/05-deployment.md) for runtime settings and [`docs/rebuild/08-image-and-rollout.md`](docs/rebuild/08-image-and-rollout.md) for ARM64 release gates.

## Run with Docker Compose

Copy `.env.example` to `.env`, set the owner email, a unique setup token, and the VPN hostname, then run `docker compose up -d`. The Compose file runs Redis on a private project network and publishes only the portal on `127.0.0.1:18888` for a local reverse proxy.

## Install on MikroTik RouterOS

RouterOS 7.22 or later can install both containers from the repository's RouterOS Apps catalog. In WinBox, configure the App store URL as `https://raw.githubusercontent.com/aivanov2-godaddy/mikrotik-openvpn-gui/main/routeros/apps.yaml`, set the App access IP to the router's LAN address, then select **MikroTik OpenVPN GUI**. Before enabling it, set `OWNER_EMAIL`, `OWNER_SETUP_TOKEN`, and `OPENVPN_PUBLIC_HOST` in the App environment. The App publishes only portal TCP port 18888; Redis stays on the App's private network and has no router port mapping. Point the deployment's existing reverse proxy at `http://<router-lan-address>:18888`.

The RouterOS catalog entry uses the versioned ARM64 image tag published from the matching Git tag. Update the version in `routeros/apps.yaml` when preparing a later release. The website hostname and all deployment secrets remain local to the operator's RouterOS and proxy configuration.

## Current project status

This project is still under active rebuild. The current source and acceptance checklist are in [`docs/rebuild/09-acceptance-and-current-blockers.md`](docs/rebuild/09-acceptance-and-current-blockers.md). A successful local test or image build does not prove live RouterOS behavior or production deployment.
