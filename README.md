# MikroTik OpenVPN Portal

A small Rust portal for managing OpenVPN users on one MikroTik router. Each operator supplies their own owner email, portal hostname, VPN hostname, RouterOS access, and network settings. The repository and image contain no operator domain or router address.

## What runs

The project needs two containers on RouterOS: `portal` and private `redis`. The portal stores durable SQLite data on its persistent `/data` volume; Redis stores sessions and login rate limits. There is no separate SQL container, and Redis has no public port mapping. The portal uses RouterOS REST over verified HTTPS.

## Clone and configure

1. Copy [`.env.example`](.env.example) to `.env` and set a unique owner email, one-time setup token, and the VPN hostname that clients will use.
2. Set `ROUTEROS_URL`, `ROUTEROS_USERNAME`, and `ROUTEROS_PASSWORD` for an already-authorized RouterOS identity. Keep HTTPS certificate verification enabled. Set `ROUTEROS_CONNECT_ADDRESS` only when the portal needs a private address to reach that same verified HTTPS hostname.
3. Configure the RouterOS OpenVPN server with one enabled IP-mode listener, a TLS server certificate matching `OPENVPN_PUBLIC_HOST`, TLS 1.2, a supported cipher/auth pair, and `require-client-certificate=no`. The portal currently manages PPP username/password accounts and does not change global certificate revocation policy.
4. Configure the operator's DNS, TLS, and reverse proxy outside the application. Portal and VPN hostnames can differ; the UI uses relative URLs and host-only session cookies.
5. Keep `.env`, passwords, router certificates, private keys, and deployment settings out of Git and image layers.

The owner creates each VPN user's username, email, and password. The portal stores an Argon2id hash and sets the same password on that user's RouterOS PPP secret over HTTPS. The client signs into the portal with those credentials. Its downloaded `.ovpn` file contains the public CA certificate and prompts for the username and password when it connects; it contains no account password or client private key. Deleting a user disables the PPP secret, disconnects its active OpenVPN sessions, removes the secret, and verifies the RouterOS readback. Revocation applies to that user's whole account.

## Run with Docker Compose

Copy `.env.example` to `.env`, fill in the required owner and VPN settings, then run `docker compose up -d`. Compose runs Redis on a private project network and publishes the portal on `127.0.0.1:18888` for an operator-managed reverse proxy.

## Install on MikroTik RouterOS

RouterOS 7.22 or later can install both containers from the custom App catalog at `https://raw.githubusercontent.com/aivanov2-godaddy/mikrotik-openvpn-gui/main/routeros/apps.yaml`. Set the App access IP to the router's LAN address. Before enabling the App, enter the required owner/VPN values and RouterOS access in its environment. The App publishes portal TCP port 18888; Redis stays private. Point the operator's existing reverse proxy to `http://<router-lan-address>:18888`.

The App catalog and Compose file pin immutable registry digests for the ARM64 portal image and private Redis image. Update the portal digests in both files to the exact published manifest when preparing a release. Keep proxy, DNS, and TLS configuration in the operator's deployment environment.

See [`docs/rebuild/05-deployment.md`](docs/rebuild/05-deployment.md), [`docs/rebuild/05-client-profiles.md`](docs/rebuild/05-client-profiles.md), and [`docs/rebuild/08-image-and-rollout.md`](docs/rebuild/08-image-and-rollout.md). Current implementation and acceptance state are in [`docs/rebuild/09-acceptance-and-current-blockers.md`](docs/rebuild/09-acceptance-and-current-blockers.md).
