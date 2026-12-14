# MikroTik OpenVPN Portal




A small Rust portal for managing OpenVPN users on one MikroTik router. Each operator supplies their own owner email, portal hostname, VPN hostname, RouterOS access, and network settings. The repository and image contain no operator domain or router address.


## What runs




The project needs two containers on RouterOS: `portal` and private `redis`. The portal stores durable SQLite data on its persistent `/data` volume; Redis stores sessions and login rate limits. There is no separate SQL container, and Redis has no public port mapping. The portal uses RouterOS REST over verified HTTPS.




## Clone and configure




1. Copy [`.env.example`](.env.example) to `.env` and set a unique owner email, one-time setup token, and the VPN hostname that clients will use.
2. Set `ROUTEROS_URL`, `ROUTEROS_USERNAME`, and `ROUTEROS_PASSWORD` for an already-authorized RouterOS identity. Keep HTTPS certificate verification enabled. Set `ROUTEROS_CONNECT_ADDRESS` only when the portal needs a private address to reach that same verified HTTPS hostname.
3. Configure the RouterOS OpenVPN server with one enabled IP-mode listener, a TLS server certificate matching `OPENVPN_PUBLIC_HOST`, TLS 1.2, a supported cipher/auth pair, and `require-client-certificate=no`. The portal currently manages PPP username/password accounts and does not change global certificate revocation policy.
4. Configure a TLS certificate for the operator's portal hostname. For a direct RouterOS deployment, map the operator's host-specific origin route to the MikroTik listener; the app and image contain no production hostname.
5. Keep `.env`, passwords, router certificates, private keys, and deployment settings out of Git and image layers.




The owner creates each VPN user's username, email, and password. The portal stores an Argon2id hash and sets the same password on that user's RouterOS PPP secret over HTTPS. After signing in, the client can download a ready-to-import `.ovpn` file containing their verified VPN username/password and the public CA certificate. Import it into OpenVPN Connect and connect; no client private key is included. **Keep the downloaded file private: anyone holding it has that VPN account's password.** The portal reads only that client's current RouterOS secret for this explicit export and does not add a recoverable password store.




Current OpenVPN Connect on Windows, macOS, Android, and iOS/iPadOS, OpenVPN 3 Linux, and current OpenVPN for Android support the inline credential format. Community clients support it in maintained 2.6.x and 2.7.3+; older versions and third-party importers may require the **Download without saved login** option and manual credential entry. For portable ready-to-import downloads, use 12–127 printable ASCII password characters; spaces and symbols are preserved literally. Existing passwords that cannot be represented safely remain usable with the download without saved login.




Deleting a user disables the PPP secret, disconnects its active OpenVPN sessions, removes the secret, and verifies the RouterOS readback. Revocation applies to that user's whole account, including previously downloaded ready-to-import profiles.




## Run with Docker Compose




Copy `.env.example` to `.env`, fill in the owner, VPN, and RouterOS settings, and use a random setup token of at least 32 characters. Compose passes only named application settings to the portal. For RouterOS password, authenticated Redis URL, and setup token, prefer the `ROUTEROS_PASSWORD_FILE`, `REDIS_URL_FILE`, and `OWNER_SETUP_TOKEN_FILE` options with secret files instead of environment values; set only one source for each. Place the files in the ignored `secrets/` directory (or set `PORTAL_SECRETS_DIR`); it is mounted read-only at `/run/secrets`. For direct HTTPS, set `TLS_CERT_FILE` and `TLS_KEY_FILE` to those in-container paths and keep `LISTEN_ADDR=0.0.0.0:8080`. Then run `docker compose up -d`.




Compose runs Redis on a private project network and publishes the portal locally on `127.0.0.1:18888` for development. Use HTTPS for sign-in because session cookies require it. Remove `OWNER_SETUP_TOKEN` from `.env` (or delete its secret file) after owner setup; an existing owner account does not require the token on restart.




## Logo asset




The OpenVPN logo SVG in `static/openvpn-logo.svg` comes from [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:OpenVPN_logo.svg), where it is marked public domain. The Commons page also notes that OpenVPN is a trademark of OpenVPN Inc.




The App catalog and Compose file pin immutable registry digests for the ARM64 portal image and private Redis image. Update the portal digests in both files to the exact published manifest when preparing a release. Keep DNS/CDN rules, certificate files, and TLS key passwords in the operator's deployment environment.




See [`docs/rebuild/05-deployment.md`](docs/rebuild/05-deployment.md), [`docs/rebuild/05-client-profiles.md`](docs/rebuild/05-client-profiles.md), and [`docs/rebuild/08-image-and-rollout.md`](docs/rebuild/08-image-and-rollout.md). Current implementation and acceptance state are in [`docs/rebuild/09-acceptance-and-current-blockers.md`](docs/rebuild/09-acceptance-and-current-blockers.md).


## Live VPN statistics and activity history

Owners can use Edit, Suspend/Activate, Edit password, and Delete for portal-managed users. Suspending a user disables the RouterOS account and disconnects its VPN sessions. Password edits accept 12–127 printable ASCII characters compatible with saved-login imports. After a password change the client must sign in again with the new password, then download and import a fresh profile; previously downloaded files keep the old password.

Password changes verify RouterOS readback before completing. If a change is interrupted, client sign-in and profile downloads remain blocked for that account until the owner retries Edit password successfully. Other users remain available. Client portal sessions created before this release must sign in again.

Stats shows the VPN session's username, tunnel address, endpoint and uptime when RouterOS exposes them. It does not collect browsing destinations or packet contents. Unavailable data is labeled rather than inferred.


The owner VPN users view lists live OpenVPN sessions, their available RouterOS details, per-user byte totals, and aggregate totals for sessions that are active at the time of each refresh. These sampled tunnel-interface counters follow RouterOS resets; static-interface counters may persist across reconnects. Session and interface reads are successive polling snapshots, so reconnects during a refresh can change attribution until the next sample. These are not lifetime account totals. Missing counters are shown as unavailable, and a failed RouterOS refresh clears the prior session readings. The portal polls every 15 seconds while the owner view is active.


The owner-only History view records portal sign-ins and VPN user actions in the persistent SQLite database. Entries include the actor and role, action, target, time, outcome, and limited action metadata. Control characters are removed from recorded fields, and the newest 10,000 events are retained. The history covers actions performed through this portal; it does not include RouterOS activity outside the portal.
