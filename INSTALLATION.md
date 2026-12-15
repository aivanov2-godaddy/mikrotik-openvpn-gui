# MikroTik OpenVPN Portal — Installation

## Install from a MikroTik terminal

This installs the portal and its private Redis container on an **ARM64 MikroTik** using RouterOS Apps. You do not need a NAS, Docker host, or source-code build. The first install downloads the pinned images from GHCR. It does not configure your OpenVPN server, DNS, certificates, or Internet firewall for you.

### Before you paste commands

- Use a supported ARM64 router with the RouterOS `container` package installed and container mode enabled. Enabling container mode requires physical confirmation/reboot on the router.
- Attach a fast disk formatted as ext4, btrfs, or xfs. Container images and app data consume that disk; do not install them into a small SPI flash.
- Prepare a trusted TLS certificate and private key for the **portal website hostname**, and a trusted RouterOS HTTPS REST endpoint and already-authorized RouterOS identity. Keep the key and passwords private.
- Have a separate public VPN hostname whose DNS reaches the router's OpenVPN listener and whose name matches the RouterOS VPN server certificate.
- In RouterOS **Terminal**, run the App setup wizard once. Select the app disk, LAN bridge, and router LAN IP. Review the saved choices with `/app/settings/print`.

If the `container` package or container mode is not ready, stop here and follow MikroTik's [Container prerequisites](https://manual.mikrotik.com/docs/containers/apps/#prerequisites). Do not paste container-mode commands blindly: device support, storage, and the required physical confirmation depend on your router.

### Fetch and install the app definition

Paste these commands in the MikroTik terminal. They download the repository's RouterOS App YAML, import it as a disabled app, then show its generated configuration:

```routeros
/tool/fetch url="https://raw.githubusercontent.com/aivanov2-godaddy/mikrotik-openvpn-gui/main/routeros/apps.yaml" dst-path="mikrotik-openvpn-gui.yaml"
/app/add yaml=[/file/get mikrotik-openvpn-gui.yaml contents] network=internal use-https=no
/app/print detail where name="mikrotik-openvpn-gui"
```

Before starting it, edit the app's environment values in **Apps → mikrotik-openvpn-gui → Environment** in WebFig/WinBox (or inspect `/app/print detail` and use the RouterOS `/app/set` command). Fill the required values below. The app is intentionally imported disabled so it cannot start with example or empty credentials.

| Setting | What to enter |
| --- | --- |
| `OWNER_EMAIL` | Your email address for the portal owner login. |
| `OWNER_SETUP_TOKEN` or `OWNER_SETUP_TOKEN_FILE` | A new random one-time setup token, at least 32 characters. Prefer the file option with `/run/secrets/owner-setup-token`. Use only one option; after creating the owner login, remove the token from the app environment and delete the file. |
| `REDIS_URL` | `redis://redis:6379` for the private Redis container. If Redis authentication is configured, use `REDIS_URL_FILE` and a mounted secret file instead. |
| `OPENVPN_PUBLIC_HOST` | Your public VPN DNS name, matching the RouterOS OpenVPN server certificate. |
| `ROUTEROS_URL` | The HTTPS URL of the router REST service. Use a name covered by its TLS certificate. |
| `ROUTEROS_USERNAME` / `ROUTEROS_PASSWORD_FILE` | An existing RouterOS identity authorized for the portal's documented REST operations. Prefer a mounted file at `/run/secrets/routeros-password`; set only one password source. Do not use or create a full-admin account just for convenience. |
| `ROUTEROS_CA_CERT` | In-container path to the RouterOS CA file, if the certificate is signed by a private CA; otherwise leave unset when the router certificate chains to a trusted CA. |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | In-container paths to the portal hostname's full-chain certificate and private key, for example `/run/secrets/portal-fullchain.pem` and `/run/secrets/portal-private-key.pem`. |

Upload the certificate/key and any secret files with WinBox/WebFig **Files** into the app's named volume directory on the selected app disk: `<app-disk>/apps/mikrotik-openvpn-gui/portal-secrets/`. For example, if the selected disk is `disk1`, files go under `disk1/apps/mikrotik-openvpn-gui/portal-secrets/`. Keep private keys and password files readable only by the router administrator. The volume is mounted read-only inside the portal container. If you choose a `_FILE` option, clear the matching environment value; do not set both.

For default password-based VPN profiles, a candidate custom RouterOS group uses `read,write,rest-api,sensitive`. Avoid adding `policy`, `ftp`, `ssh`, or `reboot`. RouterOS does not provide per-REST-resource permissions, and `sensitive` can reveal other router secrets. The app needs to read a PPP secret's current password to generate a ready-import profile. Verify the group on a separate test router before relying on it; do not change production permissions as part of this install walkthrough.

For a private RouterOS endpoint, set `ROUTEROS_CONNECT_ADDRESS` to its reachable IP while keeping `ROUTEROS_URL` as the certificate-validated HTTPS hostname. This separates routing from TLS identity safely.

Optional values:

- Set `ROUTEROS_WAN_INTERFACE` to the exact, case-sensitive RouterOS interface **name** to show cumulative Tx/Rx totals in the owner footer. Leave it empty to hide unavailable readings.
- Keep `ROUTEROS_DEVICE_LIFECYCLE_ENABLED=false` for the standard password-based profiles.
- OpenVPN setup values (`OPENVPN_SETUP_*`) are only needed if you deliberately enable the owner-reviewed setup planner. It does not configure firewall, NAT, routes, certificates, or RouterOS accounts.
- For optional Telegram alerts, follow the [bot and notification setup](docs/features/telegram-notifications.md). Supply your own bot token through a read-only secret file and ensure the portal has working DNS and outbound HTTPS.

The app's HTTPS listener is on container port 8443 and RouterOS publishes TCP port 2053 on the router. Redis is internal to the app and has no public port. After entering the values, enable the app:

```routeros
/app/enable mikrotik-openvpn-gui
/app/print detail where name="mikrotik-openvpn-gui"
```

Wait for the app status to become empty and check that its services are running. From the LAN, open `https://<router-lan-ip>:2053/healthz`; `/readyz` should return HTTP 200 after RouterOS REST and Redis are configured. Then open `https://<your-portal-hostname>:2053/` to create the owner account using `OWNER_EMAIL` and `OWNER_SETUP_TOKEN`. Remove the setup token from the app environment after setup and restart the app.

Finally, configure your own DNS and TLS routing so the **portal hostname** reaches the MikroTik on TCP 2053. If you use a CDN, configure its host-specific origin port to 2053; do not route this portal through a NAS proxy. Separately, make sure your VPN hostname reaches the existing RouterOS OpenVPN listener. The repository does not change WAN firewall or NAT rules because those depend on each operator's network and access policy.

For logs and troubleshooting, use `/log/print where topics~"container"` and `/app/print detail where name="mikrotik-openvpn-gui"`. To stop the app while preserving its data, use `/app/disable mikrotik-openvpn-gui`. **Do not run `/app/cleanup` for troubleshooting: it deletes the app's containers and persistent data.**
