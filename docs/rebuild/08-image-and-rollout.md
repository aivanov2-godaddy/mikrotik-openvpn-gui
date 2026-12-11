# Task 08 — Image, canary, and production rollout

- GitHub repository `aivanov2-godaddy/mikrotik-openvpn-gui` is the canonical source. Upload the complete reviewed source tree there with commits attributed only to Alexander Ivanov; do not add bot or agent co-authors.
- Build and publish the ARM64 OCI image from that repository's CI to `ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui`. RouterOS downloads the image from GHCR; do not copy source files to the router or deploy a floating tag.
- Build one ARM64 OCI image from a multi-stage Rust Containerfile. Embed no router settings or secrets.
- Publish an immutable image for an exact source revision and record its digest.
- Verify RouterOS 7.25.3 accepts digest references before using `remote-image=...@sha256:...`. If it accepts only a tag, use a unique commit-SHA tag, verify the registry manifest/config identity, read back RouterOS `image-id`, and prove it matches the published artifact before canary acceptance. A manifest digest recorded by CI alone does not prove what the router pulled.
- Use the RouterOS canary first. Verify startup, `/healthz`, `/readyz`, backend inventory, add/delete, profile import/connect, live status, and rollback readiness.
- Promote the exact accepted digest to production only after canary/client acceptance.
- Read back the running digest and health from RouterOS and verify a real client connection before reporting completion.
- Keep production and canary data isolated. Never use live clients as disposable test users.
- Keep the public portal hostname and TLS routing in owner-controlled deployment configuration; the repository and image contain no production domain. Preserve unrelated DNS, proxy, and certificate settings during deployment.
