# Task 12 — Private backup and isolated restore

This procedure separates RouterOS configuration recovery from portal SQLite recovery. It does not back up Redis sessions, which are ephemeral. It includes a runbook, receipt verifier and local SQLite fixture checker; it does not automate RouterOS backup/restore or prove power-loss recovery.

**Production has not been used as a restore target.** A RouterOS restore test requires a separate compatible MikroTik device in an isolated lab. Do not load a RouterOS binary backup onto a live router: it can restore the source MAC addresses and reboot the target.

## Portal-only recovery evidence

When the goal is to preserve portal data rather than the router's complete configuration, the receipt tool supports a separate `portal` scope. It requires a consistent portal SQLite copy and, when profile encryption is enabled, its corresponding profile-encryption key. It neither creates a backup nor contacts or restores the router. A portal-only receipt cannot be verified as a full-router receipt, and the original full scope remains the default.

The portal database alone does **not** recover RouterOS-managed VPN accounts, server settings, VPN certificates, router configuration, or the portal's separately mounted TLS and other secret files. Keep those dependencies or a reissuance plan separately. Redis sessions are ephemeral and users may need to sign in again. Follow the capture safeguards below: in particular, do not copy a live SQLite database as a standalone file and assume it is consistent.

For an already captured private bundle, use the same deployment metadata and capture time as the source, but label only the portal artifact:

```text
python scripts/recovery/receipt.py create --scope portal --bundle <private-bundle> --target-label portal-a --board-name <board-model> --architecture arm64 --routeros-version <exact-version> --portal-image-digest sha256:<64-hex-digest> --source-revision <full-git-object-id> --captured-utc <UTC-capture-time> --artifact portal_sqlite=portal/portal.sqlite
python scripts/recovery/receipt.py verify --scope portal --bundle <private-bundle> --target-label portal-a --board-name <board-model> --architecture arm64 --routeros-version <exact-version> --portal-image-digest sha256:<64-hex-digest> --source-revision <full-git-object-id>
```

When profile encryption is enabled, add `--profile-key-required --artifact portal_profile_key=portal/profile-encryption-key` to `create`, and add `--profile-key-required` to `verify`. The tool inventories every file in the bundle, including any SQLite sidecars; it does not determine whether a live database copy is consistent. Preserve the receipt hash independently and protect the private bundle and keys as described below. For a quiescent single-file database, the local SQLite checker further verifies a copy without restoring a router.

## Full-router backup set

Capture these artifacts into a new private bundle for each backup event:

| Artifact | Required contents | Handling |
| --- | --- | --- |
| RouterOS binary backup | Encrypted native `.backup`, created for the source router and its exact RouterOS version. | Treat it as a complete sensitive router snapshot. Keep the passphrase separately. Restore only on an isolated compatible device; the backup includes MAC addresses and RouterOS recommends the same version. |
| RouterOS text export | Full configuration export with sensitive values explicitly included. | Plain text may contain credentials and keys. Encrypt at rest; do not attach it to an issue or PR. It does not include system-user passwords, installed certificates, or SSH keys. |
| RouterOS certificate archive | Passphrase-protected export of the VPN server certificate/private key and any required CA material. | Keep passphrase separately. Certificate export requires the RouterOS `sensitive` policy. Do not assume the text export or a successful binary backup proves the separate key is recoverable. |
| Portal database | A consistent copy of the complete `portal-data` mount, including `portal.sqlite` and any SQLite sidecar files. | First cleanly disable the app so SQLite closes; copy the entire volume, not just the main database file while the app is running. Preserve source files. |
| Portal profile key | Exact mounted `PROFILE_ENCRYPTION_KEY_FILE` bytes if optional device-certificate/profile storage is enabled. | Default password-only deployments do not need this key. If the feature was enabled, restoring the database without this key does not recover encrypted private keys. |
| Portal TLS material | Existing portal private key and certificate, or a separately documented reissuance plan. | Keep private keys outside the repository. This is separate from the RouterOS VPN certificate. |

For the accepted RouterOS 7.25 target, backup/export behavior is described in the versioned official [Backup](https://manual.mikrotik.com/docs/7.25/getting-started/configuration-management/backup/), [Configuration Management](https://manual.mikrotik.com/docs/7.25/getting-started/configuration-management/), and [Certificates](https://manual.mikrotik.com/docs/7.25/authentication-authorization-accounting/certificates/) references. RouterOS documents binary backups as same-device restores and recommends the same RouterOS version. Plain-text export omits system passwords, installed certificates, and SSH keys; private certificate keys need their own protected export. Do not treat a newer manual or an x86 emulator as proof of hardware restore compatibility.

## Capture and transfer safeguards

1. Record the intended target with a private local alias, board model, architecture, exact RouterOS version, portal source revision, and immutable image digest. Do not use a router address, serial, DNS name, user name, password, certificate subject, or other identifying secret in the alias or receipt.
2. Choose a new timestamped bundle directory and unique RouterOS filenames. Check that each name is unused before starting. Never overwrite an earlier artifact. If a command or transfer times out, inspect both ends and compare byte counts and hashes; do not retry into the same name or infer success from a lost response. Start a new unique name for a retry.
3. Encrypt the private bundle at rest before it leaves the router administrator's custody. Use SFTP or WinBox/WebFig file transfer over a trusted management path. Do not place artifacts in the repository, a GitHub issue, CI logs, Ruflo memory, or a shared build directory.
4. For the portal database, first identify the actual deployment and persistent mount. For RouterOS Apps, inspect the selected `/app` definition and its container/mount references. For directly managed containers, inspect the selected `/container` and `/container/mounts` definitions instead; do not assume an Apps installation. In an authorized maintenance window, stop the portal cleanly, confirm it is stopped, and copy the complete data directory with all files. Preserve source files, other services and existing backup/cache resources. Do not run `/app/cleanup`. Start the portal again and confirm `/readyz` returns HTTP 200. This brief portal stop is distinct from router reboot, fault injection or restore.
5. Independently hash each source and transferred file with SHA-256 and compare exact sizes before creating a receipt. A partial transfer, extra file, missing file, or hash mismatch means the bundle is incomplete; retain the partial artifact under its unique name and restart with a fresh name.

The receipt helper only inventories files already captured. From a private, encrypted recovery directory outside the repository, label the artifact roles and create a receipt:

```text
python scripts/recovery/receipt.py create --bundle <private-bundle> --target-label lab-router-a --board-name <board-model> --architecture arm64 --routeros-version <exact-version> --portal-image-digest sha256:<64-hex-digest> --source-revision <full-git-object-id> --captured-utc <UTC-time-from-RouterOS-file-record> --artifact routeros_backup=routeros/backup.backup --artifact routeros_export=routeros/export.rsc --artifact routeros_certificates=routeros/certificates.p12 --artifact portal_sqlite=portal/portal.sqlite
```

If optional profile encryption was enabled, also pass `--profile-key-required --artifact portal_profile_key=portal/profile-encryption-key`. Verify the receipt using the expected target, version, candidate, and key requirement:

```text
python scripts/recovery/receipt.py verify --bundle <private-bundle> --target-label lab-router-a --board-name <board-model> --architecture arm64 --routeros-version <exact-version> --portal-image-digest sha256:<64-hex-digest> --source-revision <full-git-object-id>
```

The helper refuses collisions, unfinished-transfer filenames, symbolic links/Windows reparse points (including ancestor junctions), changed/missing/extra files, stale backup timestamps, and mismatched target/version/candidate metadata. File opens are nonblocking/no-follow where supported, followed by descriptor identity/type checks. Malformed receipt types, duplicate JSON fields, repeated artifact-role paths and non-boolean key flags fail closed. It emits a private manifest of file paths, sizes, and hashes. The helper does not encrypt, sign, transfer, or restore artifacts; a receipt can be rewritten with its bundle, so independently preserve the receipt SHA-256 in the private recovery record. Never publish raw files or hashes derived from secrets where they could enable guessing attacks.

## Local SQLite recovery fixture check

For a previously quiesced single-file SQLite fixture, use a fresh destination outside every Git checkout. On Windows, first place its parent in private custody with an owner-only ACL; Unix creation modes do not configure Windows ACLs. Supply the independently recorded source hash and migrations from the selected published Linux source:

```text
python scripts/recovery/local_restore.py --source <private-offline-portal.sqlite> --expected-sha256 <64-hex-digest> --destination <new-private-directory> --migration-dir migrations
```

The checker refuses existing destinations and SQLite sidecars, checks the expected hash before copying, retains a failed partial destination rather than deleting it, and compares source/copy hashes. It runs SQLite integrity/foreign-key checks, SQLx migration checksums and in-memory owner/client record comparison. Migration CRLF is normalized to the LF bytes used by published Linux images. Credential values and derived account hashes are not emitted. A source containing WAL/SHM/journal sidecars needs the complete-volume restore procedure above; this checker does not reconstruct or discard them.

This command does not establish that its input was captured consistently, authenticate an unsigned hash, start the portal, restore RouterOS, validate encrypted profile data or emulate physical power loss. Its output explicitly records `scope=local-file-only`, `routeros_restore_tested=false` and `physical_power_loss_tested=false`.

## Isolated restore acceptance

Run this only on a spare device of the compatible hardware model, isolated from production LAN/WAN and any network where duplicated MAC addresses or restored routes could affect traffic. Record lab target/version/candidate identity before restore. Require a newly verified backup set and a clean, isolated, powered, and reachable lab target before every run.

1. Recheck all receipt values and artifact hashes. Confirm the lab board and RouterOS version match the bundle, and that the image digest and source revision are the exact candidate being accepted.
2. Restore the encrypted RouterOS binary backup to the lab device and allow its documented reboot to finish. Recreate any items that the selected backup/export path does not carry, including system access credentials or separately exported certificates as applicable. Keep the lab isolated because MAC addresses, VPN identities, and routes can be duplicated.
3. Restore the certificate/key material and verify the VPN server certificate chain and private-key match without printing key bytes. Verify OpenVPN listener/cipher/transport settings by readback.
4. Restore the portal data volume and any required profile-encryption key before starting the exact candidate image. Run SQLite `PRAGMA integrity_check` and `PRAGMA foreign_key_check` on the restored database. Verify the app schema, owner/client inventory, and encrypted profile-key recovery without exposing credentials. Redis sessions may be lost; require users to sign in again.
5. Verify health/readiness, create a disposable lab VPN client, import its profile, establish a tunnel, then revoke the disposable account and confirm a fresh reconnect is rejected. Delete only test artifacts/accounts created in the lab.
6. Separately test an abrupt power-loss scenario on the lab device, then repeat receipt verification, RouterOS boot, volume recovery, SQLite checks, key recovery, and app readiness. A clean restart is not power-loss evidence.

## Failure cases and limits

- Confirm a pre-existing artifact and receipt are never replaced. Verify a new unique name is used after a collision.
- Truncate a copied file, omit a file, add an unlisted file, alter a byte, and create an unfinished `.partial` transfer; verification must fail without showing artifact contents.
- Verify a receipt against a wrong target alias, board/version, source revision, image digest, stale timestamp, or missing profile key; each must fail closed.
- Review verbose RouterOS/app logs and container crash handling privately. Do not save raw output in the bundle receipt or public repository.
- Test malformed, passwordless, wrong-version, and incompatible-hardware restore failures on the isolated lab device. Preserve the last known-good lab backup; never experiment on production.

The automated Python tests use synthetic files only. They validate manifest integrity, local SQLite copies and rejection paths, not RouterOS backup semantics, certificate/key decryption, SQLite restoration on RouterOS storage, actual hardware compatibility, or power-loss recovery.

## Recorded local acceptance and remaining hardware work

A private retained, stopped pre-update SQLite copy passed local file restoration, integrity/foreign-key checks, selected-source migration checksums and owner/client record preservation. It was not a new capture of the actively written database and was not restored into production.

A separate authorized encrypted export of the selected VPN server certificate/private key passed two-transfer size/hash comparison, private passphrase recovery under the current Windows user, decryption, private/public-key matching and challenge signature verification. Missing/wrong passphrases and a modified archive were rejected. The unique RouterOS export file was removed after verified transfer; encrypted artifacts and protected passphrase custody remain private and outside Git. Windows-user-bound passphrase recovery is not portable key escrow or RouterOS import/restore proof. Portal TLS/profile-vault key recovery is a separate requirement when applicable.

No compatible spare router was available at this checkpoint. An x86 CHR emulator would not prove restoration of an ARM64 hardware backup to the supported device, and a clean restart is not physical power-loss acceptance. Issue #1049 tracks recovery follow-up; issue #200 retains the broader recovery boundary. The owner later reported successful iPhone and macOS VPN use, and #1082 was closed on that basis. No production restore or abrupt power-loss test was performed for this checkpoint.
