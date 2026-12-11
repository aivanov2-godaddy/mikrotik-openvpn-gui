//! Authenticated encryption and account-scoped storage for issued VPN profiles.
//!
//! The key is supplied by the deployment as a mounted 32-byte secret file. The
//! profile bytes are encrypted before SQLite sees them, and immutable account
//! and device IDs are included as AES-GCM associated data.

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use sqlx::{FromRow, SqlitePool};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const KEY_LEN: usize = 32;
const KEY_VERSION: i64 = 1;
const PROFILE_LIMIT: usize = 256 * 1024;
const ISSUANCE_MATERIAL_LIMIT: usize = 8 * 1024;
const TAG_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum ProfileVaultError {
    #[error("profile encryption key must contain exactly 32 bytes")]
    InvalidKey,
    #[error("profile account or device identity is invalid")]
    InvalidIdentity,
    #[error("profile exceeds the size limit")]
    TooLarge,
    #[error("profile encryption failed")]
    EncryptionFailed,
    #[error("stored profile could not be authenticated")]
    AuthenticationFailed,
    #[error("stored profile version is unsupported")]
    UnsupportedVersion,
    #[error("device is not eligible to store a profile")]
    DeviceNotEligible,
    #[error("profile was not found for this active device")]
    NotFound,
    #[error("pending issuance material was not found")]
    IssuanceMaterialNotFound,
    #[error("pending issuance material is invalid")]
    InvalidIssuanceMaterial,
    #[error("profile database operation failed")]
    Database(#[from] sqlx::Error),
}

/// Ciphertext returned by the vault. Its bytes do not contain the plaintext.
pub struct EncryptedProfile {
    pub nonce: Vec<u8>,
    pub ciphertext: Zeroizing<Vec<u8>>,
    pub key_version: i64,
}

/// A pending issuance's public CSR and zeroizing matching private key.
///
/// The CSR is public and stored as text. The private key is decrypted only for
/// the short-lived issuance attempt and is zeroized when this value is dropped.
pub struct PendingIssuanceMaterial {
    csr_pem: String,
    private_key_pem: Zeroizing<Vec<u8>>,
    sign_requested: bool,
}

impl PendingIssuanceMaterial {
    pub fn csr_pem(&self) -> &str {
        &self.csr_pem
    }

    pub fn unencrypted_private_key_pem(&self) -> Result<&str, ProfileVaultError> {
        std::str::from_utf8(&self.private_key_pem)
            .map_err(|_| ProfileVaultError::InvalidIssuanceMaterial)
    }

    pub fn sign_requested(&self) -> bool {
        self.sign_requested
    }
}

/// AES-256-GCM key held in zeroizing memory for the process lifetime.
pub struct ProfileVault {
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl ProfileVault {
    pub fn new(key_bytes: &[u8]) -> Result<Self, ProfileVaultError> {
        let key =
            <[u8; KEY_LEN]>::try_from(key_bytes).map_err(|_| ProfileVaultError::InvalidKey)?;
        Ok(Self {
            key: Zeroizing::new(key),
        })
    }

    /// Encrypt a complete `.ovpn` document. The input buffer is zeroized when
    /// this function returns, including when validation or encryption fails.
    pub fn encrypt(
        &self,
        account_id: &str,
        device_id: &str,
        profile: Zeroizing<Vec<u8>>,
    ) -> Result<EncryptedProfile, ProfileVaultError> {
        validate_identity(account_id)?;
        validate_identity(device_id)?;
        if profile.is_empty() || profile.len() > PROFILE_LIMIT {
            return Err(ProfileVaultError::TooLarge);
        }

        let aad = associated_data(account_id, device_id)?;
        self.seal(aad, profile)
    }

    /// Authenticate and decrypt a profile only for its original account and
    /// device pair. The returned plaintext is zeroized when dropped.
    pub fn decrypt(
        &self,
        account_id: &str,
        device_id: &str,
        encrypted: EncryptedProfile,
    ) -> Result<Zeroizing<Vec<u8>>, ProfileVaultError> {
        validate_identity(account_id)?;
        validate_identity(device_id)?;
        if encrypted.key_version != KEY_VERSION {
            return Err(ProfileVaultError::UnsupportedVersion);
        }
        if encrypted.nonce.len() != NONCE_LEN
            || encrypted.ciphertext.len() < TAG_LEN
            || encrypted.ciphertext.len() > PROFILE_LIMIT + TAG_LEN
        {
            return Err(ProfileVaultError::AuthenticationFailed);
        }

        let nonce_bytes: [u8; NONCE_LEN] = encrypted
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| ProfileVaultError::AuthenticationFailed)?;
        let aad = associated_data(account_id, device_id)?;
        let key = self.crypto_key()?;
        let mut plaintext = encrypted.ciphertext;
        let plaintext_len = {
            let opened = key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(aad.as_slice()),
                    &mut plaintext,
                )
                .map_err(|_| ProfileVaultError::AuthenticationFailed)?;
            opened.len()
        };
        plaintext.truncate(plaintext_len);
        Ok(plaintext)
    }

    /// Encrypt the unencrypted client private key under an operation-specific
    /// authenticated context before the CSR is sent to RouterOS.
    pub fn encrypt_issuance_key(
        &self,
        account_id: &str,
        device_id: &str,
        operation_id: &str,
        csr_pem: &str,
        private_key_pem: Zeroizing<Vec<u8>>,
    ) -> Result<EncryptedProfile, ProfileVaultError> {
        if private_key_pem.is_empty() || private_key_pem.len() > ISSUANCE_MATERIAL_LIMIT {
            return Err(ProfileVaultError::InvalidIssuanceMaterial);
        }
        if !valid_csr_pem(csr_pem) {
            return Err(ProfileVaultError::InvalidIssuanceMaterial);
        }
        let aad = issuance_key_associated_data(account_id, device_id, operation_id, csr_pem)?;
        self.seal(aad, private_key_pem)
    }

    /// Decrypt a staged private key only for its original account, device, and
    /// issuance operation.
    pub fn decrypt_issuance_key(
        &self,
        account_id: &str,
        device_id: &str,
        operation_id: &str,
        csr_pem: &str,
        encrypted: EncryptedProfile,
    ) -> Result<Zeroizing<Vec<u8>>, ProfileVaultError> {
        if !valid_csr_pem(csr_pem) {
            return Err(ProfileVaultError::InvalidIssuanceMaterial);
        }
        let aad = issuance_key_associated_data(account_id, device_id, operation_id, csr_pem)?;
        self.open(aad, encrypted, ISSUANCE_MATERIAL_LIMIT)
    }

    fn seal(
        &self,
        aad: Zeroizing<Vec<u8>>,
        mut plaintext: Zeroizing<Vec<u8>>,
    ) -> Result<EncryptedProfile, ProfileVaultError> {
        // aws-lc-rs appends the GCM tag by extending the Vec. Reserve that
        // space before copying so it cannot reallocate and free an unwiped
        // plaintext allocation during encryption.
        let mut ciphertext = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
        ciphertext.extend_from_slice(&plaintext);
        plaintext.as_mut_slice().zeroize();

        let mut nonce_bytes = [0; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| ProfileVaultError::EncryptionFailed)?;
        let key = self.crypto_key()?;
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad.as_slice()),
            &mut *ciphertext,
        )
        .map_err(|_| ProfileVaultError::EncryptionFailed)?;

        Ok(EncryptedProfile {
            nonce: nonce_bytes.to_vec(),
            ciphertext,
            key_version: KEY_VERSION,
        })
    }

    fn open(
        &self,
        aad: Zeroizing<Vec<u8>>,
        encrypted: EncryptedProfile,
        plaintext_limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ProfileVaultError> {
        if encrypted.key_version != KEY_VERSION {
            return Err(ProfileVaultError::UnsupportedVersion);
        }
        if encrypted.nonce.len() != NONCE_LEN
            || encrypted.ciphertext.len() < TAG_LEN
            || encrypted.ciphertext.len() > plaintext_limit + TAG_LEN
        {
            return Err(ProfileVaultError::AuthenticationFailed);
        }

        let nonce_bytes: [u8; NONCE_LEN] = encrypted
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| ProfileVaultError::AuthenticationFailed)?;
        let key = self.crypto_key()?;
        let mut plaintext = encrypted.ciphertext;
        let plaintext_len = {
            let opened = key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(aad.as_slice()),
                    &mut plaintext,
                )
                .map_err(|_| ProfileVaultError::AuthenticationFailed)?;
            opened.len()
        };
        plaintext.truncate(plaintext_len);
        Ok(plaintext)
    }

    fn crypto_key(&self) -> Result<LessSafeKey, ProfileVaultError> {
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key[..])
            .map_err(|_| ProfileVaultError::EncryptionFailed)?;
        Ok(LessSafeKey::new(unbound))
    }
}

/// Persist issuance recovery material only for the matching pending operation.
/// The CSR is public; the matching private key is encrypted before SQLite sees
/// it. `sign_requested` is initially false and is atomically set before the
/// first RouterOS signing request to prevent duplicate signing after a timeout.
pub async fn store_pending_issuance_material(
    database: &SqlitePool,
    vault: &ProfileVault,
    account_id: &str,
    device_id: &str,
    operation_id: &str,
    csr: &crate::device_profile::ClientCsr,
) -> Result<(), ProfileVaultError> {
    let csr_pem = csr.csr_pem();
    let private_key_pem = csr.unencrypted_private_key_pem();
    let expected_common_name =
        crate::device_profile::issuance_common_name(account_id, device_id, operation_id);
    if !valid_csr_pem(csr_pem)
        || !valid_private_key_pem(private_key_pem)
        || csr.common_name() != expected_common_name
    {
        return Err(ProfileVaultError::InvalidIssuanceMaterial);
    }
    let encrypted = vault.encrypt_issuance_key(
        account_id,
        device_id,
        operation_id,
        csr_pem,
        Zeroizing::new(private_key_pem.as_bytes().to_vec()),
    )?;
    let result = sqlx::query(
        "INSERT INTO vpn_device_issuance_material \
            (device_id, operation_id, csr_pem, nonce, ciphertext, key_version, sign_requested) \
         SELECT id, ?, ?, ?, ?, ?, 0 FROM vpn_device \
         WHERE id = ? AND account_id = ? AND status = 'pending' AND operation_id = ?",
    )
    .bind(operation_id)
    .bind(csr_pem)
    .bind(&encrypted.nonce)
    .bind(&encrypted.ciphertext[..])
    .bind(encrypted.key_version)
    .bind(device_id)
    .bind(account_id)
    .bind(operation_id)
    .execute(database)
    .await?;

    if result.rows_affected() != 1 {
        return Err(ProfileVaultError::DeviceNotEligible);
    }
    Ok(())
}

/// Load staged issuance material only for the exact pending account/device/
/// operation tuple. The private key is authenticated and returned zeroizing.
pub async fn load_pending_issuance_material(
    database: &SqlitePool,
    vault: &ProfileVault,
    account_id: &str,
    device_id: &str,
    operation_id: &str,
) -> Result<PendingIssuanceMaterial, ProfileVaultError> {
    #[derive(FromRow)]
    struct StoredIssuanceMaterial {
        csr_pem: String,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        key_version: i64,
        sign_requested: i64,
    }

    let stored = sqlx::query_as::<_, StoredIssuanceMaterial>(
        "SELECT material.csr_pem, material.nonce, material.ciphertext, \
                material.key_version, material.sign_requested \
         FROM vpn_device_issuance_material AS material \
         INNER JOIN vpn_device AS device ON device.id = material.device_id \
         WHERE device.id = ? AND device.account_id = ? AND device.status = 'pending' \
           AND device.operation_id = ? AND material.operation_id = ?",
    )
    .bind(device_id)
    .bind(account_id)
    .bind(operation_id)
    .bind(operation_id)
    .fetch_optional(database)
    .await?
    .ok_or(ProfileVaultError::IssuanceMaterialNotFound)?;

    if !valid_csr_pem(&stored.csr_pem) {
        return Err(ProfileVaultError::InvalidIssuanceMaterial);
    }
    let private_key_pem = vault.decrypt_issuance_key(
        account_id,
        device_id,
        operation_id,
        &stored.csr_pem,
        EncryptedProfile {
            nonce: stored.nonce,
            ciphertext: Zeroizing::new(stored.ciphertext),
            key_version: stored.key_version,
        },
    )?;
    if !std::str::from_utf8(&private_key_pem).is_ok_and(valid_private_key_pem) {
        return Err(ProfileVaultError::InvalidIssuanceMaterial);
    }

    Ok(PendingIssuanceMaterial {
        csr_pem: stored.csr_pem,
        private_key_pem,
        sign_requested: stored.sign_requested == 1,
    })
}

/// Atomically claim the exact staged CSR before sending a signing request. The
/// CSR predicate prevents a caller holding stale material from claiming a
/// replacement row under the same operation. A retry that finds this set must
/// reconcile RouterOS by the unique CSR common name and must not send again.
pub async fn mark_pending_sign_requested(
    database: &SqlitePool,
    account_id: &str,
    device_id: &str,
    operation_id: &str,
    csr_pem: &str,
) -> Result<bool, ProfileVaultError> {
    if !valid_csr_pem(csr_pem) {
        return Err(ProfileVaultError::InvalidIssuanceMaterial);
    }
    let result = sqlx::query(
        "UPDATE vpn_device_issuance_material SET sign_requested = 1 \
         WHERE device_id = ? AND operation_id = ? AND csr_pem = ? AND sign_requested = 0 \
           AND EXISTS (SELECT 1 FROM vpn_device WHERE id = ? AND account_id = ? \
                       AND status = 'pending' AND operation_id = ?)",
    )
    .bind(device_id)
    .bind(operation_id)
    .bind(csr_pem)
    .bind(device_id)
    .bind(account_id)
    .bind(operation_id)
    .execute(database)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Delete staged key material only before a RouterOS signing request is
/// claimed. Once claimed, retain it until reconciliation transitions the device
/// out of `pending`; a timeout cannot prove that the router did not sign it.
pub async fn delete_pending_issuance_material(
    database: &SqlitePool,
    account_id: &str,
    device_id: &str,
    operation_id: &str,
) -> Result<bool, ProfileVaultError> {
    let result = sqlx::query(
        "DELETE FROM vpn_device_issuance_material \
         WHERE device_id = ? AND operation_id = ? AND sign_requested = 0 \
           AND EXISTS (SELECT 1 FROM vpn_device WHERE id = ? AND account_id = ? \
                       AND operation_id = ?)",
    )
    .bind(device_id)
    .bind(operation_id)
    .bind(device_id)
    .bind(account_id)
    .bind(operation_id)
    .execute(database)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Save an encrypted profile only while the matching certificate-backed
/// device reservation is still pending. The caller must transition it to
/// `active` only after this succeeds.
pub async fn store_pending_profile(
    database: &SqlitePool,
    vault: &ProfileVault,
    account_id: &str,
    device_id: &str,
    operation_id: &str,
    profile: crate::profile::ValidatedProfile,
) -> Result<(), ProfileVaultError> {
    let encrypted = vault.encrypt(account_id, device_id, profile.into_bytes())?;
    let result = sqlx::query(
        "INSERT INTO vpn_device_profile (device_id, nonce, ciphertext, key_version) \
         SELECT id, ?, ?, ? FROM vpn_device \
         WHERE id = ? AND account_id = ? AND status = 'pending' AND operation_id = ? \
           AND certificate_id IS NOT NULL AND certificate_fingerprint IS NOT NULL",
    )
    .bind(&encrypted.nonce)
    .bind(&encrypted.ciphertext[..])
    .bind(encrypted.key_version)
    .bind(device_id)
    .bind(account_id)
    .bind(operation_id)
    .execute(database)
    .await?;

    if result.rows_affected() != 1 {
        return Err(ProfileVaultError::DeviceNotEligible);
    }
    Ok(())
}

/// Load and decrypt a profile only while its matching issuance operation is
/// still pending. This lets issuance retries verify stored ciphertext before
/// activating the device.
pub async fn load_pending_profile(
    database: &SqlitePool,
    vault: &ProfileVault,
    account_id: &str,
    device_id: &str,
    operation_id: &str,
) -> Result<Zeroizing<Vec<u8>>, ProfileVaultError> {
    #[derive(FromRow)]
    struct StoredProfile {
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        key_version: i64,
    }

    let stored = sqlx::query_as::<_, StoredProfile>(
        "SELECT profile.nonce, profile.ciphertext, profile.key_version \
         FROM vpn_device_profile AS profile \
         INNER JOIN vpn_device AS device ON device.id = profile.device_id \
         INNER JOIN vpn_account AS account \
             ON account.account_id = device.account_id AND account.status = 'active' \
         WHERE device.id = ? AND device.account_id = ? AND device.status = 'pending' \
             AND device.operation_id = ?",
    )
    .bind(device_id)
    .bind(account_id)
    .bind(operation_id)
    .fetch_optional(database)
    .await?
    .ok_or(ProfileVaultError::NotFound)?;

    vault.decrypt(
        account_id,
        device_id,
        EncryptedProfile {
            nonce: stored.nonce,
            ciphertext: Zeroizing::new(stored.ciphertext),
            key_version: stored.key_version,
        },
    )
}

/// Load and decrypt only a profile belonging to the active authenticated
/// account. The query also makes pending/revoking/revoked devices unavailable.
pub async fn load_active_profile(
    database: &SqlitePool,
    vault: &ProfileVault,
    account_id: &str,
    device_id: &str,
) -> Result<Zeroizing<Vec<u8>>, ProfileVaultError> {
    #[derive(FromRow)]
    struct StoredProfile {
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        key_version: i64,
    }

    let stored = sqlx::query_as::<_, StoredProfile>(
        "SELECT profile.nonce, profile.ciphertext, profile.key_version \
         FROM vpn_device_profile AS profile \
         INNER JOIN vpn_device AS device ON device.id = profile.device_id \
         INNER JOIN vpn_account AS account \
             ON account.account_id = device.account_id AND account.status = 'active' \
         WHERE device.id = ? AND device.account_id = ? AND device.status = 'active'",
    )
    .bind(device_id)
    .bind(account_id)
    .fetch_optional(database)
    .await?
    .ok_or(ProfileVaultError::NotFound)?;

    vault.decrypt(
        account_id,
        device_id,
        EncryptedProfile {
            nonce: stored.nonce,
            ciphertext: Zeroizing::new(stored.ciphertext),
            key_version: stored.key_version,
        },
    )
}

fn validate_identity(value: &str) -> Result<(), ProfileVaultError> {
    if value.is_empty()
        || value.len() > 128
        || value.chars().any(|character| character.is_control())
    {
        return Err(ProfileVaultError::InvalidIdentity);
    }
    Ok(())
}

fn associated_data(
    account_id: &str,
    device_id: &str,
) -> Result<Zeroizing<Vec<u8>>, ProfileVaultError> {
    validate_identity(account_id)?;
    validate_identity(device_id)?;

    let mut aad = Zeroizing::new(Vec::with_capacity(16 + account_id.len() + device_id.len()));
    aad.extend_from_slice(b"vpn-profile-v1\0");
    aad.extend_from_slice(&(account_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(account_id.as_bytes());
    aad.extend_from_slice(&(device_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(device_id.as_bytes());
    Ok(aad)
}

fn issuance_key_associated_data(
    account_id: &str,
    device_id: &str,
    operation_id: &str,
    csr_pem: &str,
) -> Result<Zeroizing<Vec<u8>>, ProfileVaultError> {
    validate_identity(account_id)?;
    validate_identity(device_id)?;
    validate_identity(operation_id)?;
    if !valid_csr_pem(csr_pem) {
        return Err(ProfileVaultError::InvalidIssuanceMaterial);
    }

    let mut aad = Zeroizing::new(Vec::with_capacity(
        28 + account_id.len() + device_id.len() + operation_id.len() + csr_pem.len(),
    ));
    aad.extend_from_slice(b"vpn-issuance-key-v1\0");
    for value in [account_id, device_id, operation_id, csr_pem] {
        aad.extend_from_slice(&(value.len() as u32).to_be_bytes());
        aad.extend_from_slice(value.as_bytes());
    }
    Ok(aad)
}

fn valid_csr_pem(value: &str) -> bool {
    value.len() <= ISSUANCE_MATERIAL_LIMIT
        && !value.is_empty()
        && value.is_ascii()
        && value.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n")
        && value.ends_with("-----END CERTIFICATE REQUEST-----\n")
        && !value
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r'))
}

fn valid_private_key_pem(value: &str) -> bool {
    value.len() <= ISSUANCE_MATERIAL_LIMIT
        && value.starts_with("-----BEGIN PRIVATE KEY-----\n")
        && value.ends_with("-----END PRIVATE KEY-----\n")
        && value.is_ascii()
        && !value.contains("ENCRYPTED PRIVATE KEY")
        && !value
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r'))
}

#[cfg(test)]
mod tests {
    use super::{
        ProfileVault, ProfileVaultError, delete_pending_issuance_material, load_active_profile,
        load_pending_issuance_material, load_pending_profile, mark_pending_sign_requested,
        store_pending_issuance_material, store_pending_profile,
    };
    use crate::device_lifecycle::delete_unissued_pending_device;
    use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};
    use zeroize::Zeroizing;

    const KEY: &[u8] = &[0x5a; 32];
    const PROFILE: &[u8] = b"client\nremote vpn.example.test 1194\nauth-user-pass\n";
    const CA_CERT: &[u8] = include_bytes!("../tests/fixtures/profile-test-ca.pem");
    const CLIENT_CERT: &[u8] = include_bytes!("../tests/fixtures/profile-issued-client.pem");
    const CLIENT_KEY: &[u8] = include_bytes!("../tests/fixtures/profile-issued-client-key.pem");

    fn vault() -> ProfileVault {
        ProfileVault::new(KEY).expect("valid test key")
    }

    fn issuance_csr(device_id: &str, operation_id: &str) -> crate::device_profile::ClientCsr {
        let common_name =
            crate::device_profile::issuance_common_name("account-one", device_id, operation_id);
        crate::device_profile::generate_client_csr(&common_name)
            .expect("generated client CSR and key")
    }

    fn assembled_profile() -> crate::profile::ValidatedProfile {
        let options = crate::profile::ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm",
            authentication: "sha256",
            tls_version: "min-1.2",
            client_common_name: "vpn-device-test",
        };
        crate::profile::assemble(
            &options,
            std::str::from_utf8(CA_CERT).unwrap(),
            std::str::from_utf8(CLIENT_CERT).unwrap(),
            std::str::from_utf8(CLIENT_KEY).unwrap(),
        )
        .expect("valid assembled test profile")
    }

    #[test]
    fn encrypts_and_authenticates_the_account_device_pair() {
        let vault = vault();
        let encrypted = vault
            .encrypt(
                "account-one",
                "device-one",
                Zeroizing::new(PROFILE.to_vec()),
            )
            .expect("profile encryption");
        assert_eq!(encrypted.nonce.len(), 12);
        assert_eq!(encrypted.ciphertext.len(), PROFILE.len() + 16);
        assert_eq!(
            vault
                .decrypt("account-one", "device-one", encrypted)
                .expect("profile decrypt")
                .as_slice(),
            PROFILE
        );

        let encrypted = vault
            .encrypt(
                "account-one",
                "device-one",
                Zeroizing::new(PROFILE.to_vec()),
            )
            .expect("second profile encryption");
        assert!(matches!(
            vault.decrypt("account-two", "device-one", encrypted),
            Err(ProfileVaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_tampering_invalid_keys_and_oversized_profiles() {
        assert!(matches!(
            ProfileVault::new(&[1; 31]),
            Err(ProfileVaultError::InvalidKey)
        ));
        assert!(matches!(
            vault().encrypt("account", "device", Zeroizing::new(Vec::new())),
            Err(ProfileVaultError::TooLarge)
        ));

        let active_vault = vault();
        let mut encrypted = active_vault
            .encrypt(
                "account-one",
                "device-one",
                Zeroizing::new(PROFILE.to_vec()),
            )
            .unwrap();
        encrypted.ciphertext[0] ^= 0x80;
        assert!(matches!(
            active_vault.decrypt("account-one", "device-one", encrypted),
            Err(ProfileVaultError::AuthenticationFailed)
        ));

        assert!(matches!(
            ProfileVault::new(KEY).unwrap().encrypt(
                "bad\naccount",
                "device",
                Zeroizing::new(PROFILE.to_vec())
            ),
            Err(ProfileVaultError::InvalidIdentity)
        ));
    }

    async fn database() -> SqlitePool {
        let database = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory SQLite database");
        sqlx::query("PRAGMA foreign_keys = ON")
            .execute(&database)
            .await
            .unwrap();
        sqlx::migrate!().run(&database).await.unwrap();
        sqlx::query(
            "INSERT INTO vpn_account (username, email, password_hash, routeros_id, account_id, status) \
             VALUES ('client', 'client@example.test', 'hash', '*1', 'account-one', 'active')",
        )
        .execute(&database)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO vpn_device \
             (id, account_id, device_name, certificate_id, certificate_fingerprint, status, operation_id) \
             VALUES ('device-one', 'account-one', 'Laptop', 'cert-one', 'sha256:test', 'pending', 'op-one')",
        )
        .execute(&database)
        .await
        .unwrap();
        database
    }

    #[tokio::test]
    async fn stores_only_encrypted_pending_profiles_and_loads_only_active_owner_profiles() {
        let database = database().await;
        let vault = vault();
        let profile = assembled_profile();
        let expected_profile = profile.as_bytes().to_vec();
        store_pending_profile(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
            profile,
        )
        .await
        .expect("store encrypted profile");

        let ciphertext: Vec<u8> = sqlx::query_scalar(
            "SELECT ciphertext FROM vpn_device_profile WHERE device_id = 'device-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert!(
            !ciphertext
                .windows(expected_profile.len())
                .any(|window| window == expected_profile)
        );

        assert_eq!(
            load_pending_profile(&database, &vault, "account-one", "device-one", "op-one")
                .await
                .unwrap()
                .as_slice(),
            expected_profile.as_slice()
        );
        assert!(matches!(
            load_pending_profile(&database, &vault, "account-one", "device-one", "other-op").await,
            Err(ProfileVaultError::NotFound)
        ));

        sqlx::query("UPDATE vpn_device SET status = 'active' WHERE id = 'device-one'")
            .execute(&database)
            .await
            .unwrap();
        assert_eq!(
            load_active_profile(&database, &vault, "account-one", "device-one")
                .await
                .unwrap()
                .as_slice(),
            expected_profile.as_slice()
        );
        assert!(matches!(
            load_active_profile(&database, &vault, "account-two", "device-one").await,
            Err(ProfileVaultError::NotFound)
        ));

        sqlx::query("UPDATE vpn_device SET status = 'revoking' WHERE id = 'device-one'")
            .execute(&database)
            .await
            .unwrap();
        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vpn_device_profile WHERE device_id = 'device-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(remaining, 0);
        assert!(matches!(
            load_active_profile(&database, &vault, "account-one", "device-one").await,
            Err(ProfileVaultError::NotFound)
        ));
    }

    #[tokio::test]
    async fn refuses_to_store_a_profile_for_a_stale_operation() {
        let database = database().await;
        let result = store_pending_profile(
            &database,
            &vault(),
            "account-one",
            "device-one",
            "other-operation",
            assembled_profile(),
        )
        .await;
        assert!(matches!(result, Err(ProfileVaultError::DeviceNotEligible)));
    }

    #[tokio::test]
    async fn stages_an_authenticated_csr_and_private_key_and_marks_signing_once() {
        let database = database().await;
        let vault = vault();
        sqlx::query(
            "UPDATE vpn_device SET certificate_id = NULL, certificate_fingerprint = NULL \
             WHERE id = 'device-one'",
        )
        .execute(&database)
        .await
        .unwrap();
        let csr = issuance_csr("device-one", "op-one");
        let expected_csr = csr.csr_pem().to_owned();
        let expected_key = csr.unencrypted_private_key_pem().as_bytes().to_vec();

        store_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
            &csr,
        )
        .await
        .expect("store encrypted issuance material");

        let (stored_csr, stored_ciphertext): (String, Vec<u8>) = sqlx::query_as(
            "SELECT csr_pem, ciphertext FROM vpn_device_issuance_material \
             WHERE device_id = 'device-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(stored_csr, expected_csr);
        assert!(
            !stored_ciphertext
                .windows(expected_key.len())
                .any(|window| window == expected_key)
        );

        let loaded = load_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
        )
        .await
        .expect("load exact pending material");
        assert_eq!(loaded.csr_pem(), expected_csr);
        assert_eq!(
            loaded.unencrypted_private_key_pem().unwrap().as_bytes(),
            expected_key
        );
        assert!(!loaded.sign_requested());

        assert!(
            mark_pending_sign_requested(
                &database,
                "account-one",
                "device-one",
                "op-one",
                &expected_csr,
            )
            .await
            .unwrap()
        );
        assert!(
            !mark_pending_sign_requested(
                &database,
                "account-one",
                "device-one",
                "op-one",
                &expected_csr,
            )
            .await
            .unwrap()
        );
        assert!(
            load_pending_issuance_material(
                &database,
                &vault,
                "account-one",
                "device-one",
                "op-one",
            )
            .await
            .unwrap()
            .sign_requested()
        );

        assert!(matches!(
            load_pending_issuance_material(
                &database,
                &vault,
                "account-two",
                "device-one",
                "op-one",
            )
            .await,
            Err(ProfileVaultError::IssuanceMaterialNotFound)
        ));
        assert!(
            !delete_pending_issuance_material(
                &database,
                "account-one",
                "device-one",
                "other-operation",
            )
            .await
            .unwrap()
        );
        assert!(
            !delete_pending_issuance_material(&database, "account-one", "device-one", "op-one",)
                .await
                .unwrap()
        );
        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vpn_device_issuance_material WHERE device_id = 'device-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(remaining, 1);
        assert!(
            !delete_unissued_pending_device(&database, "account-one", "device-one", "op-one",)
                .await
                .unwrap()
        );

        sqlx::query(
            "UPDATE vpn_device \
             SET certificate_id = 'cert-one', certificate_fingerprint = 'sha256:test' \
             WHERE id = 'device-one'",
        )
        .execute(&database)
        .await
        .unwrap();
        sqlx::query("UPDATE vpn_device SET status = 'revoking' WHERE id = 'device-one'")
            .execute(&database)
            .await
            .unwrap();
        let remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM vpn_device_issuance_material WHERE device_id = 'device-one'",
        )
        .fetch_one(&database)
        .await
        .unwrap();
        assert_eq!(remaining, 0);
    }

    #[tokio::test]
    async fn allows_pending_material_cleanup_before_signing_is_claimed() {
        let database = database().await;
        let vault = vault();
        sqlx::query(
            "UPDATE vpn_device SET certificate_id = NULL, certificate_fingerprint = NULL \
             WHERE id = 'device-one'",
        )
        .execute(&database)
        .await
        .unwrap();
        let csr = issuance_csr("device-one", "op-one");
        store_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
            &csr,
        )
        .await
        .unwrap();

        assert!(
            delete_pending_issuance_material(&database, "account-one", "device-one", "op-one",)
                .await
                .unwrap()
        );
        assert!(
            delete_unissued_pending_device(&database, "account-one", "device-one", "op-one",)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn stale_loaded_csr_cannot_claim_replacement_material() {
        let database = database().await;
        let vault = vault();
        let first = issuance_csr("device-one", "op-one");
        let stale_csr = first.csr_pem().to_owned();
        let stale_key = first.unencrypted_private_key_pem().to_owned();
        store_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
            &first,
        )
        .await
        .unwrap();

        assert!(
            delete_pending_issuance_material(&database, "account-one", "device-one", "op-one",)
                .await
                .unwrap()
        );
        let replacement = issuance_csr("device-one", "op-one");
        store_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
            &replacement,
        )
        .await
        .unwrap();

        assert!(
            !mark_pending_sign_requested(
                &database,
                "account-one",
                "device-one",
                "op-one",
                &stale_csr,
            )
            .await
            .unwrap()
        );
        assert!(
            mark_pending_sign_requested(
                &database,
                "account-one",
                "device-one",
                "op-one",
                replacement.csr_pem(),
            )
            .await
            .unwrap()
        );
        let staged = load_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
        )
        .await
        .unwrap();
        assert_eq!(staged.csr_pem(), replacement.csr_pem());
        assert_ne!(staged.unencrypted_private_key_pem().unwrap(), stale_key);
        assert_eq!(
            staged.unencrypted_private_key_pem().unwrap(),
            replacement.unencrypted_private_key_pem()
        );
    }

    #[tokio::test]
    async fn binds_the_stored_csr_to_its_encrypted_private_key() {
        let database = database().await;
        let vault = vault();
        let csr = issuance_csr("device-one", "op-one");
        store_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
            &csr,
        )
        .await
        .unwrap();

        let mut tampered_csr = csr.csr_pem().to_owned();
        let first_body_byte = tampered_csr.find('\n').unwrap() + 1;
        let replacement = if tampered_csr.as_bytes()[first_body_byte] == b'A' {
            'B'
        } else {
            'A'
        };
        tampered_csr.replace_range(
            first_body_byte..first_body_byte + 1,
            &replacement.to_string(),
        );
        sqlx::query(
            "UPDATE vpn_device_issuance_material SET csr_pem = ? WHERE device_id = 'device-one'",
        )
        .bind(tampered_csr)
        .execute(&database)
        .await
        .unwrap();
        assert!(matches!(
            load_pending_issuance_material(
                &database,
                &vault,
                "account-one",
                "device-one",
                "op-one",
            )
            .await,
            Err(ProfileVaultError::AuthenticationFailed)
        ));
    }

    #[tokio::test]
    async fn removes_staged_material_when_a_pending_device_leaves_pending() {
        let database = database().await;
        let vault = vault();
        let first = issuance_csr("device-one", "op-one");
        let second = issuance_csr("device-two", "op-two");
        sqlx::query(
            "INSERT INTO vpn_device \
             (id, account_id, device_name, certificate_id, certificate_fingerprint, status, operation_id) \
             VALUES ('device-two', 'account-one', 'Phone', 'cert-two', 'sha256:two', 'pending', 'op-two')",
        )
        .execute(&database)
        .await
        .unwrap();
        store_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-one",
            "op-one",
            &first,
        )
        .await
        .unwrap();
        store_pending_issuance_material(
            &database,
            &vault,
            "account-one",
            "device-two",
            "op-two",
            &second,
        )
        .await
        .unwrap();

        sqlx::query("UPDATE vpn_device SET status = 'active' WHERE id = 'device-one'")
            .execute(&database)
            .await
            .unwrap();
        sqlx::query("UPDATE vpn_device SET status = 'revoking' WHERE id = 'device-two'")
            .execute(&database)
            .await
            .unwrap();
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM vpn_device_issuance_material")
                .fetch_one(&database)
                .await
                .unwrap();
        assert_eq!(remaining, 0);
    }
}
