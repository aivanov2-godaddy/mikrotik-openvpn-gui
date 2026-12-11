//! Bounded, fail-closed validation for self-contained OpenVPN profiles.
//!
//! Profile contents are treated as secrets: callers transfer ownership of a
//! zeroizing buffer, and the validated profile keeps that buffer zeroizing.

use rustls::{
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const MAX_PROFILE_BYTES: usize = 256 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("OpenVPN profile exceeds the size limit")]
    TooLarge,
    #[error("OpenVPN profile is not valid UTF-8")]
    InvalidUtf8,
    #[error("OpenVPN profile must contain exactly one CA, certificate, and key block")]
    MissingOrDuplicateBlock,
    #[error("OpenVPN profile contains an invalid CA or client certificate")]
    InvalidCertificate,
    #[error("OpenVPN profile contains an unsupported or invalid private key")]
    InvalidKey,
    #[error("Encrypted private keys are not supported")]
    EncryptedKey,
    #[error("Client certificate does not match the private key")]
    KeyMismatch,
}

/// A validated profile whose backing bytes are zeroized when dropped.
pub struct ValidatedProfile {
    bytes: Zeroizing<Vec<u8>>,
}

impl ValidatedProfile {
    /// Return the profile bytes for an immediate, non-cached response.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

/// Validate the required inline PEM blocks and cryptographically match the
/// client certificate and private key. The input must already be zeroizing.
pub fn validate(profile: Zeroizing<Vec<u8>>) -> Result<ValidatedProfile, ProfileError> {
    if profile.len() > MAX_PROFILE_BYTES {
        return Err(ProfileError::TooLarge);
    }

    let text = std::str::from_utf8(profile.as_slice()).map_err(|_| ProfileError::InvalidUtf8)?;
    let ca_pem = extract_block(text, "ca")?;
    let cert_pem = extract_block(text, "cert")?;
    let key_pem = extract_block(text, "key")?;

    if is_encrypted_key(key_pem) {
        return Err(ProfileError::EncryptedKey);
    }
    validate_key_pem_shape(key_pem)?;

    let ca_certs = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ProfileError::InvalidCertificate)?;
    if ca_certs.is_empty() {
        return Err(ProfileError::InvalidCertificate);
    }

    let client_certs = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ProfileError::InvalidCertificate)?;
    if client_certs.is_empty() {
        return Err(ProfileError::InvalidCertificate);
    }

    let mut private_key =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| ProfileError::InvalidKey)?;
    let signing_key_result = aws_lc_rs::sign::any_supported_type(&private_key);
    private_key.zeroize();
    let signing_key = signing_key_result.map_err(|_| ProfileError::InvalidKey)?;
    let certified_key = CertifiedKey::new(client_certs, signing_key);
    match certified_key.keys_match() {
        Ok(()) => {}
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => {
            return Err(ProfileError::KeyMismatch);
        }
        Err(_) => return Err(ProfileError::InvalidCertificate),
    }

    Ok(ValidatedProfile { bytes: profile })
}

fn extract_block<'a>(text: &'a str, tag: &str) -> Result<&'a [u8], ProfileError> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut opens = text.match_indices(&open);
    let (start, _) = opens.next().ok_or(ProfileError::MissingOrDuplicateBlock)?;
    if opens.next().is_some() {
        return Err(ProfileError::MissingOrDuplicateBlock);
    }
    let body_start = start + open.len();

    let mut closes = text.match_indices(&close);
    let (end, _) = closes.next().ok_or(ProfileError::MissingOrDuplicateBlock)?;
    if closes.next().is_some() || end <= body_start {
        return Err(ProfileError::MissingOrDuplicateBlock);
    }
    Ok(&text.as_bytes()[body_start..end])
}

fn is_encrypted_key(key_pem: &[u8]) -> bool {
    contains_ascii_case_insensitive(key_pem, b"ENCRYPTED PRIVATE KEY")
        || contains_ascii_case_insensitive(key_pem, b"PROC-TYPE: 4,ENCRYPTED")
        || contains_ascii_case_insensitive(key_pem, b"DEK-INFO:")
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn validate_key_pem_shape(key_pem: &[u8]) -> Result<(), ProfileError> {
    let labels = [
        b"PRIVATE KEY".as_slice(),
        b"RSA PRIVATE KEY".as_slice(),
        b"EC PRIVATE KEY".as_slice(),
    ];
    let mut selected = None;
    for label in labels {
        let begin = [b"-----BEGIN ".as_slice(), label, b"-----"].concat();
        let end = [b"-----END ".as_slice(), label, b"-----"].concat();
        let begin_count = key_pem
            .windows(begin.len())
            .filter(|window| *window == begin)
            .count();
        let end_count = key_pem
            .windows(end.len())
            .filter(|window| *window == end)
            .count();
        if begin_count > 0 || end_count > 0 {
            if begin_count != 1 || end_count != 1 || selected.is_some() {
                return Err(ProfileError::InvalidKey);
            }
            selected = Some((begin, end));
        }
    }
    let (begin, end) = selected.ok_or(ProfileError::InvalidKey)?;
    let begin_at = find_subslice(key_pem, &begin).ok_or(ProfileError::InvalidKey)?;
    let end_at = find_subslice(key_pem, &end).ok_or(ProfileError::InvalidKey)?;
    if end_at <= begin_at + begin.len() {
        return Err(ProfileError::InvalidKey);
    }
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::{ProfileError, validate};
    use zeroize::Zeroizing;

    const CERT: &[u8] = include_bytes!("../tests/fixtures/profile-test-cert.pem");
    const KEY: &[u8] = include_bytes!("../tests/fixtures/profile-test-key.pem");
    const OTHER_KEY: &[u8] = include_bytes!("../tests/fixtures/profile-other-key.pem");

    fn profile(key: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut bytes = b"client\nremote vpn.wanted.sx 1194\n<ca>\n".to_vec();
        bytes.extend_from_slice(CERT);
        bytes.extend_from_slice(b"</ca>\n<cert>\n");
        bytes.extend_from_slice(CERT);
        bytes.extend_from_slice(b"</cert>\n<key>\n");
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(b"</key>\n");
        Zeroizing::new(bytes)
    }

    #[test]
    fn accepts_matching_unencrypted_embedded_profile() {
        let validated = validate(profile(KEY)).expect("test profile should validate");
        assert!(validated.as_bytes().starts_with(b"client\n"));
    }

    #[test]
    fn rejects_missing_or_duplicate_required_blocks() {
        let missing = Zeroizing::new(b"client\n<cert>x</cert><key>x</key>".to_vec());
        assert!(matches!(
            validate(missing),
            Err(ProfileError::MissingOrDuplicateBlock)
        ));

        let mut duplicate = profile(KEY).to_vec();
        duplicate.extend_from_slice(b"<key>duplicate</key>");
        assert!(matches!(
            validate(Zeroizing::new(duplicate)),
            Err(ProfileError::MissingOrDuplicateBlock)
        ));
    }

    #[test]
    fn rejects_profiles_over_the_bound() {
        let mut bytes = profile(KEY).to_vec();
        bytes.resize(256 * 1024 + 1, b' ');
        assert!(matches!(
            validate(Zeroizing::new(bytes)),
            Err(ProfileError::TooLarge)
        ));
    }

    #[test]
    fn rejects_mismatched_certificate_and_key() {
        assert!(matches!(
            validate(profile(OTHER_KEY)),
            Err(ProfileError::KeyMismatch)
        ));
    }

    #[test]
    fn rejects_encrypted_and_malformed_private_keys() {
        let encrypted = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nZmFrZQ==\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(matches!(
            validate(profile(encrypted)),
            Err(ProfileError::EncryptedKey)
        ));

        let legacy_encrypted = b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nZmFrZQ==\n-----END RSA PRIVATE KEY-----\n";
        assert!(matches!(
            validate(profile(legacy_encrypted)),
            Err(ProfileError::EncryptedKey)
        ));

        let malformed = b"-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n";
        assert!(matches!(
            validate(profile(malformed)),
            Err(ProfileError::InvalidKey)
        ));
    }
}
