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
use x509_parser::parse_x509_certificate as parse_der_certificate;
use zeroize::{Zeroize, Zeroizing};

const MAX_PROFILE_BYTES: usize = 256 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("OpenVPN profile exceeds the size limit")]
    TooLarge,
    #[error("OpenVPN profile server address is invalid")]
    InvalidRemoteAddress,
    #[error("OpenVPN profile credentials are not compatible with inline authentication")]
    InvalidCredentials,
    #[error("OpenVPN server transport is unsupported")]
    UnsupportedTransport,
    #[error("OpenVPN server mode is unsupported")]
    UnsupportedMode,
    #[error("OpenVPN server cipher settings are unsupported")]
    UnsupportedCipher,
    #[error("OpenVPN server authentication settings are unsupported")]
    UnsupportedAuthentication,
    #[error("OpenVPN server TLS version is unsupported")]
    UnsupportedTlsVersion,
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
    #[error("Client certificate is not issued by the configured CA")]
    InvalidCertificateChain,
    #[error("Client certificate is not currently valid")]
    InvalidCertificateValidity,
    #[error("Client certificate is not constrained for VPN client authentication")]
    InvalidCertificateUsage,
    #[error("Client certificate identity does not match the device")]
    CertificateIdentityMismatch,
}

/// RouterOS settings needed to build a self-contained client profile.
pub(crate) struct ProfileOptions<'a> {
    pub remote_address: &'a str,
    pub port: u16,
    pub protocol: &'a str,
    pub mode: &'a str,
    pub cipher: &'a str,
    pub authentication: &'a str,
    pub tls_version: &'a str,
    pub client_common_name: &'a str,
}

/// A validated profile whose backing bytes are zeroized when dropped.
pub struct ValidatedProfile {
    bytes: Zeroizing<Vec<u8>>,
}

/// Return whether the RouterOS server settings can be represented safely by
/// the local profile assembler. `tls-version=any` is intentionally excluded so
/// generated client profiles never inherit a server policy below TLS 1.2.
pub(crate) fn server_settings_supported(
    protocol: &str,
    mode: &str,
    cipher: &str,
    authentication: &str,
    tls_version: &str,
) -> bool {
    let protocol_supported = matches!(protocol.to_ascii_lowercase().as_str(), "tcp" | "udp");
    let tls_supported =
        !tls_version.eq_ignore_ascii_case("any") && tls_profile_settings(tls_version).is_ok();
    protocol_supported
        && mode.eq_ignore_ascii_case("ip")
        && tls_supported
        && select_crypto(
            &split_routeros_values(cipher),
            &split_routeros_values(authentication),
        )
        .is_ok()
}

impl ValidatedProfile {
    /// Return the profile bytes for an immediate, non-cached response.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Transfer the validated secret buffer to an immediate downstream
    /// operation. The returned bytes remain zeroizing.
    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.bytes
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

/// Assemble a profile from verified RouterOS server settings and certificate
/// material. The returned bytes and the temporary private-key copy are held in
/// zeroizing buffers. The client certificate must be current, directly signed
/// by the supplied CA, intended for client authentication, and match the
/// expected device common name.
pub(crate) fn assemble(
    options: &ProfileOptions<'_>,
    ca_pem: &str,
    client_certificate_pem: &str,
    private_key_pem: &str,
) -> Result<ValidatedProfile, ProfileError> {
    if !valid_remote_address(options.remote_address) || options.port == 0 {
        return Err(ProfileError::InvalidRemoteAddress);
    }
    let protocol = match options.protocol.to_ascii_lowercase().as_str() {
        "tcp" => "tcp-client",
        "udp" => "udp",
        _ => return Err(ProfileError::UnsupportedTransport),
    };
    if !options.mode.eq_ignore_ascii_case("ip") {
        return Err(ProfileError::UnsupportedMode);
    }

    let cipher_values = split_routeros_values(options.cipher);
    let auth_values = split_routeros_values(options.authentication);
    let (cipher, auth) = select_crypto(&cipher_values, &auth_values)?;
    let tls_settings = tls_profile_settings(options.tls_version)?;
    verify_issued_client_certificate(
        ca_pem.as_bytes(),
        client_certificate_pem.as_bytes(),
        options.client_common_name,
    )?;

    let fixed_header_bytes = 512usize;
    let total_size = fixed_header_bytes
        .saturating_add(options.remote_address.len().saturating_mul(2))
        .saturating_add(ca_pem.len())
        .saturating_add(client_certificate_pem.len())
        .saturating_add(private_key_pem.len())
        .saturating_add(tls_settings.len());
    if total_size > MAX_PROFILE_BYTES {
        return Err(ProfileError::TooLarge);
    }

    let mut profile = Zeroizing::new(Vec::with_capacity(total_size));
    profile.extend_from_slice(b"client\ndev tun\nproto ");
    profile.extend_from_slice(protocol.as_bytes());
    profile.extend_from_slice(b"\nremote ");
    profile.extend_from_slice(options.remote_address.as_bytes());
    profile.extend_from_slice(b" ");
    profile.extend_from_slice(options.port.to_string().as_bytes());
    profile.extend_from_slice(
        b"\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nauth-user-pass\nremote-cert-tls server\nverify-x509-name ",
    );
    profile.extend_from_slice(options.remote_address.as_bytes());
    profile.extend_from_slice(b" name\n");
    profile.extend_from_slice(b"cipher ");
    profile.extend_from_slice(cipher.as_bytes());
    profile.extend_from_slice(b"\ndata-ciphers ");
    profile.extend_from_slice(cipher.as_bytes());
    profile.extend_from_slice(b"\nauth ");
    profile.extend_from_slice(auth.as_bytes());
    profile.push(b'\n');
    profile.extend_from_slice(tls_settings.as_bytes());
    profile.extend_from_slice(b"verb 3\n<ca>\n");
    append_pem(&mut profile, ca_pem);
    profile.extend_from_slice(b"</ca>\n<cert>\n");
    append_pem(&mut profile, client_certificate_pem);
    profile.extend_from_slice(b"</cert>\n<key>\n");
    append_pem(&mut profile, private_key_pem);
    profile.extend_from_slice(b"</key>\n");

    validate(profile)
}

/// Assemble a password-authenticated OpenVPN profile for RouterOS servers
/// configured without a client certificate requirement. The server CA is
/// embedded so the client still verifies the RouterOS server certificate.
pub(crate) fn assemble_password_profile(
    options: &ProfileOptions<'_>,
    ca_pem: &str,
) -> Result<ValidatedProfile, ProfileError> {
    if !valid_remote_address(options.remote_address) || options.port == 0 {
        return Err(ProfileError::InvalidRemoteAddress);
    }
    let protocol = match options.protocol.to_ascii_lowercase().as_str() {
        "tcp" => "tcp-client",
        "udp" => "udp",
        _ => return Err(ProfileError::UnsupportedTransport),
    };
    if !options.mode.eq_ignore_ascii_case("ip") {
        return Err(ProfileError::UnsupportedMode);
    }

    let (cipher, auth) = select_crypto(
        &split_routeros_values(options.cipher),
        &split_routeros_values(options.authentication),
    )?;
    let tls_settings = tls_profile_settings(options.tls_version)?;
    validate_ca_pem(ca_pem.as_bytes())?;

    let total_size = 512usize
        .saturating_add(options.remote_address.len())
        .saturating_add(options.client_common_name.len())
        .saturating_add(ca_pem.len())
        .saturating_add(tls_settings.len());
    if total_size > MAX_PROFILE_BYTES {
        return Err(ProfileError::TooLarge);
    }

    let mut profile = Zeroizing::new(Vec::with_capacity(total_size));
    profile.extend_from_slice(b"client\ndev tun\nproto ");
    profile.extend_from_slice(protocol.as_bytes());
    profile.extend_from_slice(b"\nremote ");
    profile.extend_from_slice(options.remote_address.as_bytes());
    profile.extend_from_slice(b" ");
    profile.extend_from_slice(options.port.to_string().as_bytes());
    profile.extend_from_slice(
        b"\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nauth-user-pass\nsetenv CLIENT_CERT 0\nremote-cert-tls server\nverify-x509-name ",
    );
    profile.extend_from_slice(options.remote_address.as_bytes());
    profile.extend_from_slice(b" name\n");
    profile.extend_from_slice(b"cipher ");
    profile.extend_from_slice(cipher.as_bytes());
    profile.extend_from_slice(b"\ndata-ciphers ");
    profile.extend_from_slice(cipher.as_bytes());
    profile.extend_from_slice(b"\nauth ");
    profile.extend_from_slice(auth.as_bytes());
    profile.push(b'\n');
    profile.extend_from_slice(tls_settings.as_bytes());
    profile.extend_from_slice(b"verb 3\n<ca>\n");
    append_pem(&mut profile, ca_pem);
    profile.extend_from_slice(b"</ca>\n");
    Ok(ValidatedProfile { bytes: profile })
}

/// Build a ready-to-import profile without keeping a second password store.
/// The caller must authorize the account and verify the current RouterOS secret.
pub(crate) fn assemble_ready_import_profile(
    options: &ProfileOptions<'_>,
    ca_pem: &str,
    password: &str,
) -> Result<ValidatedProfile, ProfileError> {
    let username = options.client_common_name;
    if username.is_empty()
        || username.len() > 27
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        || !portable_inline_password(password)
    {
        return Err(ProfileError::InvalidCredentials);
    }
    let base = assemble_password_profile(options, ca_pem)?.into_bytes();
    let marker = b"auth-user-pass\n";
    let start = base
        .windows(marker.len())
        .position(|window| window == marker)
        .ok_or(ProfileError::InvalidCredentials)?;
    let size = base.len() + username.len() + password.len() + 64;
    if size > MAX_PROFILE_BYTES {
        return Err(ProfileError::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    bytes.extend_from_slice(&base[..start]);
    bytes.extend_from_slice(b"<auth-user-pass>\n");
    bytes.extend_from_slice(username.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(password.as_bytes());
    bytes.extend_from_slice(b"\n</auth-user-pass>\n");
    bytes.extend_from_slice(&base[start + marker.len()..]);
    Ok(ValidatedProfile { bytes })
}

pub(crate) fn portable_inline_password(password: &str) -> bool {
    (12..=127).contains(&password.len())
        && password.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        && !password.contains("</auth-user-pass>")
}

fn validate_ca_pem(ca_pem: &[u8]) -> Result<(), ProfileError> {
    let certificates = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ProfileError::InvalidCertificate)?;
    if certificates.is_empty() || certificates.len() > 8 {
        return Err(ProfileError::InvalidCertificate);
    }
    let mut parsed = Vec::with_capacity(certificates.len());
    for certificate_der in &certificates {
        let (remaining, certificate) = parse_der_certificate(certificate_der.as_ref())
            .map_err(|_| ProfileError::InvalidCertificate)?;
        if !remaining.is_empty()
            || !certificate.validity().is_valid()
            || !certificate
                .basic_constraints()
                .map_err(|_| ProfileError::InvalidCertificate)?
                .is_some_and(|extension| extension.value.ca)
            || certificate
                .key_usage()
                .map_err(|_| ProfileError::InvalidCertificate)?
                .is_some_and(|extension| !extension.value.key_cert_sign())
        {
            return Err(ProfileError::InvalidCertificateChain);
        }
        parsed.push(certificate);
    }
    for pair in parsed.windows(2) {
        if pair[0].issuer() != pair[1].subject()
            || pair[0]
                .verify_signature(Some(pair[1].public_key()))
                .is_err()
        {
            return Err(ProfileError::InvalidCertificateChain);
        }
    }
    let root = parsed.last().ok_or(ProfileError::InvalidCertificateChain)?;
    if root.issuer() != root.subject() || root.verify_signature(None).is_err() {
        return Err(ProfileError::InvalidCertificateChain);
    }
    Ok(())
}

pub(crate) fn verify_issued_client_certificate(
    ca_pem: &[u8],
    client_certificate_pem: &[u8],
    expected_common_name: &str,
) -> Result<(), ProfileError> {
    let ca_certificates = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ProfileError::InvalidCertificate)?;
    let client_certificates = CertificateDer::pem_slice_iter(client_certificate_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ProfileError::InvalidCertificate)?;
    if ca_certificates.len() != 1 || client_certificates.len() != 1 {
        return Err(ProfileError::InvalidCertificate);
    }

    let (ca_remaining, ca_certificate) = parse_der_certificate(ca_certificates[0].as_ref())
        .map_err(|_| ProfileError::InvalidCertificate)?;
    let (client_remaining, client_certificate) =
        parse_der_certificate(client_certificates[0].as_ref())
            .map_err(|_| ProfileError::InvalidCertificate)?;
    if !ca_remaining.is_empty() || !client_remaining.is_empty() {
        return Err(ProfileError::InvalidCertificate);
    }

    if !ca_certificate.validity().is_valid()
        || ca_certificate.issuer() != ca_certificate.subject()
        || ca_certificate.verify_signature(None).is_err()
        || !ca_certificate
            .basic_constraints()
            .map_err(|_| ProfileError::InvalidCertificate)?
            .is_some_and(|extension| extension.value.ca)
    {
        return Err(ProfileError::InvalidCertificateChain);
    }
    if ca_certificate
        .key_usage()
        .map_err(|_| ProfileError::InvalidCertificate)?
        .is_some_and(|extension| !extension.value.key_cert_sign())
    {
        return Err(ProfileError::InvalidCertificateUsage);
    }

    if !client_certificate.validity().is_valid() {
        return Err(ProfileError::InvalidCertificateValidity);
    }
    if client_certificate.issuer() != ca_certificate.subject()
        || client_certificate
            .verify_signature(Some(ca_certificate.public_key()))
            .is_err()
    {
        return Err(ProfileError::InvalidCertificateChain);
    }
    if client_certificate
        .basic_constraints()
        .map_err(|_| ProfileError::InvalidCertificate)?
        .is_some_and(|extension| extension.value.ca)
    {
        return Err(ProfileError::InvalidCertificateUsage);
    }
    let extended_key_usage = client_certificate
        .extended_key_usage()
        .map_err(|_| ProfileError::InvalidCertificate)?
        .ok_or(ProfileError::InvalidCertificateUsage)?;
    let key_usage = client_certificate
        .key_usage()
        .map_err(|_| ProfileError::InvalidCertificate)?
        .ok_or(ProfileError::InvalidCertificateUsage)?;
    if !extended_key_usage.value.client_auth
        || extended_key_usage.value.server_auth
        || extended_key_usage.value.any
        || extended_key_usage.value.code_signing
        || extended_key_usage.value.email_protection
        || extended_key_usage.value.time_stamping
        || extended_key_usage.value.ocsp_signing
        || !extended_key_usage.value.other.is_empty()
        || key_usage.value.flags != 1
    {
        return Err(ProfileError::InvalidCertificateUsage);
    }

    let common_names = client_certificate
        .subject()
        .iter_common_name()
        .collect::<Vec<_>>();
    if common_names.len() != 1 || common_names[0].as_str().ok() != Some(expected_common_name) {
        return Err(ProfileError::CertificateIdentityMismatch);
    }

    let trust_anchor = webpki::anchor_from_trusted_cert(&ca_certificates[0])
        .map_err(|_| ProfileError::InvalidCertificateChain)?;
    let end_entity = webpki::EndEntityCert::try_from(&client_certificates[0])
        .map_err(|_| ProfileError::InvalidCertificate)?;
    let provider = aws_lc_rs::default_provider();
    end_entity
        .verify_for_usage(
            provider.signature_verification_algorithms.all,
            &[trust_anchor],
            &[],
            rustls::pki_types::UnixTime::now(),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|_| ProfileError::InvalidCertificateChain)?;
    Ok(())
}

pub(crate) fn valid_remote_address(address: &str) -> bool {
    if address.is_empty() || address.len() > 253 || address.ends_with('.') {
        return false;
    }
    address.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn split_routeros_values(value: &str) -> Vec<String> {
    value
        .split([',', ' '])
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn select_crypto(
    ciphers: &[String],
    authentications: &[String],
) -> Result<(&'static str, &'static str), ProfileError> {
    let gcm_cipher = [
        ("aes256-gcm", "AES-256-GCM"),
        ("aes192-gcm", "AES-192-GCM"),
        ("aes128-gcm", "AES-128-GCM"),
    ]
    .into_iter()
    .find_map(|(routeros, openvpn)| {
        ciphers
            .iter()
            .any(|value| value == routeros)
            .then_some(openvpn)
    });

    if let Some(cipher) = gcm_cipher {
        // RouterOS 7.25 supports GCM with either `auth=null` or an explicit
        // hash. OpenVPN AEAD clients use the GCM tag for data-channel integrity;
        // preserve the configured hash in the profile for RouterOS compatibility.
        let auth = if authentications.iter().any(|value| value == "null") {
            "none"
        } else {
            select_authentication(authentications)?
        };
        return Ok((cipher, auth));
    }

    let auth = select_authentication(authentications)?;

    let cipher = [
        ("aes256-cbc", "AES-256-CBC"),
        ("aes192-cbc", "AES-192-CBC"),
        ("aes128-cbc", "AES-128-CBC"),
        ("blowfish128", "BF-CBC"),
    ]
    .into_iter()
    .find_map(|(routeros, openvpn)| {
        ciphers
            .iter()
            .any(|value| value == routeros)
            .then_some(openvpn)
    })
    .ok_or(ProfileError::UnsupportedCipher)?;
    if cipher == "BF-CBC" {
        return Err(ProfileError::UnsupportedCipher);
    }
    Ok((cipher, auth))
}

fn select_authentication(authentications: &[String]) -> Result<&'static str, ProfileError> {
    [
        ("sha512", "SHA512"),
        ("sha384", "SHA384"),
        ("sha256", "SHA256"),
        ("sha1", "SHA1"),
    ]
    .into_iter()
    .find_map(|(routeros, openvpn)| {
        authentications
            .iter()
            .any(|value| value == routeros)
            .then_some(openvpn)
    })
    .ok_or(ProfileError::UnsupportedAuthentication)
}

fn tls_profile_settings(value: &str) -> Result<&'static str, ProfileError> {
    match value.to_ascii_lowercase().as_str() {
        "any" => Ok(""),
        "only-1.2" => Ok("tls-version-min 1.2\ntls-version-max 1.2\n"),
        "only-1.3" => Ok("tls-version-min 1.3\ntls-version-max 1.3\n"),
        "min-1.2" => Ok("tls-version-min 1.2\n"),
        "min-1.3" => Ok("tls-version-min 1.3\n"),
        _ => Err(ProfileError::UnsupportedTlsVersion),
    }
}

fn append_pem(profile: &mut Zeroizing<Vec<u8>>, pem: &str) {
    profile.extend_from_slice(pem.as_bytes());
    if !pem.ends_with('\n') {
        profile.push(b'\n');
    }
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
    use super::{
        ProfileError, ProfileOptions, assemble, assemble_password_profile,
        assemble_ready_import_profile, validate,
    };
    use zeroize::Zeroizing;

    const CERT: &[u8] = include_bytes!("../tests/fixtures/profile-test-cert.pem");
    const KEY: &[u8] = include_bytes!("../tests/fixtures/profile-test-key.pem");
    const OTHER_KEY: &[u8] = include_bytes!("../tests/fixtures/profile-other-key.pem");
    const TEST_CA_CERT: &[u8] = include_bytes!("../tests/fixtures/profile-test-ca.pem");
    const ISSUED_CLIENT_CERT: &[u8] = include_bytes!("../tests/fixtures/profile-issued-client.pem");
    const ISSUED_CLIENT_KEY: &[u8] =
        include_bytes!("../tests/fixtures/profile-issued-client-key.pem");
    const SERVER_AUTH_CERT: &[u8] =
        include_bytes!("../tests/fixtures/profile-issued-server-auth.pem");

    fn profile(key: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut bytes = b"client\nremote vpn.example.test 1194\n<ca>\n".to_vec();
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
    fn assembles_profile_from_server_settings_and_matching_credentials() {
        let ca_pem = std::str::from_utf8(TEST_CA_CERT).unwrap();
        let client_pem = std::str::from_utf8(ISSUED_CLIENT_CERT).unwrap();
        let key = std::str::from_utf8(ISSUED_CLIENT_KEY).unwrap();
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm,aes128-gcm",
            authentication: "null,sha256",
            tls_version: "min-1.2",
            client_common_name: "vpn-device-test",
        };

        let profile = assemble(&options, ca_pem, client_pem, key).unwrap();
        let text = std::str::from_utf8(profile.as_bytes()).unwrap();
        assert!(text.contains("proto tcp-client\n"));
        assert!(text.contains("remote vpn.example.test 1194\n"));
        assert!(text.contains("remote-cert-tls server\nverify-x509-name vpn.example.test name\n"));
        assert!(text.contains("cipher AES-256-GCM\ndata-ciphers AES-256-GCM\nauth none\n"));
        assert!(text.contains("tls-version-min 1.2\n"));
    }

    #[test]
    fn ready_import_preserves_literal_credentials_and_server_validation() {
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "udp",
            mode: "ip",
            cipher: "aes128-gcm",
            authentication: "sha256",
            tls_version: "only-1.2",
            client_common_name: "client-one",
        };
        let password = format!(" {} #;\"\\ ", uuid::Uuid::new_v4().simple());
        let profile = assemble_ready_import_profile(
            &options,
            std::str::from_utf8(TEST_CA_CERT).unwrap(),
            &password,
        )
        .unwrap();
        let text = std::str::from_utf8(profile.as_bytes()).unwrap();
        assert!(text.contains(&format!(
            "<auth-user-pass>\nclient-one\n{password}\n</auth-user-pass>\n"
        )));
        assert_eq!(text.matches("<auth-user-pass>").count(), 1);
        assert!(!text.lines().any(|line| line == "auth-user-pass"));
        assert!(text.contains("proto udp\n"));
        assert!(text.contains("cipher AES-128-GCM\n"));
        assert!(text.contains("verify-x509-name vpn.example.test name\n"));
        assert!(text.contains("<ca>\n"));
        assert!(!text.contains("<key>"));
        assert!(!text.contains("<cert>"));
    }

    #[test]
    fn ready_import_rejects_delimiters_controls_nonportable_lengths_and_usernames() {
        let mut options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "udp",
            mode: "ip",
            cipher: "aes128-gcm",
            authentication: "sha256",
            tls_version: "only-1.2",
            client_common_name: "client-one",
        };
        let ca = std::str::from_utf8(TEST_CA_CERT).unwrap();
        let seed = uuid::Uuid::new_v4().simple().to_string();
        let mut exact_marker = format!("</auth-user-pass>{seed}");
        exact_marker.truncate(exact_marker.len() - seed.len());
        // Generate sample credentials at runtime, including malformed variants,
        // rather than embedding reusable authentication values in test source.
        for password in [
            seed.chars().take(0).collect(),
            seed.chars().take(5).collect(),
            seed.repeat(4),
            format!("{seed}\n"),
            format!("{seed}\r"),
            format!("{seed}\0"),
            exact_marker,
            format!("  </auth-user-pass>{seed}"),
            format!("{seed}</auth-user-pass>{seed}"),
            format!("{seed}\u{00e9}"),
        ] {
            assert!(matches!(
                assemble_ready_import_profile(&options, ca, &password),
                Err(ProfileError::InvalidCredentials)
            ));
        }
        let longest_portable: String = seed.repeat(4).chars().take(127).collect();
        assert!(assemble_ready_import_profile(&options, ca, &longest_portable).is_ok());
        for username in ["", "user\nname", "bad name", "1234567890123456789012345678"] {
            options.client_common_name = username;
            assert!(matches!(
                assemble_ready_import_profile(&options, ca, &seed),
                Err(ProfileError::InvalidCredentials)
            ));
        }
    }

    #[test]
    fn assembles_password_profile_without_client_private_material() {
        let ca_pem = std::str::from_utf8(TEST_CA_CERT).unwrap();
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm,aes128-gcm",
            authentication: "null,sha256",
            tls_version: "min-1.2",
            client_common_name: "client-one",
        };

        let profile = assemble_password_profile(&options, ca_pem).unwrap();
        let text = std::str::from_utf8(profile.as_bytes()).unwrap();
        assert!(text.contains("proto tcp-client\n"));
        assert!(text.contains("remote vpn.example.test 1194\n"));
        assert!(text.contains("auth-user-pass\nsetenv CLIENT_CERT 0\n"));
        assert!(text.contains("remote-cert-tls server\n"));
        assert!(text.contains("verify-x509-name vpn.example.test name\n"));
        assert!(text.contains("cipher AES-256-GCM\ndata-ciphers AES-256-GCM\nauth none\n"));
        assert!(text.contains("tls-version-min 1.2\n"));
        assert!(text.contains("<ca>\n"));
        assert!(text.contains("</ca>\n"));
        assert!(!text.contains("<cert>"));
        assert!(!text.contains("<key>"));
        assert!(!text.contains("client-one"));
    }

    #[test]
    fn rejects_password_profile_without_a_valid_ca() {
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm",
            authentication: "sha256",
            tls_version: "only-1.2",
            client_common_name: "client-one",
        };
        assert!(matches!(
            assemble_password_profile(&options, "not a certificate"),
            Err(ProfileError::InvalidCertificate)
        ));
    }

    #[test]
    fn assembles_gcm_with_non_null_authentication() {
        let ca_pem = std::str::from_utf8(TEST_CA_CERT).unwrap();
        let client_pem = std::str::from_utf8(ISSUED_CLIENT_CERT).unwrap();
        let key = std::str::from_utf8(ISSUED_CLIENT_KEY).unwrap();
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm",
            authentication: "sha256",
            tls_version: "min-1.2",
            client_common_name: "vpn-device-test",
        };

        let profile = assemble(&options, ca_pem, client_pem, key).unwrap();
        let text = std::str::from_utf8(profile.as_bytes()).unwrap();
        assert!(text.contains("cipher AES-256-GCM\ndata-ciphers AES-256-GCM\nauth SHA256\n"));
    }

    #[test]
    fn assembles_cbc_with_matching_non_null_authentication() {
        let ca_pem = std::str::from_utf8(TEST_CA_CERT).unwrap();
        let client_pem = std::str::from_utf8(ISSUED_CLIENT_CERT).unwrap();
        let key = std::str::from_utf8(ISSUED_CLIENT_KEY).unwrap();
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-cbc",
            authentication: "sha256",
            tls_version: "min-1.2",
            client_common_name: "vpn-device-test",
        };

        let profile = assemble(&options, ca_pem, client_pem, key).unwrap();
        let text = std::str::from_utf8(profile.as_bytes()).unwrap();
        assert!(text.contains("cipher AES-256-CBC\ndata-ciphers AES-256-CBC\nauth SHA256\n"));
    }

    #[test]
    fn rejects_a_certificate_for_a_different_device_identity() {
        let ca_pem = std::str::from_utf8(TEST_CA_CERT).unwrap();
        let client_pem = std::str::from_utf8(ISSUED_CLIENT_CERT).unwrap();
        let key = std::str::from_utf8(ISSUED_CLIENT_KEY).unwrap();
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm",
            authentication: "sha256",
            tls_version: "min-1.2",
            client_common_name: "vpn-device-other",
        };

        assert!(matches!(
            assemble(&options, ca_pem, client_pem, key),
            Err(ProfileError::CertificateIdentityMismatch)
        ));
    }

    #[test]
    fn rejects_a_server_auth_certificate_for_vpn_client_use() {
        let ca_pem = std::str::from_utf8(TEST_CA_CERT).unwrap();
        let client_pem = std::str::from_utf8(SERVER_AUTH_CERT).unwrap();
        let key = std::str::from_utf8(ISSUED_CLIENT_KEY).unwrap();
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm",
            authentication: "sha256",
            tls_version: "min-1.2",
            client_common_name: "vpn-device-test",
        };

        assert!(matches!(
            assemble(&options, ca_pem, client_pem, key),
            Err(ProfileError::InvalidCertificateUsage)
        ));
    }

    #[test]
    fn rejects_a_client_certificate_not_signed_by_the_configured_ca() {
        let ca_pem = std::str::from_utf8(TEST_CA_CERT).unwrap();
        let client_pem = std::str::from_utf8(CERT).unwrap();
        let key = std::str::from_utf8(KEY).unwrap();
        let options = ProfileOptions {
            remote_address: "vpn.example.test",
            port: 1194,
            protocol: "tcp",
            mode: "ip",
            cipher: "aes256-gcm",
            authentication: "sha256",
            tls_version: "min-1.2",
            client_common_name: "vpn-device-test",
        };

        assert!(matches!(
            assemble(&options, ca_pem, client_pem, key),
            Err(ProfileError::InvalidCertificateChain)
        ));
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
