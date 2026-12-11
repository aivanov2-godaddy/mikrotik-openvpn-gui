//! Injectable boundary for RouterOS-issued VPN device certificates.
//!
//! The production application deliberately leaves this backend unset until
//! RouterOS 7.25.3 certificate signing/export and enforced CRL behavior have
//! been verified. Tests can inject a mock without granting the portal any new
//! RouterOS permissions or changing the live router.

use std::{future::Future, pin::Pin};

pub type DeviceBackendFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum DeviceBackendError {
    Unavailable,
    Rejected,
    Uncertain,
}

/// Public information needed to reconcile a certificate request. The CSR
/// carries only public-key material; the matching private key never crosses
/// this interface.
#[derive(Debug, Clone)]
pub struct DeviceIssueRequest {
    pub device_id: String,
    pub operation_id: String,
    pub common_name: String,
    pub csr_pem: String,
    /// Operator-configured endpoint expected in the RouterOS server
    /// certificate identity. The backend must verify this before signing.
    pub expected_remote_address: String,
}

/// A certificate read back from RouterOS plus the public OVPN transport
/// hostname verified against the RouterOS server certificate identity. The
/// transport address must not be inferred from the portal URL. `issue` or
/// `reconcile_issue` must return it only after matching the certificate to the
/// requested common name and `expected_remote_address`.
#[derive(Debug, Clone)]
pub struct IssuedDeviceCertificate {
    pub certificate_id: String,
    pub certificate_fingerprint: String,
    pub ca_pem: String,
    pub client_certificate_pem: String,
    pub remote_address: String,
}

#[derive(Debug, Clone)]
pub struct DeviceRevokeRequest {
    pub device_id: String,
    pub operation_id: String,
    pub certificate_id: String,
    pub certificate_fingerprint: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceLifecycleCapabilities {
    /// True only when the RouterOS signing, export, profile, and server
    /// contract has been verified for the deployed device.
    pub issuance_available: bool,
    /// True only when revocation, CRL publication, client reachability, and
    /// rejection of a revoked test certificate have all been verified.
    pub revocation_available: bool,
}

pub trait DeviceLifecycleBackend: Send + Sync {
    /// Capabilities are a release gate. An implementation must return true
    /// only after the corresponding live RouterOS behavior has been proven.
    fn capabilities(&self) -> DeviceLifecycleCapabilities;

    /// Return the verified public CA PEM used by the RouterOS server
    /// certificate. This supports a password-authenticated client profile;
    /// it never returns private key material.
    fn profile_ca_pem<'a>(
        &'a self,
        _expected_remote_address: &'a str,
    ) -> DeviceBackendFuture<'a, Result<String, DeviceBackendError>> {
        Box::pin(async { Err(DeviceBackendError::Unavailable) })
    }

    /// Validate a selected RouterOS server certificate before the OpenVPN
    /// backend is changed. The certificate must chain to a root and match the
    /// operator-configured VPN hostname.
    fn verify_server_certificate<'a>(
        &'a self,
        _certificate_name: &'a str,
        _expected_remote_address: &'a str,
    ) -> DeviceBackendFuture<'a, Result<(), DeviceBackendError>> {
        Box::pin(async { Err(DeviceBackendError::Unavailable) })
    }

    /// Submit a new CSR only after the caller has durably claimed the signing
    /// operation. Any ambiguous error must leave the device pending.
    fn issue<'a>(
        &'a self,
        request: DeviceIssueRequest,
    ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>>;

    /// Read RouterOS state by the deterministic common name. This method must
    /// never submit a new signing request.
    fn reconcile_issue<'a>(
        &'a self,
        request: DeviceIssueRequest,
    ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>>;

    /// Revoke the exact certificate, then read back the revoked state and the
    /// RouterOS CRL enforcement/download settings before returning success.
    /// Repeating the operation must be idempotent.
    fn revoke_and_verify<'a>(
        &'a self,
        request: DeviceRevokeRequest,
    ) -> DeviceBackendFuture<'a, Result<(), DeviceBackendError>>;
}
