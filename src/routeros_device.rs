//! RouterOS-backed certificate lifecycle for portal-managed OpenVPN devices.
//!
//! The RouterOS API receives only a CSR. Client private keys remain in the
//! portal process and encrypted profile vault. Temporary RouterOS files are
//! uniquely named, contain only public certificate material, and are deleted
//! and checked absent before an operation can succeed.

use std::sync::Arc;

use reqwest::{Method, StatusCode};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    parse_x509_certificate,
};

use crate::device_http::{
    DeviceBackendError, DeviceBackendFuture, DeviceIssueRequest, DeviceLifecycleBackend,
    DeviceLifecycleCapabilities, DeviceRevokeRequest, IssuedDeviceCertificate,
};

use super::{RouterOsClient, read_bounded_routeros_body, select_ovpn_server};

const MAX_ROUTEROS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const FILE_READ_CHUNK_SIZE: &str = "32768";
const CLIENT_CERTIFICATE_DAYS: &str = "365";

#[derive(Clone)]
pub(crate) struct RouterOsDeviceLifecycleBackend {
    routeros: Arc<RouterOsClient>,
    expected_remote_address: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct RouterCertificateRecord {
    #[serde(rename = ".id")]
    id: Option<String>,
    name: Option<String>,
    #[serde(rename = "common-name")]
    common_name: Option<String>,
    #[serde(rename = "ca")]
    issuer_certificate: Option<String>,
    fingerprint: Option<String>,
    #[serde(rename = "key-usage")]
    key_usage: Option<String>,
    #[serde(rename = "private-key")]
    private_key: Option<String>,
    issued: Option<String>,
    revoked: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RouterFileRecord {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RouterFileRead {
    data: Option<String>,
}

#[derive(Serialize)]
struct UploadFile<'a> {
    name: &'a str,
    contents: &'a str,
    #[serde(rename = "type")]
    file_type: &'static str,
}

#[derive(Serialize)]
struct SignCertificateRequest<'a> {
    #[serde(rename = "file-name")]
    file_name: &'a str,
    ca: &'a str,
    #[serde(rename = "days-valid")]
    days_valid: &'static str,
    #[serde(rename = "digest-algorithm")]
    digest_algorithm: &'static str,
}

#[derive(Serialize)]
struct ExportCertificate<'a> {
    numbers: &'a str,
    #[serde(rename = "file-name")]
    file_name: &'a str,
    #[serde(rename = "type")]
    export_type: &'static str,
}

#[derive(Serialize)]
struct ReadFile<'a> {
    file: &'a str,
    offset: &'static str,
    #[serde(rename = "chunk-size")]
    chunk_size: &'static str,
}

#[derive(Serialize)]
struct CertificateCommand<'a> {
    numbers: &'a str,
}

struct ServerContext {
    ca_name: String,
    ca_pem: String,
}

impl RouterOsDeviceLifecycleBackend {
    pub(crate) fn new(
        routeros: Arc<RouterOsClient>,
        expected_remote_address: String,
        enabled: bool,
    ) -> Self {
        Self {
            routeros,
            expected_remote_address,
            enabled,
        }
    }

    async fn verify_server_certificate_for_setup(
        &self,
        certificate_name: &str,
        expected_remote_address: &str,
    ) -> Result<(), DeviceBackendError> {
        if !expected_remote_address.eq_ignore_ascii_case(&self.expected_remote_address)
            || !super::profile::valid_remote_address(expected_remote_address)
        {
            return Err(DeviceBackendError::Rejected);
        }
        let server_certificate = self
            .find_certificate_by_name(certificate_name)
            .await?
            .ok_or(DeviceBackendError::Unavailable)?;
        if !is_true(server_certificate.private_key.as_deref())
            || !is_true(server_certificate.issued.as_deref())
            || is_revoked(server_certificate.revoked.as_deref())
        {
            return Err(DeviceBackendError::Unavailable);
        }
        let id = server_certificate
            .id
            .as_deref()
            .ok_or(DeviceBackendError::Unavailable)?;
        let server_pem = self.export_certificate_pem(id).await?;
        if !certificate_fingerprint_matches(&server_pem, server_certificate.fingerprint.as_deref())
        {
            return Err(DeviceBackendError::Uncertain);
        }
        if !valid_server_identity(&server_pem, expected_remote_address) {
            return Err(DeviceBackendError::Rejected);
        }

        let records = self.read_certificates().await?;
        let mut current_der = single_certificate_der(&server_pem)?;
        let mut issuer_name = server_certificate
            .issuer_certificate
            .clone()
            .filter(|value| !value.trim().is_empty());
        let mut ca_bundle = String::new();
        let mut reached_root = false;
        for _ in 0..8 {
            let candidates: Vec<_> = if let Some(name) = issuer_name.as_deref() {
                records
                    .iter()
                    .filter(|record| record.name.as_deref() == Some(name))
                    .collect()
            } else {
                let issuer_common_name = certificate_issuer_common_name_der(&current_der)?;
                records
                    .iter()
                    .filter(|record| {
                        common_name_matches(record.common_name.as_deref(), &issuer_common_name)
                    })
                    .collect()
            };
            let mut matching = Vec::new();
            for candidate in candidates {
                let candidate_id = candidate
                    .id
                    .as_deref()
                    .ok_or(DeviceBackendError::Unavailable)?;
                let pem = self.export_certificate_pem(candidate_id).await?;
                if !certificate_fingerprint_matches(&pem, candidate.fingerprint.as_deref()) {
                    continue;
                }
                let der = single_certificate_der(&pem)?;
                if valid_ca_certificate_der(&der, false)
                    && certificate_signed_by(&current_der, &der)
                {
                    matching.push((pem, der, candidate.issuer_certificate.clone()));
                }
            }
            if matching.len() != 1 {
                return Err(DeviceBackendError::Rejected);
            }
            let (pem, issuer_der, next_issuer_name) = matching.remove(0);
            append_certificate_pem(&mut ca_bundle, &pem);
            if valid_ca_certificate_der(&issuer_der, true) {
                reached_root = true;
                break;
            }
            current_der = issuer_der;
            issuer_name = next_issuer_name.filter(|value| !value.trim().is_empty());
        }
        if !reached_root
            || !valid_server_certificate(&ca_bundle, &server_pem, expected_remote_address)
        {
            return Err(DeviceBackendError::Rejected);
        }
        Ok(())
    }

    async fn issue_inner(
        &self,
        request: DeviceIssueRequest,
    ) -> Result<IssuedDeviceCertificate, DeviceBackendError> {
        if !self.enabled || !valid_issue_request(&request) {
            return Err(DeviceBackendError::Unavailable);
        }
        if !request
            .expected_remote_address
            .eq_ignore_ascii_case(&self.expected_remote_address)
        {
            return Err(DeviceBackendError::Rejected);
        }

        let context = self
            .server_context(&request.expected_remote_address)
            .await?;
        if let Some(existing) = self
            .find_certificate_by_common_name(&request.common_name)
            .await?
        {
            return self.export_issued_certificate(&existing, &context).await;
        }

        let csr_file = temporary_file_name("csr");
        if self.file_exists(&csr_file).await? {
            return Err(DeviceBackendError::Uncertain);
        }

        let upload_result = self.upload_file(&csr_file, &request.csr_pem).await;
        if let Err(error) = upload_result {
            if self.delete_temp_file(&csr_file).await.is_err() {
                return Err(DeviceBackendError::Uncertain);
            }
            return Err(error);
        }

        let sign_result = self
            .post_command(
                "certificate/sign-certificate-request",
                &SignCertificateRequest {
                    file_name: &csr_file,
                    ca: &context.ca_name,
                    days_valid: CLIENT_CERTIFICATE_DAYS,
                    digest_algorithm: "sha256",
                },
            )
            .await;
        let cleanup_result = self.delete_temp_file(&csr_file).await;
        if cleanup_result.is_err() {
            return Err(DeviceBackendError::Uncertain);
        }
        sign_result?;

        let certificate = self
            .find_certificate_by_common_name(&request.common_name)
            .await?
            .ok_or(DeviceBackendError::Uncertain)?;
        self.export_issued_certificate(&certificate, &context).await
    }

    async fn reconcile_inner(
        &self,
        request: DeviceIssueRequest,
    ) -> Result<IssuedDeviceCertificate, DeviceBackendError> {
        if !self.enabled || !valid_issue_request(&request) {
            return Err(DeviceBackendError::Unavailable);
        }
        if !request
            .expected_remote_address
            .eq_ignore_ascii_case(&self.expected_remote_address)
        {
            return Err(DeviceBackendError::Rejected);
        }
        let context = self
            .server_context(&request.expected_remote_address)
            .await?;
        let certificate = self
            .find_certificate_by_common_name(&request.common_name)
            .await?
            .ok_or(DeviceBackendError::Uncertain)?;
        self.export_issued_certificate(&certificate, &context).await
    }

    async fn revoke_inner(&self, request: DeviceRevokeRequest) -> Result<(), DeviceBackendError> {
        if !self.enabled {
            return Err(DeviceBackendError::Unavailable);
        }
        let context = self.server_context(&self.expected_remote_address).await?;
        let certificate = self
            .find_certificate_by_id(&request.certificate_id)
            .await?
            .ok_or(DeviceBackendError::Rejected)?;
        verify_issued_identity(&certificate)?;
        if !fingerprints_equal(
            certificate.fingerprint.as_deref(),
            &request.certificate_fingerprint,
        ) {
            return Err(DeviceBackendError::Rejected);
        }
        let certificate_id = certificate
            .id
            .as_deref()
            .ok_or(DeviceBackendError::Rejected)?;
        let certificate_pem = self.export_certificate_pem(certificate_id).await?;
        if !certificate_fingerprint_matches(&certificate_pem, certificate.fingerprint.as_deref()) {
            return Err(DeviceBackendError::Uncertain);
        }
        super::profile::verify_issued_client_certificate(
            context.ca_pem.as_bytes(),
            certificate_pem.as_bytes(),
            certificate
                .common_name
                .as_deref()
                .ok_or(DeviceBackendError::Rejected)?,
        )
        .map_err(|_| DeviceBackendError::Rejected)?;

        if !is_revoked(certificate.revoked.as_deref()) {
            self.post_command(
                "certificate/issued-revoke",
                &CertificateCommand {
                    numbers: certificate
                        .id
                        .as_deref()
                        .ok_or(DeviceBackendError::Rejected)?,
                },
            )
            .await?;
        }

        let revoked = self
            .find_certificate_by_id(&request.certificate_id)
            .await?
            .ok_or(DeviceBackendError::Uncertain)?;
        verify_issued_identity(&revoked)?;
        if !is_revoked(revoked.revoked.as_deref())
            || !fingerprints_equal(
                revoked.fingerprint.as_deref(),
                &request.certificate_fingerprint,
            )
        {
            return Err(DeviceBackendError::Uncertain);
        }
        Ok(())
    }

    async fn server_context(
        &self,
        expected_remote_address: &str,
    ) -> Result<ServerContext, DeviceBackendError> {
        if !super::profile::valid_remote_address(expected_remote_address) {
            return Err(DeviceBackendError::Rejected);
        }
        let servers = self
            .routeros
            .read_ovpn_servers()
            .await
            .map_err(|_| DeviceBackendError::Unavailable)?;
        let server = select_ovpn_server(&servers).ok_or(DeviceBackendError::Unavailable)?;
        // A revocable device certificate must actually be required by RouterOS.
        // Password-only profiles use the separate profile_ca_chain path.
        if !is_true(server.require_client_certificate.as_deref()) {
            return Err(DeviceBackendError::Unavailable);
        }
        let server_certificate_name = server
            .certificate
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or(DeviceBackendError::Unavailable)?
            .to_owned();
        let server_certificate = self
            .find_certificate_by_name(&server_certificate_name)
            .await?
            .ok_or(DeviceBackendError::Unavailable)?;
        if !is_true(server_certificate.private_key.as_deref())
            || !is_true(server_certificate.issued.as_deref())
            || is_revoked(server_certificate.revoked.as_deref())
        {
            return Err(DeviceBackendError::Unavailable);
        }
        let server_id = server_certificate
            .id
            .as_deref()
            .ok_or(DeviceBackendError::Unavailable)?;
        let server_pem = self.export_certificate_pem(server_id).await?;
        if !certificate_fingerprint_matches(&server_pem, server_certificate.fingerprint.as_deref())
        {
            return Err(DeviceBackendError::Uncertain);
        }
        let issuer_common_name = certificate_issuer_common_name(&server_pem)?;
        let ca = if let Some(issuer_name) = server_certificate
            .issuer_certificate
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            self.find_certificate_by_name(issuer_name).await?
        } else {
            self.find_ca_by_common_name(&issuer_common_name).await?
        }
        .ok_or(DeviceBackendError::Unavailable)?;
        if !is_true(ca.private_key.as_deref())
            || ca.key_usage.as_deref().is_none_or(|usage| {
                !usage_contains(usage, "key-cert-sign") || !usage_contains(usage, "crl-sign")
            })
        {
            return Err(DeviceBackendError::Unavailable);
        }
        let ca_name = ca.name.clone().ok_or(DeviceBackendError::Unavailable)?;
        let ca_id = ca.id.as_deref().ok_or(DeviceBackendError::Unavailable)?;
        let ca_pem = self.export_certificate_pem(ca_id).await?;
        if !certificate_fingerprint_matches(&ca_pem, ca.fingerprint.as_deref())
            || !valid_ca_certificate(&ca_pem)
        {
            return Err(DeviceBackendError::Unavailable);
        }
        if !certificate_fingerprint_matches(&server_pem, server_certificate.fingerprint.as_deref())
            || !valid_server_certificate(&ca_pem, &server_pem, expected_remote_address)
        {
            return Err(DeviceBackendError::Rejected);
        }

        Ok(ServerContext { ca_name, ca_pem })
    }

    async fn profile_ca_chain(
        &self,
        expected_remote_address: &str,
    ) -> Result<String, DeviceBackendError> {
        if !super::profile::valid_remote_address(expected_remote_address) {
            return Err(DeviceBackendError::Rejected);
        }
        let servers = self
            .routeros
            .read_ovpn_servers()
            .await
            .map_err(|_| DeviceBackendError::Unavailable)?;
        let server = select_ovpn_server(&servers).ok_or(DeviceBackendError::Unavailable)?;
        if !server
            .require_client_certificate
            .as_deref()
            .is_some_and(|value| matches!(value.to_ascii_lowercase().as_str(), "false" | "no"))
        {
            return Err(DeviceBackendError::Unavailable);
        }
        let server_certificate_name = server
            .certificate
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or(DeviceBackendError::Unavailable)?;
        let server_certificate = self
            .find_certificate_by_name(server_certificate_name)
            .await?
            .ok_or(DeviceBackendError::Unavailable)?;
        if !is_true(server_certificate.private_key.as_deref())
            || !is_true(server_certificate.issued.as_deref())
            || is_revoked(server_certificate.revoked.as_deref())
        {
            return Err(DeviceBackendError::Unavailable);
        }
        let server_id = server_certificate
            .id
            .as_deref()
            .ok_or(DeviceBackendError::Unavailable)?;
        let server_pem = self.export_certificate_pem(server_id).await?;
        if !certificate_fingerprint_matches(&server_pem, server_certificate.fingerprint.as_deref())
        {
            return Err(DeviceBackendError::Uncertain);
        }
        if !valid_server_identity(&server_pem, expected_remote_address) {
            return Err(DeviceBackendError::Rejected);
        }

        let records = self.read_certificates().await?;
        let mut current_der = single_certificate_der(&server_pem)?;
        let mut issuer_name = server_certificate
            .issuer_certificate
            .clone()
            .filter(|value| !value.trim().is_empty());
        let mut ca_bundle = String::new();
        let mut reached_root = false;
        for _ in 0..8 {
            let candidates: Vec<_> = if let Some(name) = issuer_name.as_deref() {
                records
                    .iter()
                    .filter(|record| record.name.as_deref() == Some(name))
                    .collect()
            } else {
                let issuer_common_name = certificate_issuer_common_name_der(&current_der)?;
                records
                    .iter()
                    .filter(|record| {
                        common_name_matches(record.common_name.as_deref(), &issuer_common_name)
                    })
                    .collect()
            };
            let mut matching = Vec::new();
            for candidate in candidates {
                let id = candidate
                    .id
                    .as_deref()
                    .ok_or(DeviceBackendError::Unavailable)?;
                let pem = self.export_certificate_pem(id).await?;
                if !certificate_fingerprint_matches(&pem, candidate.fingerprint.as_deref()) {
                    continue;
                }
                let der = single_certificate_der(&pem)?;
                if valid_ca_certificate_der(&der, false)
                    && certificate_signed_by(&current_der, &der)
                {
                    matching.push((pem, der, candidate.issuer_certificate.clone()));
                }
            }
            if matching.len() != 1 {
                return Err(DeviceBackendError::Rejected);
            }
            let (pem, issuer_der, next_issuer_name) = matching.remove(0);
            append_certificate_pem(&mut ca_bundle, &pem);
            if valid_ca_certificate_der(&issuer_der, true) {
                reached_root = true;
                break;
            }
            current_der = issuer_der;
            issuer_name = next_issuer_name.filter(|value| !value.trim().is_empty());
        }
        if !reached_root
            || !valid_server_certificate(&ca_bundle, &server_pem, expected_remote_address)
        {
            return Err(DeviceBackendError::Rejected);
        }
        Ok(ca_bundle)
    }

    async fn export_issued_certificate(
        &self,
        record: &RouterCertificateRecord,
        context: &ServerContext,
    ) -> Result<IssuedDeviceCertificate, DeviceBackendError> {
        verify_unrevoked_issued_record(record)?;
        let certificate_id = record.id.as_deref().ok_or(DeviceBackendError::Rejected)?;
        let client_certificate_pem = self.export_certificate_pem(certificate_id).await?;
        if !certificate_fingerprint_matches(&client_certificate_pem, record.fingerprint.as_deref())
        {
            return Err(DeviceBackendError::Uncertain);
        }
        super::profile::verify_issued_client_certificate(
            context.ca_pem.as_bytes(),
            client_certificate_pem.as_bytes(),
            record
                .common_name
                .as_deref()
                .ok_or(DeviceBackendError::Rejected)?,
        )
        .map_err(|_| DeviceBackendError::Rejected)?;

        Ok(IssuedDeviceCertificate {
            certificate_id: certificate_id.to_owned(),
            certificate_fingerprint: record
                .fingerprint
                .as_deref()
                .ok_or(DeviceBackendError::Rejected)?
                .to_owned(),
            ca_pem: context.ca_pem.clone(),
            client_certificate_pem,
            remote_address: self.expected_remote_address.clone(),
        })
    }

    async fn read_certificates(&self) -> Result<Vec<RouterCertificateRecord>, DeviceBackendError> {
        let value = self
            .routeros
            .get_json::<Value>(
                "certificate",
                ".id,name,common-name,ca,fingerprint,key-usage,private-key,issued,revoked",
            )
            .await
            .map_err(|_| DeviceBackendError::Unavailable)?;
        decode_records(value).map_err(|_| DeviceBackendError::Unavailable)
    }

    async fn find_certificate_by_name(
        &self,
        name: &str,
    ) -> Result<Option<RouterCertificateRecord>, DeviceBackendError> {
        let matches: Vec<_> = self
            .read_certificates()
            .await?
            .into_iter()
            .filter(|certificate| certificate.name.as_deref() == Some(name))
            .collect();
        exactly_one_or_none(matches)
    }

    async fn find_certificate_by_common_name(
        &self,
        common_name: &str,
    ) -> Result<Option<RouterCertificateRecord>, DeviceBackendError> {
        let matches: Vec<_> = self
            .read_certificates()
            .await?
            .into_iter()
            .filter(|certificate| {
                common_name_matches(certificate.common_name.as_deref(), common_name)
            })
            .collect();
        exactly_one_or_none(matches)
    }

    async fn find_ca_by_common_name(
        &self,
        common_name: &str,
    ) -> Result<Option<RouterCertificateRecord>, DeviceBackendError> {
        let matches: Vec<_> = self
            .read_certificates()
            .await?
            .into_iter()
            .filter(|certificate| {
                common_name_matches(certificate.common_name.as_deref(), common_name)
            })
            .collect();
        exactly_one_or_none(matches)
    }

    async fn find_certificate_by_id(
        &self,
        id: &str,
    ) -> Result<Option<RouterCertificateRecord>, DeviceBackendError> {
        let matches: Vec<_> = self
            .read_certificates()
            .await?
            .into_iter()
            .filter(|certificate| certificate.id.as_deref() == Some(id))
            .collect();
        exactly_one_or_none(matches)
    }

    async fn export_certificate_pem(
        &self,
        certificate_id: &str,
    ) -> Result<String, DeviceBackendError> {
        let basename = temporary_file_name("crt");
        let file_name = format!("{basename}.crt");
        if self.file_exists(&file_name).await? {
            return Err(DeviceBackendError::Uncertain);
        }
        let export_result = self
            .post_command(
                "certificate/export-certificate",
                &ExportCertificate {
                    numbers: certificate_id,
                    file_name: &basename,
                    export_type: "pem",
                },
            )
            .await;
        let pem_result = match export_result {
            Ok(()) => self.read_pem_file(&file_name).await,
            Err(error) => Err(error),
        };
        let cleanup_result = self.delete_temp_file(&file_name).await;
        if cleanup_result.is_err() {
            return Err(DeviceBackendError::Uncertain);
        }
        pem_result
    }

    async fn upload_file(&self, file_name: &str, contents: &str) -> Result<(), DeviceBackendError> {
        self.send_json(
            Method::PUT,
            "file",
            Some(&UploadFile {
                name: file_name,
                contents,
                file_type: "file",
            }),
        )
        .await
        .map(|_| ())
    }

    async fn read_pem_file(&self, file_name: &str) -> Result<String, DeviceBackendError> {
        let value = self
            .send_json(
                Method::POST,
                "file/read",
                Some(&ReadFile {
                    file: file_name,
                    offset: "0",
                    chunk_size: FILE_READ_CHUNK_SIZE,
                }),
            )
            .await?;
        let records: Vec<RouterFileRead> =
            decode_records(value).map_err(|_| DeviceBackendError::Uncertain)?;
        let contents = records
            .first()
            .and_then(|record| record.data.as_deref())
            .filter(|contents| contents.starts_with("-----BEGIN CERTIFICATE-----"))
            .filter(|contents| contents.len() <= FILE_READ_CHUNK_SIZE.parse::<usize>().unwrap_or(0))
            .ok_or(DeviceBackendError::Uncertain)?;
        Ok(contents.to_owned())
    }

    async fn file_exists(&self, name: &str) -> Result<bool, DeviceBackendError> {
        Ok(self
            .read_files()
            .await?
            .iter()
            .any(|file| file.name.as_deref() == Some(name)))
    }

    async fn read_files(&self) -> Result<Vec<RouterFileRecord>, DeviceBackendError> {
        let value = self
            .routeros
            .get_json::<Value>("file", ".id,name")
            .await
            .map_err(|_| DeviceBackendError::Unavailable)?;
        decode_records(value).map_err(|_| DeviceBackendError::Unavailable)
    }

    async fn delete_temp_file(&self, name: &str) -> Result<(), DeviceBackendError> {
        let files = self.read_files().await?;
        let matches = files
            .iter()
            .filter(|file| file.name.as_deref() == Some(name))
            .count();
        if matches > 1 {
            return Err(DeviceBackendError::Uncertain);
        }
        if matches == 1 {
            let mut url = self
                .routeros
                .base_url
                .join("file")
                .map_err(|_| DeviceBackendError::Unavailable)?;
            url.path_segments_mut()
                .map_err(|_| DeviceBackendError::Unavailable)?
                .push(name);
            self.send_url(Method::DELETE, url, None::<&Value>).await?;
        }
        if self.file_exists(name).await? {
            return Err(DeviceBackendError::Uncertain);
        }
        Ok(())
    }

    async fn post_command<T: Serialize>(
        &self,
        resource: &str,
        body: &T,
    ) -> Result<(), DeviceBackendError> {
        self.send_json(Method::POST, resource, Some(body))
            .await
            .map(|_| ())
    }

    async fn send_json<T: Serialize>(
        &self,
        method: Method,
        resource: &str,
        body: Option<&T>,
    ) -> Result<Value, DeviceBackendError> {
        let url = self
            .routeros
            .base_url
            .join(resource)
            .map_err(|_| DeviceBackendError::Unavailable)?;
        self.send_url(method, url, body).await
    }

    async fn send_url<T: Serialize>(
        &self,
        method: Method,
        url: reqwest::Url,
        body: Option<&T>,
    ) -> Result<Value, DeviceBackendError> {
        let mut request = self
            .routeros
            .http
            .request(method, url)
            .basic_auth(
                &self.routeros.username,
                Some(self.routeros.password.as_str()),
            )
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|_| DeviceBackendError::Uncertain)?;
        let status = response.status();
        if !status.is_success() {
            return Err(classify_status(status));
        }
        let bytes = read_bounded_routeros_body(response, MAX_ROUTEROS_RESPONSE_BYTES)
            .await
            .map_err(|_| DeviceBackendError::Uncertain)?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).map_err(|_| DeviceBackendError::Uncertain)
    }
}

impl DeviceLifecycleBackend for RouterOsDeviceLifecycleBackend {
    fn capabilities(&self) -> DeviceLifecycleCapabilities {
        DeviceLifecycleCapabilities {
            issuance_available: self.enabled,
            revocation_available: self.enabled,
        }
    }

    fn profile_ca_pem<'a>(
        &'a self,
        expected_remote_address: &'a str,
    ) -> DeviceBackendFuture<'a, Result<String, DeviceBackendError>> {
        Box::pin(async move {
            if !expected_remote_address.eq_ignore_ascii_case(&self.expected_remote_address) {
                return Err(DeviceBackendError::Rejected);
            }
            self.profile_ca_chain(expected_remote_address).await
        })
    }

    fn verify_server_certificate<'a>(
        &'a self,
        certificate_name: &'a str,
        expected_remote_address: &'a str,
    ) -> DeviceBackendFuture<'a, Result<(), DeviceBackendError>> {
        Box::pin(
            self.verify_server_certificate_for_setup(certificate_name, expected_remote_address),
        )
    }

    fn issue<'a>(
        &'a self,
        request: DeviceIssueRequest,
    ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>> {
        Box::pin(self.issue_inner(request))
    }

    fn reconcile_issue<'a>(
        &'a self,
        request: DeviceIssueRequest,
    ) -> DeviceBackendFuture<'a, Result<IssuedDeviceCertificate, DeviceBackendError>> {
        Box::pin(self.reconcile_inner(request))
    }

    fn revoke_and_verify<'a>(
        &'a self,
        request: DeviceRevokeRequest,
    ) -> DeviceBackendFuture<'a, Result<(), DeviceBackendError>> {
        Box::pin(self.revoke_inner(request))
    }
}

fn valid_issue_request(request: &DeviceIssueRequest) -> bool {
    !request.device_id.is_empty()
        && request.device_id.len() <= 128
        && request.operation_id.len() <= 128
        && !request.operation_id.is_empty()
        && !request.csr_pem.is_empty()
        && request.csr_pem.len() <= 32 * 1024
        && request
            .csr_pem
            .starts_with("-----BEGIN CERTIFICATE REQUEST-----")
        && request.common_name.len() <= 64
        && request
            .common_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
}

fn temporary_file_name(suffix: &str) -> String {
    format!("vpnportal-{}-{suffix}", uuid::Uuid::new_v4().simple())
}

fn classify_status(status: StatusCode) -> DeviceBackendError {
    if status.is_client_error() {
        DeviceBackendError::Rejected
    } else {
        DeviceBackendError::Uncertain
    }
}

fn decode_records<T: DeserializeOwned>(value: Value) -> Result<Vec<T>, serde_json::Error> {
    match value {
        Value::Array(records) => records.into_iter().map(serde_json::from_value).collect(),
        Value::Object(_) => Ok(vec![serde_json::from_value(value)?]),
        Value::Null => Ok(Vec::new()),
        _ => serde_json::from_value(value).map(|record| vec![record]),
    }
}

fn exactly_one_or_none<T>(mut matches: Vec<T>) -> Result<Option<T>, DeviceBackendError> {
    if matches.len() > 1 {
        return Err(DeviceBackendError::Rejected);
    }
    Ok(matches.pop())
}

fn is_true(value: Option<&str>) -> bool {
    value.is_some_and(|value| matches!(value.to_ascii_lowercase().as_str(), "true" | "yes" | "1"))
}

fn common_name_matches(candidate: Option<&str>, expected: &str) -> bool {
    candidate.is_some_and(|candidate| candidate.eq_ignore_ascii_case(expected))
}

fn is_revoked(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        let value = value.trim();
        !value.is_empty() && !matches!(value.to_ascii_lowercase().as_str(), "false" | "no" | "0")
    })
}

fn verify_issued_identity(record: &RouterCertificateRecord) -> Result<(), DeviceBackendError> {
    if record
        .issuer_certificate
        .as_deref()
        .is_none_or(|name| name.trim().is_empty())
        || !is_true(record.issued.as_deref())
        || is_true(record.private_key.as_deref())
        || record.fingerprint.as_deref().is_none_or(str::is_empty)
        || record.key_usage.as_deref().is_none_or(|usage| {
            !usage_contains(usage, "digital-signature") || !usage_contains(usage, "tls-client")
        })
    {
        return Err(DeviceBackendError::Rejected);
    }
    Ok(())
}

fn verify_unrevoked_issued_record(
    record: &RouterCertificateRecord,
) -> Result<(), DeviceBackendError> {
    verify_issued_identity(record)?;
    if is_revoked(record.revoked.as_deref()) {
        return Err(DeviceBackendError::Rejected);
    }
    Ok(())
}

fn usage_contains(value: &str, required: &str) -> bool {
    value
        .split([',', ' '])
        .any(|value| value.eq_ignore_ascii_case(required))
}

fn fingerprints_equal(left: Option<&str>, right: &str) -> bool {
    match (
        normalize_fingerprint(left),
        normalize_fingerprint(Some(right)),
    ) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn normalize_fingerprint(value: Option<&str>) -> Option<String> {
    let value = value?;
    let normalized: String = value
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|byte| byte.to_ascii_lowercase() as char)
        .collect();
    (normalized.len() == 64).then_some(normalized)
}

fn certificate_fingerprint_matches(pem: &str, expected: Option<&str>) -> bool {
    let Some(expected) = normalize_fingerprint(expected) else {
        return false;
    };
    let Ok(der) = single_certificate_der(pem) else {
        return false;
    };
    let digest = Sha256::digest(der);
    let actual: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    actual == expected
}

fn single_certificate_der(pem: &str) -> Result<Vec<u8>, DeviceBackendError> {
    let mut certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DeviceBackendError::Rejected)?;
    if certificates.len() != 1 {
        return Err(DeviceBackendError::Rejected);
    }
    Ok(certificates.remove(0).as_ref().to_vec())
}

fn valid_ca_certificate(pem: &str) -> bool {
    let Ok(der) = single_certificate_der(pem) else {
        return false;
    };
    valid_ca_certificate_der(&der, true)
}

fn valid_ca_certificate_der(der: &[u8], require_self_signed: bool) -> bool {
    let Ok((remaining, certificate)) = parse_x509_certificate(der) else {
        return false;
    };
    if !remaining.is_empty()
        || !certificate.validity().is_valid()
        || !certificate
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|extension| extension.value.ca)
        || certificate
            .key_usage()
            .ok()
            .flatten()
            .is_some_and(|extension| !extension.value.key_cert_sign())
    {
        return false;
    }
    if require_self_signed {
        certificate.subject() == certificate.issuer() && certificate.verify_signature(None).is_ok()
    } else {
        true
    }
}

fn valid_server_identity(server_pem: &str, expected_host: &str) -> bool {
    let Ok(server_der) = single_certificate_der(server_pem) else {
        return false;
    };
    let Ok((remaining, server)) = parse_x509_certificate(&server_der) else {
        return false;
    };
    if !remaining.is_empty() || !server.validity().is_valid() {
        return false;
    }
    let has_server_auth = server
        .extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|extension| extension.value.server_auth);
    let has_expected_common_name = server
        .subject()
        .iter_common_name()
        .filter_map(|name| name.as_str().ok())
        .any(|name| name.eq_ignore_ascii_case(expected_host));
    let has_expected_dns_san = server
        .extensions()
        .iter()
        .filter_map(|extension| match extension.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(names) => Some(names),
            _ => None,
        })
        .flat_map(|names| names.general_names.iter())
        .any(|name| match name {
            GeneralName::DNSName(value) => value.eq_ignore_ascii_case(expected_host),
            _ => false,
        });
    has_server_auth && has_expected_common_name && has_expected_dns_san
}

fn valid_server_certificate(ca_pem: &str, server_pem: &str, expected_host: &str) -> bool {
    let Ok(ca_der) =
        CertificateDer::pem_slice_iter(ca_pem.as_bytes()).collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let Some(ca_der) = ca_der.first() else {
        return false;
    };
    let Ok(server_der) = single_certificate_der(server_pem) else {
        return false;
    };
    valid_ca_certificate_der(ca_der.as_ref(), false)
        && valid_server_identity(server_pem, expected_host)
        && certificate_signed_by(&server_der, ca_der.as_ref())
}

fn certificate_signed_by(child_der: &[u8], issuer_der: &[u8]) -> bool {
    let (Ok((child_remaining, child)), Ok((issuer_remaining, issuer))) = (
        parse_x509_certificate(child_der),
        parse_x509_certificate(issuer_der),
    ) else {
        return false;
    };
    child_remaining.is_empty()
        && issuer_remaining.is_empty()
        && child.issuer() == issuer.subject()
        && child.verify_signature(Some(issuer.public_key())).is_ok()
}

fn certificate_issuer_common_name(pem: &str) -> Result<String, DeviceBackendError> {
    let der = single_certificate_der(pem)?;
    certificate_issuer_common_name_der(&der)
}

fn certificate_issuer_common_name_der(der: &[u8]) -> Result<String, DeviceBackendError> {
    let (_, certificate) = parse_x509_certificate(der).map_err(|_| DeviceBackendError::Rejected)?;
    certificate
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        .map(str::to_owned)
        .ok_or(DeviceBackendError::Rejected)
}

fn append_certificate_pem(bundle: &mut String, pem: &str) {
    bundle.push_str(pem.trim());
    bundle.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };

    #[tokio::test]
    async fn device_commands_stop_oversized_chunked_bodies_before_eof() {
        let (routeros, task) =
            crate::tests::start_oversized_chunked_routeros(MAX_ROUTEROS_RESPONSE_BYTES).await;
        let backend = RouterOsDeviceLifecycleBackend::new(
            routeros.clone(),
            "vpn.example.test".to_owned(),
            true,
        );
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            backend.send_url::<Value>(
                Method::POST,
                routeros.base_url.join("response").unwrap(),
                None,
            ),
        )
        .await
        .expect("device command must stop before the unfinished body or HTTP timeout");
        assert_eq!(result, Err(DeviceBackendError::Uncertain));
        task.abort();
    }

    #[test]
    fn certificate_record_json_uses_routeros_issuer_name_and_flags() {
        let record: RouterCertificateRecord = serde_json::from_value(serde_json::json!({
            ".id": "*107",
            "name": "vpn-client-one",
            "common-name": "vpn-client-one",
            "ca": "openvpn-ca",
            "fingerprint": "076ffb001fdf75c11647291dfd42ed26641a3e7bf4a307d566f91f8750a79199",
            "key-usage": "digital-signature,tls-client",
            "private-key": "false",
            "issued": "true"
        }))
        .unwrap();
        assert_eq!(record.id.as_deref(), Some("*107"));
        assert_eq!(record.issuer_certificate.as_deref(), Some("openvpn-ca"));
        assert!(is_true(record.issued.as_deref()));
        assert!(!is_true(record.private_key.as_deref()));
        assert!(usage_contains(
            record.key_usage.as_deref().unwrap(),
            "digital-signature"
        ));
        assert!(usage_contains(
            record.key_usage.as_deref().unwrap(),
            "tls-client"
        ));
    }

    #[test]
    fn revoked_timestamp_counts_as_revoked() {
        assert!(is_revoked(Some("2026-12-11 18:02:06")));
        assert!(is_revoked(Some("true")));
        assert!(!is_revoked(Some("false")));
        assert!(!is_revoked(Some("no")));
        assert!(!is_revoked(None));
    }

    #[test]
    fn certificate_common_name_matching_is_ascii_case_insensitive() {
        assert!(common_name_matches(Some("OpenVPN-CA"), "openvpn-ca"));
        assert!(!common_name_matches(Some("OpenVPN-CA"), "other-ca"));
        assert!(!common_name_matches(None, "openvpn-ca"));
    }

    #[test]
    fn revoked_readback_keeps_identity_valid_but_fails_unrevoked_guard() {
        let record = RouterCertificateRecord {
            id: Some("*107".to_owned()),
            name: Some("vpn-client-one".to_owned()),
            common_name: Some("vpn-client-one".to_owned()),
            issuer_certificate: Some("openvpn-ca".to_owned()),
            fingerprint: Some(
                "076ffb001fdf75c11647291dfd42ed26641a3e7bf4a307d566f91f8750a79199".to_owned(),
            ),
            key_usage: Some("digital-signature,tls-client".to_owned()),
            private_key: Some("false".to_owned()),
            issued: Some("true".to_owned()),
            revoked: Some("2026-12-11 18:02:06".to_owned()),
        };

        assert!(verify_issued_identity(&record).is_ok());
        assert_eq!(
            verify_unrevoked_issued_record(&record),
            Err(DeviceBackendError::Rejected)
        );
        assert!(is_revoked(record.revoked.as_deref()));
    }

    #[test]
    fn normalize_fingerprint_accepts_colons_but_requires_sha256() {
        let fingerprint = "07:6F:FB:00:E2:DB:D0:A1:76:AE:8F:1D:34:20:BB:DC:17:1E:05:AA:B8:6E:43:61:D0:A6:73:12:3E:AC:1B:19";
        assert_eq!(normalize_fingerprint(Some(fingerprint)).unwrap().len(), 64);
        assert!(normalize_fingerprint(Some("aa:bb")).is_none());
    }

    #[test]
    fn temporary_files_use_a_safe_routeros_name() {
        let name = temporary_file_name("csr");
        assert!(name.starts_with("vpnportal-"));
        assert!(name.ends_with("-csr"));
        assert!(
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        );
    }

    #[test]
    fn decode_records_accepts_routeros_arrays_objects_and_empty_values() {
        let records: Vec<RouterFileRecord> =
            decode_records(serde_json::json!([{"name":"a"},{"name":"b"}])).unwrap();
        assert_eq!(records.len(), 2);
        let record: Vec<RouterFileRecord> =
            decode_records(serde_json::json!({"name":"a"})).unwrap();
        assert_eq!(record[0].name.as_deref(), Some("a"));
        let empty: Vec<RouterFileRecord> = decode_records(Value::Null).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn server_certificate_must_match_ca_and_exact_dns_san() {
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "VPN Test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        ca_params.key_usages.push(KeyUsagePurpose::CrlSign);
        let ca_key = KeyPair::generate().unwrap();
        let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_certificate.pem();
        let issuer = Issuer::new(ca_params, ca_key);

        let host = "vpn.example.test";
        let mut server_params = CertificateParams::new(vec![host.to_owned()]).unwrap();
        server_params
            .distinguished_name
            .push(DnType::CommonName, host);
        server_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        server_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        server_params.use_authority_key_identifier_extension = true;
        let server_key = KeyPair::generate().unwrap();
        let server_pem = server_params.signed_by(&server_key, &issuer).unwrap().pem();

        assert!(valid_ca_certificate(&ca_pem));
        assert!(valid_server_certificate(&ca_pem, &server_pem, host));
        assert!(!valid_server_certificate(
            &ca_pem,
            &server_pem,
            "other.example.test"
        ));

        let other_ca_params = CertificateParams::new(Vec::new()).unwrap();
        let other_ca_key = KeyPair::generate().unwrap();
        let other_ca_pem = other_ca_params.self_signed(&other_ca_key).unwrap().pem();
        assert!(!valid_server_certificate(&other_ca_pem, &server_pem, host));
    }
}
