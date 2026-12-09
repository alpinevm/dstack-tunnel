use std::collections::BTreeSet;
use std::io::BufReader;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme};
use snafu::{Snafu, ensure};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use x509_parser::der_parser::Oid;
use x509_parser::der_parser::der::{Class, Tag, parse_der_octetstring};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::app_id::AppId;

/// Phala / dstack RA-TLS extension carrying the 20-byte `app_id`.
/// Defined in `Dstack-TEE/dstack` `ra-tls/src/oids.rs` as `PHALA_RATLS_APP_ID`.
pub const PHALA_RATLS_APP_ID_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 62397, 1, 3];

/// Phala / dstack RA-TLS extension carrying the special certificate usage tag
/// (`"app:ca"` on the KMS-signed App CA, `"app:custom"` on `GetTlsKey` leaves).
/// Defined in `Dstack-TEE/dstack` `ra-tls/src/oids.rs` as `PHALA_RATLS_CERT_USAGE`.
pub const PHALA_RATLS_CERT_USAGE_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 62397, 1, 4];

pub const APP_CA_USAGE: &[u8] = b"app:ca";
pub const APP_CUSTOM_USAGE: &[u8] = b"app:custom";

/// Peer role required by certificate EKU verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    Server,
    Client,
}

impl PeerRole {
    const fn webpki_eku(self) -> KeyUsage {
        match self {
            Self::Server => KeyUsage::server_auth(),
            Self::Client => KeyUsage::client_auth(),
        }
    }
}

/// Verified dstack certificate identity and intersected `[leaf, app_ca]`
/// validity window (`not_before <= now < not_after`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedChain {
    pub app_id: AppId,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
}

#[derive(Debug, Snafu)]
pub enum VerifierError {
    #[snafu(display("at least one allowed peer app id must be configured"))]
    EmptyAllowlist,

    #[snafu(display("failed to parse KMS root CA PEM: {source}"))]
    ReadKmsCaPem { source: std::io::Error },

    #[snafu(display("KMS root CA PEM must contain exactly one certificate, found {count}"))]
    WrongKmsCaCount { count: usize },

    #[snafu(display("KMS root CA certificate is not a valid X.509 certificate: {detail}"))]
    InvalidKmsCaCert { detail: String },
}

/// Pinned dstack KMS Root CA trust anchor.
///
/// The dstack KMS re-mints its self-signed `"Dstack KMS CA"` certificate on
/// startup and replica onboarding using the same keypair and subject DN but a
/// fresh `notAfter` and signature. Root identification therefore matches the
/// pinned anchor's `(subject_dn, spki_der)` rather than exact certificate DER
/// bytes, while trust is always anchored exclusively in the pinned `anchor`.
#[derive(Debug, Clone)]
pub struct KmsRootCa {
    anchor: TrustAnchor<'static>,
    subject_dn: DistinguishedName,
    spki_der: Vec<u8>,
}

impl KmsRootCa {
    pub fn from_pem(pem: &[u8]) -> Result<Self, VerifierError> {
        let mut reader = BufReader::new(pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| VerifierError::ReadKmsCaPem { source })?;
        ensure!(
            certs.len() == 1,
            WrongKmsCaCountSnafu { count: certs.len() }
        );
        let der = certs
            .into_iter()
            .next()
            .expect("length checked to be exactly one");
        Self::from_der(&der)
    }

    pub fn from_der(der: &CertificateDer<'_>) -> Result<Self, VerifierError> {
        let anchor = anchor_from_trusted_cert(der)
            .map_err(|error| VerifierError::InvalidKmsCaCert {
                detail: error.to_string(),
            })?
            .to_owned();
        let (rem, parsed) = X509Certificate::from_der(der.as_ref()).map_err(|error| {
            VerifierError::InvalidKmsCaCert {
                detail: error.to_string(),
            }
        })?;
        ensure!(
            rem.is_empty(),
            InvalidKmsCaCertSnafu {
                detail: "trailing bytes after X.509 DER certificate".to_owned(),
            }
        );
        // x509_parser's `subject().as_raw()` is the full DER-encoded X.500 Name
        // (including the outer SEQUENCE tag and length), which matches what
        // `rustls::DistinguishedName` carries in TLS `certificate_authorities`.
        let subject_dn = DistinguishedName::from(parsed.subject().as_raw().to_vec());
        let spki_der = parsed.public_key().raw.to_vec();
        Ok(Self {
            anchor,
            subject_dn,
            spki_der,
        })
    }

    pub(crate) fn anchor(&self) -> &TrustAnchor<'static> {
        &self.anchor
    }

    pub(crate) fn subject_dn(&self) -> &DistinguishedName {
        &self.subject_dn
    }

    pub(crate) fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Returns `true` iff `cert` has the exact pinned KMS root subject DN and
    /// `SubjectPublicKeyInfo` bytes (tolerant of KMS re-minting its root cert
    /// with a new validity window/signature, while rejecting any different key
    /// or subject). Never confers trust by itself.
    pub(crate) fn matches_root_identity(&self, cert: &X509Certificate<'_>) -> bool {
        cert.subject().as_raw() == self.subject_dn.as_ref()
            && cert.public_key().raw == self.spki_der.as_slice()
    }
}

/// Verifies a dstack peer's TLS certificate chain against a pinned dstack KMS
/// Root CA and an explicit allowlist of peer `AppId`s.
///
/// Used symmetrically for both directions of mTLS:
/// - In `server` mode, implements [`ClientCertVerifier`] requiring explicit
///   leaf `EKU_CLIENT_AUTH` and `digitalSignature`.
/// - In `client` mode, implements [`ServerCertVerifier`] requiring explicit
///   leaf `EKU_SERVER_AUTH` and `digitalSignature`.
#[derive(Debug)]
pub struct DstackPeerVerifier {
    kms_ca: KmsRootCa,
    allowed_apps: BTreeSet<AppId>,
    provider: Arc<CryptoProvider>,
    root_hints: Vec<DistinguishedName>,
}

impl DstackPeerVerifier {
    pub fn new(
        kms_ca: KmsRootCa,
        allowed_apps: impl IntoIterator<Item = AppId>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, VerifierError> {
        let allowed_apps: BTreeSet<AppId> = allowed_apps.into_iter().collect();
        ensure!(!allowed_apps.is_empty(), EmptyAllowlistSnafu);
        let root_hints = vec![kms_ca.subject_dn().clone()];
        Ok(Self {
            kms_ca,
            allowed_apps,
            provider,
            root_hints,
        })
    }

    /// Validates a dstack `GetTlsKey` chain (`[leaf, app_ca(, kms_root_ca)]`)
    /// and returns the KMS-attested [`VerifiedChain`] of the peer.
    pub fn verify_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        required_role: PeerRole,
    ) -> Result<VerifiedChain, TlsError> {
        let verified = verify_dstack_chain(
            &self.kms_ca,
            &self.provider,
            end_entity,
            intermediates,
            now,
            required_role,
        )?;
        if !self.allowed_apps.contains(&verified.app_id) {
            return Err(TlsError::General(format!(
                "dstack peer app_id {} is not in allowlist",
                verified.app_id
            )));
        }
        Ok(verified)
    }
}

/// Validates a dstack `GetTlsKey` certificate chain against `kms_ca` without
/// checking an allowlist, returning the verified [`VerifiedChain`].
///
/// Enforces:
/// 1. Exact chain shape `[leaf, app_ca]` or `[leaf, app_ca, kms_root]`, where
///    an optional trailing root must parse cleanly with no trailing bytes,
///    match `kms_ca`'s pinned subject DN + SPKI, and is discarded (trust is
///    anchored solely in `kms_ca`).
/// 2. Explicit App CA `KeyUsage::keyCertSign`, explicit leaf
///    `KeyUsage::digitalSignature`, and explicit leaf EKU (`serverAuth` or
///    `clientAuth`, never EKU-less leaves).
/// 3. Full `WebPKI` signature, validity-window, `BasicConstraints`, and EKU
///    path verification proving a 2-tier path `end_entity -> app_ca -> kms_ca`.
/// 4. `app_ca` (signed directly by `kms_ca`) carries unique universal primitive
///    OCTET STRING `PHALA_RATLS_CERT_USAGE == "app:ca"` and 20-byte
///    `PHALA_RATLS_APP_ID`.
/// 5. `end_entity` carries unique universal primitive OCTET STRING
///    `PHALA_RATLS_CERT_USAGE == "app:custom"` and 20-byte `PHALA_RATLS_APP_ID`
///    equal to `app_ca`'s `app_id`.
pub fn verify_dstack_chain(
    kms_ca: &KmsRootCa,
    provider: &CryptoProvider,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    required_role: PeerRole,
) -> Result<VerifiedChain, TlsError> {
    let app_ca_der = extract_app_ca_intermediate(kms_ca, intermediates)?;

    let (ca_rem, app_ca) = X509Certificate::from_der(app_ca_der.as_ref())
        .map_err(|error| TlsError::General(format!("failed to parse App CA X.509: {error}")))?;
    if !ca_rem.is_empty() {
        return Err(TlsError::General(
            "trailing bytes after App CA X.509 DER certificate".to_owned(),
        ));
    }
    if app_ca.public_key().raw == kms_ca.spki_der() {
        return Err(TlsError::General(
            "App CA public key must be distinct from KMS root CA".to_owned(),
        ));
    }
    if app_ca.subject().as_raw() == kms_ca.subject_dn().as_ref() {
        return Err(TlsError::General(
            "App CA subject must be distinct from KMS root CA".to_owned(),
        ));
    }
    verify_app_ca_key_usage(&app_ca)?;

    let (leaf_rem, leaf) = X509Certificate::from_der(end_entity.as_ref())
        .map_err(|error| TlsError::General(format!("failed to parse leaf X.509: {error}")))?;
    if !leaf_rem.is_empty() {
        return Err(TlsError::General(
            "trailing bytes after leaf X.509 DER certificate".to_owned(),
        ));
    }
    if leaf.issuer().as_raw() != app_ca.subject().as_raw() {
        return Err(TlsError::General(
            "leaf issuer does not match App CA subject".to_owned(),
        ));
    }

    // Require explicit leaf KeyUsage::digitalSignature and explicit role EKU.
    // WebPKI's `KeyUsage::client_auth()`/`server_auth()` are "required if
    // present" (permitting EKU-less leaves), whereas passing `KeyUsage::required`
    // to WebPKI would reject the genuine EKU-less dstack App CA intermediate.
    verify_leaf_key_and_eku(&leaf, required_role)?;

    // Check dstack extensions before ECDSA verification (fast fail on wrong
    // usage/app_id without echoing attacker-controlled extension strings into
    // warning logs).
    let ca_usage = read_octet_string_ext(&app_ca, PHALA_RATLS_CERT_USAGE_OID, "App CA usage")?;
    if ca_usage != APP_CA_USAGE {
        return Err(TlsError::General(format!(
            "unexpected App CA PHALA_RATLS_CERT_USAGE ({} bytes)",
            ca_usage.len()
        )));
    }
    let ca_app_id = read_app_id_ext(&app_ca, "App CA")?;

    let leaf_usage = read_octet_string_ext(&leaf, PHALA_RATLS_CERT_USAGE_OID, "leaf usage")?;
    if leaf_usage != APP_CUSTOM_USAGE {
        return Err(TlsError::General(format!(
            "unexpected leaf PHALA_RATLS_CERT_USAGE ({} bytes)",
            leaf_usage.len()
        )));
    }
    let leaf_app_id = read_app_id_ext(&leaf, "leaf")?;

    if leaf_app_id != ca_app_id {
        return Err(TlsError::General(format!(
            "leaf app_id {leaf_app_id} does not match KMS-signed App CA app_id {ca_app_id}"
        )));
    }

    // Cryptographically validate the full 2-tier chain end_entity -> app_ca -> kms_ca
    // (signatures, validity timestamps, BasicConstraints, EKU path constraints).
    let leaf_webpki = EndEntityCert::try_from(end_entity)
        .map_err(|error| TlsError::General(format!("invalid leaf certificate: {error}")))?;
    let single_intermediate = [app_ca_der.clone()];
    let verified_path = leaf_webpki
        .verify_for_usage(
            provider.signature_verification_algorithms.all,
            std::slice::from_ref(kms_ca.anchor()),
            &single_intermediate,
            now,
            required_role.webpki_eku(),
            None,
            None,
        )
        .map_err(|error| TlsError::General(format!("WebPKI chain verification failed: {error}")))?;
    if verified_path.intermediate_certificates().count() != 1 {
        return Err(TlsError::General(
            "WebPKI verified path did not traverse the App CA intermediate".to_owned(),
        ));
    }

    let (not_before, not_after) = intersected_validity(&leaf, &app_ca)?;
    Ok(VerifiedChain {
        app_id: ca_app_id,
        not_before,
        not_after,
    })
}

/// Validates that `intermediates` has the exact dstack shape `[app_ca]` or
/// `[app_ca, kms_root]`, where an optional trailing certificate parses cleanly
/// with no trailing DER bytes and matches the pinned `kms_ca` identity
/// (subject DN + SPKI), and returns `&intermediates[0]`.
pub(crate) fn extract_app_ca_intermediate<'a, 'c>(
    kms_ca: &KmsRootCa,
    intermediates: &'a [CertificateDer<'c>],
) -> Result<&'a CertificateDer<'c>, TlsError> {
    match intermediates {
        [app_ca] => Ok(app_ca),
        [app_ca, trailing_root] => {
            let (rem, parsed_root) =
                X509Certificate::from_der(trailing_root.as_ref()).map_err(|error| {
                    TlsError::General(format!(
                        "failed to parse trailing certificate X.509: {error}"
                    ))
                })?;
            if !rem.is_empty() {
                return Err(TlsError::General(
                    "trailing bytes after trailing root X.509 DER certificate".to_owned(),
                ));
            }
            if !kms_ca.matches_root_identity(&parsed_root) {
                return Err(TlsError::General(
                    "trailing intermediate does not match pinned KMS root CA identity".to_owned(),
                ));
            }
            Ok(app_ca)
        }
        other => Err(TlsError::General(format!(
            "expected 1 App CA intermediate (optionally followed by KMS root), found {} intermediates",
            other.len()
        ))),
    }
}

fn verify_app_ca_key_usage(app_ca: &X509Certificate<'_>) -> Result<(), TlsError> {
    let key_usage = app_ca
        .key_usage()
        .map_err(|error| TlsError::General(format!("invalid App CA KeyUsage extension: {error}")))?
        .ok_or_else(|| {
            TlsError::General("App CA certificate missing KeyUsage extension".to_owned())
        })?;
    if !key_usage.value.key_cert_sign() {
        return Err(TlsError::General(
            "App CA certificate KeyUsage must include keyCertSign".to_owned(),
        ));
    }
    Ok(())
}

fn verify_leaf_key_and_eku(
    leaf: &X509Certificate<'_>,
    required_role: PeerRole,
) -> Result<(), TlsError> {
    let key_usage = leaf
        .key_usage()
        .map_err(|error| TlsError::General(format!("invalid leaf KeyUsage extension: {error}")))?
        .ok_or_else(|| {
            TlsError::General("leaf certificate missing KeyUsage extension".to_owned())
        })?;
    if !key_usage.value.digital_signature() {
        return Err(TlsError::General(
            "leaf certificate KeyUsage must include digitalSignature".to_owned(),
        ));
    }

    let eku = leaf
        .extended_key_usage()
        .map_err(|error| {
            TlsError::General(format!("invalid leaf ExtendedKeyUsage extension: {error}"))
        })?
        .ok_or_else(|| {
            TlsError::General("leaf certificate missing ExtendedKeyUsage extension".to_owned())
        })?;
    let role_ok = match required_role {
        PeerRole::Server => eku.value.server_auth,
        PeerRole::Client => eku.value.client_auth,
    };
    if !role_ok {
        return Err(TlsError::General(format!(
            "leaf certificate ExtendedKeyUsage does not authorize {required_role:?}"
        )));
    }
    Ok(())
}

fn intersected_validity(
    leaf: &X509Certificate<'_>,
    app_ca: &X509Certificate<'_>,
) -> Result<(SystemTime, SystemTime), TlsError> {
    let latest_nb_secs = u64::try_from(
        leaf.validity()
            .not_before
            .timestamp()
            .max(app_ca.validity().not_before.timestamp()),
    )
    .map_err(|_| {
        TlsError::General("certificate notBefore timestamp precedes UNIX epoch".to_owned())
    })?;
    let earliest_na_secs = u64::try_from(
        leaf.validity()
            .not_after
            .timestamp()
            .min(app_ca.validity().not_after.timestamp()),
    )
    .map_err(|_| {
        TlsError::General("certificate notAfter timestamp precedes UNIX epoch".to_owned())
    })?;
    let not_before = UNIX_EPOCH
        .checked_add(Duration::from_secs(latest_nb_secs))
        .ok_or_else(|| TlsError::General("certificate notBefore timestamp overflows".to_owned()))?;
    let not_after = UNIX_EPOCH
        .checked_add(Duration::from_secs(earliest_na_secs))
        .ok_or_else(|| TlsError::General("certificate notAfter timestamp overflows".to_owned()))?;
    if not_before >= not_after {
        return Err(TlsError::General(
            "intersected certificate chain validity window is empty".to_owned(),
        ));
    }
    Ok((not_before, not_after))
}

fn read_app_id_ext(cert: &X509Certificate<'_>, role: &str) -> Result<AppId, TlsError> {
    let bytes = read_octet_string_ext(cert, PHALA_RATLS_APP_ID_OID, role)?;
    AppId::try_from_slice(bytes).ok_or_else(|| {
        TlsError::General(format!(
            "{role} PHALA_RATLS_APP_ID must be 20 bytes, got {}",
            bytes.len()
        ))
    })
}

fn read_octet_string_ext<'a>(
    cert: &'a X509Certificate<'a>,
    oid_arcs: &[u64],
    label: &str,
) -> Result<&'a [u8], TlsError> {
    let oid =
        Oid::from(oid_arcs).map_err(|_| TlsError::General(format!("invalid OID for {label}")))?;
    let ext = cert
        .get_extension_unique(&oid)
        .map_err(|_| TlsError::General(format!("duplicate {label} extension")))?
        .ok_or_else(|| TlsError::General(format!("missing {label} extension")))?;
    let (rem, obj) = parse_der_octetstring(ext.value)
        .map_err(|_| TlsError::General(format!("malformed DER octet string in {label}")))?;
    if !rem.is_empty() {
        return Err(TlsError::General(format!(
            "trailing bytes in {label} DER octet string"
        )));
    }
    if obj.header.class() != Class::Universal
        || obj.header.is_constructed()
        || obj.header.tag() != Tag::OctetString
    {
        return Err(TlsError::General(format!(
            "{label} extension must be a primitive universal OCTET STRING"
        )));
    }
    obj.as_slice()
        .map_err(|_| TlsError::General(format!("{label} extension was not an octet string")))
}

impl ClientCertVerifier for DstackPeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.root_hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let verified = self.verify_chain(end_entity, intermediates, now, PeerRole::Client)?;
        tracing::debug!(app_id = %verified.app_id, "verified dstack client peer");
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

impl ServerCertVerifier for DstackPeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let verified = self.verify_chain(end_entity, intermediates, now, PeerRole::Server)?;
        tracing::debug!(app_id = %verified.app_id, "verified dstack server peer");
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
