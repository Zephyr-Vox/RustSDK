//! Shared TLS SPKI fingerprint verifier for HTTP and WebSocket transports.
//!
//! Per-handshake failures are carried directly inside `rustls::Error::Other` so
//! concurrent requests/connections never share mutable error state.

use std::{error::Error as StdError, fmt, sync::Arc};

use rustls::{
    DigitallySignedStruct, Error as TlsError, OtherError, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    crypto::{self, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use sha2::{Digest, Sha256};

use crate::Fingerprint;

/// Per-handshake TLS verification failure carried inside `rustls::Error::Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVerificationFailure {
    /// Leaf certificate SPKI SHA-256 digest did not match the pinned server card.
    PinMismatch {
        /// Expected fingerprint from the [`crate::ServerCard`].
        expected: Fingerprint,
        /// Actual SPKI SHA-256 fingerprint observed on the peer certificate.
        actual: Fingerprint,
    },
    /// Leaf certificate DER structure, hostname SAN, or validity window failed verification.
    InvalidCertificate,
}

impl fmt::Display for TlsVerificationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PinMismatch { expected, actual } => write!(
                f,
                "TLS SPKI pin mismatch: expected {expected}, got {actual}"
            ),
            Self::InvalidCertificate => write!(f, "TLS peer certificate is invalid"),
        }
    }
}

impl StdError for TlsVerificationFailure {}

impl TlsVerificationFailure {
    fn into_tls_error(self) -> TlsError {
        TlsError::Other(OtherError(Arc::new(self)))
    }
}

/// Walks an arbitrary error chain (including `std::io::Error::get_ref`) to
/// recover a per-handshake [`TlsVerificationFailure`].
pub fn extract_tls_failure(error: &(dyn StdError + 'static)) -> Option<TlsVerificationFailure> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(err) = current {
        if let Some(failure) = err.downcast_ref::<TlsVerificationFailure>() {
            return Some(*failure);
        }
        if let Some(TlsError::Other(other)) = err.downcast_ref::<TlsError>()
            && let Some(failure) = other.0.downcast_ref::<TlsVerificationFailure>()
        {
            return Some(*failure);
        }
        if let Some(other) = err.downcast_ref::<OtherError>()
            && let Some(failure) = other.0.downcast_ref::<TlsVerificationFailure>()
        {
            return Some(*failure);
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && let Some(found) = extract_tls_failure(inner)
        {
            return Some(found);
        }
        current = err.source();
    }
    None
}

/// Ensures a process-wide `rustls` [`CryptoProvider`] is installed and returns it.
///
/// Respects any provider already installed by the host application; otherwise
/// installs the `ring` provider so CMake-free cross-platform desktop builds and
/// `reqwest` (`rustls-no-provider`) initialize cleanly without panicking.
pub fn ensure_default_crypto_provider() -> Arc<CryptoProvider> {
    if let Some(existing) = CryptoProvider::get_default() {
        return Arc::clone(existing);
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();
    if let Some(installed) = CryptoProvider::get_default() {
        return Arc::clone(installed);
    }
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a `rustls::ClientConfig` pinning the server leaf SPKI fingerprint.
///
/// Validates SPKI pin, hostname/IP SAN matching, certificate validity period,
/// and TLS 1.2/1.3 handshake signatures while supporting both self-signed and
/// externally CA-signed server certificates.
pub fn pinned_client_config(expected: Fingerprint) -> Result<rustls::ClientConfig, TlsError> {
    let provider = ensure_default_crypto_provider();
    let verifier = Arc::new(PinnedServerCertVerifier {
        expected,
        provider: Arc::clone(&provider),
    });
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map(|builder| {
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        })
}

#[derive(Debug)]
struct PinnedServerCertVerifier {
    expected: Fingerprint,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let certificate = ParsedCertificate::try_from(end_entity)
            .map_err(|_| TlsVerificationFailure::InvalidCertificate.into_tls_error())?;

        let Some((spki_digest, not_before, not_after)) =
            parse_spki_and_validity(end_entity.as_ref())
        else {
            return Err(TlsVerificationFailure::InvalidCertificate.into_tls_error());
        };
        let actual = Fingerprint::from_bytes(spki_digest);
        if !actual.ct_eq(&self.expected) {
            return Err(TlsVerificationFailure::PinMismatch {
                expected: self.expected,
                actual,
            }
            .into_tls_error());
        }

        verify_server_name(&certificate, server_name)
            .map_err(|_| TlsVerificationFailure::InvalidCertificate.into_tls_error())?;

        let now_secs = now.as_secs() as i64;
        if now_secs < not_before || now_secs > not_after {
            return Err(TlsVerificationFailure::InvalidCertificate.into_tls_error());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        crypto::verify_tls12_signature(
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
        crypto::verify_tls13_signature(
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

fn parse_spki_and_validity(certificate: &[u8]) -> Option<([u8; 32], i64, i64)> {
    let (tag, cert_start, cert_end) = read_tlv(certificate, 0)?;
    if tag != 0x30 || cert_end != certificate.len() {
        return None;
    }
    let cert_body = &certificate[cert_start..cert_end];
    let (tbs_tag, tbs_start, tbs_end) = read_tlv(cert_body, 0)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Verify signatureAlgorithm (SEQUENCE) and signatureValue (BIT STRING) follow TBSCertificate.
    let (sig_alg_tag, _, sig_alg_end) = read_tlv(cert_body, tbs_end)?;
    if sig_alg_tag != 0x30 {
        return None;
    }
    let (sig_val_tag, _, sig_val_end) = read_tlv(cert_body, sig_alg_end)?;
    if sig_val_tag != 0x03 || sig_val_end != cert_body.len() {
        return None;
    }

    let tbs = &cert_body[tbs_start..tbs_end];
    let mut offset = 0;
    // Optional [0] EXPLICIT Version
    let (first_tag, _, first_end) = read_tlv(tbs, offset)?;
    if first_tag == 0xa0 {
        offset = first_end;
    }
    // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE)
    let (serial_tag, _, serial_end) = read_tlv(tbs, offset)?;
    if serial_tag != 0x02 {
        return None;
    }
    let (sig_tag, _, sig_end) = read_tlv(tbs, serial_end)?;
    if sig_tag != 0x30 {
        return None;
    }
    let (issuer_tag, _, issuer_end) = read_tlv(tbs, sig_end)?;
    if issuer_tag != 0x30 {
        return None;
    }
    offset = issuer_end;

    // validity (SEQUENCE { notBefore Time, notAfter Time })
    let (val_tag, val_start, val_end) = read_tlv(tbs, offset)?;
    if val_tag != 0x30 {
        return None;
    }
    let validity = &tbs[val_start..val_end];
    let (nb_tag, nb_start, nb_end) = read_tlv(validity, 0)?;
    let (na_tag, na_start, na_end) = read_tlv(validity, nb_end)?;
    if na_end != validity.len() {
        return None;
    }
    let not_before = parse_x509_time(nb_tag, &validity[nb_start..nb_end])?;
    let not_after = parse_x509_time(na_tag, &validity[na_start..na_end])?;

    // subject (SEQUENCE)
    let (subj_tag, _, subj_end) = read_tlv(tbs, val_end)?;
    if subj_tag != 0x30 {
        return None;
    }
    // subjectPublicKeyInfo (SEQUENCE)
    let (spki_tag, _, spki_end) = read_tlv(tbs, subj_end)?;
    if spki_tag != 0x30 {
        return None;
    }
    let digest = Sha256::digest(&tbs[subj_end..spki_end]);
    Some((digest.into(), not_before, not_after))
}

fn parse_x509_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    let parse_digits = |slice: &[u8]| -> Option<i64> {
        let mut value = 0_i64;
        for &byte in slice {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value * 10 + i64::from(byte - b'0');
        }
        Some(value)
    };
    let (year, rest) = match tag {
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return None;
            }
            let yy = parse_digits(&bytes[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return None;
            }
            let year = parse_digits(&bytes[0..4])?;
            (year, &bytes[4..14])
        }
        _ => return None,
    };
    let month = parse_digits(&rest[0..2])?;
    let day = parse_digits(&rest[2..4])?;
    let hour = parse_digits(&rest[4..6])?;
    let minute = parse_digits(&rest[6..8])?;
    let second = parse_digits(&rest[8..10])?;
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn read_tlv(input: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
    let tag = *input.get(offset)?;
    let length_byte = *input.get(offset + 1)?;
    let (length, content_start) = if length_byte & 0x80 == 0 {
        (length_byte as usize, offset + 2)
    } else {
        let length_bytes = (length_byte & 0x7f) as usize;
        if length_bytes == 0 || length_bytes > std::mem::size_of::<usize>() {
            return None;
        }
        let slice = input.get(offset + 2..offset + 2 + length_bytes)?;
        // Reject non-canonical DER lengths with leading zero byte.
        if slice[0] == 0 {
            return None;
        }
        let mut length = 0_usize;
        for &byte in slice {
            if length > (usize::MAX >> 8) {
                return None;
            }
            length = (length << 8) | (byte as usize);
        }
        // Reject non-minimal long form for lengths < 128.
        if length < 128 {
            return None;
        }
        (length, offset + 2 + length_bytes)
    };
    let content_end = content_start.checked_add(length)?;
    if content_end > input.len() {
        return None;
    }
    Some((tag, content_start, content_end))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use rustls::{
        client::danger::ServerCertVerifier,
        pki_types::{CertificateDer, ServerName, UnixTime},
    };

    use super::*;

    const TEST_CA_SIGNED_LEAF_B64: &str = "MIIBcTCCARigAwIBAgIUGJJkC/cn3kJ0MXf6AqoaDyUD0ZEwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMWmVwaHlyVGVzdENBMB4XDTI2MTIxMTEyNDEwM1oXDTM2MTIwODEyNDEwM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKymGGiuMBp63Cu8tIs2pBBgIaaxwMR0Zc9rDu+g7uAvR5AzBHyjbrM3aoaAgXjPmbdwMP9LYMGksYrrCOFs5TKNFMEMwLAYDVR0RBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0cAMEQCIFf1roiz5etrdXsg3TxpodWoSe8XnW0GjFY8sYhn2RT7AiAEddbUCaRokyzPRAevm/hnRfThghOLM7l+DBKAKgOfOQ==";
    const TEST_LEAF_SPKI_HEX: &str =
        "fa02eade27dcf53d2d4becccbdeea0f2f995c2ac6c816595106a0917e4f5402c";

    #[test]
    fn pinned_verifier_accepts_valid_leaf_and_reports_typed_mismatch() {
        let leaf_der = STANDARD.decode(TEST_CA_SIGNED_LEAF_B64).unwrap();
        let expected = Fingerprint::parse_canonical(TEST_LEAF_SPKI_HEX).unwrap();
        let verifier = PinnedServerCertVerifier {
            expected,
            provider: ensure_default_crypto_provider(),
        };
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
        let server_name = ServerName::try_from("localhost").unwrap();

        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(leaf_der.clone()),
                    &[],
                    &server_name,
                    &[],
                    now,
                )
                .is_ok()
        );

        let wrong_expected = Fingerprint::from_bytes([0_u8; 32]);
        let wrong_verifier = PinnedServerCertVerifier {
            expected: wrong_expected,
            provider: ensure_default_crypto_provider(),
        };
        let err = wrong_verifier
            .verify_server_cert(
                &CertificateDer::from(leaf_der),
                &[],
                &server_name,
                &[],
                now,
            )
            .unwrap_err();
        let wrapped = std::io::Error::new(std::io::ErrorKind::InvalidData, err);
        assert_eq!(
            extract_tls_failure(&wrapped),
            Some(TlsVerificationFailure::PinMismatch {
                expected: wrong_expected,
                actual: expected,
            })
        );
    }

    #[test]
    fn der_and_x509_time_reject_non_canonical_lengths_and_impossible_dates() {
        // Long-form length encoding for value < 128 must be rejected.
        assert!(read_tlv(&[0x04, 0x81, 0x01, 0x00], 0).is_none());
        // Leading zero in long-form length must be rejected.
        assert!(read_tlv(&[0x04, 0x82, 0x00, 0x80], 0).is_none());
        // Impossible calendar dates must be rejected.
        assert!(parse_x509_time(0x17, b"260231000000Z").is_none());
        assert!(parse_x509_time(0x17, b"260229000000Z").is_none()); // 2026 is not leap
        assert!(parse_x509_time(0x17, b"240229000000Z").is_some()); // 2024 is leap
        assert!(parse_x509_time(0x17, b"260431000000Z").is_none());
    }
}
