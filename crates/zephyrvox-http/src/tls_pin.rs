use std::{error::Error as StdError, fmt, sync::Arc};

use rustls::{
    CertificateError, DigitallySignedStruct, Error as TlsError, OtherError, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    crypto::{self, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use sha2::{Digest, Sha256};

use crate::errors::HttpError;
use zephyrvox_wire::Fingerprint;

/// The failure observed while rustls was validating one pinned connection.
///
/// Carried directly inside [`TlsError::Other`] so concurrent HTTP requests on a
/// shared `reqwest::Client` never race over a single mutable failure slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsVerificationFailure {
    /// The peer certificate had a different SPKI fingerprint.
    PinMismatch {
        /// Fingerprint supplied by the server card.
        expected: Fingerprint,
        /// Fingerprint computed from the peer leaf certificate.
        actual: Fingerprint,
    },
    /// Certificate encoding, validity, or server-name validation failed.
    InvalidCertificate,
}

impl fmt::Display for TlsVerificationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PinMismatch { expected, actual } => write!(
                formatter,
                "TLS SPKI pin mismatch: expected {}, got {}",
                expected.to_hex(),
                actual.to_hex()
            ),
            Self::InvalidCertificate => write!(formatter, "TLS peer certificate is invalid"),
        }
    }
}

impl StdError for TlsVerificationFailure {}

impl TlsVerificationFailure {
    fn into_tls_error(self) -> TlsError {
        TlsError::Other(OtherError(Arc::new(self)))
    }
}

/// Walks an error chain (including `std::io::Error::get_ref()`) to recover a
/// per-handshake pinned TLS failure.
pub(crate) fn extract_tls_failure(error: &(dyn StdError + 'static)) -> Option<TlsVerificationFailure> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(err) = current {
        if let Some(failure) = err.downcast_ref::<TlsVerificationFailure>() {
            return Some(*failure);
        }
        if let Some(TlsError::Other(other)) = err.downcast_ref::<TlsError>() {
            if let Some(failure) = other.0.downcast_ref::<TlsVerificationFailure>() {
                return Some(*failure);
            }
        }
        if let Some(other) = err.downcast_ref::<OtherError>() {
            if let Some(failure) = other.0.downcast_ref::<TlsVerificationFailure>() {
                return Some(*failure);
            }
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

/// Builds a rustls client config that trusts only the pinned CommunityServer.
pub(crate) fn pinned_client_config(expected: Fingerprint) -> Result<rustls::ClientConfig, HttpError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedServerCertVerifier {
        expected,
        provider: Arc::clone(&provider),
    });
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|error| HttpError::Transport(format!("invalid TLS configuration: {error}")))
        .map(|builder| {
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        })
}

/// Verifies the pinned leaf certificate (both self-signed `auto` mode and
/// CA-signed `file` mode) while retaining hostname, validity window, and TLS
/// handshake signature verification.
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
        let Some((spki_digest, not_before, not_after)) = parse_spki_and_validity(end_entity.as_ref())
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

        let certificate = ParsedCertificate::try_from(end_entity)
            .map_err(|_| TlsVerificationFailure::InvalidCertificate.into_tls_error())?;
        verify_server_name(&certificate, server_name)
            .map_err(|_| TlsVerificationFailure::InvalidCertificate.into_tls_error())?;

        let now_secs = now.as_secs() as i64;
        if now_secs < not_before || now_secs > not_after {
            return Err(TlsVerificationFailure::InvalidCertificate.into_tls_error());
        }

        // The leaf SPKI is the explicit trust anchor (for both self-signed and
        // externally CA-signed certificates), and TLS 1.2/1.3 CertificateVerify
        // proves possession of the corresponding private key.
        let _ = CertificateError::Expired;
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

/// Extracts the leaf SPKI SHA-256 digest and `(notBefore, notAfter)` Unix
/// timestamps from one DER-encoded X.509 certificate.
fn parse_spki_and_validity(certificate: &[u8]) -> Option<([u8; 32], i64, i64)> {
    let (tag, certificate_start, certificate_end, certificate_next) = read_tlv(certificate, 0)?;
    if tag != 0x30 || certificate_next != certificate.len() {
        return None;
    }
    let (tag, tbs_start, tbs_end, _) =
        read_tlv(&certificate[certificate_start..certificate_end], 0)?;
    if tag != 0x30 {
        return None;
    }
    let tbs = &certificate[certificate_start + tbs_start..certificate_start + tbs_end];
    let mut offset = 0;
    // Optional [0] EXPLICIT Version
    if read_tlv(tbs, offset)?.0 == 0xa0 {
        offset = read_tlv(tbs, offset)?.3;
    }
    // Skip serialNumber, signature, issuer
    for _ in 0..3 {
        offset = read_tlv(tbs, offset)?.3;
    }
    // Field 4: Validity SEQUENCE { notBefore, notAfter }
    let (val_tag, val_start, val_end, val_next) = read_tlv(tbs, offset)?;
    if val_tag != 0x30 {
        return None;
    }
    let validity = &tbs[val_start..val_end];
    let (nb_tag, nb_start, nb_end, nb_next) = read_tlv(validity, 0)?;
    let (na_tag, na_start, na_end, na_next) = read_tlv(validity, nb_next)?;
    if na_next != validity.len() {
        return None;
    }
    let not_before = parse_x509_time(nb_tag, &validity[nb_start..nb_end])?;
    let not_after = parse_x509_time(na_tag, &validity[na_start..na_end])?;
    offset = val_next;
    // Skip subject
    offset = read_tlv(tbs, offset)?.3;
    // Field 6: SubjectPublicKeyInfo
    let (spki_tag, _, _, spki_next) = read_tlv(tbs, offset)?;
    if spki_tag != 0x30 {
        return None;
    }
    let digest = Sha256::digest(&tbs[offset..spki_next]);
    Some((digest.into(), not_before, not_after))
}

/// Parses RFC 5280 UTCTime (`0x17`) or GeneralizedTime (`0x18`) into Unix
/// seconds.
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
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Howard Hinnant's exact civil-date to Unix-epoch-days conversion.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn read_tlv(input: &[u8], offset: usize) -> Option<(u8, usize, usize, usize)> {
    let tag = *input.get(offset)?;
    let length_byte = *input.get(offset + 1)?;
    let (length, content_start) = if length_byte & 0x80 == 0 {
        (length_byte as usize, offset + 2)
    } else {
        let length_bytes = (length_byte & 0x7f) as usize;
        if length_bytes == 0 || length_bytes > 8 {
            return None;
        }
        let mut length = 0_usize;
        for byte in input.get(offset + 2..offset + 2 + length_bytes)? {
            length = length.checked_shl(8)?.checked_add(*byte as usize)?;
        }
        (length, offset + 2 + length_bytes)
    };
    let content_end = content_start.checked_add(length)?;
    if content_end > input.len() {
        return None;
    }
    Some((tag, content_start, content_end, content_end))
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
    const TEST_CA_CERT_B64: &str = "MIIBYjCCAQigAwIBAgIUBku9kw2jQoRYRhby1sit+kbSDlEwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMWmVwaHlyVGVzdENBMB4XDTI2MTIxMTEyNDEwM1oXDTM2MTIwODEyNDEwM1owFzEVMBMGA1UEAwwMWmVwaHlyVGVzdENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEGw5bvW6o0RSvfI6Op6155Qq+Yvh6B7pLejjFQz4dun1qYx3jVAG2aAzEZLOZ8O/J6JgvK54lBtZ0Sau7pYCAaMyMDAwHQYDVR0OBBYEFGtIwE+3s8A/N42TJpuDvDPAuEUxMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgFj7M6wITlKT5NRLFxGoozl3u2uoZDcYw0FKQKQXncTcCIQDSlUIjM3rjydtgy4uZDnpXlu5retmhp0s5QsOLQBb89g==";
    const TEST_LEAF_SPKI_HEX: &str =
        "fa02eade27dcf53d2d4becccbdeea0f2f995c2ac6c816595106a0917e4f5402c";

    /// P1-7 (HTTP): CommunityServer file mode supports CA-signed certificates.
    /// The pinned SPKI verifier must accept a CA-signed leaf cert when SPKI pin,
    /// server name, and validity period all match, while rejecting wrong pins,
    /// wrong hostnames, and expired/not-yet-valid times.
    #[test]
    fn repro_p1_7_http_pinned_verifier_accepts_ca_signed_leaf_cert() {
        let leaf_der = STANDARD.decode(TEST_CA_SIGNED_LEAF_B64).unwrap();
        let ca_der = STANDARD.decode(TEST_CA_CERT_B64).unwrap();
        let expected = Fingerprint::parse_hex(TEST_LEAF_SPKI_HEX).unwrap();
        let verifier = PinnedServerCertVerifier {
            expected,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        };
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
        let server_name = ServerName::try_from("localhost").unwrap();
        let result = verifier.verify_server_cert(
            &CertificateDer::from(leaf_der.clone()),
            &[CertificateDer::from(ca_der.clone())],
            &server_name,
            &[],
            now,
        );
        assert!(
            result.is_ok(),
            "HTTP pinned verifier rejected valid CA-signed leaf certificate: {result:?}"
        );

        // Wrong hostname must fail.
        let wrong_name = ServerName::try_from("wrong.example").unwrap();
        let err = verifier
            .verify_server_cert(
                &CertificateDer::from(leaf_der.clone()),
                &[],
                &wrong_name,
                &[],
                now,
            )
            .unwrap_err();
        assert_eq!(
            extract_tls_failure(&err),
            Some(TlsVerificationFailure::InvalidCertificate)
        );

        // Expired timestamp must fail.
        let expired = UnixTime::since_unix_epoch(Duration::from_secs(2_500_000_000));
        let err = verifier
            .verify_server_cert(
                &CertificateDer::from(leaf_der.clone()),
                &[],
                &server_name,
                &[],
                expired,
            )
            .unwrap_err();
        assert_eq!(
            extract_tls_failure(&err),
            Some(TlsVerificationFailure::InvalidCertificate)
        );

        // Wrong SPKI pin must report PinMismatch through both direct TlsError
        // and wrapped io::Error chains (as produced by hyper-rustls/reqwest).
        let wrong_verifier = PinnedServerCertVerifier {
            expected: Fingerprint::from_bytes([0_u8; 32]),
            provider: Arc::new(rustls::crypto::ring::default_provider()),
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
        assert!(matches!(
            extract_tls_failure(&err),
            Some(TlsVerificationFailure::PinMismatch { .. })
        ));
        let wrapped = std::io::Error::new(std::io::ErrorKind::InvalidData, err);
        assert!(matches!(
            extract_tls_failure(&wrapped),
            Some(TlsVerificationFailure::PinMismatch { .. })
        ));
    }
}
