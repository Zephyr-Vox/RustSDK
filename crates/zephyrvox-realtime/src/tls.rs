use std::sync::{Arc, Mutex};

use rustls::{
    CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    crypto::{self, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use sha2::{Digest, Sha256};

use crate::RealtimeError;
use zephyrvox_wire::Fingerprint;

#[derive(Debug, Clone, Copy)]
pub(crate) enum PinFailure {
    PinMismatch {
        /// Fingerprint carried by the card.
        expected: Fingerprint,
        /// Fingerprint computed from the peer certificate.
        actual: Fingerprint,
    },
    /// The certificate could not be checked.
    InvalidCertificate,
}

type PinFailureState = Arc<Mutex<Option<PinFailure>>>;

/// Builds the custom rustls verifier used by the WebSocket connector.
///
/// Certificate hostname, validity period, and TLS handshake signature checks
/// remain enabled. The server-card SPKI pin is checked for both self-signed
/// (`auto` mode) and CA-signed (`file` mode) leaf certificates, and any TLS
/// failure terminates the connection attempt without a plaintext fallback.
pub(crate) fn pinned_client_config(
    expected: Fingerprint,
) -> Result<(rustls::ClientConfig, PinFailureState), RealtimeError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let failure = Arc::new(Mutex::new(None));
    let verifier = Arc::new(PinnedServerCertVerifier {
        expected,
        provider: Arc::clone(&provider),
        failure: Arc::clone(&failure),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|error| RealtimeError::Transport(format!("invalid TLS configuration: {error}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok((config, failure))
}

#[derive(Debug)]
struct PinnedServerCertVerifier {
    expected: Fingerprint,
    provider: Arc<CryptoProvider>,
    failure: Arc<Mutex<Option<PinFailure>>>,
}

impl PinnedServerCertVerifier {
    /// Records the first certificate classification for transport diagnostics.
    fn record_failure(&self, failure: PinFailure) {
        if let Ok(mut recorded) = self.failure.lock() {
            if recorded.is_none() {
                *recorded = Some(failure);
            }
        }
    }
}

impl PinFailure {
    /// Converts the verifier classification into the public transport error.
    pub(crate) fn into_error(self) -> RealtimeError {
        match self {
            Self::PinMismatch { expected, actual } => RealtimeError::TlsPinMismatch {
                expected: expected.to_hex(),
                actual: actual.to_hex(),
            },
            Self::InvalidCertificate => RealtimeError::TlsCertificateInvalid,
        }
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    /// Checks the card SPKI pin, X.509 encoding, server name, and validity
    /// window for both self-signed and CA-signed leaf certificates.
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
            self.record_failure(PinFailure::InvalidCertificate);
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        };
        let actual = Fingerprint::from_bytes(spki_digest);
        if !actual.ct_eq(&self.expected) {
            self.record_failure(PinFailure::PinMismatch {
                expected: self.expected,
                actual,
            });
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }

        let certificate = ParsedCertificate::try_from(end_entity).inspect_err(|_| {
            self.record_failure(PinFailure::InvalidCertificate);
        })?;
        verify_server_name(&certificate, server_name).inspect_err(|_| {
            self.record_failure(PinFailure::InvalidCertificate);
        })?;

        let now_secs = now.as_secs() as i64;
        if now_secs < not_before {
            self.record_failure(PinFailure::InvalidCertificate);
            return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now_secs > not_after {
            self.record_failure(PinFailure::InvalidCertificate);
            return Err(TlsError::InvalidCertificate(CertificateError::Expired));
        }

        Ok(ServerCertVerified::assertion())
    }

    /// Delegates TLS 1.2 handshake signature verification to rustls' provider.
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

    /// Delegates TLS 1.3 handshake signature verification to rustls' provider.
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

    /// Returns the signature schemes supported by the configured provider.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Extracts the DER SubjectPublicKeyInfo SHA-256 digest and validity timestamps.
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
    if read_tlv(tbs, offset)?.0 == 0xa0 {
        offset = read_tlv(tbs, offset)?.3;
    }
    for _ in 0..3 {
        offset = read_tlv(tbs, offset)?.3;
    }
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
    offset = read_tlv(tbs, offset)?.3;
    let (spki_tag, _, _, spki_next) = read_tlv(tbs, offset)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some((Sha256::digest(&tbs[offset..spki_next]).into(), not_before, not_after))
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

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Reads one definite-length DER TLV without allocating.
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

    use rustls::{
        client::danger::ServerCertVerifier,
        pki_types::{CertificateDer, ServerName, UnixTime},
    };

    use super::*;

    fn decode_b64(input: &str) -> Vec<u8> {
        let table = |b: u8| -> Option<u8> {
            match b {
                b'A'..=b'Z' => Some(b - b'A'),
                b'a'..=b'z' => Some(b - b'a' + 26),
                b'0'..=b'9' => Some(b - b'0' + 52),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        };
        let bytes: Vec<u8> = input.bytes().filter(|&b| b != b'=').collect();
        let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
        let mut i = 0;
        while i < bytes.len() {
            let a = table(bytes[i]).unwrap();
            let b = table(bytes[i + 1]).unwrap();
            out.push((a << 2) | (b >> 4));
            if i + 2 < bytes.len() {
                let c = table(bytes[i + 2]).unwrap();
                out.push((b << 4) | (c >> 2));
                if i + 3 < bytes.len() {
                    let d = table(bytes[i + 3]).unwrap();
                    out.push((c << 6) | d);
                }
            }
            i += 4;
        }
        out
    }

    const TEST_CA_SIGNED_LEAF_B64: &str = "MIIBcTCCARigAwIBAgIUGJJkC/cn3kJ0MXf6AqoaDyUD0ZEwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMWmVwaHlyVGVzdENBMB4XDTI2MTIxMTEyNDEwM1oXDTM2MTIwODEyNDEwM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKymGGiuMBp63Cu8tIs2pBBgIaaxwMR0Zc9rDu+g7uAvR5AzBHyjbrM3aoaAgXjPmbdwMP9LYMGksYrrCOFs5TKNFMEMwLAYDVR0RBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0cAMEQCIFf1roiz5etrdXsg3TxpodWoSe8XnW0GjFY8sYhn2RT7AiAEddbUCaRokyzPRAevm/hnRfThghOLM7l+DBKAKgOfOQ==";
    const TEST_CA_CERT_B64: &str = "MIIBYjCCAQigAwIBAgIUBku9kw2jQoRYRhby1sit+kbSDlEwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMWmVwaHlyVGVzdENBMB4XDTI2MTIxMTEyNDEwM1oXDTM2MTIwODEyNDEwM1owFzEVMBMGA1UEAwwMWmVwaHlyVGVzdENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEGw5bvW6o0RSvfI6Op6155Qq+Yvh6B7pLejjFQz4dun1qYx3jVAG2aAzEZLOZ8O/J6JgvK54lBtZ0Sau7pYCAaMyMDAwHQYDVR0OBBYEFGtIwE+3s8A/N42TJpuDvDPAuEUxMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgFj7M6wITlKT5NRLFxGoozl3u2uoZDcYw0FKQKQXncTcCIQDSlUIjM3rjydtgy4uZDnpXlu5retmhp0s5QsOLQBb89g==";
    const TEST_LEAF_SPKI_HEX: &str =
        "fa02eade27dcf53d2d4becccbdeea0f2f995c2ac6c816595106a0917e4f5402c";

    /// P1-7 (WS): CommunityServer file mode supports CA-signed certificates.
    #[test]
    fn repro_p1_7_ws_pinned_verifier_accepts_ca_signed_leaf_cert() {
        let leaf_der = decode_b64(TEST_CA_SIGNED_LEAF_B64);
        let ca_der = decode_b64(TEST_CA_CERT_B64);
        let expected = Fingerprint::parse_hex(TEST_LEAF_SPKI_HEX).unwrap();
        let verifier = PinnedServerCertVerifier {
            expected,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
            failure: Arc::new(Mutex::new(None)),
        };
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
        let server_name = ServerName::try_from("localhost").unwrap();
        let result = verifier.verify_server_cert(
            &CertificateDer::from(leaf_der.clone()),
            &[CertificateDer::from(ca_der)],
            &server_name,
            &[],
            now,
        );
        assert!(
            result.is_ok(),
            "WS pinned verifier rejected valid CA-signed leaf certificate: {result:?}"
        );

        let expired = UnixTime::since_unix_epoch(Duration::from_secs(2_500_000_000));
        assert!(matches!(
            verifier.verify_server_cert(
                &CertificateDer::from(leaf_der),
                &[],
                &server_name,
                &[],
                expired,
            ),
            Err(TlsError::InvalidCertificate(CertificateError::Expired))
        ));
    }
}
