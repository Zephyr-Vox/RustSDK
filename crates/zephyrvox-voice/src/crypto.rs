use std::fmt;

use aes_gcm::{
    Aes256Gcm, Tag,
    aead::{AeadInOut, KeyInit},
};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};
use zephyrvox_types::VoiceSessionId;
use zephyrvox_wire::UDP_AEAD_TAG_SIZE;

use crate::PacketError;

const C2S_INFO: &[u8] = b"zephyrvox-voice-c2s-v1";
const S2C_INFO: &[u8] = b"zephyrvox-voice-s2c-v1";

/// A 32-byte master session key negotiated via WebSocket `voice.join`.
///
/// Zeroed automatically on drop, redacted in [`Debug`], and compared in
/// constant time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKey([u8; 32]);

impl SessionKey {
    /// Wraps raw 32-byte key material.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte key slice.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for SessionKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for SessionKey {}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted-session-key>")
    }
}

/// Direction-separated AES-256-GCM ciphers derived from one [`SessionKey`].
pub(crate) struct DirectionKeys {
    pub(crate) c2s: Aes256Gcm,
    pub(crate) s2c: Aes256Gcm,
}

impl DirectionKeys {
    pub(crate) fn derive(session_id: VoiceSessionId, master_key: &SessionKey) -> Self {
        let hkdf = Hkdf::<Sha256>::new(Some(session_id.as_bytes()), master_key.as_bytes());
        let c2s = derive_cipher(&hkdf, C2S_INFO);
        let s2c = derive_cipher(&hkdf, S2C_INFO);
        Self { c2s, s2c }
    }
}

/// Computes the deterministic 96-bit AES-GCM nonce for one transport sequence (`4B zero || 8B be64(seq)`).
pub(crate) fn nonce_for(sequence: u64) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

fn derive_cipher(hkdf: &Hkdf<Sha256>, info: &[u8]) -> Aes256Gcm {
    let mut material = [0_u8; 32];
    hkdf.expand(info, &mut material)
        .expect("HKDF output length is fixed at 32 bytes");
    let cipher = Aes256Gcm::new_from_slice(&material)
        .expect("AES-256 accepts fixed 32-byte HKDF output");
    material.zeroize();
    cipher
}

/// Encrypts `body` in-place inside `packet` and writes the 16-byte AEAD tag directly after it.
///
/// `packet` must contain `[header (30B) | plaintext_body (body_len) | tag_space (16B)]`.
pub(crate) fn seal_in_place(
    cipher: &Aes256Gcm,
    sequence: u64,
    header_len: usize,
    body_len: usize,
    packet: &mut [u8],
) -> Result<(), PacketError> {
    if sequence == 0 {
        return Err(PacketError::SequenceZero);
    }
    let required = header_len + body_len + UDP_AEAD_TAG_SIZE;
    if packet.len() < required {
        return Err(PacketError::PacketTooShort {
            actual: packet.len(),
        });
    }
    let (header, rest) = packet.split_at_mut(header_len);
    let (body, tag_slot) = rest.split_at_mut(body_len);
    let nonce = nonce_for(sequence);
    let tag = cipher
        .encrypt_inout_detached((&nonce).into(), header, body.into())
        .map_err(|_| PacketError::AuthenticationFailed)?;
    tag_slot[..UDP_AEAD_TAG_SIZE].copy_from_slice(tag.as_slice());
    Ok(())
}

/// Authenticates and decrypts `body` in-place inside `packet`, returning the plaintext slice length.
pub(crate) fn open_in_place(
    cipher: &Aes256Gcm,
    sequence: u64,
    header_len: usize,
    packet: &mut [u8],
) -> Result<usize, PacketError> {
    if sequence == 0 {
        return Err(PacketError::SequenceZero);
    }
    if packet.len() < header_len + UDP_AEAD_TAG_SIZE {
        return Err(PacketError::PacketTooShort {
            actual: packet.len(),
        });
    }
    let body_len = packet.len() - header_len - UDP_AEAD_TAG_SIZE;
    let (header, rest) = packet.split_at_mut(header_len);
    let (body, tag_bytes) = rest.split_at_mut(body_len);
    let tag = Tag::try_from(&tag_bytes[..UDP_AEAD_TAG_SIZE])
        .map_err(|_| PacketError::AuthenticationFailed)?;
    let nonce = nonce_for(sequence);
    cipher
        .decrypt_inout_detached((&nonce).into(), header, body.into(), &tag)
        .map_err(|_| PacketError::AuthenticationFailed)?;
    Ok(body_len)
}
