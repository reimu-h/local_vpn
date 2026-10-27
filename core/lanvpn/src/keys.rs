//! Curve25519 key handling. The same static key pair is used for WireGuard and for the Noise
//! pairing handshake (with a distinct protocol name/prologue, so transcripts never collide).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use blake2::{Blake2s256, Digest};
use boringtun::x25519::{PublicKey, StaticSecret};

use crate::error::{LanVpnError, Result};

pub const KEY_LEN: usize = 32;

/// A Curve25519 static key pair.
#[derive(Clone)]
pub struct KeyPair {
    pub secret: StaticSecret,
    pub public: PublicKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        random_bytes(&mut bytes);
        Self::from_secret_bytes(bytes)
    }

    pub fn from_secret_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn secret_bytes(&self) -> [u8; KEY_LEN] {
        self.secret.to_bytes()
    }

    pub fn public_bytes(&self) -> [u8; KEY_LEN] {
        *self.public.as_bytes()
    }

    pub fn public_b64(&self) -> String {
        encode_key(&self.public_bytes())
    }
}

/// Fills `buf` from the OS CSPRNG.
pub fn random_bytes(buf: &mut [u8]) {
    getrandom::fill(buf).expect("the OS random number generator failed");
}

pub fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    random_bytes(&mut b);
    u32::from_le_bytes(b)
}

pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    random_bytes(&mut b);
    u64::from_le_bytes(b)
}

/// Standard (padded) base64, the format used by WireGuard configs.
pub fn encode_key(key: &[u8; KEY_LEN]) -> String {
    STANDARD.encode(key)
}

/// Accepts standard or URL-safe base64, padded or not.
pub fn decode_key(text: &str) -> Result<[u8; KEY_LEN]> {
    let trimmed = text.trim();
    let bytes = STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|_| LanVpnError::invalid("key is not valid base64"))?;
    bytes.try_into().map_err(|_| LanVpnError::invalid("key must be 32 bytes"))
}

pub fn encode_url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_url(text: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim().trim_end_matches('=')).map_err(|_| LanVpnError::invalid("invalid base64url"))
}

/// Short human-comparable fingerprint of a public key, e.g. `3f2a-91bc-07de`.
pub fn fingerprint(public_key: &[u8; KEY_LEN]) -> String {
    let digest = Blake2s256::new_with_prefix(b"lanvpn-fingerprint").chain_update(public_key).finalize();
    let hex: Vec<String> = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("{}{}-{}{}-{}{}", hex[0], hex[1], hex[2], hex[3], hex[4], hex[5])
}

/// Fingerprint of a base64 encoded key; returns an empty string for malformed input.
pub fn fingerprint_b64(public_key: &str) -> String {
    decode_key(public_key).map(|k| fingerprint(&k)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trip() {
        let kp = KeyPair::generate();
        let b64 = kp.public_b64();
        assert_eq!(decode_key(&b64).unwrap(), kp.public_bytes());
        let url = encode_url(&kp.public_bytes());
        assert_eq!(decode_key(&url).unwrap(), kp.public_bytes());
        let again = KeyPair::from_secret_bytes(kp.secret_bytes());
        assert_eq!(again.public_bytes(), kp.public_bytes());
    }

    #[test]
    fn fingerprint_is_stable() {
        let key = [7u8; 32];
        let fp = fingerprint(&key);
        assert_eq!(fp.len(), 14);
        assert_eq!(fp, fingerprint(&key));
        assert_ne!(fp, fingerprint(&[8u8; 32]));
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(decode_key("not base64!").is_err());
        assert!(decode_key(&STANDARD.encode([1u8; 16])).is_err());
    }
}
