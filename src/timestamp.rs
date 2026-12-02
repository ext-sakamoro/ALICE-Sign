//! Time-anchoring primitives for tamper-evident ledgers.
//!
//! Records "when" alongside "what" and "who" using the `RFC` 3161-inspired
//! contract of a `TimeStampToken`: a signed statement that a payload hash was
//! observed at a given wall-clock time. The signer's private key models a
//! Time-Stamp Authority (`TSA`); a deployment can anchor this key to an
//! external trusted time source.

use crate::signature::{KeyPair, PublicKey, Signature};
use crate::{hash_data, Hash};

// ---------------------------------------------------------------------------
// TimeStamp
// ---------------------------------------------------------------------------

/// Unsigned wall-clock statement about a payload hash.
///
/// `unix_seconds` is a `Unix` epoch second counter. Sub-second precision is
/// captured by `nanos`. The pair is combined with the payload hash to form
/// the deterministic bytes over which a `TSA` signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeStamp {
    /// SHA-256 of the payload the statement is about.
    pub payload_hash: Hash,
    /// Whole seconds since the Unix epoch.
    pub unix_seconds: u64,
    /// Nanoseconds within that second.
    pub nanos: u32,
}

impl TimeStamp {
    /// Create a new unsigned timestamp record.
    #[must_use]
    pub const fn new(payload_hash: Hash, unix_seconds: u64, nanos: u32) -> Self {
        Self {
            payload_hash,
            unix_seconds,
            nanos,
        }
    }

    /// Canonical byte layout signed by the `TSA`:
    /// `payload_hash (32) || unix_seconds LE (8) || nanos LE (4)` = 44 bytes.
    #[must_use]
    pub fn signing_bytes(&self) -> [u8; 44] {
        let mut buf = [0u8; 44];
        buf[..32].copy_from_slice(&self.payload_hash.0);
        buf[32..40].copy_from_slice(&self.unix_seconds.to_le_bytes());
        buf[40..44].copy_from_slice(&self.nanos.to_le_bytes());
        buf
    }

    /// Hash of the canonical signing bytes (identifier for this record).
    #[must_use]
    pub fn digest(&self) -> Hash {
        hash_data(&self.signing_bytes())
    }
}

// ---------------------------------------------------------------------------
// TimeStampToken
// ---------------------------------------------------------------------------

/// A `TimeStamp` bound to a `TSA` signature.
///
/// Verification confirms that the payload was observed at (or before) the
/// stated time by the party holding the corresponding secret key.
#[derive(Debug, Clone)]
pub struct TimeStampToken {
    /// The statement that was signed.
    pub stamp: TimeStamp,
    /// The public key of the time-stamp authority that signed it.
    pub tsa_public: PublicKey,
    /// Ed25519 signature over [`TimeStamp::signing_bytes`].
    pub signature: Signature,
}

impl TimeStampToken {
    /// Issue a new token by having `tsa` sign the timestamp.
    #[must_use]
    pub fn issue(tsa: &KeyPair, stamp: TimeStamp) -> Self {
        let bytes = stamp.signing_bytes();
        let signature = tsa.sign(&bytes);
        Self {
            stamp,
            tsa_public: tsa.public(),
            signature,
        }
    }

    /// Verify that the signature is valid for the recorded timestamp under
    /// the recorded `TSA` public key, with strict Ed25519 verification
    /// ([`PublicKey::verify_strict`]): a signature whose R is a small-order
    /// point is refused.
    #[must_use]
    pub fn verify(&self) -> bool {
        self.tsa_public
            .verify_strict(&self.stamp.signing_bytes(), &self.signature)
    }

    /// Verify against an expected `TSA` public key.
    ///
    /// Rejects tokens carrying a signature valid under a different `TSA`
    /// than the caller trusts.
    #[must_use]
    pub fn verify_by(&self, expected_tsa: &PublicKey) -> bool {
        &self.tsa_public == expected_tsa && self.verify()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_bytes_layout() {
        let stamp = TimeStamp::new(Hash::from_bytes([0xAB; 32]), 1_700_000_000, 123_456_789);
        let bytes = stamp.signing_bytes();
        assert_eq!(bytes.len(), 44);
        assert_eq!(&bytes[..32], &[0xAB; 32]);
        assert_eq!(&bytes[32..40], &1_700_000_000u64.to_le_bytes());
        assert_eq!(&bytes[40..44], &123_456_789u32.to_le_bytes());
    }

    #[test]
    fn digest_changes_when_time_changes() {
        let payload = Hash::from_bytes([1u8; 32]);
        let a = TimeStamp::new(payload, 100, 0).digest();
        let b = TimeStamp::new(payload, 101, 0).digest();
        assert_ne!(a, b);
    }

    #[test]
    fn issued_token_verifies() {
        let tsa = KeyPair::from_seed(&[9u8; 32]);
        let stamp = TimeStamp::new(hash_data(b"payload"), 1_720_000_000, 500);
        let token = TimeStampToken::issue(&tsa, stamp);
        assert!(token.verify());
        assert!(token.verify_by(&tsa.public()));
    }

    #[test]
    fn tampered_time_breaks_verification() {
        let tsa = KeyPair::from_seed(&[1u8; 32]);
        let stamp = TimeStamp::new(hash_data(b"payload"), 1000, 0);
        let mut token = TimeStampToken::issue(&tsa, stamp);
        token.stamp.unix_seconds = 2000;
        assert!(!token.verify());
    }

    #[test]
    fn tampered_payload_breaks_verification() {
        let tsa = KeyPair::from_seed(&[1u8; 32]);
        let stamp = TimeStamp::new(hash_data(b"original"), 1000, 0);
        let mut token = TimeStampToken::issue(&tsa, stamp);
        token.stamp.payload_hash = hash_data(b"tampered");
        assert!(!token.verify());
    }

    #[test]
    fn wrong_tsa_key_rejected_by_verify_by() {
        let tsa = KeyPair::from_seed(&[1u8; 32]);
        let stamp = TimeStamp::new(hash_data(b"payload"), 1000, 0);
        let token = TimeStampToken::issue(&tsa, stamp);

        let other_public = KeyPair::from_seed(&[2u8; 32]).public();
        assert!(!token.verify_by(&other_public));
    }

    /// Under the key of the seed [0; 32], over the signing bytes of the payload `ledger entry 7`
    /// at 1_700_000_000 s + 123 ns: R = the identity point (small order), S = k·a. Plain
    /// `verify` accepts it, `verify_strict` refuses it (values computed by a separate program
    /// with the RFC 8032 section 6 arithmetic, copied here).
    const SMALL_ORDER_R_SIG: &str = "01000000000000000000000000000000000000000000000000000000000000003dd23f5f56c037965f5ea7330c1ebf666f7db5453b02e267af46b8a44f907508";
    const SEED0_PUBLIC: &str = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29";

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), 2 * N);
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
    }

    // oracle: a token whose signature has a small-order R is refused, though plain Ed25519
    // verification accepts the same signature over the same bytes
    #[test]
    fn a_small_order_r_signature_is_refused() {
        let tsa_public = KeyPair::from_seed(&[0u8; 32]).public();
        assert_eq!(tsa_public.as_bytes(), &hex::<32>(SEED0_PUBLIC));
        let stamp = TimeStamp::new(hash_data(b"ledger entry 7"), 1_700_000_000, 123);
        let signature = Signature(hex::<64>(SMALL_ORDER_R_SIG));
        assert!(tsa_public.verify(&stamp.signing_bytes(), &signature));
        assert!(!tsa_public.verify_strict(&stamp.signing_bytes(), &signature));
        let token = TimeStampToken {
            stamp,
            tsa_public,
            signature,
        };
        assert!(!token.verify());
        assert!(!token.verify_by(&tsa_public));
    }
}
