//! Ed25519 signatures (RFC 8032) through `ed25519-dalek`.
//!
//! A [`PublicKey`] is only made by [`PublicKey::from_bytes`] / [`PublicKey::from_hex`] (which
//! refuse a non-canonical encoding, a point off the curve and a small-order point, see
//! [`KeyError`]) or by [`KeyPair::public`]. So no key that verifies a signature for any message
//! can be held.
//!
//! Two checks:
//!
//! - [`PublicKey::verify`] (`ed25519-dalek` `verify`) accepts a signature whose R is a
//!   small-order point.
//! - [`PublicKey::verify_strict`] (`ed25519-dalek` `verify_strict`) refuses it. A protocol
//!   where a signature must bind a message to a key holder uses this one.
//!
//! Both refuse an S that is not reduced modulo the group order and a non-canonical encoding of
//! R (tests/verify_strict.rs).

use alloc::string::String;
use core::fmt;

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
pub use ed25519_dalek::{PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SIGNATURE_LENGTH};

use crate::error::{decode, encode, HexError, KeyError};

/// An Ed25519 signing key and its public key.
#[derive(Clone)]
pub struct KeyPair {
    signing: SigningKey,
    verifying: VerifyingKey,
}

impl KeyPair {
    /// Generate a key from a caller-supplied CSPRNG (feature `rand`, rand_core 0.10
    /// traits): the 32-byte seed is the CSPRNG's next 32 bytes, as for
    /// [`KeyPair::from_seed`].
    #[cfg(feature = "rand")]
    pub fn generate<R: rand_core::CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let signing = SigningKey::generate(rng);
        let verifying = signing.verifying_key();
        Self { signing, verifying }
    }

    /// The key whose RFC 8032 secret is `seed`; the same seed always gives the
    /// same key. The seed is read by reference, so no copy of it is left in this
    /// call's frame; the key's own copy is zeroized when the key is dropped.
    #[must_use]
    pub fn from_seed(seed: &[u8; SECRET_KEY_LENGTH]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let verifying = signing.verifying_key();
        Self { signing, verifying }
    }

    /// The public key.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        // the key of a secret scalar (clamped, a multiple of the cofactor times the base
        // point) is canonical, on the curve and not of small order
        PublicKey(self.verifying)
    }

    /// Sign `message` (deterministic: the same key and message give the same
    /// signature).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        let sig: EdSignature = self.signing.sign(message);
        Signature(sig.to_bytes())
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// An Ed25519 public key (32 bytes): the canonical encoding of a point on the curve that is not
/// of small order.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// The key written as `bytes`.
    ///
    /// # Errors
    ///
    /// - [`KeyError::NotOnCurve`] when the bytes are not the encoding of a point on the curve.
    /// - [`KeyError::NotCanonical`] when they encode a point but not in its canonical form
    ///   (y not reduced modulo p, or the sign bit set where x is 0).
    /// - [`KeyError::SmallOrder`] when the point has small order (a key under which one
    ///   signature verifies for any message).
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LENGTH]) -> Result<Self, KeyError> {
        let vk = VerifyingKey::from_bytes(bytes).map_err(|_| KeyError::NotOnCurve)?;
        if vk.to_edwards().compress().as_bytes() != bytes {
            return Err(KeyError::NotCanonical);
        }
        if vk.is_weak() {
            return Err(KeyError::SmallOrder);
        }
        Ok(Self(vk))
    }

    /// The 32 bytes of the key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        self.0.as_bytes()
    }

    /// `true` when `signature` is a valid signature of `message` under this
    /// key (`ed25519-dalek` `verify`, see the module docs).
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        let Ok(sig) = EdSignature::try_from(&signature.0[..]) else {
            return false;
        };
        self.0.verify(message, &sig).is_ok()
    }

    /// `true` when `signature` is a valid signature of `message` under this
    /// key and R is not a small-order point (`ed25519-dalek` `verify_strict`,
    /// see the module docs).
    #[must_use]
    pub fn verify_strict(&self, message: &[u8], signature: &Signature) -> bool {
        let Ok(sig) = EdSignature::try_from(&signature.0[..]) else {
            return false;
        };
        self.0.verify_strict(message, &sig).is_ok()
    }

    /// Encode to a lowercase hex string (64 chars).
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode(self.as_bytes())
    }

    /// Decode from a 64-character hex string, then check it as [`PublicKey::from_bytes`].
    ///
    /// # Errors
    ///
    /// [`KeyError::Hex`] when the length is wrong or a character is not hex, otherwise the
    /// errors of [`PublicKey::from_bytes`].
    pub fn from_hex(hex: &str) -> Result<Self, KeyError> {
        let bytes = decode::<PUBLIC_KEY_LENGTH>(hex).map_err(KeyError::Hex)?;
        Self::from_bytes(&bytes)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_hex())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// An Ed25519 signature (64 bytes).
#[derive(Clone, Copy)]
pub struct Signature(pub [u8; SIGNATURE_LENGTH]);

impl Signature {
    /// Encode to a lowercase hex string (128 chars).
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode(&self.0)
    }

    /// Decode from a 128-character hex string.
    ///
    /// # Errors
    ///
    /// [`HexError`] when the length is wrong or a character is not hex.
    pub fn from_hex(hex: &str) -> Result<Self, HexError> {
        decode::<SIGNATURE_LENGTH>(hex).map(Self)
    }
}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.0[..] == other.0[..]
    }
}

impl Eq for Signature {}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", self.to_hex())
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}
