//! Hardware secret for an IKEYW v3 device slot.
//!
//! `agree` returns `SHA-256` of the P-256 ECDH x-coordinate. Platform
//! backends (Secure Enclave, Windows TPM, Linux TPM) are not in this
//! crate yet: each waits on its own spike. [`SoftwareSecret`] is the
//! stand-in tests and unsigned development builds use.

use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey, ecdh::diffie_hellman};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{AuthError, Result};

/// A validated compressed SEC1 P-256 point.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct P256Point([u8; 33]);

impl P256Point {
    pub fn from_compressed(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 33 {
            return Err(AuthError::InvalidKey("p256 point"));
        }
        let mut raw = [0u8; 33];
        raw.copy_from_slice(bytes);
        PublicKey::from_sec1_bytes(&raw).map_err(|_| AuthError::InvalidKey("p256 point"))?;
        Ok(Self(raw))
    }

    pub fn as_bytes(&self) -> &[u8; 33] {
        &self.0
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_sec1_bytes(&self.0).expect("validated at construction")
    }
}

pub trait HardwareSecret: Send + Sync {
    fn public_key(&self) -> P256Point;
    /// `SHA-256` of the ECDH x-coordinate. Do not hash the return again.
    fn agree(&self, peer: &P256Point) -> Result<Zeroizing<[u8; 32]>>;
    fn is_hardware(&self) -> bool;
    fn user_presence(&self) -> bool;
}

pub struct SoftwareSecret {
    secret: SecretKey,
    public: P256Point,
}

impl SoftwareSecret {
    pub fn generate() -> Self {
        let secret = SecretKey::random(&mut rand_core::OsRng);
        Self::from_secret(secret)
    }

    fn from_secret(secret: SecretKey) -> Self {
        let encoded = secret.public_key().to_encoded_point(true);
        let public = P256Point::from_compressed(encoded.as_bytes()).expect("generated point");
        Self { secret, public }
    }
}

impl HardwareSecret for SoftwareSecret {
    fn public_key(&self) -> P256Point {
        self.public.clone()
    }

    fn agree(&self, peer: &P256Point) -> Result<Zeroizing<[u8; 32]>> {
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer.public_key().as_affine());
        let digest = Sha256::digest(shared.raw_secret_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(Zeroizing::new(out))
    }

    fn is_hardware(&self) -> bool {
        false
    }

    fn user_presence(&self) -> bool {
        false
    }
}
