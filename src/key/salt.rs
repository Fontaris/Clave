use rand_core::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Salt for symmetric key derivation, NOT a signing/verification security boundary.
/// Anyone holding the shared base key and a token can derive its MAC key.
/// Use SecretKey/PublicKey (for example Ed25519) for verifier-only trust domains.
/// The variant names remain for source compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum Salt {
    /// Public derivation salt, carried in the protected token header.
    ///
    /// Tokens created with this salt include the salt value in the
    /// `salt` JWT header so the verifier can validate it.
    Signer(Vec<u8>),
    /// Verifier salt — derived from the signer salt and distributed
    /// to token verifiers.
    ///
    /// A verifier also holds the shared base key. This label prevents accidental
    /// use of the signing API, but does not prevent intentional forgery.
    Verifier(Vec<u8>),
}

impl Salt {
    /// Generate a random signer salt of the given length.
    pub fn generate(len: usize) -> Self {
        let mut buf = vec![0u8; len];
        rand_core::OsRng.fill_bytes(&mut buf);
        Salt::Signer(buf)
    }

    /// Create a signer salt from existing bytes.
    pub fn signer(bytes: impl Into<Vec<u8>>) -> Self {
        Salt::Signer(bytes.into())
    }

    /// Create a verifier salt from existing bytes.
    pub fn verifier(bytes: impl Into<Vec<u8>>) -> Self {
        Salt::Verifier(bytes.into())
    }

    /// Raw salt bytes.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Salt::Signer(b) => b,
            Salt::Verifier(b) => b,
        }
    }

    /// Whether this is a signer salt.
    pub fn is_signer(&self) -> bool {
        matches!(self, Salt::Signer(_))
    }
}

/// Derive a verifier salt from a signer salt using HKDF-SHA256.
///
/// Uses HKDF-SHA256 with signer_salt as salt, "clave-jwt-salt-derivation"
/// as input and "verifier" as info. This is a configuration-matching identifier;
/// the signer salt is public in tokens, not a secret unavailable to verifiers.
#[cfg(feature = "rust-crypto")]
pub(crate) fn derive_verifier_salt(signer_salt: &[u8]) -> Vec<u8> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let mut okm = vec![0u8; signer_salt.len()];
    Hkdf::<Sha256>::new(Some(signer_salt), b"clave-jwt-salt-derivation")
        .expand(b"verifier", &mut okm)
        .expect("HKDF expand should not fail");
    okm
}

/// Derive a salted signing key from the base key and signer salt.
///
/// `salted_key = HKDF-SHA256(ikm=base_key, salt=signer_salt, info="clave-jwt-sign")`
#[cfg(feature = "rust-crypto")]
pub(crate) fn derive_signing_key(base_key: &[u8], signer_salt: &[u8]) -> Vec<u8> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let mut okm = vec![0u8; base_key.len()];
    Hkdf::<Sha256>::new(Some(signer_salt), base_key)
        .expand(b"clave-jwt-sign", &mut okm)
        .expect("HKDF expand should not fail");
    okm
}
