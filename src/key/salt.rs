use rand_core::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Salt attached to a symmetric key to separate signing and verification
/// capabilities.
///
/// # Why Salted Keys?
///
/// Symmetric keys (HS256/HS384/HS512/BLAKE2B) use the same key for both
/// signing and verification. If a verifier's key store is compromised
/// (e.g. CDN config leak, misconfigured object storage), the attacker
/// can forge arbitrary tokens.
///
/// Salted keys solve this:
/// - The **signer** holds `Salt::Signer(salt_bytes)` and can both sign and verify
/// - The **verifier** holds `Salt::Verifier(derived)` and can only verify
/// - Tokens carry the signer salt in the `salt` JWT header
/// - The verifier salt cannot be used to forge tokens
///
/// Generate a salted key with [`SharedKey::generate_with_salt`](crate::key::SharedKey::generate_with_salt) and
/// distribute the verifier salt via [`SharedKey::verifier_salt`](crate::key::SharedKey::verifier_salt).
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum Salt {
    /// Signer salt — kept secret by the token issuer.
    ///
    /// Tokens created with this salt include the salt value in the
    /// `salt` JWT header so the verifier can validate it.
    Signer(Vec<u8>),
    /// Verifier salt — derived from the signer salt and distributed
    /// to token verifiers.
    ///
    /// A verifier holding only the verifier salt can check token
    /// authenticity but **cannot forge** new tokens.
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
/// The verifier salt is computed as `HKDF-SHA256(signer_salt, info="clave-verify")`.
/// This one-way derivation ensures that a verifier cannot compute the
/// signer salt from the verifier salt.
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

/// Derive a salted verification key from the base key and verifier salt.
///
/// `verifier_key = HKDF-SHA256(ikm=base_key, salt=verifier_salt, info="clave-jwt-verify")`
#[cfg(feature = "rust-crypto")]
pub(crate) fn derive_verification_key(base_key: &[u8], verifier_salt: &[u8]) -> Vec<u8> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let mut okm = vec![0u8; base_key.len()];
    Hkdf::<Sha256>::new(Some(verifier_salt), base_key)
        .expand(b"clave-jwt-verify", &mut okm)
        .expect("HKDF expand should not fail");
    okm
}