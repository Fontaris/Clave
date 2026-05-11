mod pem;
mod shared;
mod secret;
mod public;
mod jwk;
pub mod salt;

// Re-exports (public API)
pub use shared::SharedKey;
pub use secret::SecretKey;
pub use public::PublicKey;
pub use jwk::{JwkSet, KeyResolver, ResolvedKey};
pub use salt::Salt;

// Internal use so macro invocations below can reference type names
use crate::alg;
use crate::alg::{Algorithm, AlgorithmKind};
use crate::error::Result;

// ============================================================
//  Internal traits — used by token.rs for sign / verify dispatch
// ============================================================

/// A key that can sign data.
#[doc(hidden)]
pub trait CanSign {
    fn alg_name(&self) -> &'static str;
    fn alg_kind(&self) -> AlgorithmKind;
    fn key_bytes(&self) -> &[u8];
    fn kid(&self) -> Option<&str>;
    /// Pre-parsed key for reuse across sign/verify calls (Step 3).
    #[cfg(feature = "rust-crypto")]
    fn as_parsed(&self) -> Option<&crate::crypto::ParsedKey> { None }

    /// Effective key bytes for signing, potentially derived from a salt.
    fn effective_key_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(self.key_bytes())
    }

    /// Whether this key has an active signer salt.
    fn has_salt(&self) -> bool { false }

    /// Base64url-encoded salt value for the JWT header, if any.
    fn header_salt_b64(&self) -> Option<String> { None }

    /// Sign `data` directly — default goes through global backend.
    /// Override for symmetric keys to bypass backend indirection.
    fn sign_data(&self, data: &[u8]) -> Result<Vec<u8>> {
        let backend = crate::crypto::backend()?;
        #[cfg(feature = "rust-crypto")]
        { backend.sign_with(self.alg_name(), self.key_bytes(), self.as_parsed(), data) }
        #[cfg(not(feature = "rust-crypto"))]
        { backend.sign(self.alg_name(), self.key_bytes(), data) }
    }
}

/// A key that can verify data.
#[doc(hidden)]
pub trait CanVerify {
    fn alg_name(&self) -> &'static str;
    fn alg_kind(&self) -> AlgorithmKind;
    fn key_bytes(&self) -> &[u8];
    fn kid(&self) -> Option<&str>;
    /// Pre-parsed key for reuse across sign/verify calls (Step 3).
    #[cfg(feature = "rust-crypto")]
    fn as_parsed(&self) -> Option<&crate::crypto::ParsedKey> { None }

    /// Effective key bytes for verification, potentially derived from a salt.
    fn effective_key_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(self.key_bytes())
    }

    /// Verify `signature` over `data` directly — default goes through global backend.
    /// Override for symmetric keys to bypass backend indirection.
    fn verify_data(&self, data: &[u8], signature: &[u8]) -> Result<()> {
        let backend = crate::crypto::backend()?;
        #[cfg(feature = "rust-crypto")]
        { backend.verify_with(self.alg_name(), self.key_bytes(), self.as_parsed(), data, signature) }
        #[cfg(not(feature = "rust-crypto"))]
        { backend.verify(self.alg_name(), self.key_bytes(), data, signature) }
    }
}

macro_rules! impl_sign {
    (with_parsed $ty:ty, $alg:ty) => {
        impl CanSign for $ty {
            fn alg_name(&self) -> &'static str { <$alg as Algorithm>::name() }
            fn alg_kind(&self) -> AlgorithmKind { <$alg as Algorithm>::kind() }
            fn key_bytes(&self) -> &[u8] { &self.inner }
            fn kid(&self) -> Option<&str> { self.kid.as_deref() }
            #[cfg(feature = "rust-crypto")]
            fn as_parsed(&self) -> Option<&crate::crypto::ParsedKey> { self.parsed.get() }
        }
    };
    ($ty:ty, $alg:ty) => {
        impl CanSign for $ty {
            fn alg_name(&self) -> &'static str { <$alg as Algorithm>::name() }
            fn alg_kind(&self) -> AlgorithmKind { <$alg as Algorithm>::kind() }
            fn key_bytes(&self) -> &[u8] { &self.inner }
            fn kid(&self) -> Option<&str> { self.kid.as_deref() }

            /// Override with salt-aware key derivation for HMAC/BLAKE2B.
            #[cfg(feature = "rust-crypto")]
            fn effective_key_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
                // For SharedKey, derive effective key if salt is present
                #[allow(unused_imports)]
                use crate::key::salt::{derive_signing_key};
                match self.salt.as_ref() {
                    Some(Salt::Signer(salt_bytes)) => std::borrow::Cow::Owned(derive_signing_key(&self.inner, salt_bytes)),
                    _ => std::borrow::Cow::Borrowed(&self.inner),
                }
            }

            fn has_salt(&self) -> bool {
                matches!(self.salt.as_ref(), Some(Salt::Signer(_)))
            }

            fn header_salt_b64(&self) -> Option<String> {
                match self.salt.as_ref()? {
                    Salt::Signer(bytes) => Some(base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes
                    )),
                    _ => None,
                }
            }

            /// Direct HMAC/BLAKE2B sign — bypasses global backend indirection.
            fn sign_data(&self, data: &[u8]) -> Result<Vec<u8>> {
                let key = CanSign::effective_key_bytes(self);
                match <$alg as Algorithm>::kind() {
                    AlgorithmKind::Hs256 => crate::crypto::hmac_sign_256(&key, data),
                    AlgorithmKind::Hs384 => crate::crypto::hmac_sign_384(&key, data),
                    AlgorithmKind::Hs512 => crate::crypto::hmac_sign_512(&key, data),
                    AlgorithmKind::Blake2b => crate::crypto::blake2b_sign(&key, data),
                    _ => {
                        let backend = crate::crypto::backend()?;
                        backend.sign(<$alg as Algorithm>::name(), &self.inner, data)
                    }
                }
            }
        }
    };
}

macro_rules! impl_verify {
    (with_parsed $ty:ty, $alg:ty) => {
        impl CanVerify for $ty {
            fn alg_name(&self) -> &'static str { <$alg as Algorithm>::name() }
            fn alg_kind(&self) -> AlgorithmKind { <$alg as Algorithm>::kind() }
            fn key_bytes(&self) -> &[u8] { &self.inner }
            fn kid(&self) -> Option<&str> { self.kid.as_deref() }
            #[cfg(feature = "rust-crypto")]
            fn as_parsed(&self) -> Option<&crate::crypto::ParsedKey> { self.parsed.get() }
        }
    };
    ($ty:ty, $alg:ty) => {
        impl CanVerify for $ty {
            fn alg_name(&self) -> &'static str { <$alg as Algorithm>::name() }
            fn alg_kind(&self) -> AlgorithmKind { <$alg as Algorithm>::kind() }
            fn key_bytes(&self) -> &[u8] { &self.inner }
            fn kid(&self) -> Option<&str> { self.kid.as_deref() }

            /// Override with salt-aware key derivation for HMAC/BLAKE2B verification.
            #[cfg(feature = "rust-crypto")]
            fn effective_key_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
                use crate::key::salt::derive_verification_key;
                use crate::key::salt::derive_signing_key;
                match self.salt.as_ref() {
                    Some(Salt::Verifier(salt_bytes)) => std::borrow::Cow::Owned(derive_verification_key(&self.inner, salt_bytes)),
                    Some(Salt::Signer(salt_bytes)) => std::borrow::Cow::Owned(derive_signing_key(&self.inner, salt_bytes)),
                    None => std::borrow::Cow::Borrowed(&self.inner),
                }
            }

            /// Direct HMAC/BLAKE2B verify — bypasses global backend indirection.
            fn verify_data(&self, data: &[u8], signature: &[u8]) -> Result<()> {
                let key = CanVerify::effective_key_bytes(self);
                match <$alg as Algorithm>::kind() {
                    AlgorithmKind::Hs256 => crate::crypto::hmac_verify_256(&key, data, signature),
                    AlgorithmKind::Hs384 => crate::crypto::hmac_verify_384(&key, data, signature),
                    AlgorithmKind::Hs512 => crate::crypto::hmac_verify_512(&key, data, signature),
                    AlgorithmKind::Blake2b => crate::crypto::blake2b_verify(&key, data, signature),
                    _ => {
                        let backend = crate::crypto::backend()?;
                        backend.verify(<$alg as Algorithm>::name(), &self.inner, data, signature)
                    }
                }
            }
        }
    };
}

// HMAC keys sign AND verify
impl_sign!(SharedKey<alg::Hs256>, alg::Hs256);
impl_sign!(SharedKey<alg::Hs384>, alg::Hs384);
impl_sign!(SharedKey<alg::Hs512>, alg::Hs512);
impl_verify!(SharedKey<alg::Hs256>, alg::Hs256);
impl_verify!(SharedKey<alg::Hs384>, alg::Hs384);
impl_verify!(SharedKey<alg::Hs512>, alg::Hs512);

// BLAKE2B symmetric key
impl_sign!(SharedKey<alg::Blake2b>, alg::Blake2b);
impl_verify!(SharedKey<alg::Blake2b>, alg::Blake2b);

// Asymmetric keys — SecretKey signs, PublicKey verifies
impl_sign!(with_parsed SecretKey<alg::Ed25519>, alg::Ed25519);
impl_sign!(with_parsed SecretKey<alg::Es256>, alg::Es256);
impl_sign!(with_parsed SecretKey<alg::Es384>, alg::Es384);
impl_sign!(with_parsed SecretKey<alg::Es256k>, alg::Es256k);
impl_sign!(with_parsed SecretKey<alg::Rs256>, alg::Rs256);
impl_sign!(with_parsed SecretKey<alg::Rs384>, alg::Rs384);
impl_sign!(with_parsed SecretKey<alg::Rs512>, alg::Rs512);
impl_sign!(with_parsed SecretKey<alg::Ps256>, alg::Ps256);
impl_sign!(with_parsed SecretKey<alg::Ps384>, alg::Ps384);
impl_sign!(with_parsed SecretKey<alg::Ps512>, alg::Ps512);

impl_verify!(with_parsed PublicKey<alg::Ed25519>, alg::Ed25519);
impl_verify!(with_parsed PublicKey<alg::Es256>, alg::Es256);
impl_verify!(with_parsed PublicKey<alg::Es384>, alg::Es384);
impl_verify!(with_parsed PublicKey<alg::Es256k>, alg::Es256k);
impl_verify!(with_parsed PublicKey<alg::Rs256>, alg::Rs256);
impl_verify!(with_parsed PublicKey<alg::Rs384>, alg::Rs384);
impl_verify!(with_parsed PublicKey<alg::Rs512>, alg::Rs512);
impl_verify!(with_parsed PublicKey<alg::Ps256>, alg::Ps256);
impl_verify!(with_parsed PublicKey<alg::Ps384>, alg::Ps384);
impl_verify!(with_parsed PublicKey<alg::Ps512>, alg::Ps512);
