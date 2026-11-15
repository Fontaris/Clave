use std::marker::PhantomData;
use base64::Engine;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::alg::Algorithm;
use crate::error::{Error, Result};
use crate::key::pem;
use crate::key::salt::{self, Salt};

/// A symmetric key for HMAC-based algorithms (HS256, HS384, HS512).
///
/// The algorithm is fixed at compile time via the type parameter `A`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedKey<A: Algorithm> {
    pub(crate) inner: Vec<u8>,
    pub(crate) kid: Option<String>,
    pub(crate) salt: Option<Salt>,
    _alg: PhantomData<A>,
}

impl<A: Algorithm> SharedKey<A> {
    fn validate_raw(raw: &[u8]) -> Result<()> {
        if A::mode() != crate::alg::KeyMode::Symmetric {
            return Err(Error::InvalidKeyFormat(
                format!("{} is not a symmetric key algorithm", A::name())
            ));
        }
        if raw.len() < A::min_key_len() {
            return Err(Error::WeakKey);
        }
        if raw.len() > 255 * 32 || (A::kind() == crate::alg::AlgorithmKind::Blake2b && raw.len() > 64) {
            return Err(Error::InvalidKeyFormat("symmetric key exceeds supported length".into()));
        }
        Ok(())
    }

    /// Create from raw key bytes and reject weak keys immediately.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        Self::validate_raw(raw)?;
        Ok(SharedKey { inner: raw.to_vec(), kid: None, salt: None, _alg: PhantomData })
    }

    /// Create from raw key bytes.
    ///
    /// This preserves the old infallible API, but now fails fast by panicking
    /// if the key is shorter than the selected algorithm requires. New code
    /// should prefer [`SharedKey::from_bytes`].
    pub fn from(raw: &[u8]) -> Self {
        Self::from_bytes(raw).expect("weak or invalid symmetric JWT key")
    }

    /// Generate a random key large enough for the selected algorithm.
    pub fn generate() -> Self {
        use rand_core::RngCore;
        let mut buf = vec![0u8; A::min_key_len().max(32)];
        rand_core::OsRng.fill_bytes(&mut buf);
        SharedKey { inner: buf, kid: None, salt: None, _alg: PhantomData }
    }

    /// Generate a random key with a 32-byte signer salt.
    ///
    /// The returned key can sign tokens. Use [`verifier_salt`](SharedKey::verifier_salt)
    /// to derive the verifier salt for distribution.
    pub fn generate_with_salt() -> Self {
        use rand_core::RngCore;
        let mut buf = vec![0u8; A::min_key_len().max(32)];
        rand_core::OsRng.fill_bytes(&mut buf);
        SharedKey {
            inner: buf,
            kid: None,
            salt: Some(Salt::generate(32)),
            _alg: PhantomData,
        }
    }

    /// Attach an existing salt to this key.
    pub fn attach_salt(&mut self, salt: Salt) -> &mut Self {
        self.salt = Some(salt);
        self
    }

    /// Reference to the salt, if any.
    pub fn salt(&self) -> Option<&Salt> {
        self.salt.as_ref()
    }

    /// Derive the verifier salt from the current signer salt.
    ///
    /// Returns `None` if no signer salt is attached. The verifier salt
    /// identifies the expected signer salt; it is NOT a verifier-only security
    /// boundary. Every holder of the base key can forge tokens.
    #[cfg(feature = "rust-crypto")]
    pub fn verifier_salt(&self) -> Option<Salt> {
        match self.salt.as_ref()? {
            Salt::Signer(bytes) if bytes.len() <= 255 * 32 => Some(Salt::Verifier(salt::derive_verifier_salt(bytes))),
            Salt::Signer(_) => None,
            Salt::Verifier(_) => None,
        }
    }

    /// Export as raw bytes.
    pub fn to_bytes(&self) -> &[u8] { &self.inner }

    /// Attach a key identifier.
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }

    /// Key identifier, if set.
    pub fn kid(&self) -> Option<&str> { self.kid.as_deref() }

    /// Export as PEM-encoded string.
    pub fn to_pem(&self) -> String {
        pem::pem_encode("SYMMETRIC KEY", &self.inner)
    }

    /// Import from PEM-encoded string.
    pub fn from_pem(pem_str: &str) -> Result<Self> {
        let der = pem::pem_decode(pem_str, "SYMMETRIC KEY")?;
        Self::from_bytes(&der)
    }

    /// Derive a symmetric key from a password using HKDF-SHA256.
    ///
    /// The salt should be a random (or at least unique) value for each key.
    /// The resulting key is 32 bytes (256 bits), suitable for HS256.
    ///
    /// Requires `rust-crypto` feature (enabled by default).
    #[cfg(feature = "rust-crypto")]
    pub fn from_password(password: &[u8], salt: &[u8]) -> Self {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let mut okm = vec![0u8; A::min_key_len().max(32)];
        let hkdf = Hkdf::<Sha256>::new(Some(salt), password);
        hkdf.expand(format!("clave-jwt-key:{}", A::name()).as_bytes(), &mut okm)
            .expect("HKDF expand should not fail with valid output length");
        SharedKey { inner: okm, kid: None, salt: None, _alg: PhantomData }
    }

    /// Compute the JWK Thumbprint (RFC 7638) for this key.
    ///
    /// Returns the base64url-encoded SHA-256 hash of the canonical JWK
    /// representation containing only the required members (`kty`, `k`).
    #[cfg(feature = "rust-crypto")]
    pub fn to_thumbprint(&self) -> Result<String> {
        use sha2::Digest;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut map = serde_json::Map::new();
        map.insert("kty".into(), "oct".into());
        map.insert("k".into(), engine.encode(&self.inner).into());
        let canonical = serde_json::to_string(&serde_json::Value::Object(map))?;
        let hash = sha2::Sha256::digest(canonical.as_bytes());
        Ok(engine.encode(hash))
    }

    /// Auto-derive a key ID from the JWK thumbprint (SHA-256).
    ///
    /// This is a convenience that calls `to_thumbprint()` and sets the result as `kid`.
    #[cfg(feature = "rust-crypto")]
    pub fn with_kid_derived(mut self) -> Result<Self> {
        self.kid = Some(self.to_thumbprint()?);
        Ok(self)
    }

    /// Export as JWK JSON.
    pub fn to_jwk(&self) -> serde_json::Value {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut map = serde_json::Map::new();
        map.insert("kty".into(), "oct".into());
        map.insert("k".into(), engine.encode(&self.inner).into());
        map.insert("alg".into(), A::name().into());
        if let Some(ref kid) = self.kid {
            map.insert("kid".into(), kid.clone().into());
        }
        serde_json::Value::Object(map)
    }

    /// Import from JWK JSON.
    pub fn from_jwk(jwk: &serde_json::Value) -> Result<Self> {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let kty = jwk.get("kty").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing kty".into()))?;
        if kty != "oct" {
            return Err(Error::InvalidKeyFormat("expected kty: oct for symmetric key".into()));
        }
        let k_b64 = jwk.get("k").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing k".into()))?;
        let inner = engine.decode(k_b64).map_err(|e| Error::InvalidKeyFormat(format!("JWK k decode: {e}")))?;
        Self::validate_raw(&inner)?;
        let kid = jwk.get("kid").and_then(|v| v.as_str()).map(String::from);
        Ok(SharedKey { inner, kid, salt: None, _alg: PhantomData })
    }
}

impl<A: Algorithm> std::fmt::Debug for SharedKey<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedKey")
            .field("alg", &A::name())
            .field("kid", &self.kid)
            .finish()
    }
}
