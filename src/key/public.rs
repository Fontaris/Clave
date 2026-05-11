use std::marker::PhantomData;
use std::sync::OnceLock;
use base64::Engine;

use crate::alg::Algorithm;
use crate::error::{Error, Result};
use crate::key::jwk;
use crate::key::pem;

/// An asymmetric public key for verifying signatures.
///
/// The algorithm is fixed at compile time via `A`.
#[derive(Debug, Clone)]
pub struct PublicKey<A: Algorithm> {
    pub(crate) inner: Vec<u8>,
    pub(crate) kid: Option<String>,
    #[cfg(feature = "rust-crypto")]
    pub(crate) parsed: OnceLock<crate::crypto::ParsedKey>,
    pub(crate) _alg: PhantomData<A>,
}

#[cfg(feature = "rust-crypto")]
pub(crate) fn cache_parsed_public<A: Algorithm>(key: &PublicKey<A>) -> Result<()> {
    let parsed = crate::crypto::parse_public_key(A::name(), &key.inner)?;
    let _ = key.parsed.set(parsed);
    Ok(())
}

impl<A: Algorithm> PublicKey<A> {
    /// Create from raw public key bytes.
    pub fn from_bytes(raw: &[u8]) -> Self {
        let key = PublicKey {
            inner: raw.to_vec(),
            kid: None,
            #[cfg(feature = "rust-crypto")]
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        #[cfg(feature = "rust-crypto")]
        let _ = cache_parsed_public(&key);
        key
    }

    /// Create from public key bytes and validate/cache the native key immediately.
    #[cfg(feature = "rust-crypto")]
    pub fn from_bytes_checked(raw: &[u8]) -> Result<Self> {
        let key = PublicKey {
            inner: raw.to_vec(),
            kid: None,
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        cache_parsed_public(&key)?;
        Ok(key)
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

    /// Construct an RSA public key from base64url-encoded `n` (modulus) and `e` (exponent).
    #[cfg(feature = "rust-crypto")]
    pub fn from_components(n_b64: &str, e_b64: &str) -> Result<Self> {
        use rsa::pkcs8::EncodePublicKey;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let n_bytes = engine.decode(n_b64).map_err(|e| Error::InvalidKeyFormat(format!("n: {e}")))?;
        let e_bytes = engine.decode(e_b64).map_err(|e| Error::InvalidKeyFormat(format!("e: {e}")))?;
        let rsa_pk = rsa::RsaPublicKey::new(
            rsa::BigUint::from_bytes_be(&n_bytes),
            rsa::BigUint::from_bytes_be(&e_bytes),
        ).map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
        let der = rsa_pk.to_public_key_der()
            .map_err(|e| Error::crypto(e.to_string()))?;
        let pk = PublicKey {
            inner: der.as_ref().to_vec(),
            kid: None,
            #[cfg(feature = "rust-crypto")]
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        // Pre-parse and cache
        let _ = pk.parsed.set(crate::crypto::ParsedKey::RsaPublic(Box::new(rsa_pk)));
        Ok(pk)
    }

    /// Export the RSA modulus and exponent as base64url-encoded strings.
    ///
    /// Returns `(n, e)` tuple suitable for JWK or `from_components`.
    #[cfg(feature = "rust-crypto")]
    pub fn to_components(&self) -> Result<(String, String)> {
        use rsa::pkcs8::DecodePublicKey;
        use rsa::traits::PublicKeyParts;
        let pk = rsa::RsaPublicKey::from_public_key_der(&self.inner)
            .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        Ok((
            engine.encode(pk.n().to_bytes_be()),
            engine.encode(pk.e().to_bytes_be()),
        ))
    }

    /// Export as PEM-encoded SubjectPublicKeyInfo.
    pub fn to_pem(&self) -> Result<String> {
        let spki_der = jwk::public_key_to_spki_der(A::name(), &self.inner)?;
        Ok(pem::pem_encode("PUBLIC KEY", &spki_der))
    }

    /// Import from PEM-encoded SubjectPublicKeyInfo.
    pub fn from_pem(pem_str: &str) -> Result<Self> {
        let spki_der = pem::pem_decode(pem_str, "PUBLIC KEY")?;
        let inner = jwk::public_key_from_spki_der(A::name(), &spki_der)?;
        let key = PublicKey {
            inner,
            kid: None,
            #[cfg(feature = "rust-crypto")]
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        #[cfg(feature = "rust-crypto")]
        cache_parsed_public(&key)?;
        Ok(key)
    }

    /// Export as JWK JSON.
    pub fn to_jwk(&self) -> Result<serde_json::Value> {
        jwk::public_key_to_jwk(A::name(), &self.inner, self.kid.as_deref())
    }

    /// Import from JWK JSON.
    pub fn from_jwk(jwk_val: &serde_json::Value) -> Result<Self> {
        let (inner, kid) = jwk::public_key_from_jwk(A::name(), jwk_val)?;
        let key = PublicKey {
            inner,
            kid,
            #[cfg(feature = "rust-crypto")]
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        #[cfg(feature = "rust-crypto")]
        cache_parsed_public(&key)?;
        Ok(key)
    }

    /// Compute the JWK Thumbprint (RFC 7638) for this public key.
    #[cfg(feature = "rust-crypto")]
    pub fn to_thumbprint(&self) -> Result<String> {
        use sha2::Digest;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let jwk_val = self.to_jwk()?;
        let obj = jwk_val.as_object().ok_or_else(|| Error::InvalidKeyFormat("not an object".into()))?;
        let mut minimal = serde_json::Map::new();
        let kty = obj.get("kty").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing kty".into()))?;
        minimal.insert("kty".into(), kty.into());
        match kty {
            "EC" => {
                let crv = obj.get("crv").ok_or_else(|| Error::InvalidKeyFormat("missing crv".into()))?;
                let x = obj.get("x").ok_or_else(|| Error::InvalidKeyFormat("missing x".into()))?;
                let y = obj.get("y").ok_or_else(|| Error::InvalidKeyFormat("missing y".into()))?;
                minimal.insert("crv".into(), crv.clone());
                minimal.insert("x".into(), x.clone());
                minimal.insert("y".into(), y.clone());
            }
            "RSA" => {
                let n = obj.get("n").ok_or_else(|| Error::InvalidKeyFormat("missing n".into()))?;
                let e = obj.get("e").ok_or_else(|| Error::InvalidKeyFormat("missing e".into()))?;
                minimal.insert("n".into(), n.clone());
                minimal.insert("e".into(), e.clone());
            }
            "OKP" => {
                let crv = obj.get("crv").ok_or_else(|| Error::InvalidKeyFormat("missing crv".into()))?;
                let x = obj.get("x").ok_or_else(|| Error::InvalidKeyFormat("missing x".into()))?;
                minimal.insert("crv".into(), crv.clone());
                minimal.insert("x".into(), x.clone());
            }
            _ => return Err(Error::InvalidKeyFormat(format!("unsupported kty: {kty}"))),
        }
        let canonical = serde_json::to_string(&serde_json::Value::Object(minimal))?;
        let hash = sha2::Sha256::digest(canonical.as_bytes());
        Ok(engine.encode(hash))
    }

    /// Auto-derive a key ID from the JWK thumbprint (SHA-256).
    #[cfg(feature = "rust-crypto")]
    pub fn with_kid_derived(mut self) -> Result<Self> {
        self.kid = Some(self.to_thumbprint()?);
        Ok(self)
    }
}
