use std::marker::PhantomData;
use std::sync::OnceLock;
use base64::Engine;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::alg::{self, Algorithm};
use crate::error::{Error, Result};
use crate::key::jwk;
use crate::key::pem;

/// An asymmetric private key (key pair) for signature algorithms (Ed25519, ES256, etc.).
///
/// The algorithm is fixed at compile time via `A`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey<A: Algorithm> {
    /// PKCS#8 DER-encoded private key.
    pub(crate) inner: Vec<u8>,
    pub(crate) kid: Option<String>,
    #[cfg(feature = "rust-crypto")]
    #[zeroize(skip)]
    pub(crate) parsed: OnceLock<crate::crypto::ParsedKey>,
    _alg: PhantomData<A>,
}

#[cfg(feature = "rust-crypto")]
fn cache_parsed_secret<A: Algorithm>(key: &SecretKey<A>) -> Result<()> {
    let parsed = crate::crypto::parse_secret_key(A::name(), &key.inner)?;
    let _ = key.parsed.set(parsed);
    Ok(())
}

impl<A: Algorithm> SecretKey<A> {
    /// Create from PKCS#8 DER bytes.
    pub fn from_der(raw: &[u8]) -> Self {
        let key = SecretKey {
            inner: raw.to_vec(),
            kid: None,
            #[cfg(feature = "rust-crypto")]
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        #[cfg(feature = "rust-crypto")]
        let _ = cache_parsed_secret(&key);
        key
    }

    /// Create from PKCS#8 DER bytes and validate/cache the native key immediately.
    #[cfg(feature = "rust-crypto")]
    pub fn from_der_checked(raw: &[u8]) -> Result<Self> {
        let key = SecretKey {
            inner: raw.to_vec(),
            kid: None,
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        cache_parsed_secret(&key)?;
        Ok(key)
    }

    /// Export as PKCS#8 DER bytes.
    pub fn to_der(&self) -> &[u8] { &self.inner }

    /// Attach a key identifier.
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }

    /// Key identifier, if set.
    pub fn kid(&self) -> Option<&str> { self.kid.as_deref() }

    /// Derive the corresponding public key.
    pub fn public(&self) -> Result<super::PublicKey<A>> {
        let pk_bytes = crate::crypto::backend()?.public_key(A::name(), &self.inner)?;
        let pk = super::PublicKey {
            inner: pk_bytes,
            kid: self.kid.clone(),
            #[cfg(feature = "rust-crypto")]
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        #[cfg(feature = "rust-crypto")]
        let _ = super::public::cache_parsed_public(&pk);
        Ok(pk)
    }

    /// Export as PEM-encoded PKCS#8 private key.
    pub fn to_pem(&self) -> String {
        pem::pem_encode("PRIVATE KEY", &self.inner)
    }

    /// Import from PEM-encoded PKCS#8 private key.
    pub fn from_pem(pem_str: &str) -> Result<Self> {
        let der = pem::pem_decode(pem_str, "PRIVATE KEY")?;
        #[cfg(feature = "rust-crypto")]
        {
            Self::from_der_checked(&der)
        }
        #[cfg(not(feature = "rust-crypto"))]
        {
            Ok(SecretKey { inner: der, kid: None, _alg: PhantomData })
        }
    }

    /// Export as JWK JSON (EC/RSA private key).
    pub fn to_jwk(&self) -> Result<serde_json::Value> {
        jwk::secret_key_to_jwk(A::name(), &self.inner, self.kid.as_deref())
    }

    /// Import from JWK JSON.
    pub fn from_jwk(jwk_val: &serde_json::Value) -> Result<Self> {
        let der = jwk::secret_key_from_jwk(A::name(), jwk_val)?;
        let kid = jwk_val.get("kid").and_then(|v| v.as_str()).map(String::from);
        let key = SecretKey {
            inner: der,
            kid,
            #[cfg(feature = "rust-crypto")]
            parsed: OnceLock::new(),
            _alg: PhantomData,
        };
        #[cfg(feature = "rust-crypto")]
        cache_parsed_secret(&key)?;
        Ok(key)
    }

    /// Compute the JWK Thumbprint (RFC 7638) for this key's public part.
    #[cfg(feature = "rust-crypto")]
    pub fn to_thumbprint(&self) -> Result<String> {
        use sha2::Digest;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let pk = self.public()?;
        let jwk_val = pk.to_jwk()?;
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

    /// Auto-derive a key ID from the public JWK thumbprint (SHA-256).
    #[cfg(feature = "rust-crypto")]
    pub fn with_kid_derived(mut self) -> Result<Self> {
        self.kid = Some(self.to_thumbprint()?);
        Ok(self)
    }
}

impl<A: Algorithm> std::fmt::Debug for SecretKey<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("alg", &A::name())
            .field("kid", &self.kid)
            .finish()
    }
}

// Ed25519-specific convenience (requires ed25519-dalek from rust-crypto feature)
#[cfg(feature = "rust-crypto")]
impl SecretKey<alg::Ed25519> {
    /// Generate a new Ed25519 key pair.
    pub fn generate() -> Self {
        let sk = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let buf = sk.to_keypair_bytes().to_vec();
        let key = SecretKey { inner: buf, kid: None, #[cfg(feature = "rust-crypto")] parsed: OnceLock::new(), _alg: PhantomData };
        let _ = cache_parsed_secret(&key);
        key
    }
}

/// Generate a new ES256 (P-256) key pair.
#[cfg(feature = "rust-crypto")]
impl SecretKey<alg::Es256> {
    pub fn generate() -> Self {
        use p256::pkcs8::EncodePrivateKey;
        let sk = p256::SecretKey::random(&mut rand_core::OsRng);
        let der = sk.to_pkcs8_der().expect("P-256 PKCS#8 DER encoding");
        let key = SecretKey { inner: der.as_bytes().to_vec(), kid: None, #[cfg(feature = "rust-crypto")] parsed: OnceLock::new(), _alg: PhantomData };
        let _ = cache_parsed_secret(&key);
        key
    }
}

/// Generate a new ES384 (P-384) key pair.
#[cfg(feature = "rust-crypto")]
impl SecretKey<alg::Es384> {
    pub fn generate() -> Self {
        use p384::pkcs8::EncodePrivateKey;
        let sk = p384::SecretKey::random(&mut rand_core::OsRng);
        let der = sk.to_pkcs8_der().expect("P-384 PKCS#8 DER encoding");
        let key = SecretKey { inner: der.as_bytes().to_vec(), kid: None, #[cfg(feature = "rust-crypto")] parsed: OnceLock::new(), _alg: PhantomData };
        let _ = cache_parsed_secret(&key);
        key
    }
}

/// Generate a new ES256K (secp256k1) key pair.
#[cfg(feature = "rust-crypto")]
impl SecretKey<alg::Es256k> {
    pub fn generate() -> Self {
        use k256::pkcs8::EncodePrivateKey;
        let sk = k256::SecretKey::random(&mut rand_core::OsRng);
        let der = sk.to_pkcs8_der().expect("secp256k1 PKCS#8 DER encoding");
        let key = SecretKey { inner: der.as_bytes().to_vec(), kid: None, #[cfg(feature = "rust-crypto")] parsed: OnceLock::new(), _alg: PhantomData };
        let _ = cache_parsed_secret(&key);
        key
    }
}
