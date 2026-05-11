//! Raw JWS (JSON Web Signature) — sign/verify arbitrary payloads
//! without the JWT claims layer.
//!
//! Also provides a [`Jws<T>`] struct that implements [`Serialize`] and
//! [`Deserialize`] for embedding signed tokens inside other JSON structures.
//!
//! # Example
//! ```ignore
//! use clave::jws::Jws;
//!
//! let payload = b"any data, not necessarily JSON";
//! let token = Jws::sign(payload, &key)?;
//!
//! let (header, decoded) = Jws::verify::<&[u8]>(&token, &key)?;
//! assert_eq!(decoded, payload);
//! ```

use base64::Engine;
use serde::{Serialize, Deserialize, Serializer, Deserializer};
use serde::de::DeserializeOwned;

use crate::crypto;
use crate::error::{Error, Result};
use crate::header::Header;
use crate::key::{CanSign, CanVerify};

/// B64 engine: URL-safe, no padding.
fn b64enc(input: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(input)
}

fn b64dec(input: &str) -> Result<Vec<u8>> {
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(input)?)
}

// ============================================================
//  Jws<T> — A signed token with typed payload, embeddable in JSON
// ============================================================

/// A signed JSON Web Signature with a typed payload.
///
/// `T` is the payload type (must implement [`Serialize`] + [`DeserializeOwned`]).
///
/// Unlike raw [`JwsRaw::sign`](crate::jws::JwsRaw::sign)/[`JwsRaw::verify`](crate::jws::JwsRaw::verify) which work with raw bytes, `Jws<T>`
/// wraps the entire compact JWS string and provides JSON serialization for
/// embedding in larger payloads.
///
/// ```ignore
/// // Sign structured data
/// let payload = serde_json::json!({"msg": "hello"});
/// let jws: Jws<serde_json::Value> = Jws::sign_json(&payload, &key).unwrap();
///
/// // Embed in another JSON structure
/// let outer = serde_json::json!({ "signed_data": jws });
/// ```
#[derive(Debug, Clone)]
pub struct Jws<T = Vec<u8>> {
    /// The compact JWS string (header.payload.signature).
    raw: String,
    /// Phantom payload type.
    _phantom: std::marker::PhantomData<T>,
}

impl<T: DeserializeOwned> Jws<T> {
    /// Parse a compact JWS string.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 3 {
            return Err(Error::MalformedToken);
        }
        Ok(Jws { raw: s.to_owned(), _phantom: std::marker::PhantomData })
    }

    /// The raw JWS string.
    pub fn as_str(&self) -> &str { &self.raw }

    /// Verify this JWS and return the decoded payload.
    pub fn verify(&self, key: &impl CanVerify) -> Result<(Header, T)> {
        let parts: Vec<&str> = self.raw.split('.').collect();

        // Decode header
        let header_bytes = b64dec(parts[0])?;
        let header: Header = serde_json::from_slice(&header_bytes)?;
        header.validate()?;

        // Verify algorithm
        if header.alg != key.alg_name() {
            return Err(Error::AlgorithmMismatch {
                expected: key.alg_name().into(),
                actual: header.alg,
            });
        }

        // Verify signature
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = b64dec(parts[2])?;
        let backend = crypto::backend()?;
        backend.verify(key.alg_name(), key.key_bytes(), signing_input.as_bytes(), &sig)?;

        // Decode payload
        let payload_bytes = b64dec(parts[1])?;
        let payload: T = serde_json::from_slice(&payload_bytes)?;

        Ok((header, payload))
    }
}

impl<T> Serialize for Jws<T> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.raw.serialize(s)
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for Jws<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::Error;
        let s = String::deserialize(d)?;
        Jws::from_str(&s).map_err(D::Error::custom)
    }
}

// ============================================================
//  Raw JWS operations
// ============================================================

/// Raw JWS operations: sign and verify arbitrary byte payloads.
pub struct JwsRaw;

impl JwsRaw {
    /// Sign an arbitrary payload and produce a compact JWS string.
    ///
    /// The algorithm is determined by the key type.
    ///
    /// ```ignore
    /// let jws = JwsRaw::sign(b"raw payload", &key)?;
    /// ```
    pub fn sign(payload: &[u8], key: &impl CanSign) -> Result<String> {
        let alg_name = key.alg_name();

        let mut header = Header::new(alg_name);
        if let Some(kid) = key.kid() {
            header.kid = Some(kid.into());
        }

        let encoded_header = b64enc(&serde_json::to_vec(&header)?);
        let encoded_payload = b64enc(payload);
        let signing_input = format!("{encoded_header}.{encoded_payload}");

        let backend = crypto::backend()?;
        #[cfg(feature = "rust-crypto")]
        let sig = backend.sign_with(alg_name, key.key_bytes(), key.as_parsed(), signing_input.as_bytes())?;
        #[cfg(not(feature = "rust-crypto"))]
        let sig = backend.sign(alg_name, key.key_bytes(), signing_input.as_bytes())?;

        Ok(format!("{signing_input}.{}", b64enc(&sig)))
    }

    /// Verify a compact JWS string and return the header + payload.
    ///
    /// Returns the decoded header and raw payload on success.
    ///
    /// ```ignore
    /// let (header, payload) = JwsRaw::verify(&jws, &key)?;
    /// ```
    pub fn verify(token: &str, key: &impl CanVerify) -> Result<(Header, Vec<u8>)> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(Error::MalformedToken);
        }

        // Decode header
        let header_bytes = b64dec(parts[0])?;
        let header: Header = serde_json::from_slice(&header_bytes)?;
        header.validate()?;

        // Verify algorithm matches expected
        if header.alg != key.alg_name() {
            return Err(Error::AlgorithmMismatch {
                expected: key.alg_name().into(),
                actual: header.alg,
            });
        }

        // Verify signature (with pre-parsed key if available)
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = b64dec(parts[2])?;
        let backend = crypto::backend()?;
        #[cfg(feature = "rust-crypto")]
        { backend.verify_with(key.alg_name(), key.key_bytes(), key.as_parsed(), signing_input.as_bytes(), &sig)?; }
        #[cfg(not(feature = "rust-crypto"))]
        { backend.verify(key.alg_name(), key.key_bytes(), signing_input.as_bytes(), &sig)?; }

        // Decode payload
        let payload = b64dec(parts[1])?;

        Ok((header, payload))
    }
}
