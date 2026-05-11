use std::collections::HashSet;
use serde::{Deserialize, Serialize};

pub(crate) mod builder;
pub(crate) mod verify;

// Re-exports
pub use builder::ClaimBuilder;
pub use verify::VerifyOptions;

/// Placeholder type when no custom claims are needed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoClaims;

/// Time value: seconds since UNIX epoch.
pub type Timestamp = u64;

// ============================================================
//  Claims — the core claims container
// ============================================================

/// JWT claims with standard registered claims and optional custom data.
///
/// `C` is the application-specific claims type (use `NoClaims` if none).
///
/// Supports both integer and floating-point JSON timestamps for `exp`, `nbf`, `iat`.
#[derive(Debug, Clone, Serialize)]
pub struct Claims<C = NoClaims> {
    // -- Standard registered claims (RFC 7519) --

    /// Issuer (`iss`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,

    /// Subject (`sub`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,

    /// Audience (`aud`) — single string or array of strings
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,

    /// Expiration time (`exp`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<Timestamp>,

    /// Not before (`nbf`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<Timestamp>,

    /// Issued at (`iat`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<Timestamp>,

    /// JWT ID (`jti`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,

    // -- Non-standard but widely used --
    /// Nonce for replay protection
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    /// Custom application claims (flattened into JSON).
    #[serde(flatten)]
    pub custom: C,
}

/// Helper enum for flexible timestamp deserialization.
///
/// Some JWT producers emit `exp`/`nbf`/`iat` as floats (e.g. `1.732e9`).
/// This helper accepts both `u64` and `f64`, truncating fractional seconds.
#[derive(Deserialize)]
#[serde(untagged)]
enum Num {
    Int(u64),
    Float(f64),
}

/// Deserialize an optional timestamp field, accepting integer or float.
fn opt_timestamp<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Timestamp>, D::Error> {
    match Option::<Num>::deserialize(d) {
        Ok(Some(Num::Int(n))) => Ok(Some(n)),
        Ok(Some(Num::Float(f))) if f.is_finite() && f >= 0.0 => Ok(Some(f as u64)),
        Ok(_) => Ok(None),
        Err(_) => Ok(None),
    }
}

impl<'de, C: Deserialize<'de>> Deserialize<'de> for Claims<C> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Helper<C> {
            iss: Option<String>,
            sub: Option<String>,
            aud: Option<Audience>,
            #[serde(default, deserialize_with = "opt_timestamp")]
            exp: Option<Timestamp>,
            #[serde(default, deserialize_with = "opt_timestamp")]
            nbf: Option<Timestamp>,
            #[serde(default, deserialize_with = "opt_timestamp")]
            iat: Option<Timestamp>,
            jti: Option<String>,
            nonce: Option<String>,
            #[serde(flatten)]
            custom: C,
        }
        let h = Helper::<C>::deserialize(d)?;
        Ok(Claims {
            iss: h.iss,
            sub: h.sub,
            aud: h.aud,
            exp: h.exp,
            nbf: h.nbf,
            iat: h.iat,
            jti: h.jti,
            nonce: h.nonce,
            custom: h.custom,
        })
    }
}

/// Audience can be a single string or an array of strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

impl Audience {
    pub fn contains(&self, target: &str) -> bool {
        match self {
            Audience::Single(s) => s == target,
            Audience::Multiple(v) => v.iter().any(|s| s == target),
        }
    }

    pub fn contains_any(&self, allowed: &HashSet<String>) -> bool {
        match self {
            Audience::Single(s) => allowed.contains(s),
            Audience::Multiple(v) => v.iter().any(|s| allowed.contains(s)),
        }
    }
}

impl<C> Claims<C> {
    /// Create claims with only custom data (no standard claims set).
    pub fn new(custom: C) -> Self {
        Claims {
            iss: None, sub: None, aud: None,
            exp: None, nbf: None, iat: None,
            jti: None, nonce: None, custom,
        }
    }
}

/// Get the current UNIX timestamp (seconds since epoch).
pub(crate) fn unix_now() -> Timestamp {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
    #[cfg(target_arch = "wasm32")]
    {
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audience_single_contains() {
        let a = Audience::Single("api".into());
        assert!(a.contains("api"));
        assert!(!a.contains("other"));
    }

    #[test]
    fn audience_multiple_contains_any() {
        let mut set = HashSet::new();
        set.insert("api".into());
        set.insert("admin".into());
        let a = Audience::Multiple(vec!["web".into(), "api".into()]);
        assert!(a.contains_any(&set));
        let a = Audience::Multiple(vec!["web".into()]);
        assert!(!a.contains_any(&set));
    }
}
