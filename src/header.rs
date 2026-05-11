use serde::{Deserialize, Serialize};

/// JWT/JWS header (protected part).
///
/// Contains the algorithm and optional parameters per RFC 7515.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    /// Algorithm name (e.g. "HS256", "EdDSA").
    pub alg: String,

    /// Content type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cty: Option<String>,

    /// Key ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,

    /// Token type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,

    /// Critical headers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crit: Option<Vec<String>>,

    /// Salt for salted symmetric keys (clave extension).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,

    // -- Extended header parameters (RFC 7515, RFC 7516) --

    /// JWK Set URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jku: Option<String>,

    /// JSON Web Key (embedded key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwk: Option<serde_json::Value>,

    /// X.509 URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5u: Option<String>,

    /// X.509 Certificate Chain (base64-encoded DER certificates).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<Vec<String>>,

    /// X.509 Certificate SHA-1 Thumbprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5t: Option<String>,

    /// X.509 Certificate SHA-256 Thumbprint.
    #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<String>,

    /// Content is base64-encoded (for nested JWTs, RFC 7797).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b64: Option<bool>,

    /// Compression algorithm (JWE, RFC 7516).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zip: Option<String>,
}

impl Header {
    pub fn new(alg: impl Into<String>) -> Self {
        Header {
            alg: alg.into(),
            cty: None,
            kid: None,
            typ: Some("JWT".into()),
            crit: None,
            salt: None,
            jku: None,
            jwk: None,
            x5u: None,
            x5c: None,
            x5t: None,
            x5t_s256: None,
            b64: None,
            zip: None,
        }
    }

    /// Check that no unsupported critical extensions or misleading compact-JWS
    /// parameters exist.
    ///
    /// `b64=false` from RFC 7797 changes the signing input and is intentionally
    /// rejected until the compact serializer implements the full unencoded
    /// payload rules. `zip` belongs to JWE content encryption and is rejected for
    /// normal JWS/JWT verification to avoid headers that claim compression while
    /// the payload was not compressed.
    pub fn validate(&self) -> crate::error::Result<()> {
        if let Some(ext) = self.crit.as_ref().and_then(|c| c.iter().next()) {
            return Err(crate::error::Error::CriticalExtension(ext.clone()));
        }
        if self.b64 == Some(false) {
            return Err(crate::error::Error::HeaderValidation(
                "b64=false is not supported by compact JWT/JWS".into(),
            ));
        }
        if self.zip.is_some() {
            return Err(crate::error::Error::HeaderValidation(
                "zip is only supported by JWE, not compact JWT/JWS".into(),
            ));
        }
        Ok(())
    }
}
