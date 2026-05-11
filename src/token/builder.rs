use serde::Serialize;

use crate::claims::Claims;
use crate::error::Result;
use crate::header::Header;
use crate::key::CanSign;
use crate::token::b64enc_into;

const HS256_JWT_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

/// Builder for issuing a new signed JWT.
///
/// Created via [`Token::issue`](crate::token::Token::issue). Algorithm is determined by the key
/// passed to `.sign()`.
pub struct TokenBuilder<C> {
    pub(crate) claims: Claims<C>,
    // Optional header overrides
    pub(crate) jku: Option<String>,
    pub(crate) jwk: Option<serde_json::Value>,
    pub(crate) x5u: Option<String>,
    pub(crate) x5c: Option<Vec<String>>,
    pub(crate) x5t: Option<String>,
    pub(crate) x5t_s256: Option<String>,
    pub(crate) b64: Option<bool>,
    pub(crate) zip: Option<String>,
}

impl<C: Serialize> TokenBuilder<C> {
    /// Sign the token with the provided key and produce a JWT string.
    ///
    /// The algorithm is taken from the key type. For example, signing with
    /// `SharedKey<Hs256>` produces a HS256-signed token.
    pub fn sign(self, key: &impl CanSign) -> Result<String> {
        let alg_name = key.alg_name();
        let kid = key.kid().map(|s| s.to_string());
        let no_header_overrides = self.jku.is_none()
            && self.jwk.is_none()
            && self.x5u.is_none()
            && self.x5c.is_none()
            && self.x5t.is_none()
            && self.x5t_s256.is_none()
            && self.b64.is_none()
            && self.zip.is_none();

        let claims_bytes = serde_json::to_vec(&self.claims)?;
        let has_salt = key.has_salt();
        let signing_input = if alg_name == "HS256" && kid.is_none() && no_header_overrides && !has_salt {
            build_signing_input_from_parts(HS256_JWT_HEADER_B64, &claims_bytes)
        } else {
            let mut header = Header::new(alg_name);
            header.kid = kid;

            // Include salt from salted keys
            header.salt = key.header_salt_b64();

            // Apply optional header overrides
            header.jku = self.jku;
            header.jwk = self.jwk;
            header.x5u = self.x5u;
            header.x5c = self.x5c;
            header.x5t = self.x5t;
            header.x5t_s256 = self.x5t_s256;
            header.b64 = self.b64;
            header.zip = self.zip;
            header.validate()?;

            let header_bytes = serde_json::to_vec(&header)?;
            build_signing_input(&header_bytes, &claims_bytes)
        };

        // Sign via key's sign_data — HMAC goes direct (bypassing backend),
        // asymmetric falls through to backend with pre-parsed key.
        let sig = key.sign_data(signing_input.as_bytes())?;

        Ok(build_token(signing_input, &sig))
    }

    // === Header parameter setters ===

    /// JWK Set URL.
    pub fn jku(mut self, val: impl Into<String>) -> Self { self.jku = Some(val.into()); self }

    /// Embed a JSON Web Key in the header.
    pub fn jwk(mut self, val: serde_json::Value) -> Self { self.jwk = Some(val); self }

    /// X.509 URL.
    pub fn x5u(mut self, val: impl Into<String>) -> Self { self.x5u = Some(val.into()); self }

    /// X.509 Certificate Chain (base64-encoded DER certificates).
    pub fn x5c(mut self, val: Vec<String>) -> Self { self.x5c = Some(val); self }

    /// X.509 Certificate SHA-1 Thumbprint.
    pub fn x5t(mut self, val: impl Into<String>) -> Self { self.x5t = Some(val.into()); self }

    /// X.509 Certificate SHA-256 Thumbprint (`x5t#S256`).
    pub fn x5t_s256(mut self, val: impl Into<String>) -> Self { self.x5t_s256 = Some(val.into()); self }

    /// Content is base64-encoded (RFC 7797).
    ///
    /// Note: `b64=false` is rejected by compact JWT/JWS signing until full
    /// RFC 7797 unencoded-payload support is implemented.
    #[deprecated(note = "compact JWT/JWS does not support b64=false yet")]
    pub fn b64(mut self, val: bool) -> Self { self.b64 = Some(val); self }

    /// Compression algorithm (JWE).
    ///
    /// Note: compact JWT/JWS signing rejects `zip`; use the JWE module for
    /// encrypted/compressed tokens.
    #[deprecated(note = "zip belongs to JWE; compact JWT/JWS signing rejects it")]
    pub fn zip(mut self, val: impl Into<String>) -> Self { self.zip = Some(val.into()); self }
}

fn encoded_capacity(len: usize) -> usize {
    len.div_ceil(3) * 4
}

fn build_signing_input(header_bytes: &[u8], claims_bytes: &[u8]) -> String {
    let mut signing_input = String::with_capacity(
        encoded_capacity(header_bytes.len()) + 1 + encoded_capacity(claims_bytes.len())
    );
    b64enc_into(header_bytes, &mut signing_input);
    signing_input.push('.');
    b64enc_into(claims_bytes, &mut signing_input);
    signing_input
}

fn build_signing_input_from_parts(encoded_header: &str, claims_bytes: &[u8]) -> String {
    let mut signing_input = String::with_capacity(
        encoded_header.len() + 1 + encoded_capacity(claims_bytes.len())
    );
    signing_input.push_str(encoded_header);
    signing_input.push('.');
    b64enc_into(claims_bytes, &mut signing_input);
    signing_input
}

fn build_token(signing_input: String, signature: &[u8]) -> String {
    let mut token = String::with_capacity(signing_input.len() + 1 + encoded_capacity(signature.len()));
    token.push_str(&signing_input);
    token.push('.');
    b64enc_into(signature, &mut token);
    token
}
