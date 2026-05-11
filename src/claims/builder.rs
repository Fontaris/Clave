use serde::Serialize;

use crate::claims::{unix_now, Audience, Claims, Timestamp};

/// Builder used inside `Token::issue()` to configure claims before signing.
pub struct ClaimBuilder<C = crate::claims::NoClaims> {
    pub(crate) claims: Claims<C>,
}

impl ClaimBuilder {
    /// Create a new claim builder with standard empty claims (no defaults set).
    pub fn new() -> Self {
        ClaimBuilder { claims: Claims::new(crate::claims::NoClaims) }
    }

    /// Start from custom claims, no time defaults.
    pub fn with_custom<C>(custom: C) -> ClaimBuilder<C> {
        ClaimBuilder { claims: Claims::new(custom) }
    }
}

impl Default for ClaimBuilder {
    fn default() -> Self { Self::new() }
}

impl<C: Serialize> ClaimBuilder<C> {
    /// Create a new claim set that expires after `valid_for_secs`.
    pub fn expires_in(mut self, valid_for_secs: u64) -> Self {
        let now = unix_now();
        self.claims.exp = Some(now + valid_for_secs);
        self.claims.iat.get_or_insert(now);
        self.claims.nbf.get_or_insert(now);
        self
    }

    /// Set the issuer (`iss`).
    pub fn issuer(mut self, val: impl Into<String>) -> Self {
        self.claims.iss = Some(val.into()); self
    }

    /// Set the subject (`sub`).
    pub fn subject(mut self, val: impl Into<String>) -> Self {
        self.claims.sub = Some(val.into()); self
    }

    /// Set a single audience value.
    pub fn audience(mut self, val: impl Into<String>) -> Self {
        self.claims.aud = Some(Audience::Single(val.into())); self
    }

    /// Set multiple audience values.
    pub fn audiences(mut self, vals: Vec<impl Into<String>>) -> Self {
        self.claims.aud = Some(Audience::Multiple(vals.into_iter().map(|v| v.into()).collect())); self
    }

    /// Override the expiration time.
    pub fn expires_at(mut self, ts: Timestamp) -> Self {
        self.claims.exp = Some(ts); self
    }

    /// Override the "not before" time.
    pub fn not_before(mut self, ts: Timestamp) -> Self {
        self.claims.nbf = Some(ts); self
    }

    /// Override the "issued at" time.
    pub fn issued_at(mut self, ts: Timestamp) -> Self {
        self.claims.iat = Some(ts); self
    }

    /// Set the JWT ID.
    pub fn jwt_id(mut self, val: impl Into<String>) -> Self {
        self.claims.jti = Some(val.into()); self
    }

    /// Attach a nonce to prevent replay attacks.
    ///
    /// Both `jti` and `nonce` are set to the same value. Use [`create_nonce`](ClaimBuilder::create_nonce)
    /// to auto-generate a cryptographically random nonce.
    pub fn nonce(mut self, id: impl Into<String>) -> Self {
        let id = id.into();
        self.claims.nonce = Some(id.clone());
        self.claims.jti = Some(id);
        self
    }

    /// Generate and attach a cryptographically random nonce (32 bytes, hex-encoded).
    ///
    /// Sets both `jti` and `nonce`. Requires the verifier to check
    /// `nonce` (`require_nonce = true`) to detect replay attacks.
    pub fn create_nonce(mut self) -> Self {
        use rand_core::RngCore;
        let mut buf = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut buf);
        let id = hex::encode(buf);
        self.claims.nonce = Some(id.clone());
        self.claims.jti = Some(id);
        self
    }

    /// Consume the builder and return the inner Claims.
    pub(crate) fn build(self) -> Claims<C> {
        self.claims
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claims::unix_now;

    #[test]
    fn basic_claims_builder() {
        let c = ClaimBuilder::new().expires_in(3600).subject("alice").build();
        assert_eq!(c.sub, Some("alice".into()));
        assert!(c.exp.unwrap() > unix_now());
    }
}
