use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use crate::claims::{unix_now, Claims, Timestamp};
use crate::error::{Error, Result};

/// Options that control which claims are required / tolerated.
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct VerifyOptions {
    /// Expected issuer (checked against `iss`).
    pub issuer: Option<String>,

    /// Set of allowed audiences (at least one must match).
    pub audiences: Option<HashSet<String>>,

    /// Required subject value.
    pub subject: Option<String>,

    /// Required nonce.
    pub nonce: Option<String>,

    /// Required key ID (kid).
    pub key_id: Option<String>,

    /// Allowed algorithms whitelist. When set, the token's `alg` header
    /// must appear in this list. Prevents algorithm confusion attacks
    /// when handling multiple key types.
    pub algorithms: Option<Vec<&'static str>>,

    /// Clock leeway in seconds (default 60).
    pub leeway: u64,

    /// If set, reject tokens issued before this timestamp.
    pub reject_before: Option<Timestamp>,

    /// Maximum token age in seconds (from `iat`).
    pub max_age: Option<u64>,

    /// Maximum token length in bytes (default 1_048_576 = 1 MiB).
    /// Tokens longer than this are rejected before parsing.
    pub max_token_length: usize,

    /// For testing: pretend the current time is this value.
    pub(crate) now_override: Option<Timestamp>,

    // ---- Security defaults (Step 1) ----

    /// Reject tokens without an `exp` claim. Default: true.
    pub require_exp: bool,

    /// Reject tokens without an `nbf` claim. Default: false.
    pub require_nbf: bool,

    /// Reject tokens without an `iat` claim. Default: false.
    pub require_iat: bool,

    /// Require the `typ` header to match exactly. Default: Some("JWT").
    pub require_typ: Option<String>,

    /// Require the `cty` header to match exactly. Default: None.
    pub require_cty: Option<String>,

    /// Reject any token with a `crit` header. Default: false.
    pub forbid_crit: bool,

    /// Custom claims validator. Called after standard claims validation.
    /// Receives the deserialized claims as `serde_json::Value` for inspection.
    /// Return `Ok(())` to accept, `Err(Error)` to reject.
    pub custom_validator: Option<Arc<dyn Fn(&serde_json::Value) -> Result<()> + Send + Sync>>,
}

impl fmt::Debug for VerifyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyOptions")
            .field("issuer", &self.issuer)
            .field("audiences", &self.audiences)
            .field("subject", &self.subject)
            .field("nonce", &self.nonce)
            .field("key_id", &self.key_id)
            .field("algorithms", &self.algorithms)
            .field("leeway", &self.leeway)
            .field("reject_before", &self.reject_before)
            .field("max_age", &self.max_age)
            .field("max_token_length", &self.max_token_length)
            .field("now_override", &self.now_override)
            .field("require_exp", &self.require_exp)
            .field("require_nbf", &self.require_nbf)
            .field("require_iat", &self.require_iat)
            .field("require_typ", &self.require_typ)
            .field("require_cty", &self.require_cty)
            .field("forbid_crit", &self.forbid_crit)
            .field("custom_validator", &"..")
            .finish()
    }
}

impl Default for VerifyOptions {
    fn default() -> Self {
        VerifyOptions {
            issuer: None, audiences: None,
            subject: None, nonce: None, key_id: None,
            algorithms: None,
            leeway: 60, reject_before: None, max_age: None,
            max_token_length: 1_048_576,
            now_override: None,
            require_exp: true,
            require_nbf: false,
            require_iat: false,
            require_typ: Some("JWT".into()),
            require_cty: None,
            forbid_crit: false,
            custom_validator: None,
        }
    }
}

impl VerifyOptions {

    /// Security-first verification profile for new projects.
    pub fn strict() -> Self {
        VerifyOptions {
            require_exp: true,
            require_iat: true,
            require_typ: Some("JWT".into()),
            forbid_crit: true,
            ..Default::default()
        }
    }

    /// Compatibility profile for third-party or legacy tokens.
    ///
    /// This is intentionally looser than the default/strict profile and should
    /// only be used when the caller cannot control the token issuer.
    pub fn compat() -> Self {
        VerifyOptions {
            require_exp: false,
            require_iat: false,
            require_typ: None,
            forbid_crit: false,
            ..Default::default()
        }
    }
    pub(crate) fn verify(&self, claims: &Claims<impl Sized>, kid: Option<&str>) -> Result<()> {
        let now = self.now_override.unwrap_or_else(unix_now);

        // -- require exp --
        if self.require_exp && claims.exp.is_none() {
            return Err(Error::MissingRequiredClaim("exp"));
        }

        // -- require nbf --
        if self.require_nbf && claims.nbf.is_none() {
            return Err(Error::MissingRequiredClaim("nbf"));
        }

        // -- require iat --
        if self.require_iat && claims.iat.is_none() {
            return Err(Error::MissingRequiredClaim("iat"));
        }

        // -- issuer --
        if let Some(ref expected) = self.issuer {
            match claims.iss {
                Some(ref actual) if actual == expected => {}
                _ => return Err(Error::IssuerMismatch),
            }
        }

        // -- subject --
        if let Some(ref expected) = self.subject {
            match claims.sub {
                Some(ref actual) if actual == expected => {}
                _ => return Err(Error::SubjectMismatch),
            }
        }

        // -- audience (RFC 7519 §4.1.3: if `aud` present but not configured, reject) --
        if let Some(ref allowed) = self.audiences {
            match claims.aud {
                Some(ref aud) if aud.contains_any(allowed) => {}
                _ => return Err(Error::AudienceMismatch),
            }
        } else if claims.aud.is_some() {
            // Token has an audience but verification did not configure one
            return Err(Error::AudienceMismatch);
        }

        // -- nonce --
        if let Some(ref expected) = self.nonce {
            match claims.nonce {
                Some(ref actual) if actual == expected => {}
                _ => return Err(Error::NonceMismatch),
            }
        }

        // -- key_id --
        if let Some(ref expected) = self.key_id {
            match kid {
                Some(k) if k == expected => {}
                _ => return Err(Error::KeyIdMismatch),
            }
        }

        // -- expiration (exp) --
        if let Some(exp) = claims.exp {
            // Token is expired if `exp` is before `now - leeway`
            let cutoff = now.saturating_sub(self.leeway);
            if exp < cutoff {
                return Err(Error::ExpiredToken);
            }
        }

        // -- not before (nbf) --
        if let Some(nbf) = claims.nbf {
            // Token is not yet valid if `nbf` is after `now + leeway`
            let earliest = now.saturating_add(self.leeway);
            if nbf > earliest {
                return Err(Error::TokenNotYetValid);
            }
        }

        // -- reject_before --
        if let Some(cutoff) = self.reject_before {
            match claims.iat {
                Some(iat) if iat < cutoff => return Err(Error::OldTokenReused),
                None => return Err(Error::OldTokenReused),
                _ => {}
            }
        }

        // -- max_age --
        if let Some(max) = self.max_age {
            let iat = claims.iat.ok_or(Error::MissingRequiredClaim("iat"))?;
            if now.saturating_sub(iat) > max {
                return Err(Error::TokenTooOld);
            }
        }

        Ok(())
    }
}
