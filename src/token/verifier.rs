use serde::de::DeserializeOwned;

use crate::claims::{Claims, VerifyOptions};
use crate::crypto;
use crate::error::{Error, Result};
use crate::header::Header;
use crate::key::{CanVerify, KeyResolver, JwkSet};
use crate::token::{b64dec, split_compact_token};

/// Builder for verifying a JWT.
///
/// Created via [`Token::verify`](crate::token::Token::verify).
pub struct VerifierBuilder<'a> {
    pub(crate) token: &'a str,
    pub(crate) options: VerifyOptions,
    pub(crate) key_id_override: Option<String>,
}

impl<'a> VerifierBuilder<'a> {
    /// Set the key to verify with.
    ///
    /// The algorithm and key bytes are taken from the key type.
    pub fn key<'k>(self, key: &'k impl CanVerify) -> VerificationFinal<'a, 'k> {
        VerificationFinal {
            token: self.token,
            options: self.options,
            alg_name: key.alg_name(),
            key,
            expected_kid: self.key_id_override.or_else(|| key.kid().map(|s| s.to_string())),
        }
    }

    /// Resolve the verification key dynamically from the JWT header.
    ///
    /// This is useful for JWKS, key rotation, and multi-tenant key stores.
    pub fn resolver<R: KeyResolver + ?Sized>(self, resolver: &'a R) -> ResolverVerificationFinal<'a, R> {
        ResolverVerificationFinal {
            token: self.token,
            options: self.options,
            resolver,
            expected_kid: self.key_id_override,
        }
    }

    /// Verify using a JSON Web Key Set.
    pub fn jwks(self, jwks: &'a JwkSet) -> ResolverVerificationFinal<'a, JwkSet> {
        self.resolver(jwks)
    }

    // === Option setters (convenience) ===

    /// Require a specific issuer (`iss` claim).
    pub fn issuer(mut self, val: impl Into<String>) -> Self {
        self.options.issuer = Some(val.into()); self
    }

    /// Require a specific subject (`sub` claim).
    pub fn subject(mut self, val: impl Into<String>) -> Self {
        self.options.subject = Some(val.into()); self
    }

    /// Require an audience match (`aud` claim).
    pub fn audience(mut self, val: impl Into<String>) -> Self {
        let mut set = std::collections::HashSet::new();
        set.insert(val.into());
        self.options.audiences = Some(set); self
    }

    /// Allow multiple audiences (at least one must match).
    pub fn audiences(mut self, vals: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let set: std::collections::HashSet<String> =
            vals.into_iter().map(|v| v.into()).collect();
        self.options.audiences = Some(set);
        self
    }

    /// Require a nonce.
    pub fn nonce(mut self, val: impl Into<String>) -> Self {
        self.options.nonce = Some(val.into()); self
    }

    /// Set clock leeway in seconds (default 60).
    pub fn leeway(mut self, secs: u64) -> Self {
        self.options.leeway = secs; self
    }

    /// Reject tokens issued before this timestamp.
    pub fn reject_before(mut self, ts: u64) -> Self {
        self.options.reject_before = Some(ts); self
    }

    /// Maximum token age in seconds from `iat`.
    pub fn max_age(mut self, secs: u64) -> Self {
        self.options.max_age = Some(secs); self
    }

    /// Override the current time (for testing).
    pub fn testing_now(mut self, ts: u64) -> Self {
        self.options.now_override = Some(ts); self
    }

    /// Require a specific key ID (`kid` header).
    pub fn key_id(mut self, val: impl Into<String>) -> Self {
        self.key_id_override = Some(val.into()); self
    }

    // === Header validation ===

    /// Require the `typ` header to match exactly.
    pub fn require_typ(mut self, val: impl Into<String>) -> Self {
        self.options.require_typ = Some(val.into()); self
    }

    /// Require the `cty` header to match exactly.
    pub fn require_cty(mut self, val: impl Into<String>) -> Self {
        self.options.require_cty = Some(val.into()); self
    }

    /// Reject any token with a `crit` header (for strict security).
    pub fn forbid_crit(mut self) -> Self {
        self.options.forbid_crit = true; self
    }

    /// Set maximum token length in bytes (default 1 MiB).
    /// Tokens longer than this are rejected without parsing.
    pub fn max_token_length(mut self, max: usize) -> Self {
        self.options.max_token_length = max; self
    }

    /// Restrict which algorithms are accepted during verification.
    ///
    /// The token's `alg` header must match one of the listed algorithms.
    /// This prevents algorithm confusion attacks when multiple key types
    /// are in use.
    ///
    /// ```ignore
    /// Token::verify(&token)
    ///     .algorithms(&["HS256", "RS256"])
    ///     .key(&key)
    ///     .accept::<NoClaims>()?;
    /// ```
    pub fn algorithms(mut self, algs: &[&'static str]) -> Self {
        self.options.algorithms = Some(algs.to_vec());
        self
    }

    // === Claims requirement toggles (Step 1 security defaults) ===

    /// Require the `exp` claim (default: true).
    pub fn require_exp(mut self, val: bool) -> Self {
        self.options.require_exp = val; self
    }

    /// Require the `nbf` claim (default: false).
    pub fn require_nbf(mut self, val: bool) -> Self {
        self.options.require_nbf = val; self
    }

    /// Require the `iat` claim (default: false).
    pub fn require_iat(mut self, val: bool) -> Self {
        self.options.require_iat = val; self
    }

    /// Use the strict verification profile.
    pub fn strict(mut self) -> Self {
        self.options = VerifyOptions::strict();
        self
    }

    /// Use the compatibility verification profile.
    pub fn compat(mut self) -> Self {
        self.options = VerifyOptions::compat();
        self
    }

    /// Add a custom claims validator function.
    ///
    /// Called after all standard claims validation passes.
    /// Receives the full claims payload as JSON for inspection.
    /// Useful for blacklist checks, database lookups, etc.
    pub fn validate(mut self, f: impl Fn(&serde_json::Value) -> Result<()> + Send + Sync + 'static) -> Self {
        self.options.custom_validator = Some(std::sync::Arc::new(f));
        self
    }
}

/// The final step: choose the custom claims type and accept.
pub struct VerificationFinal<'a, 'k> {
    pub(crate) token: &'a str,
    pub(crate) options: VerifyOptions,
    pub(crate) alg_name: &'static str,
    pub(crate) key: &'k dyn CanVerify,
    pub(crate) expected_kid: Option<String>,
}

impl VerificationFinal<'_, '_> {
    /// Execute verification and deserialize claims of type `C`.
    ///
    /// Returns a [`VerifiedToken`](crate::token::VerifiedToken) on success.
    pub fn accept<C: DeserializeOwned>(self) -> Result<super::VerifiedToken<C>> {
        // Reject oversized tokens (DoS protection)
        if self.token.len() > self.options.max_token_length {
            return Err(Error::MalformedToken);
        }

        let (header_part, claims_part, sig_part, signing_input) = split_compact_token(self.token)?;

        // Decode header
        let header_bytes = b64dec(header_part)?;
        let header: Header = serde_json::from_slice(&header_bytes)?;

        // --- Header validation ---

        // Check crit before any other header validation
        if self.options.forbid_crit && header.crit.is_some() {
            return Err(Error::HeaderValidation("crit header is forbidden".into()));
        }
        header.validate()?;

        // Verify algorithm matches expected
        if header.alg != self.alg_name {
            return Err(Error::AlgorithmMismatch {
                expected: self.alg_name.into(),
                actual: header.alg,
            });
        }

        // Algorithm whitelist check
        #[allow(clippy::collapsible_if)]
        if let Some(ref allowed) = self.options.algorithms {
            if !allowed.contains(&header.alg.as_str()) {
                return Err(Error::AlgorithmNotAllowed);
            }
        }

        // Verify key ID if required
        if let Some(ref expected) = self.expected_kid {
            match header.kid.as_deref() {
                Some(kid) if kid == expected => {}
                _ => return Err(Error::KeyIdMismatch),
            }
        }

        // Require typ (from options, default "JWT")
        if let Some(ref expected_typ) = self.options.require_typ {
            match header.typ {
                Some(ref val) if val == expected_typ => {}
                _ => return Err(Error::HeaderValidation(
                    format!("expected typ={expected_typ}, got {:?}", header.typ)
                )),
            }
        }

        // Require cty
        if let Some(ref expected_cty) = self.options.require_cty {
            match header.cty {
                Some(ref val) if val == expected_cty => {}
                _ => return Err(Error::HeaderValidation(
                    format!("expected cty={expected_cty}, got {:?}", header.cty)
                )),
            }
        }

        // Verify signature via key's verify_data — HMAC goes direct (bypassing backend),
        // asymmetric falls through to backend with pre-parsed key.
        let sig = b64dec(sig_part)?;
        self.key.verify_data_with_salt(signing_input.as_bytes(), &sig, header.salt.as_deref())?;

        // Decode claims
        let claims_bytes = b64dec(claims_part)?;
        let claims: Claims<C> = serde_json::from_slice(&claims_bytes)?;

        // Validate claims against options
        self.options.verify(&claims, header.kid.as_deref())?;

        // Custom validator
        if let Some(ref validator) = self.options.custom_validator {
            let json_val: serde_json::Value = serde_json::from_slice(&claims_bytes)
                .map_err(|e| Error::Custom(format!("custom validator claims parse: {e}")))?;
            validator(&json_val)?;
        }

        Ok(super::VerifiedToken { claims })
    }
}


/// Final verifier step when the key is selected by a [`KeyResolver`].
pub struct ResolverVerificationFinal<'a, R: KeyResolver + ?Sized> {
    pub(crate) token: &'a str,
    pub(crate) options: VerifyOptions,
    pub(crate) resolver: &'a R,
    pub(crate) expected_kid: Option<String>,
}

impl<R: KeyResolver + ?Sized> ResolverVerificationFinal<'_, R> {
    /// Execute verification by resolving the key from the JWT header.
    pub fn accept<C: DeserializeOwned>(self) -> Result<super::VerifiedToken<C>> {
        if self.token.len() > self.options.max_token_length {
            return Err(Error::MalformedToken);
        }

        let (header_part, claims_part, sig_part, signing_input) = split_compact_token(self.token)?;

        let header_bytes = b64dec(header_part)?;
        let header: Header = serde_json::from_slice(&header_bytes)?;

        if self.options.forbid_crit && header.crit.is_some() {
            return Err(Error::HeaderValidation("crit header is forbidden".into()));
        }
        header.validate()?;

        if let Some(ref allowed) = self.options.algorithms
            && !allowed.contains(&header.alg.as_str()) {
                return Err(Error::AlgorithmNotAllowed);
            }

        if let Some(ref expected) = self.expected_kid {
            match header.kid.as_deref() {
                Some(kid) if kid == expected => {}
                _ => return Err(Error::KeyIdMismatch),
            }
        }

        if let Some(ref expected_typ) = self.options.require_typ {
            match header.typ {
                Some(ref val) if val == expected_typ => {}
                _ => return Err(Error::HeaderValidation(
                    format!("expected typ={expected_typ}, got {:?}", header.typ)
                )),
            }
        }

        if let Some(ref expected_cty) = self.options.require_cty {
            match header.cty {
                Some(ref val) if val == expected_cty => {}
                _ => return Err(Error::HeaderValidation(
                    format!("expected cty={expected_cty}, got {:?}", header.cty)
                )),
            }
        }

        // Resolved/JWK keys do not carry salt configuration. Do not silently
        // fall back to the raw base key for a salted token.
        if header.salt.is_some() {
            return Err(Error::HeaderValidation("salted tokens require an explicitly configured key".into()));
        }
        let resolved = self.resolver.resolve(&header.alg, header.kid.as_deref())?;
        if let (Some(header_kid), Some(resolved_kid)) = (header.kid.as_deref(), resolved.kid.as_deref())
            && header_kid != resolved_kid {
                return Err(Error::KeyIdMismatch);
            }

        let sig = b64dec(sig_part)?;
        let backend = crypto::backend()?;
        #[cfg(feature = "rust-crypto")]
        { backend.verify_with(&header.alg, &resolved.key_bytes, resolved.parsed.as_ref(), signing_input.as_bytes(), &sig)?; }
        #[cfg(not(feature = "rust-crypto"))]
        { backend.verify(&header.alg, &resolved.key_bytes, signing_input.as_bytes(), &sig)?; }

        let claims_bytes = b64dec(claims_part)?;
        let claims: Claims<C> = serde_json::from_slice(&claims_bytes)?;
        self.options.verify(&claims, header.kid.as_deref())?;

        // Custom validator
        if let Some(ref validator) = self.options.custom_validator {
            let json_val: serde_json::Value = serde_json::from_slice(&claims_bytes)
                .map_err(|e| Error::Custom(format!("custom validator claims parse: {e}")))?;
            validator(&json_val)?;
        }

        Ok(super::VerifiedToken { claims })
    }
}
