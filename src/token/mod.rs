use base64::Engine as _;
use serde::de::DeserializeOwned;

use crate::claims::{ClaimBuilder, Claims, VerifyOptions};
use crate::error::{Error, Result};
use crate::header::Header;

pub(crate) mod builder;
pub(crate) mod verifier;

// Re-exports
pub use builder::TokenBuilder;
pub use verifier::{VerifierBuilder, VerificationFinal, ResolverVerificationFinal};

// ============================================================
//  B64 helpers
// ============================================================

pub(crate) fn b64enc_into(input: &[u8], out: &mut String) {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode_string(input, out);
}

pub(crate) fn b64dec(input: &str) -> Result<Vec<u8>> {
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(input)?)
}

/// Split a compact JWT/JWS into its three base64url parts and return the
/// original signing input slice (`header.payload`) without allocating.
pub(crate) fn split_compact_token(token: &str) -> Result<(&str, &str, &str, &str)> {
    let first_dot = token.find('.').ok_or(Error::MalformedToken)?;
    let rest = &token[first_dot + 1..];
    let second_rel = rest.find('.').ok_or(Error::MalformedToken)?;
    let second_dot = first_dot + 1 + second_rel;

    let header_part = &token[..first_dot];
    let claims_part = &token[first_dot + 1..second_dot];
    let sig_part = &token[second_dot + 1..];

    if sig_part.contains('.') {
        return Err(Error::MalformedToken);
    }

    Ok((header_part, claims_part, sig_part, &token[..second_dot]))
}

// ============================================================
//  VerifiedToken — result of successful verification
// ============================================================

/// The result of a successful JWT verification.
///
/// Contains the deserialized [`Claims`] which can be accessed
/// via [`claims()`](VerifiedToken::claims) or consumed via [`into_claims()`](VerifiedToken::into_claims).
#[derive(Debug)]
pub struct VerifiedToken<C> {
    claims: Claims<C>,
}

impl<C> VerifiedToken<C> {
    /// Reference to the full claims (standard + custom).
    pub fn claims(&self) -> &Claims<C> { &self.claims }

    /// Consume and return the inner claims.
    pub fn into_claims(self) -> Claims<C> { self.claims }
}

// ============================================================
//  Token — public entry point
// ============================================================

/// Central entry point for creating and verifying JWT tokens.
///
/// # Issuing a token
/// ```ignore
/// let token = Token::issue(ClaimBuilder::new().expires_in(3600).subject("alice"))
///     .sign(&key)?;
/// ```
///
/// # Verifying a token
/// ```ignore
/// let result = Token::verify(&token)
///     .key(&public_key)
///     .issuer("myapp")
///     .accept::<MyClaims>()?;
/// ```
pub struct Token;

impl Token {
    /// Start building a new signed JWT.
    ///
    /// Accepts a [`ClaimBuilder`] which configures the claims.
    /// Algorithm is determined by the key in the subsequent `.sign()` call.
    pub fn issue<C: serde::Serialize>(builder: ClaimBuilder<C>) -> TokenBuilder<C> {
        TokenBuilder {
            claims: builder.build(),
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

    /// Start verifying a JWT token string.
    ///
    /// Chain verification options, then call `.key(k).accept::<C>()`.
    pub fn verify(token: &str) -> VerifierBuilder<'_> {
        VerifierBuilder {
            token,
            options: VerifyOptions::default(),
            key_id_override: None,
        }
    }

    /// Peek at a token's header metadata without verifying.
    ///
    /// Returns the algorithm and key ID (if any) from the JWT header.
    /// Useful for selecting the correct key from a key set before
    /// full verification.
    ///
    /// ```ignore
    /// let meta = Token::peek(&token)?;
    /// println!("alg={}, kid={:?}", meta.alg, meta.kid);
    /// ```
    pub fn peek(token: &str) -> Result<TokenMetadata> {
        let (header_part, _, _, _) = split_compact_token(token)?;
        let header_bytes = b64dec(header_part)?;
        let header: Header = serde_json::from_slice(&header_bytes)
            .map_err(|_| Error::MalformedToken)?;
        Ok(TokenMetadata {
            alg: header.alg,
            kid: header.kid,
        })
    }

    /// Decode a JWT **without** verifying its signature.
    ///
    /// Returns the header metadata and claims. Useful for debugging,
    /// inspecting expired tokens, or reading tokens when the key is
    /// not available. **Do not trust the output of this method for
    /// security decisions** — the signature is not checked.
    ///
    /// ```ignore
    /// let (meta, claims) = Token::decode_unverified::<MyClaims>(&token)?;
    /// println!("exp = {:?}", claims.exp);
    /// ```
    pub fn decode_unverified<C: DeserializeOwned>(token: &str) -> Result<(TokenMetadata, Claims<C>)> {
        let (header_part, claims_part, _, _) = split_compact_token(token)?;
        let header_bytes = b64dec(header_part)?;
        let header: Header = serde_json::from_slice(&header_bytes)?;
        let claims_bytes = b64dec(claims_part)?;
        let claims: Claims<C> = serde_json::from_slice(&claims_bytes)?;
        Ok((
            TokenMetadata { alg: header.alg, kid: header.kid },
            claims,
        ))
    }
}

/// Lightweight token metadata from [`Token::peek`].
///
/// Contains only the header fields that are safe to read without
/// cryptographic verification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TokenMetadata {
    /// Algorithm (e.g. "HS256", "ES256", "EdDSA").
    pub alg: String,
    /// Key ID, if present in the header.
    pub kid: Option<String>,
}
