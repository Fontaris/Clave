//! # Clave — A modern, secure, high-performance JWT library
//!
//! **Clave** (Spanish for "key") is a JWT library that prioritises
//! **safety**, **simplicity** and **speed**.
//!
//! ## Quick start

#![forbid(unsafe_code)]
//!
//! ```
//! use clave::prelude::*;
//!
//! // 1. Initialise a crypto backend (optional — auto-picks RustCrypto).
//! // The default backend is initialized automatically.
//!
//! // 2. Create a key.
//! let key = SharedKey::<Hs256>::from(b"example-only-key-at-least-32-bytes!");
//!
//! // 3. Issue a token.
//! let token = Token::issue(
//!     ClaimBuilder::new().expires_in(3600)
//!         .subject("user:42")
//!         .issuer("myapp"),
//! )
//! .sign(&key)
//! .unwrap();
//!
//! // 4. Verify the token.
//! let result = Token::verify(&token)
//!     .issuer("myapp")
//!     .key(&key)
//!     .accept::<NoClaims>()
//!     .unwrap();
//!
//! println!("Subject: {:?}", result.claims().sub);
//! ```
//!
//! ## Key types
//!
//! | Algorithm | Marker                 | Sign key                          | Verify key                         |
//! |-----------|------------------------|-----------------------------------|------------------------------------|
//! | HS256     | [`Hs256`](crate::alg::Hs256)       | [`SharedKey<Hs256>`](crate::key::SharedKey)    | same                               |
//! | HS384     | [`Hs384`](crate::alg::Hs384)       | [`SharedKey<Hs384>`](crate::key::SharedKey)    | same                               |
//! | HS512     | [`Hs512`](crate::alg::Hs512)       | [`SharedKey<Hs512>`](crate::key::SharedKey)    | same                               |
//! | EdDSA     | [`Ed25519`](crate::alg::Ed25519)   | [`SecretKey<Ed25519>`](crate::key::SecretKey)  | [`PublicKey<Ed25519>`](crate::key::PublicKey)  |
//! | ES256     | [`Es256`](crate::alg::Es256)       | [`SecretKey<Es256>`](crate::key::SecretKey)    | [`PublicKey<Es256>`](crate::key::PublicKey)    |
//!
//! ## Crypto backends
//!
//! - `rust-crypto` (default) — pure Rust via `hmac`, `ed25519-dalek`, `p256`, etc.
//! - `aws-lc` — optional crypto via AWS-LC (`aws-lc-rs`), auto-selected when enabled
//!
//! ## Feature flags
//!
//! - `rust-crypto` — enables the RustCrypto backend (default)
//! - `aws-lc` — enables the AWS-LC backend (takes priority over `rust-crypto`)

// Public modules
pub mod alg;
pub mod claims;
pub mod error;
#[cfg(feature = "jwe")]
pub mod jwe;
pub mod jws;
pub mod key;
pub mod token;

// Internal modules
mod crypto;
mod header;

// Re-exports for convenience
pub mod prelude;

pub use key::KeyResolver;

// Re-export crypto backends
#[cfg(feature = "rust-crypto")]
pub use crypto::RustCrypto;
#[cfg(feature = "aws-lc")]
pub use crypto::AwsLc;

pub use error::{Error, Result};

/// Initialise the global crypto backend.
///
/// This must be called once before any token operations.
/// If not called, the default backend (RustCrypto) is
/// auto-initialized on first use.
///
/// ```ignore
/// static BACKEND: clave::RustCrypto = clave::RustCrypto;
/// clave::init(&BACKEND).unwrap();
/// ```
pub fn init(backend: &'static dyn crypto::CryptoBackend) -> error::Result<()> {
    crypto::init(backend)
}
