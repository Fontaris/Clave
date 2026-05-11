//! Convenience re-exports for the rust-jwt-clave library.
//!
//! Add `use rust_jwt_clave::prelude::*;` to get all commonly used types.

pub use crate::alg::{
    Algorithm, Hs256, Hs384, Hs512, Ed25519, Es256,
    Rs256, Rs384, Rs512, Ps256, Ps384, Ps512,
    Es384, Es256k, Blake2b,
};

pub use crate::claims::{
    ClaimBuilder, Claims, NoClaims, VerifyOptions,
};

pub use crate::key::{
    SharedKey, SecretKey, PublicKey, JwkSet, KeyResolver, ResolvedKey, Salt,
};

pub use crate::token::{
    Token, TokenBuilder, TokenMetadata, VerifiedToken,
};

pub use crate::jws::{Jws, JwsRaw};

#[cfg(feature = "jwe")]
pub use crate::jwe::{
    Jwe, KeyManagement, ContentEncryption, Curve,
    JweEncryptBuilder, JweDecryptBuilder,
};

pub use crate::Error;
