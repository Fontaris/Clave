use std::sync::OnceLock;

use crate::alg::AlgorithmKind;
use crate::error::{Error, Result};

// ============================================================
//  ParsedKey — cached native key types (Step 3 performance)
// ============================================================

/// Pre-parsed native key for asymmetric algorithms.
/// Stored in `SecretKey<A>` / `PublicKey<A>` to avoid re-parsing
/// on every sign/verify call.
#[cfg(feature = "rust-crypto")]
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub enum ParsedKey {
    None,
    RsaPrivate(Box<rsa::RsaPrivateKey>),
    RsaPublic(Box<rsa::RsaPublicKey>),
    P256Private(Box<p256::SecretKey>),
    P256Public(Box<p256::ecdsa::VerifyingKey>),
    P384Private(Box<p384::SecretKey>),
    P384Public(Box<p384::ecdsa::VerifyingKey>),
    K256Private(Box<k256::SecretKey>),
    K256Public(Box<k256::ecdsa::VerifyingKey>),
    Ed25519Private([u8; 64]),
    Ed25519Public([u8; 32]),
}

#[cfg(feature = "rust-crypto")]
pub(crate) fn parse_secret_key(alg_name: &str, key: &[u8]) -> Result<ParsedKey> {
    let Some(kind) = AlgorithmKind::from_name(alg_name) else {
        return Err(Error::UnsupportedAlgorithm(alg_name.into()));
    };
    match kind {
        AlgorithmKind::EdDsa => {
            let arr: [u8; 64] = key
                .try_into()
                .map_err(|_| Error::InvalidKeyFormat("Ed25519 key must be 64 bytes".into()))?;
            let _ = ed25519_dalek::SigningKey::from_keypair_bytes(&arr)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            Ok(ParsedKey::Ed25519Private(arr))
        }
        AlgorithmKind::Es256 => {
            use p256::pkcs8::DecodePrivateKey;
            let sk = p256::SecretKey::from_pkcs8_der(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            Ok(ParsedKey::P256Private(Box::new(sk)))
        }
        AlgorithmKind::Es384 => {
            use p384::pkcs8::DecodePrivateKey;
            let sk = p384::SecretKey::from_pkcs8_der(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            Ok(ParsedKey::P384Private(Box::new(sk)))
        }
        AlgorithmKind::Es256k => {
            use k256::pkcs8::DecodePrivateKey;
            let sk = k256::SecretKey::from_pkcs8_der(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            Ok(ParsedKey::K256Private(Box::new(sk)))
        }
        AlgorithmKind::Rs256 | AlgorithmKind::Rs384 | AlgorithmKind::Rs512
        | AlgorithmKind::Ps256 | AlgorithmKind::Ps384 | AlgorithmKind::Ps512 => {
            use rsa::pkcs8::DecodePrivateKey;
            use rsa::traits::PublicKeyParts;
            let sk = rsa::RsaPrivateKey::from_pkcs8_der(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            rsa_check_key_size(sk.size() * 8)?;
            Ok(ParsedKey::RsaPrivate(Box::new(sk)))
        }
        AlgorithmKind::Hs256 | AlgorithmKind::Hs384 | AlgorithmKind::Hs512 | AlgorithmKind::Blake2b => {
            Ok(ParsedKey::None)
        }
    }
}

#[cfg(feature = "rust-crypto")]
pub(crate) fn parse_public_key(alg_name: &str, key: &[u8]) -> Result<ParsedKey> {
    let Some(kind) = AlgorithmKind::from_name(alg_name) else {
        return Err(Error::UnsupportedAlgorithm(alg_name.into()));
    };
    match kind {
        AlgorithmKind::EdDsa => {
            let arr: [u8; 32] = key
                .try_into()
                .map_err(|_| Error::InvalidKeyFormat("Ed25519 public key must be 32 bytes".into()))?;
            let _ = ed25519_dalek::VerifyingKey::from_bytes(&arr)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            Ok(ParsedKey::Ed25519Public(arr))
        }
        AlgorithmKind::Es256 => {
            let pk = p256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            Ok(ParsedKey::P256Public(Box::new(pk)))
        }
        AlgorithmKind::Es384 => {
            let pk = p384::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            Ok(ParsedKey::P384Public(Box::new(pk)))
        }
        AlgorithmKind::Es256k => {
            let pk = k256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            Ok(ParsedKey::K256Public(Box::new(pk)))
        }
        AlgorithmKind::Rs256 | AlgorithmKind::Rs384 | AlgorithmKind::Rs512
        | AlgorithmKind::Ps256 | AlgorithmKind::Ps384 | AlgorithmKind::Ps512 => {
            use rsa::pkcs8::DecodePublicKey;
            use rsa::traits::PublicKeyParts;
            let pk = rsa::RsaPublicKey::from_public_key_der(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            rsa_check_key_size(pk.size() * 8)?;
            Ok(ParsedKey::RsaPublic(Box::new(pk)))
        }
        AlgorithmKind::Hs256 | AlgorithmKind::Hs384 | AlgorithmKind::Hs512 | AlgorithmKind::Blake2b => {
            Ok(ParsedKey::None)
        }
    }
}

// ============================================================
//  CryptoBackend trait — pluggable crypto engine
// ============================================================

/// A crypto backend can sign and verify all supported algorithms.
pub trait CryptoBackend: Send + Sync + 'static {
    /// Human-readable name (for debugging).
    fn name(&self) -> &'static str;

    /// Sign `data` with `key` using algorithm `alg_name`.
    fn sign(&self, alg_name: &str, key: &[u8], data: &[u8]) -> Result<Vec<u8>>;

    /// Verify `signature` over `data` with `key` using algorithm `alg_name`.
    fn verify(&self, alg_name: &str, key: &[u8], data: &[u8], signature: &[u8]) -> Result<()>;

    /// Extract the public key from a private key (for asymmetric algorithms).
    fn public_key(&self, alg_name: &str, secret_key: &[u8]) -> Result<Vec<u8>>;

    /// Sign with optional pre-parsed key (Step 3 performance).
    /// Default implementation ignores the parsed key and delegates to `sign`.
    #[cfg(feature = "rust-crypto")]
    fn sign_with(
        &self,
        alg_name: &str,
        key: &[u8],
        _parsed: Option<&ParsedKey>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.sign(alg_name, key, data)
    }

    /// Verify with optional pre-parsed key (Step 3 performance).
    /// Default implementation ignores the parsed key and delegates to `verify`.
    #[cfg(feature = "rust-crypto")]
    fn verify_with(
        &self,
        alg_name: &str,
        key: &[u8],
        _parsed: Option<&ParsedKey>,
        data: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        self.verify(alg_name, key, data, signature)
    }
}

// ============================================================
//  Global backend registry
// ============================================================

static GLOBAL_BACKEND: OnceLock<&'static dyn CryptoBackend> = OnceLock::new();

/// Install a global crypto backend. Must be called once before use.
/// If not called, the default RustCrypto backend is auto-initialized.
pub fn init(backend: &'static dyn CryptoBackend) -> Result<()> {
    GLOBAL_BACKEND
        .set(backend)
        .map_err(|_| Error::Custom("Crypto backend already initialized".into()))
}

pub(crate) fn backend() -> Result<&'static dyn CryptoBackend> {
    if let Some(b) = GLOBAL_BACKEND.get() {
        return Ok(*b);
    }

    // Auto-init — priority: aws-lc > rust-crypto > noop
    #[cfg(feature = "aws-lc")]
    {
        static AWS_LC: AwsLc = AwsLc;
        let _ = GLOBAL_BACKEND.set(&AWS_LC);
    }
    #[cfg(all(not(feature = "aws-lc"), feature = "rust-crypto"))]
    {
        static DEFAULT: RustCrypto = RustCrypto;
        let _ = GLOBAL_BACKEND.set(&DEFAULT);
    }
    #[cfg(not(any(feature = "aws-lc", feature = "rust-crypto")))]
    {
        static NOOP: NoopBackend = NoopBackend;
        let _ = GLOBAL_BACKEND.set(&NOOP);
    }

    GLOBAL_BACKEND.get().copied().ok_or(Error::BackendNotInitialized)
}

// ============================================================
//  RustCrypto backend
// ============================================================

#[cfg(feature = "rust-crypto")]
pub struct RustCrypto;

#[cfg(feature = "rust-crypto")]
impl CryptoBackend for RustCrypto {
    fn name(&self) -> &'static str {
        "RustCrypto"
    }

    fn sign(&self, alg_name: &str, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        self.sign_with(alg_name, key, None, data)
    }

    fn verify(&self, alg_name: &str, key: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
        self.verify_with(alg_name, key, None, data, signature)
    }

    fn public_key(&self, alg_name: &str, secret_key: &[u8]) -> Result<Vec<u8>> {
        if let Some(min) = crate::alg::min_key_len_for(alg_name)
            && secret_key.len() < min {
                return Err(Error::WeakKey);
            }
        match alg_name {
            "EdDSA"  => ed25519_public_key(secret_key),
            "ES256"  => ecdsa_p256_public_key(secret_key),
            "ES384"  => ecdsa_p384_public_key(secret_key),
            "ES256K" => ecdsa_k256_public_key(secret_key),
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => rsa_public_key(secret_key),
            _ => Err(Error::UnsupportedAlgorithm(alg_name.into())),
        }
    }

    #[cfg(feature = "rust-crypto")]
    fn sign_with(
        &self,
        alg_name: &str,
        key: &[u8],
        parsed: Option<&ParsedKey>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let Some(kind) = AlgorithmKind::from_name(alg_name) else {
            return Err(Error::UnsupportedAlgorithm(alg_name.into()));
        };
        // Enforce minimum key length for symmetric algorithms
        if let Some(min) = crate::alg::min_key_len_for(alg_name)
            && key.len() < min {
                return Err(Error::WeakKey);
            }
        if let Some(pk) = parsed {
            match (kind, pk) {
                (AlgorithmKind::Rs256, ParsedKey::RsaPrivate(sk)) => return rsa_pkcs1v15_sign_parsed::<sha2::Sha256>(sk, data),
                (AlgorithmKind::Rs384, ParsedKey::RsaPrivate(sk)) => return rsa_pkcs1v15_sign_parsed::<sha2::Sha384>(sk, data),
                (AlgorithmKind::Rs512, ParsedKey::RsaPrivate(sk)) => return rsa_pkcs1v15_sign_parsed::<sha2::Sha512>(sk, data),
                (AlgorithmKind::Ps256, ParsedKey::RsaPrivate(sk)) => return rsa_pss_sign_parsed::<sha2::Sha256>(sk, data),
                (AlgorithmKind::Ps384, ParsedKey::RsaPrivate(sk)) => return rsa_pss_sign_parsed::<sha2::Sha384>(sk, data),
                (AlgorithmKind::Ps512, ParsedKey::RsaPrivate(sk)) => return rsa_pss_sign_parsed::<sha2::Sha512>(sk, data),
                (AlgorithmKind::Es256, ParsedKey::P256Private(sk)) => return ecdsa_p256_sign_parsed(sk, data),
                (AlgorithmKind::Es384, ParsedKey::P384Private(sk)) => return ecdsa_p384_sign_parsed(sk, data),
                (AlgorithmKind::Es256k, ParsedKey::K256Private(sk)) => return ecdsa_k256_sign_parsed(sk, data),
                (AlgorithmKind::EdDsa, ParsedKey::Ed25519Private(arr)) => return ed25519_sign(arr, data),
                _ => {}
            }
        }
        match kind {
            AlgorithmKind::Hs256   => hmac_sign_256(key, data),
            AlgorithmKind::Hs384   => hmac_sign_384(key, data),
            AlgorithmKind::Hs512   => hmac_sign_512(key, data),
            AlgorithmKind::EdDsa   => ed25519_sign(key, data),
            AlgorithmKind::Es256   => ecdsa_p256_sign(key, data),
            AlgorithmKind::Es384   => ecdsa_p384_sign(key, data),
            AlgorithmKind::Es256k  => ecdsa_k256_sign(key, data),
            AlgorithmKind::Rs256   => rsa_pkcs1v15_sign::<sha2::Sha256>(key, data),
            AlgorithmKind::Rs384   => rsa_pkcs1v15_sign::<sha2::Sha384>(key, data),
            AlgorithmKind::Rs512   => rsa_pkcs1v15_sign::<sha2::Sha512>(key, data),
            AlgorithmKind::Ps256   => rsa_pss_sign::<sha2::Sha256>(key, data),
            AlgorithmKind::Ps384   => rsa_pss_sign::<sha2::Sha384>(key, data),
            AlgorithmKind::Ps512   => rsa_pss_sign::<sha2::Sha512>(key, data),
            AlgorithmKind::Blake2b => blake2b_sign(key, data),
        }
    }

    #[cfg(feature = "rust-crypto")]
    fn verify_with(
        &self,
        alg_name: &str,
        key: &[u8],
        parsed: Option<&ParsedKey>,
        data: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let Some(kind) = AlgorithmKind::from_name(alg_name) else {
            return Err(Error::UnsupportedAlgorithm(alg_name.into()));
        };
        if let Some(min) = crate::alg::min_key_len_for(alg_name)
            && key.len() < min {
                return Err(Error::WeakKey);
            }
        if let Some(pk) = parsed {
            match (kind, pk) {
                (AlgorithmKind::Rs256, ParsedKey::RsaPublic(pk)) => return rsa_pkcs1v15_verify_parsed::<sha2::Sha256>(pk, data, signature),
                (AlgorithmKind::Rs384, ParsedKey::RsaPublic(pk)) => return rsa_pkcs1v15_verify_parsed::<sha2::Sha384>(pk, data, signature),
                (AlgorithmKind::Rs512, ParsedKey::RsaPublic(pk)) => return rsa_pkcs1v15_verify_parsed::<sha2::Sha512>(pk, data, signature),
                (AlgorithmKind::Ps256, ParsedKey::RsaPublic(pk)) => return rsa_pss_verify_parsed::<sha2::Sha256>(pk, data, signature),
                (AlgorithmKind::Ps384, ParsedKey::RsaPublic(pk)) => return rsa_pss_verify_parsed::<sha2::Sha384>(pk, data, signature),
                (AlgorithmKind::Ps512, ParsedKey::RsaPublic(pk)) => return rsa_pss_verify_parsed::<sha2::Sha512>(pk, data, signature),
                (AlgorithmKind::Es256, ParsedKey::P256Public(pk)) => return ecdsa_p256_verify_parsed(pk, data, signature),
                (AlgorithmKind::Es384, ParsedKey::P384Public(pk)) => return ecdsa_p384_verify_parsed(pk, data, signature),
                (AlgorithmKind::Es256k, ParsedKey::K256Public(pk)) => return ecdsa_k256_verify_parsed(pk, data, signature),
                (AlgorithmKind::EdDsa, ParsedKey::Ed25519Public(arr)) => return ed25519_verify(arr, data, signature),
                _ => {}
            }
        }
        match kind {
            AlgorithmKind::Hs256   => hmac_verify_256(key, data, signature),
            AlgorithmKind::Hs384   => hmac_verify_384(key, data, signature),
            AlgorithmKind::Hs512   => hmac_verify_512(key, data, signature),
            AlgorithmKind::EdDsa   => ed25519_verify(key, data, signature),
            AlgorithmKind::Es256   => ecdsa_p256_verify(key, data, signature),
            AlgorithmKind::Es384   => ecdsa_p384_verify(key, data, signature),
            AlgorithmKind::Es256k  => ecdsa_k256_verify(key, data, signature),
            AlgorithmKind::Rs256   => rsa_pkcs1v15_verify::<sha2::Sha256>(key, data, signature),
            AlgorithmKind::Rs384   => rsa_pkcs1v15_verify::<sha2::Sha384>(key, data, signature),
            AlgorithmKind::Rs512   => rsa_pkcs1v15_verify::<sha2::Sha512>(key, data, signature),
            AlgorithmKind::Ps256   => rsa_pss_verify::<sha2::Sha256>(key, data, signature),
            AlgorithmKind::Ps384   => rsa_pss_verify::<sha2::Sha384>(key, data, signature),
            AlgorithmKind::Ps512   => rsa_pss_verify::<sha2::Sha512>(key, data, signature),
            AlgorithmKind::Blake2b => blake2b_verify(key, data, signature),
        }
    }
}

// ============================================================
//  HMAC — generated via macro for SHA-256/384/512
// ============================================================

macro_rules! impl_hmac {
    ($hash:ty, $sign_fn:ident, $verify_fn:ident) => {
        pub(crate) fn $sign_fn(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            use hmac::Mac;
            let mut mac = hmac::Hmac::<$hash>::new_from_slice(key)
                .map_err(|e| Error::crypto(format!("HMAC key error: {e}")))?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }

        pub(crate) fn $verify_fn(key: &[u8], data: &[u8], tag: &[u8]) -> Result<()> {
            use hmac::Mac;
            let mut mac = hmac::Hmac::<$hash>::new_from_slice(key)
                .map_err(|e| Error::crypto(format!("HMAC key error: {e}")))?;
            mac.update(data);
            mac.verify_slice(tag).map_err(|_| Error::InvalidTag)
        }
    };
}

#[cfg(feature = "rust-crypto")]
impl_hmac!(sha2::Sha256, hmac_sign_256, hmac_verify_256);
#[cfg(feature = "rust-crypto")]
impl_hmac!(sha2::Sha384, hmac_sign_384, hmac_verify_384);
#[cfg(feature = "rust-crypto")]
impl_hmac!(sha2::Sha512, hmac_sign_512, hmac_verify_512);

// ============================================================
//  Ed25519
// ============================================================

#[cfg(feature = "rust-crypto")]
fn ed25519_sign(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    use ed25519_dalek::Signer;
    let arr: [u8; 64] = key
        .try_into()
        .map_err(|_| Error::InvalidKeyFormat("Ed25519 key must be 64 bytes".into()))?;
    let sk = ed25519_dalek::SigningKey::from_keypair_bytes(&arr)
        .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
    Ok(sk.sign(data).to_bytes().to_vec())
}

#[cfg(feature = "rust-crypto")]
fn ed25519_verify(key: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
    use ed25519_dalek::Verifier;
    let arr: [u8; 32] = key
        .try_into()
        .map_err(|_| Error::InvalidKeyFormat("Ed25519 public key must be 32 bytes".into()))?;
    let pk = ed25519_dalek::VerifyingKey::from_bytes(&arr)
        .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
    let sig = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
    pk.verify(data, &sig).map_err(|_| Error::InvalidSignature)
}

#[cfg(feature = "rust-crypto")]
fn ed25519_public_key(secret_key: &[u8]) -> Result<Vec<u8>> {
    let arr: [u8; 64] = secret_key
        .try_into()
        .map_err(|_| Error::InvalidKeyFormat("Ed25519 key must be 64 bytes".into()))?;
    let sk = ed25519_dalek::SigningKey::from_keypair_bytes(&arr)
        .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
    Ok(sk.verifying_key().to_bytes().to_vec())
}

// ============================================================
//  ECDSA — generated via macro for P-256, P-384, secp256k1
// ============================================================

macro_rules! impl_ecdsa {
    ($curve_mod:ident, $hash:ty, $sign_fn:ident, $verify_fn:ident, $pk_fn:ident) => {
        fn $sign_fn(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            use $curve_mod::ecdsa::signature::DigestSigner;
            use $curve_mod::pkcs8::DecodePrivateKey;
            use sha2::Digest;
            let sk = $curve_mod::SecretKey::from_pkcs8_der(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            let signing_key = $curve_mod::ecdsa::SigningKey::from(sk);
            let mut hasher = <$hash>::new();
            hasher.update(data);
            let sig: $curve_mod::ecdsa::Signature = signing_key.sign_digest(hasher);
            // JWT RFC 7518 §3.4 requires P1363 format (r||s), not DER
            Ok(sig.to_bytes().to_vec())
        }

        fn $verify_fn(key: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
            use $curve_mod::ecdsa::signature::DigestVerifier;
            use sha2::Digest;
            let pk = $curve_mod::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            // Accept P1363 format (raw r||s) per JWT RFC 7518 §3.4
            let sig = $curve_mod::ecdsa::Signature::from_slice(signature)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            let mut hasher = <$hash>::new();
            hasher.update(data);
            pk.verify_digest(hasher, &sig).map_err(|_| Error::InvalidSignature)
        }

        fn $pk_fn(secret_key: &[u8]) -> Result<Vec<u8>> {
            use $curve_mod::pkcs8::DecodePrivateKey;
            let sk = $curve_mod::SecretKey::from_pkcs8_der(secret_key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            let signing_key = $curve_mod::ecdsa::SigningKey::from(sk);
            let pk = signing_key.verifying_key();
            Ok(pk.to_encoded_point(true).as_bytes().to_vec())
        }
    };
}

macro_rules! impl_ecdsa_parsed {
    ($curve_mod:ident, $hash:ty, $sign_fn:ident, $verify_fn:ident) => {
        fn $sign_fn(sk: &$curve_mod::SecretKey, data: &[u8]) -> Result<Vec<u8>> {
            use $curve_mod::ecdsa::signature::DigestSigner;
            use sha2::Digest;
            let signing_key = $curve_mod::ecdsa::SigningKey::from(sk.clone());
            let mut hasher = <$hash>::new();
            hasher.update(data);
            let sig: $curve_mod::ecdsa::Signature = signing_key.sign_digest(hasher);
            Ok(sig.to_bytes().to_vec())
        }

        fn $verify_fn(pk: &$curve_mod::ecdsa::VerifyingKey, data: &[u8], signature: &[u8]) -> Result<()> {
            use $curve_mod::ecdsa::signature::DigestVerifier;
            use sha2::Digest;
            let sig = $curve_mod::ecdsa::Signature::from_slice(signature)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            let mut hasher = <$hash>::new();
            hasher.update(data);
            pk.verify_digest(hasher, &sig).map_err(|_| Error::InvalidSignature)
        }
    };
}

#[cfg(feature = "rust-crypto")]
impl_ecdsa_parsed!(p256, sha2::Sha256, ecdsa_p256_sign_parsed, ecdsa_p256_verify_parsed);
#[cfg(feature = "rust-crypto")]
impl_ecdsa_parsed!(p384, sha2::Sha384, ecdsa_p384_sign_parsed, ecdsa_p384_verify_parsed);
#[cfg(feature = "rust-crypto")]
impl_ecdsa_parsed!(k256, sha2::Sha256, ecdsa_k256_sign_parsed, ecdsa_k256_verify_parsed);

#[cfg(feature = "rust-crypto")]
impl_ecdsa!(p256, sha2::Sha256, ecdsa_p256_sign, ecdsa_p256_verify, ecdsa_p256_public_key);
#[cfg(feature = "rust-crypto")]
impl_ecdsa!(p384, sha2::Sha384, ecdsa_p384_sign, ecdsa_p384_verify, ecdsa_p384_public_key);
#[cfg(feature = "rust-crypto")]
impl_ecdsa!(k256, sha2::Sha256, ecdsa_k256_sign, ecdsa_k256_verify, ecdsa_k256_public_key);

// ============================================================
//  RSA (PKCS1v15 + PSS)
// ============================================================

/// Reject RSA keys smaller than 2048 bits.
fn rsa_check_key_size(modulus_bits: usize) -> Result<()> {
    if modulus_bits < 2048 {
        return Err(Error::WeakKey);
    }
    Ok(())
}

/// RSA sign with pre-parsed key (avoids DER re-parsing on hot path).
macro_rules! impl_rsa_sign_parsed {
    ($signing_key:ty, $fn_name:ident) => {
        fn $fn_name<D>(sk: &rsa::RsaPrivateKey, data: &[u8]) -> Result<Vec<u8>>
        where
            D: sha2::digest::Digest + sha2::digest::FixedOutputReset + rsa::pkcs8::AssociatedOid,
        {
            use rand_core::OsRng;
            use rsa::signature::RandomizedSigner;
            use rsa::signature::SignatureEncoding;
            use rsa::traits::PublicKeyParts;
            rsa_check_key_size(sk.size() * 8)?;
            let signing_key = <$signing_key>::new(sk.clone());
            let sig = signing_key.sign_with_rng(&mut OsRng, data);
            Ok(sig.to_vec())
        }
    };
}

#[cfg(feature = "rust-crypto")]
impl_rsa_sign_parsed!(rsa::pkcs1v15::SigningKey<D>, rsa_pkcs1v15_sign_parsed);
#[cfg(feature = "rust-crypto")]
impl_rsa_sign_parsed!(rsa::pss::SigningKey<D>, rsa_pss_sign_parsed);

/// RSA verify with pre-parsed key.
macro_rules! impl_rsa_verify_parsed {
    ($verifying_key:ty, $sig_ty:ty, $fn_name:ident) => {
        fn $fn_name<D>(pk: &rsa::RsaPublicKey, data: &[u8], sig_bytes: &[u8]) -> Result<()>
        where
            D: sha2::digest::Digest + sha2::digest::FixedOutputReset + rsa::pkcs8::AssociatedOid,
        {
            use rsa::signature::Verifier;
            let verifying_key = <$verifying_key>::new(pk.clone());
            let sig = <$sig_ty>::try_from(sig_bytes)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            verifying_key.verify(data, &sig).map_err(|_| Error::InvalidSignature)
        }
    };
}

#[cfg(feature = "rust-crypto")]
impl_rsa_verify_parsed!(rsa::pkcs1v15::VerifyingKey<D>, rsa::pkcs1v15::Signature, rsa_pkcs1v15_verify_parsed);
#[cfg(feature = "rust-crypto")]
impl_rsa_verify_parsed!(rsa::pss::VerifyingKey<D>, rsa::pss::Signature, rsa_pss_verify_parsed);

macro_rules! impl_rsa_sign {
    ($signing_key:ty, $sign_fn:ident) => {
        fn $sign_fn<D>(key: &[u8], data: &[u8]) -> Result<Vec<u8>>
        where
            D: sha2::digest::Digest + sha2::digest::FixedOutputReset + rsa::pkcs8::AssociatedOid,
        {
            use rand_core::OsRng;
            use rsa::RsaPrivateKey;
            use rsa::pkcs8::DecodePrivateKey;
            use rsa::signature::RandomizedSigner;
            use rsa::signature::SignatureEncoding;
            use rsa::traits::PublicKeyParts;

            let private_key = RsaPrivateKey::from_pkcs8_der(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            rsa_check_key_size(private_key.size() * 8)?;
            let signing_key = <$signing_key>::new(private_key);
            let sig = signing_key.sign_with_rng(&mut OsRng, data);
            Ok(sig.to_vec())
        }
    };
}

macro_rules! impl_rsa_verify {
    ($verifying_key:ty, $sig_ty:ty, $verify_fn:ident) => {
        fn $verify_fn<D>(key: &[u8], data: &[u8], sig_bytes: &[u8]) -> Result<()>
        where
            D: sha2::digest::Digest + sha2::digest::FixedOutputReset + rsa::pkcs8::AssociatedOid,
        {
            use rsa::RsaPublicKey;
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::Verifier;

            let public_key = RsaPublicKey::from_public_key_der(key)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            let verifying_key = <$verifying_key>::new(public_key);
            let sig = <$sig_ty>::try_from(sig_bytes)
                .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            verifying_key.verify(data, &sig).map_err(|_| Error::InvalidSignature)
        }
    };
}

#[cfg(feature = "rust-crypto")]
#[cfg(feature = "rust-crypto")]
impl_rsa_sign!(rsa::pkcs1v15::SigningKey<D>, rsa_pkcs1v15_sign);
#[cfg(feature = "rust-crypto")]
impl_rsa_sign!(rsa::pss::SigningKey<D>, rsa_pss_sign);
#[cfg(feature = "rust-crypto")]
impl_rsa_verify!(rsa::pkcs1v15::VerifyingKey<D>, rsa::pkcs1v15::Signature, rsa_pkcs1v15_verify);
#[cfg(feature = "rust-crypto")]
impl_rsa_verify!(rsa::pss::VerifyingKey<D>, rsa::pss::Signature, rsa_pss_verify);

#[cfg(feature = "rust-crypto")]
fn rsa_public_key(secret_key: &[u8]) -> Result<Vec<u8>> {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};

    let private_key = RsaPrivateKey::from_pkcs8_der(secret_key)
        .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
    let pk = private_key.to_public_key();
    let der = pk.to_public_key_der()
        .map_err(|e| Error::crypto(e.to_string()))?;
    Ok(der.as_ref().to_vec())
}

// ============================================================
//  BLAKE2B (keyed MAC)
// ============================================================

#[cfg(feature = "rust-crypto")]
pub(crate) fn blake2b_sign(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    use blake2b_simd;
    if key.len() > 64 {
        return Err(Error::InvalidKeyFormat("BLAKE2B key exceeds 64 bytes".into()));
    }
    let hash = blake2b_simd::Params::new()
        .key(key)
        .hash(data);
    Ok(hash.as_bytes().to_vec())
}

#[cfg(feature = "rust-crypto")]
pub(crate) fn blake2b_verify(key: &[u8], data: &[u8], tag: &[u8]) -> Result<()> {
    use subtle::ConstantTimeEq;
    if key.len() > 64 {
        return Err(Error::InvalidKeyFormat("BLAKE2B key exceeds 64 bytes".into()));
    }
    let hash = blake2b_simd::Params::new()
        .key(key)
        .hash(data);
    if bool::from(hash.as_bytes().ct_eq(tag)) {
        Ok(())
    } else {
        Err(Error::InvalidTag)
    }
}

// ============================================================
//  Noop backend (fallback when no feature is enabled)
// ============================================================

#[allow(dead_code)]
struct NoopBackend;

impl CryptoBackend for NoopBackend {
    fn name(&self) -> &'static str {
        "noop"
    }
    fn sign(&self, _: &str, _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
        Err(Error::BackendNotInitialized)
    }
    fn verify(&self, _: &str, _: &[u8], _: &[u8], _: &[u8]) -> Result<()> {
        Err(Error::BackendNotInitialized)
    }
    fn public_key(&self, _: &str, _: &[u8]) -> Result<Vec<u8>> {
        Err(Error::BackendNotInitialized)
    }
}

// ============================================================
//  AWS-LC backend (FIPS-grade)
// ============================================================

/// Crypto backend backed by AWS-LC (aws-lc-rs).
///
/// Enabled with the `aws-lc` feature flag. When enabled, this backend
/// is preferred over the default `RustCrypto` backend during auto-init.
#[cfg(feature = "aws-lc")]
pub struct AwsLc;

#[cfg(feature = "aws-lc")]
impl CryptoBackend for AwsLc {
    fn name(&self) -> &'static str { "AWS-LC" }

    fn sign(&self, alg_name: &str, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        self.sign_with(alg_name, key, None, data)
    }

    fn verify(&self, alg_name: &str, key: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
        self.verify_with(alg_name, key, None, data, signature)
    }

    fn public_key(&self, alg_name: &str, secret_key: &[u8]) -> Result<Vec<u8>> {
        use aws_lc_rs::signature::{self, KeyPair};
        match alg_name {
            "EdDSA" | "Ed25519" => {
                let kp = ed25519_prepare_key(secret_key)?;
                Ok(kp.public_key().as_ref().to_vec())
            }
            "ES256" => {
                let kp = signature::EcdsaKeyPair::from_private_key_der(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING, secret_key,
                ).map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                Ok(kp.public_key().as_ref().to_vec())
            }
            "ES384" => {
                let kp = signature::EcdsaKeyPair::from_private_key_der(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING, secret_key,
                ).map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                Ok(kp.public_key().as_ref().to_vec())
            }
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
                // RsaKeyPair does not implement KeyPair trait.
                // Parse PKCS#8 → extract PKCS#1 → derive n/e → encode as SPKI.
                rsa_pubkey_from_pkcs8(secret_key)
            }
            _ => {
                #[cfg(feature = "rust-crypto")]
                { RustCrypto.public_key(alg_name, secret_key) }
                #[cfg(not(feature = "rust-crypto"))]
                { Err(Error::UnsupportedAlgorithm(alg_name.into())) }
            }
        }
    }

    fn sign_with(
        &self,
        alg_name: &str,
        key: &[u8],
        _parsed: Option<&ParsedKey>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        use aws_lc_rs::hmac;
        use aws_lc_rs::signature::{self, EcdsaKeyPair};
        use aws_lc_rs::rand::SystemRandom;
        let rng = SystemRandom::new();
        match alg_name {
            "HS256" => {
                let k = hmac::Key::new(hmac::HMAC_SHA256, key);
                Ok(hmac::sign(&k, data).as_ref().to_vec())
            }
            "HS384" => {
                let k = hmac::Key::new(hmac::HMAC_SHA384, key);
                Ok(hmac::sign(&k, data).as_ref().to_vec())
            }
            "HS512" => {
                let k = hmac::Key::new(hmac::HMAC_SHA512, key);
                Ok(hmac::sign(&k, data).as_ref().to_vec())
            }
            "EdDSA" | "Ed25519" => {
                let ed_key = ed25519_prepare_key(key)?;
                Ok(ed_key.sign(data).as_ref().to_vec())
            }
            "ES256" => {
                let kp = EcdsaKeyPair::from_private_key_der(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING, key,
                ).map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let sig = kp.sign(&rng, data)
                    .map_err(|e| Error::crypto(e.to_string()))?;
                let der_bytes = sig.as_ref();
                Ok(der_to_p1363_256(der_bytes)
                    .unwrap_or_else(|| der_bytes.to_vec()))
            }
            "ES384" => {
                let kp = EcdsaKeyPair::from_private_key_der(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING, key,
                ).map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let sig = kp.sign(&rng, data)
                    .map_err(|e| Error::crypto(e.to_string()))?;
                let der_bytes = sig.as_ref();
                Ok(der_to_p1363_384(der_bytes)
                    .unwrap_or_else(|| der_bytes.to_vec()))
            }
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
                use aws_lc_rs::signature::RsaKeyPair;
                // RsaKeyPair::from_der expects PKCS#1 RSAPrivateKey (not PKCS#8).
                let pkcs1 = pkcs8_extract_private_key(key)?;
                let kp = RsaKeyPair::from_der(pkcs1)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let mut sig = vec![0u8; kp.public_modulus_len()];
                let padding = match alg_name {
                    "RS256" => &signature::RSA_PKCS1_SHA256,
                    "RS384" => &signature::RSA_PKCS1_SHA384,
                    "RS512" => &signature::RSA_PKCS1_SHA512,
                    "PS256" => &signature::RSA_PSS_SHA256,
                    "PS384" => &signature::RSA_PSS_SHA384,
                    "PS512" => &signature::RSA_PSS_SHA512,
                    _ => unreachable!(),
                };
                kp.sign(padding, &rng, data, &mut sig)
                    .map_err(|e| Error::crypto(e.to_string()))?;
                Ok(sig)
            }
            _ => {
                #[cfg(feature = "rust-crypto")]
                { RustCrypto.sign_with(alg_name, key, _parsed, data) }
                #[cfg(not(feature = "rust-crypto"))]
                { Err(Error::UnsupportedAlgorithm(alg_name.into())) }
            }
        }
    }

    fn verify_with(
        &self,
        alg_name: &str,
        key: &[u8],
        _parsed: Option<&ParsedKey>,
        data: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        use aws_lc_rs::{hmac, signature};
        match alg_name {
            "HS256" => {
                let k = hmac::Key::new(hmac::HMAC_SHA256, key);
                hmac::verify(&k, data, signature)
                    .map_err(|_| Error::InvalidTag)
            }
            "HS384" => {
                let k = hmac::Key::new(hmac::HMAC_SHA384, key);
                hmac::verify(&k, data, signature)
                    .map_err(|_| Error::InvalidTag)
            }
            "HS512" => {
                let k = hmac::Key::new(hmac::HMAC_SHA512, key);
                hmac::verify(&k, data, signature)
                    .map_err(|_| Error::InvalidTag)
            }
            "EdDSA" | "Ed25519" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::ED25519, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            "ES256" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::ECDSA_P256_SHA256_FIXED, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            "ES384" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::ECDSA_P384_SHA384_FIXED, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            "RS256" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::RSA_PKCS1_2048_8192_SHA256, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            "RS384" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::RSA_PKCS1_2048_8192_SHA384, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            "RS512" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::RSA_PKCS1_2048_8192_SHA512, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            "PS256" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::RSA_PSS_2048_8192_SHA256, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            "PS384" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::RSA_PSS_2048_8192_SHA384, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            "PS512" => {
                let public_key = signature::UnparsedPublicKey::new(
                    &signature::RSA_PSS_2048_8192_SHA512, key,
                );
                public_key.verify(data, signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            _ => {
                #[cfg(feature = "rust-crypto")]
                { RustCrypto.verify_with(alg_name, key, _parsed, data, signature) }
                #[cfg(not(feature = "rust-crypto"))]
                { Err(Error::UnsupportedAlgorithm(alg_name.into())) }
            }
        }
    }
}

// ============================================================
//  AWS-LC Ed25519 key preparation (handles 64-byte keypair and PKCS#8)
// ============================================================

/// Prepare an Ed25519 key for AWS-LC signing.
///
/// Supports both PKCS#8 DER (ed25519-dalek/openssl) and raw 64-byte
/// keypair format (from `SecretKey::<Ed25519>::generate()`).
#[cfg(feature = "aws-lc")]
fn ed25519_prepare_key(key: &[u8]) -> Result<aws_lc_rs::signature::Ed25519KeyPair> {
    use aws_lc_rs::signature::Ed25519KeyPair;

    // Try PKCS#8 first (the standard format)
    if let Ok(kp) = Ed25519KeyPair::from_pkcs8(key) {
        return Ok(kp);
    }

    // Fallback: treat as 64-byte keypair (ed25519-dalek seed||public).
    // Wrap seed in a minimal PKCS#8 v1 blob that AWS-LC accepts.
    if key.len() == 64 {
        let seed = &key[..32];
        // Ed25519 PKCS#8 per RFC 8410: version v2(1), privateKey is an
        // OCTET STRING wrapping an inner OCTET STRING of the 32-byte seed.
        // Total = SEQUENCE(47) { INTEGER(3) + SEQUENCE(7) + OCTET STRING(36) }
        //         2 + 47 = 49 bytes total
        let mut der = Vec::with_capacity(49);
        der.push(0x30);           // SEQUENCE
        der.push(46);             // length 46
        der.push(0x02);           // INTEGER
        der.push(0x01);           // length 1
        der.push(0x01);           // value 1 (v2, per RFC 8410)
        der.push(0x30);           // SEQUENCE (AlgorithmIdentifier)
        der.push(0x05);           // length 5
        der.push(0x06);           // OID
        der.push(0x03);           // length 3
        der.extend_from_slice(b"\x2b\x65\x70"); // 1.3.101.112 (Ed25519)
        der.push(0x04);           // OCTET STRING (outer — wraps seed)
        der.push(0x22);           // length 34
        der.push(0x04);           // OCTET STRING (inner — the seed)
        der.push(0x20);           // length 32
        der.extend_from_slice(seed);

        return Ed25519KeyPair::from_pkcs8(&der)
            .map_err(|e| Error::InvalidKeyFormat(e.to_string()));
    }

    Err(Error::InvalidKeyFormat(
        "Ed25519 key must be PKCS#8 DER or 64-byte keypair".into(),
    ))
}

// ============================================================
//  AWS-LC PKCS#8 → PKCS#1 extractor for RSA
// ============================================================

/// Parse PKCS#8 private key and return the inner private key OCTET STRING
/// (which, for RSA, IS the PKCS#1 RSAPrivateKey DER that `RsaKeyPair::from_der` expects).
#[cfg(feature = "aws-lc")]
fn pkcs8_extract_private_key(pkcs8: &[u8]) -> Result<&[u8]> {
    let (inner, _) = der_read_tlv(pkcs8)?;          // outer SEQUENCE
    let (_, rest) = der_read_tlv(inner)?;            // version INTEGER
    let (_, rest) = der_read_tlv(rest)?;              // AlgorithmIdentifier SEQUENCE
    let (private_key, _) = der_read_tlv(rest)?;      // privateKey OCTET STRING
    Ok(private_key)
}

/// Derive an RSA public key SPKI DER from a PKCS#8 private key.
///
/// Works by extracting n and e from the inner PKCS#1 RSAPrivateKey
/// and encoding them as SPKI SubjectPublicKeyInfo.
#[cfg(feature = "aws-lc")]
fn rsa_pubkey_from_pkcs8(pkcs8: &[u8]) -> Result<Vec<u8>> {
    let pkcs1 = pkcs8_extract_private_key(pkcs8)?;

    // PKCS#1 RSAPrivateKey ::= SEQUENCE {
    //   version INTEGER,           -- 0
    //   modulus INTEGER,           -- n
    //   publicExponent INTEGER,    -- e
    //   ...
    // }
    let (inner, _) = der_read_tlv(pkcs1)?;
    let (_, rest) = der_read_tlv(inner)?;   // version
    let (n_val, rest) = der_read_tlv(rest)?; // modulus
    let (e_val, _) = der_read_tlv(rest)?;    // publicExponent

    // Encode as SPKI: SubjectPublicKeyInfo ::= SEQUENCE {
    //   algorithm AlgorithmIdentifier,   -- rsaEncryption OID + NULL params
    //   subjectPublicKey BIT STRING      -- RSAPublicKey SEQUENCE { n, e }
    // }
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    // Encode RSAPublicKey SEQUENCE { n INTEGER, e INTEGER }
    let rsa_pub_der = der_encode_sequence(&[
        &der_encode_integer(n_val),
        &der_encode_integer(e_val),
    ]);

    // Wrap in SPKI: SEQUENCE { AlgorithmIdentifier, BIT STRING }
    let bit_string = der_encode_bit_string(&rsa_pub_der);
    let alg_id = der_encode_algorithm_identifier_rsa();
    let spki = der_encode_sequence(&[&alg_id, &bit_string]);
    Ok(spki)
}

// ============================================================
//  Minimal DER helpers (AWS-LC only)
// ============================================================

/// Read a DER TLV, returning (value, remaining_input).
#[cfg(feature = "aws-lc")]
fn der_read_tlv(input: &[u8]) -> Result<(&[u8], &[u8])> {
    if input.len() < 2 {
        return Err(Error::InvalidKeyFormat("truncated DER".into()));
    }
    let (len, consumed) = der_read_len(input, 1)?;
    let total = 1 + consumed + len;
    if input.len() < total {
        return Err(Error::InvalidKeyFormat("truncated DER value".into()));
    }
    Ok((&input[1 + consumed..total], &input[total..]))
}

/// Read DER length at `pos`. Returns (length, bytes_consumed_for_length).
#[cfg(feature = "aws-lc")]
fn der_read_len(input: &[u8], pos: usize) -> Result<(usize, usize)> {
    if pos >= input.len() {
        return Err(Error::InvalidKeyFormat("truncated DER length".into()));
    }
    let b = input[pos];
    if b < 0x80 {
        Ok((b as usize, 1))
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || pos + 1 + n > input.len() {
            return Err(Error::InvalidKeyFormat("invalid DER long length".into()));
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | input[pos + 1 + i] as usize;
        }
        Ok((len, 1 + n))
    }
}

/// Encode an INTEGER from raw big-endian value bytes (strips leading zero if present).
#[cfg(feature = "aws-lc")]
fn der_encode_integer(val: &[u8]) -> Vec<u8> {
    // Strip leading zeros (but keep at least one byte)
    let stripped = if val.len() > 1 && val[0] == 0 {
        &val[1..]
    } else {
        val
    };
    // If high bit is set, prepend a 0x00 to indicate positive
    let needs_zero_pad = !stripped.is_empty() && stripped[0] >= 0x80;
    let content_len = stripped.len() + if needs_zero_pad { 1 } else { 0 };
    let mut out = Vec::with_capacity(2 + content_len);
    out.push(0x02); // INTEGER tag
    if content_len < 0x80 {
        out.push(content_len as u8);
    } else {
        // This won't happen for RSA n/e values but handle generically
        let len_bytes = content_len.to_be_bytes();
        let lead = len_bytes.iter().position(|b| *b != 0).unwrap_or(len_bytes.len());
        out.push(0x80 | (len_bytes.len() - lead) as u8);
        out.extend_from_slice(&len_bytes[lead..]);
    }
    if needs_zero_pad {
        out.push(0x00);
    }
    out.extend_from_slice(stripped);
    out
}

/// Encode a BIT STRING from raw content bytes.
#[cfg(feature = "aws-lc")]
fn der_encode_bit_string(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + content.len());
    out.push(0x03); // BIT STRING tag
    let total_len = 1 + content.len(); // 1 for unused bits byte
    if total_len < 0x80 {
        out.push(total_len as u8);
    } else {
        let len_bytes = total_len.to_be_bytes();
        let lead = len_bytes.iter().position(|b| *b != 0).unwrap_or(len_bytes.len());
        out.push(0x80 | (len_bytes.len() - lead) as u8);
        out.extend_from_slice(&len_bytes[lead..]);
    }
    out.push(0x00); // 0 unused bits
    out.extend_from_slice(content);
    out
}

/// Encode SEQUENCE from DER-encoded children.
#[cfg(feature = "aws-lc")]
fn der_encode_sequence(children: &[&[u8]]) -> Vec<u8> {
    let total_len: usize = children.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(4 + total_len);
    out.push(0x30); // SEQUENCE tag
    if total_len < 0x80 {
        out.push(total_len as u8);
    } else {
        let len_bytes = total_len.to_be_bytes();
        let lead = len_bytes.iter().position(|b| *b != 0).unwrap_or(len_bytes.len());
        out.push(0x80 | (len_bytes.len() - lead) as u8);
        out.extend_from_slice(&len_bytes[lead..]);
    }
    for c in children {
        out.extend_from_slice(c);
    }
    out
}

/// Encode the RSA AlgorithmIdentifier (rsaEncryption OID + NULL params).
#[cfg(feature = "aws-lc")]
fn der_encode_algorithm_identifier_rsa() -> Vec<u8> {
    // SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
    vec![
        0x30, 0x0d,           // SEQUENCE of 13
        0x06, 0x09,           // OID of 9
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, // rsaEncryption
        0x05, 0x00,           // NULL
    ]
}


// ============================================================
//  AWS-LC DER→P1363 helpers (JWT format conversion)
// ============================================================

/// Convert a DER-encoded ECDSA P-256 signature to P1363 (r||s) format.
/// Returns `None` if parsing fails.
#[cfg(feature = "aws-lc")]
fn der_to_p1363_256(der: &[u8]) -> Option<Vec<u8>> {
    if der.len() < 8 || der[0] != 0x30 { return None; }
    let mut off = 2;
    if off >= der.len() { return None; }
    if der[off] != 0x02 { return None; }
    off += 1;
    let r_len = der[off] as usize;
    off += 1;
    if off + r_len > der.len() { return None; }
    let r = &der[off..off + r_len];
    off += r_len;
    if off >= der.len() { return None; }
    if der[off] != 0x02 { return None; }
    off += 1;
    let s_len = der[off] as usize;
    off += 1;
    if off + s_len > der.len() { return None; }
    let s = &der[off..off + s_len];
    let mut out = vec![0u8; 64];
    let r_start = if r.len() < 32 { 32 - r.len() } else { 0 };
    let r_src = if r.len() > 32 { &r[r.len() - 32..] } else { r };
    out[r_start..32].copy_from_slice(r_src);
    let s_start = 32 + if s.len() < 32 { 32 - s.len() } else { 0 };
    let s_src = if s.len() > 32 { &s[s.len() - 32..] } else { s };
    out[s_start..].copy_from_slice(s_src);
    Some(out)
}

/// Convert a DER-encoded ECDSA P-384 signature to P1363 (r||s) format.
#[cfg(feature = "aws-lc")]
fn der_to_p1363_384(der: &[u8]) -> Option<Vec<u8>> {
    if der.len() < 8 || der[0] != 0x30 { return None; }
    let mut off = 2;
    if off >= der.len() { return None; }
    if der[off] != 0x02 { return None; }
    off += 1;
    let r_len = der[off] as usize;
    off += 1;
    if off + r_len > der.len() { return None; }
    let r = &der[off..off + r_len];
    off += r_len;
    if off >= der.len() { return None; }
    if der[off] != 0x02 { return None; }
    off += 1;
    let s_len = der[off] as usize;
    off += 1;
    if off + s_len > der.len() { return None; }
    let s = &der[off..off + s_len];
    let mut out = vec![0u8; 96];
    let r_start = if r.len() < 48 { 48 - r.len() } else { 0 };
    let r_src = if r.len() > 48 { &r[r.len() - 48..] } else { r };
    out[r_start..48].copy_from_slice(r_src);
    let s_start = 48 + if s.len() < 48 { 48 - s.len() } else { 0 };
    let s_src = if s.len() > 48 { &s[s.len() - 48..] } else { s };
    out[s_start..].copy_from_slice(s_src);
    Some(out)
}
