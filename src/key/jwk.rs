use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

// ============================================================
//  ECDSA verifying-key abstraction (avoids repetitive generics)
// ============================================================

pub(crate) trait EcdsaVk {
    fn from_sec1(bytes: &[u8]) -> Result<Self> where Self: Sized;
    fn to_uncompressed(&self) -> Vec<u8>;
    fn to_compressed(&self) -> Vec<u8>;
}

macro_rules! impl_evk {
    ($vk:ty) => {
        impl EcdsaVk for $vk {
            fn from_sec1(bytes: &[u8]) -> Result<Self> {
                <$vk>::from_sec1_bytes(bytes)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))
            }
            fn to_uncompressed(&self) -> Vec<u8> {
                self.to_encoded_point(false).as_bytes().to_vec()
            }
            fn to_compressed(&self) -> Vec<u8> {
                self.to_encoded_point(true).as_bytes().to_vec()
            }
        }
    };
}

#[cfg(feature = "rust-crypto")]
impl_evk!(p256::ecdsa::VerifyingKey);
#[cfg(feature = "rust-crypto")]
impl_evk!(p384::ecdsa::VerifyingKey);
#[cfg(feature = "rust-crypto")]
impl_evk!(k256::ecdsa::VerifyingKey);

// ============================================================
//  SPKI conversion
// ============================================================

pub(crate) fn public_key_to_spki_der(alg: &str, key: &[u8]) -> Result<Vec<u8>> {
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            Ok(key.to_vec())
        }
        "ES256" => {
            #[cfg(feature = "rust-crypto")] {
                use p256::pkcs8::EncodePublicKey;
                let pk = p256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let der = pk.to_public_key_der()
                    .map_err(|e| Error::crypto(e.to_string()))?;
                Ok(der.as_ref().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES384" => {
            #[cfg(feature = "rust-crypto")] {
                use p384::pkcs8::EncodePublicKey;
                let pk = p384::ecdsa::VerifyingKey::from_sec1_bytes(key)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let der = pk.to_public_key_der()
                    .map_err(|e| Error::crypto(e.to_string()))?;
                Ok(der.as_ref().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES256K" => {
            #[cfg(feature = "rust-crypto")] {
                use k256::pkcs8::EncodePublicKey;
                let pk = k256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let der = pk.to_public_key_der()
                    .map_err(|e| Error::crypto(e.to_string()))?;
                Ok(der.as_ref().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "EdDSA" => {
            #[cfg(feature = "rust-crypto")] {
                use ed25519_dalek::pkcs8::EncodePublicKey;
                let arr: [u8; 32] = key.try_into()
                    .map_err(|_| Error::InvalidKeyFormat("Ed25519 key must be 32 bytes".into()))?;
                let pk = ed25519_dalek::VerifyingKey::from_bytes(&arr)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let der = pk.to_public_key_der()
                    .map_err(|e| Error::crypto(e.to_string()))?;
                Ok(der.as_ref().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        _ => Err(Error::UnsupportedAlgorithm(alg.into())),
    }
}

pub(crate) fn public_key_from_spki_der(alg: &str, spki: &[u8]) -> Result<Vec<u8>> {
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            #[cfg(feature = "rust-crypto")] {
                use rsa::pkcs8::DecodePublicKey;
                rsa::RsaPublicKey::from_public_key_der(spki)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
            }
            Ok(spki.to_vec())
        }
        "ES256" => {
            #[cfg(feature = "rust-crypto")] {
                use p256::pkcs8::DecodePublicKey;
                let pk = p256::ecdsa::VerifyingKey::from_public_key_der(spki)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                Ok(pk.to_encoded_point(true).as_bytes().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES384" => {
            #[cfg(feature = "rust-crypto")] {
                use p384::pkcs8::DecodePublicKey;
                let pk = p384::ecdsa::VerifyingKey::from_public_key_der(spki)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                Ok(pk.to_encoded_point(true).as_bytes().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES256K" => {
            #[cfg(feature = "rust-crypto")] {
                use k256::pkcs8::DecodePublicKey;
                let pk = k256::ecdsa::VerifyingKey::from_public_key_der(spki)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                Ok(pk.to_encoded_point(true).as_bytes().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "EdDSA" => {
            #[cfg(feature = "rust-crypto")] {
                use ed25519_dalek::pkcs8::DecodePublicKey;
                let pk = ed25519_dalek::VerifyingKey::from_public_key_der(spki)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                Ok(pk.to_bytes().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        _ => Err(Error::UnsupportedAlgorithm(alg.into())),
    }
}

// ============================================================
//  Public key → JWK
// ============================================================

pub(crate) fn public_key_to_jwk(alg: &str, key: &[u8], kid: Option<&str>) -> Result<serde_json::Value> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            #[cfg(feature = "rust-crypto")] {
                use rsa::pkcs8::DecodePublicKey;
                use rsa::traits::PublicKeyParts;
                let pk = rsa::RsaPublicKey::from_public_key_der(key)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let n = engine.encode(pk.n().to_bytes_be());
                let e = engine.encode(pk.e().to_bytes_be());
                let mut map = serde_json::Map::new();
                map.insert("kty".into(), "RSA".into());
                map.insert("n".into(), n.into());
                map.insert("e".into(), e.into());
                map.insert("alg".into(), alg.into());
                if let Some(k) = kid { map.insert("kid".into(), k.into()); }
                Ok(serde_json::Value::Object(map))
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        #[cfg(feature = "rust-crypto")]
        "ES256" => ec_pub_jwk::<p256::ecdsa::VerifyingKey>(key, "P-256", alg, kid),
        #[cfg(feature = "rust-crypto")]
        "ES384" => ec_pub_jwk::<p384::ecdsa::VerifyingKey>(key, "P-384", alg, kid),
        #[cfg(feature = "rust-crypto")]
        "ES256K" => ec_pub_jwk::<k256::ecdsa::VerifyingKey>(key, "secp256k1", alg, kid),
        "EdDSA" => {
            let mut map = serde_json::Map::new();
            map.insert("kty".into(), "OKP".into());
            map.insert("crv".into(), "Ed25519".into());
            map.insert("x".into(), engine.encode(key).into());
            map.insert("alg".into(), alg.into());
            if let Some(k) = kid { map.insert("kid".into(), k.into()); }
            Ok(serde_json::Value::Object(map))
        }
        _ => Err(Error::UnsupportedAlgorithm(alg.into())),
    }
}

fn ec_pub_jwk<V: EcdsaVk>(key: &[u8], crv_name: &str, alg: &str, kid: Option<&str>) -> Result<serde_json::Value> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let pk = V::from_sec1(key)?;
    let pt = pk.to_uncompressed();
    if pt.is_empty() || pt[0] != 0x04 {
        return Err(Error::InvalidKeyFormat("invalid SEC1 point".into()));
    }
    let coord_len = (pt.len() - 1) / 2;
    let x = &pt[1..1 + coord_len];
    let y = &pt[1 + coord_len..];
    let mut map = serde_json::Map::new();
    map.insert("kty".into(), "EC".into());
    map.insert("crv".into(), crv_name.into());
    map.insert("x".into(), engine.encode(x).into());
    map.insert("y".into(), engine.encode(y).into());
    map.insert("alg".into(), alg.into());
    if let Some(k) = kid { map.insert("kid".into(), k.into()); }
    Ok(serde_json::Value::Object(map))
}

// ============================================================
//  Public key ← JWK
// ============================================================

pub(crate) fn public_key_from_jwk(alg: &str, jwk: &serde_json::Value) -> Result<(Vec<u8>, Option<String>)> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let kid = jwk.get("kid").and_then(|v| v.as_str()).map(String::from);

    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            #[cfg(feature = "rust-crypto")] {
                let n_b64 = jwk.get("n").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing n".into()))?;
                let e_b64 = jwk.get("e").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing e".into()))?;
                let n = engine.decode(n_b64).map_err(|e| Error::InvalidKeyFormat(format!("n decode: {e}")))?;
                let e = engine.decode(e_b64).map_err(|e| Error::InvalidKeyFormat(format!("e decode: {e}")))?;
                use rsa::pkcs8::EncodePublicKey;
                let pk = rsa::RsaPublicKey::new(
                    rsa::BigUint::from_bytes_be(&n),
                    rsa::BigUint::from_bytes_be(&e),
                ).map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let der = pk.to_public_key_der()
                    .map_err(|e| Error::crypto(e.to_string()))?;
                Ok((der.as_ref().to_vec(), kid))
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        #[cfg(feature = "rust-crypto")]
        "ES256" => ec_pub_from_jwk::<p256::ecdsa::VerifyingKey>(jwk, kid),
        #[cfg(feature = "rust-crypto")]
        "ES384" => ec_pub_from_jwk::<p384::ecdsa::VerifyingKey>(jwk, kid),
        #[cfg(feature = "rust-crypto")]
        "ES256K" => ec_pub_from_jwk::<k256::ecdsa::VerifyingKey>(jwk, kid),
        "EdDSA" => {
            #[cfg(feature = "rust-crypto")] {
                let x_b64 = jwk.get("x").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing x".into()))?;
                let x = engine.decode(x_b64).map_err(|e| Error::InvalidKeyFormat(format!("x decode: {e}")))?;
                let arr: [u8; 32] = x.as_slice().try_into()
                    .map_err(|_| Error::InvalidKeyFormat("Ed25519 x must be 32 bytes".into()))?;
                let _ = ed25519_dalek::VerifyingKey::from_bytes(&arr)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                Ok((x, kid))
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        _ => Err(Error::UnsupportedAlgorithm(alg.into())),
    }
}

fn ec_pub_from_jwk<V: EcdsaVk>(jwk: &serde_json::Value, kid: Option<String>) -> Result<(Vec<u8>, Option<String>)> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let x_b64 = jwk.get("x").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing x".into()))?;
    let y_b64 = jwk.get("y").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing y".into()))?;
    let x = engine.decode(x_b64).map_err(|e| Error::InvalidKeyFormat(format!("x decode: {e}")))?;
    let y = engine.decode(y_b64).map_err(|e| Error::InvalidKeyFormat(format!("y decode: {e}")))?;
    let mut sec1 = vec![0x04u8];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    let pk = V::from_sec1(&sec1)?;
    let compressed = pk.to_compressed();
    Ok((compressed, kid))
}

// ============================================================
//  Secret key → JWK
// ============================================================

pub(crate) fn secret_key_to_jwk(alg: &str, key: &[u8], kid: Option<&str>) -> Result<serde_json::Value> {
    #[cfg(feature = "rust-crypto")]
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            #[cfg(feature = "rust-crypto")] {
                use rsa::pkcs8::DecodePrivateKey;
                use rsa::traits::{PrivateKeyParts, PublicKeyParts};
                let sk = rsa::RsaPrivateKey::from_pkcs8_der(key)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let mut map = serde_json::Map::new();
                map.insert("kty".into(), "RSA".into());
                map.insert("n".into(), engine.encode(sk.n().to_bytes_be()).into());
                map.insert("e".into(), engine.encode(sk.e().to_bytes_be()).into());
                map.insert("d".into(), engine.encode(sk.d().to_bytes_be()).into());
                map.insert("p".into(), engine.encode(sk.primes()[0].to_bytes_be()).into());
                map.insert("q".into(), engine.encode(sk.primes()[1].to_bytes_be()).into());
                map.insert("alg".into(), alg.into());
                if let Some(k) = kid { map.insert("kid".into(), k.into()); }
                Ok(serde_json::Value::Object(map))
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES256" => {
            #[cfg(feature = "rust-crypto")] {
                use p256::pkcs8::DecodePrivateKey;
                let sk = p256::SecretKey::from_pkcs8_der(key)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let d = sk.to_nonzero_scalar().to_bytes().to_vec();
                let signing_key = p256::ecdsa::SigningKey::from(sk);
                let point = signing_key.verifying_key().to_encoded_point(false);
                ec_sec_jwk_from_sec1(point.as_bytes(), "P-256", alg, kid, d)
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES384" => {
            #[cfg(feature = "rust-crypto")] {
                use p384::pkcs8::DecodePrivateKey;
                let sk = p384::SecretKey::from_pkcs8_der(key)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let d = sk.to_nonzero_scalar().to_bytes().to_vec();
                let signing_key = p384::ecdsa::SigningKey::from(sk);
                let point = signing_key.verifying_key().to_encoded_point(false);
                ec_sec_jwk_from_sec1(point.as_bytes(), "P-384", alg, kid, d)
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES256K" => {
            #[cfg(feature = "rust-crypto")] {
                use k256::pkcs8::DecodePrivateKey;
                let sk = k256::SecretKey::from_pkcs8_der(key)
                    .map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let d = sk.to_nonzero_scalar().to_bytes().to_vec();
                let signing_key = k256::ecdsa::SigningKey::from(sk);
                let point = signing_key.verifying_key().to_encoded_point(false);
                ec_sec_jwk_from_sec1(point.as_bytes(), "secp256k1", alg, kid, d)
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        _ => Err(Error::UnsupportedAlgorithm(alg.into())),
    }
}

fn ec_sec_jwk_from_sec1(public_sec1: &[u8], crv_name: &str, alg: &str, kid: Option<&str>, d_bytes: Vec<u8>) -> Result<serde_json::Value> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if public_sec1.is_empty() || public_sec1[0] != 0x04 {
        return Err(Error::InvalidKeyFormat("invalid SEC1 point".into()));
    }
    let coord_len = (public_sec1.len() - 1) / 2;
    let x = &public_sec1[1..1 + coord_len];
    let y = &public_sec1[1 + coord_len..];
    let mut map = serde_json::Map::new();
    map.insert("kty".into(), "EC".into());
    map.insert("crv".into(), crv_name.into());
    map.insert("x".into(), engine.encode(x).into());
    map.insert("y".into(), engine.encode(y).into());
    map.insert("d".into(), engine.encode(&d_bytes).into());
    map.insert("alg".into(), alg.into());
    if let Some(k) = kid { map.insert("kid".into(), k.into()); }
    Ok(serde_json::Value::Object(map))
}

// ============================================================
//  Secret key ← JWK
// ============================================================

pub(crate) fn secret_key_from_jwk(alg: &str, jwk: &serde_json::Value) -> Result<Vec<u8>> {
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            #[cfg(feature = "rust-crypto")] {
                use rsa::pkcs8::EncodePrivateKey;
                let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                let n_b64 = jwk.get("n").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing n".into()))?;
                let e_b64 = jwk.get("e").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing e".into()))?;
                let d_b64 = jwk.get("d").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing d".into()))?;
                let p_b64 = jwk.get("p").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing p".into()))?;
                let q_b64 = jwk.get("q").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing q".into()))?;
                let n = engine.decode(n_b64).map_err(|e| Error::InvalidKeyFormat(format!("n: {e}")))?;
                let e = engine.decode(e_b64).map_err(|e| Error::InvalidKeyFormat(format!("e: {e}")))?;
                let d = engine.decode(d_b64).map_err(|e| Error::InvalidKeyFormat(format!("d: {e}")))?;
                let p = engine.decode(p_b64).map_err(|e| Error::InvalidKeyFormat(format!("p: {e}")))?;
                let q = engine.decode(q_b64).map_err(|e| Error::InvalidKeyFormat(format!("q: {e}")))?;
                let sk = rsa::RsaPrivateKey::from_components(
                    rsa::BigUint::from_bytes_be(&n),
                    rsa::BigUint::from_bytes_be(&e),
                    rsa::BigUint::from_bytes_be(&d),
                    vec![rsa::BigUint::from_bytes_be(&p), rsa::BigUint::from_bytes_be(&q)],
                ).map_err(|e| Error::InvalidKeyFormat(e.to_string()))?;
                let der = sk.to_pkcs8_der()
                    .map_err(|e| Error::crypto(e.to_string()))?;
                Ok(der.as_bytes().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES256" => {
            #[cfg(feature = "rust-crypto")] {
                let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                let d_b64 = jwk.get("d").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing d".into()))?;
                let d_bytes = engine.decode(d_b64).map_err(|e| Error::InvalidKeyFormat(format!("d: {e}")))?;
                if d_bytes.len() != 32 { return Err(Error::InvalidKeyFormat("P-256 d must be 32 bytes".into())); }
                use p256::pkcs8::EncodePrivateKey;
                let sk = p256::SecretKey::from_slice(&d_bytes)
                    .map_err(|e| Error::InvalidKeyFormat(format!("P-256 from_slice: {e}")))?;
                let der = sk.to_pkcs8_der().map_err(|e| Error::crypto(e.to_string()))?;
                Ok(der.as_bytes().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES384" => {
            #[cfg(feature = "rust-crypto")] {
                let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                let d_b64 = jwk.get("d").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing d".into()))?;
                let d_bytes = engine.decode(d_b64).map_err(|e| Error::InvalidKeyFormat(format!("d: {e}")))?;
                if d_bytes.len() != 48 { return Err(Error::InvalidKeyFormat("P-384 d must be 48 bytes".into())); }
                use p384::pkcs8::EncodePrivateKey;
                let sk = p384::SecretKey::from_slice(&d_bytes)
                    .map_err(|e| Error::InvalidKeyFormat(format!("P-384 from_slice: {e}")))?;
                let der = sk.to_pkcs8_der().map_err(|e| Error::crypto(e.to_string()))?;
                Ok(der.as_bytes().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        "ES256K" => {
            #[cfg(feature = "rust-crypto")] {
                let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
                let d_b64 = jwk.get("d").and_then(|v| v.as_str()).ok_or_else(|| Error::InvalidKeyFormat("missing d".into()))?;
                let d_bytes = engine.decode(d_b64).map_err(|e| Error::InvalidKeyFormat(format!("d: {e}")))?;
                if d_bytes.len() != 32 { return Err(Error::InvalidKeyFormat("secp256k1 d must be 32 bytes".into())); }
                use k256::pkcs8::EncodePrivateKey;
                let sk = k256::SecretKey::from_slice(&d_bytes)
                    .map_err(|e| Error::InvalidKeyFormat(format!("secp256k1 from_slice: {e}")))?;
                let der = sk.to_pkcs8_der().map_err(|e| Error::crypto(e.to_string()))?;
                Ok(der.as_bytes().to_vec())
            }
            #[cfg(not(feature = "rust-crypto"))]
            { Err(Error::UnsupportedAlgorithm(alg.into())) }
        }
        _ => Err(Error::UnsupportedAlgorithm(alg.into())),
    }
}

// ============================================================
//  KeyResolver trait — abstract key lookup (Step 5)
// ============================================================

/// A resolved verification key.
///
/// The raw bytes are always retained. When the `rust-crypto` feature is
/// enabled, the resolver can also attach a pre-parsed native key so the
/// verification path avoids parsing DER/SEC1/JWK material twice.
#[derive(Debug, Clone)]
pub struct ResolvedKey {
    pub(crate) key_bytes: Vec<u8>,
    pub(crate) kid: Option<String>,
    #[cfg(feature = "rust-crypto")]
    pub(crate) parsed: Option<crate::crypto::ParsedKey>,
}

impl ResolvedKey {
    /// Create a resolved key and attempt to pre-parse it for the given JOSE
    /// algorithm. If parsing fails, the error is returned immediately rather
    /// than being deferred to signature verification.
    pub fn new(alg: &str, key_bytes: Vec<u8>, kid: Option<String>) -> Result<Self> {
        #[cfg(feature = "rust-crypto")]
        let parsed = Some(crate::crypto::parse_public_key(alg, &key_bytes)?);

        Ok(Self {
            key_bytes,
            kid,
            #[cfg(feature = "rust-crypto")]
            parsed,
        })
    }

    /// Create a resolved key without pre-parsing. This is mainly useful for
    /// custom resolvers that already know their backend cannot pre-parse.
    pub fn from_raw(key_bytes: Vec<u8>, kid: Option<String>) -> Self {
        Self {
            key_bytes,
            kid,
            #[cfg(feature = "rust-crypto")]
            parsed: None,
        }
    }
}

/// A resolver that selects a verification key for a given JWT header.
///
/// Implementations can look up keys by `kid`, algorithm, or any
/// other criteria. This enables `Token::verify()` to select the
/// right key from a set without the caller managing key selection.
pub trait KeyResolver {
    /// Resolve a verification key given the JWT header metadata.
    fn resolve(&self, alg: &str, kid: Option<&str>) -> Result<ResolvedKey>;
}

// ============================================================
//  JWK Set
// ============================================================

/// A set of JSON Web Keys (JWKS).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<serde_json::Value>,
}

impl JwkSet {
    pub fn new(keys: Vec<serde_json::Value>) -> Self {
        JwkSet { keys }
    }

    /// Find a key by its `kid`.
    pub fn by_kid(&self, kid: &str) -> Option<&serde_json::Value> {
        self.keys.iter().find(|k| {
            k.get("kid").and_then(|v| v.as_str()) == Some(kid)
        })
    }

    /// Find keys whose `alg` matches.
    pub fn by_alg(&self, alg: &str) -> Vec<&serde_json::Value> {
        self.keys.iter().filter(|k| {
            k.get("alg").and_then(|v| v.as_str()) == Some(alg)
        }).collect()
    }

    /// Select a key. If `kid` is present, it must match exactly and the key's
    /// optional `alg` value must not conflict with the token header. If no `kid`
    /// is present, selection by `alg` must be unambiguous.
    pub fn select(&self, alg: &str, kid: Option<&str>) -> Result<&serde_json::Value> {
        if let Some(k) = kid {
            let key = self.by_kid(k).ok_or_else(|| Error::InvalidKeyFormat(
                format!("no JWK found for kid={k}")
            ))?;
            if let Some(jwk_alg) = key.get("alg").and_then(|v| v.as_str())
                && jwk_alg != alg {
                    return Err(Error::AlgorithmMismatch {
                        expected: jwk_alg.into(),
                        actual: alg.into(),
                    });
                }
            return Ok(key);
        }

        let matches = self.by_alg(alg);
        match matches.as_slice() {
            [single] => Ok(*single),
            [] => Err(Error::InvalidKeyFormat(format!("no JWK found for alg={alg}"))),
            _ => Err(Error::InvalidKeyFormat(format!(
                "multiple JWKs found for alg={alg}; token must include kid"
            ))),
        }
    }

    /// Number of keys in the set.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl KeyResolver for JwkSet {
    fn resolve(&self, alg: &str, kid: Option<&str>) -> Result<ResolvedKey> {
        let jwk = self.select(alg, kid)?;
        let resolved_kid = jwk.get("kid").and_then(|v| v.as_str()).map(String::from);

        if let Some(use_) = jwk.get("use").and_then(|v| v.as_str())
            && use_ != "sig" {
                return Err(Error::InvalidKeyFormat(format!("JWK use={use_} is not valid for signatures")));
            }
        if let Some(key_ops) = jwk.get("key_ops").and_then(|v| v.as_array()) {
            let allows_verify = key_ops.iter().any(|op| op.as_str() == Some("verify"));
            if !allows_verify {
                return Err(Error::InvalidKeyFormat("JWK key_ops does not allow verify".into()));
            }
        }

        let jwk_alg = jwk.get("alg").and_then(|v| v.as_str()).unwrap_or(alg);
        let (key_bytes, _) = public_key_from_jwk(jwk_alg, jwk)?;
        ResolvedKey::new(jwk_alg, key_bytes, resolved_kid)
    }
}
