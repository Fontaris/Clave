//! JWE (JSON Web Encryption) — encrypt & decrypt tokens.
//!
//! ## Supported algorithms
//!
//! | Key Management    | Marker                    |
//! |-------------------|---------------------------|
//! | A128KW / A256KW   | `KeyManagement::A128Kw`   |
//! | ECDH-ES           | `KeyManagement::EcdhEs`   |
//! | ECDH-ES + A KW    | `KeyManagement::EcdhEsA*` |
//! | RSA-OAEP / -256   | `KeyManagement::RsaOaep`  |
//!
//! | Content Encryption | Marker                     |
//! |--------------------|----------------------------|
//! | A128GCM / A256GCM  | `ContentEncryption::A*Gcm` |

use base64::Engine;
use rand_core::RngCore;
use serde_json::Value;

use crate::error::{Error, Result};

// ============================================================
//  Algorithm enums
// ============================================================

/// Key management algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyManagement {
    A128Kw,
    A256Kw,
    EcdhEs(Curve),
    EcdhEsA128Kw(Curve),
    EcdhEsA256Kw(Curve),
    RsaOaep,
    RsaOaep256,
}

/// Elliptic curve for ECDH-ES.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    Secp256k1,
}

/// Content encryption algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncryption {
    A128Gcm,
    A256Gcm,
}

impl KeyManagement {
    /// JWE "alg" header value.
    pub fn name(&self) -> &'static str {
        match self {
            KeyManagement::A128Kw => "A128KW",
            KeyManagement::A256Kw => "A256KW",
            KeyManagement::EcdhEs(_) => "ECDH-ES",
            KeyManagement::EcdhEsA128Kw(_) => "ECDH-ES+A128KW",
            KeyManagement::EcdhEsA256Kw(_) => "ECDH-ES+A256KW",
            KeyManagement::RsaOaep => "RSA-OAEP",
            KeyManagement::RsaOaep256 => "RSA-OAEP-256",
        }
    }

    fn from_name(s: &str) -> Option<Self> {
        match s {
            "A128KW" => Some(KeyManagement::A128Kw),
            "A256KW" => Some(KeyManagement::A256Kw),
            "ECDH-ES" => Some(KeyManagement::EcdhEs(Curve::P256)), // curve inferred later
            "ECDH-ES+A128KW" => Some(KeyManagement::EcdhEsA128Kw(Curve::P256)),
            "ECDH-ES+A256KW" => Some(KeyManagement::EcdhEsA256Kw(Curve::P256)),
            "RSA-OAEP" => Some(KeyManagement::RsaOaep),
            "RSA-OAEP-256" => Some(KeyManagement::RsaOaep256),
            _ => None,
        }
    }
}

impl ContentEncryption {
    /// JWE "enc" header value.
    pub fn name(&self) -> &'static str {
        match self {
            ContentEncryption::A128Gcm => "A128GCM",
            ContentEncryption::A256Gcm => "A256GCM",
        }
    }

    fn from_name(s: &str) -> Option<Self> {
        match s {
            "A128GCM" => Some(ContentEncryption::A128Gcm),
            "A256GCM" => Some(ContentEncryption::A256Gcm),
            _ => None,
        }
    }

    /// CEK size in bytes.
    pub fn cek_len(&self) -> usize {
        match self {
            ContentEncryption::A128Gcm => 16,
            ContentEncryption::A256Gcm => 32,
        }
    }

    /// IV size in bytes (96 bits for GCM).
    pub fn iv_len(&self) -> usize {
        12
    }
}

impl Curve {
    fn crv_name(&self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::Secp256k1 => "secp256k1",
        }
    }

    fn from_crv_name(s: &str) -> Option<Self> {
        match s {
            "P-256" => Some(Curve::P256),
            "P-384" => Some(Curve::P384),
            "secp256k1" => Some(Curve::Secp256k1),
            _ => None,
        }
    }

}

// ============================================================
//  JWE main struct
// ============================================================

/// An encrypted JWE token in compact serialization.
///
/// Format: `base64(header) || '.' || base64(encrypted_key) || '.' || base64(iv) || '.' || base64(ciphertext) || '.' || base64(tag)`
#[derive(Debug)]
pub struct Jwe(String);

impl Jwe {
    /// Parse from a JWE compact string.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self> {
        s.parse()
    }

    /// Raw JWE string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Start building an encrypted JWE.
    pub fn encrypt(payload: impl AsRef<[u8]>) -> JweEncryptBuilder {
        JweEncryptBuilder {
            payload: payload.as_ref().to_vec(),
            alg: None,
            enc: None,
            kid: None,
            apu: None,
            apv: None,
        }
    }

    /// Start decrypting a JWE.
    pub fn decrypt(jwe: impl AsRef<str>) -> Result<JweDecryptBuilder> {
        let jwe = jwe.as_ref().parse()?;
        Ok(JweDecryptBuilder { jwe })
    }
}

impl std::str::FromStr for Jwe {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.chars().filter(|&c| c == '.').count() != 4 || s.is_empty() {
            return Err(Error::MalformedToken);
        }
        Ok(Jwe(s.to_owned()))
    }
}

impl std::fmt::Display for Jwe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

// ============================================================
//  Encrypt builder
// ============================================================

/// Builder for JWE encryption.
#[derive(Debug)]
pub struct JweEncryptBuilder {
    payload: Vec<u8>,
    alg: Option<KeyManagement>,
    enc: Option<ContentEncryption>,
    kid: Option<String>,
    apu: Option<String>,
    apv: Option<String>,
}

impl JweEncryptBuilder {
    /// Set the key management algorithm.
    pub fn algorithm(mut self, alg: KeyManagement) -> Self {
        self.alg = Some(alg);
        self
    }

    /// Set the content encryption algorithm.
    pub fn content_encryption(mut self, enc: ContentEncryption) -> Self {
        self.enc = Some(enc);
        self
    }

    /// Set key ID.
    pub fn key_id(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }

    /// Set Agreement PartyUInfo (for ECDH-ES).
    pub fn apu(mut self, apu: impl Into<String>) -> Self {
        self.apu = Some(apu.into());
        self
    }

    /// Set Agreement PartyVInfo (for ECDH-ES).
    pub fn apv(mut self, apv: impl Into<String>) -> Self {
        self.apv = Some(apv.into());
        self
    }

    /// Encrypt serializable claims as the JWE payload (serialized to JSON).
    ///
    /// This is the JWE equivalent of `Token::issue(…)` — it lets you
    /// encrypt structured claims directly.
    ///
    /// ```ignore
    /// let jwe = Jwe::encrypt(ClaimBuilder::expires_in(3600).subject("alice"))
    ///     .algorithm(KeyManagement::A256Kw)
    ///     .content_encryption(ContentEncryption::A256Gcm)
    ///     .encrypt(kek)?;
    /// ```
    pub fn with_claims<C: serde::Serialize>(mut self, claims: &crate::claims::Claims<C>) -> Result<Self> {
        let json = serde_json::to_vec(claims)
            .map_err(|e| Error::custom(format!("claims serialize: {e}")))?;
        self.payload = json;
        Ok(self)
    }

    /// Encrypt the payload with the given key.
    ///
    /// The key bytes are interpreted based on the algorithm:
    /// - AES-KW: raw AES key bytes (16 for A128KW, 32 for A256KW)
    /// - RSA-OAEP: SubjectPublicKeyInfo DER
    /// - ECDH-ES: SEC1 uncompressed EC public key
    pub fn encrypt(self, key: &[u8]) -> Result<Jwe> {
        let alg = self.alg.ok_or_else(|| Error::custom("key management algorithm required"))?;
        let enc = self.enc.ok_or_else(|| Error::custom("content encryption algorithm required"))?;

        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;

        // 1. Generate CEK / derive key
        let cek: Vec<u8>;
        let encrypted_key: Vec<u8>;
        let mut epk: Option<Value> = None;
        let mut actual_curve: Option<Curve> = None;

        match alg {
            KeyManagement::A128Kw | KeyManagement::A256Kw => {
                // AES Key Wrap: wrap a random CEK
                cek = random_bytes(enc.cek_len());
                encrypted_key = aes_key_wrap_encrypt(key, &cek)?;
            }
            KeyManagement::EcdhEs(curve) => {
                // ECDH-ES direct: CEK is derived from ECDH shared secret
                let (shared_secret, epk_sec1) = ecdh_generate_shared(key, curve)?;
                actual_curve = Some(curve);
                epk = Some(encode_ec_jwk(curve.crv_name(), &epk_sec1)?);
                let alg_id = enc.name().as_bytes();
                let apu_data = self.apu.as_deref().unwrap_or("").as_bytes();
                let apv_data = self.apv.as_deref().unwrap_or("").as_bytes();
                cek = concat_kdf(&shared_secret, enc.cek_len(), alg_id, apu_data, apv_data);
                encrypted_key = vec![]; // direct: no wrapped key
            }
            KeyManagement::EcdhEsA128Kw(curve) | KeyManagement::EcdhEsA256Kw(curve) => {
                // ECDH-ES + AES-KW: derive KEK, then wrap random CEK
                let wrap_name = alg.name();
                let (shared_secret, epk_sec1) = ecdh_generate_shared(key, curve)?;
                actual_curve = Some(curve);
                epk = Some(encode_ec_jwk(curve.crv_name(), &epk_sec1)?);
                let apu_data = self.apu.as_deref().unwrap_or("").as_bytes();
                let apv_data = self.apv.as_deref().unwrap_or("").as_bytes();
                let kek_len = match alg {
                    KeyManagement::EcdhEsA128Kw(_) => 16,
                    _ => 32,
                };
                let kek = concat_kdf(&shared_secret, kek_len, wrap_name.as_bytes(), apu_data, apv_data);
                cek = random_bytes(enc.cek_len());
                encrypted_key = aes_key_wrap_encrypt(&kek, &cek)?;
            }
            KeyManagement::RsaOaep | KeyManagement::RsaOaep256 => {
                cek = random_bytes(enc.cek_len());
                encrypted_key = rsa_oaep_encrypt(alg, key, &cek)?;
            }
        }

        // 2. Determine the actual curve for ECDH-ES from the key size
        let alg = match alg {
            KeyManagement::EcdhEs(_) if actual_curve.is_some() => KeyManagement::EcdhEs(actual_curve.unwrap()),
            KeyManagement::EcdhEsA128Kw(_) if actual_curve.is_some() => KeyManagement::EcdhEsA128Kw(actual_curve.unwrap()),
            KeyManagement::EcdhEsA256Kw(_) if actual_curve.is_some() => KeyManagement::EcdhEsA256Kw(actual_curve.unwrap()),
            _ => alg,
        };

        // 3. Build header JSON
        let mut header_map = serde_json::Map::new();
        header_map.insert("alg".into(), Value::String(alg.name().to_owned()));
        header_map.insert("enc".into(), Value::String(enc.name().to_owned()));
        if let Some(ref epk_val) = epk {
            header_map.insert("epk".into(), epk_val.clone());
        }
        if let Some(ref kid) = self.kid {
            header_map.insert("kid".into(), Value::String(kid.clone()));
        }

        let header_json = serde_json::to_string(&Value::Object(header_map))
            .map_err(|e| Error::custom(format!("header serialization: {e}")))?;
        let header_b64 = engine.encode(header_json.as_bytes());

        // 4. Generate IV
        let mut iv = vec![0u8; enc.iv_len()];
        rand_core::OsRng.fill_bytes(&mut iv);

        // 5. AAD = base64(header) as bytes
        let aad = header_b64.as_bytes();

        // 6. Encrypt content with AES-GCM
        let (ciphertext, tag) = aes_gcm_encrypt(&cek, &iv, &self.payload, aad)?;

        // 7. Build JWE string
        let encrypted_key_b64 = engine.encode(&encrypted_key);
        let iv_b64 = engine.encode(&iv);
        let ciphertext_b64 = engine.encode(&ciphertext);
        let tag_b64 = engine.encode(&tag);

        let jwe_str = format!(
            "{}.{}.{}.{}.{}",
            header_b64, encrypted_key_b64, iv_b64, ciphertext_b64, tag_b64
        );

        Ok(Jwe(jwe_str))
    }
}

// ============================================================
//  Decrypt builder
// ============================================================

/// Builder for JWE decryption.
#[derive(Debug)]
pub struct JweDecryptBuilder {
    jwe: Jwe,
}

impl JweDecryptBuilder {
    /// Decrypt and return the plaintext.
    ///
    /// The key bytes are interpreted based on the JWE header:
    /// - AES-KW: raw AES key bytes
    /// - RSA-OAEP: PKCS#8 DER private key
    /// - ECDH-ES: PKCS#8 DER private key
    pub fn decrypt(self, key: &[u8]) -> Result<Vec<u8>> {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;

        // 1. Split JWE parts
        let parts: Vec<&str> = self.jwe.as_str().split('.').collect();
        if parts.len() != 5 {
            return Err(Error::MalformedToken);
        }

        let header_b64 = parts[0];
        let encrypted_key_b64 = parts[1];
        let iv_b64 = parts[2];
        let ciphertext_b64 = parts[3];
        let tag_b64 = parts[4];

        // 2. Decode header
        let header_json_bytes = engine.decode(header_b64)
            .map_err(|_| Error::JweInvalidHeader)?;
        let header_val: Value = serde_json::from_slice(&header_json_bytes)
            .map_err(|_| Error::JweInvalidHeader)?;

        let alg_name = header_val.get("alg")
            .and_then(|v| v.as_str())
            .ok_or(Error::JweUnsupportedAlg)?;
        let enc_name = header_val.get("enc")
            .and_then(|v| v.as_str())
            .ok_or(Error::JweInvalidHeader)?;

        let alg = KeyManagement::from_name(alg_name)
            .ok_or(Error::JweUnsupportedAlg)?;
        let enc = ContentEncryption::from_name(enc_name)
            .ok_or(Error::JweInvalidHeader)?;

        // Detect curve from epk JWK in header for ECDH-ES algorithms
        let alg = if matches!(alg, KeyManagement::EcdhEs(_) | KeyManagement::EcdhEsA128Kw(_) | KeyManagement::EcdhEsA256Kw(_)) {
            let epk_val = header_val.get("epk").ok_or(Error::JweInvalidHeader)?;
            let crv = epk_val.get("crv").and_then(|v| v.as_str()).ok_or(Error::JweInvalidHeader)?;
            let curve = Curve::from_crv_name(crv).ok_or(Error::JweUnsupportedAlg)?;
            match alg {
                KeyManagement::EcdhEs(_) => KeyManagement::EcdhEs(curve),
                KeyManagement::EcdhEsA128Kw(_) => KeyManagement::EcdhEsA128Kw(curve),
                KeyManagement::EcdhEsA256Kw(_) => KeyManagement::EcdhEsA256Kw(curve),
                _ => unreachable!(),
            }
        } else {
            alg
        };

        // 3. Decode parts
        let encrypted_key = if encrypted_key_b64.is_empty() {
            vec![]
        } else {
            engine.decode(encrypted_key_b64)
                .map_err(|_| Error::JweInvalidHeader)?
        };
        let iv = engine.decode(iv_b64)
            .map_err(|_| Error::MalformedToken)?;
        let ciphertext = engine.decode(ciphertext_b64)
            .map_err(|_| Error::MalformedToken)?;
        let tag = engine.decode(tag_b64)
            .map_err(|_| Error::MalformedToken)?;

        // 4. AAD = base64(header) as bytes
        let aad = header_b64.as_bytes();

        // 5. Decrypt the CEK
        let cek = match alg {
            KeyManagement::A128Kw | KeyManagement::A256Kw => {
                aes_key_wrap_decrypt(key, &encrypted_key)?
            }
            KeyManagement::EcdhEs(curve) => {
                // Get epk from header
                let epk_val = header_val.get("epk").ok_or(Error::JweInvalidHeader)?;
                let epk_sec1 = decode_ec_jwk_to_sec1(epk_val)?;
                let apu = header_val.get("apu").and_then(|v| v.as_str()).unwrap_or("");
                let apv = header_val.get("apv").and_then(|v| v.as_str()).unwrap_or("");
                let shared_secret = ecdh_compute_shared(key, &epk_sec1, curve)?;
                let alg_id = enc.name().as_bytes();
                concat_kdf(&shared_secret, enc.cek_len(), alg_id, apu.as_bytes(), apv.as_bytes())
            }
            KeyManagement::EcdhEsA128Kw(curve) | KeyManagement::EcdhEsA256Kw(curve) => {
                let wrap_name = alg.name();
                let epk_val = header_val.get("epk").ok_or(Error::JweInvalidHeader)?;
                let epk_sec1 = decode_ec_jwk_to_sec1(epk_val)?;
                let apu = header_val.get("apu").and_then(|v| v.as_str()).unwrap_or("");
                let apv = header_val.get("apv").and_then(|v| v.as_str()).unwrap_or("");
                let shared_secret = ecdh_compute_shared(key, &epk_sec1, curve)?;
                let kek_len = match alg {
                    KeyManagement::EcdhEsA128Kw(_) => 16,
                    _ => 32,
                };
                let kek = concat_kdf(&shared_secret, kek_len, wrap_name.as_bytes(), apu.as_bytes(), apv.as_bytes());
                aes_key_wrap_decrypt(&kek, &encrypted_key)?
            }
            KeyManagement::RsaOaep | KeyManagement::RsaOaep256 => {
                rsa_oaep_decrypt(alg, key, &encrypted_key)?
            }
        };

        // 6. Decrypt content
        let plaintext = aes_gcm_decrypt(&cek, &iv, &ciphertext, &tag, aad)?;

        Ok(plaintext)
    }

    /// Decrypt and deserialize the payload into `Claims<C>`.
    ///
    /// Combines decryption with JSON deserialization in one step.
    pub fn decrypt_into_claims<C: serde::de::DeserializeOwned>(self, key: &[u8]) -> Result<crate::claims::Claims<C>> {
        let plaintext = self.decrypt(key)?;
        let claims = serde_json::from_slice(&plaintext)
            .map_err(|e| Error::custom(format!("claims deserialize: {e}")))?;
        Ok(claims)
    }
}

// ============================================================
//  AES-GCM content encryption
// ============================================================

#[allow(deprecated)]
fn aes_gcm_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    use generic_array::GenericArray;
    use generic_array::typenum::U12;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let nonce = GenericArray::<u8, U12>::from_slice(iv);
    let payload = Payload { msg: plaintext, aad };

    let result = match key.len() {
        16 => {
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| Error::Crypto(format!("AES-GCM key init: {e}")))?;
            cipher.encrypt(nonce, payload)
        }
        32 => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| Error::Crypto(format!("AES-GCM key init: {e}")))?;
            cipher.encrypt(nonce, payload)
        }
        _ => return Err(Error::Crypto("AES-GCM: invalid key size".into())),
    }
    .map_err(|_| Error::Crypto("AES-GCM encryption failed".into()))?;

    let tag_len = 16;
    let ct_len = result.len() - tag_len;
    Ok((result[..ct_len].to_vec(), result[ct_len..].to_vec()))
}

#[allow(deprecated)]
fn aes_gcm_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8], tag: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    use generic_array::GenericArray;
    use generic_array::typenum::U12;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let nonce = GenericArray::<u8, U12>::from_slice(iv);
    let mut combined = ciphertext.to_vec();
    combined.extend_from_slice(tag);
    let payload = Payload { msg: &combined, aad };

    match key.len() {
        16 => {
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| Error::Crypto(format!("AES-GCM key init: {e}")))?;
            cipher.decrypt(nonce, payload)
                .map_err(|_| Error::JweContentDecryption)
        }
        32 => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| Error::Crypto(format!("AES-GCM key init: {e}")))?;
            cipher.decrypt(nonce, payload)
                .map_err(|_| Error::JweContentDecryption)
        }
        _ => Err(Error::Crypto("AES-GCM: invalid key size".into())),
    }
}

// ============================================================
//  AES Key Wrap (RFC 3394)
// ============================================================

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
#[allow(deprecated)]
use generic_array::GenericArray;
use generic_array::typenum::U16;

fn aes_key_wrap_encrypt(kek: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let n = plaintext.len() / 8;
    if plaintext.is_empty() || !plaintext.len().is_multiple_of(8) {
        return Err(Error::JweKeyManagement("AES-KW: plaintext must be multiple of 8 bytes".into()));
    }

    let total = 8 * (n + 1);
    let mut buf = vec![0u8; total];
    buf[..8].copy_from_slice(&[0xA6u8; 8]); // IV
    buf[8..].copy_from_slice(plaintext);

    match kek.len() {
        16 => aes_key_wrap_impl::<aes::Aes128>(kek, &mut buf, n),
        32 => aes_key_wrap_impl::<aes::Aes256>(kek, &mut buf, n),
        _ => Err(Error::JweKeyManagement("AES-KW: KEK must be 16 or 32 bytes".into())),
    }
}

#[allow(deprecated)]
fn aes_key_wrap_impl<C: KeyInit + BlockEncrypt<BlockSize = U16>>(kek: &[u8], buf: &mut [u8], n: usize) -> Result<Vec<u8>> {
    let cipher = C::new_from_slice(kek)
        .map_err(|e| Error::JweKeyManagement(format!("AES-KW key init: {e}")))?;
    let mut block = GenericArray::<u8, U16>::default();

    for j in 0..6 {
        for i in 1..=n {
            let start = i * 8;
            block[..8].copy_from_slice(&buf[..8]);
            block[8..].copy_from_slice(&buf[start..start + 8]);
            cipher.encrypt_block(&mut block);

            let t = ((n * j + i) as u64).to_be_bytes();
            for k in 0..8 {
                buf[k] = block[k] ^ t[k];
            }
            buf[start..start + 8].copy_from_slice(&block[8..]);
        }
    }

    Ok(buf.to_vec())
}

fn aes_key_wrap_decrypt(kek: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() < 16 || !ciphertext.len().is_multiple_of(8) {
        return Err(Error::JweKeyManagement("AES-KW: invalid ciphertext length".into()));
    }

    let n = ciphertext.len() / 8 - 1;
    let mut buf = ciphertext.to_vec();

    match kek.len() {
        16 => aes_key_unwrap_impl::<aes::Aes128>(kek, &mut buf, n),
        32 => aes_key_unwrap_impl::<aes::Aes256>(kek, &mut buf, n),
        _ => Err(Error::JweKeyManagement("AES-KW: KEK must be 16 or 32 bytes".into())),
    }
}

#[allow(deprecated)]
fn aes_key_unwrap_impl<C: KeyInit + BlockDecrypt<BlockSize = U16>>(kek: &[u8], buf: &mut [u8], n: usize) -> Result<Vec<u8>> {
    let cipher = C::new_from_slice(kek)
        .map_err(|e| Error::JweKeyManagement(format!("AES-KW key init: {e}")))?;
    let mut block = GenericArray::<u8, U16>::default();

    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let start = i * 8;
            let t = ((n * j + i) as u64).to_be_bytes();
            for k in 0..8 {
                block[k] = buf[k] ^ t[k];
            }
            block[8..].copy_from_slice(&buf[start..start + 8]);
            cipher.decrypt_block(&mut block);
            buf[..8].copy_from_slice(&block[..8]);
            buf[start..start + 8].copy_from_slice(&block[8..]);
        }
    }

    // Check IV = 0xA6A6A6A6A6A6A6A6
    if buf[..8] != [0xA6u8; 8] {
        return Err(Error::JweKeyManagement("AES-KW: integrity check failed".into()));
    }

    Ok(buf[8..].to_vec())
}

// ============================================================
//  ConcatKDF (NIST SP 800-56A)
// ============================================================

fn concat_kdf(shared_secret: &[u8], key_len: usize, alg_id: &[u8], apu: &[u8], apv: &[u8]) -> Vec<u8> {
    use sha2::Digest;

    // OtherInfo = DSP(alg_id) || DSP(apu) || DSP(apv) || SuppPubInfo
    // DSP(x) = uint32(len(x)) || x
    // SuppPubInfo = uint32(key_bit_length)
    fn dsp(data: &[u8]) -> Vec<u8> {
        let len = (data.len() as u32).to_be_bytes();
        [len.as_slice(), data].concat()
    }

    let mut other_info = Vec::new();
    other_info.extend_from_slice(&dsp(alg_id));
    other_info.extend_from_slice(&dsp(apu));
    other_info.extend_from_slice(&dsp(apv));
    other_info.extend_from_slice(&(key_len as u32 * 8).to_be_bytes()); // SuppPubInfo = key bit length

    let mut derived = Vec::new();
    let mut counter = 1u32;

    while derived.len() < key_len {
        let mut hasher = sha2::Sha256::new();
        hasher.update(counter.to_be_bytes());
        hasher.update(shared_secret);
        hasher.update(&other_info);
        let hash = hasher.finalize();
        derived.extend_from_slice(&hash);
        counter += 1;

        // Safety: prevent infinite loop
        if counter > 255 {
            break;
        }
    }

    derived.truncate(key_len);
    derived
}

// ============================================================
//  ECDH-ES
// ============================================================

/// Generate an ephemeral ECDH key and compute shared secret with recipient's public key.
/// Returns (shared_secret, ephemeral_public_key_sec1).
fn ecdh_generate_shared(recipient_pub_key: &[u8], curve: Curve) -> Result<(Vec<u8>, Vec<u8>)> {
    match curve {
        Curve::P256 => {
            use p256::elliptic_curve::ecdh;
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            use p256::NonZeroScalar;

            let scalar = NonZeroScalar::random(&mut rand_core::OsRng);
            let pk = p256::PublicKey::from_secret_scalar(&scalar);
            let epk_bytes = pk.to_encoded_point(false).as_bytes().to_vec();

            let recipient_pk = p256::PublicKey::from_sec1_bytes(recipient_pub_key)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES P-256 key parse: {e}")))?;
            let shared = ecdh::diffie_hellman(&scalar, recipient_pk.as_affine());
            Ok((shared.raw_secret_bytes().to_vec(), epk_bytes))
        }
        Curve::P384 => {
            use p384::elliptic_curve::ecdh;
            use p384::elliptic_curve::sec1::ToEncodedPoint;
            use p384::NonZeroScalar;

            let scalar = NonZeroScalar::random(&mut rand_core::OsRng);
            let pk = p384::PublicKey::from_secret_scalar(&scalar);
            let epk_bytes = pk.to_encoded_point(false).as_bytes().to_vec();

            let recipient_pk = p384::PublicKey::from_sec1_bytes(recipient_pub_key)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES P-384 key parse: {e}")))?;
            let shared = ecdh::diffie_hellman(&scalar, recipient_pk.as_affine());
            Ok((shared.raw_secret_bytes().to_vec(), epk_bytes))
        }
        Curve::Secp256k1 => {
            use k256::elliptic_curve::ecdh;
            use k256::elliptic_curve::sec1::ToEncodedPoint;
            use k256::NonZeroScalar;

            let scalar = NonZeroScalar::random(&mut rand_core::OsRng);
            let pk = k256::PublicKey::from_secret_scalar(&scalar);
            let epk_bytes = pk.to_encoded_point(false).as_bytes().to_vec();

            let recipient_pk = k256::PublicKey::from_sec1_bytes(recipient_pub_key)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES secp256k1 key parse: {e}")))?;
            let shared = ecdh::diffie_hellman(&scalar, recipient_pk.as_affine());
            Ok((shared.raw_secret_bytes().to_vec(), epk_bytes))
        }
    }
}

/// Compute ECDH shared secret using own private key (PKCS#8 DER) and peer's public key (SEC1).
fn ecdh_compute_shared(priv_key_der: &[u8], peer_pub_sec1: &[u8], curve: Curve) -> Result<Vec<u8>> {
    match curve {
        Curve::P256 => {
            use p256::elliptic_curve::ecdh;
            use p256::pkcs8::DecodePrivateKey;

            let sk = p256::SecretKey::from_pkcs8_der(priv_key_der)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES P-256 private key: {e}")))?;
            let pk = p256::PublicKey::from_sec1_bytes(peer_pub_sec1)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES P-256 epk: {e}")))?;
            let shared = ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
            Ok(shared.raw_secret_bytes().to_vec())
        }
        Curve::P384 => {
            use p384::elliptic_curve::ecdh;
            use p384::pkcs8::DecodePrivateKey;

            let sk = p384::SecretKey::from_pkcs8_der(priv_key_der)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES P-384 private key: {e}")))?;
            let pk = p384::PublicKey::from_sec1_bytes(peer_pub_sec1)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES P-384 epk: {e}")))?;
            let shared = ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
            Ok(shared.raw_secret_bytes().to_vec())
        }
        Curve::Secp256k1 => {
            use k256::elliptic_curve::ecdh;
            use k256::pkcs8::DecodePrivateKey;

            let sk = k256::SecretKey::from_pkcs8_der(priv_key_der)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES secp256k1 private key: {e}")))?;
            let pk = k256::PublicKey::from_sec1_bytes(peer_pub_sec1)
                .map_err(|e| Error::JweKeyManagement(format!("ECDH-ES secp256k1 epk: {e}")))?;
            let shared = ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
            Ok(shared.raw_secret_bytes().to_vec())
        }
    }
}


// ============================================================
//  EC JWK helpers
// ============================================================

fn encode_ec_jwk(crv: &str, sec1_point: &[u8]) -> Result<Value> {
    if sec1_point.is_empty() || sec1_point[0] != 0x04 {
        return Err(Error::JweKeyManagement("invalid SEC1 point".into()));
    }
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let coord_len = (sec1_point.len() - 1) / 2;
    let x = &sec1_point[1..1 + coord_len];
    let y = &sec1_point[1 + coord_len..];

    Ok(serde_json::json!({
        "kty": "EC",
        "crv": crv,
        "x": engine.encode(x),
        "y": engine.encode(y),
    }))
}

fn decode_ec_jwk_to_sec1(jwk: &Value) -> Result<Vec<u8>> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let crv = jwk.get("crv").and_then(|v| v.as_str()).ok_or(Error::JweInvalidHeader)?;
    let x_b64 = jwk.get("x").and_then(|v| v.as_str()).ok_or(Error::JweInvalidHeader)?;
    let y_b64 = jwk.get("y").and_then(|v| v.as_str()).ok_or(Error::JweInvalidHeader)?;

    let x = engine.decode(x_b64).map_err(|_| Error::JweInvalidHeader)?;
    let y = engine.decode(y_b64).map_err(|_| Error::JweInvalidHeader)?;

    // SEC1 uncompressed: 0x04 || x || y
    let mut point = vec![0x04];
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);

    // Validate curve match with point size
    let expected_len = match Curve::from_crv_name(crv) {
        Some(Curve::P256) => 65,
        Some(Curve::P384) => 97,
        Some(Curve::Secp256k1) => 65,
        None => return Err(Error::JweUnsupportedAlg),
    };
    if point.len() != expected_len {
        return Err(Error::JweInvalidHeader);
    }

    Ok(point)
}

// ============================================================
//  RSA-OAEP
// ============================================================

fn rsa_oaep_encrypt(alg: KeyManagement, key: &[u8], cek: &[u8]) -> Result<Vec<u8>> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::RsaPublicKey;

    let pub_key = RsaPublicKey::from_public_key_der(key)
        .map_err(|e| Error::JweKeyManagement(format!("RSA public key: {e}")))?;

    match alg {
        KeyManagement::RsaOaep => {
            use rsa::Oaep;
            pub_key.encrypt(&mut rand_core::OsRng, Oaep::new::<sha1::Sha1>(), cek)
                .map_err(|e| Error::JweKeyManagement(format!("RSA-OAEP encrypt: {e}")))
        }
        KeyManagement::RsaOaep256 => {
            use rsa::Oaep;
            pub_key.encrypt(&mut rand_core::OsRng, Oaep::new::<sha2::Sha256>(), cek)
                .map_err(|e| Error::JweKeyManagement(format!("RSA-OAEP-256 encrypt: {e}")))
        }
        _ => Err(Error::JweUnsupportedAlg),
    }
}

fn rsa_oaep_decrypt(alg: KeyManagement, key: &[u8], encrypted_cek: &[u8]) -> Result<Vec<u8>> {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::RsaPrivateKey;

    let priv_key = RsaPrivateKey::from_pkcs8_der(key)
        .map_err(|e| Error::JweKeyManagement(format!("RSA private key: {e}")))?;

    match alg {
        KeyManagement::RsaOaep => {
            use rsa::Oaep;
            priv_key.decrypt(Oaep::new::<sha1::Sha1>(), encrypted_cek)
                .map_err(|e| Error::JweKeyManagement(format!("RSA-OAEP decrypt: {e}")))
        }
        KeyManagement::RsaOaep256 => {
            use rsa::Oaep;
            priv_key.decrypt(Oaep::new::<sha2::Sha256>(), encrypted_cek)
                .map_err(|e| Error::JweKeyManagement(format!("RSA-OAEP-256 decrypt: {e}")))
        }
        _ => Err(Error::JweUnsupportedAlg),
    }
}

// ============================================================
//  Helpers
// ============================================================

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand_core::OsRng.fill_bytes(&mut buf);
    buf
}
