use clave::jwe::*;
use clave::Error;

#[test]
fn aes128kw_aes128gcm_roundtrip() {
    let kek = b"0123456789abcdef";
    let payload = b"hello JWE world!";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::A128Kw)
        .content_encryption(ContentEncryption::A128Gcm)
        .encrypt(kek)
        .unwrap();

    assert!(jwe.as_str().contains('.'));
    let parts: Vec<&str> = jwe.as_str().split('.').collect();
    assert_eq!(parts.len(), 5);

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(kek)
        .unwrap();

    assert_eq!(plaintext, payload);
}

#[test]
fn aes256kw_aes256gcm_roundtrip() {
    let kek = b"0123456789abcdef0123456789abcdef";
    let payload = b"secret data with AES-256 key wrap";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::A256Kw)
        .content_encryption(ContentEncryption::A256Gcm)
        .encrypt(kek)
        .unwrap();

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(kek)
        .unwrap();

    assert_eq!(plaintext, payload);
}

#[test]
fn aes_kw_wrong_key_fails() {
    let kek = b"0123456789abcdef";
    let wrong_kek = b"fedcba9876543210";
    let payload = b"top secret";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::A128Kw)
        .content_encryption(ContentEncryption::A128Gcm)
        .encrypt(kek)
        .unwrap();

    let result = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(wrong_kek);

    assert!(result.is_err());
}

#[test]
fn rsa_oaep_roundtrip() {
    use rand_core::OsRng;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use rsa::RsaPrivateKey;

    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let priv_der = priv_key.to_pkcs8_der().unwrap();
    let pub_der = priv_key.to_public_key().to_public_key_der().unwrap();

    let payload = b"RSA-OAEP encrypted payload";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::RsaOaep)
        .content_encryption(ContentEncryption::A256Gcm)
        .encrypt(pub_der.as_bytes())
        .unwrap();

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(priv_der.as_bytes())
        .unwrap();

    assert_eq!(plaintext, payload);
}

#[test]
fn rsa_oaep256_roundtrip() {
    use rand_core::OsRng;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use rsa::RsaPrivateKey;

    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let priv_der = priv_key.to_pkcs8_der().unwrap();
    let pub_der = priv_key.to_public_key().to_public_key_der().unwrap();

    let payload = b"RSA-OAEP-256 encrypted payload";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::RsaOaep256)
        .content_encryption(ContentEncryption::A256Gcm)
        .encrypt(pub_der.as_bytes())
        .unwrap();

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(priv_der.as_bytes())
        .unwrap();

    assert_eq!(plaintext, payload);
}

#[test]
fn ecdh_es_p256_roundtrip() {
    use p256::pkcs8::EncodePrivateKey;
    use p256::SecretKey;
    use p256::elliptic_curve::sec1::ToEncodedPoint;

    let sk = SecretKey::random(&mut rand_core::OsRng);
    let pk_sec1 = sk.public_key().to_encoded_point(false);
    let pk_bytes = pk_sec1.as_bytes().to_vec();
    let sk_der = sk.to_pkcs8_der().unwrap();

    let payload = b"ECDH-ES P-256 direct encryption";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::EcdhEs(Curve::P256))
        .content_encryption(ContentEncryption::A256Gcm)
        .encrypt(&pk_bytes)
        .unwrap();

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(sk_der.as_bytes())
        .unwrap();

    assert_eq!(plaintext, payload);
}

#[test]
fn ecdh_es_a256kw_p256_roundtrip() {
    use p256::pkcs8::EncodePrivateKey;
    use p256::SecretKey;
    use p256::elliptic_curve::sec1::ToEncodedPoint;

    let sk = SecretKey::random(&mut rand_core::OsRng);
    let pk_sec1 = sk.public_key().to_encoded_point(false);
    let pk_bytes = pk_sec1.as_bytes().to_vec();
    let sk_der = sk.to_pkcs8_der().unwrap();

    let payload = b"ECDH-ES+A256KW P-256 wrapped key";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::EcdhEsA256Kw(Curve::P256))
        .content_encryption(ContentEncryption::A256Gcm)
        .key_id("ecdh-key-1")
        .encrypt(&pk_bytes)
        .unwrap();

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(sk_der.as_bytes())
        .unwrap();

    assert_eq!(plaintext, payload);
}

#[test]
fn ecdh_es_a128kw_p384_roundtrip() {
    use p384::pkcs8::EncodePrivateKey;
    use p384::SecretKey;
    use p384::elliptic_curve::sec1::ToEncodedPoint;

    let sk = SecretKey::random(&mut rand_core::OsRng);
    let pk_sec1 = sk.public_key().to_encoded_point(false);
    let pk_bytes = pk_sec1.as_bytes().to_vec();
    let sk_der = sk.to_pkcs8_der().unwrap();

    let payload = b"ECDH-ES+A128KW P-384 wrapped key";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::EcdhEsA128Kw(Curve::P384))
        .content_encryption(ContentEncryption::A128Gcm)
        .encrypt(&pk_bytes)
        .unwrap();

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(sk_der.as_bytes())
        .unwrap();

    assert_eq!(plaintext, payload);
}

#[test]
fn ecdh_es_secp256k1_roundtrip() {
    use k256::pkcs8::EncodePrivateKey;
    use k256::SecretKey;
    use k256::elliptic_curve::sec1::ToEncodedPoint;

    let sk = SecretKey::random(&mut rand_core::OsRng);
    let pk_sec1 = sk.public_key().to_encoded_point(false);
    let pk_bytes = pk_sec1.as_bytes().to_vec();
    let sk_der = sk.to_pkcs8_der().unwrap();

    let payload = b"ECDH-ES secp256k1 direct encryption";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::EcdhEs(Curve::Secp256k1))
        .content_encryption(ContentEncryption::A256Gcm)
        .encrypt(&pk_bytes)
        .unwrap();

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(sk_der.as_bytes())
        .unwrap();

    assert_eq!(plaintext, payload);
}

#[test]
fn jwe_with_claims() {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct MyClaims {
        sub: String,
        role: String,
        exp: u64,
    }

    let claims = MyClaims {
        sub: "user:42".into(),
        role: "admin".into(),
        exp: 9999999999,
    };

    let kek = b"0123456789abcdef0123456789abcdef";

    let jwe = Jwe::encrypt(&serde_json::to_vec(&claims).unwrap())
        .algorithm(KeyManagement::A256Kw)
        .content_encryption(ContentEncryption::A256Gcm)
        .encrypt(kek)
        .unwrap();

    let plaintext = Jwe::decrypt(jwe.as_str())
        .unwrap()
        .decrypt(kek)
        .unwrap();

    let parsed: MyClaims = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(parsed, claims);
}

#[test]
fn jwe_malformed_rejected() {
    let result: Result<Jwe, Error> = "not.a.jwe".parse();
    assert!(result.is_err());
}

#[test]
fn jwe_invalid_auth_tag_after_tampering() {
    let kek = b"0123456789abcdef";
    let payload = b"tamper test";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::A128Kw)
        .content_encryption(ContentEncryption::A128Gcm)
        .encrypt(kek)
        .unwrap();

    let mut parts: Vec<&str> = jwe.as_str().split('.').collect();
    let mut ct = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        parts[3],
    )
    .unwrap();
    if !ct.is_empty() {
        ct[0] ^= 0xFF;
    }
    let tampered_ct = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &ct);
    parts[3] = &tampered_ct;
    let tampered = parts.join(".");

    let result = Jwe::decrypt(&tampered).unwrap().decrypt(kek);
    assert!(result.is_err());
}

#[test]
fn jwe_rfc7516_example_size() {
    let kek = b"0123456789abcdef0123456789abcdef";
    let payload = b"Live long and prosper.";

    let jwe = Jwe::encrypt(payload)
        .algorithm(KeyManagement::A256Kw)
        .content_encryption(ContentEncryption::A256Gcm)
        .encrypt(kek)
        .unwrap();

    let parts: Vec<&str> = jwe.as_str().split('.').collect();
    assert_eq!(parts.len(), 5);
    assert!(!parts[0].is_empty());
    assert!(!parts[1].is_empty());
    assert!(!parts[2].is_empty());
    assert!(!parts[3].is_empty());
    assert!(!parts[4].is_empty());
}