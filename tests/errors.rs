use clave::prelude::*;
use rand_core::OsRng;

#[test]
fn malformed_token_rejected() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");

    let err = Token::verify("not-a-jwt")
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should reject malformed token");

    assert!(matches!(err, clave::Error::MalformedToken));
}

#[test]
fn tampered_signature_detected() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("ivan"),
    )
    .sign(&key)
    .expect("signing failed");

    let idx = token.rfind('.').unwrap();
    let tampered = format!("{}.{}", &token[..idx], "AAA");

    let err = Token::verify(&tampered)
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should detect tampered signature");

    assert!(matches!(err, clave::Error::InvalidTag));
}

#[test]
fn wrong_key_fails() {
    let signing_key = SharedKey::<Hs256>::from(b"signing-key-at-least-32-bytes!!!x");
    let wrong_key = SharedKey::<Hs256>::from(b"wrong-key-also-long-enough-32bytes");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("judy"),
    )
    .sign(&signing_key)
    .expect("signing failed");

    let err = Token::verify(&token)
        .key(&wrong_key)
        .accept::<NoClaims>()
        .expect_err("should reject wrong key");

    assert!(matches!(err, clave::Error::InvalidTag));
}

#[test]
fn rsa_wrong_key_fails() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let k1 = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let k2 = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();

    let key = SecretKey::<Rs256>::from_der(k1.to_pkcs8_der().unwrap().as_bytes());
    let wrong_pub = SecretKey::<Rs256>::from_der(k2.to_pkcs8_der().unwrap().as_bytes())
        .public().unwrap();

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("rsa-wrong"),
    )
    .sign(&key)
    .expect("signing failed");

    let err = Token::verify(&token)
        .key(&wrong_pub)
        .accept::<NoClaims>()
        .expect_err("should reject wrong RSA key");

    assert!(matches!(err, clave::Error::InvalidSignature));
}

#[test]
fn ecdsa_wrong_key_fails() {
    use p384::pkcs8::EncodePrivateKey;

    let k1 = p384::SecretKey::random(&mut OsRng);
    let k2 = p384::SecretKey::random(&mut OsRng);

    let key = SecretKey::<Es384>::from_der(k1.to_pkcs8_der().unwrap().as_bytes());
    let wrong_pub = SecretKey::<Es384>::from_der(k2.to_pkcs8_der().unwrap().as_bytes())
        .public().unwrap();

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("ecdsa-wrong"),
    )
    .sign(&key)
    .expect("signing failed");

    let err = Token::verify(&token)
        .key(&wrong_pub)
        .accept::<NoClaims>()
        .expect_err("should reject wrong ECDSA key");

    assert!(matches!(err, clave::Error::InvalidSignature));
}

#[test]
fn dangerous_decode_malformed() {
    let err = Token::decode_unverified::<NoClaims>("bad-token")
        .expect_err("should reject malformed token");
    assert!(matches!(err, clave::Error::MalformedToken));
}