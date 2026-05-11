use clave::prelude::*;

#[test]
fn auto_generated_key_roundtrip() {
    let key = SharedKey::<Hs256>::generate();

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("generated"),
    )
    .sign(&key)
    .expect("signing failed");

    let result = Token::verify(&token)
        .key(&key)
        .accept::<NoClaims>()
        .expect("verification failed");

    assert_eq!(result.claims().sub, Some("generated".into()));
}

#[test]
fn password_based_key() {
    let key = SharedKey::<Hs256>::from_password(b"my-password", b"my-salt");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("pbkdf2"),
    )
    .sign(&key)
    .expect("signing failed");

    let result = Token::verify(&token)
        .key(&key)
        .accept::<NoClaims>()
        .expect("verification failed");

    assert_eq!(result.claims().sub, Some("pbkdf2".into()));
}

#[test]
fn jwk_thumbprint() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let thumbprint = key.to_thumbprint().expect("thumbprint should succeed");

    let key2 = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let thumbprint2 = key2.to_thumbprint().expect("thumbprint should succeed");

    assert_eq!(thumbprint, thumbprint2);
}

#[test]
fn rsa_thumbprint() {
    use rand_core::OsRng;
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let rsa_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = rsa_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Rs256>::from_der(der.as_bytes());
    let pub_key = key.public().unwrap();

    let thumb = pub_key.to_thumbprint().unwrap();
    assert!(!thumb.is_empty());
}

#[test]
fn kid_derived_from_thumbprint() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!")
        .with_kid_derived()
        .expect("kid derivation should succeed");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("kid-der"),
    )
    .sign(&key)
    .expect("signing failed");

    let kid = key.kid().unwrap().to_string();
    Token::verify(&token)
        .key_id(&kid)
        .key(&key)
        .accept::<NoClaims>()
        .expect("verification with derived kid failed");
}

#[test]
fn rsa_components_roundtrip() {
    use rand_core::OsRng;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::RsaPrivateKey;

    let rsa_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let pub_key = rsa_key.to_public_key();
    let spki_der = pub_key.to_public_key_der().unwrap();

    let key = PublicKey::<Rs256>::from_bytes(spki_der.as_ref());
    let (n, e) = key.to_components().unwrap();
    assert!(!n.is_empty());
    assert!(!e.is_empty());

    let rebuilt = PublicKey::<Rs256>::from_components(&n, &e).unwrap();
    let (n2, e2) = rebuilt.to_components().unwrap();
    assert_eq!(n, n2);
    assert_eq!(e, e2);
}

#[test]
fn supported_algorithms_check() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("algs"),
    )
    .sign(&key)
    .unwrap();

    let meta = Token::peek(&token).unwrap();
    assert_eq!(meta.alg, "HS256");
}