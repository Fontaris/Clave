use clave::prelude::*;

#[test]
fn hs256_sign_and_verify() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600)
            .subject("alice")
            .issuer("clave-test"),
    )
    .sign(&key)
    .expect("signing failed");

    let result = Token::verify(&token)
        .issuer("clave-test")
        .key(&key)
        .accept::<NoClaims>()
        .expect("verification failed");

    assert_eq!(result.claims().sub, Some("alice".into()));
}

#[test]
fn hs384_sign_and_verify() {
    let key = SharedKey::<Hs384>::from(b"my-secret-key-48-bytes-min-for-HS384-algorithm!!");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600)
            .subject("bob")
            .issuer("clave-test"),
    )
    .sign(&key)
    .expect("signing failed");

    let result = Token::verify(&token)
        .issuer("clave-test")
        .key(&key)
        .accept::<NoClaims>()
        .expect("verification failed");

    assert_eq!(result.claims().sub, Some("bob".into()));
}

#[test]
fn hs512_sign_and_verify() {
    let key = SharedKey::<Hs512>::from(b"my-secret-key-min-64-bytes-for-HS512-algorithm-testing-here!!!!!");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600)
            .subject("carol")
            .issuer("clave-test"),
    )
    .sign(&key)
    .expect("signing failed");

    let result = Token::verify(&token)
        .issuer("clave-test")
        .key(&key)
        .accept::<NoClaims>()
        .expect("verification failed");

    assert_eq!(result.claims().sub, Some("carol".into()));
}

#[test]
fn blake2b_sign_and_verify() {
    let key = SharedKey::<Blake2b>::from(b"blake2b-key-16-b!");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600)
            .subject("blake")
            .issuer("clave-test"),
    )
    .sign(&key)
    .expect("BLAKE2B signing failed");

    let result = Token::verify(&token)
        .issuer("clave-test")
        .key(&key)
        .accept::<NoClaims>()
        .expect("BLAKE2B verification failed");

    assert_eq!(result.claims().sub, Some("blake".into()));
}