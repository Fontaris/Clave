use clave::prelude::*;

#[test]
fn algorithm_whitelist_accepts() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("whitelist"),
    )
    .sign(&key)
    .unwrap();

    Token::verify(&token)
        .algorithms(&["HS256"])
        .key(&key)
        .accept::<NoClaims>()
        .expect("whitelist should accept HS256");
}

#[test]
fn algorithm_whitelist_rejects() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("whitelist-reject"),
    )
    .sign(&key)
    .unwrap();

    let err = Token::verify(&token)
        .algorithms(&["RS256"])
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should reject HS256 when only RS256 whitelisted");
    assert!(matches!(err, clave::Error::AlgorithmNotAllowed));
}

#[test]
fn algorithm_whitelist_multi_accepts() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("multi"),
    )
    .sign(&key)
    .unwrap();

    Token::verify(&token)
        .algorithms(&["HS256", "HS384", "RS256"])
        .key(&key)
        .accept::<NoClaims>()
        .expect("should accept HS256 from multi-algorithm whitelist");
}