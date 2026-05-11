use clave::prelude::*;

#[test]
fn expired_token_rejected() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let token = Token::issue(
        ClaimBuilder::new()
            .subject("eve")
            .expires_at(now - 1),
    )
    .sign(&key)
    .expect("signing failed");

    let err = Token::verify(&token)
        .leeway(0)
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should have rejected expired token");

    match err {
        clave::Error::ExpiredToken => {}
        other => panic!("wrong error type: {other}"),
    }
}

#[test]
fn audience_verification() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600)
            .subject("fred")
            .audience("api.clave.dev"),
    )
    .sign(&key)
    .expect("signing failed");

    Token::verify(&token)
        .audience("api.clave.dev")
        .key(&key)
        .accept::<NoClaims>()
        .expect("should accept correct audience");

    let err = Token::verify(&token)
        .audience("wrong-audience")
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should reject wrong audience");

    assert!(matches!(err, clave::Error::AudienceMismatch));
}

#[test]
fn audience_required_when_present_in_token() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let token = Token::issue(
        ClaimBuilder::new()
            .audience("myapp")
            .expires_in(3600),
    )
    .sign(&key)
    .expect("sign");

    let err = Token::verify(&token)
        .leeway(999999)
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("must reject aud when not configured in verification");
    assert!(err.to_string().contains("aud"));
}

#[test]
fn nonce_verification() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");

    let nonce = "unique-nonce-123";

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600)
            .subject("heidi")
            .nonce(nonce),
    )
    .sign(&key)
    .expect("signing failed");

    Token::verify(&token)
        .nonce(nonce)
        .key(&key)
        .accept::<NoClaims>()
        .expect("should accept correct nonce");

    let err = Token::verify(&token)
        .nonce("wrong-nonce")
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should reject wrong nonce");

    assert!(matches!(err, clave::Error::NonceMismatch));
}

#[test]
fn iat_claim_roundtrip() {
    let key = SharedKey::<Hs256>::from(b"test-key-32-bytes-min-for-HS256-algo!");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let token = Token::issue(
        ClaimBuilder::new()
            .expires_in(3600)
            .issued_at(now)
            .subject("iat-test"),
    )
    .sign(&key)
    .expect("signing");

    let result = Token::verify(&token)
        .key(&key)
        .accept::<NoClaims>()
        .expect("verify with iat");

    assert_eq!(result.claims().iat, Some(now));
}

#[test]
fn nbf_claim_future_rejected() {
    let key = SharedKey::<Hs256>::from(b"test-key-32-bytes-min-for-HS256-algo!");
    let future = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() + 3600;

    let token = Token::issue(
        ClaimBuilder::new()
            .expires_in(7200)
            .not_before(future)
            .subject("nbf-test"),
    )
    .sign(&key)
    .expect("signing");

    let err = Token::verify(&token)
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should reject future nbf");

    assert!(matches!(err, clave::Error::TokenNotYetValid));
}

#[test]
fn float_timestamp_exp_accepted() {
    let json = r#"{"exp":1732000000.0}"#;
    let claims: Claims<NoClaims> = serde_json::from_str(json)
        .expect("float exp should deserialize");
    assert_eq!(claims.exp, Some(1732000000));
}

#[test]
fn integer_timestamp_still_works() {
    let json = r#"{"exp":1732000000}"#;
    let claims: Claims<NoClaims> = serde_json::from_str(json)
        .expect("integer exp should deserialize");
    assert_eq!(claims.exp, Some(1732000000));
}

#[test]
fn missing_timestamp_is_none() {
    let json = r#"{"sub":"test"}"#;
    let claims: Claims<NoClaims> = serde_json::from_str(json).unwrap();
    assert!(claims.exp.is_none());
    assert!(claims.nbf.is_none());
    assert!(claims.iat.is_none());
}