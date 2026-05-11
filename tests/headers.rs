use clave::prelude::*;
use base64::Engine;

#[test]
fn key_id_roundtrip() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!")
        .with_kid("my-key-v1");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("grace"),
    )
    .sign(&key)
    .expect("signing failed");

    let result = Token::verify(&token)
        .key_id("my-key-v1")
        .key(&key)
        .accept::<NoClaims>()
        .expect("verification with kid failed");

    assert_eq!(result.claims().sub, Some("grace".into()));
}

#[test]
fn require_typ_passes() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("typ-test"),
    )
    .sign(&key)
    .expect("signing failed");

    Token::verify(&token)
        .require_typ("JWT")
        .key(&key)
        .accept::<NoClaims>()
        .expect("require_typ JWT should pass");
}

#[test]
fn require_typ_rejects() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("typ-reject"),
    )
    .sign(&key)
    .expect("signing failed");

    let err = Token::verify(&token)
        .require_typ("JOSE")
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should reject typ mismatch");
    assert!(matches!(err, clave::Error::HeaderValidation(_)));
}

#[test]
fn forbid_crit_rejects_crit_header() {
    use hmac::Mac;

    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let header = serde_json::json!({
        "alg": "HS256",
        "typ": "JWT",
        "crit": ["http://example.com/Ext"],
    });
    let claims = serde_json::json!({
        "sub": "crit-test",
        "exp": 9999999999u64,
    });
    let hdr_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).unwrap());
    let claims_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{hdr_b64}.{claims_b64}");

    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.to_bytes())
        .expect("HMAC key");
    mac.update(signing_input.as_bytes());
    let sig = mac.finalize().into_bytes().to_vec();
    let token = format!("{signing_input}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig));

    let err = Token::verify(&token)
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should reject unknown crit extension");
    assert!(matches!(err, clave::Error::CriticalExtension(_)));

    let err2 = Token::verify(&token)
        .forbid_crit()
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("forbid_crit should reject crit header");
    assert!(matches!(err2, clave::Error::HeaderValidation(_)));
}

#[test]
fn require_cty_rejects_missing() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("cty-test"),
    )
    .sign(&key)
    .expect("signing failed");

    let err = Token::verify(&token)
        .require_cty("JWT")
        .key(&key)
        .accept::<NoClaims>()
        .expect_err("should reject missing cty");
    assert!(matches!(err, clave::Error::HeaderValidation(_)));
}

#[test]
fn header_jku_roundtrip() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("header-jku"),
    )
    .jku("https://example.com/jwks.json")
    .sign(&key)
    .expect("signing failed");

    let parts: Vec<&str> = token.split('.').collect();
    let hdr_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0]).unwrap();
    let hdr: serde_json::Value = serde_json::from_slice(&hdr_bytes).unwrap();
    assert_eq!(hdr["jku"], "https://example.com/jwks.json");
    assert_eq!(hdr["typ"], "JWT");
}