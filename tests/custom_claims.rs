use clave::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct UserClaims {
    user_id: u64,
    role: String,
}

#[test]
fn custom_claims_roundtrip() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let custom = UserClaims { user_id: 42, role: "admin".into() };

    let token = Token::issue(
        ClaimBuilder::with_custom(custom)
            .subject("dave")
            .expires_in(7200),
    )
    .sign(&key)
    .expect("signing failed");

    let result = Token::verify(&token)
        .key(&key)
        .accept::<UserClaims>()
        .expect("verification failed");

    assert_eq!(result.claims().sub, Some("dave".into()));
    assert_eq!(result.claims().custom.user_id, 42);
    assert_eq!(result.claims().custom.role, "admin");
}