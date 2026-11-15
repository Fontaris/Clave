#![cfg(feature = "rust-crypto")]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use clave::{jws::{Jws, JwsRaw}, key::Salt, prelude::*};
use hmac::{Hmac, Mac};
use sha2::Sha256;

macro_rules! roundtrip {
    ($name:ident, $alg:ty) => {
        #[test]
        fn $name() {
            let signer = SharedKey::<$alg>::generate_with_salt();
            let mut verifier = SharedKey::<$alg>::from_bytes(signer.to_bytes()).unwrap();
            verifier.attach_salt(signer.verifier_salt().unwrap());
            let token = Token::issue(ClaimBuilder::new().expires_in(3600)).sign(&signer).unwrap();
            Token::verify(&token).key(&signer).accept::<NoClaims>().unwrap();
            Token::verify(&token).key(&verifier).accept::<NoClaims>().unwrap();
            assert!(Token::issue(ClaimBuilder::new().expires_in(3600)).sign(&verifier).is_err());
            assert!(JwsRaw::sign(b"payload", &verifier).is_err());
            let raw = JwsRaw::sign(br#"{"answer":42}"#, &signer).unwrap();
            assert_eq!(JwsRaw::verify(&raw, &verifier).unwrap().1, br#"{"answer":42}"#);
            let typed = Jws::<serde_json::Value>::from_str(&raw).unwrap();
            assert_eq!(typed.verify(&verifier).unwrap().1["answer"], 42);
            let plain = SharedKey::<$alg>::from_bytes(signer.to_bytes()).unwrap();
            assert!(Token::verify(&token).key(&plain).accept::<NoClaims>().is_err());
            let old_jws = JwsRaw::sign(b"old unsalted payload", &plain).unwrap();
            assert!(JwsRaw::verify(&old_jws, &verifier).is_err());
        }
    }
}
roundtrip!(salted_hs256, Hs256);
roundtrip!(salted_hs384, Hs384);
roundtrip!(salted_hs512, Hs512);
roundtrip!(salted_blake2b, Blake2b);

fn derive(base: &[u8], salt: &[u8], info: &[u8]) -> Vec<u8> {
    let mut result = vec![0; base.len()];
    hkdf::Hkdf::<Sha256>::new(Some(salt), base).expand(info, &mut result).unwrap();
    result
}
fn signed(header: serde_json::Value, key: &[u8]) -> String {
    let input = format!("{}.{}", B64.encode(serde_json::to_vec(&header).unwrap()),
        B64.encode(br#"{"sub":"fixture","exp":4102444800}"#));
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(input.as_bytes());
    format!("{input}.{}", B64.encode(mac.finalize().into_bytes()))
}
#[test]
fn legacy_signer_jwt_derivation_is_preserved() {
    let base = [7; 32]; let salt = [9; 32];
    let mut signer = SharedKey::<Hs256>::from_bytes(&base).unwrap();
    signer.attach_salt(Salt::signer(salt.to_vec()));
    let mut verifier = SharedKey::<Hs256>::from_bytes(&base).unwrap();
    verifier.attach_salt(signer.verifier_salt().unwrap());
    // Independent construction using the 1.0.0 signing derivation.
    let derived = derive(&base, &salt, b"clave-jwt-sign");
    let token = signed(serde_json::json!({"alg":"HS256","typ":"JWT","salt":B64.encode(salt)}), &derived);
    Token::verify(&token).key(&signer).accept::<NoClaims>().unwrap();
    Token::verify(&token).key(&verifier).accept::<NoClaims>().unwrap();
    // The base key plus public salt suffices to create a valid MAC.
    // This explicitly prevents regression to a false verifier-only security claim.
    let forged_by_base_key_holder = signed(
        serde_json::json!({"alg":"HS256","typ":"JWT","salt":B64.encode(salt)}),
        &derive(verifier.to_bytes(), &salt, b"clave-jwt-sign"));
    Token::verify(&forged_by_base_key_holder).key(&verifier).accept::<NoClaims>().unwrap();
}
#[test]
fn untrusted_header_never_selects_an_unconfigured_key() {
    let base = [7; 32]; let salt = [9; 32]; let wrong = [8; 32];
    let mut signer = SharedKey::<Hs256>::from_bytes(&base).unwrap();
    signer.attach_salt(Salt::signer(salt.to_vec()));
    let mut verifier = SharedKey::<Hs256>::from_bytes(&base).unwrap();
    verifier.attach_salt(signer.verifier_salt().unwrap());
    let cases = [
        (serde_json::json!({"alg":"HS256","typ":"JWT"}), base.to_vec()),
        (serde_json::json!({"alg":"HS256","typ":"JWT","salt":B64.encode(wrong)}),
         derive(&base, &wrong, b"clave-jwt-sign")),
        (serde_json::json!({"alg":"HS256","typ":"JWT","salt":B64.encode(salt)}), base.to_vec()),
        (serde_json::json!({"alg":"HS256","typ":"JWT","salt":"!".repeat(43)}), base.to_vec()),
        (serde_json::json!({"alg":"HS256","typ":"JWT","salt":""}), base.to_vec()),
        (serde_json::json!({"alg":"HS256","typ":"JWT","salt":"A".repeat(10000)}), base.to_vec()),
        (serde_json::json!({"alg":"HS384","typ":"JWT","salt":B64.encode(salt)}), derive(&base,&salt,b"clave-jwt-sign")),
    ];
    for (header,key) in cases {
        let token = signed(header, &key);
        assert!(Token::verify(&token).key(&signer).accept::<NoClaims>().is_err());
        assert!(Token::verify(&token).key(&verifier).accept::<NoClaims>().is_err());
        assert!(JwsRaw::verify(&token,&verifier).is_err());
        assert!(Jws::<serde_json::Value>::from_str(&token).unwrap().verify(&verifier).is_err());
    }
}
#[test]
fn jwks_rejects_salt_instead_of_raw_key_fallback() {
    let key = SharedKey::<Hs256>::generate();
    let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys":[key.to_jwk()]})).unwrap();
    let token = signed(serde_json::json!({"alg":"HS256","typ":"JWT","salt":B64.encode([9;32])}), key.to_bytes());
    assert!(matches!(Token::verify(&token).jwks(&jwks).accept::<NoClaims>(), Err(clave::Error::HeaderValidation(_))));
    assert!(Token::verify(&token).key(&key).accept::<NoClaims>().is_err());
}
#[test]
fn wrong_base_and_payload_tampering_are_rejected() {
    let signer = SharedKey::<Hs256>::generate_with_salt();
    let mut wrong = SharedKey::<Hs256>::generate();
    wrong.attach_salt(signer.verifier_salt().unwrap());
    let token = Token::issue(ClaimBuilder::new().expires_in(3600)).sign(&signer).unwrap();
    assert!(Token::verify(&token).key(&wrong).accept::<NoClaims>().is_err());
    let parts: Vec<_> = token.split('.').collect();
    let altered = format!("{}.{}.{}", parts[0], B64.encode(br#"{"sub":"changed","exp":4102444800}"#),parts[2]);
    assert!(Token::verify(&altered).key(&signer).accept::<NoClaims>().is_err());
}


#[test]
fn explicit_kid_override_is_not_ignored() {
    let key = SharedKey::<Hs256>::generate().with_kid("configured");
    let token = Token::issue(ClaimBuilder::new().expires_in(3600)).sign(&key).unwrap();
    assert!(Token::verify(&token).key_id("different").key(&key).accept::<NoClaims>().is_err());
    Token::verify(&token).key_id("configured").key(&key).accept::<NoClaims>().unwrap();
}
#[test]
fn jws_checks_configured_kid() {
    let signer = SharedKey::<Hs256>::generate().with_kid("one");
    let verifier = SharedKey::<Hs256>::from_bytes(signer.to_bytes()).unwrap().with_kid("two");
    let token = JwsRaw::sign(br#"{"a":1}"#, &signer).unwrap();
    assert!(JwsRaw::verify(&token,&verifier).is_err());
    assert!(Jws::<serde_json::Value>::from_str(&token).unwrap().verify(&verifier).is_err());
}
#[test]
fn oversized_key_and_salt_configuration_does_not_panic() {
    assert!(SharedKey::<Hs256>::from_bytes(&vec![1;8161]).is_err());
    assert!(SharedKey::<Blake2b>::from_bytes(&[1;65]).is_err());
    let mut signer=SharedKey::<Hs256>::generate();
    signer.attach_salt(Salt::signer(vec![1;8161]));
    assert!(signer.verifier_salt().is_none());
    assert!(Token::issue(ClaimBuilder::new().expires_in(3600)).sign(&signer).is_err());
    assert!(JwsRaw::sign(b"payload",&signer).is_err());
    let mut verifier=SharedKey::<Hs256>::generate();
    verifier.attach_salt(Salt::verifier(vec![1;8161]));
    let token=signed(serde_json::json!({"alg":"HS256","typ":"JWT","salt":B64.encode(vec![1;8161])}),&[1;32]);
    assert!(Token::verify(&token).key(&verifier).accept::<NoClaims>().is_err());
}



#[test]
fn resolver_accepts_plain_token_but_rejects_salt_downgrade() {
    struct Resolver(Vec<u8>);
    impl clave::key::KeyResolver for Resolver {
        fn resolve(&self, alg: &str, _: Option<&str>) -> clave::Result<clave::key::ResolvedKey> {
            if alg != "HS256" { return Err(clave::Error::UnsupportedAlgorithm(alg.into())); }
            Ok(clave::key::ResolvedKey::from_raw(self.0.clone(), None))
        }
    }
    let key = [3;32];
    let resolver = Resolver(key.to_vec());
    let plain = signed(serde_json::json!({"alg":"HS256","typ":"JWT"}), &key);
    Token::verify(&plain).resolver(&resolver).accept::<NoClaims>().unwrap();
    let salted = signed(serde_json::json!({"alg":"HS256","typ":"JWT","salt":B64.encode([9;32])}), &key);
    assert!(matches!(Token::verify(&salted).resolver(&resolver).accept::<NoClaims>(),
        Err(clave::Error::HeaderValidation(_))));
}
