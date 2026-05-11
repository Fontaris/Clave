use clave::prelude::*;
use clave::jws::{Jws, JwsRaw};

#[test]
fn jws_raw_roundtrip() {
    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let payload = b"hello jws world";

    let token = JwsRaw::sign(payload, &key).expect("JWS signing failed");
    assert!(!token.is_empty());
    assert!(token.contains('.'));

    let (header, decoded) = JwsRaw::verify(&token, &key).expect("JWS verification failed");
    assert_eq!(header.alg, "HS256");
    assert_eq!(decoded, payload);
}

#[test]
fn jws_typed_roundtrip() {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct TestPayload {
        data: String,
        count: u32,
    }

    let payload = TestPayload { data: "hello".into(), count: 42 };
    let key = SharedKey::<Hs256>::from(b"jws-typed-key-at-least-32-bytes!!");

    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let token = JwsRaw::sign(&payload_bytes, &key).unwrap();

    let jws: Jws<TestPayload> = Jws::from_str(&token).unwrap();
    let (_, decoded) = jws.verify(&key).unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn jws_raw_wrong_key_rejected() {
    let key1 = SharedKey::<Hs256>::from(b"signing-key-at-least-32-bytes!!!");
    let key2 = SharedKey::<Hs256>::from(b"other-key-xx-at-least-32-bytes!!!");

    let token = JwsRaw::sign(b"test", &key1).unwrap();
    let err = JwsRaw::verify(&token, &key2).unwrap_err();
    assert!(matches!(err, clave::Error::InvalidTag));
}

#[test]
fn jws_raw_asymmetric() {
    let secret = SecretKey::<Ed25519>::generate();
    let public = secret.public().unwrap();

    let token = JwsRaw::sign(b"asymmetric jws", &secret).unwrap();
    let (_, decoded) = JwsRaw::verify(&token, &public).unwrap();
    assert_eq!(decoded, b"asymmetric jws");
}

#[test]
fn jws_raw_rs256() {
    use rand_core::OsRng;
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Rs256>::from_der(der.as_bytes());
    let pub_key = key.public().unwrap();

    let token = JwsRaw::sign(b"rs256 jws", &key).unwrap();
    let (_, decoded) = JwsRaw::verify(&token, &pub_key).unwrap();
    assert_eq!(decoded, b"rs256 jws");
}

#[test]
fn jws_from_str_and_verify() {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct Msg { text: String }

    let key = SharedKey::<Hs256>::from(b"my-secret-key-at-least-32-bytes!");
    let payload = Msg { text: "hi".into() };
    let json = serde_json::to_vec(&payload).unwrap();

    let token = JwsRaw::sign(&json, &key).unwrap();
    let jws: Jws<Msg> = Jws::from_str(&token).unwrap();
    let (_, decoded) = jws.verify(&key).unwrap();
    assert_eq!(decoded, payload);
}