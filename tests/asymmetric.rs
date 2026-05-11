use clave::prelude::*;
use rand_core::OsRng;

#[test]
fn rs256_sign_and_verify() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Rs256>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("rsa256"),
    )
    .sign(&key)
    .expect("RS256 signing failed");

    let pub_key = key.public().expect("public key derivation failed");
    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("RS256 verification failed");

    assert_eq!(result.claims().sub, Some("rsa256".into()));
}

#[test]
fn rs384_sign_and_verify() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Rs384>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("rsa384"),
    )
    .sign(&key)
    .expect("RS384 signing failed");

    let pub_key = key.public().expect("public key derivation failed");
    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("RS384 verification failed");

    assert_eq!(result.claims().sub, Some("rsa384".into()));
}

#[test]
fn rs512_sign_and_verify() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Rs512>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("rsa512"),
    )
    .sign(&key)
    .expect("RS512 signing failed");

    let pub_key = key.public().expect("public key derivation failed");
    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("RS512 verification failed");

    assert_eq!(result.claims().sub, Some("rsa512".into()));
}

#[test]
fn ps256_sign_and_verify() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Ps256>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("psa256"),
    )
    .sign(&key)
    .expect("PS256 signing failed");

    let pub_key = key.public().expect("public key derivation failed");
    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("PS256 verification failed");

    assert_eq!(result.claims().sub, Some("psa256".into()));
}

#[test]
fn ps384_sign_and_verify() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Ps384>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("psa384"),
    )
    .sign(&key)
    .expect("PS384 signing failed");

    let pub_key = key.public().expect("public key derivation failed");
    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("PS384 verification failed");

    assert_eq!(result.claims().sub, Some("psa384".into()));
}

#[test]
fn ps512_sign_and_verify() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Ps512>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("psa512"),
    )
    .sign(&key)
    .expect("PS512 signing failed");

    let pub_key = key.public().expect("public key derivation failed");
    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("PS512 verification failed");

    assert_eq!(result.claims().sub, Some("psa512".into()));
}

#[test]
fn es256_sign_and_verify() {
    let key = SecretKey::<Es256>::generate();
    let pub_key = key.public().unwrap();

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("es256"),
    )
    .sign(&key)
    .expect("ES256 signing failed");

    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("ES256 verification failed");

    assert_eq!(result.claims().sub, Some("es256".into()));
}

#[test]
fn es384_sign_and_verify() {
    use p384::pkcs8::EncodePrivateKey;

    let private_key = p384::SecretKey::random(&mut OsRng);
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Es384>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("es384"),
    )
    .sign(&key)
    .expect("ES384 signing failed");

    let pub_key = key.public().expect("public key derivation failed");
    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("ES384 verification failed");

    assert_eq!(result.claims().sub, Some("es384".into()));
}

#[test]
fn es256k_sign_and_verify() {
    use k256::pkcs8::EncodePrivateKey;

    let private_key = k256::SecretKey::random(&mut OsRng);
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Es256k>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("es256k"),
    )
    .sign(&key)
    .expect("ES256K signing failed");

    let pub_key = key.public().expect("public key derivation failed");
    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("ES256K verification failed");

    assert_eq!(result.claims().sub, Some("es256k".into()));
}

#[test]
fn ed25519_sign_and_verify() {
    let secret = SecretKey::<Ed25519>::generate();
    let public = secret.public().unwrap();

    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).subject("alice"),
    )
    .sign(&secret)
    .unwrap();

    let result = Token::verify(&token)
        .key(&public)
        .accept::<NoClaims>()
        .unwrap();

    assert_eq!(result.claims().sub, Some("alice".into()));
}