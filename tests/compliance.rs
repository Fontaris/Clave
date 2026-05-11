use clave::prelude::*;
use base64::Engine;

const RFC_TOKEN_TIME: u64 = 1300819300;

#[test]
fn rfc7515_a1_hs256() {
    let key_b64 = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
    let key_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(key_b64)
        .unwrap();
    let key = SharedKey::<Hs256>::from(&key_bytes);

    let token = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    let result = Token::verify(token)
        .compat()
        .testing_now(RFC_TOKEN_TIME)
        .key(&key)
        .accept::<NoClaims>()
        .expect("RFC 7515 A.1 vector failed");

    assert_eq!(result.claims().iss, Some("joe".into()));
}

#[test]
fn rfc7515_a2_rs256_roundtrip() {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;

    let private_key = RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
    let der = private_key.to_pkcs8_der().unwrap();

    let key = SecretKey::<Rs256>::from_der(der.as_bytes());
    let token = Token::issue(
        ClaimBuilder::new().expires_in(3600).issuer("joe"),
    )
    .sign(&key)
    .expect("RSA signing failed");

    let pub_key = key.public().expect("public key derivation failed");

    let result = Token::verify(&token)
        .key(&pub_key)
        .accept::<NoClaims>()
        .expect("RSA verification failed");

    assert_eq!(result.claims().iss, Some("joe".into()));
}

#[test]
fn rfc7515_a3_es256() {
    let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

    let x_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(x).unwrap();
    let y_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(y).unwrap();

    let mut enc = vec![0x04u8];
    enc.extend_from_slice(&x_bytes);
    enc.extend_from_slice(&y_bytes);

    let key = PublicKey::<Es256>::from_bytes(&enc);

    let token = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    let result = Token::verify(token)
        .compat()
        .testing_now(RFC_TOKEN_TIME)
        .key(&key)
        .accept::<NoClaims>()
        .expect("RFC 7515 A.3 vector failed");

    assert_eq!(result.claims().iss, Some("joe".into()));
}