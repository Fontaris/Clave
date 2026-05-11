# Clave

[![crates.io](https://img.shields.io/badge/crates.io-clave-1.0.0-orange)](https://crates.io/crates/clave)
[![license](https://img.shields.io/badge/license-MIT-blue)](https://opensource.org/licenses/MIT)
[![msrv](https://img.shields.io/badge/MSRV-1.88-blueviolet)](https://blog.rust-lang.org/2025/08/07/Rust-1.88.0.html)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-success)](https://doc.rust-lang.org/stable/reference/attributes/type_system.html)

> 📖 [中文版](README.md)

**Clave** (Spanish for "key") is a modern, secure, high-performance JWT library for Rust. **Algorithm mistakes are caught at compile time**, not at runtime.

---

## Feature Overview

| Category | Support |
|----------|---------|
| **Signing Algorithms** | HS256 / HS384 / HS512 / Ed25519 / ES256 / ES384 / ES256K (secp256k1) / RS256 / RS384 / RS512 / PS256 / PS384 / PS512 / BLAKE2B — **14 total** |
| **Token Issuance** | `Token::issue()` + `.sign(&key)` builder API |
| **Token Verification** | `Token::verify()` with claims validation, algorithm whitelist, anti-replay |
| **JWE Encryption** | AES-KW / RSA-OAEP / ECDH-ES / ECDH-ES+AES-KW — **optional feature** |
| **JWK** | JWK Set (`JwkSet`) automatic key resolution + JWK import/export |
| **JWK Thumbprint** | RFC 7638 + auto-derived `kid` |
| **PEM** | PEM encoding/decoding for all key types |
| **Salted Keys** | HKDF-derived signer/verifier key separation |
| **HKDF Derivation** | Password-to-key derivation |
| **Algorithm Whitelist** | Restrict accepted algorithms to prevent confusion attacks |
| **Custom Validator** | `.validate()` hook for arbitrary claims checks |
| **Compile-Time Safety** | Algorithm encoded in key type parameter |
| **Zeroize on Drop** | Secret keys zeroed in memory on scope exit |
| **FIPS Compliant** | AWS-LC crypto backend (**optional feature**) |
| **No unsafe** | `#![forbid(unsafe_code)]` |
| **Anti-Replay** | nonce / max_age / reject_before |

---

## Quick Start

```toml
[dependencies]
clave = "1.0"
```

### HS256 Symmetric

```rust
use clave::prelude::*;

let key = SharedKey::<Hs256>::from(b"my-secret-key-32-bytes!");

let token = Token::issue(
    ClaimBuilder::expires_in(3600).subject("user:42").issuer("myapp"),
).sign(&key).unwrap();

let claims = Token::verify(&token)
    .key(&key)
    .issuer("myapp")
    .accept::<NoClaims>()
    .unwrap();

println!("Subject: {:?}", claims.claims().sub);
```

### Ed25519 Asymmetric

```rust
use clave::prelude::*;

let secret = SecretKey::<Ed25519>::generate();
let public = secret.public().unwrap();

let token = Token::issue(
    ClaimBuilder::expires_in(3600).subject("alice"),
).sign(&secret).unwrap();

Token::verify(&token).key(&public).accept::<NoClaims>().unwrap();
```

---

## Supported Algorithms

### Symmetric

| Algorithm | Type Marker | Min Key Length |
|-----------|-------------|:--------------:|
| **HS256** | `Hs256` | 32 bytes |
| **HS384** | `Hs384` | 48 bytes |
| **HS512** | `Hs512` | 64 bytes |
| **BLAKE2B** | `Blake2b` | 16 bytes |

### Asymmetric

| Algorithm | Marker | Private Key | Public Key |
|-----------|--------|-------------|------------|
| **Ed25519** | `Ed25519` | `SecretKey<Ed25519>` | `PublicKey<Ed25519>` |
| **ES256** (P-256) | `Es256` | `SecretKey<Es256>` | `PublicKey<Es256>` |
| **ES384** (P-384) | `Es384` | `SecretKey<Es384>` | `PublicKey<Es384>` |
| **ES256K** (secp256k1) | `Es256k` | `SecretKey<Es256k>` | `PublicKey<Es256k>` |
| **RS256** (RSA 2048+) | `Rs256` | `SecretKey<Rs256>` | `PublicKey<Rs256>` |
| **RS384** | `Rs384` | `SecretKey<Rs384>` | `PublicKey<Rs384>` |
| **RS512** | `Rs512` | `SecretKey<Rs512>` | `PublicKey<Rs512>` |
| **PS256** (RSA-PSS) | `Ps256` | `SecretKey<Ps256>` | `PublicKey<Ps256>` |
| **PS384** | `Ps384` | `SecretKey<Ps384>` | `PublicKey<Ps384>` |
| **PS512** | `Ps512` | `SecretKey<Ps512>` | `PublicKey<Ps512>` |

---

## Key Operations

### Creation

```rust
use clave::prelude::*;

// Symmetric (with min key length check)
let key = SharedKey::<Hs256>::from(b"32byte-secret-key!!!!!!!!");   // panics if too short
let key = SharedKey::<Hs256>::from_bytes(b"32byte-secret-key!!!!!!!!")?; // returns Err

// Random generation
let key = SharedKey::<Hs256>::generate();     // 32 random bytes
let key = SharedKey::<Hs384>::generate();     // 48 random bytes
let key = SharedKey::<Hs512>::generate();     // 64 random bytes

// Key pair
let secret = SecretKey::<Ed25519>::generate();
let public = secret.public()?;
```

### Encoding

```rust
// PEM
let pem = key.to_pem();
let key = SharedKey::<Hs256>::from_pem(&pem)?;

// JWK
let jwk = key.to_jwk();
let key = SharedKey::<Hs256>::from_jwk(&jwk)?;

// JWK Thumbprint (RFC 7638)
let thumbprint = key.to_thumbprint().unwrap();
let key = key.with_kid_derived().unwrap();

// RSA public key components
let pub_key = PublicKey::<Rs256>::from_components(n_b64, e_b64)?;
let (n, e) = pub_key.to_components()?;
```

### HKDF Password Derivation

```rust
let key = SharedKey::<Hs256>::from_password(b"password", b"salt");
// HKDF-SHA256, info = "clave-jwt-key:HS256"
```

---

## Issuing Tokens

```rust
// Basic
let token = Token::issue(
    ClaimBuilder::expires_in(3600)
        .subject("user:42")
        .issuer("myapp")
        .audience("api.example.com")
        .jwt_id("unique-id"),
).sign(&key).unwrap();

// Custom Claims
#[derive(Serialize, Deserialize)]
struct MyClaims { role: String, permissions: Vec<String> }

let token = Token::issue(
    ClaimBuilder::with_custom(MyClaims {
        role: "admin".into(),
        permissions: vec!["read".into(), "write".into()],
    }).expires_in(3600).subject("user:42"),
).sign(&key).unwrap();
```

---

## Verifying Tokens

### Claims Validation

```rust
let result = Token::verify(&token).key(&key)
    .issuer("myapp")                        // validate iss
    .subject("user:42")                     // validate sub
    .audience("api")                        // validate aud (single)
    .audiences(["web", "mobile"])           // validate aud (any match)
    .nonce("expected")                      // validate nonce
    .key_id("my-key-1")                     // validate kid
    .accept::<NoClaims>()?;
```

### Time Validation

```rust
Token::verify(&token).key(&key)
    .leeway(120)                            // clock drift tolerance (default 60s)
    .reject_before(1700000000)              // reject tokens issued before this time
    .max_age(600)                           // reject tokens older than 10 min
    .require_exp(true)                      // require exp (default true)
    .require_nbf(false)                     // require nbf (default false)
    .require_iat(true)                      // require iat (default false)
    .accept::<NoClaims>()?;
```

### Algorithm Whitelist

```rust
Token::verify(&token).key(&key)
    .algorithms(&["HS256", "RS256"])
    .accept::<NoClaims>()?;
```

### Custom Validator

```rust
Token::verify(&token).key(&key)
    .validate(|claims| {
        let sub = claims.get("sub").and_then(|v| v.as_str())
            .ok_or_else(|| Error::custom("missing sub"))?;
        if sub == "banned-user" {
            return Err(Error::custom("user is blacklisted"));
        }
        Ok(())
    })
    .accept::<NoClaims>()?;
```

### Verification Profiles

```rust
Token::verify(&token).strict().key(&key).accept::<NoClaims>()?;  // strictest
Token::verify(&token).key(&key).accept::<NoClaims>()?;           // secure defaults
Token::verify(&token).compat().key(&key).accept::<NoClaims>()?;  // third-party compat
```

---

## Security

### `#![forbid(unsafe_code)]`
Zero `unsafe` blocks in the entire crate.

### Compile-Time Algorithm Safety
Algorithm confusion attacks are impossible — the algorithm is part of the key type:

```rust
// Compile error! HS256 key can't verify an RS256 token
Token::verify(&rs256_token).key(&hs256_key).accept::<NoClaims>()?;
```

### Zeroize on Drop
All key types implement `ZeroizeOnDrop` — secret bytes are overwritten in memory before deallocation.

### Weak Key Rejection
`SharedKey::from_bytes()` returns `Err(WeakKey)` when the key is shorter than the algorithm's minimum.

### Salted Keys

```rust
let signer = SharedKey::<Hs256>::generate_with_salt();
let verifier_salt = signer.verifier_salt().unwrap();  // one-way derivation

let mut verifier = SharedKey::<Hs256>::from(signer.to_bytes());
verifier.attach_salt(verifier_salt);

let token = Token::issue(ClaimBuilder::expires_in(3600)).sign(&signer).unwrap();
Token::verify(&token).key(&verifier).accept::<NoClaims>()?;
// ✅ Verifier can verify
// ❌ Verifier cannot forge
```

---

## JWK Key Resolution

```rust
let jwks: JwkSet = serde_json::from_str(jwks_json)?;
let result = Token::verify(&token).jwks(&jwks).accept::<NoClaims>()?;

let meta = Token::peek(&token)?;
let jwk = jwks.by_kid(&meta.kid.unwrap())?;
let key = SharedKey::<Hs256>::from_jwk(jwk)?;
```

---

## JWE Encryption (optional feature)

```toml
[dependencies]
clave = { version = "1.0", features = ["jwe"] }
```

```rust
use clave::prelude::*;

// AES-KW
let jwe = Jwe::encrypt(b"secret payload")
    .algorithm(KeyManagement::A256Kw)
    .content_encryption(ContentEncryption::A256Gcm)
    .encrypt(&kek)?;
let plaintext = Jwe::decrypt(&jwe.to_string())?.decrypt(&kek)?;

// ECDH-ES
Jwe::encrypt(b"payload")
    .algorithm(KeyManagement::EcdhEs(Curve::P256))
    .content_encryption(ContentEncryption::A128Gcm)
    .encrypt(&recipient_public_key_sec1)?;

// RSA-OAEP
Jwe::encrypt(b"payload")
    .algorithm(KeyManagement::RsaOaep256)
    .content_encryption(ContentEncryption::A256Gcm)
    .encrypt(&recipient_public_key_der)?;
```

---

## Token Inspection

```rust
// Peek at header (no key needed)
let meta = Token::peek(&token)?;
println!("alg={}, kid={:?}", meta.alg, meta.kid);

// Decode without verifying (debug only)
let (meta, claims) = Token::decode_unverified::<NoClaims>(&token)?;
println!("exp={:?}", claims.exp);
```

---

## AWS-LC FIPS Backend (optional feature)

```toml
[dependencies]
clave = { version = "1.0", features = ["aws-lc"] }
```

Automatically uses AWS-LC (AWS LibCrypto) for FIPS-compliant crypto. Supports HMAC / Ed25519 / ECDSA / RSA. Ideal for enterprise environments requiring **FIPS 140** compliance.

---

## Performance (HS256)

| Metric | **clave** | jsonwebtoken | jwt-simple |
|:-------|:---------:|:------------:|:----------:|
| **Sign throughput** (5.2M iters) | **2,556,684 ops/s** | 1,976,691 ops/s | 690,328 ops/s |
| **Sign latency** | **391ns** | 506ns | 1,449ns |
| **Verify throughput** (1.314M iters) | **1,058,568 ops/s** | 715,089 ops/s | 636,601 ops/s |
| **Verify latency** | **945ns** | 1,398ns | 1,571ns |

Clave's HMAC hot path bypasses the global crypto backend indirection (OnceLock + vtable dispatch + 14-way algorithm string match), calling the HMAC implementation directly.

---

## Comparison

| Dimension | **clave** | jsonwebtoken | jwt-simple |
|-----------|:---------:|:------------:|:----------:|
| Algorithm safety | **Compile-time types** | Runtime strings ⚠️ | Runtime enums ⚠️ |
| Algorithms | **14** | 10 | 8 |
| JWE | ✅ | ❌ | ✅ |
| JWK Set | ✅ | ❌ | ✅ |
| JWK Thumbprint | ✅ | ❌ | ❌ |
| Salted Keys | ✅ | ❌ | ❌ |
| HKDF Derivation | ✅ | ❌ | ❌ |
| Zeroize | ✅ | ❌ | ❌ |
| AWS-LC FIPS | ✅ | ❌ | ❌ |
| BLAKE2B | ✅ | ❌ | ❌ |
| ES256K (secp256k1) | ✅ | ❌ | ❌ |
| PS256/384/512 | ✅ | ✅ | ❌ |
| Custom Validator | ✅ | ❌ | ❌ |
| Anti-Replay | ✅ | ❌ | ❌ |
| Algorithm Whitelist | ✅ | ❌ | ❌ |
| No unsafe | ✅ | ❌ | ✅ |

---

## Feature Flags

| Feature | Description | Default |
|---------|-------------|:-------:|
| `rust-crypto` | Pure Rust crypto backend (HMAC, Ed25519, ECDSA, RSA, BLAKE2b, HKDF) | ✅ |
| `jwe` | JWE encryption/decryption (AES-KW, ECDH-ES, RSA-OAEP, AES-GCM) | ❌ |
| `aws-lc` | AWS-LC crypto backend (FIPS-grade, takes priority over `rust-crypto`) | ❌ |

---

## MSRV

**1.88** (Edition 2024). Minor releases will not raise the MSRV.

---

## License

MIT License.
