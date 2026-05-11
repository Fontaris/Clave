# Clave


[![license](https://img.shields.io/badge/license-MIT-blue)](https://opensource.org/licenses/MIT)
[![msrv](https://img.shields.io/badge/MSRV-1.88-blueviolet)](https://blog.rust-lang.org/2025/08/07/Rust-1.88.0.html)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-success)](https://doc.rust-lang.org/stable/reference/attributes/type_system.html)

> 📖 [English version](README_EN.md)

**Clave**（西班牙语"钥匙"）是一个现代、安全、高性能的 Rust JWT 库。**算法错误在编译期就被捕获**，而非运行时。

---

## 功能一览

| 类别 | 支持情况 |
|------|---------|
| **签名算法** | HS256 / HS384 / HS512 / Ed25519 / ES256 / ES384 / ES256K (secp256k1) / RS256 / RS384 / RS512 / PS256 / PS384 / PS512 / BLAKE2B — **共 14 种** |
| **JWT 签发** | `Token::issue()` + `.sign(&key)` 流畅构建 |
| **JWT 验证** | `Token::verify()` 支持声明校验、白名单、防重放 |
| **JWE 加密** | AES-KW / RSA-OAEP / ECDH-ES / ECDH-ES+AES-KW — **可选 feature** |
| **JWK** | JWK Set (`JwkSet`) 自动密钥解析 + JWK 导入/导出 |
| **JWK 指纹** | RFC 7638 Thumbprint + 自动派生 `kid` |
| **PEM** | 所有密钥类型 PEM 编解码 |
| **Salted Keys** | HKDF 派生签名/验签分离密钥（验签方无法伪造令牌） |
| **HKDF 密码派生** | 从密码 + 盐派生对称密钥 |
| **算法白名单** | 限制接受哪些算法，防止混淆攻击 |
| **自定义 Claims 校验** | `.validate()` 方法注入任意校验逻辑 |
| **编译期安全** | 算法编码在密钥泛型参数中，传错无法编译 |
| **Zeroize 擦除** | 所有密钥离开作用域自动覆写内存 |
| **FIPS 合规** | AWS-LC 加密后端（**可选 feature**） |
| **无 unsafe** | `#![forbid(unsafe_code)]` |
| **防重放** | nonce / max_age / reject_before |

---

## 快速开始

```toml
[dependencies]
clave = "1.0"
```

### HS256 对称签名/验签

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

### Ed25519 非对称签名/验签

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

## 签名算法详解

### 对称算法

| 算法 | 类型标记 | 最小密钥长度 |
|------|---------|:----------:|
| **HS256** | `Hs256` | 32 字节 |
| **HS384** | `Hs384` | 48 字节 |
| **HS512** | `Hs512` | 64 字节 |
| **BLAKE2B** | `Blake2b` | 16 字节 |

### 非对称算法

| 算法 | 类型标记 | 私钥 | 公钥 |
|------|---------|------|------|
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

## 密钥操作

### 创建密钥

```rust
use clave::prelude::*;

// 对称密钥（自动检查最小长度）
let key = SharedKey::<Hs256>::from(b"32byte-secret-key!!!!!!!!");   // 不足则 panic
let key = SharedKey::<Hs256>::from_bytes(b"32byte-secret-key!!!!!!!!")?; // 不足返回 Err

// 随机生成
let key = SharedKey::<Hs256>::generate();     // 32 随机字节
let key = SharedKey::<Hs384>::generate();     // 48 随机字节
let key = SharedKey::<Hs512>::generate();     // 64 随机字节

// 非对称密钥对
let secret = SecretKey::<Ed25519>::generate();
let public = secret.public()?;
```

### 编解码

```rust
// PEM
let pem = key.to_pem();
let key = SharedKey::<Hs256>::from_pem(&pem)?;

// JWK
let jwk = key.to_jwk();
let key = SharedKey::<Hs256>::from_jwk(&jwk)?;

// JWK Thumbprint (RFC 7638)
let thumbprint = key.to_thumbprint().unwrap();
let key = key.with_kid_derived().unwrap();  // 自动设置 kid = thumbprint

// RSA 公钥组件
let pub_key = PublicKey::<Rs256>::from_components(n_b64, e_b64)?;
let (n, e) = pub_key.to_components()?;
```

### HKDF 密码派生

```rust
// 从密码 + 盐派生 32 字节 HS256 密钥
let key = SharedKey::<Hs256>::from_password(b"password", b"salt");
// HKDF-SHA256, info = "clave-jwt-key:HS256"
```

---

## 签发 Token

```rust
// 基础签发
let token = Token::issue(
    ClaimBuilder::expires_in(3600)
        .subject("user:42")
        .issuer("myapp")
        .audience("api.example.com")
        .jwt_id("unique-id"),
).sign(&key).unwrap();

// 自定义 Claims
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

## 验证 Token

### 声明校验

```rust
let result = Token::verify(&token).key(&key)
    .issuer("myapp")                        // 校验 iss
    .subject("user:42")                     // 校验 sub
    .audience("api")                        // 校验 aud（单个）
    .audiences(["web", "mobile"])           // 校验 aud（任意匹配）
    .nonce("expected")                      // 校验 nonce
    .key_id("my-key-1")                     // 校验 kid
    .accept::<NoClaims>()?;
```

### 时间校验

```rust
Token::verify(&token).key(&key)
    .leeway(120)                            // 时钟偏差容忍（默认 60s）
    .reject_before(1700000000)              // 拒绝此时间前签发的令牌
    .max_age(600)                           // 拒绝超过 10 分钟的令牌
    .require_exp(true)                      // 必须含 exp（默认 true）
    .require_nbf(false)                     // 必须含 nbf（默认 false）
    .require_iat(true)                      // 必须含 iat（默认 false）
    .accept::<NoClaims>()?;
```

### 算法白名单

```rust
Token::verify(&token).key(&key)
    .algorithms(&["HS256", "RS256"])        // 只接受这两种算法
    .accept::<NoClaims>()?;
```

### Headers 校验

```rust
Token::verify(&token).key(&key)
    .require_typ("JWT")                     // 校验 typ
    .require_cty("JWT")                     // 校验 cty
    .forbid_crit()                          // 拒绝 crit 扩展头
    .accept::<NoClaims>()?;
```

### 自定义 Claims 校验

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

### 验证策略预设

```rust
// 严格模式：exp + iat 必填，typ="JWT"，禁止 crit
Token::verify(&token).strict().key(&key).accept::<NoClaims>()?;

// 安全默认：exp 必填，typ="JWT"，60s 时钟偏差
Token::verify(&token).key(&key).accept::<NoClaims>()?;

// 兼容模式：宽松校验，用于第三方令牌
Token::verify(&token).compat().key(&key).accept::<NoClaims>()?;
```

---

## 安全特性

### `#![forbid(unsafe_code)]`
整个 crate 零 `unsafe` 代码。

### 编译期算法安全
算法编码在密钥类型参数中，混淆攻击在编译期即被阻止：

```rust
// 编译错误！HS256 密钥不能验证 RS256 令牌
Token::verify(&rs256_token).key(&hs256_key).accept::<NoClaims>()?;
```

### Zeroize 自动擦除
所有密钥类型实现 `ZeroizeOnDrop`，离开作用域时自动覆写内存中的密钥数据。

### 弱密钥拒绝
`SharedKey::from_bytes()` 在密钥长度不足算法要求时返回 `Err(WeakKey)`。

### Salted Keys
对称密钥签名/验签密钥分离，HKDF 派生，验签方无法伪造令牌：

```rust
let signer = SharedKey::<Hs256>::generate_with_salt();
let verifier_salt = signer.verifier_salt().unwrap();  // 单向派生

let mut verifier = SharedKey::<Hs256>::from(signer.to_bytes());
verifier.attach_salt(verifier_salt);

let token = Token::issue(ClaimBuilder::expires_in(3600)).sign(&signer).unwrap();
Token::verify(&token).key(&verifier).accept::<NoClaims>()?;
// ✅ 验证方可以验签
// ❌ 验证方无法伪造签名
```

---

## JWK 密钥解析

```rust
let jwks: JwkSet = serde_json::from_str(jwks_json)?;

// 自动从 JWK Set 解析密钥
let result = Token::verify(&token)
    .jwks(&jwks)
    .accept::<NoClaims>()?;

// 手动按 kid 选取
let meta = Token::peek(&token)?;
let jwk = jwks.by_kid(&meta.kid.unwrap())?;
let key = SharedKey::<Hs256>::from_jwk(jwk)?;
```

---

## JWE 加密（可选 feature）

```toml
[dependencies]
clave = { version = "1.0", features = ["jwe"] }
```

```rust
use clave::prelude::*;

// 密钥加密算法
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

## 令牌检查

```rust
// 预检（无需密钥）
let meta = Token::peek(&token)?;
println!("alg={}, kid={:?}", meta.alg, meta.kid);

// 不验证签名解码（仅调试用）
let (meta, claims) = Token::decode_unverified::<NoClaims>(&token)?;
println!("exp={:?}", claims.exp);
```

---

## AWS-LC FIPS 后端（可选 feature）

```toml
[dependencies]
clave = { version = "1.0", features = ["aws-lc"] }
```

启用后自动使用 AWS-LC（AWS LibCrypto）作为加密后端，支持 HMAC / Ed25519 / ECDSA / RSA，适合需要 **FIPS 合规**的企业环境。

---

## 性能对比 (HS256)

| 指标 | **clave** | jsonwebtoken | jwt-simple |
|:-----|:---------:|:------------:|:----------:|
| **签名速度** (520 万次) | **2,556,684 ops/s** | 1,976,691 ops/s | 690,328 ops/s |
| **签名耗时** | **391ns** | 506ns | 1,449ns |
| **验签速度** (131.4 万次) | **1,058,568 ops/s** | 715,089 ops/s | 636,601 ops/s |
| **验签耗时** | **945ns** | 1,398ns | 1,571ns |

clave 的 HMAC 直通优化绕过全局 backend 间接调用（OnceLock + vtable + 14 路算法字符串匹配），直接调用 HMAC 实现。

---

## 与其他库对比

| 维度 | **clave** | jsonwebtoken | jwt-simple |
|------|:---------:|:------------:|:----------:|
| 算法安全 | **编译期类型** ❌不可能 | 运行时字符串 ⚠️ | 运行时枚举 ⚠️ |
| 算法数量 | **14** | 10 | 8 |
| JWE | ✅ | ❌ | ✅ |
| JWK Set | ✅ | ❌ | ✅ |
| JWK Thumbprint | ✅ | ❌ | ❌ |
| Salted Keys | ✅ | ❌ | ❌ |
| HKDF 派生 | ✅ | ❌ | ❌ |
| Zeroize 擦除 | ✅ | ❌ | ❌ |
| AWS-LC FIPS | ✅ | ❌ | ❌ |
| BLAKE2B | ✅ | ❌ | ❌ |
| ES256K (secp256k1) | ✅ | ❌ | ❌ |
| PS256/384/512 | ✅ | ✅ | ❌ |
| 自定义校验器 | ✅ | ❌ | ❌ |
| 防重放 | ✅ | ❌ | ❌ |
| 算法白名单 | ✅ | ❌ | ❌ |
| 无 unsafe | ✅ | ❌ | ✅ |

---

## Feature Flags

| Feature | 描述 | 默认 |
|---------|------|:---:|
| `rust-crypto` | 纯 Rust 加密后端（HMAC、Ed25519、ECDSA、RSA、BLAKE2b、HKDF） | ✅ |
| `jwe` | JWE 加密/解密（AES-KW、ECDH-ES、RSA-OAEP、AES-GCM） | ❌ |
| `aws-lc` | AWS-LC 加密后端（FIPS 级，优先于 `rust-crypto`） | ❌ |

---

## 最低 Rust 版本

MSRV: **1.88**（Edition 2024）。小版本升级不会提升 MSRV。

---

## 许可证

MIT License.
