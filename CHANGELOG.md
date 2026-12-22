**English** | [简体中文](CHANGELOG.zh-CN.md)

# Changelog

## 1.0.1 (unreleased)

### Security and correctness
- Correct the Salted Keys trust model: symmetric verifiers possessing the base key
  can also forge tokens. Use asymmetric signatures for verifier-only trust domains.
- Verify salted JWTs using the signing derivation after matching the protected header
  salt to the configured signer/verifier salt. Reject missing, mismatched and malformed
  salts; never silently fall back to a base key.
- Reject signing with a verifier-labelled key. This is an API misuse guard, NOT
  a security boundary.
- Route raw and typed JWS through the same salt-aware signing/verification methods.
- Reject salted tokens through JWK/resolver verification, which has no salt configuration.
- Fail closed for salted operations when rust-crypto is disabled.
- Remove the manifest's nonexistent benchmark target so fresh clones can build.
- Correct short example keys, claim-builder usage and the runtime algorithm-check claim.

- Honor explicit JWT key_id overrides; enforce configured key IDs in JWS verification.
- Reject oversized symmetric keys and avoid oversized salt HKDF panics.

### Compatibility / migration
- Symmetric keys are capped at the HKDF-SHA256 output limit (8160 bytes); BLAKE2B
  keys at 64 bytes. Oversized verifier-salt derivation returns None.
- JWS verification now enforces an explicitly configured key ID.
- Unsalted JWT/JWS format and public API names remain unchanged.
- Existing salted JWTs signed by Salt::Signer with rust-crypto keep their signing
  derivation and remain valid with the matching configuration.
- The previously broken signer-to-verifier flow now works. Tokens minted using the old,
  independently derived verifier MAC key are intentionally not accepted.
- Previously, JWS ignored attached salts and used the raw base key. Such tokens must
  be reissued; salt-configured JWS verification no longer accepts that downgrade.
- Applications using JWK/resolvers must use unsalted keys or explicitly configured
  salt-aware verification. Do not strip the salt header as a workaround.
- An aws-lc-only build must not use salted keys. Enable rust-crypto for HKDF support.
- If verifier-only isolation was assumed, migrate to asymmetric keys. Treat all nodes
  previously given a shared base key as issuers and rotate credentials as appropriate.

### Verification limits
- Default RustCrypto and JWE tests are run locally; this is not a comprehensive
  cryptographic audit or a claim of production certification.
- AWS-LC-only validation is blocked on this Windows machine by missing NASM.
- No-default-features now compiles; without a crypto backend operations fail.
- Symmetric JWK Set resolution is an existing unsupported path, distinct from
  SharedKey JWK import/export and explicit custom resolvers.

No release or package publication has been performed.
