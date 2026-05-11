//! Algorithm marker types — the algorithm is encoded at the type level
//! so key types carry their intended algorithm at compile time.

/// Strongly-typed algorithm identifier for O(1) dispatch
/// (eliminates string matching in hot paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmKind {
    Hs256, Hs384, Hs512,
    EdDsa,
    Es256, Es384, Es256k,
    Rs256, Rs384, Rs512,
    Ps256, Ps384, Ps512,
    Blake2b,
}

impl AlgorithmKind {
    /// Convert a JWT algorithm name string to its AlgorithmKind.
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "HS256"   => Self::Hs256,
            "HS384"   => Self::Hs384,
            "HS512"   => Self::Hs512,
            "EdDSA"   => Self::EdDsa,
            "ES256"   => Self::Es256,
            "ES384"   => Self::Es384,
            "ES256K"  => Self::Es256k,
            "RS256"   => Self::Rs256,
            "RS384"   => Self::Rs384,
            "RS512"   => Self::Rs512,
            "PS256"   => Self::Ps256,
            "PS384"   => Self::Ps384,
            "PS512"   => Self::Ps512,
            "BLAKE2B" => Self::Blake2b,
            _ => return None,
        })
    }
}

/// Shared trait for all algorithm markers.
pub trait Algorithm: sealed::Sealed + Send + Sync + 'static {
    /// JWT algorithm name (e.g. "HS256", "EdDSA").
    fn name() -> &'static str;

    /// Whether this algorithm uses a symmetric or asymmetric key.
    fn mode() -> KeyMode;

    /// Minimum key length in bytes (for symmetric) or 0 for asymmetric.
    fn min_key_len() -> usize;

    /// Strongly-typed algorithm kind for O(1) dispatch.
    fn kind() -> AlgorithmKind;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMode {
    Symmetric,
    Asymmetric,
}

// ============== Algorithm Markers ==============

pub struct Hs256;
pub struct Hs384;
pub struct Hs512;
pub struct Ed25519;
pub struct Es256;
pub struct Rs256;
pub struct Rs384;
pub struct Rs512;
pub struct Ps256;
pub struct Ps384;
pub struct Ps512;
pub struct Es384;
pub struct Es256k;
pub struct Blake2b;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Hs256 {}
    impl Sealed for super::Hs384 {}
    impl Sealed for super::Hs512 {}
    impl Sealed for super::Ed25519 {}
    impl Sealed for super::Es256 {}
    impl Sealed for super::Rs256 {}
    impl Sealed for super::Rs384 {}
    impl Sealed for super::Rs512 {}
    impl Sealed for super::Ps256 {}
    impl Sealed for super::Ps384 {}
    impl Sealed for super::Ps512 {}
    impl Sealed for super::Es384 {}
    impl Sealed for super::Es256k {}
    impl Sealed for super::Blake2b {}
}

macro_rules! impl_alg {
    ($ty:ident, $name:expr, $mode:expr, $min_key:expr, $kind:expr) => {
        impl Algorithm for $ty {
            fn name() -> &'static str { $name }
            fn mode() -> KeyMode { $mode }
            fn min_key_len() -> usize { $min_key }
            fn kind() -> AlgorithmKind { $kind }
        }
    };
}

impl_alg!(Hs256,   "HS256",   KeyMode::Symmetric,  32, AlgorithmKind::Hs256);  // RFC 7518 §3.2 — ≥ 256 bits
impl_alg!(Hs384,   "HS384",   KeyMode::Symmetric,  48, AlgorithmKind::Hs384);  // ≥ 384 bits
impl_alg!(Hs512,   "HS512",   KeyMode::Symmetric,  64, AlgorithmKind::Hs512);  // ≥ 512 bits
impl_alg!(Ed25519, "EdDSA",   KeyMode::Asymmetric,  0, AlgorithmKind::EdDsa);
impl_alg!(Es256,   "ES256",   KeyMode::Asymmetric,  0, AlgorithmKind::Es256);
impl_alg!(Rs256,   "RS256",   KeyMode::Asymmetric,  0, AlgorithmKind::Rs256);
impl_alg!(Rs384,   "RS384",   KeyMode::Asymmetric,  0, AlgorithmKind::Rs384);
impl_alg!(Rs512,   "RS512",   KeyMode::Asymmetric,  0, AlgorithmKind::Rs512);
impl_alg!(Ps256,   "PS256",   KeyMode::Asymmetric,  0, AlgorithmKind::Ps256);
impl_alg!(Ps384,   "PS384",   KeyMode::Asymmetric,  0, AlgorithmKind::Ps384);
impl_alg!(Ps512,   "PS512",   KeyMode::Asymmetric,  0, AlgorithmKind::Ps512);
impl_alg!(Es384,   "ES384",   KeyMode::Asymmetric,  0, AlgorithmKind::Es384);
impl_alg!(Es256k,  "ES256K",  KeyMode::Asymmetric,  0, AlgorithmKind::Es256k);
impl_alg!(Blake2b, "BLAKE2B", KeyMode::Symmetric,  16, AlgorithmKind::Blake2b);

/// Returns the minimum key length for a given algorithm name.
/// Returns `None` for asymmetric algorithms.
pub(crate) fn min_key_len_for(alg_name: &str) -> Option<usize> {
    match alg_name {
        "HS256"  => Some(<Hs256 as Algorithm>::min_key_len()),
        "HS384"  => Some(<Hs384 as Algorithm>::min_key_len()),
        "HS512"  => Some(<Hs512 as Algorithm>::min_key_len()),
        "BLAKE2B" => Some(<Blake2b as Algorithm>::min_key_len()),
        _ => None, // asymmetric — key size checked elsewhere
    }
}

/// Returns the list of all algorithm names supported by this library.
pub fn supported_algorithms() -> &'static [&'static str] {
    &[
        "HS256", "HS384", "HS512",
        "ES256", "ES384", "ES256K",
        "EdDSA",
        "RS256", "RS384", "RS512",
        "PS256", "PS384", "PS512",
        "BLAKE2B",
    ]
}
