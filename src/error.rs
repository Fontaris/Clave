use thiserror::Error;

/// Unified error type for all Clave operations.
#[derive(Error, Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Error {
    // === Token errors ===
    #[error("token is malformed")]
    MalformedToken,

    #[error("token has expired")]
    ExpiredToken,

    #[error("token is not yet valid")]
    TokenNotYetValid,

    #[error("token was issued too far in the past")]
    TokenTooOld,

    #[error("token rejected because it was issued before the cutoff")]
    OldTokenReused,

    // === Signature errors ===
    #[error("signature verification failed")]
    InvalidSignature,

    #[error("authentication tag mismatch")]
    InvalidTag,

    // === Algorithm errors ===
    #[error("algorithm mismatch: expected {expected}, got {actual}")]
    AlgorithmMismatch { expected: String, actual: String },

    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    // === Key errors ===
    #[error("invalid key format: {0}")]
    InvalidKeyFormat(String),

    #[error("key is too weak (below minimum key length for the algorithm)")]
    WeakKey,

    // === Claim errors ===
    #[error("required claim `iss` is missing or mismatched")]
    IssuerMismatch,

    #[error("required claim `sub` is missing or mismatched")]
    SubjectMismatch,

    #[error("required claim `aud` is missing or mismatched")]
    AudienceMismatch,

    #[error("required nonce is missing or mismatched")]
    NonceMismatch,

    #[error("required key ID is missing or mismatched")]
    KeyIdMismatch,

    #[error("algorithm not in allowed list")]
    AlgorithmNotAllowed,

    #[error("critical header extension {0} is not supported")]
    CriticalExtension(String),

    #[error("required claim `{0}` is missing")]
    MissingRequiredClaim(&'static str),

    #[error("header validation failed: {0}")]
    HeaderValidation(String),

    // === JWE errors ===
    #[error("JWE key management failed: {0}")]
    JweKeyManagement(String),

    #[error("JWE content decryption failed")]
    JweContentDecryption,

    #[error("JWE header has unsupported algorithm")]
    JweUnsupportedAlg,

    #[error("JWE header missing or invalid")]
    JweInvalidHeader,

    // === Internal/IO ===
    #[error("crypto backend not initialized; call clave::init() first")]
    BackendNotInitialized,

    #[error("JSON error: {0}")]
    Json(String),

    #[error("base64 error: {0}")]
    Base64(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("{0}")]
    Custom(String),
}

impl Error {
    pub fn crypto(msg: impl Into<String>) -> Self {
        Error::Crypto(msg.into())
    }

    pub fn custom(msg: impl Into<String>) -> Self {
        Error::Custom(msg.into())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Json(e.to_string())
    }
}

impl From<base64::DecodeError> for Error {
    fn from(e: base64::DecodeError) -> Self {
        Error::Base64(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
