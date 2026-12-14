use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtoError {
    #[error("invalid cell length: expected {expected}, got {actual}")]
    InvalidCellLength { expected: usize, actual: usize },
    #[error("invalid plaintext length: expected {expected}, got {actual}")]
    InvalidPlaintextLength { expected: usize, actual: usize },
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported suite id {0}")]
    UnsupportedSuite(u8),
    #[error("unsupported action {0}")]
    UnsupportedAction(u8),
    #[error("payload length {0} exceeds MAX_MESSAGE_SIZE")]
    PayloadTooLarge(u8),
    #[error("non-zero padding byte in canonical intent")]
    NonZeroPadding,
    #[error("aead decryption failed")]
    AeadFailed,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("serialization error")]
    Serialization,
}
