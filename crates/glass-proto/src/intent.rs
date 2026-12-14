use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::digest::{sha256_tagged, tx_digest, tx_id, Hash32};
use crate::error::ProtoError;
use crate::{MAX_MESSAGE_SIZE, PLAINTEXT_INTENT_SIZE, PROTOCOL_VERSION};

pub const ACTION_POST_MESSAGE: u8 = 1;
const SIGNED_BODY_LEN: usize = 192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    pub version: u8,
    pub action: u8,
    pub epoch: u64,
    pub sender_public_key: [u8; 32],
    pub sender_nonce: u64,
    pub payload_length: u8,
    pub payload: [u8; MAX_MESSAGE_SIZE],
    pub user_signature: [u8; 64],
}

impl Intent {
    pub fn sign_new(
        epoch: u64,
        sender_nonce: u64,
        message: &[u8],
        signing_key: &SigningKey,
    ) -> Result<Self, ProtoError> {
        if message.len() > MAX_MESSAGE_SIZE {
            return Err(ProtoError::PayloadTooLarge(message.len() as u8));
        }
        let mut payload = [0u8; MAX_MESSAGE_SIZE];
        payload[..message.len()].copy_from_slice(message);

        let mut intent = Self {
            version: PROTOCOL_VERSION,
            action: ACTION_POST_MESSAGE,
            epoch,
            sender_public_key: signing_key.verifying_key().to_bytes(),
            sender_nonce,
            payload_length: message.len() as u8,
            payload,
            user_signature: [0u8; 64],
        };
        let body = intent.encode_signed_body();
        let digest = sha256_tagged(b"GO-INTENT-SIG-v1", &[&body]);
        let sig: Signature = signing_key.sign(&digest);
        intent.user_signature = sig.to_bytes();
        Ok(intent)
    }

    pub fn encode_signed_body(&self) -> [u8; SIGNED_BODY_LEN] {
        let mut buf = [0u8; SIGNED_BODY_LEN];
        buf[0] = self.version;
        buf[1] = self.action;
        buf[2..10].copy_from_slice(&self.epoch.to_be_bytes());
        buf[10..42].copy_from_slice(&self.sender_public_key);
        buf[42..50].copy_from_slice(&self.sender_nonce.to_be_bytes());
        buf[50] = self.payload_length;
        buf[51..115].copy_from_slice(&self.payload);
        // [115..192] reserved zero padding
        buf
    }

    pub fn to_bytes(&self) -> [u8; PLAINTEXT_INTENT_SIZE] {
        let mut out = [0u8; PLAINTEXT_INTENT_SIZE];
        out[..SIGNED_BODY_LEN].copy_from_slice(&self.encode_signed_body());
        out[SIGNED_BODY_LEN..PLAINTEXT_INTENT_SIZE].copy_from_slice(&self.user_signature);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() != PLAINTEXT_INTENT_SIZE {
            return Err(ProtoError::InvalidPlaintextLength {
                expected: PLAINTEXT_INTENT_SIZE,
                actual: bytes.len(),
            });
        }
        let version = bytes[0];
        if version != PROTOCOL_VERSION {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        let action = bytes[1];
        if action != ACTION_POST_MESSAGE {
            return Err(ProtoError::UnsupportedAction(action));
        }
        let epoch = u64::from_be_bytes(bytes[2..10].try_into().unwrap());
        let sender_public_key: [u8; 32] = bytes[10..42].try_into().unwrap();
        let sender_nonce = u64::from_be_bytes(bytes[42..50].try_into().unwrap());
        let payload_length = bytes[50];
        if payload_length as usize > MAX_MESSAGE_SIZE {
            return Err(ProtoError::PayloadTooLarge(payload_length));
        }
        let payload: [u8; MAX_MESSAGE_SIZE] = bytes[51..115].try_into().unwrap();
        if payload[payload_length as usize..].iter().any(|&b| b != 0) {
            return Err(ProtoError::NonZeroPadding);
        }
        if bytes[115..192].iter().any(|&b| b != 0) {
            return Err(ProtoError::NonZeroPadding);
        }
        let user_signature: [u8; 64] = bytes[192..256].try_into().unwrap();

        Ok(Self {
            version,
            action,
            epoch,
            sender_public_key,
            sender_nonce,
            payload_length,
            payload,
            user_signature,
        })
    }

    pub fn verify_signature(&self) -> Result<(), ProtoError> {
        let vk = VerifyingKey::from_bytes(&self.sender_public_key)
            .map_err(|_| ProtoError::InvalidSignature)?;
        let sig = Signature::from_bytes(&self.user_signature);
        let body = self.encode_signed_body();
        let digest = sha256_tagged(b"GO-INTENT-SIG-v1", &[&body]);
        vk.verify_strict(&digest, &sig)
            .map_err(|_| ProtoError::InvalidSignature)
    }

    /// Transaction identifier computed strictly over the 192-byte signed intent body
    /// (excluding the 64-byte signature) so signature non-malleability / encoding cannot alter tx_id.
    pub fn tx_id(&self) -> Hash32 {
        let body = self.encode_signed_body();
        tx_id(&tx_digest(&body))
    }

    pub fn message(&self) -> &[u8] {
        &self.payload[..self.payload_length as usize]
    }
}
