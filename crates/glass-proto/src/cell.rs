use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::ProtoError;
use crate::{CELL_SIZE, PLAINTEXT_INTENT_SIZE, PROTOCOL_VERSION, SUITE_ID};

const AAD_LEN: usize = 42; // version(1) + suite_id(1) + epoch(8) + ephem_pk(32)
const CT_LEN: usize = PLAINTEXT_INTENT_SIZE + 16; // 256 + 16 = 272

/// Derive a distinct X25519 epoch secret scalar from the device's static seed + `epoch`.
pub fn derive_epoch_secret(device_static_sk: &StaticSecret, epoch: u64) -> StaticSecret {
    let hk = Hkdf::<Sha256>::new(Some(b"GO-EPOCH-ENC-SALT-v2"), &device_static_sk.to_bytes());
    let mut info = [0u8; 23];
    info[..15].copy_from_slice(b"GO-EPOCH-ENC-v2");
    info[15..].copy_from_slice(&epoch.to_be_bytes());
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut())
        .expect("32-byte HKDF expand always succeeds");
    StaticSecret::from(*okm)
}

/// Public X25519 key advertised in `EpochOpen.encryption_epoch_public_key`.
pub fn derive_epoch_public_key(device_static_sk: &StaticSecret, epoch: u64) -> [u8; 32] {
    let sk = derive_epoch_secret(device_static_sk, epoch);
    PublicKey::from(&sk).to_bytes()
}

/// Read validated epoch number from a 512-byte sealed transport cell header before decryption.
pub fn cell_epoch_header(cell: &[u8]) -> Result<u64, ProtoError> {
    if cell.len() != CELL_SIZE {
        return Err(ProtoError::InvalidCellLength {
            expected: CELL_SIZE,
            actual: cell.len(),
        });
    }
    if cell[0] != PROTOCOL_VERSION {
        return Err(ProtoError::UnsupportedVersion(cell[0]));
    }
    if cell[1] != SUITE_ID {
        return Err(ProtoError::UnsupportedSuite(cell[1]));
    }
    Ok(u64::from_be_bytes(cell[2..10].try_into().unwrap()))
}

fn derive_cell_key(shared_secret: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .expect("32-byte HKDF expand always succeeds");
    okm
}

/// Seal a 256-byte canonical intent into a 512-byte fixed-size transport cell.
/// Caller supplies a 24-byte unique nonce and ephemeral secret (allowing deterministic vectors).
pub fn seal_cell_with_ephemeral(
    epoch: u64,
    recipient_pk: &[u8; 32],
    ephemeral_secret: EphemeralSecret,
    nonce: [u8; 24],
    plaintext: &[u8; PLAINTEXT_INTENT_SIZE],
) -> Result<[u8; CELL_SIZE], ProtoError> {
    let ephem_pk = PublicKey::from(&ephemeral_secret);
    let recip = PublicKey::from(*recipient_pk);
    let shared = ephemeral_secret.diffie_hellman(&recip);
    let key = derive_cell_key(shared.as_bytes(), b"GO-CELL-REQ-v1");

    let mut cell = [0u8; CELL_SIZE];
    cell[0] = PROTOCOL_VERSION;
    cell[1] = SUITE_ID;
    cell[2..10].copy_from_slice(&epoch.to_be_bytes());
    cell[10..42].copy_from_slice(ephem_pk.as_bytes());
    cell[42..66].copy_from_slice(&nonce);

    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &cell[..AAD_LEN],
            },
        )
        .map_err(|_| ProtoError::AeadFailed)?;
    debug_assert_eq!(ct.len(), CT_LEN);
    cell[66..66 + CT_LEN].copy_from_slice(&ct);
    // [338..512] remains zero-padded
    Ok(cell)
}

/// Open a 512-byte sealed transport cell using the device's X25519 static secret.
pub fn open_cell(
    device_sk: &StaticSecret,
    cell: &[u8],
) -> Result<(u64, [u8; PLAINTEXT_INTENT_SIZE]), ProtoError> {
    if cell.len() != CELL_SIZE {
        return Err(ProtoError::InvalidCellLength {
            expected: CELL_SIZE,
            actual: cell.len(),
        });
    }
    if cell[0] != PROTOCOL_VERSION {
        return Err(ProtoError::UnsupportedVersion(cell[0]));
    }
    if cell[1] != SUITE_ID {
        return Err(ProtoError::UnsupportedSuite(cell[1]));
    }
    if cell[66 + CT_LEN..].iter().any(|&b| b != 0) {
        return Err(ProtoError::NonZeroPadding);
    }

    let epoch = u64::from_be_bytes(cell[2..10].try_into().unwrap());
    let ephem_pk_bytes: [u8; 32] = cell[10..42].try_into().unwrap();
    let ephem_pk = PublicKey::from(ephem_pk_bytes);
    let shared = device_sk.diffie_hellman(&ephem_pk);
    // Reject small-order X25519 ephemeral keys yielding an all-zero shared secret.
    if !shared.was_contributory() {
        return Err(ProtoError::AeadFailed);
    }
    let key = derive_cell_key(shared.as_bytes(), b"GO-CELL-REQ-v1");

    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&cell[42..66]),
            Payload {
                msg: &cell[66..66 + CT_LEN],
                aad: &cell[..AAD_LEN],
            },
        )
        .map_err(|_| ProtoError::AeadFailed)?;

    let out: [u8; PLAINTEXT_INTENT_SIZE] = pt.try_into().map_err(|_| ProtoError::AeadFailed)?;
    Ok((epoch, out))
}
