use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::util::{b64, b64_decode, random_bytes};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;

/// Argon2id parameters. The salt is stored with the key envelope.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfConfig {
    pub salt: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfConfig {
    /// Production default: 64 MiB, 3 passes, 1 lane.
    pub fn generate() -> Self {
        Self {
            salt: b64(&random_bytes::<SALT_LEN>()),
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }

    /// Fast parameters used only by unit/integration tests.
    pub fn for_tests() -> Self {
        Self {
            salt: b64(&random_bytes::<SALT_LEN>()),
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: String,
    pub ciphertext: String,
}

/// Derive a 256-bit key from a passphrase with Argon2id.
pub fn derive_key(passphrase: &str, kdf: &KdfConfig) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let salt = b64_decode(&kdf.salt).context("invalid KDF salt")?;
    if salt.len() < 8 {
        bail!("KDF salt is too short");
    }
    let params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|err| anyhow!("invalid Argon2 parameters: {err}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut *out)
        .map_err(|err| anyhow!("Argon2id failed: {err}"))?;
    Ok(out)
}

/// Derive a named 256-bit subkey from a master key.
pub fn subkey(master: &[u8; KEY_LEN], context: &str) -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(blake3::derive_key(context, master))
}

/// Encrypt arbitrary bytes with XChaCha20-Poly1305 using a fresh random nonce.
pub fn seal_bytes(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Sealed> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("invalid key length"))?;
    let nonce = random_bytes::<NONCE_LEN>();
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok(Sealed {
        nonce: b64(&nonce),
        ciphertext: b64(&ciphertext),
    })
}

/// Decrypt bytes sealed by [`seal_bytes`].
pub fn open_bytes(key: &[u8; KEY_LEN], sealed: &Sealed, aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = b64_decode(&sealed.nonce).context("invalid nonce encoding")?;
    if nonce.len() != NONCE_LEN {
        bail!("invalid nonce length");
    }
    let ciphertext = b64_decode(&sealed.ciphertext).context("invalid ciphertext encoding")?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("invalid key length"))?;
    cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            anyhow!("authentication failed: wrong key, wrong passphrase, or corrupted data")
        })
}

/// Wrap a 256-bit data key with a key-encryption key.
pub fn wrap_data_key(dek: &[u8; KEY_LEN], kek: &[u8; KEY_LEN], aad: &[u8]) -> Result<Sealed> {
    seal_bytes(kek, dek, aad)
}

/// Unwrap a 256-bit data key.
pub fn unwrap_data_key(
    sealed: &Sealed,
    kek: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let plaintext = Zeroizing::new(open_bytes(kek, sealed, aad)?);
    if plaintext.len() != KEY_LEN {
        bail!("unwrapped data key has wrong length");
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&plaintext);
    Ok(out)
}

/// Constant-time comparison for short byte strings.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
