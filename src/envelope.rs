use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    derive_key, open_bytes, seal_bytes, subkey, unwrap_data_key, wrap_data_key, KdfConfig, Sealed,
    KEY_LEN,
};
use crate::totp;
use crate::util::{b64, read_file, write_file_durable, FORMAT};

pub const KEY_FILE_A: &str = "ENCRYPTION_KEY_A.FRAGE";
pub const KEY_FILE_B: &str = "ENCRYPTION_KEY_B.FRAGE";
pub const ENVELOPE_KIND: &str = "key-envelope";

/// Public key-envelope stored on the card.
///
/// Nothing here is secret in plaintext: the data key and TOTP secret are
/// encrypted. The passphrase is never stored anywhere.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyEnvelope {
    pub format: String,
    pub kind: String,
    pub repo_id: String,
    pub kdf_algorithm: String,
    pub kdf: KdfConfig,
    pub wrapped_key: Sealed,
    pub totp_required: bool,
    pub totp_sealed: Sealed,
    pub created_at: u64,
}

fn key_aad(repo_id: &str, kdf: &KdfConfig, totp_required: bool) -> Vec<u8> {
    format!(
        "{FORMAT}|{ENVELOPE_KIND}|{repo_id}|argon2id|{}|{}|{}|{}|{totp_required}",
        kdf.salt, kdf.memory_kib, kdf.iterations, kdf.parallelism
    )
    .into_bytes()
}

fn totp_aad(repo_id: &str) -> Vec<u8> {
    format!("{FORMAT}|totp-secret|{repo_id}").into_bytes()
}

impl KeyEnvelope {
    /// Create a new envelope with a fresh data key and TOTP secret.
    /// Returns the envelope and the in-memory data key for the caller.
    pub fn create(
        repo_id: &str,
        passphrase: &str,
        totp_secret: &[u8],
        kdf: KdfConfig,
        created_at: u64,
    ) -> Result<(Self, Zeroizing<[u8; KEY_LEN]>)> {
        if totp_secret.len() != totp::SECRET_LEN {
            bail!("TOTP secret must be {} bytes", totp::SECRET_LEN);
        }
        let kek = derive_key(passphrase, &kdf)?;
        let dek = Zeroizing::new(crate::util::random_bytes::<KEY_LEN>());
        let aad = key_aad(repo_id, &kdf, true);
        let wrapped_key = wrap_data_key(&dek, &kek, &aad)?;

        let totp_key = subkey(&dek, "frage/totp-secret/v1");
        let totp_sealed = seal_bytes(&totp_key, totp_secret, &totp_aad(repo_id))?;

        Ok((
            Self {
                format: FORMAT.to_string(),
                kind: ENVELOPE_KIND.to_string(),
                repo_id: repo_id.to_string(),
                kdf_algorithm: "argon2id".to_string(),
                kdf,
                wrapped_key,
                totp_required: true,
                totp_sealed,
                created_at,
            },
            dek,
        ))
    }

    /// Unwrap the data key and verify a TOTP code.
    ///
    /// The TOTP secret is decrypted only in memory, verified, and zeroized.
    pub fn unlock(
        &self,
        passphrase: &str,
        totp_code: &str,
        unix_seconds: u64,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        self.validate()?;
        let kek = derive_key(passphrase, &self.kdf)?;
        let dek = unwrap_data_key(
            &self.wrapped_key,
            &kek,
            &key_aad(&self.repo_id, &self.kdf, self.totp_required),
        )
        .context("could not unlock repository key (wrong passphrase or damaged card)")?;

        if self.totp_required {
            let totp_key = subkey(&dek, "frage/totp-secret/v1");
            let secret = Zeroizing::new(open_bytes(
                &totp_key,
                &self.totp_sealed,
                &totp_aad(&self.repo_id),
            )?);
            if !totp::verify(&secret, totp_code, unix_seconds)? {
                bail!("invalid TOTP code");
            }
        }
        Ok(dek)
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != FORMAT {
            bail!("unsupported key envelope format: {}", self.format);
        }
        if self.kind != ENVELOPE_KIND {
            bail!("unexpected key envelope kind: {}", self.kind);
        }
        if self.kdf_algorithm != "argon2id" {
            bail!("unsupported KDF algorithm: {}", self.kdf_algorithm);
        }
        if self.repo_id.is_empty() {
            bail!("key envelope has no repository id");
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self).context("encoding key envelope")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let envelope: Self = serde_json::from_slice(bytes).context("decoding key envelope")?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Write both envelope copies.
    pub fn write_copies(&self, repo_dir: &Path) -> Result<()> {
        let bytes = self.to_bytes()?;
        write_file_durable(&repo_dir.join(KEY_FILE_A), &bytes)?;
        write_file_durable(&repo_dir.join(KEY_FILE_B), &bytes)?;
        Ok(())
    }

    /// Load an envelope, using the other copy if one copy is missing/corrupt.
    /// If both copies are valid but different, refuse to guess.
    pub fn load(repo_dir: &Path) -> Result<Self> {
        let mut valid: Vec<Self> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for name in [KEY_FILE_A, KEY_FILE_B] {
            let path = repo_dir.join(name);
            match read_file(&path)
                .and_then(|bytes| Self::from_bytes(&bytes))
                .with_context(|| format!("loading {name}"))
            {
                Ok(envelope) => valid.push(envelope),
                Err(err) => errors.push(format!("{name}: {err:#}")),
            }
        }
        match valid.len() {
            0 => Err(anyhow!(
                "no valid key envelope copy found ({}): {}",
                repo_dir.display(),
                errors.join("; ")
            )),
            1 => Ok(valid.remove(0)),
            _ => {
                if valid[0] == valid[1] {
                    Ok(valid.remove(0))
                } else {
                    bail!("key envelope copies are both valid but differ; refusing to choose one")
                }
            }
        }
    }
}

/// Small helper used by tests and diagnostics to show a masked key check value.
pub fn key_check_value(dek: &[u8; KEY_LEN]) -> String {
    let digest = blake3::hash(dek);
    b64(&digest.as_bytes()[..8])
}
