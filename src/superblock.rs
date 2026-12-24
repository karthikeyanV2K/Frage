use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::crypto::{open_bytes, seal_bytes, subkey, Sealed, KEY_LEN};
use crate::util::{read_file, write_file_durable, FORMAT};

pub const SUPERBLOCK_A: &str = "SUPERBLOCK_A.FRAGE";
pub const SUPERBLOCK_B: &str = "SUPERBLOCK_B.FRAGE";
pub const SUPERBLOCK_KIND: &str = "superblock";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn file_name(self) -> &'static str {
        match self {
            Slot::A => SUPERBLOCK_A,
            Slot::B => SUPERBLOCK_B,
        }
    }

    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuperblockPayload {
    pub format: String,
    pub kind: String,
    pub repo_id: String,
    pub generation: u64,
    pub metadata_log: String,
    pub metadata_mirror: String,
    pub metadata_length: u64,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SuperblockFile {
    format: String,
    kind: String,
    repo_id: String,
    generation: u64,
    sealed: Sealed,
}

fn superblock_aad(repo_id: &str, generation: u64) -> Vec<u8> {
    format!("{FORMAT}|superblock|{repo_id}|{generation}").into_bytes()
}

impl SuperblockPayload {
    pub fn initial(repo_id: &str, created_at: u64) -> Self {
        Self {
            format: FORMAT.to_string(),
            kind: SUPERBLOCK_KIND.to_string(),
            repo_id: repo_id.to_string(),
            generation: 1,
            metadata_log: "METADATA_LOG/000000.FRAGE".to_string(),
            metadata_mirror: "METADATA_MIRROR/000000.FRAGE".to_string(),
            metadata_length: 0,
            created_at,
        }
    }

    fn validate(&self, expected_repo_id: &str) -> Result<()> {
        if self.format != FORMAT {
            bail!("unsupported superblock format: {}", self.format);
        }
        if self.kind != SUPERBLOCK_KIND {
            bail!("unexpected superblock kind: {}", self.kind);
        }
        if self.repo_id != expected_repo_id {
            bail!("superblock belongs to a different repository");
        }
        if self.generation == 0 {
            bail!("superblock generation must be non-zero");
        }
        Ok(())
    }
}

/// Encrypt and write one superblock slot.
pub fn write_slot(
    repo_dir: &Path,
    slot: Slot,
    dek: &[u8; KEY_LEN],
    payload: &SuperblockPayload,
) -> Result<()> {
    payload.validate(&payload.repo_id)?;
    let key = subkey(dek, "frage/superblock/v1");
    let bytes = serde_json::to_vec(payload).context("encoding superblock payload")?;
    let sealed = seal_bytes(
        &key,
        &bytes,
        &superblock_aad(&payload.repo_id, payload.generation),
    )?;
    let file = SuperblockFile {
        format: FORMAT.to_string(),
        kind: SUPERBLOCK_KIND.to_string(),
        repo_id: payload.repo_id.clone(),
        generation: payload.generation,
        sealed,
    };
    let encoded = serde_json::to_vec_pretty(&file).context("encoding superblock file")?;
    write_file_durable(&repo_dir.join(slot.file_name()), &encoded)
}

/// Read, decrypt and validate one superblock slot.
pub fn read_slot(
    repo_dir: &Path,
    slot: Slot,
    dek: &[u8; KEY_LEN],
    expected_repo_id: &str,
) -> Result<SuperblockPayload> {
    let path = repo_dir.join(slot.file_name());
    let bytes = read_file(&path)?;
    let file: SuperblockFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding superblock slot {}", slot.file_name()))?;
    if file.format != FORMAT || file.kind != SUPERBLOCK_KIND {
        bail!("invalid superblock header in {}", slot.file_name());
    }
    if file.repo_id != expected_repo_id {
        bail!("superblock slot belongs to a different repository");
    }
    let key = subkey(dek, "frage/superblock/v1");
    let plaintext = open_bytes(
        &key,
        &file.sealed,
        &superblock_aad(&file.repo_id, file.generation),
    )
    .with_context(|| format!("authenticating superblock slot {}", slot.file_name()))?;
    let payload: SuperblockPayload = serde_json::from_slice(&plaintext)
        .with_context(|| format!("decoding superblock payload in {}", slot.file_name()))?;
    payload.validate(expected_repo_id)?;
    if payload.generation != file.generation {
        bail!("superblock generation mismatch");
    }
    Ok(payload)
}

/// Read both slots, ignore an invalid/corrupt copy, and return the highest
/// valid generation. Equal generations must contain identical payloads.
pub fn load_best(
    repo_dir: &Path,
    dek: &[u8; KEY_LEN],
    expected_repo_id: &str,
) -> Result<(SuperblockPayload, Slot)> {
    let mut valid: Vec<(SuperblockPayload, Slot)> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for slot in [Slot::A, Slot::B] {
        match read_slot(repo_dir, slot, dek, expected_repo_id) {
            Ok(payload) => valid.push((payload, slot)),
            Err(err) => errors.push(format!("{}: {err:#}", slot.file_name())),
        }
    }

    if valid.is_empty() {
        return Err(anyhow!(
            "no valid superblock copy found: {}",
            errors.join("; ")
        ));
    }

    valid.sort_by_key(|(payload, _)| payload.generation);
    if valid.len() == 2
        && valid[0].0.generation == valid[1].0.generation
        && valid[0].0 != valid[1].0
    {
        bail!("both superblock copies are valid but disagree at the same generation");
    }
    Ok(valid.pop().expect("valid is non-empty"))
}

/// Path used by callers that need to display the metadata locations.
pub fn metadata_paths(repo_dir: &Path, payload: &SuperblockPayload) -> (PathBuf, PathBuf) {
    (
        repo_dir.join(&payload.metadata_log),
        repo_dir.join(&payload.metadata_mirror),
    )
}
