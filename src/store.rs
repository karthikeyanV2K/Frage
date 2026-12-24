use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

use crate::crypto::{KdfConfig, KEY_LEN};
use crate::envelope::KeyEnvelope;
use crate::superblock::{self, Slot, SuperblockPayload};
use crate::util::{ensure_repo_dir, now_unix, random_hex, resolve_repo_dir, write_file_durable};

pub const METADATA_LOG_DIR: &str = "METADATA_LOG";
pub const METADATA_MIRROR_DIR: &str = "METADATA_MIRROR";
pub const CONTENT_SEGMENTS_DIR: &str = "CONTENT_SEGMENTS";

/// A file-mode Frage card repository.
#[derive(Clone, Debug)]
pub struct CardStore {
    pub repo_dir: PathBuf,
    pub envelope: KeyEnvelope,
}

/// A card store plus the decrypted in-memory data key and current superblock.
pub struct UnlockedCard {
    pub store: CardStore,
    pub data_key: Zeroizing<[u8; KEY_LEN]>,
    pub superblock: SuperblockPayload,
    pub superblock_slot: Slot,
}

impl CardStore {
    /// Initialize a new file-mode card repository at `<card_path>/FRAGE`.
    ///
    /// `card_path` may also be the repository directory itself, provided it
    /// does not already contain a repository.
    pub fn initialize(
        card_path: &Path,
        passphrase: &str,
        totp_secret: &[u8],
        kdf: KdfConfig,
    ) -> Result<Self> {
        let repo_dir = ensure_repo_dir(card_path);
        if repo_dir.exists() {
            let is_empty = std::fs::read_dir(&repo_dir)
                .with_context(|| format!("reading {}", repo_dir.display()))?
                .next()
                .is_none();
            if !is_empty {
                bail!(
                    "{} already exists and is not empty; refusing to initialize over it",
                    repo_dir.display()
                );
            }
        }
        std::fs::create_dir_all(&repo_dir)
            .with_context(|| format!("creating {}", repo_dir.display()))?;

        for directory in [METADATA_LOG_DIR, METADATA_MIRROR_DIR, CONTENT_SEGMENTS_DIR] {
            std::fs::create_dir_all(repo_dir.join(directory))
                .with_context(|| format!("creating {}", repo_dir.join(directory).display()))?;
        }

        let repo_id = random_hex(16);
        let created_at = now_unix();
        let (envelope, dek) =
            KeyEnvelope::create(&repo_id, passphrase, totp_secret, kdf, created_at)?;

        // Empty metadata log placeholders. Later commits append authenticated
        // frames here and in the mirror.
        write_file_durable(&repo_dir.join(METADATA_LOG_DIR).join("000000.FRAGE"), &[])?;
        write_file_durable(
            &repo_dir.join(METADATA_MIRROR_DIR).join("000000.FRAGE"),
            &[],
        )?;

        envelope.write_copies(&repo_dir)?;

        let superblock = SuperblockPayload::initial(&repo_id, created_at);
        superblock::write_slot(&repo_dir, Slot::A, &dek, &superblock)?;
        superblock::write_slot(&repo_dir, Slot::B, &dek, &superblock)?;

        Ok(Self { repo_dir, envelope })
    }

    /// Open an existing file-mode card repository. Does not unlock it.
    pub fn open(card_path: &Path) -> Result<Self> {
        let repo_dir = resolve_repo_dir(card_path)?;
        let envelope = KeyEnvelope::load(&repo_dir)?;
        Ok(Self { repo_dir, envelope })
    }

    /// Verify passphrase + TOTP and decrypt the data key and best superblock.
    pub fn unlock(
        &self,
        passphrase: &str,
        totp_code: &str,
        unix_seconds: u64,
    ) -> Result<UnlockedCard> {
        let data_key = self.envelope.unlock(passphrase, totp_code, unix_seconds)?;
        let (superblock, superblock_slot) =
            superblock::load_best(&self.repo_dir, &data_key, &self.envelope.repo_id)?;
        Ok(UnlockedCard {
            store: self.clone(),
            data_key,
            superblock,
            superblock_slot,
        })
    }
}

impl UnlockedCard {
    pub fn repo_id(&self) -> &str {
        &self.envelope().repo_id
    }

    pub fn envelope(&self) -> &KeyEnvelope {
        &self.store.envelope
    }

    /// Check that both superblock slots decrypt and agree on the repository.
    pub fn verify_superblocks(&self) -> Result<Vec<(Slot, SuperblockPayload)>> {
        let mut out = Vec::new();
        for slot in [Slot::A, Slot::B] {
            let payload = superblock::read_slot(
                &self.store.repo_dir,
                slot,
                &self.data_key,
                &self.store.envelope.repo_id,
            )?;
            out.push((slot, payload));
        }
        Ok(out)
    }
}
