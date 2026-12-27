use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

use crate::block::{BlockContainer, BlockContainerInfo};
use crate::crypto::{KdfConfig, KEY_LEN};
use crate::device;
use crate::envelope::KeyEnvelope;
use crate::lock::{self, LockFile};
use crate::raw::RawImage;
use crate::superblock::{self, Slot, SuperblockPayload};
use crate::util::{ensure_repo_dir, now_unix, random_hex, resolve_repo_dir, write_file_durable};

pub const METADATA_LOG_DIR: &str = "METADATA_LOG";
pub const METADATA_MIRROR_DIR: &str = "METADATA_MIRROR";
pub const CONTENT_SEGMENTS_DIR: &str = "CONTENT_SEGMENTS";

/// Result of claiming an enrollment invite on a card: data key, TOTP secret
/// and the new device slot.
pub type ClaimedDevice = (
    Zeroizing<[u8; KEY_LEN]>,
    Zeroizing<Vec<u8>>,
    crate::envelope::DeviceSlot,
);

/// A Frage card repository. In file mode `repo_dir` is the on-card `FRAGE/`
/// directory; in raw-image, seekable block-container or explicit device mode
/// it is a temporary extracted working tree and `raw`/`block` binds it back to
/// the single container file or device.
#[derive(Clone, Debug)]
pub struct CardStore {
    pub repo_dir: PathBuf,
    pub envelope: KeyEnvelope,
    pub(crate) raw: Option<Arc<RawImage>>,
    pub(crate) block: Option<Arc<BlockContainer>>,
    /// File-mode storage lock. Raw and block backends keep their own lock
    /// inside their handle instead.
    pub(crate) lock: Option<Arc<LockFile>>,
}

/// A card store plus the decrypted in-memory data key and current superblock.
pub struct UnlockedCard {
    pub store: CardStore,
    pub data_key: Zeroizing<[u8; KEY_LEN]>,
    pub superblock: SuperblockPayload,
    pub superblock_slot: Slot,
}

impl CardStore {
    /// Validate a file-mode initialization target without creating the
    /// repository or prompting for credentials. Returns the repository
    /// directory that would be created.
    pub fn preflight_initialize_file(card_path: &Path) -> Result<PathBuf> {
        let repo_dir = ensure_repo_dir(card_path);
        if card_path != repo_dir && card_path.exists() {
            let meta = std::fs::metadata(card_path)
                .with_context(|| format!("stat {}", card_path.display()))?;
            if !meta.is_dir() {
                bail!(
                    "{} exists and is not a directory; refusing to initialize over it",
                    card_path.display()
                );
            }
        }
        if repo_dir.exists() {
            let meta = std::fs::metadata(&repo_dir)
                .with_context(|| format!("stat {}", repo_dir.display()))?;
            if !meta.is_dir() {
                bail!(
                    "{} exists and is not a directory; refusing to initialize over it",
                    repo_dir.display()
                );
            }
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
        Ok(repo_dir)
    }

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
        let repo_dir = Self::preflight_initialize_file(card_path)?;
        if let Some(parent) = repo_dir
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        // Acquire the file-mode lock before writing anything. Re-check the
        // target under the lock to avoid races with another initializer.
        let lock = Arc::new(LockFile::acquire(&lock::file_lock_path(&repo_dir))?);
        let repo_dir = Self::preflight_initialize_file(card_path)?;
        let (envelope, _dek) = Self::initialize_files(&repo_dir, passphrase, totp_secret, kdf)?;
        Ok(Self {
            repo_dir,
            envelope,
            raw: None,
            block: None,
            lock: Some(lock),
        })
    }

    /// Initialize a new raw-image card repository: all card files are stored
    /// inside the single image file at `image_path`, which is published
    /// atomically only after the repository has been initialized and verified.
    pub fn initialize_raw(
        image_path: &Path,
        passphrase: &str,
        totp_secret: &[u8],
        kdf: KdfConfig,
    ) -> Result<Self> {
        let raw = RawImage::create_staging(image_path)?;
        let repo_dir = raw.work_dir().to_path_buf();
        let (envelope, _dek) = Self::initialize_files(&repo_dir, passphrase, totp_secret, kdf)?;
        raw.export()?;
        Ok(Self {
            repo_dir,
            envelope,
            raw: Some(raw),
            block: None,
            lock: None,
        })
    }

    /// Initialize a new seekable fixed-block container (`FRAGEBLK1`). When
    /// `preallocate_mib` is set, the container has a fixed capacity and is
    /// preallocated to that size on disk.
    pub fn initialize_block(
        image_path: &Path,
        preallocate_mib: Option<u64>,
        passphrase: &str,
        totp_secret: &[u8],
        kdf: KdfConfig,
    ) -> Result<Self> {
        let block = BlockContainer::create_staging(image_path, preallocate_mib)?;
        let repo_dir = block.work_dir().to_path_buf();
        let (envelope, dek) = Self::initialize_files(&repo_dir, passphrase, totp_secret, kdf)?;
        block.publish_initial(&dek, &envelope.repo_id)?;
        Ok(Self {
            repo_dir,
            envelope,
            raw: None,
            block: Some(block),
            lock: None,
        })
    }

    /// Initialize a new block container on an explicitly confirmed physical
    /// device. This function refuses non-device paths, OS/boot disks, mounted
    /// volumes, unknown geometry and missing/mismatched confirmation tokens.
    pub fn initialize_device<F>(
        device_path: &Path,
        capacity_mib: u64,
        force_claim: bool,
        passphrase: &str,
        totp_secret: &[u8],
        kdf: KdfConfig,
        confirm_token: F,
    ) -> Result<Self>
    where
        F: FnOnce(&crate::device::DeviceInfo) -> Result<String>,
    {
        let info = device::inspect_device(device_path)?;
        let token = confirm_token(&info)?;
        let info =
            device::authorize_new_container(device_path, capacity_mib, Some(&token), force_claim)?;
        let block = BlockContainer::create_staging_device(&info, capacity_mib, force_claim)?;
        let repo_dir = block.work_dir().to_path_buf();
        let (envelope, dek) = Self::initialize_files(&repo_dir, passphrase, totp_secret, kdf)?;
        block.publish_initial(&dek, &envelope.repo_id)?;
        Ok(Self {
            repo_dir,
            envelope,
            raw: None,
            block: Some(block),
            lock: None,
        })
    }

    fn initialize_files(
        repo_dir: &Path,
        passphrase: &str,
        totp_secret: &[u8],
        kdf: KdfConfig,
    ) -> Result<(KeyEnvelope, Zeroizing<[u8; KEY_LEN]>)> {
        std::fs::create_dir_all(repo_dir)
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

        envelope.write_copies(repo_dir)?;

        let superblock = SuperblockPayload::initial(&repo_id, created_at);
        superblock::write_slot(repo_dir, Slot::A, &dek, &superblock)?;
        superblock::write_slot(repo_dir, Slot::B, &dek, &superblock)?;
        Ok((envelope, dek))
    }

    /// Open an existing file-mode card repository, raw-image card, block
    /// container or explicitly confirmed device. Does not unlock it.
    pub fn open(card_path: &Path) -> Result<Self> {
        if device::is_device_path(card_path) {
            let info = device::authorize_device(card_path, None)?;
            let block = BlockContainer::open_existing_device(&info)?;
            let repo_dir = block.work_dir().to_path_buf();
            let envelope = KeyEnvelope::load(&repo_dir)?;
            return Ok(Self {
                repo_dir,
                envelope,
                raw: None,
                block: Some(block),
                lock: None,
            });
        }
        if card_path.is_file() {
            if BlockContainer::has_magic(card_path)? {
                let block = BlockContainer::open_existing(card_path)?;
                let repo_dir = block.work_dir().to_path_buf();
                let envelope = KeyEnvelope::load(&repo_dir)?;
                return Ok(Self {
                    repo_dir,
                    envelope,
                    raw: None,
                    block: Some(block),
                    lock: None,
                });
            }
            let raw = RawImage::open_existing(card_path)?;
            let repo_dir = raw.work_dir().to_path_buf();
            let envelope = KeyEnvelope::load(&repo_dir)?;
            return Ok(Self {
                repo_dir,
                envelope,
                raw: Some(raw),
                block: None,
                lock: None,
            });
        }
        let repo_dir = resolve_repo_dir(card_path)?;
        let lock = Arc::new(LockFile::acquire(&lock::file_lock_path(&repo_dir))?);
        let envelope = KeyEnvelope::load(&repo_dir)?;
        Ok(Self {
            repo_dir,
            envelope,
            raw: None,
            block: None,
            lock: Some(lock),
        })
    }

    /// Whether this card was opened in raw-image mode.
    pub fn is_raw(&self) -> bool {
        self.raw.is_some()
    }

    /// Whether this card is backed by a seekable fixed-block container
    /// (including the explicit physical-device backend).
    pub fn is_block(&self) -> bool {
        self.block.is_some()
    }

    /// Whether this block container is on an explicitly confirmed physical
    /// device rather than a regular file.
    pub fn is_device(&self) -> bool {
        self.block
            .as_ref()
            .map(|block| block.is_device())
            .unwrap_or(false)
    }

    /// The raw image file path, when this is a raw-image card.
    pub fn raw_image_path(&self) -> Option<&Path> {
        self.raw.as_ref().map(|raw| raw.image_path())
    }

    /// The block container file or device path, when this is a block card.
    pub fn block_container_path(&self) -> Option<&Path> {
        self.block.as_ref().map(|block| block.path())
    }

    /// Information about the unlocked block container state.
    pub fn block_info(&self) -> Option<Result<BlockContainerInfo>> {
        self.block.as_ref().map(|block| block.info())
    }

    /// Publish pending working-tree mutations to the backing store, if any.
    pub(crate) fn persist(&self, data_key: &[u8; KEY_LEN]) -> Result<()> {
        if let Some(raw) = &self.raw {
            raw.export()?;
        }
        if let Some(block) = &self.block {
            block.persist(data_key, &self.envelope.repo_id)?;
        }
        Ok(())
    }

    /// Verify passphrase + TOTP and decrypt the data key and best superblock.
    pub fn unlock(
        &self,
        passphrase: &str,
        totp_code: &str,
        unix_seconds: u64,
    ) -> Result<UnlockedCard> {
        let data_key = self.envelope.unlock(passphrase, totp_code, unix_seconds)?;
        self.unlocked_with_data_key(data_key)
    }

    /// Unlock using a one-time recovery code. Recovery codes do not require
    /// the TOTP code.
    pub fn unlock_with_recovery_code(
        &self,
        recovery_code: &str,
        unix_seconds: u64,
    ) -> Result<UnlockedCard> {
        let data_key = self
            .envelope
            .unlock_with_recovery_code(recovery_code, unix_seconds)?;
        self.unlocked_with_data_key(data_key)
    }

    fn unlocked_with_data_key(&self, data_key: Zeroizing<[u8; KEY_LEN]>) -> Result<UnlockedCard> {
        if let Some(block) = &self.block {
            block.unpack_with_key(&data_key, &self.envelope.repo_id)?;
        }
        let (superblock, superblock_slot) =
            superblock::load_best(&self.repo_dir, &data_key, &self.envelope.repo_id)?;
        Ok(UnlockedCard {
            store: self.clone(),
            data_key,
            superblock,
            superblock_slot,
        })
    }

    /// Replace the key envelope on the card (both copies) after verifying it
    /// reads back identically, then publish the backing store mutation.
    pub fn write_envelope(
        &mut self,
        envelope: KeyEnvelope,
        data_key: &[u8; KEY_LEN],
    ) -> Result<()> {
        if let Some(block) = &self.block {
            block.unpack_with_key(data_key, &self.envelope.repo_id)?;
        }
        envelope.validate()?;
        if envelope.repo_id != self.envelope.repo_id {
            bail!("refusing to replace key envelope with one for a different repository");
        }
        envelope.write_copies(&self.repo_dir)?;
        let reloaded = KeyEnvelope::load(&self.repo_dir)?;
        if reloaded != envelope {
            bail!("key envelope read-back verification failed");
        }
        self.persist(data_key)?;
        self.envelope = envelope;
        Ok(())
    }

    /// Generate replacement recovery codes on the card. All previous recovery
    /// codes stop working once the updated envelope is written.
    pub fn generate_recovery_codes<F>(
        &mut self,
        passphrase: &str,
        totp_code: &str,
        count: usize,
        unix_seconds: u64,
        make_kdf: F,
    ) -> Result<Vec<String>>
    where
        F: FnMut() -> KdfConfig,
    {
        let unlocked = self.unlock(passphrase, totp_code, unix_seconds)?;
        let (updated, codes) = self.envelope.with_new_recovery_codes(
            &unlocked.data_key,
            unix_seconds,
            make_kdf,
            count,
        )?;
        self.write_envelope(updated, &unlocked.data_key)?;
        Ok(codes)
    }

    /// Rewrap the primary passphrase slot with a new passphrase and fresh KDF
    /// salt. Device slots, recovery codes and the TOTP secret are preserved.
    pub fn change_passphrase(
        &mut self,
        old_passphrase: &str,
        totp_code: &str,
        new_passphrase: &str,
        unix_seconds: u64,
        new_kdf: KdfConfig,
    ) -> Result<()> {
        let data_key = self
            .envelope
            .unlock(old_passphrase, totp_code, unix_seconds)?;
        let updated = self.envelope.change_passphrase(
            old_passphrase,
            totp_code,
            new_passphrase,
            unix_seconds,
            new_kdf,
        )?;
        self.write_envelope(updated, &data_key)
    }

    /// Reset the primary passphrase using a recovery code. The TOTP code is
    /// not required because possession of the recovery code already unwraps
    /// the data key.
    pub fn reset_passphrase_with_recovery_code(
        &mut self,
        recovery_code: &str,
        new_passphrase: &str,
        unix_seconds: u64,
        new_kdf: KdfConfig,
    ) -> Result<()> {
        let data_key = self
            .envelope
            .unlock_with_recovery_code(recovery_code, unix_seconds)?;
        let updated =
            self.envelope
                .reset_passphrase_with_data_key(&data_key, new_passphrase, new_kdf)?;
        self.write_envelope(updated, &data_key)
    }

    /// Create a short-lived one-time device enrollment invite in the card key
    /// envelope. Requires an already-enrolled passphrase/device credential and
    /// TOTP.
    pub fn create_enrollment_grant<F>(
        &mut self,
        passphrase: &str,
        totp_code: &str,
        label: &str,
        ttl_seconds: u64,
        unix_seconds: u64,
        make_kdf: F,
    ) -> Result<String>
    where
        F: FnOnce() -> KdfConfig,
    {
        let unlocked = self.unlock(passphrase, totp_code, unix_seconds)?;
        let (updated, invite) = self.envelope.with_enrollment_grant(
            &unlocked.data_key,
            unix_seconds,
            label,
            ttl_seconds,
            make_kdf,
        )?;
        self.write_envelope(updated, &unlocked.data_key)?;
        Ok(invite)
    }

    /// Claim a one-time device enrollment invite, add a device passphrase slot
    /// to the card envelope and return the data key and TOTP secret for the
    /// new PC clone.
    pub fn claim_enrollment(
        &mut self,
        invite_code: &str,
        device_passphrase: &str,
        unix_seconds: u64,
        device_kdf: KdfConfig,
    ) -> Result<ClaimedDevice> {
        let (updated, data_key, totp_secret, slot) = self.envelope.claim_enrollment(
            invite_code,
            device_passphrase,
            device_kdf,
            unix_seconds,
        )?;
        self.write_envelope(updated, &data_key)?;
        Ok((data_key, totp_secret, slot))
    }

    /// Remove an enrolled device credential slot. Requires an existing
    /// passphrase/device credential and TOTP; the primary passphrase slot
    /// always remains.
    pub fn revoke_device(
        &mut self,
        passphrase: &str,
        totp_code: &str,
        slot_id: &str,
        unix_seconds: u64,
    ) -> Result<()> {
        let unlocked = self.unlock(passphrase, totp_code, unix_seconds)?;
        let updated = self.envelope.without_device_slot(slot_id)?;
        self.write_envelope(updated, &unlocked.data_key)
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
