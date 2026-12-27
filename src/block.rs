//! Seekable fixed-block card container (`FRAGEBLK1`).
//!
//! A block container is a single regular file (or, with the explicit device
//! backend, a block device) made of 4096-byte blocks:
//!
//! - blocks 0 and 1: dual checksummed superblocks with an authenticated
//!   encrypted payload describing the current index and generation;
//! - blocks 2..9: a write-ahead journal region holding the next committed
//!   state until both superblocks are published;
//! - blocks 10+: encrypted data blocks, encrypted index chunks and plaintext
//!   checksummed key-envelope bootstrap blocks.
//!
//! All repository files except the passphrase-wrapped key envelope files are
//! encrypted per file block with XChaCha20-Poly1305, bound by AAD to the
//! container UUID and allocated block id. The index and superblock payloads
//! are encrypted and authenticated under keys derived from the repository data
//! key. Unchanged files reuse their previously allocated blocks, so a mutation
//! writes only changed file blocks, a fresh index and the superblock/journal
//! metadata. Freed blocks are reused on later mutations, which also allows a
//! preallocated fixed-capacity container.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::crypto::{open_bytes, seal_bytes, subkey, Sealed, KEY_LEN};
use crate::device::DeviceInfo;
use crate::envelope::{KEY_FILE_A, KEY_FILE_B};
use crate::lock::{self, LockFile};
use crate::util::{b64, b64_decode, hex, now_unix, random_bytes, random_hex, write_file_durable};

pub const BLOCK_SIZE: usize = 4096;
pub const CONTAINER_MAGIC: &[u8; 9] = b"FRAGEBLK1";
pub const SUPERBLOCK_VERSION: u32 = 1;

pub const SUPERBLOCK_A_BLOCK: u64 = 0;
pub const SUPERBLOCK_B_BLOCK: u64 = 1;
pub const JOURNAL_START_BLOCK: u64 = 2;
pub const JOURNAL_BLOCKS: u64 = 8;
pub const DATA_START_BLOCK: u64 = 10;

const JOURNAL_OFFSET: u64 = JOURNAL_START_BLOCK * BLOCK_SIZE as u64;
const JOURNAL_BYTES: usize = JOURNAL_BLOCKS as usize * BLOCK_SIZE;
const HEADER_PREFIX_LEN: usize = 77;
const CHECKSUM_OFFSET: usize = BLOCK_SIZE - 32;
const MAX_PAYLOAD_LEN: usize = CHECKSUM_OFFSET - HEADER_PREFIX_LEN;

const ENVELOPE_MAGIC: &[u8; 9] = b"FRAGEENV1";
const ENVELOPE_VERSION: u32 = 1;
const ENVELOPE_HEADER_LEN: usize = 29;
const ENVELOPE_CHUNK: usize = 3000;
const MAX_ENVELOPE_BLOCKS: usize = 4096;

const DATA_CHUNK: usize = 4000;
const INDEX_CHUNK: usize = 4000;

const PAYLOAD_KIND: &str = "block-superblock";
const INDEX_KIND: &str = "block-index";
const JOURNAL_MAGIC: &str = "FRAGEJRN1";

const DATA_KEY_CONTEXT: &str = "frage/block/data/v1";
const INDEX_KEY_CONTEXT: &str = "frage/block/index/v1";
const SUPERBLOCK_KEY_CONTEXT: &str = "frage/block/superblock/v1";
const JOURNAL_KEY_CONTEXT: &str = "frage/block/journal/v1";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    Dir,
    File,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerEntry {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub blocks: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ContainerIndex {
    format: String,
    kind: String,
    entries: Vec<ContainerEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct SuperblockPayload {
    format: String,
    kind: String,
    repo_id: String,
    generation: u64,
    capacity_blocks: Option<u64>,
    envelope_blocks: [u64; 2],
    index_chunks: Vec<u64>,
    index_len: u64,
    index_hash: String,
    high_water: u64,
    created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SuperblockHeader {
    uuid: [u8; 16],
    generation: u64,
    capacity_blocks: u64,
    envelope_blocks: [u64; 2],
    payload_len: usize,
    payload: Vec<u8>,
    raw: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ContainerState {
    repo_id: String,
    generation: u64,
    capacity_blocks: Option<u64>,
    envelope_blocks: [u64; 2],
    index_chunks: Vec<u64>,
    index_len: u64,
    index_hash: String,
    high_water: u64,
    created_at: u64,
    entries: Vec<ContainerEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct JournalRecord {
    magic: String,
    uuid: String,
    envelope_blocks: [u64; 2],
    payload: SuperblockPayload,
}

#[derive(Clone, Debug)]
pub struct BlockContainerInfo {
    pub path: PathBuf,
    pub block_size: usize,
    pub generation: u64,
    pub capacity_mib: Option<u64>,
    pub high_water_blocks: u64,
    pub entries: usize,
    pub is_device: bool,
}

#[derive(Debug)]
struct WorkEntry {
    path: String,
    kind: EntryKind,
    full_path: PathBuf,
    size: u64,
}

/// A seekable fixed-block card container.
#[derive(Debug)]
pub struct BlockContainer {
    path: PathBuf,
    work_dir: PathBuf,
    is_device: bool,
    force_claim: bool,
    initial_capacity_mib: Option<u64>,
    uuid: [u8; 16],
    expected_device: Option<DeviceInfo>,
    _lock: LockFile,
    state: Mutex<Option<ContainerState>>,
}

impl BlockContainer {
    /// Validate a new block-container file target and capacity without
    /// creating files or prompting for credentials.
    pub fn preflight_create_target(path: &Path, preallocate_mib: Option<u64>) -> Result<()> {
        validate_block_file_target(path, true)?;
        if let Some(mib) = preallocate_mib {
            capacity_blocks_for_mib(mib)?;
        }
        Ok(())
    }

    /// Re-probe an explicitly confirmed physical device and check that its
    /// identity is unchanged before reading or writing.
    fn verify_expected_device(&self) -> Result<()> {
        if let Some(expected) = &self.expected_device {
            expected.verify_current().with_context(|| {
                format!(
                    "re-verifying physical device identity for {}",
                    self.path.display()
                )
            })?;
        }
        Ok(())
    }
    /// The container file/device path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Extracted private working tree binding card operations to this
    /// container.
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    pub fn is_device(&self) -> bool {
        self.is_device
    }

    /// Create a new container file target. `preallocate_mib` fixes the
    /// container capacity and preallocates the file to that size.
    pub fn create_staging(path: &Path, preallocate_mib: Option<u64>) -> Result<Arc<Self>> {
        validate_block_file_target(path, true)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
        let lock = LockFile::acquire(&lock::file_lock_path(path))?;
        clean_stale_container_temps(path)?;
        if path.exists() {
            bail!(
                "{} already exists; refusing to initialize over it",
                path.display()
            );
        }
        if let Some(mib) = preallocate_mib {
            capacity_blocks_for_mib(mib)?;
        }
        Ok(Arc::new(Self {
            path: path.to_path_buf(),
            work_dir: create_container_work_dir()?,
            is_device: false,
            force_claim: false,
            initial_capacity_mib: preallocate_mib,
            uuid: random_bytes::<16>(),
            expected_device: None,
            _lock: lock,
            state: Mutex::new(None),
        }))
    }

    /// Create a new container on a physical device target. The caller must
    /// have already passed the explicit device safety/confirmation checks in
    /// [`crate::device::authorize_new_container`].
    pub(crate) fn create_staging_device(
        info: &DeviceInfo,
        capacity_mib: u64,
        force_claim: bool,
    ) -> Result<Arc<Self>> {
        info.verify_current()?;
        capacity_blocks_for_mib(capacity_mib)?;
        let lock = LockFile::acquire(&lock::device_lock_path(&info.path))?;
        Ok(Arc::new(Self {
            path: info.path.clone(),
            work_dir: create_container_work_dir()?,
            is_device: true,
            force_claim,
            initial_capacity_mib: Some(capacity_mib),
            uuid: random_bytes::<16>(),
            expected_device: Some(info.clone()),
            _lock: lock,
            state: Mutex::new(None),
        }))
    }

    /// Open an existing regular-file container and bootstrap its key-envelope
    /// files (which are needed before the data key is available).
    pub fn open_existing(path: &Path) -> Result<Arc<Self>> {
        validate_block_file_target(path, false)?;
        if !path.is_file() {
            bail!(
                "{} is not a regular Frage block container file (use --mode device for an explicit block device)",
                path.display()
            );
        }
        let lock = LockFile::acquire(&lock::file_lock_path(path))?;
        let header = read_bootstrap_header(path)?;
        let container = Arc::new(Self {
            path: path.to_path_buf(),
            work_dir: create_container_work_dir()?,
            is_device: false,
            force_claim: false,
            initial_capacity_mib: None,
            uuid: header.uuid,
            expected_device: None,
            _lock: lock,
            state: Mutex::new(None),
        });
        container.bootstrap_envelopes(&header)?;
        Ok(container)
    }

    /// Open an existing container on an explicitly confirmed device.
    pub(crate) fn open_existing_device(info: &DeviceInfo) -> Result<Arc<Self>> {
        info.verify_current()?;
        let lock = LockFile::acquire(&lock::device_lock_path(&info.path))?;
        let header = read_bootstrap_header(&info.path)?;
        let container = Arc::new(Self {
            path: info.path.clone(),
            work_dir: create_container_work_dir()?,
            is_device: true,
            force_claim: false,
            initial_capacity_mib: None,
            uuid: header.uuid,
            expected_device: Some(info.clone()),
            _lock: lock,
            state: Mutex::new(None),
        });
        container.bootstrap_envelopes(&header)?;
        Ok(container)
    }

    /// Whether a regular file starts with the block-container magic.
    pub fn has_magic(path: &Path) -> Result<bool> {
        if !path.is_file() {
            return Ok(false);
        }
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(_) => return Ok(false),
        };
        let mut magic = [0u8; CONTAINER_MAGIC.len()];
        Ok(file.read_exact(&mut magic).is_ok() && &magic == CONTAINER_MAGIC)
    }

    pub fn info(&self) -> Result<BlockContainerInfo> {
        let guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("block container state lock was poisoned"))?;
        let state = guard
            .as_ref()
            .ok_or_else(|| anyhow!("block container is locked/unpacked; unlock it first"))?;
        Ok(BlockContainerInfo {
            path: self.path.clone(),
            block_size: BLOCK_SIZE,
            generation: state.generation,
            capacity_mib: state
                .capacity_blocks
                .map(|blocks| (blocks * BLOCK_SIZE as u64) / (1024 * 1024)),
            high_water_blocks: state.high_water,
            entries: state.entries.len(),
            is_device: self.is_device,
        })
    }

    /// Decrypt and verify the container into the private working tree using
    /// the unlocked repository data key.
    pub fn unpack_with_key(&self, data_key: &[u8; KEY_LEN], expected_repo_id: &str) -> Result<()> {
        self.verify_expected_device()?;
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| anyhow!("block container state lock was poisoned"))?;
            if let Some(state) = guard.as_ref() {
                if state.repo_id != expected_repo_id {
                    bail!("block container belongs to a different repository");
                }
                return Ok(());
            }
        }

        let mut file = open_target(&self.path)?;
        let (_, payload) = load_best_superblock(&mut file, &self.uuid, data_key, expected_repo_id)?;

        // A valid authenticated journal newer than the superblocks completes
        // the interrupted publication; an invalid or stale journal is
        // discarded so the previous superblock generation remains
        // authoritative.
        let mut clear_journal_needed = false;
        match read_journal(&mut file, &self.uuid, data_key) {
            Ok(Some(record)) => {
                clear_journal_needed = true;
                if record.magic == JOURNAL_MAGIC
                    && record.uuid == uuid_hex(&self.uuid)
                    && record.envelope_blocks == record.payload.envelope_blocks
                    && record.payload.repo_id == expected_repo_id
                    && record.payload.generation >= payload.generation
                    && validate_state_contents(&mut file, &self.uuid, data_key, &record.payload)
                        .is_ok()
                    && (record.payload.generation > payload.generation || record.payload != payload)
                {
                    self.verify_expected_device()?;
                    let block = encode_superblock(&self.uuid, &record.payload, data_key)?;
                    write_block_at(&mut file, SUPERBLOCK_A_BLOCK, &block, true)?;
                    write_block_at(&mut file, SUPERBLOCK_B_BLOCK, &block, true)?;
                    file.sync_all()
                        .context("syncing replayed container superblocks")?;
                }
            }
            Ok(None) => {
                // No pending journal record.
            }
            Err(_) => {
                // Unauthenticated/garbled journal data is ignored and cleared
                // so it cannot confuse a later commit.
                clear_journal_needed = true;
            }
        }
        if clear_journal_needed {
            clear_journal(&mut file)?;
            file.sync_all()
                .context("syncing cleared container journal")?;
        }

        // Re-load the best authenticated superblock after any replay.
        let (_, best_payload) =
            load_best_superblock(&mut file, &self.uuid, data_key, expected_repo_id)?;
        validate_payload_bounds(&best_payload)?;
        let index = load_index(&mut file, &self.uuid, data_key, &best_payload)?;
        let state = state_from_payload(&best_payload, Some(index.entries.clone()))?;
        extract_state(
            &mut file,
            &self.work_dir,
            &self.uuid,
            data_key,
            &best_payload,
            &index,
        )?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("block container state lock was poisoned"))?;
        *guard = Some(state);
        Ok(())
    }

    /// Publish a newly initialized working tree as a fresh container file or
    /// device. This creates the target atomically for regular files.
    pub fn publish_initial(&self, data_key: &[u8; KEY_LEN], repo_id: &str) -> Result<u64> {
        self.verify_expected_device()?;
        {
            let guard = self
                .state
                .lock()
                .map_err(|_| anyhow!("block container state lock was poisoned"))?;
            if guard.is_some() {
                bail!("block container was already published");
            }
        }
        let capacity_blocks = match self.initial_capacity_mib {
            Some(mib) => Some(capacity_blocks_for_mib(mib)?),
            None if self.is_device => bail!("device containers require an explicit capacity"),
            None => None,
        };
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow!("block container path has no valid file name"))?;

        let mut temp_path = None;
        let mut file = if self.is_device {
            let mut file = open_device_for_initialize(&self.path)?;
            let mut probe = [0u8; BLOCK_SIZE];
            let mut filled = 0usize;
            while filled < probe.len() {
                match file.read(&mut probe[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(err).context("probing physical device before initialization")
                    }
                }
            }
            let blank = probe[..filled].iter().all(|byte| *byte == 0);
            let already_magic = filled >= CONTAINER_MAGIC.len()
                && &probe[..CONTAINER_MAGIC.len()] == CONTAINER_MAGIC;
            if already_magic {
                bail!(
                    "refusing to initialize over {}: it already contains a FRAGEBLK1 container",
                    self.path.display()
                );
            }
            if filled > 0 && !blank && !self.force_claim {
                bail!(
                    "refusing to claim device {}: it is not blank (pass explicit --force-claim to overwrite existing data)",
                    self.path.display()
                );
            }
            file
        } else {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating directory {}", parent.display()))?;
            }
            let temp = parent.join(format!(".{file_name}.tmp-{}", random_hex(8)));
            let file = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&temp)
                .with_context(|| format!("creating temporary container {}", temp.display()))?;
            temp_path = Some(temp);
            file
        };

        let result = (|| -> Result<ContainerState> {
            if !self.is_device {
                if let Some(capacity) = capacity_blocks {
                    let len = capacity
                        .checked_mul(BLOCK_SIZE as u64)
                        .ok_or_else(|| anyhow!("container capacity overflow"))?;
                    file.set_len(len)
                        .with_context(|| format!("preallocating container to {len} bytes"))?;
                } else {
                    // Reserve the superblock and journal area immediately so
                    // journal reads always have a complete region.
                    file.set_len(JOURNAL_OFFSET + JOURNAL_BYTES as u64)
                        .context("reserving container header/journal area")?;
                }
            }
            clear_journal(&mut file)?;
            let new_state = build_and_write_state_in(
                &self.work_dir,
                &mut file,
                &StateBuild {
                    baseline: None,
                    uuid: &self.uuid,
                    data_key,
                    repo_id,
                    new_generation: 1,
                    capacity_blocks,
                    force_rewrite: false,
                },
            )?;
            self.verify_expected_device()?;
            write_superblocks_and_clear_journal(&mut file, &self.uuid, data_key, &new_state)?;
            file.sync_all()
                .context("syncing newly published block container")?;
            Ok(new_state)
        })();

        let new_state = match result {
            Ok(state) => state,
            Err(err) => {
                drop(file);
                if let Some(temp) = &temp_path {
                    let _ = fs::remove_file(temp);
                }
                return Err(err);
            }
        };
        drop(file);
        if let Some(temp) = temp_path {
            if self.path.exists() {
                let _ = fs::remove_file(&temp);
                bail!(
                    "{} already exists; refusing to replace it during container publication",
                    self.path.display()
                );
            }
            if let Err(err) = fs::rename(&temp, &self.path) {
                let _ = fs::remove_file(&temp);
                return Err(err).with_context(|| {
                    format!(
                        "publishing block container {} from verified temporary file",
                        self.path.display()
                    )
                });
            }
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("block container state lock was poisoned"))?;
        *guard = Some(new_state);
        Ok(1)
    }

    /// Persist the current working tree to an existing container, writing
    /// only changed file blocks, a fresh index and a journaled superblock
    /// generation. Returns the new container generation.
    pub fn persist(&self, data_key: &[u8; KEY_LEN], repo_id: &str) -> Result<u64> {
        self.verify_expected_device()?;
        let current = {
            let guard = self
                .state
                .lock()
                .map_err(|_| anyhow!("block container state lock was poisoned"))?;
            guard
                .clone()
                .ok_or_else(|| anyhow!("block container is not unlocked; cannot persist"))?
        };
        if current.repo_id != repo_id {
            bail!("block container belongs to a different repository");
        }
        let mut file = open_target(&self.path)?;
        // Detect out-of-band updates from another handle.
        let (_, on_disk_payload) = load_best_superblock(&mut file, &self.uuid, data_key, repo_id)?;
        if on_disk_payload.generation != current.generation {
            bail!(
                "block container {} changed on disk (generation {} != {}) since it was opened; reopen it",
                self.path.display(),
                on_disk_payload.generation,
                current.generation
            );
        }
        if on_disk_payload != payload_from_state(&current) {
            bail!(
                "block container {} changed on disk at generation {} (authenticated payload differs from the opened state); reopen it",
                self.path.display(),
                current.generation
            );
        }
        let new_state = build_and_write_state_in(
            &self.work_dir,
            &mut file,
            &StateBuild {
                baseline: Some(&current),
                uuid: &self.uuid,
                data_key,
                repo_id,
                new_generation: current
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("container generation overflow"))?,
                capacity_blocks: current.capacity_blocks,
                force_rewrite: false,
            },
        )?;
        self.verify_expected_device()?;
        write_superblocks_and_clear_journal(&mut file, &self.uuid, data_key, &new_state)?;
        file.sync_all()
            .context("syncing persisted block container")?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("block container state lock was poisoned"))?;
        *guard = Some(new_state.clone());
        Ok(new_state.generation)
    }

    /// Persist the current working tree while re-encrypting every block under
    /// a rotated repository data key. Existing blocks remain untouched until
    /// the new journaled superblocks authenticate under the new key; new
    /// blocks are staged in free or unallocated space, so a failure before
    /// publication leaves the previous key/state authoritative.
    pub fn persist_rotated(
        &self,
        old_data_key: &[u8; KEY_LEN],
        new_data_key: &[u8; KEY_LEN],
        repo_id: &str,
    ) -> Result<u64> {
        self.verify_expected_device()?;
        let current = {
            let guard = self
                .state
                .lock()
                .map_err(|_| anyhow!("block container state lock was poisoned"))?;
            guard
                .clone()
                .ok_or_else(|| anyhow!("block container is not unlocked; cannot persist"))?
        };
        if current.repo_id != repo_id {
            bail!("block container belongs to a different repository");
        }
        let mut file = open_target(&self.path)?;
        let (_, on_disk_payload) =
            load_best_superblock(&mut file, &self.uuid, old_data_key, repo_id)?;
        if on_disk_payload.generation != current.generation {
            bail!(
                "block container {} changed on disk (generation {} != {}) since it was opened; reopen it",
                self.path.display(),
                on_disk_payload.generation,
                current.generation
            );
        }
        if on_disk_payload != payload_from_state(&current) {
            bail!(
                "block container {} changed on disk at generation {} (authenticated payload differs from the opened state); reopen it",
                self.path.display(),
                current.generation
            );
        }
        let new_state = build_and_write_state_in(
            &self.work_dir,
            &mut file,
            &StateBuild {
                baseline: Some(&current),
                uuid: &self.uuid,
                data_key: new_data_key,
                repo_id,
                new_generation: current
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("container generation overflow"))?,
                capacity_blocks: current.capacity_blocks,
                force_rewrite: true,
            },
        )?;
        self.verify_expected_device()?;
        write_superblocks_and_clear_journal(&mut file, &self.uuid, new_data_key, &new_state)?;
        file.sync_all().context("syncing rotated block container")?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow!("block container state lock was poisoned"))?;
        *guard = Some(new_state.clone());
        Ok(new_state.generation)
    }

    fn bootstrap_envelopes(&self, header: &SuperblockHeader) -> Result<()> {
        self.verify_expected_device()?;
        let mut file = open_target(&self.path)?;
        let (env_a, _) = read_envelope_blob(&mut file, header.envelope_blocks[0], KEY_FILE_A)?;
        let (env_b, _) = read_envelope_blob(&mut file, header.envelope_blocks[1], KEY_FILE_B)?;
        write_file_durable(&self.work_dir.join(KEY_FILE_A), &env_a)?;
        write_file_durable(&self.work_dir.join(KEY_FILE_B), &env_b)?;
        Ok(())
    }
}

impl Drop for BlockContainer {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

fn capacity_blocks_for_mib(mib: u64) -> Result<u64> {
    let bytes = mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow!("container capacity is too large"))?;
    let blocks = bytes / BLOCK_SIZE as u64;
    if blocks <= DATA_START_BLOCK {
        bail!(
            "container capacity {mib} MiB is too small (minimum is {} blocks / {} MiB)",
            DATA_START_BLOCK + 1,
            ((DATA_START_BLOCK + 1) * BLOCK_SIZE as u64).div_ceil(1024 * 1024)
        );
    }
    Ok(blocks)
}

fn validate_block_file_target(path: &Path, for_initialize: bool) -> Result<()> {
    if path.as_os_str().is_empty() {
        bail!("block container path is empty");
    }
    let text = path.to_string_lossy();
    if text.starts_with(r"\\.\") || text.starts_with(r"\\?\GLOBALROOT") {
        bail!(
            "refusing block file target {}: device paths require the explicit --mode device backend",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        if text.starts_with("/dev/") {
            bail!(
                "refusing block file target {}: device paths require the explicit --mode device backend",
                path.display()
            );
        }
    }
    if path.is_dir() {
        bail!(
            "refusing block container target {}: it is a directory",
            path.display()
        );
    }
    if for_initialize && path.exists() {
        bail!(
            "{} already exists; refusing to initialize over it",
            path.display()
        );
    }
    if !for_initialize {
        if let Ok(meta) = fs::metadata(path) {
            if !meta.is_file() {
                bail!(
                    "refusing block container target {}: not a regular container file",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

fn clean_stale_container_temps(path: &Path) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return Ok(());
    };
    if !parent.is_dir() {
        return Ok(());
    }
    let prefix = format!(".{file_name}.tmp-");
    for entry in
        fs::read_dir(parent).with_context(|| format!("reading directory {}", parent.display()))?
    {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(&prefix) {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

fn create_container_work_dir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let candidate = base.join(format!("frage-block-{}", random_hex(12)));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("creating block work dir {}", candidate.display()))
            }
        }
    }
    bail!("could not allocate a temporary block working directory");
}

fn open_target(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("opening block container {}", path.display()))
}

fn open_device_for_initialize(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| {
            format!(
                "opening device {} for container initialization",
                path.display()
            )
        })
}

fn read_block_at(file: &mut File, block_id: u64) -> Result<[u8; BLOCK_SIZE]> {
    let offset = block_id
        .checked_mul(BLOCK_SIZE as u64)
        .ok_or_else(|| anyhow!("block offset overflow for block {block_id}"))?;
    file.seek(SeekFrom::Start(offset))
        .with_context(|| format!("seeking to block {block_id}"))?;
    let mut buf = [0u8; BLOCK_SIZE];
    file.read_exact(&mut buf)
        .with_context(|| format!("reading block {block_id}"))?;
    Ok(buf)
}

fn write_block_at(
    file: &mut File,
    block_id: u64,
    block: &[u8; BLOCK_SIZE],
    sync: bool,
) -> Result<()> {
    let offset = block_id
        .checked_mul(BLOCK_SIZE as u64)
        .ok_or_else(|| anyhow!("block offset overflow for block {block_id}"))?;
    file.seek(SeekFrom::Start(offset))
        .with_context(|| format!("seeking to block {block_id}"))?;
    file.write_all(block)
        .with_context(|| format!("writing block {block_id}"))?;
    if sync {
        file.sync_all()
            .with_context(|| format!("syncing block {block_id}"))?;
    }
    Ok(())
}

fn uuid_hex(uuid: &[u8; 16]) -> String {
    hex(uuid)
}

// ----------------------------------------------------------------------
// Compact AEAD encoding for blocks and payloads
// ----------------------------------------------------------------------

fn seal_compact(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let sealed = seal_bytes(key, plaintext, aad)?;
    let nonce = b64_decode(&sealed.nonce).context("decoding nonce")?;
    let ciphertext = b64_decode(&sealed.ciphertext).context("decoding ciphertext")?;
    let mut out = Vec::with_capacity(nonce.len() + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_compact(key: &[u8; KEY_LEN], compact: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if compact.len() < 24 + 16 {
        bail!("sealed payload is too short");
    }
    let sealed = Sealed {
        nonce: b64(&compact[..24]),
        ciphertext: b64(&compact[24..]),
    };
    open_bytes(key, &sealed, aad)
}

fn seal_block(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<[u8; BLOCK_SIZE]> {
    let compact = seal_compact(key, plaintext, aad)?;
    if compact.len() + 4 > BLOCK_SIZE {
        bail!(
            "encrypted block payload is too large ({} bytes)",
            compact.len() + 4
        );
    }
    let mut block = [0u8; BLOCK_SIZE];
    block[..4].copy_from_slice(&(compact.len() as u32).to_be_bytes());
    block[4..4 + compact.len()].copy_from_slice(&compact);
    Ok(block)
}

fn open_block(key: &[u8; KEY_LEN], block: &[u8; BLOCK_SIZE], aad: &[u8]) -> Result<Vec<u8>> {
    let len = u32::from_be_bytes([block[0], block[1], block[2], block[3]]) as usize;
    if len < 24 + 16 || len + 4 > BLOCK_SIZE {
        bail!("encrypted block has an invalid payload length");
    }
    if block[4 + len..].iter().any(|byte| *byte != 0) {
        bail!("encrypted block has non-zero trailing padding");
    }
    open_compact(key, &block[4..4 + len], aad)
}

fn data_key_for(data_key: &[u8; KEY_LEN], context: &str) -> zeroize::Zeroizing<[u8; KEY_LEN]> {
    subkey(data_key, context)
}

fn superblock_aad(uuid: &[u8; 16], generation: u64) -> Vec<u8> {
    format!("FRAGEBLK1|superblock|{}|{generation}", uuid_hex(uuid)).into_bytes()
}

fn block_data_aad(uuid: &[u8; 16], block_id: u64) -> Vec<u8> {
    format!("FRAGEBLK1|data|{}|{block_id}", uuid_hex(uuid)).into_bytes()
}

fn index_aad(uuid: &[u8; 16], generation: u64, chunk_index: usize, block_id: u64) -> Vec<u8> {
    format!(
        "FRAGEBLK1|index|{}|{generation}|{chunk_index}|{block_id}",
        uuid_hex(uuid)
    )
    .into_bytes()
}

fn journal_aad(uuid: &[u8; 16]) -> Vec<u8> {
    format!("FRAGEBLK1|journal|{}", uuid_hex(uuid)).into_bytes()
}

// ----------------------------------------------------------------------
// Superblocks
// ----------------------------------------------------------------------

fn encode_superblock(
    uuid: &[u8; 16],
    payload: &SuperblockPayload,
    data_key: &[u8; KEY_LEN],
) -> Result<[u8; BLOCK_SIZE]> {
    let key = data_key_for(data_key, SUPERBLOCK_KEY_CONTEXT);
    let plaintext = serde_json::to_vec(payload).context("encoding container superblock payload")?;
    let compact = seal_compact(&key, &plaintext, &superblock_aad(uuid, payload.generation))?;
    if compact.len() > MAX_PAYLOAD_LEN {
        bail!("container superblock payload is too large");
    }
    let mut block = [0u8; BLOCK_SIZE];
    block[..CONTAINER_MAGIC.len()].copy_from_slice(CONTAINER_MAGIC);
    block[9..13].copy_from_slice(&SUPERBLOCK_VERSION.to_be_bytes());
    block[13..17].copy_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
    block[17..21].copy_from_slice(&0u32.to_be_bytes());
    block[21..37].copy_from_slice(uuid);
    block[37..45].copy_from_slice(&payload.generation.to_be_bytes());
    block[45..53].copy_from_slice(&payload.capacity_blocks.unwrap_or(0).to_be_bytes());
    block[53..61].copy_from_slice(&payload.envelope_blocks[0].to_be_bytes());
    block[61..69].copy_from_slice(&payload.envelope_blocks[1].to_be_bytes());
    block[69..73].copy_from_slice(&(compact.len() as u32).to_be_bytes());
    block[73..77].copy_from_slice(&0u32.to_be_bytes());
    block[HEADER_PREFIX_LEN..HEADER_PREFIX_LEN + compact.len()].copy_from_slice(&compact);
    let checksum = blake3::hash(&block[..CHECKSUM_OFFSET]);
    block[CHECKSUM_OFFSET..].copy_from_slice(checksum.as_bytes());
    Ok(block)
}

fn parse_superblock_block(block: &[u8; BLOCK_SIZE]) -> Result<SuperblockHeader> {
    if &block[..CONTAINER_MAGIC.len()] != CONTAINER_MAGIC {
        bail!("bad container magic");
    }
    let version = u32::from_be_bytes([block[9], block[10], block[11], block[12]]);
    if version != SUPERBLOCK_VERSION {
        bail!("unsupported container version {version}");
    }
    let block_size = u32::from_be_bytes([block[13], block[14], block[15], block[16]]);
    if block_size as usize != BLOCK_SIZE {
        bail!("unsupported container block size {block_size}");
    }
    let flags = u32::from_be_bytes([block[17], block[18], block[19], block[20]]);
    if flags != 0 {
        bail!("unsupported container flags {flags}");
    }
    let reserved = u32::from_be_bytes([block[73], block[74], block[75], block[76]]);
    if reserved != 0 {
        bail!("container superblock reserved field is non-zero");
    }
    let stored_checksum = &block[CHECKSUM_OFFSET..];
    let computed = blake3::hash(&block[..CHECKSUM_OFFSET]);
    if stored_checksum != computed.as_bytes() {
        bail!("container superblock checksum mismatch");
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&block[21..37]);
    if uuid.iter().all(|byte| *byte == 0) {
        bail!("container superblock has an empty UUID");
    }
    let generation = u64::from_be_bytes(block[37..45].try_into().unwrap());
    if generation == 0 {
        bail!("container superblock generation is zero");
    }
    let capacity_blocks = u64::from_be_bytes(block[45..53].try_into().unwrap());
    let envelope_a = u64::from_be_bytes(block[53..61].try_into().unwrap());
    let envelope_b = u64::from_be_bytes(block[61..69].try_into().unwrap());
    let payload_len = u32::from_be_bytes([block[69], block[70], block[71], block[72]]) as usize;
    if !(24 + 16..=MAX_PAYLOAD_LEN).contains(&payload_len) {
        bail!("container superblock payload length is invalid");
    }
    if block[HEADER_PREFIX_LEN + payload_len..CHECKSUM_OFFSET]
        .iter()
        .any(|byte| *byte != 0)
    {
        bail!("container superblock has non-zero trailing padding");
    }
    for id in [envelope_a, envelope_b] {
        if id < DATA_START_BLOCK {
            bail!("container superblock envelope pointer {id} is in a reserved area");
        }
        if capacity_blocks > 0 && id >= capacity_blocks {
            bail!("container superblock envelope pointer {id} exceeds capacity");
        }
    }
    Ok(SuperblockHeader {
        uuid,
        generation,
        capacity_blocks,
        envelope_blocks: [envelope_a, envelope_b],
        payload_len,
        payload: block[HEADER_PREFIX_LEN..HEADER_PREFIX_LEN + payload_len].to_vec(),
        raw: block.to_vec(),
    })
}

fn read_header_copies(file: &mut File) -> (Vec<SuperblockHeader>, Vec<String>) {
    let mut valid = Vec::new();
    let mut errors = Vec::new();
    for (slot, block_id) in [("A", SUPERBLOCK_A_BLOCK), ("B", SUPERBLOCK_B_BLOCK)] {
        match read_block_at(file, block_id).and_then(|block| parse_superblock_block(&block)) {
            Ok(header) => valid.push(header),
            Err(err) => errors.push(format!("slot {slot}: {err:#}")),
        }
    }
    valid.sort_by_key(|header| header.generation);
    valid.reverse();
    (valid, errors)
}

fn read_bootstrap_header(path: &Path) -> Result<SuperblockHeader> {
    let mut file = open_target(path)?;
    let (mut valid, errors) = read_header_copies(&mut file);
    if valid.is_empty() {
        bail!(
            "no valid block container superblock copy found in {}: {}",
            path.display(),
            errors.join("; ")
        );
    }
    if valid.len() >= 2
        && valid[0].generation == valid[1].generation
        && valid[0].raw != valid[1].raw
    {
        bail!("both block container superblocks are valid but disagree at the same generation");
    }
    Ok(valid.remove(0))
}

fn load_best_superblock(
    file: &mut File,
    uuid: &[u8; 16],
    data_key: &[u8; KEY_LEN],
    expected_repo_id: &str,
) -> Result<(SuperblockHeader, SuperblockPayload)> {
    let (headers, header_errors) = read_header_copies(file);
    if headers.is_empty() {
        bail!(
            "no valid container superblock copy found: {}",
            header_errors.join("; ")
        );
    }
    let key = data_key_for(data_key, SUPERBLOCK_KEY_CONTEXT);
    let mut valid: Vec<(SuperblockHeader, SuperblockPayload)> = Vec::new();
    let mut errors = header_errors;
    for header in headers {
        if header.uuid != *uuid {
            errors.push("superblock UUID mismatch".to_string());
            continue;
        }
        let aad = superblock_aad(uuid, header.generation);
        let plaintext = match open_compact(&key, &header.payload, &aad) {
            Ok(plaintext) => plaintext,
            Err(err) => {
                errors.push(format!(
                    "generation {} payload authentication failed: {err:#}",
                    header.generation
                ));
                continue;
            }
        };
        let payload: SuperblockPayload = match serde_json::from_slice(&plaintext) {
            Ok(payload) => payload,
            Err(err) => {
                errors.push(format!(
                    "generation {} payload decode failed: {err}",
                    header.generation
                ));
                continue;
            }
        };
        if payload.format != "FRAGEBLK1" || payload.kind != PAYLOAD_KIND {
            errors.push(format!(
                "generation {} has an unexpected payload header",
                header.generation
            ));
            continue;
        }
        if payload.repo_id != expected_repo_id {
            errors.push(format!(
                "generation {} belongs to a different repository",
                header.generation
            ));
            continue;
        }
        if payload.generation != header.generation {
            errors.push(format!(
                "generation {} payload disagrees with header",
                header.generation
            ));
            continue;
        }
        if payload.envelope_blocks != header.envelope_blocks {
            errors.push(format!(
                "generation {} envelope pointers disagree",
                header.generation
            ));
            continue;
        }
        if payload.capacity_blocks.unwrap_or(0) != header.capacity_blocks {
            errors.push(format!(
                "generation {} capacity disagrees",
                header.generation
            ));
            continue;
        }
        if let Err(err) = validate_payload_bounds(&payload) {
            errors.push(format!(
                "generation {} payload bounds are invalid: {err:#}",
                header.generation
            ));
            continue;
        }
        valid.push((header, payload));
    }
    if valid.is_empty() {
        bail!(
            "no authenticated container superblock copy found: {}",
            errors.join("; ")
        );
    }
    valid.sort_by_key(|(header, _)| header.generation);
    if valid.len() >= 2
        && valid[valid.len() - 1].0.generation == valid[valid.len() - 2].0.generation
        && valid[valid.len() - 1].1 != valid[valid.len() - 2].1
    {
        bail!("both container superblocks decrypt but disagree at the same generation");
    }
    Ok(valid.pop().unwrap())
}

/// Validate the structural bounds of an authenticated superblock payload
/// before any block pointers from it are dereferenced.
fn validate_payload_bounds(payload: &SuperblockPayload) -> Result<()> {
    if payload.format != "FRAGEBLK1" || payload.kind != PAYLOAD_KIND {
        bail!("container superblock payload has an unexpected header");
    }
    if payload.generation == 0 {
        bail!("container superblock generation is zero");
    }
    if payload.repo_id.is_empty() {
        bail!("container superblock repository id is empty");
    }
    if let Some(capacity) = payload.capacity_blocks {
        if capacity <= DATA_START_BLOCK {
            bail!("container capacity {capacity} is too small");
        }
    }
    if payload.high_water < DATA_START_BLOCK {
        bail!("container superblock high-water mark is below the data area");
    }
    if let Some(capacity) = payload.capacity_blocks {
        if payload.high_water > capacity {
            bail!("container superblock high-water mark exceeds capacity");
        }
    }
    let check_pointer = |label: &str, block: u64| -> Result<()> {
        if block < DATA_START_BLOCK {
            bail!("container {label} pointer {block} is in a reserved area");
        }
        if block >= payload.high_water {
            bail!("container {label} pointer {block} is outside allocated blocks");
        }
        if let Some(capacity) = payload.capacity_blocks {
            if block >= capacity {
                bail!("container {label} pointer {block} exceeds capacity");
            }
        }
        Ok(())
    };
    check_pointer("envelope", payload.envelope_blocks[0])?;
    check_pointer("envelope", payload.envelope_blocks[1])?;
    if payload.envelope_blocks[0] == payload.envelope_blocks[1] {
        bail!("container envelope pointers are not distinct");
    }
    if payload.index_chunks.is_empty() {
        bail!("container superblock has no index chunks");
    }
    let mut seen_chunks = BTreeSet::new();
    for block in &payload.index_chunks {
        check_pointer("index", *block)?;
        if payload.envelope_blocks.contains(block) {
            bail!("container index pointer {block} collides with an envelope pointer");
        }
        if !seen_chunks.insert(*block) {
            bail!("container index pointer {block} is duplicated");
        }
    }
    if payload.index_len == 0 {
        bail!("container index length is zero");
    }
    let chunks = payload.index_chunks.len() as u64;
    let min_len = (chunks - 1)
        .checked_mul(INDEX_CHUNK as u64)
        .ok_or_else(|| anyhow!("container index length overflow"))?;
    let max_len = chunks
        .checked_mul(INDEX_CHUNK as u64)
        .ok_or_else(|| anyhow!("container index length overflow"))?;
    if payload.index_len <= min_len || payload.index_len > max_len {
        bail!(
            "container index length {} is inconsistent with {} index chunk(s)",
            payload.index_len,
            payload.index_chunks.len()
        );
    }
    if payload.index_hash.len() != 64 || !payload.index_hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("container superblock has an invalid index hash");
    }
    Ok(())
}

fn state_from_payload(
    payload: &SuperblockPayload,
    entries: Option<Vec<ContainerEntry>>,
) -> Result<ContainerState> {
    validate_payload_bounds(payload)?;
    Ok(ContainerState {
        repo_id: payload.repo_id.clone(),
        generation: payload.generation,
        capacity_blocks: payload.capacity_blocks,
        envelope_blocks: payload.envelope_blocks,
        index_chunks: payload.index_chunks.clone(),
        index_len: payload.index_len,
        index_hash: payload.index_hash.clone(),
        high_water: payload.high_water,
        created_at: payload.created_at,
        entries: entries.unwrap_or_default(),
    })
}

// ----------------------------------------------------------------------
// Envelope bootstrap blocks
// ----------------------------------------------------------------------

fn encode_envelope_block(name: &str, data: &[u8], next_block: u64) -> Result<[u8; BLOCK_SIZE]> {
    let name_bytes = name.as_bytes();
    if name_bytes.len() > 64 {
        bail!("key envelope name is too long");
    }
    if data.len() > ENVELOPE_CHUNK {
        bail!("envelope chunk is too large");
    }
    let end = ENVELOPE_HEADER_LEN + name_bytes.len() + data.len();
    if end > CHECKSUM_OFFSET {
        bail!("envelope block is too large");
    }
    let mut block = [0u8; BLOCK_SIZE];
    block[..ENVELOPE_MAGIC.len()].copy_from_slice(ENVELOPE_MAGIC);
    block[9..13].copy_from_slice(&ENVELOPE_VERSION.to_be_bytes());
    block[13..17].copy_from_slice(&(data.len() as u32).to_be_bytes());
    block[17..21].copy_from_slice(&(name_bytes.len() as u32).to_be_bytes());
    block[21..29].copy_from_slice(&next_block.to_be_bytes());
    block[ENVELOPE_HEADER_LEN..ENVELOPE_HEADER_LEN + name_bytes.len()].copy_from_slice(name_bytes);
    let data_start = ENVELOPE_HEADER_LEN + name_bytes.len();
    block[data_start..data_start + data.len()].copy_from_slice(data);
    let checksum = blake3::hash(&block[..CHECKSUM_OFFSET]);
    block[CHECKSUM_OFFSET..].copy_from_slice(checksum.as_bytes());
    Ok(block)
}

fn read_envelope_blob(
    file: &mut File,
    first_block: u64,
    expected_name: &str,
) -> Result<(Vec<u8>, Vec<u64>)> {
    let mut out = Vec::new();
    let mut ids = Vec::new();
    let mut visited = BTreeSet::new();
    let mut current = first_block;
    loop {
        if current < DATA_START_BLOCK {
            bail!("envelope block pointer {current} is in a reserved area");
        }
        if !visited.insert(current) {
            bail!("envelope block chain contains a cycle at block {current}");
        }
        if ids.len() >= MAX_ENVELOPE_BLOCKS {
            bail!("envelope block chain is unreasonably long");
        }
        let block = read_block_at(file, current)?;
        if &block[..ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC {
            bail!("envelope block {current} has bad magic");
        }
        let version = u32::from_be_bytes([block[9], block[10], block[11], block[12]]);
        if version != ENVELOPE_VERSION {
            bail!("envelope block {current} has unsupported version {version}");
        }
        if block[CHECKSUM_OFFSET..] != blake3::hash(&block[..CHECKSUM_OFFSET]).as_bytes()[..] {
            bail!("envelope block {current} checksum mismatch");
        }
        let data_len = u32::from_be_bytes([block[13], block[14], block[15], block[16]]) as usize;
        let name_len = u32::from_be_bytes([block[17], block[18], block[19], block[20]]) as usize;
        let next_block = u64::from_be_bytes(block[21..29].try_into().unwrap());
        if name_len == 0 || name_len > 64 || data_len > ENVELOPE_CHUNK {
            bail!("envelope block {current} has invalid lengths");
        }
        let name_start = ENVELOPE_HEADER_LEN;
        let name_end = name_start + name_len;
        let data_end = name_end + data_len;
        if data_end > CHECKSUM_OFFSET {
            bail!("envelope block {current} lengths exceed block bounds");
        }
        if block[data_end..CHECKSUM_OFFSET]
            .iter()
            .any(|byte| *byte != 0)
        {
            bail!("envelope block {current} has non-zero trailing padding");
        }
        let name = std::str::from_utf8(&block[name_start..name_end])
            .with_context(|| format!("envelope block {current} name is not UTF-8"))?;
        if name != expected_name {
            bail!("envelope block {current} is named '{name}', expected '{expected_name}'");
        }
        out.extend_from_slice(&block[name_end..data_end]);
        ids.push(current);
        if next_block == 0 {
            break;
        }
        current = next_block;
    }
    Ok((out, ids))
}

// ----------------------------------------------------------------------
// Journal
// ----------------------------------------------------------------------

fn write_journal(
    file: &mut File,
    uuid: &[u8; 16],
    data_key: &[u8; KEY_LEN],
    record: &JournalRecord,
) -> Result<()> {
    let key = data_key_for(data_key, JOURNAL_KEY_CONTEXT);
    let plaintext = serde_json::to_vec(record).context("encoding container journal record")?;
    let compact = seal_compact(&key, &plaintext, &journal_aad(uuid))?;
    if compact.len() + 4 > JOURNAL_BYTES {
        bail!("container journal record is too large");
    }
    let mut region = vec![0u8; JOURNAL_BYTES];
    region[..4].copy_from_slice(&(compact.len() as u32).to_be_bytes());
    region[4..4 + compact.len()].copy_from_slice(&compact);
    file.seek(SeekFrom::Start(JOURNAL_OFFSET))
        .context("seeking container journal")?;
    file.write_all(&region)
        .context("writing container journal")?;
    Ok(())
}

fn read_journal(
    file: &mut File,
    uuid: &[u8; 16],
    data_key: &[u8; KEY_LEN],
) -> Result<Option<JournalRecord>> {
    file.seek(SeekFrom::Start(JOURNAL_OFFSET))
        .context("seeking container journal")?;
    let mut region = vec![0u8; JOURNAL_BYTES];
    let mut filled = 0usize;
    while filled < region.len() {
        match file.read(&mut region[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(err).context("reading container journal"),
        }
    }
    if filled < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([region[0], region[1], region[2], region[3]]) as usize;
    if len == 0 {
        return Ok(None);
    }
    if len < 24 + 16 || len + 4 > JOURNAL_BYTES || filled < 4 + len {
        bail!("container journal has an invalid length");
    }
    if region[4 + len..].iter().any(|byte| *byte != 0) {
        bail!("container journal has non-zero trailing padding");
    }
    let key = data_key_for(data_key, JOURNAL_KEY_CONTEXT);
    let plaintext = open_compact(&key, &region[4..4 + len], &journal_aad(uuid))?;
    let record: JournalRecord =
        serde_json::from_slice(&plaintext).context("decoding container journal record")?;
    Ok(Some(record))
}

fn clear_journal(file: &mut File) -> Result<()> {
    let zeros = vec![0u8; JOURNAL_BYTES];
    file.seek(SeekFrom::Start(JOURNAL_OFFSET))
        .context("seeking container journal to clear it")?;
    file.write_all(&zeros)
        .context("clearing container journal")?;
    Ok(())
}

fn write_superblocks_and_clear_journal(
    file: &mut File,
    uuid: &[u8; 16],
    data_key: &[u8; KEY_LEN],
    state: &ContainerState,
) -> Result<()> {
    let payload = payload_from_state(state);
    let record = JournalRecord {
        magic: JOURNAL_MAGIC.to_string(),
        uuid: uuid_hex(uuid),
        envelope_blocks: state.envelope_blocks,
        payload: payload.clone(),
    };
    write_journal(file, uuid, data_key, &record)?;
    file.sync_all()
        .context("syncing container journal before superblock publication")?;

    let block = encode_superblock(uuid, &payload, data_key)?;
    write_block_at(file, SUPERBLOCK_A_BLOCK, &block, true)?;
    write_block_at(file, SUPERBLOCK_B_BLOCK, &block, true)?;

    let read_a = read_block_at(file, SUPERBLOCK_A_BLOCK)?;
    let read_b = read_block_at(file, SUPERBLOCK_B_BLOCK)?;
    if read_a != block || read_b != block {
        bail!("container superblock read-back verification failed");
    }
    clear_journal(file)?;
    file.sync_all()
        .context("syncing cleared container journal")?;
    Ok(())
}

fn payload_from_state(state: &ContainerState) -> SuperblockPayload {
    SuperblockPayload {
        format: "FRAGEBLK1".to_string(),
        kind: PAYLOAD_KIND.to_string(),
        repo_id: state.repo_id.clone(),
        generation: state.generation,
        capacity_blocks: state.capacity_blocks,
        envelope_blocks: state.envelope_blocks,
        index_chunks: state.index_chunks.clone(),
        index_len: state.index_len,
        index_hash: state.index_hash.clone(),
        high_water: state.high_water,
        created_at: state.created_at,
    }
}

// ----------------------------------------------------------------------
// Index encoding/validation
// ----------------------------------------------------------------------

fn validate_entry_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains(':')
    {
        bail!("container entry path '{path}' is not a safe relative path");
    }
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            bail!("container entry path '{path}' is not a safe relative path");
        }
        if Path::new(part).components().count() != 1
            || !matches!(
                Path::new(part).components().next(),
                Some(Component::Normal(_))
            )
        {
            bail!("container entry path '{path}' is not a safe relative path");
        }
    }
    Ok(())
}

fn validate_index(index: &ContainerIndex, payload: &SuperblockPayload) -> Result<()> {
    if index.format != "FRAGEBLK1" || index.kind != INDEX_KIND {
        bail!("container index has an unexpected header");
    }
    let mut seen = BTreeSet::new();
    // Allocate every non-payload block pointer globally so duplicate/shared
    // references between index chunks, envelope starts and file data blocks
    // are rejected.
    let mut used_blocks: BTreeSet<u64> = payload.index_chunks.iter().copied().collect();
    used_blocks.extend(payload.envelope_blocks);
    for entry in &index.entries {
        validate_entry_path(&entry.path)?;
        if entry.path == KEY_FILE_A || entry.path == KEY_FILE_B {
            bail!("container index must not store bootstrap key envelope files");
        }
        if !seen.insert(entry.path.clone()) {
            bail!("container index contains duplicate path '{}'", entry.path);
        }
        let check_block = |id: u64| -> Result<()> {
            if id < DATA_START_BLOCK {
                bail!("entry '{}' references reserved block {id}", entry.path);
            }
            if id >= payload.high_water {
                bail!("entry '{}' references unallocated block {id}", entry.path);
            }
            if let Some(capacity) = payload.capacity_blocks {
                if id >= capacity {
                    bail!(
                        "entry '{}' references block {id} beyond capacity",
                        entry.path
                    );
                }
            }
            Ok(())
        };
        match entry.kind {
            EntryKind::Dir => {
                if entry.size != 0 || !entry.blocks.is_empty() || !entry.hash.is_empty() {
                    bail!("directory entry '{}' has file metadata", entry.path);
                }
            }
            EntryKind::File => {
                if entry.hash.len() != 64 || !entry.hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("file entry '{}' has an invalid hash", entry.path);
                }
                let expected_blocks = if entry.size == 0 {
                    0
                } else {
                    entry.size.div_ceil(DATA_CHUNK as u64) as usize
                };
                if entry.blocks.len() != expected_blocks {
                    bail!(
                        "file entry '{}' has {} blocks, expected {expected_blocks}",
                        entry.path,
                        entry.blocks.len()
                    );
                }
                for id in &entry.blocks {
                    check_block(*id)?;
                    if !used_blocks.insert(*id) {
                        bail!(
                            "block {id} is referenced more than once (entry '{}')",
                            entry.path
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn load_index(
    file: &mut File,
    uuid: &[u8; 16],
    data_key: &[u8; KEY_LEN],
    payload: &SuperblockPayload,
) -> Result<ContainerIndex> {
    validate_payload_bounds(payload)?;
    let key = data_key_for(data_key, INDEX_KEY_CONTEXT);
    let mut plaintext = Vec::new();
    for (chunk_index, block_id) in payload.index_chunks.iter().enumerate() {
        let block = read_block_at(file, *block_id)?;
        let aad = index_aad(uuid, payload.generation, chunk_index, *block_id);
        let chunk = open_block(&key, &block, &aad)
            .with_context(|| format!("authenticating container index block {block_id}"))?;
        plaintext.extend_from_slice(&chunk);
    }
    if plaintext.len() as u64 != payload.index_len {
        bail!("container index length mismatch");
    }
    let hash = blake3::hash(&plaintext).to_hex().to_string();
    if hash != payload.index_hash {
        bail!("container index hash mismatch");
    }
    let index: ContainerIndex =
        serde_json::from_slice(&plaintext).context("decoding container index")?;
    validate_index(&index, payload)?;
    Ok(index)
}

// ----------------------------------------------------------------------
// Working tree collection and extraction
// ----------------------------------------------------------------------

fn collect_work_entries(work_dir: &Path) -> Result<Vec<WorkEntry>> {
    let mut out = Vec::new();
    collect_work_entries_inner(work_dir, work_dir, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn collect_work_entries_inner(root: &Path, dir: &Path, out: &mut Vec<WorkEntry>) -> Result<()> {
    let mut children: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading container working directory {}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let path = child.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("reading metadata of {}", path.display()))?;
        let rel = path
            .strip_prefix(root)
            .expect("child is under root")
            .components()
            .map(|component| match component {
                Component::Normal(part) => part
                    .to_str()
                    .map(|s| s.to_string())
                    .ok_or_else(|| anyhow!("container working path is not UTF-8")),
                _ => Err(anyhow!(
                    "container working path contains an unsafe component"
                )),
            })
            .collect::<Result<Vec<_>>>()?
            .join("/");
        if meta.file_type().is_symlink() {
            bail!(
                "container working tree contains a symlink: {}",
                path.display()
            );
        } else if meta.is_dir() {
            out.push(WorkEntry {
                path: rel,
                kind: EntryKind::Dir,
                full_path: path.clone(),
                size: 0,
            });
            collect_work_entries_inner(root, &path, out)?;
        } else if meta.is_file() {
            if rel == KEY_FILE_A || rel == KEY_FILE_B {
                continue;
            }
            out.push(WorkEntry {
                path: rel,
                kind: EntryKind::File,
                full_path: path,
                size: meta.len(),
            });
        } else {
            bail!(
                "container working tree contains an unsupported file type: {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn clear_work_dir(work_dir: &Path) -> Result<()> {
    if !work_dir.is_dir() {
        fs::create_dir_all(work_dir)
            .with_context(|| format!("creating container work dir {}", work_dir.display()))?;
        return Ok(());
    }
    for entry in fs::read_dir(work_dir)
        .with_context(|| format!("reading container work dir {}", work_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            fs::remove_dir_all(&path)
                .with_context(|| format!("removing work dir {}", path.display()))?;
        } else {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

fn safe_entry_path(root: &Path, rel: &str) -> Result<PathBuf> {
    validate_entry_path(rel)?;
    let mut out = root.to_path_buf();
    for part in rel.split('/') {
        out.push(part);
    }
    Ok(out)
}

fn hash_file_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .with_context(|| format!("hashing {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Stream-verify (and optionally extract to `dest`) one file entry, checking
/// block authentication, total size and the full-file blake3 hash.
fn stream_file_entry(
    file: &mut File,
    uuid: &[u8; 16],
    data_key: &[u8; KEY_LEN],
    entry: &ContainerEntry,
    dest: Option<&Path>,
) -> Result<()> {
    let key = data_key_for(data_key, DATA_KEY_CONTEXT);
    let mut output = match dest {
        Some(path) => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating parent of {}", path.display()))?;
            }
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .with_context(|| format!("creating extracted file {}", path.display()))?;
            Some(BufWriter::new(file))
        }
        None => None,
    };
    let mut hasher = blake3::Hasher::new();
    let mut total = 0u64;
    for (index, block_id) in entry.blocks.iter().enumerate() {
        let block = read_block_at(file, *block_id)?;
        let aad = block_data_aad(uuid, *block_id);
        let chunk = open_block(&key, &block, &aad).with_context(|| {
            format!(
                "authenticating block {block_id} of '{}' (chunk {index})",
                entry.path
            )
        })?;
        total = total
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow!("file '{}' size overflow", entry.path))?;
        hasher.update(&chunk);
        if let Some(writer) = output.as_mut() {
            writer
                .write_all(&chunk)
                .with_context(|| format!("writing extracted file '{}'", entry.path))?;
        }
    }
    if let Some(mut writer) = output {
        writer
            .flush()
            .with_context(|| format!("flushing extracted file '{}'", entry.path))?;
    }
    if total != entry.size {
        bail!(
            "file '{}' size mismatch: got {total}, expected {}",
            entry.path,
            entry.size
        );
    }
    let hash = hasher.finalize().to_hex().to_string();
    if hash != entry.hash {
        bail!("file '{}' hash mismatch", entry.path);
    }
    Ok(())
}

/// Validate that every block referenced by the authenticated superblock,
/// both envelope chains, the index chunks and all file entries is in bounds
/// and allocated to exactly one owner. This runs before any extraction or
/// content streaming so malformed pointers cannot overwrite the working tree
/// or read arbitrary blocks.
fn validate_block_allocation(
    file: &mut File,
    payload: &SuperblockPayload,
    index: &ContainerIndex,
) -> Result<()> {
    validate_payload_bounds(payload)?;
    validate_index(index, payload)?;
    let mut used: BTreeSet<u64> = payload.index_chunks.iter().copied().collect();
    let (_, a_ids) = read_envelope_blob(file, payload.envelope_blocks[0], KEY_FILE_A)?;
    let (_, b_ids) = read_envelope_blob(file, payload.envelope_blocks[1], KEY_FILE_B)?;
    for id in a_ids.iter().chain(b_ids.iter()) {
        if *id < DATA_START_BLOCK {
            bail!("envelope block {id} is in a reserved area");
        }
        if *id >= payload.high_water {
            bail!("envelope block {id} is outside allocated blocks");
        }
        if let Some(capacity) = payload.capacity_blocks {
            if *id >= capacity {
                bail!("envelope block {id} exceeds container capacity");
            }
        }
        if !used.insert(*id) {
            bail!("block {id} is referenced more than once across container allocations");
        }
    }
    for entry in &index.entries {
        for id in &entry.blocks {
            if !used.insert(*id) {
                bail!(
                    "block {id} is referenced more than once across container allocations (entry '{}')",
                    entry.path
                );
            }
        }
    }
    Ok(())
}

fn validate_state_contents(
    file: &mut File,
    uuid: &[u8; 16],
    data_key: &[u8; KEY_LEN],
    payload: &SuperblockPayload,
) -> Result<()> {
    validate_payload_bounds(payload)?;
    let index = load_index(file, uuid, data_key, payload)?;
    validate_block_allocation(file, payload, &index)?;
    for entry in &index.entries {
        if entry.kind == EntryKind::File {
            stream_file_entry(file, uuid, data_key, entry, None)?;
        }
    }
    Ok(())
}

fn extract_state(
    file: &mut File,
    work_dir: &Path,
    uuid: &[u8; 16],
    data_key: &[u8; KEY_LEN],
    payload: &SuperblockPayload,
    index: &ContainerIndex,
) -> Result<()> {
    validate_block_allocation(file, payload, index)?;
    let (env_a, _) = read_envelope_blob(file, payload.envelope_blocks[0], KEY_FILE_A)?;
    let (env_b, _) = read_envelope_blob(file, payload.envelope_blocks[1], KEY_FILE_B)?;
    clear_work_dir(work_dir)?;
    write_file_durable(&work_dir.join(KEY_FILE_A), &env_a)?;
    write_file_durable(&work_dir.join(KEY_FILE_B), &env_b)?;
    for entry in &index.entries {
        let dest = safe_entry_path(work_dir, &entry.path)?;
        match entry.kind {
            EntryKind::Dir => {
                fs::create_dir_all(&dest)
                    .with_context(|| format!("extracting directory '{}'", entry.path))?;
            }
            EntryKind::File => {
                stream_file_entry(file, uuid, data_key, entry, Some(&dest))?;
            }
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------
// State building
// ----------------------------------------------------------------------

struct BlockAllocator {
    free: VecDeque<u64>,
    next: u64,
    high_water: u64,
    capacity: Option<u64>,
}

impl BlockAllocator {
    fn new(baseline: Option<&ContainerState>, file: &mut File) -> Result<Self> {
        match baseline {
            None => Ok(Self {
                free: VecDeque::new(),
                next: DATA_START_BLOCK,
                high_water: DATA_START_BLOCK,
                capacity: None,
            }),
            Some(state) => {
                let mut live = BTreeSet::new();
                for block in &state.index_chunks {
                    live.insert(*block);
                }
                for entry in &state.entries {
                    for block in &entry.blocks {
                        live.insert(*block);
                    }
                }
                for first in state.envelope_blocks {
                    let name = if first == state.envelope_blocks[0] {
                        KEY_FILE_A
                    } else {
                        KEY_FILE_B
                    };
                    let (_, ids) = read_envelope_blob(file, first, name)?;
                    for id in ids {
                        live.insert(id);
                    }
                }
                let mut free = VecDeque::new();
                for id in DATA_START_BLOCK..state.high_water {
                    if !live.contains(&id) {
                        free.push_back(id);
                    }
                }
                Ok(Self {
                    free,
                    next: state.high_water,
                    high_water: state.high_water,
                    capacity: state.capacity_blocks,
                })
            }
        }
    }

    fn with_capacity(mut self, capacity: Option<u64>) -> Self {
        self.capacity = capacity;
        self
    }

    fn allocate(&mut self) -> Result<u64> {
        if let Some(id) = self.free.pop_front() {
            return Ok(id);
        }
        if let Some(capacity) = self.capacity {
            if self.next >= capacity {
                bail!(
                    "block container capacity exceeded ({} blocks / {} MiB); compact the card or create a larger container",
                    capacity,
                    (capacity * BLOCK_SIZE as u64) / (1024 * 1024)
                );
            }
        }
        let id = self.next;
        self.next += 1;
        if id >= self.high_water {
            self.high_water = id + 1;
        }
        Ok(id)
    }
}

fn write_envelope_chain(
    allocator: &mut BlockAllocator,
    file: &mut File,
    name: &str,
    data: &[u8],
) -> Result<u64> {
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(ENVELOPE_CHUNK).collect()
    };
    let mut ids = Vec::with_capacity(chunks.len());
    for _ in &chunks {
        ids.push(allocator.allocate()?);
    }
    for (index, chunk) in chunks.iter().enumerate() {
        let next = if index + 1 < ids.len() {
            ids[index + 1]
        } else {
            0
        };
        let block = encode_envelope_block(name, chunk, next)?;
        write_block_at(file, ids[index], &block, false)?;
    }
    Ok(ids[0])
}

#[derive(Clone, Copy)]
struct StateBuild<'a> {
    baseline: Option<&'a ContainerState>,
    uuid: &'a [u8; 16],
    data_key: &'a [u8; KEY_LEN],
    repo_id: &'a str,
    new_generation: u64,
    capacity_blocks: Option<u64>,
    force_rewrite: bool,
}

fn build_and_write_state_in(
    work_dir: &Path,
    file: &mut File,
    build: &StateBuild<'_>,
) -> Result<ContainerState> {
    let StateBuild {
        baseline,
        uuid,
        data_key,
        repo_id,
        new_generation,
        capacity_blocks,
        force_rewrite,
    } = *build;
    let mut allocator = BlockAllocator::new(baseline, file)?.with_capacity(capacity_blocks);
    let old_by_path: BTreeMap<String, &ContainerEntry> = baseline
        .map(|state| {
            state
                .entries
                .iter()
                .map(|entry| (entry.path.clone(), entry))
                .collect()
        })
        .unwrap_or_default();
    let env_a_bytes = fs::read(work_dir.join(KEY_FILE_A))
        .with_context(|| format!("reading working {}", KEY_FILE_A))?;
    let env_b_bytes = fs::read(work_dir.join(KEY_FILE_B))
        .with_context(|| format!("reading working {}", KEY_FILE_B))?;
    let (env_a_current, env_b_current, old_env_a_id, old_env_b_id) = match baseline {
        Some(state) => {
            let (a, _) = read_envelope_blob(file, state.envelope_blocks[0], KEY_FILE_A)?;
            let (b, _) = read_envelope_blob(file, state.envelope_blocks[1], KEY_FILE_B)?;
            (
                Some(a),
                Some(b),
                state.envelope_blocks[0],
                state.envelope_blocks[1],
            )
        }
        None => (None, None, 0, 0),
    };
    let envelope_a = if !force_rewrite && env_a_current.as_deref() == Some(env_a_bytes.as_slice()) {
        old_env_a_id
    } else {
        write_envelope_chain(&mut allocator, file, KEY_FILE_A, &env_a_bytes)?
    };
    let envelope_b = if !force_rewrite && env_b_current.as_deref() == Some(env_b_bytes.as_slice()) {
        old_env_b_id
    } else {
        write_envelope_chain(&mut allocator, file, KEY_FILE_B, &env_b_bytes)?
    };

    let work_entries = collect_work_entries(work_dir)?;
    let data_key_derived = data_key_for(data_key, DATA_KEY_CONTEXT);
    let mut new_entries = Vec::with_capacity(work_entries.len());
    for work in &work_entries {
        match work.kind {
            EntryKind::Dir => new_entries.push(ContainerEntry {
                path: work.path.clone(),
                kind: EntryKind::Dir,
                size: 0,
                hash: String::new(),
                blocks: Vec::new(),
            }),
            EntryKind::File => {
                let hash = hash_file_hex(&work.full_path)?;
                if !force_rewrite {
                    if let Some(old) = old_by_path.get(&work.path) {
                        if old.kind == EntryKind::File && old.size == work.size && old.hash == hash
                        {
                            new_entries.push((*old).clone());
                            continue;
                        }
                    }
                }
                let mut blocks = Vec::new();
                let mut input = File::open(&work.full_path)
                    .with_context(|| format!("reading working file {}", work.path))?;
                let mut buf = vec![0u8; DATA_CHUNK];
                let mut total = 0u64;
                loop {
                    let read = input
                        .read(&mut buf)
                        .with_context(|| format!("reading working file {}", work.path))?;
                    if read == 0 {
                        break;
                    }
                    let id = allocator.allocate()?;
                    let aad = block_data_aad(uuid, id);
                    let block = seal_block(&data_key_derived, &buf[..read], &aad)?;
                    write_block_at(file, id, &block, false)?;
                    blocks.push(id);
                    total += read as u64;
                }
                if total != work.size {
                    bail!("working file '{}' changed size while persisting", work.path);
                }
                new_entries.push(ContainerEntry {
                    path: work.path.clone(),
                    kind: EntryKind::File,
                    size: work.size,
                    hash,
                    blocks,
                });
            }
        }
    }

    // Build and encrypt the index.
    let index = ContainerIndex {
        format: "FRAGEBLK1".to_string(),
        kind: INDEX_KIND.to_string(),
        entries: new_entries.clone(),
    };
    let index_plaintext = serde_json::to_vec(&index).context("encoding container index")?;
    let index_hash = blake3::hash(&index_plaintext).to_hex().to_string();
    let index_key = data_key_for(data_key, INDEX_KEY_CONTEXT);
    let mut index_chunks = Vec::new();
    if index_plaintext.is_empty() {
        bail!("container index serialization was unexpectedly empty");
    }
    for (chunk_index, chunk) in index_plaintext.chunks(INDEX_CHUNK).enumerate() {
        let id = allocator.allocate()?;
        let aad = index_aad(uuid, new_generation, chunk_index, id);
        let block = seal_block(&index_key, chunk, &aad)?;
        write_block_at(file, id, &block, false)?;
        index_chunks.push(id);
    }

    let high_water = allocator.high_water;
    let state = ContainerState {
        repo_id: repo_id.to_string(),
        generation: new_generation,
        capacity_blocks,
        envelope_blocks: [envelope_a, envelope_b],
        index_chunks,
        index_len: index_plaintext.len() as u64,
        index_hash,
        high_water,
        created_at: now_unix(),
        entries: new_entries,
    };
    let payload = payload_from_state(&state);
    // Validate the freshly built index before publishing anything.
    load_index(file, uuid, data_key, &payload)
        .context("verifying freshly written container index")?;
    Ok(state)
}

// ----------------------------------------------------------------------
// Unit tests
// ----------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("frage-block-{name}-{}", random_hex(6)));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn test_key() -> [u8; KEY_LEN] {
        [7u8; KEY_LEN]
    }

    #[test]
    fn block_container_round_trips_selective_changes() {
        let dir = TestDir::new("roundtrip");
        let path = dir.path.join("card.FRAGE.blk");
        let container = BlockContainer::create_staging(&path, None).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"envelope-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"envelope-b").unwrap();
        fs::create_dir_all(container.work_dir().join("METADATA_LOG")).unwrap();
        fs::write(container.work_dir().join("big.bin"), vec![1u8; 20_000]).unwrap();
        fs::write(container.work_dir().join("small.txt"), b"hello").unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        assert!(path.is_file());
        assert_eq!(container.info().unwrap().generation, 1);
        drop(container);

        let reopened = BlockContainer::open_existing(&path).unwrap();
        assert_eq!(
            fs::read(reopened.work_dir().join(KEY_FILE_A)).unwrap(),
            b"envelope-a"
        );
        assert!(reopened.info().is_err(), "must unlock before info");
        reopened.unpack_with_key(&test_key(), "repo-1").unwrap();
        assert_eq!(reopened.info().unwrap().generation, 1);
        assert_eq!(
            fs::read(reopened.work_dir().join("big.bin")).unwrap(),
            vec![1u8; 20_000]
        );
        assert_eq!(
            fs::read(reopened.work_dir().join("small.txt")).unwrap(),
            b"hello"
        );

        // Change only small.txt; big.bin's blocks should be reused.
        let before_info = reopened.info().unwrap();
        let before_blocks = fs::metadata(&path).unwrap().len() / BLOCK_SIZE as u64;
        fs::write(reopened.work_dir().join("small.txt"), b"changed").unwrap();
        let generation = reopened.persist(&test_key(), "repo-1").unwrap();
        assert_eq!(generation, 2);
        assert_eq!(reopened.info().unwrap().generation, 2);
        assert!(reopened.info().unwrap().high_water_blocks >= before_info.high_water_blocks);
        // The file may grow for index/journal updates, but far less than a
        // whole-tree rewrite would require for a single tiny file.
        let after_blocks = fs::metadata(&path).unwrap().len() / BLOCK_SIZE as u64;
        assert!(after_blocks >= before_blocks);
        drop(reopened);

        let reopened2 = BlockContainer::open_existing(&path).unwrap();
        reopened2.unpack_with_key(&test_key(), "repo-1").unwrap();
        assert_eq!(
            fs::read(reopened2.work_dir().join("small.txt")).unwrap(),
            b"changed"
        );
        assert_eq!(
            fs::read(reopened2.work_dir().join("big.bin")).unwrap(),
            vec![1u8; 20_000]
        );
    }

    #[test]
    fn block_container_rejects_wrong_key_and_tampering() {
        let dir = TestDir::new("tamper");
        let path = dir.path.join("card.FRAGE.blk");
        let container = BlockContainer::create_staging(&path, None).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"env-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"env-b").unwrap();
        fs::write(container.work_dir().join("file.txt"), b"secret data").unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        drop(container);

        let wrong = BlockContainer::open_existing(&path).unwrap();
        assert!(wrong.unpack_with_key(&[9u8; KEY_LEN], "repo-1").is_err());
        drop(wrong);

        // Corrupt superblock B header only: slot A must still open.
        let mut bytes = fs::read(&path).unwrap();
        bytes[BLOCK_SIZE..BLOCK_SIZE + 100].fill(0xff);
        fs::write(&path, &bytes).unwrap();
        let good = BlockContainer::open_existing(&path).unwrap();
        good.unpack_with_key(&test_key(), "repo-1").unwrap();
        drop(good);

        // Corrupt both superblock copies: open must fail cleanly.
        bytes[..CONTAINER_MAGIC.len()].fill(0);
        bytes[BLOCK_SIZE..BLOCK_SIZE + CONTAINER_MAGIC.len()].fill(0);
        fs::write(&path, &bytes).unwrap();
        assert!(BlockContainer::open_existing(&path).is_err());
    }

    #[test]
    fn block_container_tampered_data_block_fails_unpack() {
        let dir = TestDir::new("tamper-data");
        let path = dir.path.join("card.FRAGE.blk");
        let container = BlockContainer::create_staging(&path, None).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"env-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"env-b").unwrap();
        fs::write(container.work_dir().join("file.txt"), b"secret data").unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        let state = container.state.lock().unwrap().clone().unwrap();
        let file_block = state
            .entries
            .iter()
            .find(|e| e.kind == EntryKind::File)
            .unwrap()
            .blocks[0];
        drop(container);

        let mut bytes = fs::read(&path).unwrap();
        let offset = file_block as usize * BLOCK_SIZE + 50;
        bytes[offset] ^= 0xff;
        fs::write(&path, &bytes).unwrap();
        let reopened = BlockContainer::open_existing(&path).unwrap();
        let err = reopened.unpack_with_key(&test_key(), "repo-1").unwrap_err();
        assert!(
            format!("{err:#}").to_lowercase().contains("auth")
                || format!("{err:#}").contains("corrupt")
        );
    }

    #[test]
    fn block_container_preallocates_and_reuses_freed_blocks() {
        let dir = TestDir::new("preallocate");
        let path = dir.path.join("card.FRAGE.blk");
        // 1 MiB container.
        let container = BlockContainer::create_staging(&path, Some(1)).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"env-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"env-b").unwrap();
        fs::write(container.work_dir().join("file.txt"), vec![3u8; 1000]).unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 1024 * 1024);
        let initial_high = container.info().unwrap().high_water_blocks;
        // Repeatedly replace a modest file so freed blocks must be reused
        // instead of growing past the fixed capacity.
        let mut last_high = initial_high;
        for round in 0..30 {
            fs::write(
                container.work_dir().join("file.txt"),
                vec![(round + 1) as u8; 3000],
            )
            .unwrap();
            container.persist(&test_key(), "repo-1").unwrap();
            let info = container.info().unwrap();
            assert_eq!(fs::metadata(&path).unwrap().len(), 1024 * 1024);
            assert!(info.high_water_blocks <= 1024 * 1024 / BLOCK_SIZE as u64);
            last_high = info.high_water_blocks;
        }
        assert!(
            last_high < 256,
            "freed blocks should be reused instead of growing high-water mark (was {last_high})"
        );
    }

    #[test]
    fn block_container_capacity_rejects_oversized_tree_without_corrupting() {
        let dir = TestDir::new("capacity");
        let path = dir.path.join("card.FRAGE.blk");
        let container = BlockContainer::create_staging(&path, Some(1)).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"env-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"env-b").unwrap();
        fs::write(container.work_dir().join("small.txt"), b"ok").unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        let gen1 = container.info().unwrap().generation;
        // Write far more than 1 MiB so the next persist must refuse cleanly.
        fs::write(
            container.work_dir().join("too-big.bin"),
            vec![5u8; 2 * 1024 * 1024],
        )
        .unwrap();
        let err = container.persist(&test_key(), "repo-1").unwrap_err();
        assert!(format!("{err:#}").contains("capacity exceeded"));
        assert_eq!(container.info().unwrap().generation, gen1);
        drop(container);
        // Old state still opens and verifies.
        let reopened = BlockContainer::open_existing(&path).unwrap();
        reopened.unpack_with_key(&test_key(), "repo-1").unwrap();
        assert_eq!(
            fs::read(reopened.work_dir().join("small.txt")).unwrap(),
            b"ok"
        );
    }

    #[test]
    fn block_container_journal_replays_missing_superblock() {
        let dir = TestDir::new("journal-replay");
        let path = dir.path.join("card.FRAGE.blk");
        let container = BlockContainer::create_staging(&path, None).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"env-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"env-b").unwrap();
        fs::write(container.work_dir().join("file.txt"), b"old").unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        let uuid = container.uuid;
        // Change the working tree and persist generation 1 state info, then
        // simulate a crash after the journal was written but before the
        // superblocks were updated by restoring the old superblocks.
        fs::write(container.work_dir().join("file.txt"), b"new state").unwrap();
        let previous = container.state.lock().unwrap().clone().unwrap();
        // Build generation 2 blocks manually and write only the journal.
        let mut file = open_target(&path).unwrap();
        let new_state = build_and_write_state_in(
            container.work_dir(),
            &mut file,
            &StateBuild {
                baseline: Some(&previous),
                uuid: &uuid,
                data_key: &test_key(),
                repo_id: "repo-1",
                new_generation: 2,
                capacity_blocks: None,
                force_rewrite: false,
            },
        )
        .unwrap();
        let payload = payload_from_state(&new_state);
        let record = JournalRecord {
            magic: JOURNAL_MAGIC.to_string(),
            uuid: uuid_hex(&uuid),
            envelope_blocks: new_state.envelope_blocks,
            payload,
        };
        write_journal(&mut file, &uuid, &test_key(), &record).unwrap();
        file.sync_all().unwrap();
        drop(file);
        drop(container);

        let reopened = BlockContainer::open_existing(&path).unwrap();
        reopened.unpack_with_key(&test_key(), "repo-1").unwrap();
        assert_eq!(reopened.info().unwrap().generation, 2);
        assert_eq!(
            fs::read(reopened.work_dir().join("file.txt")).unwrap(),
            b"new state"
        );
    }

    #[test]
    fn block_container_refuses_same_generation_payload_drift() {
        let dir = TestDir::new("drift");
        let path = dir.path.join("card.FRAGE.blk");
        let container = BlockContainer::create_staging(&path, None).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"env-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"env-b").unwrap();
        fs::write(container.work_dir().join("file.txt"), b"old").unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        let current = container.state.lock().unwrap().clone().unwrap();
        let uuid = container.uuid;

        // Simulate another writer publishing a different authenticated payload
        // at the same generation (e.g. an out-of-band replacement or a
        // divergent same-generation image).
        fs::write(container.work_dir().join("file.txt"), b"drifted").unwrap();
        let mut file = open_target(&path).unwrap();
        let drifted = build_and_write_state_in(
            container.work_dir(),
            &mut file,
            &StateBuild {
                baseline: Some(&current),
                uuid: &uuid,
                data_key: &test_key(),
                repo_id: "repo-1",
                new_generation: current.generation,
                capacity_blocks: current.capacity_blocks,
                force_rewrite: true,
            },
        )
        .unwrap();
        assert_ne!(payload_from_state(&drifted), payload_from_state(&current));
        write_superblocks_and_clear_journal(&mut file, &uuid, &test_key(), &drifted).unwrap();
        drop(file);

        let err = container.persist(&test_key(), "repo-1").unwrap_err();
        assert!(
            format!("{err:#}").contains("authenticated payload differs"),
            "unexpected persist error: {err:#}"
        );
        let err = container
            .persist_rotated(&test_key(), &test_key(), "repo-1")
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("authenticated payload differs"),
            "unexpected rotate error: {err:#}"
        );
        assert_eq!(container.info().unwrap().generation, current.generation);
    }

    #[test]
    fn block_container_payload_and_index_bounds_are_validated() {
        let dir = TestDir::new("bounds");
        let path = dir.path.join("card.FRAGE.blk");
        let container = BlockContainer::create_staging(&path, None).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"env-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"env-b").unwrap();
        fs::write(container.work_dir().join("a.txt"), b"aaa").unwrap();
        fs::write(container.work_dir().join("b.txt"), b"bbb").unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        let state = container.state.lock().unwrap().clone().unwrap();
        let payload = payload_from_state(&state);
        validate_payload_bounds(&payload).unwrap();
        let index = ContainerIndex {
            format: "FRAGEBLK1".to_string(),
            kind: INDEX_KIND.to_string(),
            entries: state.entries.clone(),
        };
        validate_index(&index, &payload).unwrap();
        assert_eq!(payload.index_chunks.len(), 1);

        // Malformed payload bounds.
        let mut bad = payload.clone();
        bad.envelope_blocks[0] = 2;
        assert!(validate_payload_bounds(&bad).is_err());
        let mut bad = payload.clone();
        bad.index_chunks.clear();
        assert!(validate_payload_bounds(&bad).is_err());
        let mut bad = payload.clone();
        let dup_chunk = bad.index_chunks[0];
        bad.index_chunks.push(dup_chunk);
        assert!(validate_payload_bounds(&bad).is_err());
        let mut bad = payload.clone();
        bad.index_chunks[0] = bad.high_water;
        assert!(validate_payload_bounds(&bad).is_err());
        let mut bad = payload.clone();
        bad.index_len = 0;
        assert!(validate_payload_bounds(&bad).is_err());
        let mut bad = payload.clone();
        bad.index_hash = "not-a-hash".to_string();
        assert!(validate_payload_bounds(&bad).is_err());
        let mut bad = payload.clone();
        bad.generation = 0;
        assert!(validate_payload_bounds(&bad).is_err());

        let file_indices: Vec<usize> = index
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.kind == EntryKind::File)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(file_indices.len(), 2);
        let first_block = index.entries[file_indices[0]].blocks[0];

        // Duplicate/shared block references and out-of-bounds file blocks.
        for bad_block in [
            first_block,
            payload.index_chunks[0],
            payload.envelope_blocks[0],
            payload.high_water,
            2,
        ] {
            let mut bad_index = index.clone();
            bad_index.entries[file_indices[1]].blocks[0] = bad_block;
            assert!(
                validate_index(&bad_index, &payload).is_err(),
                "block reference {bad_block} should have been rejected"
            );
        }
        let mut bad_index = index.clone();
        bad_index.entries[file_indices[0]].blocks.push(first_block);
        assert!(validate_index(&bad_index, &payload).is_err());
        let mut bad_index = index.clone();
        bad_index.entries[file_indices[1]].blocks.clear();
        assert!(validate_index(&bad_index, &payload).is_err());
    }

    #[test]
    fn block_container_rejects_authenticated_malformed_payload_and_index() {
        let dir = TestDir::new("malformed-auth");
        let path = dir.path.join("card.FRAGE.blk");
        let container = BlockContainer::create_staging(&path, None).unwrap();
        fs::write(container.work_dir().join(KEY_FILE_A), b"env-a").unwrap();
        fs::write(container.work_dir().join(KEY_FILE_B), b"env-b").unwrap();
        fs::write(container.work_dir().join("a.txt"), b"aaa").unwrap();
        fs::write(container.work_dir().join("b.txt"), b"bbb").unwrap();
        container.publish_initial(&test_key(), "repo-1").unwrap();
        let state = container.state.lock().unwrap().clone().unwrap();
        let uuid = container.uuid;
        drop(container);

        // Authenticated superblock payload with empty index chunks must be
        // rejected by bounds validation before any index block reads happen.
        let mut bad_payload = payload_from_state(&state);
        bad_payload.index_chunks.clear();
        let block = encode_superblock(&uuid, &bad_payload, &test_key()).unwrap();
        let mut file = open_target(&path).unwrap();
        write_block_at(&mut file, SUPERBLOCK_A_BLOCK, &block, true).unwrap();
        write_block_at(&mut file, SUPERBLOCK_B_BLOCK, &block, true).unwrap();
        clear_journal(&mut file).unwrap();
        file.sync_all().unwrap();
        drop(file);

        let reopened = BlockContainer::open_existing(&path).unwrap();
        let err = reopened.unpack_with_key(&test_key(), "repo-1").unwrap_err();
        assert!(
            format!("{err:#}").contains("payload bounds are invalid"),
            "unexpected error: {err:#}"
        );
        drop(reopened);

        // Authenticated, correctly hashed index with a duplicate block
        // reference must be rejected before files are streamed.
        let mut bad_index = ContainerIndex {
            format: "FRAGEBLK1".to_string(),
            kind: INDEX_KIND.to_string(),
            entries: state.entries.clone(),
        };
        let file_indices: Vec<usize> = bad_index
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.kind == EntryKind::File)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(file_indices.len(), 2);
        let first_block = bad_index.entries[file_indices[0]].blocks[0];
        bad_index.entries[file_indices[1]].blocks[0] = first_block;
        let plaintext = serde_json::to_vec(&bad_index).unwrap();
        assert!(plaintext.len() <= INDEX_CHUNK);
        let index_key = data_key_for(&test_key(), INDEX_KEY_CONTEXT);
        let new_block_id = state.high_water;
        let aad = index_aad(&uuid, state.generation, 0, new_block_id);
        let sealed = seal_block(&index_key, &plaintext, &aad).unwrap();
        let mut file = open_target(&path).unwrap();
        write_block_at(&mut file, new_block_id, &sealed, true).unwrap();
        let mut payload = payload_from_state(&state);
        payload.index_chunks = vec![new_block_id];
        payload.index_len = plaintext.len() as u64;
        payload.index_hash = blake3::hash(&plaintext).to_hex().to_string();
        payload.high_water = new_block_id + 1;
        validate_payload_bounds(&payload).unwrap();
        let block = encode_superblock(&uuid, &payload, &test_key()).unwrap();
        write_block_at(&mut file, SUPERBLOCK_A_BLOCK, &block, true).unwrap();
        write_block_at(&mut file, SUPERBLOCK_B_BLOCK, &block, true).unwrap();
        clear_journal(&mut file).unwrap();
        file.sync_all().unwrap();
        drop(file);

        let reopened = BlockContainer::open_existing(&path).unwrap();
        let err = reopened.unpack_with_key(&test_key(), "repo-1").unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("referenced more than once") || message.contains("twice"),
            "unexpected error: {message}"
        );
    }
}
