//! Local repository on the PC SSD.
//!
//! All repository objects are stored encrypted under the repository data key
//! in `.frage/OBJECTS/`. The working tree stays as normal files on the local
//! disk. Local refs/index/PR metadata are stored encrypted in
//! `.frage/STATE.FRAGE` under a subkey of the repository data key.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use zeroize::Zeroizing;

use crate::crypto::{open_bytes, seal_bytes, subkey, KdfConfig, Sealed, KEY_LEN};
use crate::envelope::{KeyEnvelope, KEY_FILE_A, KEY_FILE_B};
use crate::util::{hex, now_unix, random_hex, read_file, write_file_durable, FORMAT};

pub const LOCAL_DIR_NAME: &str = ".frage";
pub const STATE_FILE_NAME: &str = "STATE.FRAGE";
pub const OBJECTS_DIR_NAME: &str = "OBJECTS";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    Blob,
    Tree,
    Commit,
    Tag,
}

impl ObjectKind {
    pub(crate) fn marker(self) -> u8 {
        match self {
            ObjectKind::Blob => 1,
            ObjectKind::Tree => 2,
            ObjectKind::Commit => 3,
            ObjectKind::Tag => 4,
        }
    }

    pub(crate) fn from_marker(marker: u8) -> Result<Self> {
        match marker {
            1 => Ok(ObjectKind::Blob),
            2 => Ok(ObjectKind::Tree),
            3 => Ok(ObjectKind::Commit),
            4 => Ok(ObjectKind::Tag),
            _ => bail!("unknown object kind marker {marker}"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreeEntry {
    pub name: String,
    pub kind: String,
    pub mode: String,
    pub id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Tree {
    pub entries: Vec<TreeEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Commit {
    pub tree: String,
    pub parents: Vec<String>,
    pub author: String,
    pub message: String,
    pub timestamp: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IndexEntry {
    pub blob: String,
    pub mode: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Comment {
    pub author: String,
    pub body: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Review {
    pub author: String,
    pub verdict: String,
    pub body: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PullRequestState {
    Open,
    Merged,
    Closed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullRequest {
    pub id: u64,
    pub title: String,
    pub description: String,
    pub source_branch: String,
    pub target_branch: String,
    pub state: PullRequestState,
    pub author: String,
    pub created_at: u64,
    pub updated_at: u64,
    /// Incremented on every change; used for sync conflict resolution.
    pub revision: u64,
    pub comments: Vec<Comment>,
    pub reviews: Vec<Review>,
    pub merge_commit: Option<String>,
}

/// A local deletion intent or a card-side record of a deleted branch/tag.
/// `commit` is the commit the ref pointed at when it was deleted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefTombstone {
    pub commit: String,
    pub deleted_at: u64,
}

/// Base/ours/theirs entries for one path left conflicted by an interactive
/// merge or rebase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictEntry {
    pub base: Option<IndexEntry>,
    pub ours: Option<IndexEntry>,
    pub theirs: Option<IndexEntry>,
}

/// An in-progress merge or rebase waiting for conflict resolution. Persisted
/// inside the encrypted local state so `--continue`/`--abort` work from a new
/// CLI process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "lowercase")]
pub enum PendingOperation {
    Merge {
        source_branch: String,
        target_branch: String,
        source_commit: String,
        target_commit: String,
        author: String,
        message: String,
        conflicts: BTreeMap<String, ConflictEntry>,
    },
    Rebase {
        head_branch: String,
        original_tip: String,
        upstream_commit: String,
        current_commit: String,
        remaining: Vec<String>,
        new_parent: String,
        commits_replayed: usize,
        conflicts: BTreeMap<String, ConflictEntry>,
    },
}

impl PendingOperation {
    pub fn kind(&self) -> &'static str {
        match self {
            PendingOperation::Merge { .. } => "merge",
            PendingOperation::Rebase { .. } => "rebase",
        }
    }

    pub fn conflicts(&self) -> &BTreeMap<String, ConflictEntry> {
        match self {
            PendingOperation::Merge { conflicts, .. } => conflicts,
            PendingOperation::Rebase { conflicts, .. } => conflicts,
        }
    }

    fn conflicts_mut(&mut self) -> &mut BTreeMap<String, ConflictEntry> {
        match self {
            PendingOperation::Merge { conflicts, .. } => conflicts,
            PendingOperation::Rebase { conflicts, .. } => conflicts,
        }
    }

    pub fn conflict_paths(&self) -> Vec<String> {
        self.conflicts().keys().cloned().collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoState {
    pub repo_id: String,
    #[serde(default = "default_head")]
    pub head: String,
    pub branches: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
    pub index: BTreeMap<String, IndexEntry>,
    pub pull_requests: Vec<PullRequest>,
    pub next_pull_request_id: u64,
    pub remotes: BTreeMap<String, String>,
    /// Pending local branch deletions waiting to be pushed to a card.
    #[serde(default)]
    pub deleted_branches: BTreeMap<String, RefTombstone>,
    /// Pending local tag deletions waiting to be pushed to a card.
    #[serde(default)]
    pub deleted_tags: BTreeMap<String, RefTombstone>,
    /// Highest card generation seen per canonical card repository path.
    /// Used to detect a card rolled back to an older metadata generation.
    #[serde(default)]
    pub remote_generations: BTreeMap<String, u64>,
    /// In-progress interactive merge/rebase, if any.
    #[serde(default)]
    pub pending: Option<PendingOperation>,
}

fn default_head() -> String {
    "main".to_string()
}

impl RepoState {
    pub fn new(repo_id: &str) -> Self {
        Self {
            repo_id: repo_id.to_string(),
            head: "main".to_string(),
            branches: BTreeMap::new(),
            tags: BTreeMap::new(),
            index: BTreeMap::new(),
            pull_requests: Vec::new(),
            next_pull_request_id: 1,
            remotes: BTreeMap::new(),
            deleted_branches: BTreeMap::new(),
            deleted_tags: BTreeMap::new(),
            remote_generations: BTreeMap::new(),
            pending: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ObjectFile {
    format: String,
    kind: String,
    id: String,
    sealed: Sealed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LocalStateFile {
    format: String,
    kind: String,
    repo_id: String,
    sealed: Sealed,
}

fn state_key(dek: &[u8; KEY_LEN]) -> Zeroizing<[u8; 32]> {
    subkey(dek, "frage/local-state/v1")
}

fn state_aad(repo_id: &str) -> Vec<u8> {
    format!("{FORMAT}|local-state|{repo_id}").into_bytes()
}

fn encode_state_file(state: &RepoState, data_key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    let plaintext = serde_json::to_vec(state).context("encoding local state")?;
    let key = state_key(data_key);
    let sealed = seal_bytes(&key, &plaintext, &state_aad(&state.repo_id))?;
    let file = LocalStateFile {
        format: FORMAT.to_string(),
        kind: "local-state".to_string(),
        repo_id: state.repo_id.clone(),
        sealed,
    };
    serde_json::to_vec_pretty(&file).context("encoding local state file")
}

pub struct Repository {
    pub root: PathBuf,
    pub meta_dir: PathBuf,
    pub envelope: KeyEnvelope,
    pub data_key: Zeroizing<[u8; KEY_LEN]>,
    pub state: RepoState,
    object_key: Zeroizing<[u8; 32]>,
    id_key: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    pub status: &'static str,
}

#[derive(Clone, Debug)]
pub struct StatusReport {
    pub branch: String,
    pub head_commit: Option<String>,
    pub staged: Vec<FileChange>,
    pub unstaged: Vec<FileChange>,
    pub untracked: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub id: String,
    pub commit: Commit,
}

#[derive(Clone, Debug)]
pub struct DiffFile {
    pub path: String,
    pub change: &'static str,
    pub old: Option<Vec<u8>>,
    pub new: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeOutcome {
    UpToDate,
    FastForward { commit: String },
    Merged { commit: String },
    Conflict { paths: Vec<String> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RebaseContinueOutcome {
    Completed {
        commit: String,
        commits_replayed: usize,
    },
    Conflict {
        commit: String,
        paths: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RebaseOutcome {
    UpToDate,
    FastForward {
        commit: String,
    },
    Rebased {
        commit: String,
        commits_replayed: usize,
    },
    Conflict {
        commit: String,
        paths: Vec<String>,
    },
}

#[derive(Default)]
struct BuildNode {
    files: BTreeMap<String, IndexEntry>,
    dirs: BTreeMap<String, BuildNode>,
}

impl Repository {
    /// Initialize a brand-new local repository.
    pub fn initialize_local(
        root: &Path,
        passphrase: &str,
        totp_secret: &[u8],
        kdf: KdfConfig,
    ) -> Result<Self> {
        let meta_dir = root.join(LOCAL_DIR_NAME);
        if meta_dir.exists() {
            bail!("{} already exists", meta_dir.display());
        }
        fs::create_dir_all(&meta_dir)
            .with_context(|| format!("creating {}", meta_dir.display()))?;
        fs::create_dir_all(meta_dir.join(OBJECTS_DIR_NAME))?;

        let repo_id = random_hex(16);
        let (envelope, data_key) =
            KeyEnvelope::create(&repo_id, passphrase, totp_secret, kdf, now_unix())?;
        envelope.write_copies(&meta_dir)?;
        let state = RepoState::new(&repo_id);
        let repo = Self::open_with_key(root, envelope, data_key, state)?;
        repo.save_state()?;
        Ok(repo)
    }

    /// Open an existing local repository with passphrase/device credential +
    /// TOTP.
    pub fn open(root: &Path, passphrase: &str, totp_code: &str, unix_seconds: u64) -> Result<Self> {
        let meta_dir = root.join(LOCAL_DIR_NAME);
        if !meta_dir.is_dir() {
            bail!("no local Frage repository at {}", root.display());
        }
        let envelope = KeyEnvelope::load(&meta_dir)?;
        let data_key = envelope.unlock(passphrase, totp_code, unix_seconds)?;
        let state = load_state(&meta_dir, &data_key)?;
        if state.repo_id != envelope.repo_id {
            bail!("local state belongs to a different repository than the key envelope");
        }
        Self::open_with_key_and_state(root, envelope, data_key, state)
    }

    /// Open an existing local repository using a recovery code. Recovery codes
    /// do not require the TOTP code.
    pub fn open_with_recovery_code(
        root: &Path,
        recovery_code: &str,
        unix_seconds: u64,
    ) -> Result<Self> {
        let meta_dir = root.join(LOCAL_DIR_NAME);
        if !meta_dir.is_dir() {
            bail!("no local Frage repository at {}", root.display());
        }
        let envelope = KeyEnvelope::load(&meta_dir)?;
        let data_key = envelope.unlock_with_recovery_code(recovery_code, unix_seconds)?;
        let state = load_state(&meta_dir, &data_key)?;
        if state.repo_id != envelope.repo_id {
            bail!("local state belongs to a different repository than the key envelope");
        }
        Self::open_with_key_and_state(root, envelope, data_key, state)
    }

    /// Replace the local key-envelope copies after verifying read-back.
    pub fn write_envelope(&mut self, envelope: KeyEnvelope) -> Result<()> {
        envelope.validate()?;
        if envelope.repo_id != self.state.repo_id {
            bail!("refusing to replace key envelope with one for a different repository");
        }
        envelope.write_copies(&self.meta_dir)?;
        let reloaded = KeyEnvelope::load(&self.meta_dir)?;
        if reloaded != envelope {
            bail!("local key envelope read-back verification failed");
        }
        self.envelope = envelope;
        Ok(())
    }

    /// Decrypt and return the repository TOTP secret (used for re-enrollment
    /// after unlocking with a recovery code).
    pub fn decrypt_totp_secret(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.envelope.decrypt_totp_secret(&self.data_key)
    }

    /// Generate replacement recovery codes for the local key envelope. All
    /// previous local recovery codes stop working once written.
    pub fn generate_recovery_codes<F>(
        &mut self,
        count: usize,
        unix_seconds: u64,
        make_kdf: F,
    ) -> Result<Vec<String>>
    where
        F: FnMut() -> KdfConfig,
    {
        let (updated, codes) =
            self.envelope
                .with_new_recovery_codes(&self.data_key, unix_seconds, make_kdf, count)?;
        self.write_envelope(updated)?;
        Ok(codes)
    }

    /// Rewrap the local primary passphrase slot with a new passphrase and
    /// fresh KDF salt. The old passphrase and a current TOTP code are required.
    pub fn change_passphrase(
        &mut self,
        old_passphrase: &str,
        totp_code: &str,
        new_passphrase: &str,
        unix_seconds: u64,
        new_kdf: KdfConfig,
    ) -> Result<()> {
        let updated = self.envelope.change_passphrase(
            old_passphrase,
            totp_code,
            new_passphrase,
            unix_seconds,
            new_kdf,
        )?;
        // Only commit the envelope once we know the data key still decrypts
        // local state.
        let state = load_state(&self.meta_dir, &self.data_key)?;
        if state.repo_id != updated.repo_id {
            bail!("updated envelope repository id mismatch");
        }
        self.write_envelope(updated)
    }

    /// Reset the local primary passphrase using a recovery code (no TOTP
    /// required).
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
        if *data_key != *self.data_key {
            bail!("recovery code does not match the unlocked repository data key");
        }
        let updated = self.envelope.reset_passphrase_with_data_key(
            &self.data_key,
            new_passphrase,
            new_kdf,
        )?;
        self.write_envelope(updated)
    }

    /// Build a repository handle from already-unlocked material. Used by clone
    /// after local state and key files have been written.
    pub fn open_with_key(
        root: &Path,
        envelope: KeyEnvelope,
        data_key: Zeroizing<[u8; KEY_LEN]>,
        state: RepoState,
    ) -> Result<Self> {
        if state.repo_id != envelope.repo_id {
            bail!("state repository id does not match key envelope");
        }
        Self::open_with_key_and_state(root, envelope, data_key, state)
    }

    fn open_with_key_and_state(
        root: &Path,
        envelope: KeyEnvelope,
        data_key: Zeroizing<[u8; KEY_LEN]>,
        state: RepoState,
    ) -> Result<Self> {
        let meta_dir = root.join(LOCAL_DIR_NAME);
        fs::create_dir_all(meta_dir.join(OBJECTS_DIR_NAME))?;
        let object_key = subkey(&data_key, "frage/object/v1");
        let id_key = envelope.object_id_key(&data_key)?;
        Ok(Self {
            root: root.to_path_buf(),
            meta_dir,
            envelope,
            data_key,
            state,
            object_key,
            id_key,
        })
    }

    pub fn save_state(&self) -> Result<()> {
        let bytes = encode_state_file(&self.state, &self.data_key)?;
        write_file_durable(&self.meta_dir.join(STATE_FILE_NAME), &bytes)
    }

    /// Rotate the local repository data key and re-encrypt every local object
    /// and the encrypted state under the new key. Object IDs, refs, index and
    /// pending-operation state stay valid because the stable object-ID key is
    /// preserved. Recovery codes, device slots and enrollment grants are
    /// cleared; the TOTP secret is preserved.
    pub fn rotate_data_key(
        &mut self,
        new_passphrase: &str,
        new_kdf: KdfConfig,
    ) -> Result<LocalKeyRotationReport> {
        let repo_id = self.state.repo_id.clone();
        if self.envelope.repo_id != repo_id {
            bail!("local key envelope belongs to a different repository");
        }
        let device_slots_removed = self.envelope.device_slots.len();
        let recovery_codes_removed = self.envelope.recovery_codes.len();
        let enrollment_grants_removed = self.envelope.enrollment_grants.len();

        let (new_envelope, new_dek) =
            self.envelope
                .rotate_data_key(&self.data_key, new_passphrase, new_kdf)?;
        let retained_id_key = self.envelope.object_id_key(&self.data_key)?;
        let new_id_key = new_envelope.object_id_key(&new_dek)?;
        if *new_id_key != *retained_id_key {
            bail!("rotated local envelope did not preserve the object-id key");
        }
        let new_object_key = subkey(&new_dek, "frage/object/v1");

        let staging = self.root.join(format!(".frage-rotate-{}", random_hex(8)));
        let backup = self.root.join(format!(".frage-backup-{}", random_hex(8)));
        let staged_objects_root = staging.join(OBJECTS_DIR_NAME);
        let object_ids = self.list_object_ids()?;

        let build_result = (|| -> Result<()> {
            fs::create_dir_all(&staged_objects_root)
                .with_context(|| format!("creating {}", staged_objects_root.display()))?;
            for id in &object_ids {
                let (kind, data) = self.read_object(id)?;
                let mut plaintext = Vec::with_capacity(1 + data.len());
                plaintext.push(kind.marker());
                plaintext.extend_from_slice(&data);
                let sealed = seal_bytes(&new_object_key, &plaintext, &self.object_aad(id))?;
                let file = ObjectFile {
                    format: FORMAT.to_string(),
                    kind: "object".to_string(),
                    id: id.clone(),
                    sealed,
                };
                let bytes = serde_json::to_vec_pretty(&file)
                    .context("encoding re-encrypted object file")?;
                let prefix = id.get(..2).unwrap_or("00");
                let path = staged_objects_root.join(prefix).join(format!("{id}.FRAGE"));
                write_file_durable(&path, &bytes)?;
            }

            let state_bytes = encode_state_file(&self.state, &new_dek)?;
            write_file_durable(&staging.join(STATE_FILE_NAME), &state_bytes)?;
            new_envelope.write_copies(&staging)?;

            // Verify the complete staged metadata directory by reading every
            // file back with the new keys before touching the live directory.
            let reloaded_envelope = KeyEnvelope::load(&staging)?;
            if reloaded_envelope != new_envelope {
                bail!("staged key envelope read-back verification failed");
            }
            let reloaded_state = load_state(&staging, &new_dek)?;
            if reloaded_state != self.state {
                bail!("staged local state read-back verification failed");
            }
            for id in &object_ids {
                let prefix = id.get(..2).unwrap_or("00");
                let path = staged_objects_root.join(prefix).join(format!("{id}.FRAGE"));
                let bytes = read_file(&path)?;
                let file: ObjectFile = serde_json::from_slice(&bytes)
                    .with_context(|| format!("decoding re-encrypted object {id}"))?;
                if file.format != FORMAT || file.kind != "object" || file.id != *id {
                    bail!("invalid re-encrypted object header for {id}");
                }
                let plaintext = open_bytes(&new_object_key, &file.sealed, &self.object_aad(id))
                    .with_context(|| format!("verifying re-encrypted object {id}"))?;
                if plaintext.is_empty() {
                    bail!("empty re-encrypted object payload for {id}");
                }
                let kind = ObjectKind::from_marker(plaintext[0])?;
                let data = &plaintext[1..];
                let computed = {
                    let mut hasher = blake3::Hasher::new_keyed(&new_id_key);
                    hasher.update(&[kind.marker()]);
                    hasher.update(data);
                    let hash = hasher.finalize();
                    hex(&hash.as_bytes()[..20])
                };
                if computed != *id {
                    bail!("re-encrypted object {id} failed id verification");
                }
            }
            Ok(())
        })();

        if let Err(err) = build_result {
            let _ = fs::remove_dir_all(&staging);
            return Err(err);
        }

        if let Err(err) = fs::rename(&self.meta_dir, &backup) {
            let _ = fs::remove_dir_all(&staging);
            return Err(err).with_context(|| {
                format!(
                    "moving current metadata directory {} aside for rotation",
                    self.meta_dir.display()
                )
            });
        }
        if let Err(err) = fs::rename(&staging, &self.meta_dir) {
            let _ = fs::rename(&backup, &self.meta_dir);
            let _ = fs::remove_dir_all(&staging);
            return Err(err).with_context(|| {
                format!(
                    "installing re-encrypted metadata directory {}",
                    self.meta_dir.display()
                )
            });
        }

        self.envelope = new_envelope;
        self.data_key = new_dek;
        self.object_key = new_object_key;
        self.id_key = retained_id_key;

        // Old encrypted material must not remain in a backup directory after
        // the new metadata is installed.
        if let Err(err) = fs::remove_dir_all(&backup) {
            return Err(err).with_context(|| {
                format!(
                    "local key rotation completed, but removing old metadata backup {} failed",
                    backup.display()
                )
            });
        }

        Ok(LocalKeyRotationReport {
            repo_id,
            objects_reencrypted: object_ids.len(),
            device_slots_removed,
            recovery_codes_removed,
            enrollment_grants_removed,
        })
    }

    pub fn head_commit(&self) -> Option<String> {
        self.state.branches.get(&self.state.head).cloned()
    }

    pub fn pending_operation(&self) -> Option<&PendingOperation> {
        self.state.pending.as_ref()
    }

    pub fn pending_conflicts(&self) -> Vec<String> {
        self.state
            .pending
            .as_ref()
            .map(|pending| pending.conflict_paths())
            .unwrap_or_default()
    }

    pub fn has_pending_operation(&self) -> bool {
        self.state.pending.is_some()
    }

    pub(crate) fn ensure_no_pending(&self) -> Result<()> {
        if let Some(pending) = &self.state.pending {
            let conflicts = pending.conflict_paths();
            if conflicts.is_empty() {
                bail!(
                    "a {} is in progress; run `frage {} --continue` to finish it or `frage {} --abort` to cancel",
                    pending.kind(),
                    pending.kind(),
                    pending.kind()
                );
            }
            bail!(
                "a {} is in progress with unresolved conflicts: {}; stage resolutions with `frage add <path>` and run `frage {} --continue`, or run `frage {} --abort`",
                pending.kind(),
                conflicts.join(", "),
                pending.kind(),
                pending.kind()
            );
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Object store
    // ------------------------------------------------------------------

    fn object_path(&self, id: &str) -> PathBuf {
        let prefix = id.get(..2).unwrap_or("00");
        self.meta_dir
            .join(OBJECTS_DIR_NAME)
            .join(prefix)
            .join(format!("{id}.FRAGE"))
    }

    pub fn compute_object_id(&self, kind: ObjectKind, data: &[u8]) -> String {
        let mut hasher = blake3::Hasher::new_keyed(&self.id_key);
        hasher.update(&[kind.marker()]);
        hasher.update(data);
        let hash = hasher.finalize();
        hex(&hash.as_bytes()[..20])
    }

    fn object_aad(&self, id: &str) -> Vec<u8> {
        format!("{FORMAT}|object|{}|{id}", self.state.repo_id).into_bytes()
    }

    pub fn has_object(&self, id: &str) -> bool {
        self.object_path(id).is_file()
    }

    /// List every object id present in the local object store.
    pub fn list_object_ids(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        let objects_dir = self.meta_dir.join(OBJECTS_DIR_NAME);
        if !objects_dir.is_dir() {
            return Ok(ids);
        }
        for prefix in fs::read_dir(&objects_dir)? {
            let prefix = prefix?;
            if !prefix.file_type()?.is_dir() {
                continue;
            }
            for entry in fs::read_dir(prefix.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(id) = name.strip_suffix(".FRAGE") {
                    ids.push(id.to_string());
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Write the current HEAD tree into the worktree and reset the index to it.
    pub fn materialize_head(&mut self) -> Result<()> {
        let entries = self.current_tree_entries()?;
        self.checkout_entries(&entries)?;
        self.state.index = entries;
        self.save_state()
    }

    pub fn write_object(&self, kind: ObjectKind, data: &[u8]) -> Result<String> {
        let id = self.compute_object_id(kind, data);
        let path = self.object_path(&id);
        if path.is_file() {
            return Ok(id);
        }
        let mut plaintext = Vec::with_capacity(1 + data.len());
        plaintext.push(kind.marker());
        plaintext.extend_from_slice(data);
        let sealed = seal_bytes(&self.object_key, &plaintext, &self.object_aad(&id))?;
        let file = ObjectFile {
            format: FORMAT.to_string(),
            kind: "object".to_string(),
            id: id.clone(),
            sealed,
        };
        let bytes = serde_json::to_vec_pretty(&file).context("encoding object file")?;
        write_file_durable(&path, &bytes)?;
        Ok(id)
    }

    pub fn read_object(&self, id: &str) -> Result<(ObjectKind, Vec<u8>)> {
        if id.len() < 2 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("invalid object id");
        }
        let path = self.object_path(id);
        let bytes = read_file(&path)?;
        let file: ObjectFile =
            serde_json::from_slice(&bytes).with_context(|| format!("decoding object {id}"))?;
        if file.format != FORMAT || file.kind != "object" || file.id != id {
            bail!("invalid object header for {id}");
        }
        let plaintext = open_bytes(&self.object_key, &file.sealed, &self.object_aad(id))
            .with_context(|| format!("authenticating object {id}"))?;
        if plaintext.is_empty() {
            bail!("empty object payload for {id}");
        }
        let kind = ObjectKind::from_marker(plaintext[0])?;
        let data = plaintext[1..].to_vec();
        let expected = self.compute_object_id(kind, &data);
        if expected != id {
            bail!("object id mismatch for {id}: computed {expected}");
        }
        Ok((kind, data))
    }

    pub fn write_blob(&self, data: &[u8]) -> Result<String> {
        self.write_object(ObjectKind::Blob, data)
    }

    pub fn read_blob(&self, id: &str) -> Result<Vec<u8>> {
        let (kind, data) = self.read_object(id)?;
        if kind != ObjectKind::Blob {
            bail!("{id} is not a blob");
        }
        Ok(data)
    }

    pub fn write_json_object<T: Serialize>(&self, kind: ObjectKind, value: &T) -> Result<String> {
        let data = serde_json::to_vec(value).context("encoding object JSON")?;
        self.write_object(kind, &data)
    }

    pub fn read_json_object<T: for<'de> Deserialize<'de>>(
        &self,
        kind: ObjectKind,
        id: &str,
    ) -> Result<T> {
        let (actual_kind, data) = self.read_object(id)?;
        if actual_kind != kind {
            bail!("object {id} has unexpected kind");
        }
        serde_json::from_slice(&data).with_context(|| format!("decoding object {id}"))
    }

    pub fn read_commit(&self, id: &str) -> Result<Commit> {
        self.read_json_object(ObjectKind::Commit, id)
    }

    // ------------------------------------------------------------------
    // Tree helpers
    // ------------------------------------------------------------------

    pub fn flatten_tree(&self, tree_id: &str) -> Result<BTreeMap<String, IndexEntry>> {
        let mut out = BTreeMap::new();
        self.flatten_tree_into(tree_id, "", &mut out, 0)?;
        Ok(out)
    }

    fn flatten_tree_into(
        &self,
        tree_id: &str,
        prefix: &str,
        out: &mut BTreeMap<String, IndexEntry>,
        depth: usize,
    ) -> Result<()> {
        if depth > 256 {
            bail!("tree nesting is too deep");
        }
        let tree: Tree = self.read_json_object(ObjectKind::Tree, tree_id)?;
        for entry in tree.entries {
            if entry.name.is_empty()
                || entry.name == "."
                || entry.name == ".."
                || entry.name.contains('/')
            {
                bail!("invalid tree entry name in {tree_id}");
            }
            let path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            match entry.kind.as_str() {
                "blob" => {
                    out.insert(
                        path,
                        IndexEntry {
                            blob: entry.id,
                            mode: entry.mode,
                        },
                    );
                }
                "tree" => self.flatten_tree_into(&entry.id, &path, out, depth + 1)?,
                other => bail!("unknown tree entry kind {other}"),
            }
        }
        Ok(())
    }

    pub fn flatten_commit_tree(&self, commit_id: &str) -> Result<BTreeMap<String, IndexEntry>> {
        let commit = self.read_commit(commit_id)?;
        self.flatten_tree(&commit.tree)
    }

    pub fn build_tree_from_entries(
        &self,
        entries: &BTreeMap<String, IndexEntry>,
    ) -> Result<String> {
        let mut root = BuildNode::default();
        for (path, entry) in entries {
            let components: Vec<&str> = path.split('/').collect();
            if components.is_empty()
                || components
                    .iter()
                    .any(|c| c.is_empty() || *c == "." || *c == "..")
            {
                bail!("invalid repository path: {path}");
            }
            let mut node = &mut root;
            for component in &components[..components.len() - 1] {
                node = node.dirs.entry((*component).to_string()).or_default();
            }
            let file_name = components[components.len() - 1].to_string();
            if node.files.contains_key(&file_name) || node.dirs.contains_key(&file_name) {
                bail!("path collision at {path}");
            }
            node.files.insert(file_name, entry.clone());
        }
        self.build_tree_node(&root)
    }

    fn build_tree_node(&self, node: &BuildNode) -> Result<String> {
        #[derive(Clone)]
        struct OutEntry {
            name: String,
            kind: &'static str,
            mode: String,
            id: String,
        }
        let mut out = Vec::new();
        for (name, entry) in &node.files {
            out.push(OutEntry {
                name: name.clone(),
                kind: "blob",
                mode: entry.mode.clone(),
                id: entry.blob.clone(),
            });
        }
        for (name, child) in &node.dirs {
            let id = self.build_tree_node(child)?;
            out.push(OutEntry {
                name: name.clone(),
                kind: "tree",
                mode: "040000".to_string(),
                id,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        let tree = Tree {
            entries: out
                .into_iter()
                .map(|entry| TreeEntry {
                    name: entry.name,
                    kind: entry.kind.to_string(),
                    mode: entry.mode,
                    id: entry.id,
                })
                .collect(),
        };
        self.write_json_object(ObjectKind::Tree, &tree)
    }

    // ------------------------------------------------------------------
    // Working tree, add, status, commit
    // ------------------------------------------------------------------

    pub fn add_paths(&mut self, specs: &[String]) -> Result<usize> {
        if specs.is_empty() {
            bail!("nothing specified to add");
        }
        let files = collect_worktree_files(&self.root)?;
        let mut staged_count = 0usize;
        let mut updates: Vec<(String, IndexEntry)> = Vec::new();
        let mut removals: Vec<String> = Vec::new();
        let mut touched_conflicts: BTreeSet<String> = BTreeSet::new();
        let pending_conflicts: BTreeSet<String> = self
            .state
            .pending
            .as_ref()
            .map(|pending| pending.conflict_paths().into_iter().collect())
            .unwrap_or_default();

        for raw in specs {
            let spec = if raw == "." || raw == "./" {
                ".".to_string()
            } else {
                normalize_repo_path(raw)?
            };
            let prefix = format!("{spec}/");
            if spec == "." {
                for path in files.keys() {
                    updates.push((path.clone(), self.stage_file(path, &files[path])?));
                    staged_count += 1;
                }
                for existing in self.state.index.keys() {
                    if !files.contains_key(existing) {
                        removals.push(existing.clone());
                    }
                }
                touched_conflicts.extend(pending_conflicts.iter().cloned());
                continue;
            }

            let spec_conflicts: Vec<String> = pending_conflicts
                .iter()
                .filter(|path| *path == &spec || path.starts_with(&prefix))
                .cloned()
                .collect();
            for path in &spec_conflicts {
                touched_conflicts.insert(path.clone());
            }
            let matching: Vec<&String> = files
                .keys()
                .filter(|p| *p == &spec || p.starts_with(&prefix))
                .collect();
            if !matching.is_empty() {
                let had_index_entries = self
                    .state
                    .index
                    .keys()
                    .any(|p| p == &spec || p.starts_with(&prefix));
                for path in &matching {
                    updates.push(((*path).clone(), self.stage_file(path, &files[*path])?));
                    staged_count += 1;
                }
                // When adding a directory (or all), prune tracked files under it
                // that no longer exist in the worktree (stage deletions).
                if matching.iter().any(|p| p.starts_with(&prefix)) || had_index_entries {
                    for existing in self.state.index.keys() {
                        if (existing == &spec || existing.starts_with(&prefix))
                            && !files.contains_key(existing)
                        {
                            removals.push(existing.clone());
                        }
                    }
                }
            } else {
                let existing_under: Vec<String> = self
                    .state
                    .index
                    .keys()
                    .filter(|p| *p == &spec || p.starts_with(&prefix))
                    .cloned()
                    .collect();
                if existing_under.is_empty() && spec_conflicts.is_empty() {
                    bail!("path does not exist and is not tracked: {spec}");
                }
                removals.extend(existing_under);
            }
        }

        if !updates.is_empty() || !removals.is_empty() || !touched_conflicts.is_empty() {
            for path in removals {
                self.state.index.remove(&path);
            }
            for (path, entry) in updates {
                self.state.index.insert(path, entry);
            }
            if let Some(pending) = self.state.pending.as_mut() {
                let conflicts = pending.conflicts_mut();
                for path in &touched_conflicts {
                    conflicts.remove(path);
                }
            }
            self.save_state()?;
        }
        Ok(staged_count)
    }

    fn stage_file(&self, path: &str, full_path: &Path) -> Result<IndexEntry> {
        let bytes = fs::read(full_path).with_context(|| format!("reading {path}"))?;
        let blob = if self.has_object(&self.compute_object_id(ObjectKind::Blob, &bytes)) {
            self.compute_object_id(ObjectKind::Blob, &bytes)
        } else {
            self.write_blob(&bytes)?
        };
        let metadata = fs::metadata(full_path)?;
        let mode = file_mode(&metadata);
        Ok(IndexEntry { blob, mode })
    }

    fn validate_editable_path(&self, raw: &str) -> Result<String> {
        let path = normalize_repo_path(raw)?;
        if path == LOCAL_DIR_NAME || path.starts_with(&format!("{LOCAL_DIR_NAME}/")) {
            bail!("cannot edit repository metadata paths under {LOCAL_DIR_NAME}/");
        }
        Ok(path)
    }

    /// Write a working-tree file and stage it. Used by the local web editor.
    pub fn write_working_file(&mut self, raw_path: &str, bytes: &[u8]) -> Result<String> {
        let path = self.validate_editable_path(raw_path)?;
        let full = self.root.join(&path);
        if full.is_dir() {
            bail!("path is a directory: {path}");
        }
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating parent of {path}"))?;
        }
        let mode = if full.is_file() {
            file_mode(&fs::metadata(&full)?)
        } else {
            "100644".to_string()
        };
        write_worktree_file(&full, bytes, &mode)?;
        self.add_paths(std::slice::from_ref(&path))?;
        Ok(path)
    }

    /// Delete a working-tree file and stage the deletion if it was tracked.
    pub fn delete_working_file(&mut self, raw_path: &str) -> Result<String> {
        let path = self.validate_editable_path(raw_path)?;
        let full = self.root.join(&path);
        if full.is_dir() {
            bail!("path is a directory: {path}");
        }
        let tracked = self.state.index.contains_key(&path)
            || self.current_tree_entries()?.contains_key(&path);
        if !full.is_file() && !tracked {
            bail!("path does not exist: {path}");
        }
        if full.is_file() {
            fs::remove_file(&full).with_context(|| format!("removing {path}"))?;
            prune_empty_dirs(self.root.as_path(), full.parent());
        }
        if tracked {
            self.add_paths(std::slice::from_ref(&path))?;
        }
        Ok(path)
    }

    pub fn status(&self) -> Result<StatusReport> {
        let files = collect_worktree_files(&self.root)?;
        let head_entries = match self.head_commit() {
            Some(commit_id) => self.flatten_commit_tree(&commit_id)?,
            None => BTreeMap::new(),
        };
        let mut staged = Vec::new();
        let mut all_paths: BTreeSet<String> = BTreeSet::new();
        all_paths.extend(head_entries.keys().cloned());
        all_paths.extend(self.state.index.keys().cloned());
        for path in all_paths {
            match (head_entries.get(&path), self.state.index.get(&path)) {
                (None, Some(_)) => staged.push(FileChange {
                    path,
                    status: "added",
                }),
                (Some(_), None) => staged.push(FileChange {
                    path,
                    status: "deleted",
                }),
                (Some(a), Some(b)) if a != b => staged.push(FileChange {
                    path,
                    status: "modified",
                }),
                _ => {}
            }
        }

        let mut unstaged = Vec::new();
        for (path, entry) in &self.state.index {
            match files.get(path) {
                None => unstaged.push(FileChange {
                    path: path.clone(),
                    status: "deleted",
                }),
                Some(full) => {
                    let bytes = fs::read(full).with_context(|| format!("reading {path}"))?;
                    let current = self.compute_object_id(ObjectKind::Blob, &bytes);
                    if current != entry.blob {
                        unstaged.push(FileChange {
                            path: path.clone(),
                            status: "modified",
                        });
                    }
                }
            }
        }

        let untracked: Vec<String> = files
            .keys()
            .filter(|path| !self.state.index.contains_key(*path))
            .cloned()
            .collect();

        Ok(StatusReport {
            branch: self.state.head.clone(),
            head_commit: self.head_commit(),
            staged,
            unstaged,
            untracked,
        })
    }

    pub fn commit(&mut self, message: &str, author: &str) -> Result<String> {
        self.ensure_no_pending()?;
        if message.trim().is_empty() {
            bail!("commit message must not be empty");
        }
        let tree_id = self.build_tree_from_entries(&self.state.index)?;
        let parents: Vec<String> = self.head_commit().into_iter().collect();
        let commit = Commit {
            tree: tree_id,
            parents,
            author: author.to_string(),
            message: message.to_string(),
            timestamp: now_unix(),
        };
        let commit_id = self.write_json_object(ObjectKind::Commit, &commit)?;
        self.state
            .branches
            .insert(self.state.head.clone(), commit_id.clone());
        self.save_state()?;
        Ok(commit_id)
    }

    pub fn current_tree_entries(&self) -> Result<BTreeMap<String, IndexEntry>> {
        match self.head_commit() {
            Some(commit_id) => self.flatten_commit_tree(&commit_id),
            None => Ok(BTreeMap::new()),
        }
    }

    // ------------------------------------------------------------------
    // Revisions, history, show, diff
    // ------------------------------------------------------------------

    pub fn resolve_commit(&self, reference: &str) -> Result<String> {
        if reference.eq_ignore_ascii_case("HEAD") {
            return self
                .head_commit()
                .ok_or_else(|| anyhow!("HEAD has no commits yet"));
        }
        if let Some(commit) = self.state.branches.get(reference) {
            return Ok(commit.clone());
        }
        if let Some(commit) = self.state.tags.get(reference) {
            return Ok(commit.clone());
        }
        if reference.len() >= 4 && reference.chars().all(|c| c.is_ascii_hexdigit()) {
            let mut matches = Vec::new();
            let objects_dir = self.meta_dir.join(OBJECTS_DIR_NAME);
            if objects_dir.is_dir() {
                for prefix_entry in fs::read_dir(&objects_dir)? {
                    let prefix_entry = prefix_entry?;
                    if !prefix_entry.file_type()?.is_dir() {
                        continue;
                    }
                    for object_entry in fs::read_dir(prefix_entry.path())? {
                        let object_entry = object_entry?;
                        let file_name = object_entry.file_name().to_string_lossy().to_string();
                        if let Some(id) = file_name.strip_suffix(".FRAGE") {
                            if id.starts_with(reference) {
                                if let Ok((ObjectKind::Commit, _)) = self.read_object(id) {
                                    matches.push(id.to_string());
                                }
                            }
                        }
                    }
                }
            }
            matches.sort();
            matches.dedup();
            if matches.len() == 1 {
                return Ok(matches.remove(0));
            } else if matches.len() > 1 {
                bail!("ambiguous commit prefix: {reference}");
            }
        }
        bail!("unknown revision: {reference}");
    }

    pub fn history(
        &self,
        start: Option<&str>,
        all_branches: bool,
        limit: usize,
    ) -> Result<Vec<LogEntry>> {
        let mut starts = Vec::new();
        if all_branches {
            starts.extend(self.state.branches.values().cloned());
        } else if let Some(reference) = start {
            starts.push(self.resolve_commit(reference)?);
        } else if let Some(commit) = self.head_commit() {
            starts.push(commit);
        }
        let mut visited = BTreeSet::new();
        let mut queue: VecDeque<String> = starts.into_iter().collect();
        let mut entries = Vec::new();
        while let Some(id) = queue.pop_front() {
            if !visited.insert(id.clone()) {
                continue;
            }
            let commit = self.read_commit(&id)?;
            // Merge commits: follow all parents so complete history is visible.
            for parent in &commit.parents {
                queue.push_back(parent.clone());
            }
            entries.push(LogEntry { id, commit });
        }
        entries.sort_by(|a, b| {
            b.commit
                .timestamp
                .cmp(&a.commit.timestamp)
                .then_with(|| b.id.cmp(&a.id))
        });
        if limit > 0 {
            entries.truncate(limit);
        }
        Ok(entries)
    }

    pub fn show(&self, reference: &str) -> Result<(String, Commit)> {
        let id = self.resolve_commit(reference)?;
        let commit = self.read_commit(&id)?;
        Ok((id, commit))
    }

    pub fn diff_working(&self) -> Result<Vec<DiffFile>> {
        let head_entries = self.current_tree_entries()?;
        let files = collect_worktree_files(&self.root)?;
        let mut out = Vec::new();
        let mut paths: BTreeSet<String> = BTreeSet::new();
        paths.extend(head_entries.keys().cloned());
        paths.extend(files.keys().cloned());
        for path in paths {
            let old_entry = head_entries.get(&path);
            let new_full = files.get(&path);
            match (old_entry, new_full) {
                (Some(old), Some(full)) => {
                    let new_bytes = fs::read(full)?;
                    let new_id = self.compute_object_id(ObjectKind::Blob, &new_bytes);
                    if new_id != old.blob {
                        out.push(DiffFile {
                            path: path.clone(),
                            change: "modified",
                            old: Some(self.read_blob(&old.blob)?),
                            new: Some(new_bytes),
                        });
                    }
                }
                (Some(old), None) => out.push(DiffFile {
                    path: path.clone(),
                    change: "deleted",
                    old: Some(self.read_blob(&old.blob)?),
                    new: None,
                }),
                (None, Some(full)) => {
                    // Untracked files are not part of `diff`; the user should
                    // `frage add` them first. Show only tracked additions.
                    if self.state.index.contains_key(&path) {
                        out.push(DiffFile {
                            path: path.clone(),
                            change: "added",
                            old: None,
                            new: Some(fs::read(full)?),
                        });
                    }
                }
                (None, None) => {}
            }
        }
        Ok(out)
    }

    pub fn diff_snapshots(&self, a: &str, b: &str) -> Result<Vec<DiffFile>> {
        let a_entries = self.flatten_commit_tree(&self.resolve_commit(a)?)?;
        let b_entries = self.flatten_commit_tree(&self.resolve_commit(b)?)?;
        self.diff_entry_maps(&a_entries, &b_entries)
    }

    /// Diff a commit against its first parent (or the empty tree for a root
    /// commit). Used by the web interface.
    pub fn diff_commit(&self, commit_id: &str) -> Result<Vec<DiffFile>> {
        let commit = self.read_commit(commit_id)?;
        let new_entries = self.flatten_tree(&commit.tree)?;
        let old_entries = match commit.parents.first() {
            Some(parent) => self.flatten_commit_tree(parent)?,
            None => BTreeMap::new(),
        };
        self.diff_entry_maps(&old_entries, &new_entries)
    }

    fn diff_entry_maps(
        &self,
        a_entries: &BTreeMap<String, IndexEntry>,
        b_entries: &BTreeMap<String, IndexEntry>,
    ) -> Result<Vec<DiffFile>> {
        let mut paths: BTreeSet<String> = BTreeSet::new();
        paths.extend(a_entries.keys().cloned());
        paths.extend(b_entries.keys().cloned());
        let mut out = Vec::new();
        for path in paths {
            match (a_entries.get(&path), b_entries.get(&path)) {
                (Some(old), Some(new)) if old != new => out.push(DiffFile {
                    path: path.clone(),
                    change: "modified",
                    old: Some(self.read_blob(&old.blob)?),
                    new: Some(self.read_blob(&new.blob)?),
                }),
                (Some(old), None) => out.push(DiffFile {
                    path: path.clone(),
                    change: "deleted",
                    old: Some(self.read_blob(&old.blob)?),
                    new: None,
                }),
                (None, Some(new)) => out.push(DiffFile {
                    path: path.clone(),
                    change: "added",
                    old: None,
                    new: Some(self.read_blob(&new.blob)?),
                }),
                _ => {}
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // Branches, switch, restore, tags
    // ------------------------------------------------------------------

    pub fn create_branch(&mut self, name: &str, start_point: Option<&str>) -> Result<()> {
        self.ensure_no_pending()?;
        validate_ref_name(name)?;
        if self.state.branches.contains_key(name) {
            bail!("branch already exists: {name}");
        }
        let commit = match start_point {
            Some(reference) => self.resolve_commit(reference)?,
            None => self
                .head_commit()
                .ok_or_else(|| anyhow!("cannot create branch before the first commit"))?,
        };
        self.state.branches.insert(name.to_string(), commit);
        // Recreating a branch cancels a pending deletion intent.
        self.state.deleted_branches.remove(name);
        self.save_state()
    }

    pub fn delete_branch(&mut self, name: &str) -> Result<()> {
        self.ensure_no_pending()?;
        if name == self.state.head {
            bail!("cannot delete the currently checked-out branch: {name}");
        }
        let Some(commit) = self.state.branches.remove(name) else {
            bail!("branch does not exist: {name}");
        };
        self.state.deleted_branches.insert(
            name.to_string(),
            RefTombstone {
                commit,
                deleted_at: now_unix(),
            },
        );
        self.save_state()
    }

    pub fn switch_branch(&mut self, name: &str) -> Result<()> {
        self.ensure_no_pending()?;
        validate_ref_name(name)?;
        let commit = self
            .state
            .branches
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow!("branch does not exist: {name}"))?;
        let target = self.flatten_commit_tree(&commit)?;
        self.ensure_clean_checkout(&target)?;
        self.checkout_entries(&target)?;
        self.state.index = target;
        self.state.head = name.to_string();
        self.save_state()
    }

    fn ensure_clean_checkout(&self, target: &BTreeMap<String, IndexEntry>) -> Result<()> {
        let target_paths: BTreeSet<String> = target.keys().cloned().collect();
        self.ensure_clean_worktree_for_paths(&target_paths)
    }

    fn ensure_clean_worktree_for_paths(&self, target_paths: &BTreeSet<String>) -> Result<()> {
        let status = self.status()?;
        if !status.staged.is_empty() || !status.unstaged.is_empty() {
            bail!("working tree has uncommitted changes; commit or restore before switching, merging or rebasing");
        }
        let conflicts: Vec<String> = status
            .untracked
            .iter()
            .filter(|path| target_paths.contains(*path))
            .cloned()
            .collect();
        if !conflicts.is_empty() {
            bail!(
                "checkout would overwrite untracked files: {}",
                conflicts.join(", ")
            );
        }
        Ok(())
    }

    /// Refuse to overwrite untracked files when replacing the worktree with
    /// `target`. Unlike `ensure_clean_checkout`, this allows staged/unstaged
    /// differences against HEAD because it is used mid-rebase.
    fn ensure_no_untracked_collisions(&self, target: &BTreeMap<String, IndexEntry>) -> Result<()> {
        let files = collect_worktree_files(&self.root)?;
        let collisions: Vec<String> = files
            .keys()
            .filter(|path| !self.state.index.contains_key(*path) && target.contains_key(*path))
            .cloned()
            .collect();
        if !collisions.is_empty() {
            bail!(
                "checkout would overwrite untracked files: {}",
                collisions.join(", ")
            );
        }
        Ok(())
    }

    /// Build the staged/worktree map for a conflicted merge or rebase step:
    /// cleanly merged entries plus one blob per conflicted path containing
    /// conflict markers (or the fallback side for binary files).
    fn materialize_conflict_entries(
        &self,
        merged: &BTreeMap<String, IndexEntry>,
        conflicts: &BTreeMap<String, ConflictEntry>,
        theirs_label: &str,
    ) -> Result<BTreeMap<String, IndexEntry>> {
        let mut target = merged.clone();
        for (path, conflict) in conflicts {
            let ours_bytes = match &conflict.ours {
                Some(entry) => Some(self.read_blob(&entry.blob)?),
                None => None,
            };
            let theirs_bytes = match &conflict.theirs {
                Some(entry) => Some(self.read_blob(&entry.blob)?),
                None => None,
            };
            let bytes = match conflict_marker_bytes(
                ours_bytes.as_deref(),
                theirs_bytes.as_deref(),
                theirs_label,
            ) {
                Some(marked) => marked,
                None => ours_bytes
                    .clone()
                    .or_else(|| theirs_bytes.clone())
                    .unwrap_or_default(),
            };
            let mode = conflict
                .ours
                .as_ref()
                .or(conflict.theirs.as_ref())
                .map(|entry| entry.mode.clone())
                .unwrap_or_else(|| "100644".to_string());
            let blob = self.write_blob(&bytes)?;
            target.insert(path.clone(), IndexEntry { blob, mode });
        }
        Ok(target)
    }

    fn checkout_entries(&self, target: &BTreeMap<String, IndexEntry>) -> Result<()> {
        for (path, entry) in target {
            let full = self.root.join(path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent)?;
            }
            let bytes = self.read_blob(&entry.blob)?;
            write_worktree_file(&full, &bytes, &entry.mode)?;
        }
        // Remove files tracked in the old index that are absent from target.
        for path in self.state.index.keys() {
            if !target.contains_key(path) {
                let full = self.root.join(path);
                if full.is_file() {
                    let _ = fs::remove_file(&full);
                }
                prune_empty_dirs(self.root.as_path(), full.parent());
            }
        }
        Ok(())
    }

    pub fn restore_paths(&mut self, specs: &[String]) -> Result<usize> {
        if specs.is_empty() {
            bail!("nothing specified to restore");
        }
        let head_entries = self.current_tree_entries()?;
        let mut restored = 0;
        for raw in specs {
            let spec = if raw == "." || raw == "./" {
                ".".to_string()
            } else {
                normalize_repo_path(raw)?
            };
            let prefix = format!("{spec}/");
            let matching: Vec<(&String, &IndexEntry)> = head_entries
                .iter()
                .filter(|(path, _)| spec == "." || *path == &spec || path.starts_with(&prefix))
                .collect();
            if matching.is_empty() {
                bail!("no tracked path in HEAD matches: {spec}");
            }
            for (path, entry) in matching {
                let full = self.root.join(path);
                if let Some(parent) = full.parent() {
                    fs::create_dir_all(parent)?;
                }
                let bytes = self.read_blob(&entry.blob)?;
                write_worktree_file(&full, &bytes, &entry.mode)?;
                self.state.index.insert(path.clone(), entry.clone());
                restored += 1;
            }
        }
        self.save_state()?;
        Ok(restored)
    }

    pub fn create_tag(&mut self, name: &str, target: Option<&str>) -> Result<String> {
        validate_ref_name(name)?;
        if self.state.tags.contains_key(name) {
            bail!("tag already exists: {name}");
        }
        let commit = match target {
            Some(reference) => self.resolve_commit(reference)?,
            None => self
                .head_commit()
                .ok_or_else(|| anyhow!("cannot tag before the first commit"))?,
        };
        self.state.tags.insert(name.to_string(), commit.clone());
        // Recreating a tag cancels a pending deletion intent.
        self.state.deleted_tags.remove(name);
        self.save_state()?;
        Ok(commit)
    }

    pub fn delete_tag(&mut self, name: &str) -> Result<()> {
        let Some(commit) = self.state.tags.remove(name) else {
            bail!("tag does not exist: {name}");
        };
        self.state.deleted_tags.insert(
            name.to_string(),
            RefTombstone {
                commit,
                deleted_at: now_unix(),
            },
        );
        self.save_state()
    }

    // ------------------------------------------------------------------
    // Merge
    // ------------------------------------------------------------------

    fn ancestors(&self, start: &str) -> Result<BTreeSet<String>> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::from([start.to_string()]);
        while let Some(id) = queue.pop_front() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let commit = self.read_commit(&id)?;
            for parent in commit.parents {
                queue.push_back(parent);
            }
        }
        Ok(seen)
    }

    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool> {
        Ok(self.ancestors(descendant)?.contains(ancestor))
    }

    fn merge_base(&self, a: &str, b: &str) -> Result<Option<String>> {
        let a_anc = self.ancestors(a)?;
        let mut queue = VecDeque::from([b.to_string()]);
        let mut seen = BTreeSet::new();
        while let Some(id) = queue.pop_front() {
            if !seen.insert(id.clone()) {
                continue;
            }
            if a_anc.contains(&id) {
                return Ok(Some(id));
            }
            let commit = self.read_commit(&id)?;
            for parent in commit.parents {
                queue.push_back(parent);
            }
        }
        Ok(None)
    }

    /// Merge `source_branch` into `target_branch`. `target_branch` does not
    /// need to be the currently checked-out branch. File-level three-way
    /// merge; conflicting paths are reported without changing any refs.
    pub fn merge_branches(
        &mut self,
        source_branch: &str,
        target_branch: &str,
        author: &str,
        message: &str,
    ) -> Result<MergeOutcome> {
        self.ensure_no_pending()?;
        let source_commit = self
            .state
            .branches
            .get(source_branch)
            .cloned()
            .ok_or_else(|| anyhow!("source branch does not exist: {source_branch}"))?;
        let target_commit = self
            .state
            .branches
            .get(target_branch)
            .cloned()
            .ok_or_else(|| anyhow!("target branch does not exist: {target_branch}"))?;

        if self.is_ancestor(&source_commit, &target_commit)? {
            return Ok(MergeOutcome::UpToDate);
        }
        if self.is_ancestor(&target_commit, &source_commit)? {
            if self.state.head == target_branch {
                let entries = self.flatten_commit_tree(&source_commit)?;
                self.ensure_clean_checkout(&entries)?;
                self.checkout_entries(&entries)?;
                self.state.index = entries;
            }
            self.state
                .branches
                .insert(target_branch.to_string(), source_commit.clone());
            self.save_state()?;
            return Ok(MergeOutcome::FastForward {
                commit: source_commit,
            });
        }

        let base_entries = match self.merge_base(&target_commit, &source_commit)? {
            Some(base) => self.flatten_commit_tree(&base)?,
            None => BTreeMap::new(),
        };
        let ours = self.flatten_commit_tree(&target_commit)?;
        let theirs = self.flatten_commit_tree(&source_commit)?;
        let (merged, conflicts) = merge_entry_maps(&base_entries, &ours, &theirs);
        if !conflicts.is_empty() {
            return Ok(MergeOutcome::Conflict { paths: conflicts });
        }
        if self.state.head == target_branch {
            self.ensure_clean_checkout(&merged)?;
        }

        let tree = self.build_tree_from_entries(&merged)?;
        let commit = Commit {
            tree,
            parents: vec![target_commit, source_commit],
            author: author.to_string(),
            message: message.to_string(),
            timestamp: now_unix(),
        };
        let commit_id = self.write_json_object(ObjectKind::Commit, &commit)?;
        if self.state.head == target_branch {
            self.checkout_entries(&merged)?;
            self.state.index = merged;
        }
        self.state
            .branches
            .insert(target_branch.to_string(), commit_id.clone());
        self.save_state()?;
        Ok(MergeOutcome::Merged { commit: commit_id })
    }

    /// Rebase the currently checked-out branch onto `upstream` (a branch, tag
    /// or commit reference). The current branch's linear commits that are not
    /// reachable from `upstream` are replayed in order with the same
    /// file-level three-way merge as `merge`, preserving each commit's author,
    /// message and timestamp. A conflict, a dirty working tree, or a merge
    /// commit in the replayed range aborts without changing refs or files.
    pub fn rebase_onto(&mut self, upstream: &str) -> Result<RebaseOutcome> {
        self.ensure_no_pending()?;
        let head_branch = self.state.head.clone();
        let old_tip = self
            .head_commit()
            .ok_or_else(|| anyhow!("current branch has no commits to rebase"))?;
        let upstream_commit = self.resolve_commit(upstream)?;

        if upstream_commit == old_tip || self.is_ancestor(&upstream_commit, &old_tip)? {
            return Ok(RebaseOutcome::UpToDate);
        }

        if self.is_ancestor(&old_tip, &upstream_commit)? {
            let entries = self.flatten_commit_tree(&upstream_commit)?;
            self.ensure_clean_checkout(&entries)?;
            self.checkout_entries(&entries)?;
            self.state.index = entries;
            self.state
                .branches
                .insert(head_branch, upstream_commit.clone());
            self.save_state()?;
            return Ok(RebaseOutcome::FastForward {
                commit: upstream_commit,
            });
        }

        let status = self.status()?;
        if !status.staged.is_empty() || !status.unstaged.is_empty() {
            bail!("working tree has uncommitted changes; commit or restore before rebasing");
        }

        let upstream_ancestors = self.ancestors(&upstream_commit)?;
        let mut todo = Vec::new();
        let mut cursor = old_tip.clone();
        while !upstream_ancestors.contains(&cursor) {
            let commit = self.read_commit(&cursor)?;
            if commit.parents.len() > 1 {
                bail!(
                    "cannot rebase merge commit {}; use merge instead",
                    &cursor[..12.min(cursor.len())]
                );
            }
            let parent = commit.parents.first().cloned();
            todo.push((cursor.clone(), commit));
            match parent {
                Some(parent) => cursor = parent,
                None => break,
            }
        }
        todo.reverse();

        let mut current_entries = self.flatten_commit_tree(&upstream_commit)?;
        let mut steps = Vec::with_capacity(todo.len());
        for (id, original) in &todo {
            let base_entries = match original.parents.first() {
                Some(parent) => self.flatten_commit_tree(parent)?,
                None => BTreeMap::new(),
            };
            let theirs = self.flatten_commit_tree(id)?;
            let (merged, conflicts) = merge_entry_maps(&base_entries, &current_entries, &theirs);
            if !conflicts.is_empty() {
                return Ok(RebaseOutcome::Conflict {
                    commit: id.clone(),
                    paths: conflicts,
                });
            }
            steps.push((original.clone(), merged.clone()));
            current_entries = merged;
        }

        self.ensure_clean_checkout(&current_entries)?;

        let mut new_parent = upstream_commit;
        for (original, entries) in &steps {
            let tree = self.build_tree_from_entries(entries)?;
            let commit = Commit {
                tree,
                parents: vec![new_parent.clone()],
                author: original.author.clone(),
                message: original.message.clone(),
                timestamp: original.timestamp,
            };
            new_parent = self.write_json_object(ObjectKind::Commit, &commit)?;
        }

        self.checkout_entries(&current_entries)?;
        self.state.index = current_entries;
        self.state.branches.insert(head_branch, new_parent.clone());
        self.save_state()?;
        Ok(RebaseOutcome::Rebased {
            commit: new_parent,
            commits_replayed: steps.len(),
        })
    }

    /// Interactive merge: same outcomes as `merge_branches`, but when the
    /// checked-out target branch has conflicts the merged worktree is
    /// materialized with conflict markers and a pending merge is persisted so
    /// `merge_continue`/`merge_abort` can finish or cancel it. Merging into a
    /// non-checked-out branch stays atomic and returns `Conflict` unchanged.
    pub fn merge_branches_interactive(
        &mut self,
        source_branch: &str,
        target_branch: &str,
        author: &str,
        message: &str,
    ) -> Result<MergeOutcome> {
        self.ensure_no_pending()?;
        if message.trim().is_empty() {
            bail!("commit message must not be empty");
        }
        let source_commit = self
            .state
            .branches
            .get(source_branch)
            .cloned()
            .ok_or_else(|| anyhow!("source branch does not exist: {source_branch}"))?;
        let target_commit = self
            .state
            .branches
            .get(target_branch)
            .cloned()
            .ok_or_else(|| anyhow!("target branch does not exist: {target_branch}"))?;

        if self.is_ancestor(&source_commit, &target_commit)? {
            return Ok(MergeOutcome::UpToDate);
        }
        if self.is_ancestor(&target_commit, &source_commit)? {
            if self.state.head == target_branch {
                let entries = self.flatten_commit_tree(&source_commit)?;
                self.ensure_clean_checkout(&entries)?;
                self.checkout_entries(&entries)?;
                self.state.index = entries;
            }
            self.state
                .branches
                .insert(target_branch.to_string(), source_commit.clone());
            self.save_state()?;
            return Ok(MergeOutcome::FastForward {
                commit: source_commit,
            });
        }

        let base_entries = match self.merge_base(&target_commit, &source_commit)? {
            Some(base) => self.flatten_commit_tree(&base)?,
            None => BTreeMap::new(),
        };
        let ours = self.flatten_commit_tree(&target_commit)?;
        let theirs = self.flatten_commit_tree(&source_commit)?;
        let (merged, conflicts) = merge_entry_maps_with_conflicts(&base_entries, &ours, &theirs);
        if conflicts.is_empty() {
            if self.state.head == target_branch {
                self.ensure_clean_checkout(&merged)?;
            }
            let tree = self.build_tree_from_entries(&merged)?;
            let commit = Commit {
                tree,
                parents: vec![target_commit.clone(), source_commit.clone()],
                author: author.to_string(),
                message: message.to_string(),
                timestamp: now_unix(),
            };
            let commit_id = self.write_json_object(ObjectKind::Commit, &commit)?;
            if self.state.head == target_branch {
                self.checkout_entries(&merged)?;
                self.state.index = merged;
            }
            self.state
                .branches
                .insert(target_branch.to_string(), commit_id.clone());
            self.save_state()?;
            return Ok(MergeOutcome::Merged { commit: commit_id });
        }

        let paths: Vec<String> = conflicts.keys().cloned().collect();
        if self.state.head != target_branch {
            return Ok(MergeOutcome::Conflict { paths });
        }

        let mut target_paths: BTreeSet<String> = merged.keys().cloned().collect();
        target_paths.extend(conflicts.keys().cloned());
        self.ensure_clean_worktree_for_paths(&target_paths)?;
        let target = self.materialize_conflict_entries(&merged, &conflicts, source_branch)?;
        self.checkout_entries(&target)?;
        self.state.index = target;
        self.state.pending = Some(PendingOperation::Merge {
            source_branch: source_branch.to_string(),
            target_branch: target_branch.to_string(),
            source_commit,
            target_commit,
            author: author.to_string(),
            message: message.to_string(),
            conflicts,
        });
        self.save_state()?;
        Ok(MergeOutcome::Conflict { paths })
    }

    /// Finish an interactive merge once every conflict has been staged with
    /// `add_paths`. Creates the merge commit from the current index.
    pub fn merge_continue(&mut self) -> Result<String> {
        let (target_branch, source_commit, target_commit, author, message, conflicts) = match self
            .state
            .pending
            .clone()
        {
            Some(PendingOperation::Merge {
                target_branch,
                source_commit,
                target_commit,
                author,
                message,
                conflicts,
                ..
            }) => (
                target_branch,
                source_commit,
                target_commit,
                author,
                message,
                conflicts,
            ),
            Some(PendingOperation::Rebase { .. }) => {
                bail!("a rebase is in progress; use `frage rebase --continue` or `frage rebase --abort`")
            }
            None => bail!("no merge is in progress"),
        };
        if !conflicts.is_empty() {
            bail!(
                "merge still has unresolved conflicts: {}; edit and stage each path with `frage add <path>`, or run `frage merge --abort`",
                conflicts.keys().cloned().collect::<Vec<_>>().join(", ")
            );
        }
        if self.state.head != target_branch {
            bail!(
                "pending merge targets branch '{target_branch}', but '{}' is checked out",
                self.state.head
            );
        }
        let status = self.status()?;
        if !status.unstaged.is_empty() {
            bail!(
                "working tree has unstaged changes; stage resolved files with `frage add <path>` before `frage merge --continue`"
            );
        }
        let tree = self.build_tree_from_entries(&self.state.index)?;
        let commit = Commit {
            tree,
            parents: vec![target_commit, source_commit],
            author,
            message,
            timestamp: now_unix(),
        };
        let commit_id = self.write_json_object(ObjectKind::Commit, &commit)?;
        self.state.branches.insert(target_branch, commit_id.clone());
        self.state.pending = None;
        self.save_state()?;
        Ok(commit_id)
    }

    /// Cancel an interactive merge: restore the target branch tree into the
    /// worktree and index, clear conflict marker files, and keep refs untouched.
    pub fn merge_abort(&mut self) -> Result<()> {
        let (target_branch, target_commit) = match self.state.pending.clone() {
            Some(PendingOperation::Merge {
                target_branch,
                target_commit,
                ..
            }) => (target_branch, target_commit),
            Some(PendingOperation::Rebase { .. }) => {
                bail!("a rebase is in progress; use `frage rebase --continue` or `frage rebase --abort`")
            }
            None => bail!("no merge is in progress"),
        };
        if self.state.head != target_branch {
            bail!(
                "pending merge targets branch '{target_branch}', but '{}' is checked out",
                self.state.head
            );
        }
        let entries = self.flatten_commit_tree(&target_commit)?;
        self.checkout_entries(&entries)?;
        self.state.index = entries;
        self.state.pending = None;
        self.save_state()?;
        Ok(())
    }

    /// Interactive rebase: same fast-forward/up-to-date/dirty-tree rules as
    /// `rebase_onto`, but commits are rewritten as they replay. On a conflict
    /// the partial rebased worktree (including conflict markers) is persisted
    /// with a pending rebase; the branch ref moves only when the rebase
    /// completes.
    pub fn rebase_onto_interactive(&mut self, upstream: &str) -> Result<RebaseOutcome> {
        self.ensure_no_pending()?;
        let head_branch = self.state.head.clone();
        let old_tip = self
            .head_commit()
            .ok_or_else(|| anyhow!("current branch has no commits to rebase"))?;
        let upstream_commit = self.resolve_commit(upstream)?;

        if upstream_commit == old_tip || self.is_ancestor(&upstream_commit, &old_tip)? {
            return Ok(RebaseOutcome::UpToDate);
        }
        if self.is_ancestor(&old_tip, &upstream_commit)? {
            let entries = self.flatten_commit_tree(&upstream_commit)?;
            self.ensure_clean_checkout(&entries)?;
            self.checkout_entries(&entries)?;
            self.state.index = entries;
            self.state
                .branches
                .insert(head_branch, upstream_commit.clone());
            self.save_state()?;
            return Ok(RebaseOutcome::FastForward {
                commit: upstream_commit,
            });
        }

        let status = self.status()?;
        if !status.staged.is_empty() || !status.unstaged.is_empty() {
            bail!("working tree has uncommitted changes; commit or restore before rebasing");
        }

        let upstream_ancestors = self.ancestors(&upstream_commit)?;
        let mut todo = Vec::new();
        let mut cursor = old_tip.clone();
        while !upstream_ancestors.contains(&cursor) {
            let commit = self.read_commit(&cursor)?;
            if commit.parents.len() > 1 {
                bail!(
                    "cannot rebase merge commit {}; use merge instead",
                    &cursor[..12.min(cursor.len())]
                );
            }
            let parent = commit.parents.first().cloned();
            todo.push((cursor.clone(), commit));
            match parent {
                Some(parent) => cursor = parent,
                None => break,
            }
        }
        todo.reverse();

        let mut current_entries = self.flatten_commit_tree(&upstream_commit)?;
        let mut new_parent = upstream_commit.clone();
        let mut commits_replayed = 0usize;
        for (index, (id, original)) in todo.iter().enumerate() {
            let base_entries = match original.parents.first() {
                Some(parent) => self.flatten_commit_tree(parent)?,
                None => BTreeMap::new(),
            };
            let theirs = self.flatten_commit_tree(id)?;
            let (merged, conflicts) =
                merge_entry_maps_with_conflicts(&base_entries, &current_entries, &theirs);
            if !conflicts.is_empty() {
                let mut target_paths: BTreeSet<String> = merged.keys().cloned().collect();
                target_paths.extend(conflicts.keys().cloned());
                let collisions: Vec<String> = status
                    .untracked
                    .iter()
                    .filter(|path| target_paths.contains(*path))
                    .cloned()
                    .collect();
                if !collisions.is_empty() {
                    bail!(
                        "checkout would overwrite untracked files: {}",
                        collisions.join(", ")
                    );
                }
                let label = &id[..12.min(id.len())];
                let target = self.materialize_conflict_entries(&merged, &conflicts, label)?;
                self.checkout_entries(&target)?;
                self.state.index = target;
                let remaining: Vec<String> = todo[index + 1..]
                    .iter()
                    .map(|(next_id, _)| next_id.clone())
                    .collect();
                let paths: Vec<String> = conflicts.keys().cloned().collect();
                self.state.pending = Some(PendingOperation::Rebase {
                    head_branch,
                    original_tip: old_tip.clone(),
                    upstream_commit: upstream_commit.clone(),
                    current_commit: id.clone(),
                    remaining,
                    new_parent,
                    commits_replayed,
                    conflicts,
                });
                self.save_state()?;
                return Ok(RebaseOutcome::Conflict {
                    commit: id.clone(),
                    paths,
                });
            }
            let tree = self.build_tree_from_entries(&merged)?;
            let commit = Commit {
                tree,
                parents: vec![new_parent.clone()],
                author: original.author.clone(),
                message: original.message.clone(),
                timestamp: original.timestamp,
            };
            new_parent = self.write_json_object(ObjectKind::Commit, &commit)?;
            commits_replayed += 1;
            current_entries = merged;
        }

        self.ensure_clean_checkout(&current_entries)?;
        self.checkout_entries(&current_entries)?;
        self.state.index = current_entries;
        self.state.branches.insert(head_branch, new_parent.clone());
        self.save_state()?;
        Ok(RebaseOutcome::Rebased {
            commit: new_parent,
            commits_replayed,
        })
    }

    /// Finish the current rebase commit after conflicts are staged, then replay
    /// any remaining commits. Returns `Conflict` again if a later commit
    /// conflicts; the branch ref is updated only when the rebase completes.
    pub fn rebase_continue(&mut self) -> Result<RebaseContinueOutcome> {
        let (
            head_branch,
            original_tip,
            upstream_commit,
            current_commit,
            remaining,
            mut new_parent,
            mut commits_replayed,
            conflicts,
        ) = match self.state.pending.clone() {
            Some(PendingOperation::Rebase {
                head_branch,
                original_tip,
                upstream_commit,
                current_commit,
                remaining,
                new_parent,
                commits_replayed,
                conflicts,
            }) => (
                head_branch,
                original_tip,
                upstream_commit,
                current_commit,
                remaining,
                new_parent,
                commits_replayed,
                conflicts,
            ),
            Some(PendingOperation::Merge { .. }) => {
                bail!(
                    "a merge is in progress; use `frage merge --continue` or `frage merge --abort`"
                )
            }
            None => bail!("no rebase is in progress"),
        };
        if !conflicts.is_empty() {
            bail!(
                "rebase still has unresolved conflicts: {}; edit and stage each path with `frage add <path>`, or run `frage rebase --abort`",
                conflicts.keys().cloned().collect::<Vec<_>>().join(", ")
            );
        }
        if self.state.head != head_branch {
            bail!(
                "pending rebase is for branch '{head_branch}', but '{}' is checked out",
                self.state.head
            );
        }
        let status = self.status()?;
        if !status.unstaged.is_empty() {
            bail!(
                "working tree has unstaged changes; stage resolved files with `frage add <path>` before `frage rebase --continue`"
            );
        }

        let mut current_entries = self.state.index.clone();
        {
            let original = self.read_commit(&current_commit)?;
            let tree = self.build_tree_from_entries(&current_entries)?;
            let commit = Commit {
                tree,
                parents: vec![new_parent.clone()],
                author: original.author,
                message: original.message,
                timestamp: original.timestamp,
            };
            new_parent = self.write_json_object(ObjectKind::Commit, &commit)?;
            commits_replayed += 1;
        }

        let mut index = 0usize;
        while index < remaining.len() {
            let id = remaining[index].clone();
            let original = self.read_commit(&id)?;
            let base_entries = match original.parents.first() {
                Some(parent) => self.flatten_commit_tree(parent)?,
                None => BTreeMap::new(),
            };
            let theirs = self.flatten_commit_tree(&id)?;
            let (merged, next_conflicts) =
                merge_entry_maps_with_conflicts(&base_entries, &current_entries, &theirs);
            if !next_conflicts.is_empty() {
                let label = &id[..12.min(id.len())];
                let target = self.materialize_conflict_entries(&merged, &next_conflicts, label)?;
                self.ensure_no_untracked_collisions(&target)?;
                self.checkout_entries(&target)?;
                self.state.index = target;
                let rest = remaining[index + 1..].to_vec();
                let paths: Vec<String> = next_conflicts.keys().cloned().collect();
                self.state.pending = Some(PendingOperation::Rebase {
                    head_branch,
                    original_tip,
                    upstream_commit,
                    current_commit: id.clone(),
                    remaining: rest,
                    new_parent,
                    commits_replayed,
                    conflicts: next_conflicts,
                });
                self.save_state()?;
                return Ok(RebaseContinueOutcome::Conflict { commit: id, paths });
            }
            let tree = self.build_tree_from_entries(&merged)?;
            let commit = Commit {
                tree,
                parents: vec![new_parent.clone()],
                author: original.author,
                message: original.message,
                timestamp: original.timestamp,
            };
            new_parent = self.write_json_object(ObjectKind::Commit, &commit)?;
            commits_replayed += 1;
            current_entries = merged;
            index += 1;
        }

        if current_entries != self.state.index {
            self.ensure_no_untracked_collisions(&current_entries)?;
            self.checkout_entries(&current_entries)?;
        }
        self.state.index = current_entries;
        self.state.branches.insert(head_branch, new_parent.clone());
        self.state.pending = None;
        self.save_state()?;
        Ok(RebaseContinueOutcome::Completed {
            commit: new_parent,
            commits_replayed,
        })
    }

    /// Cancel an interactive rebase: restore the original branch tip's tree
    /// into the worktree and index, clear marker files, and leave refs as they
    /// were before the rebase started.
    pub fn rebase_abort(&mut self) -> Result<()> {
        let (head_branch, original_tip) = match self.state.pending.clone() {
            Some(PendingOperation::Rebase {
                head_branch,
                original_tip,
                ..
            }) => (head_branch, original_tip),
            Some(PendingOperation::Merge { .. }) => {
                bail!(
                    "a merge is in progress; use `frage merge --continue` or `frage merge --abort`"
                )
            }
            None => bail!("no rebase is in progress"),
        };
        if self.state.head != head_branch {
            bail!(
                "pending rebase is for branch '{head_branch}', but '{}' is checked out",
                self.state.head
            );
        }
        let entries = self.flatten_commit_tree(&original_tip)?;
        self.checkout_entries(&entries)?;
        self.state.index = entries;
        self.state.pending = None;
        self.save_state()?;
        Ok(())
    }

    /// Verify every object in the local store and all refs/index pointers.
    pub fn check_local(&self) -> Result<LocalCheckReport> {
        let object_ids = self.list_object_ids()?;
        for id in &object_ids {
            self.read_object(id)?;
        }
        let mut branches_checked = 0usize;
        for (name, commit_id) in &self.state.branches {
            let entries = self
                .flatten_commit_tree(commit_id)
                .with_context(|| format!("checking branch {name}"))?;
            for entry in entries.values() {
                if !self.has_object(&entry.blob) {
                    bail!("branch {name} references missing blob {}", entry.blob);
                }
                self.read_blob(&entry.blob)?;
            }
            branches_checked += 1;
        }
        let mut tags_checked = 0usize;
        for (name, commit_id) in &self.state.tags {
            self.read_commit(commit_id)
                .with_context(|| format!("checking tag {name}"))?;
            tags_checked += 1;
        }
        for (path, entry) in &self.state.index {
            if !self.has_object(&entry.blob) {
                bail!("index path {path} references missing blob {}", entry.blob);
            }
            self.read_blob(&entry.blob)?;
        }
        for pr in &self.state.pull_requests {
            if let Some(commit) = &pr.merge_commit {
                self.read_commit(commit)
                    .with_context(|| format!("checking pull request #{} merge commit", pr.id))?;
            }
        }
        Ok(LocalCheckReport {
            repo_id: self.state.repo_id.clone(),
            objects_checked: object_ids.len(),
            branches_checked,
            tags_checked,
            index_entries: self.state.index.len(),
            pull_requests: self.state.pull_requests.len(),
        })
    }

    fn collect_tree_objects(&self, tree_id: &str, live: &mut BTreeSet<String>) -> Result<()> {
        if !live.insert(tree_id.to_string()) {
            return Ok(());
        }
        let tree: Tree = self.read_json_object(ObjectKind::Tree, tree_id)?;
        for entry in tree.entries {
            match entry.kind.as_str() {
                "blob" => {
                    live.insert(entry.id);
                }
                "tree" => self.collect_tree_objects(&entry.id, live)?,
                other => bail!("tree {tree_id} has unknown entry kind '{other}'"),
            }
        }
        Ok(())
    }

    /// Every local object reachable from branches, tags, merged pull requests
    /// and the current index (so staged blobs are never compacted away).
    pub fn live_object_ids(&self) -> Result<BTreeSet<String>> {
        let mut live = BTreeSet::new();
        let mut commits: VecDeque<String> = VecDeque::new();
        commits.extend(self.state.branches.values().cloned());
        commits.extend(self.state.tags.values().cloned());
        commits.extend(
            self.state
                .pull_requests
                .iter()
                .filter_map(|pr| pr.merge_commit.clone()),
        );
        while let Some(id) = commits.pop_front() {
            if !live.insert(id.clone()) {
                continue;
            }
            let commit = self.read_commit(&id)?;
            self.collect_tree_objects(&commit.tree, &mut live)?;
            commits.extend(commit.parents);
        }
        for entry in self.state.index.values() {
            live.insert(entry.blob.clone());
        }
        Ok(live)
    }

    /// Delete local encrypted objects unreachable from current refs/index.
    /// Every live object is verified before anything is removed.
    pub fn compact_local(&mut self) -> Result<LocalCompactReport> {
        let live = self.live_object_ids()?;
        for id in &live {
            self.read_object(id)
                .with_context(|| format!("verifying live local object {id} before compaction"))?;
        }
        let before = self.list_object_ids()?;
        let objects_before = before.len();
        let mut removed = 0usize;
        for id in &before {
            if live.contains(id) {
                continue;
            }
            let path = self.object_path(id);
            remove_file_counted(&path, &mut removed)?;
            prune_empty_dirs(&self.meta_dir.join(OBJECTS_DIR_NAME), path.parent());
        }
        let kept = before.len().saturating_sub(removed);
        Ok(LocalCompactReport {
            objects_before,
            objects_kept: kept,
            objects_removed: removed,
        })
    }
}

fn remove_file_counted(path: &Path, counter: &mut usize) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            *counter += 1;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("removing {}", path.display())),
    }
}

#[derive(Clone, Debug)]
pub struct LocalCompactReport {
    pub objects_before: usize,
    pub objects_kept: usize,
    pub objects_removed: usize,
}

#[derive(Clone, Debug)]
pub struct LocalKeyRotationReport {
    pub repo_id: String,
    pub objects_reencrypted: usize,
    pub device_slots_removed: usize,
    pub recovery_codes_removed: usize,
    pub enrollment_grants_removed: usize,
}

fn merge_entry_maps(
    base_entries: &BTreeMap<String, IndexEntry>,
    ours: &BTreeMap<String, IndexEntry>,
    theirs: &BTreeMap<String, IndexEntry>,
) -> (BTreeMap<String, IndexEntry>, Vec<String>) {
    let (merged, conflicts) = merge_entry_maps_with_conflicts(base_entries, ours, theirs);
    (merged, conflicts.into_keys().collect())
}

fn merge_entry_maps_with_conflicts(
    base_entries: &BTreeMap<String, IndexEntry>,
    ours: &BTreeMap<String, IndexEntry>,
    theirs: &BTreeMap<String, IndexEntry>,
) -> (
    BTreeMap<String, IndexEntry>,
    BTreeMap<String, ConflictEntry>,
) {
    let mut paths: BTreeSet<String> = BTreeSet::new();
    paths.extend(base_entries.keys().cloned());
    paths.extend(ours.keys().cloned());
    paths.extend(theirs.keys().cloned());
    let mut merged = BTreeMap::new();
    let mut conflicts = BTreeMap::new();
    for path in paths {
        let b = base_entries.get(&path);
        let o = ours.get(&path);
        let t = theirs.get(&path);
        let chosen: Option<IndexEntry> = if o == t {
            o.cloned()
        } else if o == b {
            t.cloned()
        } else if t == b {
            o.cloned()
        } else {
            conflicts.insert(
                path.clone(),
                ConflictEntry {
                    base: b.cloned(),
                    ours: o.cloned(),
                    theirs: t.cloned(),
                },
            );
            None
        };
        if let Some(entry) = chosen {
            merged.insert(path, entry);
        }
    }
    (merged, conflicts)
}

fn is_text_conflict_side(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

/// Render text conflict markers for one path. Returns `None` when either
/// existing side is binary (NUL byte or non-UTF-8); callers then fall back to
/// one side's raw bytes instead of writing markers.
fn conflict_marker_bytes(
    ours: Option<&[u8]>,
    theirs: Option<&[u8]>,
    theirs_label: &str,
) -> Option<Vec<u8>> {
    if let Some(side) = ours {
        if !is_text_conflict_side(side) {
            return None;
        }
    }
    if let Some(side) = theirs {
        if !is_text_conflict_side(side) {
            return None;
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"<<<<<<< HEAD\n");
    if let Some(side) = ours {
        out.extend_from_slice(side);
        if !side.is_empty() && !side.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out.extend_from_slice(b"=======\n");
    if let Some(side) = theirs {
        out.extend_from_slice(side);
        if !side.is_empty() && !side.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out.extend_from_slice(b">>>>>>> ");
    out.extend_from_slice(theirs_label.as_bytes());
    out.push(b'\n');
    Some(out)
}

#[derive(Clone, Debug)]
pub struct LocalCheckReport {
    pub repo_id: String,
    pub objects_checked: usize,
    pub branches_checked: usize,
    pub tags_checked: usize,
    pub index_entries: usize,
    pub pull_requests: usize,
}

// ----------------------------------------------------------------------
// Rendering and path helpers (public for CLI and web)
// ----------------------------------------------------------------------

pub fn render_diff(diffs: &[DiffFile]) -> String {
    let mut out = String::new();
    for file in diffs {
        out.push_str(&format!("diff --frage a/{} b/{}\n", file.path, file.path));
        out.push_str(&format!(
            "--- {}\n",
            if file.old.is_some() {
                format!("a/{}", file.path)
            } else {
                "/dev/null".to_string()
            }
        ));
        out.push_str(&format!(
            "+++ {}\n",
            if file.new.is_some() {
                format!("b/{}", file.path)
            } else {
                "/dev/null".to_string()
            }
        ));
        let old_bytes = file.old.as_deref().unwrap_or(b"");
        let new_bytes = file.new.as_deref().unwrap_or(b"");
        let old_text = std::str::from_utf8(old_bytes).ok();
        let new_text = std::str::from_utf8(new_bytes).ok();
        match (old_text, new_text) {
            (Some(old), Some(new)) if !old.contains('\0') && !new.contains('\0') => {
                let diff = TextDiff::from_lines(old, new);
                let rendered = diff
                    .unified_diff()
                    .context_radius(3)
                    .header(&format!("a/{}", file.path), &format!("b/{}", file.path))
                    .to_string();
                // unified_diff repeats the ---/+++ header; remove our duplicate
                // headers for cleaner output by trimming the provided header.
                let body = rendered.lines().skip(2).collect::<Vec<_>>().join("\n");
                out.push_str(&body);
                if !body.ends_with('\n') {
                    out.push('\n');
                }
            }
            _ => {
                out.push_str("Binary files differ\n");
            }
        }
        out.push('\n');
    }
    if out.is_empty() {
        "No differences.\n".to_string()
    } else {
        out
    }
}

pub fn diff_change_tag(change: &str) -> char {
    match change {
        "added" => 'A',
        "deleted" => 'D',
        _ => 'M',
    }
}

pub fn normalize_repo_path(raw: &str) -> Result<String> {
    let mut path = raw.replace('\\', "/");
    while let Some(stripped) = path.strip_prefix("./") {
        path = stripped.to_string();
    }
    while path.ends_with('/') {
        path.pop();
    }
    if path.is_empty() || path == "." {
        bail!("invalid empty repository path");
    }
    if path.starts_with('/') {
        bail!("absolute paths are not allowed: {raw}");
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            bail!("invalid path component in {raw}");
        }
        if component.contains(':') || component.contains('\0') {
            bail!("invalid character in path: {raw}");
        }
    }
    Ok(path)
}

pub fn validate_ref_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "HEAD" || name.starts_with('-') {
        bail!("invalid name: {name}");
    }
    if name.len() > 200 {
        bail!("name is too long");
    }
    if name.contains("..")
        || name.contains("//")
        || name.contains('\\')
        || name.contains(' ')
        || name.ends_with('/')
        || name.ends_with('.')
        || name
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | ']'))
    {
        bail!("invalid branch/tag name: {name}");
    }
    Ok(())
}

pub fn collect_worktree_files(root: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    walk_worktree(root, "", &mut out)?;
    Ok(out)
}

fn walk_worktree(root: &Path, prefix: &str, out: &mut BTreeMap<String, PathBuf>) -> Result<()> {
    let dir = if prefix.is_empty() {
        root.to_path_buf()
    } else {
        root.join(prefix)
    };
    for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let name = entry.file_name().to_string_lossy().to_string();
        if prefix.is_empty() && name == LOCAL_DIR_NAME {
            continue;
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if file_type.is_dir() {
            walk_worktree(root, &rel, out)?;
        } else if file_type.is_file() {
            out.insert(rel, entry.path());
        }
        // Symlinks and special files are intentionally ignored in this MVP.
    }
    Ok(())
}

fn prune_empty_dirs(root: &Path, mut dir: Option<&Path>) {
    let root = root.to_path_buf();
    while let Some(current) = dir {
        if current == root || !current.starts_with(&root) {
            break;
        }
        if fs::remove_dir(current).is_err() {
            break;
        }
        dir = current.parent();
    }
}

fn file_mode(metadata: &fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 != 0 {
            "100755".to_string()
        } else {
            "100644".to_string()
        }
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        "100644".to_string()
    }
}

fn write_worktree_file(path: &Path, bytes: &[u8], mode: &str) -> Result<()> {
    fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        if mode == "100755" {
            perms.set_mode(0o755);
        } else {
            perms.set_mode(0o644);
        }
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}

fn load_state(meta_dir: &Path, data_key: &[u8; KEY_LEN]) -> Result<RepoState> {
    let path = meta_dir.join(STATE_FILE_NAME);
    let bytes = read_file(&path)?;
    let file: LocalStateFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding local state file {}", path.display()))?;
    if file.format != FORMAT || file.kind != "local-state" {
        bail!("invalid local state file header in {}", path.display());
    }
    let key = state_key(data_key);
    let plaintext = open_bytes(&key, &file.sealed, &state_aad(&file.repo_id))
        .context("authenticating local state (wrong key or tampered state file)")?;
    let state: RepoState = serde_json::from_slice(&plaintext)
        .with_context(|| format!("decoding local state payload in {}", path.display()))?;
    if state.repo_id != file.repo_id {
        bail!("local state repository id does not match its file header");
    }
    Ok(state)
}

/// Copy the key envelope files from one directory to another (used by clone).
pub fn copy_envelope_files(from_dir: &Path, to_dir: &Path) -> Result<()> {
    fs::create_dir_all(to_dir)?;
    for name in [KEY_FILE_A, KEY_FILE_B] {
        let bytes = read_file(&from_dir.join(name))?;
        write_file_durable(&to_dir.join(name), &bytes)?;
    }
    Ok(())
}
