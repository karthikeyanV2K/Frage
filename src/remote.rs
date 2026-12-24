//! Card remote: append-only encrypted segments plus dual encrypted metadata
//! snapshots and superblocks. The card is passive storage; all encryption,
//! verification and merge logic runs on the PC.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{open_bytes, seal_bytes, subkey, Sealed, KEY_LEN};
use crate::envelope::{KeyEnvelope, KEY_FILE_A, KEY_FILE_B};
use crate::repository::{
    Commit, ObjectKind, PullRequest, RefTombstone, RepoState, Repository, Tree,
};
use crate::store::{CardStore, CONTENT_SEGMENTS_DIR, METADATA_LOG_DIR, METADATA_MIRROR_DIR};
use crate::superblock::{self, Slot, SuperblockPayload};
use crate::util::{now_unix, read_file, write_file_durable, FORMAT};

pub const CARD_METADATA_KIND: &str = "card-metadata";
pub const METADATA_FILE_KIND: &str = "metadata";
/// Roll to a new segment before exceeding this many plaintext bytes. Kept
/// below 1 GiB so a segment file stays safe on FAT32 even with crypto overhead.
const MAX_SEGMENT_BYTES: u64 = 512 * 1024 * 1024;
const SEGMENT_RECORD_PREFIX: usize = 40; // 20-byte object id as 40 hex chars

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteObjectLoc {
    pub segment: u64,
    pub index: u64,
    pub offset: u64,
    pub length: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardMetadata {
    pub format: String,
    pub kind: String,
    pub repo_id: String,
    pub generation: u64,
    pub branches: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub deleted_branches: BTreeMap<String, RefTombstone>,
    #[serde(default)]
    pub deleted_tags: BTreeMap<String, RefTombstone>,
    pub pull_requests: Vec<PullRequest>,
    pub next_pull_request_id: u64,
    pub objects: BTreeMap<String, RemoteObjectLoc>,
    pub next_segment: u64,
    pub created_at: u64,
}

impl CardMetadata {
    pub fn empty(repo_id: &str, generation: u64) -> Self {
        Self {
            format: FORMAT.to_string(),
            kind: CARD_METADATA_KIND.to_string(),
            repo_id: repo_id.to_string(),
            generation,
            branches: BTreeMap::new(),
            tags: BTreeMap::new(),
            deleted_branches: BTreeMap::new(),
            deleted_tags: BTreeMap::new(),
            pull_requests: Vec::new(),
            next_pull_request_id: 1,
            objects: BTreeMap::new(),
            next_segment: 0,
            created_at: now_unix(),
        }
    }

    fn validate(&self, expected_repo_id: &str) -> Result<()> {
        if self.format != FORMAT {
            bail!("unsupported card metadata format: {}", self.format);
        }
        if self.kind != CARD_METADATA_KIND {
            bail!("unexpected card metadata kind: {}", self.kind);
        }
        if self.repo_id != expected_repo_id {
            bail!("card metadata belongs to a different repository");
        }
        if self.generation == 0 {
            bail!("card metadata generation must be non-zero");
        }
        for name in self.deleted_branches.keys() {
            if self.branches.contains_key(name) {
                bail!("card metadata lists branch '{name}' as both present and deleted");
            }
            if self.deleted_branches[name].commit.len() != 40 {
                bail!("card metadata has an invalid tombstone commit for branch '{name}'");
            }
        }
        for name in self.deleted_tags.keys() {
            if self.tags.contains_key(name) {
                bail!("card metadata lists tag '{name}' as both present and deleted");
            }
            if self.deleted_tags[name].commit.len() != 40 {
                bail!("card metadata has an invalid tombstone commit for tag '{name}'");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MetadataFile {
    format: String,
    kind: String,
    repo_id: String,
    generation: u64,
    sealed: Sealed,
}

fn metadata_key(dek: &[u8; KEY_LEN]) -> Zeroizing<[u8; 32]> {
    subkey(dek, "frage/card-metadata/v1")
}

fn segment_key(dek: &[u8; KEY_LEN]) -> Zeroizing<[u8; 32]> {
    subkey(dek, "frage/segment-record/v1")
}

fn id_key(dek: &[u8; KEY_LEN]) -> Zeroizing<[u8; 32]> {
    subkey(dek, "frage/object-id/v1")
}

fn metadata_aad(repo_id: &str, generation: u64) -> Vec<u8> {
    format!("{FORMAT}|{METADATA_FILE_KIND}|{repo_id}|{generation}").into_bytes()
}

fn record_aad(repo_id: &str, segment: u64, index: u64) -> Vec<u8> {
    format!("{FORMAT}|segment-record|{repo_id}|{segment}|{index}").into_bytes()
}

fn compute_object_id(id_key: &[u8; 32], kind: ObjectKind, data: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new_keyed(id_key);
    hasher.update(&[kind.marker()]);
    hasher.update(data);
    let hash = hasher.finalize();
    crate::util::hex(&hash.as_bytes()[..20])
}

fn metadata_rel_path(generation: u64) -> (String, String) {
    let name = format!("{generation:08}.FRAGE");
    (
        format!("{METADATA_LOG_DIR}/{name}"),
        format!("{METADATA_MIRROR_DIR}/{name}"),
    )
}

fn encode_metadata_file(meta: &CardMetadata, key: &[u8; 32]) -> Result<Vec<u8>> {
    meta.validate(&meta.repo_id)?;
    let plaintext = serde_json::to_vec(meta).context("encoding card metadata")?;
    let sealed = seal_bytes(
        key,
        &plaintext,
        &metadata_aad(&meta.repo_id, meta.generation),
    )?;
    let file = MetadataFile {
        format: FORMAT.to_string(),
        kind: METADATA_FILE_KIND.to_string(),
        repo_id: meta.repo_id.clone(),
        generation: meta.generation,
        sealed,
    };
    serde_json::to_vec_pretty(&file).context("encoding metadata file")
}

fn decode_metadata_file(
    bytes: &[u8],
    key: &[u8; 32],
    expected_repo_id: &str,
    expected_generation: Option<u64>,
) -> Result<CardMetadata> {
    let file: MetadataFile = serde_json::from_slice(bytes).context("decoding metadata file")?;
    if file.format != FORMAT || file.kind != METADATA_FILE_KIND {
        bail!("invalid metadata file header");
    }
    if file.repo_id != expected_repo_id {
        bail!("metadata file belongs to a different repository");
    }
    if let Some(generation) = expected_generation {
        if file.generation != generation {
            bail!("metadata file generation mismatch");
        }
    }
    let plaintext = open_bytes(
        key,
        &file.sealed,
        &metadata_aad(&file.repo_id, file.generation),
    )
    .context("authenticating card metadata")?;
    let meta: CardMetadata =
        serde_json::from_slice(&plaintext).context("decoding card metadata payload")?;
    meta.validate(expected_repo_id)?;
    if meta.generation != file.generation {
        bail!("card metadata generation mismatch");
    }
    Ok(meta)
}

fn read_metadata_copy(
    repo_dir: &Path,
    rel_path: &str,
    key: &[u8; 32],
    repo_id: &str,
    generation: u64,
) -> Result<CardMetadata> {
    let path = repo_dir.join(rel_path);
    let bytes = read_file(&path)?;
    decode_metadata_file(&bytes, key, repo_id, Some(generation))
}

pub struct CardRemote {
    pub repo_dir: PathBuf,
    pub envelope: KeyEnvelope,
    pub data_key: Zeroizing<[u8; KEY_LEN]>,
    pub superblock: SuperblockPayload,
    pub superblock_slot: Slot,
    pub metadata: CardMetadata,
}

impl CardRemote {
    /// Open and unlock a card and load its committed metadata snapshot.
    pub fn open(
        card_path: &Path,
        passphrase: &str,
        totp_code: &str,
        unix_seconds: u64,
    ) -> Result<Self> {
        let store = CardStore::open(card_path)?;
        let unlocked = store.unlock(passphrase, totp_code, unix_seconds)?;
        let data_key = unlocked.data_key;
        let repo_id = store.envelope.repo_id.clone();
        let key = metadata_key(&data_key);
        let metadata = if unlocked.superblock.metadata_length == 0 {
            CardMetadata::empty(&repo_id, unlocked.superblock.generation)
        } else {
            let primary = read_metadata_copy(
                &store.repo_dir,
                &unlocked.superblock.metadata_log,
                &key,
                &repo_id,
                unlocked.superblock.generation,
            );
            let mirror = read_metadata_copy(
                &store.repo_dir,
                &unlocked.superblock.metadata_mirror,
                &key,
                &repo_id,
                unlocked.superblock.generation,
            );
            match (primary, mirror) {
                (Ok(a), Ok(b)) => {
                    if a != b {
                        bail!("metadata log and mirror are both valid but differ");
                    }
                    a
                }
                (Ok(a), Err(_)) => a,
                (Err(_), Ok(b)) => b,
                (Err(e1), Err(e2)) => {
                    return Err(anyhow!(
                        "both metadata copies failed verification: log: {e1:#}; mirror: {e2:#}"
                    ))
                }
            }
        };
        Ok(Self {
            repo_dir: store.repo_dir,
            envelope: store.envelope,
            data_key,
            superblock: unlocked.superblock,
            superblock_slot: unlocked.superblock_slot,
            metadata,
        })
    }

    /// Open a card using an already-unlocked repository data key. This is
    /// used by the local web server so pushing does not require keeping the
    /// passphrase or TOTP secret in the web process.
    pub fn open_with_data_key(
        card_path: &Path,
        data_key: &[u8; KEY_LEN],
        expected_repo_id: &str,
    ) -> Result<Self> {
        let store = CardStore::open(card_path)?;
        let repo_id = store.envelope.repo_id.clone();
        if repo_id != expected_repo_id {
            bail!("card belongs to a different repository");
        }
        let (superblock, superblock_slot) =
            superblock::load_best(&store.repo_dir, data_key, &repo_id)?;
        let key = metadata_key(data_key);
        let metadata = if superblock.metadata_length == 0 {
            CardMetadata::empty(&repo_id, superblock.generation)
        } else {
            let primary = read_metadata_copy(
                &store.repo_dir,
                &superblock.metadata_log,
                &key,
                &repo_id,
                superblock.generation,
            );
            let mirror = read_metadata_copy(
                &store.repo_dir,
                &superblock.metadata_mirror,
                &key,
                &repo_id,
                superblock.generation,
            );
            match (primary, mirror) {
                (Ok(a), Ok(b)) => {
                    if a != b {
                        bail!("metadata log and mirror are both valid but differ");
                    }
                    a
                }
                (Ok(a), Err(_)) => a,
                (Err(_), Ok(b)) => b,
                (Err(e1), Err(e2)) => {
                    return Err(anyhow!(
                        "both metadata copies failed verification: log: {e1:#}; mirror: {e2:#}"
                    ))
                }
            }
        };
        Ok(Self {
            repo_dir: store.repo_dir,
            envelope: store.envelope,
            data_key: Zeroizing::new(*data_key),
            superblock,
            superblock_slot,
            metadata,
        })
    }

    /// Read and verify one object from its segment location.
    pub fn read_object(&self, id: &str) -> Result<(ObjectKind, String, Vec<u8>)> {
        let loc = self
            .metadata
            .objects
            .get(id)
            .ok_or_else(|| anyhow!("object {id} is not present on the card"))?;
        read_object_record(
            &self.repo_dir,
            &self.data_key,
            &self.metadata.repo_id,
            loc,
            Some(id),
        )
    }

    /// Write a new metadata generation (both copies + superblocks) after all
    /// new segments have been written and verified.
    pub fn commit_metadata(&mut self, mut meta: CardMetadata) -> Result<u64> {
        let new_generation = self
            .superblock
            .generation
            .max(self.metadata.generation)
            .checked_add(1)
            .ok_or_else(|| anyhow!("generation overflow"))?;
        meta.generation = new_generation;
        meta.created_at = now_unix();
        meta.validate(&self.metadata.repo_id)?;
        let key = metadata_key(&self.data_key);
        let bytes = encode_metadata_file(&meta, &key)?;

        let (log_rel, mirror_rel) = metadata_rel_path(new_generation);
        let log_path = self.repo_dir.join(&log_rel);
        let mirror_path = self.repo_dir.join(&mirror_rel);
        write_file_durable(&log_path, &bytes)?;
        write_file_durable(&mirror_path, &bytes)?;

        // Read-back verification before publishing the new superblock.
        let check_log = read_metadata_copy(
            &self.repo_dir,
            &log_rel,
            &key,
            &meta.repo_id,
            new_generation,
        )
        .context("read-back verification of metadata log failed")?;
        let check_mirror = read_metadata_copy(
            &self.repo_dir,
            &mirror_rel,
            &key,
            &meta.repo_id,
            new_generation,
        )
        .context("read-back verification of metadata mirror failed")?;
        if check_log != meta || check_mirror != meta {
            bail!("metadata read-back verification returned different content");
        }

        let new_superblock = SuperblockPayload {
            format: FORMAT.to_string(),
            kind: superblock::SUPERBLOCK_KIND.to_string(),
            repo_id: meta.repo_id.clone(),
            generation: new_generation,
            metadata_log: log_rel,
            metadata_mirror: mirror_rel,
            metadata_length: bytes.len() as u64,
            created_at: meta.created_at,
        };
        superblock::write_slot(&self.repo_dir, Slot::A, &self.data_key, &new_superblock)?;
        superblock::write_slot(&self.repo_dir, Slot::B, &self.data_key, &new_superblock)?;
        let (best, slot) = superblock::load_best(&self.repo_dir, &self.data_key, &meta.repo_id)
            .context("verifying superblock after commit failed")?;
        if best.generation != new_generation {
            bail!("superblock verification returned an older generation");
        }
        self.superblock = best;
        self.superblock_slot = slot;
        self.metadata = meta;
        Ok(new_generation)
    }
}

struct SegmentWriter {
    repo_id: String,
    segment_id: u64,
    part_path: PathBuf,
    final_path: PathBuf,
    writer: BufWriter<File>,
    offset: u64,
    next_index: u64,
    key: Zeroizing<[u8; 32]>,
    id_key: Zeroizing<[u8; 32]>,
    records: Vec<(u64, String)>, // for read-back verification: (index, expected id)
}

impl SegmentWriter {
    fn create(
        repo_dir: &Path,
        dek: &[u8; KEY_LEN],
        repo_id: &str,
        segment_id: u64,
    ) -> Result<Self> {
        let dir = repo_dir.join(CONTENT_SEGMENTS_DIR);
        fs::create_dir_all(&dir)?;
        let final_path = dir.join(format!("{segment_id:08}.FRAGE"));
        let part_path = dir.join(format!("{segment_id:08}.FRAGE.part"));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&part_path)
            .with_context(|| format!("creating staged segment {}", part_path.display()))?;
        Ok(Self {
            repo_id: repo_id.to_string(),
            segment_id,
            part_path,
            final_path,
            writer: BufWriter::new(file),
            offset: 0,
            next_index: 0,
            key: segment_key(dek),
            id_key: id_key(dek),
            records: Vec::new(),
        })
    }

    fn bytes_written(&self) -> u64 {
        self.offset
    }

    fn append(&mut self, kind: ObjectKind, id: &str, data: &[u8]) -> Result<RemoteObjectLoc> {
        let plaintext_len = 1 + SEGMENT_RECORD_PREFIX + data.len();
        let mut plaintext = Vec::with_capacity(plaintext_len);
        plaintext.push(kind.marker());
        if id.len() != SEGMENT_RECORD_PREFIX {
            bail!("invalid object id length");
        }
        plaintext.extend_from_slice(id.as_bytes());
        plaintext.extend_from_slice(data);
        let index = self.next_index;
        let aad = record_aad(&self.repo_id, self.segment_id, index);
        let sealed = seal_bytes(&self.key, &plaintext, &aad)?;
        let json = serde_json::to_vec(&sealed).context("encoding segment record")?;
        if json.len() > u32::MAX as usize {
            bail!("segment record is too large");
        }
        let offset = self.offset;
        self.writer.write_all(&(json.len() as u32).to_be_bytes())?;
        self.writer.write_all(&json)?;
        self.offset += 4 + json.len() as u64;
        self.next_index += 1;
        self.records.push((index, id.to_string()));
        Ok(RemoteObjectLoc {
            segment: self.segment_id,
            index,
            offset,
            length: json.len() as u64,
        })
    }

    fn finish(mut self) -> Result<()> {
        self.writer.flush()?;
        self.writer.get_ref().sync_all()?;
        drop(self.writer);
        verify_segment_records(
            &self.part_path,
            &self.key,
            &self.id_key,
            &self.repo_id,
            self.segment_id,
            &self.records,
        )
        .with_context(|| {
            format!(
                "read-back verification of staged segment {}",
                self.part_path.display()
            )
        })?;
        Ok(())
    }
}

/// Tracks newly staged segment files for one push. Until `disarm` is called,
/// dropping the guard removes every staged `.part` file and any final file
/// that was already renamed, so a failed push never leaves new segments
/// behind. The guard is disarmed immediately before metadata publication:
/// after that point a partially published generation may reference the new
/// segments, so they must not be deleted.
struct PushStaging {
    files: Vec<(PathBuf, PathBuf)>,
    armed: bool,
}

impl PushStaging {
    fn new() -> Self {
        Self {
            files: Vec::new(),
            armed: true,
        }
    }

    fn track(&mut self, part_path: &Path, final_path: &Path) {
        self.files
            .push((part_path.to_path_buf(), final_path.to_path_buf()));
    }

    /// Rename every staged `.part` segment to its final name. On error the
    /// guard remains armed and cleans up both partial and renamed files.
    fn promote(&self) -> Result<()> {
        for (part_path, final_path) in &self.files {
            fs::rename(part_path, final_path).with_context(|| {
                format!(
                    "publishing segment {} as {}",
                    part_path.display(),
                    final_path.display()
                )
            })?;
        }
        Ok(())
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PushStaging {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        for (part_path, final_path) in &self.files {
            let _ = fs::remove_file(part_path);
            let _ = fs::remove_file(final_path);
        }
    }
}

/// Best-effort cleanup of stale `.part` files left behind by an interrupted
/// push. Only called after push validation succeeds and before new segments
/// are staged. Also returns the highest segment id observed (including stale
/// `.part` names) so new ids never collide with leftovers.
fn clean_stale_partials(repo_dir: &Path) -> Result<(usize, u64)> {
    let dir = repo_dir.join(CONTENT_SEGMENTS_DIR);
    let mut removed = 0usize;
    let mut highest: Option<u64> = None;
    if !dir.is_dir() {
        return Ok((0, 0));
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(prefix) = name.strip_suffix(".FRAGE.part") else {
            continue;
        };
        if let Ok(id) = prefix.parse::<u64>() {
            highest = Some(highest.map_or(id, |current| current.max(id)));
        }
        if fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    Ok((removed, highest.map_or(0, |id| id + 1)))
}

fn verify_segment_records(
    path: &Path,
    key: &[u8; 32],
    id_key: &[u8; 32],
    repo_id: &str,
    segment_id: u64,
    expected: &[(u64, String)],
) -> Result<()> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    for (expected_index, expected_id) in expected {
        let mut len_buf = [0u8; 4];
        file.read_exact(&mut len_buf)
            .with_context(|| format!("reading record length at index {expected_index}"))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut json = vec![0u8; len];
        file.read_exact(&mut json)
            .with_context(|| format!("reading record {expected_index}"))?;
        let sealed: Sealed = serde_json::from_slice(&json)
            .with_context(|| format!("decoding sealed record {expected_index}"))?;
        let plaintext = open_bytes(
            key,
            &sealed,
            &record_aad(repo_id, segment_id, *expected_index),
        )
        .with_context(|| format!("authenticating record {expected_index}"))?;
        let (kind, actual_id, _data) = parse_record_plaintext(&plaintext, id_key)?;
        let _ = kind;
        if &actual_id != expected_id {
            bail!("record {expected_index} object id mismatch");
        }
    }
    Ok(())
}

fn parse_record_plaintext(
    plaintext: &[u8],
    id_key: &[u8; 32],
) -> Result<(ObjectKind, String, Vec<u8>)> {
    if plaintext.len() < 1 + SEGMENT_RECORD_PREFIX {
        bail!("segment record is too short");
    }
    let kind = ObjectKind::from_marker(plaintext[0])?;
    let id = std::str::from_utf8(&plaintext[1..1 + SEGMENT_RECORD_PREFIX])
        .context("object id in segment record is not UTF-8")?
        .to_string();
    let data = plaintext[1 + SEGMENT_RECORD_PREFIX..].to_vec();
    let computed = compute_object_id(id_key, kind, &data);
    if computed != id {
        bail!("segment record object id mismatch");
    }
    Ok((kind, id, data))
}

fn read_object_record(
    repo_dir: &Path,
    dek: &[u8; KEY_LEN],
    repo_id: &str,
    loc: &RemoteObjectLoc,
    expected_id: Option<&str>,
) -> Result<(ObjectKind, String, Vec<u8>)> {
    let path = repo_dir
        .join(CONTENT_SEGMENTS_DIR)
        .join(format!("{:08}.FRAGE", loc.segment));
    let mut file =
        File::open(&path).with_context(|| format!("opening segment {}", path.display()))?;
    file.seek(SeekFrom::Start(loc.offset))?;
    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len as u64 != loc.length {
        bail!("segment record length does not match metadata");
    }
    let mut json = vec![0u8; len];
    file.read_exact(&mut json)?;
    let sealed: Sealed = serde_json::from_slice(&json).context("decoding segment record")?;
    let key = segment_key(dek);
    let plaintext = open_bytes(&key, &sealed, &record_aad(repo_id, loc.segment, loc.index))
        .context("authenticating segment record")?;
    let id_k = id_key(dek);
    let (kind, id, data) = parse_record_plaintext(&plaintext, &id_k)?;
    if let Some(expected) = expected_id {
        if id != expected {
            bail!("segment record holds object {id}, expected {expected}");
        }
    }
    Ok((kind, id, data))
}

fn next_free_segment_id(repo_dir: &Path, start: u64) -> Result<u64> {
    let dir = repo_dir.join(CONTENT_SEGMENTS_DIR);
    let mut next = start;
    if dir.is_dir() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".FRAGE") {
                if let Ok(id) = stem.parse::<u64>() {
                    if id >= next {
                        next = id + 1;
                    }
                }
            }
        }
    }
    Ok(next)
}

fn count_segment_files(repo_dir: &Path) -> Result<usize> {
    let dir = repo_dir.join(CONTENT_SEGMENTS_DIR);
    let mut count = 0usize;
    if !dir.is_dir() {
        return Ok(0);
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(stem) = name.strip_suffix(".FRAGE") {
            if stem.parse::<u64>().is_ok() {
                count += 1;
            }
        }
    }
    Ok(count)
}

fn card_live_roots(meta: &CardMetadata) -> Vec<String> {
    let mut roots: Vec<String> = meta.branches.values().cloned().collect();
    roots.extend(meta.tags.values().cloned());
    roots.extend(
        meta.pull_requests
            .iter()
            .filter_map(|pr| pr.merge_commit.clone()),
    );
    roots
}

fn repository_live_roots(repo: &Repository) -> Vec<String> {
    let mut roots: Vec<String> = repo.state.branches.values().cloned().collect();
    roots.extend(repo.state.tags.values().cloned());
    roots.extend(
        repo.state
            .pull_requests
            .iter()
            .filter_map(|pr| pr.merge_commit.clone()),
    );
    roots
}

/// Walk commits, trees and blobs reachable from the given roots. `read` is
/// called for commits, trees and roots; blobs referenced directly by a tree
/// entry are recorded without reading their payload. The returned set is
/// sorted.
fn collect_live_objects<F>(roots: Vec<String>, mut read: F) -> Result<BTreeSet<String>>
where
    F: FnMut(&str) -> Result<(ObjectKind, Vec<u8>)>,
{
    let mut live = BTreeSet::new();
    let mut queue: VecDeque<String> = roots.into_iter().collect();
    while let Some(id) = queue.pop_front() {
        if !live.insert(id.clone()) {
            continue;
        }
        let (kind, data) = read(&id)?;
        match kind {
            ObjectKind::Blob | ObjectKind::Tag => {}
            ObjectKind::Commit => {
                let commit: Commit = serde_json::from_slice(&data)
                    .with_context(|| format!("decoding live commit {id}"))?;
                queue.push_back(commit.tree);
                queue.extend(commit.parents);
            }
            ObjectKind::Tree => {
                let tree: Tree = serde_json::from_slice(&data)
                    .with_context(|| format!("decoding live tree {id}"))?;
                for entry in tree.entries {
                    match entry.kind.as_str() {
                        "blob" => {
                            // Leaf; recorded without reading its payload.
                            live.insert(entry.id);
                        }
                        "tree" => queue.push_back(entry.id),
                        other => {
                            bail!("live tree {id} has unknown entry kind '{other}'");
                        }
                    }
                }
            }
        }
    }
    Ok(live)
}

// ----------------------------------------------------------------------
// Clone / pull / push
// ----------------------------------------------------------------------

/// Options shared by card sync operations.
#[derive(Clone, Copy, Debug, Default)]
pub struct SyncOptions {
    /// Accept a card whose generation is older than the newest generation
    /// this PC has already seen for that card. Needed after an intentional
    /// rollback such as `frage recover` restoring an older valid generation.
    pub accept_rollback: bool,
    /// Force reconciliation of divergent branches. Push overwrites card
    /// branches (and conflicting pending branch deletions) with the local
    /// branch state; pull overwrites local ahead or diverged branches with
    /// the card state. Tags stay immutable and checked-out branches are never
    /// deleted.
    pub force: bool,
}

fn card_generation_key(repo_dir: &Path) -> String {
    fs::canonicalize(repo_dir)
        .unwrap_or_else(|_| repo_dir.to_path_buf())
        .to_string_lossy()
        .to_string()
}

fn check_card_generation(
    repo: &Repository,
    card: &CardRemote,
    generation_key: &str,
    options: SyncOptions,
) -> Result<()> {
    if let Some(last_seen) = repo.state.remote_generations.get(generation_key) {
        if card.metadata.generation < *last_seen && !options.accept_rollback {
            bail!(
                "card generation {} is older than generation {} last seen for this card (possible rollback); re-run with --accept-rollback to accept the older card state",
                card.metadata.generation,
                last_seen
            );
        }
    }
    Ok(())
}

pub struct CloneReport {
    pub repository: Repository,
    pub objects_fetched: usize,
    pub generation: u64,
}

pub struct EnrollmentCloneReport {
    pub clone: CloneReport,
    pub slot: crate::envelope::DeviceSlot,
    /// The repository TOTP secret, returned once so the new device can
    /// configure an authenticator.
    pub totp_secret: Zeroizing<Vec<u8>>,
}

fn validate_clone_destination(destination: &Path) -> Result<()> {
    if destination.exists() {
        let is_empty = fs::read_dir(destination)
            .with_context(|| format!("reading {}", destination.display()))?
            .next()
            .is_none();
        if !is_empty {
            bail!(
                "destination {} already exists and is not empty",
                destination.display()
            );
        }
    }
    Ok(())
}

pub fn clone_repository(
    card_path: &Path,
    destination: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
) -> Result<CloneReport> {
    let card = CardRemote::open(card_path, passphrase, totp_code, unix_seconds)?;
    clone_from_card(card, destination)
}

/// Clone a card using a recovery code instead of the passphrase and TOTP.
pub fn clone_repository_with_recovery_code(
    card_path: &Path,
    destination: &Path,
    recovery_code: &str,
    unix_seconds: u64,
) -> Result<CloneReport> {
    validate_clone_destination(destination)?;
    let store = CardStore::open(card_path)?;
    let unlocked = store.unlock_with_recovery_code(recovery_code, unix_seconds)?;
    let card =
        CardRemote::open_with_data_key(card_path, &unlocked.data_key, &store.envelope.repo_id)?;
    clone_from_card(card, destination)
}

/// Claim a one-time device enrollment invite, add a device credential slot to
/// the card envelope, and clone the repository using the same data key.
pub fn clone_repository_with_enrollment<F>(
    card_path: &Path,
    destination: &Path,
    invite_code: &str,
    device_passphrase: &str,
    unix_seconds: u64,
    make_device_kdf: F,
) -> Result<EnrollmentCloneReport>
where
    F: FnOnce() -> crate::crypto::KdfConfig,
{
    validate_clone_destination(destination)?;
    let mut store = CardStore::open(card_path)?;
    let (data_key, totp_secret, slot) = store.claim_enrollment(
        invite_code,
        device_passphrase,
        unix_seconds,
        make_device_kdf(),
    )?;
    let card = CardRemote::open_with_data_key(card_path, &data_key, &store.envelope.repo_id)?;
    let clone = clone_from_card(card, destination)?;
    Ok(EnrollmentCloneReport {
        clone,
        slot,
        totp_secret,
    })
}

fn clone_from_card(card: CardRemote, destination: &Path) -> Result<CloneReport> {
    validate_clone_destination(destination)?;
    fs::create_dir_all(destination)?;
    let local_meta = destination.join(crate::repository::LOCAL_DIR_NAME);
    fs::create_dir_all(&local_meta)?;
    crate::repository::copy_envelope_files(&card.repo_dir, &local_meta)?;

    let head = if card.metadata.branches.contains_key("main") {
        "main".to_string()
    } else if let Some(first) = card.metadata.branches.keys().next() {
        first.clone()
    } else {
        "main".to_string()
    };
    let mut remote_path = card.repo_dir.to_string_lossy().to_string();
    if !remote_path.is_empty() {
        remote_path = fs::canonicalize(&card.repo_dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or(remote_path);
    }
    let generation_key = card_generation_key(&card.repo_dir);
    let mut remote_generations = BTreeMap::new();
    remote_generations.insert(generation_key, card.metadata.generation);
    let mut state = RepoState {
        repo_id: card.metadata.repo_id.clone(),
        head,
        branches: card.metadata.branches.clone(),
        tags: card.metadata.tags.clone(),
        index: BTreeMap::new(),
        pull_requests: card.metadata.pull_requests.clone(),
        next_pull_request_id: card.metadata.next_pull_request_id.max(1),
        remotes: BTreeMap::new(),
        deleted_branches: BTreeMap::new(),
        deleted_tags: BTreeMap::new(),
        remote_generations,
    };
    state.remotes.insert("sd".to_string(), remote_path);

    let mut repo = Repository::open_with_key(
        destination,
        card.envelope.clone(),
        card.data_key.clone(),
        state,
    )?;

    let mut fetched = 0usize;
    for id in card.metadata.objects.keys() {
        let (kind, actual_id, data) = card.read_object(id)?;
        if &actual_id != id {
            bail!("card object id mismatch for {id}");
        }
        let written = repo.write_object(kind, &data)?;
        if &written != id {
            bail!("local object id mismatch for {id}");
        }
        fetched += 1;
    }
    repo.materialize_head()?;
    let generation = card.metadata.generation;
    Ok(CloneReport {
        repository: repo,
        objects_fetched: fetched,
        generation,
    })
}

#[derive(Debug)]
pub struct PullReport {
    pub generation: u64,
    pub objects_fetched: usize,
    pub branches_updated: usize,
    pub branches_deleted: usize,
    pub tags_deleted: usize,
    pub pull_requests_updated: usize,
}

pub fn pull_repository(
    repo: &mut Repository,
    card_path: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
) -> Result<PullReport> {
    pull_repository_with_options(
        repo,
        card_path,
        passphrase,
        totp_code,
        unix_seconds,
        SyncOptions::default(),
    )
}

pub fn pull_repository_with_options(
    repo: &mut Repository,
    card_path: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
    options: SyncOptions,
) -> Result<PullReport> {
    let card = CardRemote::open(card_path, passphrase, totp_code, unix_seconds)?;
    if card.metadata.repo_id != repo.state.repo_id {
        bail!("card belongs to a different repository");
    }
    let generation_key = card_generation_key(&card.repo_dir);
    check_card_generation(repo, &card, &generation_key, options)?;

    // Fetch missing objects first. Unreferenced local files are harmless if a
    // later conflict aborts the pull.
    let mut fetched = 0usize;
    for id in card.metadata.objects.keys() {
        if repo.has_object(id) {
            continue;
        }
        let (kind, actual_id, data) = card.read_object(id)?;
        if &actual_id != id {
            bail!("card object id mismatch for {id}");
        }
        let written = repo.write_object(kind, &data)?;
        if &written != id {
            bail!("local object id mismatch for {id}");
        }
        fetched += 1;
    }

    let mut new_branches = repo.state.branches.clone();
    let mut branches_updated = 0usize;
    let mut branches_deleted = 0usize;
    for (name, card_commit) in &card.metadata.branches {
        match new_branches.get(name) {
            None => {
                new_branches.insert(name.clone(), card_commit.clone());
                branches_updated += 1;
            }
            Some(local_commit) if local_commit == card_commit => {}
            Some(local_commit) => {
                // Both commit objects now exist locally (fetched above).
                if options.force {
                    // Force pull resets local ahead or diverged branches to
                    // the card's commit.
                    new_branches.insert(name.clone(), card_commit.clone());
                    branches_updated += 1;
                } else if repo.is_ancestor(local_commit, card_commit)? {
                    new_branches.insert(name.clone(), card_commit.clone());
                    branches_updated += 1;
                } else if repo.is_ancestor(card_commit, local_commit)? {
                    // Local is ahead; keep local commits.
                } else {
                    bail!(
                        "branch '{name}' has diverged from the card; merge locally before pulling, or use --force to overwrite the local branch"
                    );
                }
            }
        }
    }
    // Apply branch deletions recorded on the card.
    for (name, tombstone) in &card.metadata.deleted_branches {
        match new_branches.get(name) {
            None => {}
            Some(local_commit) if local_commit == &tombstone.commit => {
                if repo.state.head == *name {
                    bail!(
                        "current branch '{name}' was deleted on the card; switch to another branch before pulling"
                    );
                }
                new_branches.remove(name);
                branches_deleted += 1;
            }
            Some(_) => {
                if options.force {
                    if repo.state.head == *name {
                        bail!(
                            "current branch '{name}' was deleted on the card; switch to another branch before pulling"
                        );
                    }
                    new_branches.remove(name);
                    branches_deleted += 1;
                } else {
                    bail!(
                        "branch '{name}' was deleted on the card, but the local branch points at a different commit; push to recreate it, delete it locally, or pull with --force"
                    );
                }
            }
        }
    }
    let mut new_deleted_branches = repo.state.deleted_branches.clone();
    new_deleted_branches.retain(|name, _| {
        !new_branches.contains_key(name) && !card.metadata.deleted_branches.contains_key(name)
    });

    let mut new_tags = repo.state.tags.clone();
    for (name, card_target) in &card.metadata.tags {
        match new_tags.get(name) {
            None => {
                new_tags.insert(name.clone(), card_target.clone());
            }
            Some(local_target) if local_target == card_target => {}
            Some(_) => bail!("tag '{name}' points to a different commit on the card"),
        }
    }
    let mut tags_deleted = 0usize;
    for (name, tombstone) in &card.metadata.deleted_tags {
        match new_tags.get(name) {
            None => {}
            Some(local_target) if local_target == &tombstone.commit => {
                new_tags.remove(name);
                tags_deleted += 1;
            }
            Some(_) => bail!(
                "tag '{name}' was deleted on the card, but the local tag points at a different commit; push to recreate it or delete it locally before pulling"
            ),
        }
    }
    let mut new_deleted_tags = repo.state.deleted_tags.clone();
    new_deleted_tags.retain(|name, _| {
        !new_tags.contains_key(name) && !card.metadata.deleted_tags.contains_key(name)
    });

    let mut new_prs = repo.state.pull_requests.clone();
    let mut pull_requests_updated = 0usize;
    for remote_pr in &card.metadata.pull_requests {
        if let Some(local_pr) = new_prs.iter_mut().find(|pr| pr.id == remote_pr.id) {
            if remote_pr.revision > local_pr.revision {
                *local_pr = remote_pr.clone();
                pull_requests_updated += 1;
            } else if remote_pr.revision == local_pr.revision && *local_pr != *remote_pr {
                bail!(
                    "pull request #{} conflicts at the same revision; manual merge required",
                    remote_pr.id
                );
            }
        } else {
            new_prs.push(remote_pr.clone());
            pull_requests_updated += 1;
        }
    }
    let next_pr_id = repo
        .state
        .next_pull_request_id
        .max(card.metadata.next_pull_request_id)
        .max(new_prs.iter().map(|pr| pr.id + 1).max().unwrap_or(1));

    let old_head = repo.head_commit();
    let new_head = new_branches.get(&repo.state.head).cloned();
    let head_changed = old_head != new_head;
    if head_changed {
        let status = repo.status()?;
        if !status.staged.is_empty() || !status.unstaged.is_empty() {
            bail!("working tree has uncommitted changes; commit or restore before pulling");
        }
        if let Some(commit) = &new_head {
            let target = repo.flatten_commit_tree(commit)?;
            let untracked_conflicts: Vec<String> = status
                .untracked
                .iter()
                .filter(|path| target.contains_key(*path))
                .cloned()
                .collect();
            if !untracked_conflicts.is_empty() {
                bail!(
                    "pull would overwrite untracked files: {}",
                    untracked_conflicts.join(", ")
                );
            }
        }
    }

    repo.state.branches = new_branches;
    repo.state.tags = new_tags;
    repo.state.deleted_branches = new_deleted_branches;
    repo.state.deleted_tags = new_deleted_tags;
    repo.state.pull_requests = new_prs;
    repo.state.next_pull_request_id = next_pr_id;
    repo.state
        .remote_generations
        .insert(generation_key, card.metadata.generation);
    if head_changed {
        repo.materialize_head()?;
    } else {
        repo.save_state()?;
    }

    Ok(PullReport {
        generation: card.metadata.generation,
        objects_fetched: fetched,
        branches_updated,
        branches_deleted,
        tags_deleted,
        pull_requests_updated,
    })
}

#[derive(Debug)]
pub struct PushReport {
    pub generation: u64,
    pub objects_pushed: usize,
    pub segments_written: usize,
    pub branches_updated: usize,
    pub branches_deleted: usize,
    pub tags_deleted: usize,
    pub pull_requests_updated: usize,
}

pub fn push_repository(
    repo: &mut Repository,
    card_path: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
) -> Result<PushReport> {
    push_repository_with_options(
        repo,
        card_path,
        passphrase,
        totp_code,
        unix_seconds,
        SyncOptions::default(),
    )
}

pub fn push_repository_with_options(
    repo: &mut Repository,
    card_path: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
    options: SyncOptions,
) -> Result<PushReport> {
    let card = CardRemote::open(card_path, passphrase, totp_code, unix_seconds)?;
    push_repository_with_card(repo, card, options)
}

/// Push using the local repository's unlocked data key instead of a
/// passphrase/TOTP. Used by the local web server with `--allow-write`.
pub fn push_repository_with_local_key(
    repo: &mut Repository,
    card_path: &Path,
    options: SyncOptions,
) -> Result<PushReport> {
    let card = CardRemote::open_with_data_key(card_path, &repo.data_key, &repo.state.repo_id)?;
    push_repository_with_card(repo, card, options)
}

fn push_repository_with_card(
    repo: &mut Repository,
    mut card: CardRemote,
    options: SyncOptions,
) -> Result<PushReport> {
    if card.metadata.repo_id != repo.state.repo_id {
        bail!("card belongs to a different repository");
    }
    let generation_key = card_generation_key(&card.repo_dir);
    check_card_generation(repo, &card, &generation_key, options)?;

    // Validate branches and pending branch deletions before writing anything.
    let mut new_branches = card.metadata.branches.clone();
    let mut new_deleted_branches = card.metadata.deleted_branches.clone();
    let mut branches_updated = 0usize;
    let mut branches_deleted = 0usize;
    for (name, local_commit) in &repo.state.branches {
        let card_branch = card.metadata.branches.get(name).cloned();
        // A local branch resurrects a name deleted earlier on the card.
        new_deleted_branches.remove(name);
        match card_branch {
            None => {
                new_branches.insert(name.clone(), local_commit.clone());
                branches_updated += 1;
            }
            Some(card_commit) if &card_commit == local_commit => {}
            Some(card_commit) => {
                if options.force {
                    new_branches.insert(name.clone(), local_commit.clone());
                    branches_updated += 1;
                } else if repo.read_commit(&card_commit).is_err() {
                    bail!(
                        "branch '{name}' cannot be pushed: card has commits not present locally; pull first, or use --force to overwrite the card branch"
                    );
                } else if repo.is_ancestor(&card_commit, local_commit)? {
                    new_branches.insert(name.clone(), local_commit.clone());
                    branches_updated += 1;
                } else {
                    bail!(
                        "branch '{name}' cannot be pushed: card branch is ahead or diverged; pull if behind, reconcile diverged history, or use --force to overwrite the card branch"
                    );
                }
            }
        }
    }
    for (name, tombstone) in &repo.state.deleted_branches {
        if repo.state.branches.contains_key(name) {
            continue;
        }
        match new_branches.get(name) {
            Some(card_commit) if card_commit == &tombstone.commit => {
                new_branches.remove(name);
                new_deleted_branches.insert(
                    name.clone(),
                    RefTombstone {
                        commit: tombstone.commit.clone(),
                        deleted_at: now_unix(),
                    },
                );
                branches_deleted += 1;
            }
            Some(card_commit) => {
                if options.force {
                    let commit = card_commit.clone();
                    new_branches.remove(name);
                    new_deleted_branches.insert(
                        name.clone(),
                        RefTombstone {
                            commit,
                            deleted_at: now_unix(),
                        },
                    );
                    branches_deleted += 1;
                } else {
                    bail!(
                        "branch '{name}' was deleted locally at {}, but the card branch points at {}; pull first, restore the branch, or push with --force",
                        &tombstone.commit[..12.min(tombstone.commit.len())],
                        &card_commit[..12.min(card_commit.len())]
                    );
                }
            }
            None => {
                // The card has no such branch. If the card already recorded a
                // tombstone, keep it; otherwise the deletion never reached the
                // card and needs no card-side tombstone.
            }
        }
    }

    let mut new_tags = card.metadata.tags.clone();
    let mut new_deleted_tags = card.metadata.deleted_tags.clone();
    let mut tags_deleted = 0usize;
    for (name, local_target) in &repo.state.tags {
        // A local tag resurrects a name deleted earlier on the card.
        new_deleted_tags.remove(name);
        match card.metadata.tags.get(name) {
            None => {
                new_tags.insert(name.clone(), local_target.clone());
            }
            Some(card_target) if card_target == local_target => {}
            Some(_) => bail!("tag '{name}' already exists on the card with a different target"),
        }
    }
    for (name, tombstone) in &repo.state.deleted_tags {
        if repo.state.tags.contains_key(name) {
            continue;
        }
        match new_tags.get(name) {
            Some(card_target) if card_target == &tombstone.commit => {
                new_tags.remove(name);
                new_deleted_tags.insert(
                    name.clone(),
                    RefTombstone {
                        commit: tombstone.commit.clone(),
                        deleted_at: now_unix(),
                    },
                );
                tags_deleted += 1;
            }
            Some(card_target) => {
                bail!(
                    "tag '{name}' was deleted locally at {}, but the card tag points at {}; pull first or restore the tag",
                    &tombstone.commit[..12.min(tombstone.commit.len())],
                    &card_target[..12.min(card_target.len())]
                );
            }
            None => {}
        }
    }

    // Merge pull request records by revision. Card-ahead or same-revision
    // conflicts are rejected before any content is written.
    let mut new_prs = card.metadata.pull_requests.clone();
    let mut pull_requests_updated = 0usize;
    for local_pr in &repo.state.pull_requests {
        if let Some(existing) = new_prs.iter_mut().find(|pr| pr.id == local_pr.id) {
            if local_pr.revision > existing.revision {
                *existing = local_pr.clone();
                pull_requests_updated += 1;
            } else if local_pr.revision == existing.revision && *local_pr != *existing {
                bail!(
                    "pull request #{} conflicts with the card at revision {}; pull first",
                    local_pr.id,
                    local_pr.revision
                );
            } else if local_pr.revision < existing.revision {
                bail!(
                    "pull request #{} is newer on the card; pull first",
                    local_pr.id
                );
            }
        } else {
            new_prs.push(local_pr.clone());
            pull_requests_updated += 1;
        }
    }
    let next_pr_id = card
        .metadata
        .next_pull_request_id
        .max(repo.state.next_pull_request_id)
        .max(new_prs.iter().map(|pr| pr.id + 1).max().unwrap_or(1));

    // Only upload objects reachable from local branches, tags and merged PRs.
    // Loose local objects from deleted/abandoned history stay local and cannot
    // silently undo a card compaction. Missing referenced objects are rejected
    // before any card mutation.
    let live_ids = collect_live_objects(repository_live_roots(repo), |id| {
        let (kind, data) = repo
            .read_object(id)
            .with_context(|| format!("reading local live object {id}"))?;
        Ok((kind, data))
    })?;
    for id in &live_ids {
        if !repo.has_object(id) {
            bail!("local object {id} is referenced by current refs but missing locally");
        }
    }
    let local_ids: Vec<String> = live_ids.into_iter().collect();

    // Stream new objects into staged `.part` segments. The staging guard
    // deletes everything it created if any step before metadata publication
    // fails.
    let (stale_removed, stale_next) = clean_stale_partials(&card.repo_dir)?;
    let _ = stale_removed;
    let mut objects = card.metadata.objects.clone();
    let start_segment =
        next_free_segment_id(&card.repo_dir, card.metadata.next_segment)?.max(stale_next);
    let mut next_segment = start_segment;
    // Declared before `current` so on error the open segment writer is dropped
    // (closing its file handle) before the guard removes staged files. On
    // Windows an open file cannot be deleted.
    let mut staging = PushStaging::new();
    let mut current: Option<SegmentWriter> = None;
    let mut segments_written = 0usize;
    let mut objects_pushed = 0usize;

    for id in local_ids {
        if objects.contains_key(&id) {
            continue;
        }
        let (kind, data) = repo.read_object(&id)?;
        let expected = repo.compute_object_id(kind, &data);
        if expected != id {
            bail!("local object {id} failed id verification");
        }
        let need_new = match &current {
            None => true,
            Some(writer) => {
                writer.bytes_written() > 0
                    && writer.bytes_written() + 1 + SEGMENT_RECORD_PREFIX as u64 + data.len() as u64
                        > MAX_SEGMENT_BYTES
            }
        };
        if need_new {
            if let Some(writer) = current.take() {
                writer.finish()?;
                segments_written += 1;
            }
            let segment_id = next_segment;
            next_segment += 1;
            let writer = SegmentWriter::create(
                &card.repo_dir,
                &card.data_key,
                &card.metadata.repo_id,
                segment_id,
            )?;
            staging.track(&writer.part_path, &writer.final_path);
            current = Some(writer);
        }
        let writer = current.as_mut().expect("writer exists");
        let loc = writer.append(kind, &id, &data)?;
        objects.insert(id, loc);
        objects_pushed += 1;
    }
    if let Some(writer) = current.take() {
        writer.finish()?;
        segments_written += 1;
    }
    // All staged segments verified; promote them to their final names. The
    // guard stays armed until immediately before metadata publication.
    staging.promote()?;
    staging.disarm();

    let new_metadata = CardMetadata {
        format: FORMAT.to_string(),
        kind: CARD_METADATA_KIND.to_string(),
        repo_id: card.metadata.repo_id.clone(),
        generation: 0,
        branches: new_branches,
        tags: new_tags,
        deleted_branches: new_deleted_branches,
        deleted_tags: new_deleted_tags,
        pull_requests: new_prs,
        next_pull_request_id: next_pr_id,
        objects,
        next_segment,
        created_at: now_unix(),
    };
    let generation = card.commit_metadata(new_metadata)?;

    // The push is committed on the card. Every pending deletion intent was
    // either propagated or unnecessary (the card did not have the ref), so
    // clear them all. Remember the new card generation for rollback detection.
    repo.state.deleted_branches.clear();
    repo.state.deleted_tags.clear();
    repo.state
        .remote_generations
        .insert(generation_key, generation);
    repo.save_state()?;

    Ok(PushReport {
        generation,
        objects_pushed,
        segments_written,
        branches_updated,
        branches_deleted,
        tags_deleted,
        pull_requests_updated,
    })
}

// ----------------------------------------------------------------------
// Compaction
// ----------------------------------------------------------------------

#[derive(Debug)]
pub struct CompactReport {
    pub generation: u64,
    pub objects_before: usize,
    pub objects_kept: usize,
    pub objects_removed: usize,
    pub segments_before: usize,
    pub segments_written: usize,
    pub segments_removed: usize,
    pub metadata_files_removed: usize,
    pub stale_partials_removed: usize,
    pub previous_generation_kept: Option<u64>,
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

fn cleanup_compacted_card(
    repo_dir: &Path,
    kept_metadata_generations: &BTreeSet<u64>,
    kept_segments: &BTreeSet<u64>,
) -> Result<(usize, usize, usize)> {
    let mut metadata_removed = 0usize;
    for dir in [METADATA_LOG_DIR, METADATA_MIRROR_DIR] {
        let dir_path = repo_dir.join(dir);
        if !dir_path.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir_path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(stem) = name.strip_suffix(".FRAGE") else {
                continue;
            };
            let Ok(meta_generation) = stem.parse::<u64>() else {
                continue;
            };
            if kept_metadata_generations.contains(&meta_generation) {
                continue;
            }
            remove_file_counted(&entry.path(), &mut metadata_removed)?;
        }
    }

    let mut segments_removed = 0usize;
    let mut partials_removed = 0usize;
    let segments_dir = repo_dir.join(CONTENT_SEGMENTS_DIR);
    if segments_dir.is_dir() {
        for entry in fs::read_dir(&segments_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".FRAGE.part") {
                remove_file_counted(&entry.path(), &mut partials_removed)?;
                continue;
            }
            let Some(stem) = name.strip_suffix(".FRAGE") else {
                continue;
            };
            let Ok(id) = stem.parse::<u64>() else {
                continue;
            };
            if kept_segments.contains(&id) {
                continue;
            }
            remove_file_counted(&entry.path(), &mut segments_removed)?;
        }
    }
    Ok((metadata_removed, segments_removed, partials_removed))
}

/// Compact a card repository: verify the whole card strictly, rewrite every
/// object reachable from branches, tags and merged pull requests into fresh
/// segments, publish a new metadata generation, then delete old metadata
/// generations and unreferenced segments. Fails before modifying the card if
/// verification fails.
pub fn compact_card(
    card_path: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
) -> Result<CompactReport> {
    compact_card_with_options(card_path, passphrase, totp_code, unix_seconds, false)
}

/// Like [`compact_card`], optionally keeping the immediately previous metadata
/// generation and the segments it references so `recover` can still roll back
/// one generation. Keeping the previous generation postpones reclaiming space
/// used by unreachable objects from that generation.
pub fn compact_card_with_options(
    card_path: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
    keep_previous: bool,
) -> Result<CompactReport> {
    check_card(card_path, passphrase, totp_code, unix_seconds)
        .context("card failed strict verification before compaction")?;
    let mut card = CardRemote::open(card_path, passphrase, totp_code, unix_seconds)?;
    let previous_generation = card.metadata.generation;
    let previous_segments: BTreeSet<u64> = card
        .metadata
        .objects
        .values()
        .map(|loc| loc.segment)
        .collect();
    let objects_before = card.metadata.objects.len();
    let segments_before = count_segment_files(&card.repo_dir)?;

    let live = collect_live_objects(card_live_roots(&card.metadata), |id| {
        if !card.metadata.objects.contains_key(id) {
            bail!("card references missing object {id}");
        }
        let (kind, actual, data) = card.read_object(id)?;
        if actual != id {
            bail!("card object id mismatch for {id}");
        }
        Ok((kind, data))
    })?;
    // Tree entries record blobs without reading them; make sure every
    // referenced blob also exists in the verified metadata object map.
    for id in &live {
        if !card.metadata.objects.contains_key(id) {
            bail!("card references missing object {id}");
        }
    }
    let objects_kept = live.len();
    let objects_removed = objects_before - objects_kept;

    let (stale_removed, stale_next) = clean_stale_partials(&card.repo_dir)?;
    let start_segment =
        next_free_segment_id(&card.repo_dir, card.metadata.next_segment)?.max(stale_next);
    let mut next_segment = start_segment;
    // Same drop-order requirement as push: staging is declared before current
    // so an open writer is closed before staged files are removed on error.
    let mut staging = PushStaging::new();
    let mut current: Option<SegmentWriter> = None;
    let mut segments_written = 0usize;
    let mut new_objects: BTreeMap<String, RemoteObjectLoc> = BTreeMap::new();
    let mut live_segments: BTreeSet<u64> = BTreeSet::new();

    for id in &live {
        let (kind, actual, data) = card.read_object(id)?;
        if &actual != id {
            bail!("card object id mismatch for {id}");
        }
        let need_new = match &current {
            None => true,
            Some(writer) => {
                writer.bytes_written() > 0
                    && writer.bytes_written() + 1 + SEGMENT_RECORD_PREFIX as u64 + data.len() as u64
                        > MAX_SEGMENT_BYTES
            }
        };
        if need_new {
            if let Some(writer) = current.take() {
                writer.finish()?;
                segments_written += 1;
            }
            let segment_id = next_segment;
            next_segment += 1;
            let writer = SegmentWriter::create(
                &card.repo_dir,
                &card.data_key,
                &card.metadata.repo_id,
                segment_id,
            )?;
            staging.track(&writer.part_path, &writer.final_path);
            live_segments.insert(segment_id);
            current = Some(writer);
        }
        let writer = current.as_mut().expect("writer exists");
        let loc = writer.append(kind, id, &data)?;
        new_objects.insert(id.clone(), loc);
    }
    if let Some(writer) = current.take() {
        writer.finish()?;
        segments_written += 1;
    }
    staging.promote()?;
    staging.disarm();

    let new_metadata = CardMetadata {
        format: FORMAT.to_string(),
        kind: CARD_METADATA_KIND.to_string(),
        repo_id: card.metadata.repo_id.clone(),
        generation: 0,
        branches: card.metadata.branches.clone(),
        tags: card.metadata.tags.clone(),
        deleted_branches: card.metadata.deleted_branches.clone(),
        deleted_tags: card.metadata.deleted_tags.clone(),
        pull_requests: card.metadata.pull_requests.clone(),
        next_pull_request_id: card.metadata.next_pull_request_id,
        objects: new_objects,
        next_segment,
        created_at: now_unix(),
    };
    let generation = card.commit_metadata(new_metadata)?;

    let mut kept_metadata_generations = BTreeSet::from([generation]);
    let mut kept_segments = live_segments.clone();
    let previous_generation_kept = if keep_previous && previous_generation != generation {
        kept_metadata_generations.insert(previous_generation);
        kept_segments.extend(previous_segments);
        Some(previous_generation)
    } else {
        None
    };

    let (metadata_files_removed, segments_removed, trailing_partials_removed) =
        cleanup_compacted_card(&card.repo_dir, &kept_metadata_generations, &kept_segments)?;

    Ok(CompactReport {
        generation,
        objects_before,
        objects_kept,
        objects_removed,
        segments_before,
        segments_written,
        segments_removed,
        metadata_files_removed,
        stale_partials_removed: stale_removed + trailing_partials_removed,
        previous_generation_kept,
    })
}

// ----------------------------------------------------------------------
// Check and recovery
// ----------------------------------------------------------------------

pub struct CardCheckReport {
    pub repository_id: String,
    pub generation: u64,
    pub objects_checked: usize,
    pub metadata_copies_checked: usize,
    pub superblock_copies_checked: usize,
    pub key_envelope_copies_checked: usize,
}

pub fn check_card(
    card_path: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
) -> Result<CardCheckReport> {
    let store = CardStore::open(card_path)?;

    // Both key envelope copies must independently parse and match.
    let mut envelopes = Vec::new();
    for name in [KEY_FILE_A, KEY_FILE_B] {
        let path = store.repo_dir.join(name);
        let bytes = read_file(&path).with_context(|| format!("reading {name}"))?;
        let envelope =
            KeyEnvelope::from_bytes(&bytes).with_context(|| format!("checking {name}"))?;
        envelopes.push(envelope);
    }
    if envelopes[0] != envelopes[1] {
        bail!("key envelope copies differ");
    }

    let unlocked = store.unlock(passphrase, totp_code, unix_seconds)?;
    let key = metadata_key(&unlocked.data_key);
    let repo_id = store.envelope.repo_id.clone();

    // Both superblocks should be valid.
    let mut checked_superblocks = 0usize;
    for slot in [Slot::A, Slot::B] {
        superblock::read_slot(&store.repo_dir, slot, &unlocked.data_key, &repo_id)
            .with_context(|| format!("checking superblock slot {}", slot.file_name()))?;
        checked_superblocks += 1;
    }
    let (best_sb, _) = superblock::load_best(&store.repo_dir, &unlocked.data_key, &repo_id)?;

    let (metadata, metadata_copies_checked) = if best_sb.metadata_length == 0 {
        (CardMetadata::empty(&repo_id, best_sb.generation), 0usize)
    } else {
        let log = read_metadata_copy(
            &store.repo_dir,
            &best_sb.metadata_log,
            &key,
            &repo_id,
            best_sb.generation,
        )?;
        let mirror = read_metadata_copy(
            &store.repo_dir,
            &best_sb.metadata_mirror,
            &key,
            &repo_id,
            best_sb.generation,
        )?;
        if log != mirror {
            bail!("metadata log and mirror differ");
        }
        (log, 2usize)
    };
    metadata.validate(&repo_id)?;

    let mut objects_checked = 0usize;
    for (id, loc) in &metadata.objects {
        let (kind, actual_id, data) =
            read_object_record(&store.repo_dir, &unlocked.data_key, &repo_id, loc, Some(id))?;
        if &actual_id != id {
            bail!("object id mismatch for {id}");
        }
        let computed = compute_object_id(&id_key(&unlocked.data_key), kind, &data);
        if computed != *id {
            bail!("object hash mismatch for {id}");
        }
        objects_checked += 1;
    }

    Ok(CardCheckReport {
        repository_id: repo_id,
        generation: best_sb.generation,
        objects_checked,
        metadata_copies_checked,
        superblock_copies_checked: checked_superblocks,
        key_envelope_copies_checked: 2,
    })
}

pub struct RecoverReport {
    pub generation: u64,
    pub metadata_repaired: bool,
    pub superblocks_repaired: bool,
    pub key_envelopes_repaired: bool,
}

/// Recover a card to the newest valid metadata generation by scanning both
/// metadata directories, verifying all referenced objects, replicating the
/// chosen metadata to both copies, and rewriting both superblocks.
pub fn recover_card(
    card_path: &Path,
    passphrase: &str,
    totp_code: &str,
    unix_seconds: u64,
) -> Result<RecoverReport> {
    let store = CardStore::open(card_path)?;
    let data_key = store.envelope.unlock(passphrase, totp_code, unix_seconds)?;
    let key = metadata_key(&data_key);
    let repo_id = store.envelope.repo_id.clone();
    let previous_generation = superblock::load_best(&store.repo_dir, &data_key, &repo_id)
        .ok()
        .map(|(payload, _)| payload.generation);

    // Repair a missing or corrupt key-envelope copy from the valid copy that
    // CardStore::open already selected.
    let envelope_bytes = store.envelope.to_bytes()?;
    let key_envelopes_repaired = [KEY_FILE_A, KEY_FILE_B].iter().any(|name| {
        read_file(&store.repo_dir.join(name))
            .map(|bytes| bytes != envelope_bytes)
            .unwrap_or(true)
    });
    if key_envelopes_repaired {
        store.envelope.write_copies(&store.repo_dir)?;
        for name in [KEY_FILE_A, KEY_FILE_B] {
            let bytes = read_file(&store.repo_dir.join(name))?;
            let parsed = KeyEnvelope::from_bytes(&bytes)
                .with_context(|| format!("verifying repaired key envelope {name}"))?;
            if parsed != store.envelope {
                bail!("repaired key envelope {name} did not read back correctly");
            }
        }
    }

    #[derive(Clone)]
    struct Candidate {
        meta: CardMetadata,
        log_bytes: Option<Vec<u8>>,
        mirror_bytes: Option<Vec<u8>>,
    }
    let mut candidates: BTreeMap<u64, Candidate> = BTreeMap::new();

    for (dir, is_log) in [(METADATA_LOG_DIR, true), (METADATA_MIRROR_DIR, false)] {
        let dir_path = store.repo_dir.join(dir);
        if !dir_path.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir_path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(stem) = name.strip_suffix(".FRAGE") else {
                continue;
            };
            let Ok(generation) = stem.parse::<u64>() else {
                continue;
            };
            if generation == 0 {
                continue;
            }
            let Ok(bytes) = read_file(&entry.path()) else {
                continue;
            };
            let Ok(meta) = decode_metadata_file(&bytes, &key, &repo_id, Some(generation)) else {
                continue;
            };
            let entry = candidates.entry(generation).or_insert_with(|| Candidate {
                meta: meta.clone(),
                log_bytes: None,
                mirror_bytes: None,
            });
            if entry.meta != meta {
                // Two valid copies for the same generation disagree; skip
                // this generation entirely rather than guess.
                entry.meta = CardMetadata::empty(&repo_id, 0);
                continue;
            }
            if is_log {
                entry.log_bytes = Some(bytes);
            } else {
                entry.mirror_bytes = Some(bytes);
            }
        }
    }

    let mut chosen: Option<(u64, Candidate)> = None;
    for (generation, candidate) in candidates.into_iter().rev() {
        if candidate.meta.generation != generation || generation == 0 {
            continue;
        }
        // Verify every object referenced by this metadata generation.
        let mut ok = true;
        for (id, loc) in &candidate.meta.objects {
            if read_object_record(&store.repo_dir, &data_key, &repo_id, loc, Some(id)).is_err() {
                ok = false;
                break;
            }
        }
        if ok {
            chosen = Some((generation, candidate));
            break;
        }
    }
    let (generation, candidate) =
        chosen.ok_or_else(|| anyhow!("no recoverable metadata generation found"))?;

    let (log_rel, mirror_rel) = metadata_rel_path(generation);
    let bytes = candidate
        .log_bytes
        .clone()
        .or_else(|| candidate.mirror_bytes.clone())
        .ok_or_else(|| anyhow!("selected metadata generation has no bytes"))?;
    let log_path = store.repo_dir.join(&log_rel);
    let mirror_path = store.repo_dir.join(&mirror_rel);
    let log_needs_write = match read_file(&log_path) {
        Ok(existing) => existing != bytes,
        Err(_) => true,
    };
    let mirror_needs_write = match read_file(&mirror_path) {
        Ok(existing) => existing != bytes,
        Err(_) => true,
    };
    if log_needs_write {
        write_file_durable(&log_path, &bytes)?;
    }
    if mirror_needs_write {
        write_file_durable(&mirror_path, &bytes)?;
    }
    // Verify both copies read back identically.
    let check_log = read_metadata_copy(&store.repo_dir, &log_rel, &key, &repo_id, generation)?;
    let check_mirror =
        read_metadata_copy(&store.repo_dir, &mirror_rel, &key, &repo_id, generation)?;
    if check_log != candidate.meta || check_mirror != candidate.meta {
        bail!("recovered metadata read-back verification failed");
    }

    let new_superblock = SuperblockPayload {
        format: FORMAT.to_string(),
        kind: superblock::SUPERBLOCK_KIND.to_string(),
        repo_id: repo_id.clone(),
        generation,
        metadata_log: log_rel,
        metadata_mirror: mirror_rel,
        metadata_length: bytes.len() as u64,
        created_at: candidate.meta.created_at,
    };
    superblock::write_slot(&store.repo_dir, Slot::A, &data_key, &new_superblock)?;
    superblock::write_slot(&store.repo_dir, Slot::B, &data_key, &new_superblock)?;
    let (best, _) = superblock::load_best(&store.repo_dir, &data_key, &repo_id)?;
    if best.generation != generation {
        bail!("superblock repair verification failed");
    }

    Ok(RecoverReport {
        generation,
        metadata_repaired: previous_generation != Some(generation)
            || log_needs_write
            || mirror_needs_write,
        superblocks_repaired: true,
        key_envelopes_repaired,
    })
}

/// A helper for callers that want to know which card repo path a remote alias
/// resolves to. Kept public for the CLI.
pub fn canonical_card_path(card_path: &Path) -> Result<PathBuf> {
    let store = CardStore::open(card_path)?;
    Ok(fs::canonicalize(&store.repo_dir).unwrap_or(store.repo_dir))
}
