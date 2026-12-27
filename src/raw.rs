//! Raw-image card backend.
//!
//! A raw-mode card is a single container file holding the same encrypted
//! repository files as file mode. Commands extract the container into a
//! private temporary working directory, operate on it with the normal card
//! logic, and atomically replace the image on a successful mutation. A failed
//! operation never publishes its temporary changes.
//!
//! Mutations hold a sidecar lock, write a durable export journal and keep the
//! previous image as `*.bak` until the replacement has been read back and
//! verified. An interrupted export is deterministically rolled back or
//! completed when the image is next opened.
//!
//! This backend deliberately refuses directories and device-looking paths so
//! it cannot be pointed at a mounted filesystem or a physical block device.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::lock::{self, LockFile};
use crate::util::{now_unix, random_hex, write_file_durable};

const IMAGE_MAGIC: &[u8] = b"FRAGEIMG1";
const IMAGE_END: &[u8] = b"FRAGEEND";
const ENTRY_FILE: u8 = 0;
const ENTRY_DIR: u8 = 1;
const MAX_PATH_BYTES: usize = 4096;
const EXPORT_JOURNAL_MAGIC: &str = "FRAGEJRN1";

/// A temporary extracted working tree bound to one raw image file.
#[derive(Debug)]
pub struct RawImage {
    image_path: PathBuf,
    work_dir: PathBuf,
    /// True until this handle successfully creates a brand-new image. While
    /// true, export must never back up or replace an image that appears at
    /// the target path after staging began.
    is_new: AtomicBool,
    _lock: LockFile,
}

#[derive(Debug, Serialize, Deserialize)]
struct ExportJournal {
    magic: String,
    temp_name: String,
    backup_name: String,
    new_hash: String,
    had_existing: bool,
    created_at: u64,
}

impl RawImage {
    /// The image file represented by this working tree.
    pub fn image_path(&self) -> &Path {
        &self.image_path
    }

    /// Extract an existing raw image into a fresh temporary working tree.
    pub fn open_existing(image_path: &Path) -> Result<Arc<Self>> {
        validate_image_target(image_path, false)?;
        let lock = LockFile::acquire(&lock::file_lock_path(image_path))?;
        recover_pending_export(image_path)?;
        if !image_path.is_file() {
            bail!(
                "{} is not a raw Frage image file (raw mode accepts a regular image file, not a mounted directory or device)",
                image_path.display()
            );
        }
        let raw = Arc::new(Self {
            image_path: image_path.to_path_buf(),
            work_dir: create_work_dir()?,
            is_new: AtomicBool::new(false),
            _lock: lock,
        });
        raw.extract()?;
        Ok(raw)
    }

    /// Validate a new raw image target without creating files or prompting
    /// for credentials.
    pub fn preflight_create_target(image_path: &Path) -> Result<()> {
        validate_image_target(image_path, true)
    }

    /// Create an empty temporary working tree for a new raw image. The caller
    /// must call `export` after initializing the repository files.
    pub fn create_staging(image_path: &Path) -> Result<Arc<Self>> {
        validate_image_target(image_path, true)?;
        let parent = image_path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
        let lock = LockFile::acquire(&lock::file_lock_path(image_path))?;
        recover_pending_export(image_path)?;
        if image_path.exists() {
            bail!(
                "{} already exists; refusing to initialize over it",
                image_path.display()
            );
        }
        Ok(Arc::new(Self {
            image_path: image_path.to_path_buf(),
            work_dir: create_work_dir()?,
            is_new: AtomicBool::new(true),
            _lock: lock,
        }))
    }

    /// The extracted working directory. Valid only while this handle lives.
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    /// Atomically replace the image file with the current working tree.
    pub fn export(&self) -> Result<()> {
        // Clean any leftovers from an earlier interrupted attempt before this
        // export starts. The sidecar lock is already held.
        recover_pending_export(&self.image_path)?;
        let first_publication = self.is_new.load(Ordering::SeqCst);
        if first_publication && self.image_path.exists() {
            bail!(
                "{} already exists; refusing to initialize over it",
                self.image_path.display()
            );
        }
        if !first_publication && !self.image_path.is_file() {
            bail!(
                "raw image {} no longer exists or is not a regular file; refusing to recreate it",
                self.image_path.display()
            );
        }
        let parent = self.image_path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }
        let file_name = self
            .image_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow!("raw image path has no valid file name"))?;
        let temp_name = format!(".{file_name}.tmp-{}", random_hex(8));
        let temp_path = parent.join(&temp_name);
        let backup_name = format!("{file_name}.bak");
        let backup_path = parent.join(&backup_name);
        let journal_path = parent.join(format!("{file_name}.journal"));
        if first_publication && backup_path.exists() {
            bail!(
                "unexpected raw backup {} next to new target {}; refusing to touch it",
                backup_path.display(),
                self.image_path.display()
            );
        }

        let result = (|| -> Result<()> {
            {
                let mut out = BufWriter::new(
                    OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&temp_path)
                        .with_context(|| {
                            format!("creating temporary image {}", temp_path.display())
                        })?,
                );
                write_archive(&self.work_dir, &mut out)?;
                out.flush().context("flushing temporary raw image")?;
                out.get_ref()
                    .sync_all()
                    .context("syncing temporary raw image")?;
            }
            verify_archive_file(&temp_path)
                .context("read-back verification of temporary raw image failed")?;
            let new_hash = file_hash_hex(&temp_path)?;

            let had_existing = !first_publication;
            if first_publication {
                if self.image_path.exists() {
                    bail!(
                        "{} already exists; refusing to initialize over it",
                        self.image_path.display()
                    );
                }
                if backup_path.exists() {
                    bail!(
                        "unexpected raw backup {} next to new target {}; refusing to touch it",
                        backup_path.display(),
                        self.image_path.display()
                    );
                }
            } else if !self.image_path.is_file() {
                bail!(
                    "raw image {} no longer exists or is not a regular file; refusing to recreate it",
                    self.image_path.display()
                );
            }
            if backup_path.exists() && had_existing {
                let _ = fs::remove_file(&backup_path);
            }
            let journal = ExportJournal {
                magic: EXPORT_JOURNAL_MAGIC.to_string(),
                temp_name: temp_name.clone(),
                backup_name: backup_name.clone(),
                new_hash: new_hash.clone(),
                had_existing,
                created_at: now_unix(),
            };
            write_file_durable(
                &journal_path,
                &serde_json::to_vec_pretty(&journal).context("encoding raw export journal")?,
            )?;

            // Re-check immediately before promotion. A new-image export must
            // never move or replace a target that appeared meanwhile.
            if first_publication {
                if self.image_path.exists() || backup_path.exists() {
                    let _ = fs::remove_file(&journal_path);
                    bail!(
                        "raw image target {} appeared while exporting; refusing to replace it",
                        self.image_path.display()
                    );
                }
            } else if !self.image_path.is_file() {
                let _ = fs::remove_file(&journal_path);
                bail!(
                    "raw image {} disappeared while exporting; refusing to recreate it",
                    self.image_path.display()
                );
            }

            if had_existing {
                fs::rename(&self.image_path, &backup_path).with_context(|| {
                    format!(
                        "moving previous raw image {} to backup {}",
                        self.image_path.display(),
                        backup_path.display()
                    )
                })?;
            }
            if let Err(err) = fs::rename(&temp_path, &self.image_path) {
                if had_existing && backup_path.is_file() {
                    let _ = fs::rename(&backup_path, &self.image_path);
                }
                let _ = fs::remove_file(&journal_path);
                let _ = fs::remove_file(&temp_path);
                return Err(err).with_context(|| {
                    format!(
                        "replacing raw image {} with verified temporary image",
                        self.image_path.display()
                    )
                });
            }

            let promoted_ok = file_hash_hex(&self.image_path).ok().as_deref()
                == Some(new_hash.as_str())
                && verify_archive_file(&self.image_path).is_ok();
            if !promoted_ok {
                let _ = fs::remove_file(&self.image_path);
                if had_existing && backup_path.is_file() {
                    let _ = fs::rename(&backup_path, &self.image_path);
                }
                let _ = fs::remove_file(&journal_path);
                bail!("promoted raw image failed read-back verification; previous image restored");
            }

            if backup_path.exists() {
                let _ = fs::remove_file(&backup_path);
            }
            let _ = fs::remove_file(&journal_path);
            if first_publication {
                self.is_new.store(false, Ordering::SeqCst);
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result
    }

    fn extract(&self) -> Result<()> {
        let file = File::open(&self.image_path)
            .with_context(|| format!("opening raw image {}", self.image_path.display()))?;
        let mut reader = BufReader::new(file);
        let mut magic = [0u8; IMAGE_MAGIC.len()];
        reader
            .read_exact(&mut magic)
            .context("raw image is truncated (missing header)")?;
        if magic != IMAGE_MAGIC {
            bail!(
                "{} is not a Frage raw image (bad magic header)",
                self.image_path.display()
            );
        }
        let mut count_buf = [0u8; 4];
        reader
            .read_exact(&mut count_buf)
            .context("raw image is truncated (missing entry count)")?;
        let count = u32::from_be_bytes(count_buf) as usize;
        if count > 1_000_000 {
            bail!("raw image has an unreasonable entry count ({count})");
        }
        let mut seen = BTreeSet::new();
        for entry_index in 0..count {
            let mut kind_buf = [0u8; 1];
            reader
                .read_exact(&mut kind_buf)
                .with_context(|| format!("raw image is truncated at entry {entry_index}"))?;
            let mut len_buf = [0u8; 4];
            reader
                .read_exact(&mut len_buf)
                .with_context(|| format!("raw image is truncated at entry {entry_index}"))?;
            let path_len = u32::from_be_bytes(len_buf) as usize;
            if path_len == 0 || path_len > MAX_PATH_BYTES {
                bail!("raw image entry {entry_index} has an invalid path length");
            }
            let mut path_bytes = vec![0u8; path_len];
            reader
                .read_exact(&mut path_bytes)
                .with_context(|| format!("raw image is truncated at entry {entry_index}"))?;
            let rel = String::from_utf8(path_bytes)
                .with_context(|| format!("raw image entry {entry_index} path is not UTF-8"))?;
            if !seen.insert(rel.clone()) {
                bail!("raw image contains duplicate entry '{rel}'");
            }
            let dest = safe_join(&self.work_dir, &rel)?;
            match kind_buf[0] {
                ENTRY_DIR => {
                    fs::create_dir_all(&dest)
                        .with_context(|| format!("extracting directory '{rel}'"))?;
                }
                ENTRY_FILE => {
                    let mut data_len_buf = [0u8; 8];
                    reader
                        .read_exact(&mut data_len_buf)
                        .with_context(|| format!("raw image is truncated at entry '{rel}'"))?;
                    let data_len = u64::from_be_bytes(data_len_buf);
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)
                            .with_context(|| format!("creating parent of '{rel}'"))?;
                    }
                    let mut out = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&dest)
                        .with_context(|| format!("extracting file '{rel}'"))?;
                    let copied = io::copy(
                        &mut reader.by_ref().take(data_len),
                        &mut BufWriter::new(&mut out),
                    )
                    .with_context(|| format!("extracting contents of '{rel}'"))?;
                    if copied != data_len {
                        bail!("raw image is truncated inside '{rel}'");
                    }
                    out.flush()
                        .with_context(|| format!("flushing extracted '{rel}'"))?;
                }
                other => bail!("raw image entry '{rel}' has unknown kind {other}"),
            }
        }
        let mut end = [0u8; IMAGE_END.len()];
        reader
            .read_exact(&mut end)
            .context("raw image is truncated (missing end marker)")?;
        if end != IMAGE_END {
            bail!("raw image end marker is invalid");
        }
        let mut extra = [0u8; 1];
        if reader
            .read(&mut extra)
            .context("checking raw image trailer")?
            != 0
        {
            bail!("raw image has unexpected trailing bytes");
        }
        Ok(())
    }
}

impl Drop for RawImage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

fn create_work_dir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let candidate = base.join(format!("frage-raw-{}", random_hex(12)));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("creating raw work dir {}", candidate.display()))
            }
        }
    }
    bail!("could not allocate a temporary raw working directory");
}

/// Validate that a raw image target is a safe regular-file path. Device
/// namespaces and directories are rejected before any I/O happens.
fn validate_image_target(image_path: &Path, for_initialize: bool) -> Result<()> {
    if image_path.as_os_str().is_empty() {
        bail!("raw image path is empty");
    }
    let text = image_path.to_string_lossy();
    if text.starts_with(r"\\.\") || text.starts_with(r"\\?\GLOBALROOT") {
        bail!(
            "refusing raw target {}: device paths and physical devices are not supported; pass a regular image file path",
            image_path.display()
        );
    }
    #[cfg(unix)]
    {
        if text.starts_with("/dev/") {
            bail!(
                "refusing raw target {}: device paths are not supported; pass a regular image file path",
                image_path.display()
            );
        }
    }
    if image_path.is_dir() {
        bail!(
            "refusing raw target {}: it is a directory (mounted filesystems use --mode file)",
            image_path.display()
        );
    }
    if for_initialize && image_path.exists() {
        bail!(
            "{} already exists; refusing to initialize over it",
            image_path.display()
        );
    }
    if !for_initialize {
        if let Ok(meta) = fs::metadata(image_path) {
            if !meta.is_file() {
                bail!(
                    "refusing raw target {}: not a regular image file",
                    image_path.display()
                );
            }
        }
    }
    Ok(())
}

fn safe_join(root: &Path, rel: &str) -> Result<PathBuf> {
    validate_entry_rel(rel)?;
    let mut out = root.to_path_buf();
    for part in rel.split('/') {
        out.push(part);
    }
    Ok(out)
}

fn validate_entry_rel(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\\')
        || rel.contains(':')
    {
        bail!("raw image entry path '{rel}' is not a safe relative path");
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            bail!("raw image entry path '{rel}' is not a safe relative path");
        }
        if Path::new(part).components().count() != 1
            || !matches!(
                Path::new(part).components().next(),
                Some(Component::Normal(_))
            )
        {
            bail!("raw image entry path '{rel}' is not a safe relative path");
        }
    }
    Ok(())
}

fn write_archive(work_dir: &Path, out: &mut impl Write) -> Result<()> {
    let mut entries: Vec<(String, bool)> = Vec::new();
    collect_entries(work_dir, work_dir, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    out.write_all(IMAGE_MAGIC)?;
    let count =
        u32::try_from(entries.len()).map_err(|_| anyhow!("raw image has too many entries"))?;
    out.write_all(&count.to_be_bytes())?;
    for (rel, is_dir) in entries {
        let full = safe_join(work_dir, &rel)?;
        let rel_bytes = rel.as_bytes();
        if rel_bytes.len() > MAX_PATH_BYTES {
            bail!("raw image path is too long: {rel}");
        }
        out.write_all(&[if is_dir { ENTRY_DIR } else { ENTRY_FILE }])?;
        out.write_all(&(rel_bytes.len() as u32).to_be_bytes())?;
        out.write_all(rel_bytes)?;
        if !is_dir {
            let meta = fs::metadata(&full)
                .with_context(|| format!("reading metadata of {}", full.display()))?;
            out.write_all(&meta.len().to_be_bytes())?;
            let mut file =
                File::open(&full).with_context(|| format!("reading {}", full.display()))?;
            let copied = io::copy(&mut file, out)
                .with_context(|| format!("writing raw image entry {rel}"))?;
            if copied != meta.len() {
                bail!("raw image entry {rel} changed size while exporting");
            }
        }
    }
    out.write_all(IMAGE_END)?;
    Ok(())
}

/// Structural read-back validation of an image file without extracting it.
fn verify_archive_file(path: &Path) -> Result<()> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut magic = [0u8; IMAGE_MAGIC.len()];
    reader
        .read_exact(&mut magic)
        .context("missing image header")?;
    if magic != IMAGE_MAGIC {
        bail!("bad image magic header");
    }
    let mut count_buf = [0u8; 4];
    reader
        .read_exact(&mut count_buf)
        .context("missing entry count")?;
    let count = u32::from_be_bytes(count_buf) as usize;
    if count > 1_000_000 {
        bail!("unreasonable entry count ({count})");
    }
    let mut seen = BTreeSet::new();
    for entry_index in 0..count {
        let mut kind = [0u8; 1];
        reader
            .read_exact(&mut kind)
            .with_context(|| format!("truncated at entry {entry_index}"))?;
        let mut len_buf = [0u8; 4];
        reader
            .read_exact(&mut len_buf)
            .with_context(|| format!("truncated at entry {entry_index}"))?;
        let path_len = u32::from_be_bytes(len_buf) as usize;
        if path_len == 0 || path_len > MAX_PATH_BYTES {
            bail!("entry {entry_index} has invalid path length");
        }
        let mut path_bytes = vec![0u8; path_len];
        reader
            .read_exact(&mut path_bytes)
            .with_context(|| format!("truncated at entry {entry_index}"))?;
        let rel = String::from_utf8(path_bytes)
            .with_context(|| format!("entry {entry_index} path is not UTF-8"))?;
        validate_entry_rel(&rel)?;
        if !seen.insert(rel.clone()) {
            bail!("duplicate entry '{rel}'");
        }
        match kind[0] {
            ENTRY_DIR => {}
            ENTRY_FILE => {
                let mut data_len_buf = [0u8; 8];
                reader
                    .read_exact(&mut data_len_buf)
                    .with_context(|| format!("truncated at entry '{rel}'"))?;
                let data_len = u64::from_be_bytes(data_len_buf);
                let copied = io::copy(&mut reader.by_ref().take(data_len), &mut io::sink())
                    .with_context(|| format!("reading contents of '{rel}'"))?;
                if copied != data_len {
                    bail!("truncated inside '{rel}'");
                }
            }
            other => bail!("entry '{rel}' has unknown kind {other}"),
        }
    }
    let mut end = [0u8; IMAGE_END.len()];
    reader.read_exact(&mut end).context("missing end marker")?;
    if end != IMAGE_END {
        bail!("invalid end marker");
    }
    let mut extra = [0u8; 1];
    if reader.read(&mut extra).context("checking trailer")? != 0 {
        bail!("unexpected trailing bytes");
    }
    Ok(())
}

fn file_hash_hex(path: &Path) -> Result<String> {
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

fn sibling_suffix_path(image_path: &Path, suffix: &str) -> Result<PathBuf> {
    let parent = image_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = image_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("raw image path has no valid file name"))?;
    Ok(parent.join(format!("{file_name}{suffix}")))
}

fn clean_stale_temps(image_path: &Path) -> Result<()> {
    let parent = image_path.parent().unwrap_or_else(|| Path::new("."));
    let Some(file_name) = image_path.file_name().and_then(|name| name.to_str()) else {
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

/// Resolve an interrupted raw export: complete a verified promotion, restore
/// the previous image from its backup, or clean stale temporaries. Returns an
/// error instead of guessing when an interrupted journal cannot be reconciled.
fn recover_pending_export(image_path: &Path) -> Result<()> {
    let parent = image_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = image_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("raw image path has no valid file name"))?;
    let journal_path = sibling_suffix_path(image_path, ".journal")?;
    let backup_path = sibling_suffix_path(image_path, ".bak")?;
    if parent.exists() && journal_path.exists() {
        let journal: ExportJournal =
            serde_json::from_slice(&fs::read(&journal_path).with_context(|| {
                format!("reading raw export journal {}", journal_path.display())
            })?)
            .with_context(|| format!("decoding raw export journal {}", journal_path.display()))?;
        if journal.magic != EXPORT_JOURNAL_MAGIC {
            bail!(
                "raw export journal {} has an invalid header; inspect and remove it before retrying",
                journal_path.display()
            );
        }
        let expected_backup = format!("{file_name}.bak");
        let expected_temp_prefix = format!(".{file_name}.tmp-");
        if journal.backup_name != expected_backup
            || !journal.temp_name.starts_with(&expected_temp_prefix)
            || journal.temp_name.contains(['/', '\\'])
        {
            bail!(
                "raw export journal {} contains unsafe artifact names; inspect it manually",
                journal_path.display()
            );
        }
        let temp_path = parent.join(&journal.temp_name);
        let temp_valid = temp_path.is_file()
            && file_hash_hex(&temp_path).ok().as_deref() == Some(journal.new_hash.as_str())
            && verify_archive_file(&temp_path).is_ok();
        let image_present = image_path.exists();
        let image_valid_archive = image_path.is_file() && verify_archive_file(image_path).is_ok();
        let image_is_promoted = image_path.is_file()
            && file_hash_hex(image_path).ok().as_deref() == Some(journal.new_hash.as_str())
            && verify_archive_file(image_path).is_ok();

        if !journal.had_existing {
            // A new-image export did not have an old image to back up. An
            // unexpected backup may belong to something else: refuse rather
            // than deleting or restoring it.
            if backup_path.exists() {
                bail!(
                    "interrupted new raw export for {} has an unexpected backup {}; inspect and reconcile it manually (journal {})",
                    image_path.display(),
                    backup_path.display(),
                    journal_path.display()
                );
            }
            if image_is_promoted {
                let _ = fs::remove_file(&temp_path);
                let _ = fs::remove_file(&journal_path);
                return Ok(());
            }
            if image_present {
                bail!(
                    "interrupted new raw export for {} found an unexpected existing target; refusing to overwrite it (journal {})",
                    image_path.display(),
                    journal_path.display()
                );
            }
            if temp_valid {
                fs::rename(&temp_path, image_path).with_context(|| {
                    format!(
                        "completing interrupted raw image publication {}",
                        image_path.display()
                    )
                })?;
                let _ = fs::remove_file(&journal_path);
                return Ok(());
            }
            bail!(
                "interrupted raw export for {} could not be recovered safely (journal {}); inspect temporary files and remove the journal after reconciliation",
                image_path.display(),
                journal_path.display()
            );
        }

        // Existing-image export: only restore a structurally verified backup,
        // and only promote a verified temporary image when the target itself
        // is absent. Never overwrite an unexpected existing target.
        let backup_valid = backup_path.is_file() && verify_archive_file(&backup_path).is_ok();
        if image_is_promoted {
            let _ = fs::remove_file(&backup_path);
            let _ = fs::remove_file(&temp_path);
            let _ = fs::remove_file(&journal_path);
            return Ok(());
        }
        if backup_valid {
            if image_present {
                if !image_path.is_file() {
                    bail!(
                        "interrupted raw export for {} has a non-file target {}; inspect it manually (journal {})",
                        image_path.display(),
                        image_path.display(),
                        journal_path.display()
                    );
                }
                fs::remove_file(image_path).with_context(|| {
                    format!(
                        "removing failed raw image {} while restoring backup",
                        image_path.display()
                    )
                })?;
            }
            fs::rename(&backup_path, image_path).with_context(|| {
                format!(
                    "restoring previous raw image {} from backup {}",
                    image_path.display(),
                    backup_path.display()
                )
            })?;
            let _ = fs::remove_file(&temp_path);
            let _ = fs::remove_file(&journal_path);
            return Ok(());
        }
        if image_valid_archive {
            let _ = fs::remove_file(&temp_path);
            if backup_path.exists() && backup_path.is_file() {
                let _ = fs::remove_file(&backup_path);
            }
            let _ = fs::remove_file(&journal_path);
            return Ok(());
        }
        if !image_present && temp_valid {
            fs::rename(&temp_path, image_path).with_context(|| {
                format!(
                    "completing interrupted raw image publication {}",
                    image_path.display()
                )
            })?;
            if backup_path.exists() && backup_path.is_file() {
                let _ = fs::remove_file(&backup_path);
            }
            let _ = fs::remove_file(&journal_path);
            return Ok(());
        }
        bail!(
            "interrupted raw export for {} could not be recovered safely (journal {}); restore a verified backup or remove the journal after inspection",
            image_path.display(),
            journal_path.display()
        );
    }
    // No journal: salvage a usable backup if the image is missing or invalid,
    // otherwise discard stale backups and temporary files.
    let backup_valid = backup_path.is_file() && verify_archive_file(&backup_path).is_ok();
    if !image_path.exists() {
        if backup_valid {
            fs::rename(&backup_path, image_path).with_context(|| {
                format!(
                    "restoring raw image {} from leftover backup {}",
                    image_path.display(),
                    backup_path.display()
                )
            })?;
        }
    } else if image_path.is_file() && verify_archive_file(image_path).is_ok() {
        if backup_path.exists() {
            let _ = fs::remove_file(&backup_path);
        }
    } else if backup_valid {
        let _ = fs::remove_file(image_path);
        fs::rename(&backup_path, image_path).with_context(|| {
            format!(
                "restoring invalid raw image {} from backup {}",
                image_path.display(),
                backup_path.display()
            )
        })?;
    }
    clean_stale_temps(image_path)?;
    Ok(())
}

fn collect_entries(root: &Path, dir: &Path, entries: &mut Vec<(String, bool)>) -> Result<()> {
    let mut children: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading raw working directory {}", dir.display()))?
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
                    .ok_or_else(|| anyhow!("raw working path is not UTF-8")),
                _ => Err(anyhow!("raw working path contains an unsafe component")),
            })
            .collect::<Result<Vec<_>>>()?
            .join("/");
        if meta.file_type().is_symlink() {
            bail!("raw working tree contains a symlink: {}", path.display());
        } else if meta.is_dir() {
            entries.push((rel, true));
            collect_entries(root, &path, entries)?;
        } else if meta.is_file() {
            entries.push((rel, false));
        } else {
            bail!(
                "raw working tree contains an unsupported file type: {}",
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("frage-raw-{name}-{}", random_hex(6)));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn temp_path(name: &str) -> (TestDir, PathBuf) {
        let dir = TestDir::new(name);
        let image = dir.path.join("card.FRAGE.img");
        (dir, image)
    }

    fn build_image_bytes(dir: &Path, name: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let image = dir.join(name);
        let raw = RawImage::create_staging(&image).unwrap();
        for (rel, data) in files {
            let path = raw.work_dir().join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, data).unwrap();
        }
        raw.export().unwrap();
        drop(raw);
        fs::read(&image).unwrap()
    }

    #[test]
    fn raw_image_round_trips_files_and_directories() {
        let (_dir, image) = temp_path("raw-roundtrip");
        let raw = RawImage::create_staging(&image).unwrap();
        fs::create_dir_all(raw.work_dir().join("CONTENT_SEGMENTS")).unwrap();
        fs::create_dir_all(raw.work_dir().join("METADATA_LOG")).unwrap();
        fs::write(raw.work_dir().join("METADATA_LOG").join("000000.FRAGE"), []).unwrap();
        fs::write(
            raw.work_dir()
                .join("CONTENT_SEGMENTS")
                .join("00000000.FRAGE"),
            b"encrypted-bytes",
        )
        .unwrap();
        raw.export().unwrap();
        drop(raw);

        let reopened = RawImage::open_existing(&image).unwrap();
        assert_eq!(
            fs::read(
                reopened
                    .work_dir()
                    .join("CONTENT_SEGMENTS")
                    .join("00000000.FRAGE")
            )
            .unwrap(),
            b"encrypted-bytes"
        );
        assert!(reopened.work_dir().join("METADATA_LOG").is_dir());
    }

    #[test]
    fn raw_image_export_leaves_no_temp_journal_or_backup_artifacts() {
        let (dir, image) = temp_path("raw-clean");
        let raw = RawImage::create_staging(&image).unwrap();
        fs::write(raw.work_dir().join("file"), b"one").unwrap();
        raw.export().unwrap();
        fs::write(raw.work_dir().join("file"), b"two").unwrap();
        raw.export().unwrap();
        let names: Vec<String> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(names.iter().any(|name| name == "card.FRAGE.img"));
        assert!(names.iter().any(|name| name.ends_with(".FRAGE.lock")));
        assert!(!names.iter().any(|name| name.ends_with(".bak")));
        assert!(!names.iter().any(|name| name.ends_with(".journal")));
        assert!(!names.iter().any(|name| name.contains(".tmp-")));
        drop(raw);
        assert!(!lock::file_lock_path(&image).exists());
    }

    #[test]
    fn raw_image_rejects_corrupt_or_truncated_files() {
        let (_dir, image) = temp_path("raw-corrupt");
        let raw = RawImage::create_staging(&image).unwrap();
        fs::write(raw.work_dir().join("file"), b"hello").unwrap();
        raw.export().unwrap();
        drop(raw);

        let mut bytes = fs::read(&image).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&image, bytes).unwrap();
        assert!(RawImage::open_existing(&image).is_err());

        let bytes = fs::read(&image).unwrap();
        fs::write(&image, &bytes[..bytes.len() - 3]).unwrap();
        assert!(RawImage::open_existing(&image).is_err());

        fs::write(&image, b"not a frage image").unwrap();
        assert!(RawImage::open_existing(&image).is_err());
    }

    #[test]
    fn raw_image_refuses_directories_devices_and_overwrite() {
        let dir = TestDir::new("raw-safety");
        assert!(RawImage::create_staging(&dir.path).is_err());
        assert!(RawImage::open_existing(&dir.path).is_err());
        #[cfg(windows)]
        assert!(RawImage::create_staging(Path::new(r"\\.\PhysicalDrive0")).is_err());
        let image = dir.path.join("existing.img");
        fs::write(&image, b"existing").unwrap();
        assert!(RawImage::create_staging(&image).is_err());
        assert!(RawImage::open_existing(&image).is_err());
    }

    #[test]
    fn raw_image_rejects_unsafe_entry_paths() {
        let dir = TestDir::new("raw-unsafe-path");
        let root = dir.path.join("root");
        fs::create_dir_all(&root).unwrap();
        for bad in ["../escape", "/absolute", "a/../../escape", "a\\b", "a:b"] {
            assert!(
                safe_join(&root, bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        assert!(safe_join(&root, "a/b/c").is_ok());
    }

    #[test]
    fn raw_export_journal_rolls_back_to_previous_image() {
        let (dir, image) = temp_path("raw-journal-rollback");
        let old_bytes = build_image_bytes(&dir.path, "old.img", &[("notes.txt", b"old")]);
        let new_bytes = build_image_bytes(&dir.path, "new.img", &[("notes.txt", b"new")]);
        // Simulate a crash after the previous image was moved to *.bak and a
        // replacement temp existed, but before the temp was renamed into place.
        let backup = dir.path.join("card.FRAGE.img.bak");
        let temp_name = ".card.FRAGE.img.tmp-deadbeef";
        let temp_path = dir.path.join(temp_name);
        fs::write(&backup, &old_bytes).unwrap();
        fs::write(&temp_path, &new_bytes).unwrap();
        let journal = ExportJournal {
            magic: EXPORT_JOURNAL_MAGIC.to_string(),
            temp_name: temp_name.to_string(),
            backup_name: "card.FRAGE.img.bak".to_string(),
            new_hash: blake3::hash(&new_bytes).to_hex().to_string(),
            had_existing: true,
            created_at: now_unix(),
        };
        fs::write(
            dir.path.join("card.FRAGE.img.journal"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        let reopened = RawImage::open_existing(&image).unwrap();
        assert_eq!(
            fs::read(reopened.work_dir().join("notes.txt")).unwrap(),
            b"old"
        );
        drop(reopened);
        assert!(!backup.exists());
        assert!(!temp_path.exists());
        assert!(!dir.path.join("card.FRAGE.img.journal").exists());
        // The original image file was restored.
        assert_eq!(fs::read(&image).unwrap(), old_bytes);
    }

    #[test]
    fn raw_export_journal_completes_verified_promotion_and_cleans_backup() {
        let (dir, image) = temp_path("raw-journal-promote");
        let old_bytes = build_image_bytes(&dir.path, "old.img", &[("notes.txt", b"old")]);
        let new_bytes = build_image_bytes(&dir.path, "new.img", &[("notes.txt", b"new")]);
        let backup = dir.path.join("card.FRAGE.img.bak");
        let temp_name = ".card.FRAGE.img.tmp-feedface";
        let temp_path = dir.path.join(temp_name);
        fs::write(&image, &new_bytes).unwrap();
        fs::write(&backup, &old_bytes).unwrap();
        fs::write(&temp_path, &new_bytes).unwrap();
        let journal = ExportJournal {
            magic: EXPORT_JOURNAL_MAGIC.to_string(),
            temp_name: temp_name.to_string(),
            backup_name: "card.FRAGE.img.bak".to_string(),
            new_hash: blake3::hash(&new_bytes).to_hex().to_string(),
            had_existing: true,
            created_at: now_unix(),
        };
        fs::write(
            dir.path.join("card.FRAGE.img.journal"),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        let reopened = RawImage::open_existing(&image).unwrap();
        assert_eq!(
            fs::read(reopened.work_dir().join("notes.txt")).unwrap(),
            b"new"
        );
        drop(reopened);
        assert!(!backup.exists());
        assert!(!temp_path.exists());
        assert!(!dir.path.join("card.FRAGE.img.journal").exists());
    }

    #[test]
    fn raw_open_cleans_stale_temps_and_reclaims_stale_lock() {
        let (dir, image) = temp_path("raw-stale-cleanup");
        let bytes = build_image_bytes(&dir.path, "base.img", &[("notes.txt", b"base")]);
        fs::write(&image, &bytes).unwrap();
        let stale_temp = dir.path.join(".card.FRAGE.img.tmp-12345678");
        fs::write(&stale_temp, b"partial").unwrap();
        // Leave a stale lock file from a dead/aged process.
        let lock_path = lock::file_lock_path(&image);
        let old_created = now_unix().saturating_sub(3600);
        fs::write(
            &lock_path,
            format!("FRAGELOCK1\npid=4294967290\ncreated={old_created}\ntoken=old\n"),
        )
        .unwrap();
        let reopened = RawImage::open_existing(&image).unwrap();
        assert_eq!(
            fs::read(reopened.work_dir().join("notes.txt")).unwrap(),
            b"base"
        );
        assert!(!stale_temp.exists());
        drop(reopened);
        assert!(!lock_path.exists());
    }

    #[test]
    fn raw_new_export_refuses_target_that_appears_after_staging() {
        let (dir, image) = temp_path("raw-new-race");
        let raw = RawImage::create_staging(&image).unwrap();
        fs::write(raw.work_dir().join("notes.txt"), b"new").unwrap();
        fs::write(&image, b"intruder").unwrap();
        let err = raw.export().unwrap_err();
        assert!(
            format!("{err:#}").contains("already exists"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&image).unwrap(), b"intruder");
        assert!(!dir.path.join("card.FRAGE.img.bak").exists());
        assert!(!dir.path.join("card.FRAGE.img.journal").exists());
        let stray_temps: Vec<String> = fs::read_dir(&dir.path)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(stray_temps.is_empty(), "unexpected temps: {stray_temps:?}");
    }

    #[test]
    fn raw_recovery_refuses_verified_temp_over_existing_invalid_target() {
        let (dir, image) = temp_path("raw-recover-invalid-target");
        let new_bytes = build_image_bytes(&dir.path, "new.img", &[("notes.txt", b"new")]);
        let temp_name = ".card.FRAGE.img.tmp-aaaaaaaa";
        let temp_path = dir.path.join(temp_name);
        fs::write(&temp_path, &new_bytes).unwrap();
        fs::write(&image, b"some other file").unwrap();
        let journal_path = dir.path.join("card.FRAGE.img.journal");
        let journal = ExportJournal {
            magic: EXPORT_JOURNAL_MAGIC.to_string(),
            temp_name: temp_name.to_string(),
            backup_name: "card.FRAGE.img.bak".to_string(),
            new_hash: blake3::hash(&new_bytes).to_hex().to_string(),
            had_existing: false,
            created_at: now_unix(),
        };
        fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
        let err = RawImage::open_existing(&image).unwrap_err();
        assert!(
            format!("{err:#}").contains("unexpected existing target"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&image).unwrap(), b"some other file");
        assert!(temp_path.exists());
        assert!(journal_path.exists());
    }

    #[test]
    fn raw_recovery_completes_verified_temp_when_target_absent() {
        let (dir, image) = temp_path("raw-recover-absent-target");
        let new_bytes = build_image_bytes(&dir.path, "new.img", &[("notes.txt", b"new")]);
        let temp_name = ".card.FRAGE.img.tmp-bbbbbbbb";
        let temp_path = dir.path.join(temp_name);
        fs::write(&temp_path, &new_bytes).unwrap();
        let journal_path = dir.path.join("card.FRAGE.img.journal");
        let journal = ExportJournal {
            magic: EXPORT_JOURNAL_MAGIC.to_string(),
            temp_name: temp_name.to_string(),
            backup_name: "card.FRAGE.img.bak".to_string(),
            new_hash: blake3::hash(&new_bytes).to_hex().to_string(),
            had_existing: false,
            created_at: now_unix(),
        };
        fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
        let reopened = RawImage::open_existing(&image).unwrap();
        assert_eq!(
            fs::read(reopened.work_dir().join("notes.txt")).unwrap(),
            b"new"
        );
        drop(reopened);
        assert!(!temp_path.exists());
        assert!(!journal_path.exists());
        assert_eq!(fs::read(&image).unwrap(), new_bytes);
    }

    #[test]
    fn raw_recovery_refuses_unexpected_backup_for_new_export() {
        let (dir, image) = temp_path("raw-recover-new-backup");
        let new_bytes = build_image_bytes(&dir.path, "new.img", &[("notes.txt", b"new")]);
        let temp_name = ".card.FRAGE.img.tmp-cccccccc";
        let temp_path = dir.path.join(temp_name);
        fs::write(&temp_path, &new_bytes).unwrap();
        let backup_path = dir.path.join("card.FRAGE.img.bak");
        fs::write(&backup_path, b"unexpected backup").unwrap();
        let journal_path = dir.path.join("card.FRAGE.img.journal");
        let journal = ExportJournal {
            magic: EXPORT_JOURNAL_MAGIC.to_string(),
            temp_name: temp_name.to_string(),
            backup_name: "card.FRAGE.img.bak".to_string(),
            new_hash: blake3::hash(&new_bytes).to_hex().to_string(),
            had_existing: false,
            created_at: now_unix(),
        };
        fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
        let err = RawImage::open_existing(&image).unwrap_err();
        assert!(
            format!("{err:#}").contains("unexpected backup"),
            "unexpected error: {err:#}"
        );
        assert!(!image.exists());
        assert_eq!(fs::read(&backup_path).unwrap(), b"unexpected backup");
        assert!(temp_path.exists());
        assert!(journal_path.exists());
    }
}
