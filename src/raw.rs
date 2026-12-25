//! Raw-image card backend.
//!
//! A raw-mode card is a single container file holding the same encrypted
//! repository files as file mode. Commands extract the container into a
//! private temporary working directory, operate on it with the normal card
//! logic, and atomically replace the image on a successful mutation. A failed
//! operation never publishes its temporary changes.
//!
//! This backend deliberately refuses directories and device-looking paths so
//! it cannot be pointed at a mounted filesystem or a physical block device.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};

use crate::util::random_hex;

const IMAGE_MAGIC: &[u8] = b"FRAGEIMG1";
const IMAGE_END: &[u8] = b"FRAGEEND";
const ENTRY_FILE: u8 = 0;
const ENTRY_DIR: u8 = 1;
const MAX_PATH_BYTES: usize = 4096;

/// A temporary extracted working tree bound to one raw image file.
#[derive(Debug)]
pub struct RawImage {
    image_path: PathBuf,
    work_dir: PathBuf,
}

impl RawImage {
    /// The image file represented by this working tree.
    pub fn image_path(&self) -> &Path {
        &self.image_path
    }

    /// Extract an existing raw image into a fresh temporary working tree.
    pub fn open_existing(image_path: &Path) -> Result<Arc<Self>> {
        validate_image_target(image_path, false)?;
        if !image_path.is_file() {
            bail!(
                "{} is not a raw Frage image file (raw mode accepts a regular image file, not a mounted directory or device)",
                image_path.display()
            );
        }
        let raw = Arc::new(Self {
            image_path: image_path.to_path_buf(),
            work_dir: create_work_dir()?,
        });
        raw.extract()?;
        Ok(raw)
    }

    /// Create an empty temporary working tree for a new raw image. The caller
    /// must call `export` after initializing the repository files.
    pub fn create_staging(image_path: &Path) -> Result<Arc<Self>> {
        validate_image_target(image_path, true)?;
        if image_path.exists() {
            bail!(
                "{} already exists; refusing to initialize over it",
                image_path.display()
            );
        }
        Ok(Arc::new(Self {
            image_path: image_path.to_path_buf(),
            work_dir: create_work_dir()?,
        }))
    }

    /// The extracted working directory. Valid only while this handle lives.
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    /// Atomically replace the image file with the current working tree.
    pub fn export(&self) -> Result<()> {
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
        let temp_path = parent.join(format!(".{file_name}.tmp-{}", random_hex(8)));
        let result = (|| -> Result<()> {
            let mut out = BufWriter::new(
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&temp_path)
                    .with_context(|| format!("creating temporary image {}", temp_path.display()))?,
            );
            write_archive(&self.work_dir, &mut out)?;
            out.flush().context("flushing temporary raw image")?;
            out.get_ref()
                .sync_all()
                .context("syncing temporary raw image")?;
            drop(out);
            fs::rename(&temp_path, &self.image_path).with_context(|| {
                format!(
                    "replacing raw image {} with verified temporary image",
                    self.image_path.display()
                )
            })?;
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
    if rel.starts_with('/') || rel.starts_with('\\') || rel.contains('\\') || rel.contains(':') {
        bail!("raw image entry path '{rel}' is not a safe relative path");
    }
    let mut out = root.to_path_buf();
    let mut count = 0usize;
    for part in rel.split('/') {
        count += 1;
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
        out.push(part);
    }
    if count == 0 {
        bail!("raw image entry path is empty");
    }
    Ok(out)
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
}
