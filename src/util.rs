use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use rand::rngs::OsRng;
use rand::RngCore;

pub const FORMAT: &str = "FRAGE1";
pub const REPO_DIR_NAME: &str = "FRAGE";

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    HEXLOWER.encode(&buf)
}

pub fn b64(data: &[u8]) -> String {
    BASE64.encode(data)
}

pub fn b64_decode(text: &str) -> Result<Vec<u8>> {
    BASE64.decode(text.as_bytes()).context("invalid base64")
}

pub fn b64url(data: &[u8]) -> String {
    BASE64URL_NOPAD.encode(data)
}

pub fn hex(data: &[u8]) -> String {
    HEXLOWER.encode(data)
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>> {
    HEXLOWER.decode(text.as_bytes()).context("invalid hex")
}

pub fn write_file_durable(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("opening {} for writing", path.display()))?;
    file.write_all(data)
        .with_context(|| format!("writing {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("flushing {}", path.display()))?;
    Ok(())
}

pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {}", path.display()))
}

pub fn ensure_repo_dir(card_path: &Path) -> PathBuf {
    if card_path.file_name().and_then(|name| name.to_str()) == Some(REPO_DIR_NAME) {
        return card_path.to_path_buf();
    }
    card_path.join(REPO_DIR_NAME)
}

/// Locate the `FRAGE/` repository for an already initialized card.
///
/// Accepts either the card root (e.g. `E:\`) or the repository directory
/// itself (e.g. `E:\FRAGE`).
pub fn resolve_repo_dir(card_path: &Path) -> Result<PathBuf> {
    let direct = card_path;
    if direct.join("ENCRYPTION_KEY_A.FRAGE").is_file() {
        return Ok(direct.to_path_buf());
    }
    let nested = card_path.join(REPO_DIR_NAME);
    if nested.join("ENCRYPTION_KEY_A.FRAGE").is_file() {
        return Ok(nested);
    }
    anyhow::bail!(
        "no Frage repository found at {} (expected {}/ENCRYPTION_KEY_A.FRAGE)",
        card_path.display(),
        nested.display()
    )
}
