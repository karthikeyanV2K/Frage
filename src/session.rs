//! Per-PC session and device identity.
//!
//! Sessions live only under the local user's state directory. The SD card
//! never receives a session token. A new PC must perform a fresh unlock with
//! the passphrase and current admin TOTP before it gets a local session.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::util::{b64url, now_unix, random_bytes, random_hex};

const SESSION_FILE: &str = "sessions.json";
const DEVICE_FILE: &str = "device.json";
pub const DEFAULT_SESSION_TTL_SECONDS: u64 = 12 * 60 * 60;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionRecord {
    /// BLAKE3 hash of the random session token. The raw token is never stored.
    pub token_hash: String,
    pub repo_id: String,
    pub device_id: String,
    pub label: String,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SessionFile {
    sessions: Vec<SessionRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeviceFile {
    device_id: String,
    created_at: u64,
}

pub struct NewSession {
    /// Returned to the caller once. Only its hash is persisted.
    pub token: String,
    pub record: SessionRecord,
}

/// Local per-user state directory: `FRAGE_STATE_DIR`, or the OS user profile.
pub fn default_state_dir() -> Result<PathBuf> {
    if let Ok(dir) = std::env::var("FRAGE_STATE_DIR") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }

    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                return Ok(PathBuf::from(local).join("Frage"));
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.is_empty() {
                return Ok(PathBuf::from(profile).join(".frage"));
            }
        }
    }

    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
            if !xdg.is_empty() {
                return Ok(PathBuf::from(xdg).join("frage"));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return Ok(PathBuf::from(home).join(".local/state/frage"));
            }
        }
    }

    anyhow::bail!("cannot determine local state directory; set FRAGE_STATE_DIR")
}

fn hash_token(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

fn load_or_create_device(state_dir: &Path) -> Result<DeviceFile> {
    let path = state_dir.join(DEVICE_FILE);
    if path.is_file() {
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let device: DeviceFile = serde_json::from_slice(&bytes)
            .with_context(|| format!("decoding {}", path.display()))?;
        if !device.device_id.is_empty() {
            return Ok(device);
        }
    }
    let device = DeviceFile {
        device_id: random_hex(16),
        created_at: now_unix(),
    };
    write_json(&path, &device)?;
    Ok(device)
}

fn load_sessions(state_dir: &Path) -> Result<SessionFile> {
    let path = state_dir.join(SESSION_FILE);
    if !path.is_file() {
        return Ok(SessionFile::default());
    }
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("decoding {}", path.display()))
}

fn save_sessions(state_dir: &Path, sessions: &SessionFile) -> Result<()> {
    write_json(&state_dir.join(SESSION_FILE), sessions)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(value).context("encoding local state")?;
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Create a local session after a successful card unlock.
pub fn create_session(
    state_dir: &Path,
    repo_id: &str,
    ttl_seconds: u64,
    label: &str,
    unix_seconds: u64,
) -> Result<NewSession> {
    let device = load_or_create_device(state_dir)?;
    let mut file = load_sessions(state_dir)?;
    file.sessions
        .retain(|session| session.expires_at > unix_seconds);

    let token = b64url(&random_bytes::<32>());
    let record = SessionRecord {
        token_hash: hash_token(&token),
        repo_id: repo_id.to_string(),
        device_id: device.device_id,
        label: label.to_string(),
        created_at: unix_seconds,
        expires_at: unix_seconds.saturating_add(ttl_seconds),
    };
    file.sessions.push(record.clone());
    save_sessions(state_dir, &file)?;
    Ok(NewSession { token, record })
}

/// Verify a session token against the local session store.
pub fn verify_session(
    state_dir: &Path,
    token: &str,
    unix_seconds: u64,
) -> Result<Option<SessionRecord>> {
    let mut file = load_sessions(state_dir)?;
    let wanted = hash_token(token);
    let before = file.sessions.len();
    file.sessions
        .retain(|session| session.expires_at > unix_seconds);
    if file.sessions.len() != before {
        save_sessions(state_dir, &file)?;
    }
    Ok(file
        .sessions
        .into_iter()
        .find(|session| session.token_hash == wanted))
}

/// List local sessions, pruning expired entries.
pub fn list_sessions(state_dir: &Path, unix_seconds: u64) -> Result<Vec<SessionRecord>> {
    let mut file = load_sessions(state_dir)?;
    let before = file.sessions.len();
    file.sessions
        .retain(|session| session.expires_at > unix_seconds);
    if file.sessions.len() != before {
        save_sessions(state_dir, &file)?;
    }
    Ok(file.sessions)
}

/// Remove one local session by its raw token. Returns true if a session was
/// removed. Does not change anything on the card.
pub fn revoke_session(state_dir: &Path, token: &str) -> Result<bool> {
    let mut file = load_sessions(state_dir)?;
    let wanted = hash_token(token);
    let before = file.sessions.len();
    file.sessions.retain(|session| session.token_hash != wanted);
    let removed = file.sessions.len() != before;
    if removed {
        save_sessions(state_dir, &file)?;
    }
    Ok(removed)
}

/// Remove all local sessions. Does not change anything on the card.
pub fn revoke_all(state_dir: &Path) -> Result<()> {
    if state_dir.join(SESSION_FILE).is_file() {
        save_sessions(state_dir, &SessionFile::default())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("frage-session-test-{name}-{}", random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn session_round_trip_and_token_not_persisted() {
        let dir = temp_state("roundtrip");
        let now = 1_000_000;
        let created = create_session(&dir, "repo-1", 3600, "test", now).unwrap();
        assert_eq!(created.record.expires_at, now + 3600);
        let stored = std::fs::read_to_string(dir.join(SESSION_FILE)).unwrap();
        assert!(
            !stored.contains(&created.token),
            "raw token must not be on disk"
        );
        assert!(verify_session(&dir, &created.token, now + 10)
            .unwrap()
            .is_some());
        assert!(verify_session(&dir, "wrong-token", now + 10)
            .unwrap()
            .is_none());
        assert!(verify_session(&dir, &created.token, now + 3600)
            .unwrap()
            .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_device_is_reused() {
        let dir = temp_state("device");
        let first = create_session(&dir, "repo-1", 60, "a", 100).unwrap();
        let second = create_session(&dir, "repo-1", 60, "b", 101).unwrap();
        assert_eq!(first.record.device_id, second.record.device_id);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
