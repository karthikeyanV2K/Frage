//! Cooperative cross-process lock files for card storage targets.
//!
//! The lock is a small sidecar file created with `create_new` and removed on
//! drop. In-process acquisitions by the same thread are re-entrant so nested
//! card handles (for example a store opened while a command already holds the
//! card) do not deadlock; other threads and processes wait until the lock is
//! released or the configured timeout expires.
//!
//! Stale lock files are diagnosed with the owner PID and timestamp. A lock is
//! considered stale when its recorded process is no longer alive (where that
//! can be checked) or when it is older than the configured stale window.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::util::random_hex;

const LOCK_MAGIC: &str = "FRAGELOCK1";
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(3_000);
const DEFAULT_STALE_AFTER: Duration = Duration::from_secs(10 * 60);
const DEFAULT_POLL: Duration = Duration::from_millis(25);

/// Options controlling how long a lock acquisition waits and when an
/// abandoned lock file may be reclaimed.
#[derive(Clone, Debug)]
pub struct LockOptions {
    pub timeout: Duration,
    pub stale_after: Duration,
    pub poll: Duration,
}

impl Default for LockOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            stale_after: DEFAULT_STALE_AFTER,
            poll: DEFAULT_POLL,
        }
    }
}

impl LockOptions {
    /// Read optional overrides from `FRAGE_LOCK_TIMEOUT_MS` and
    /// `FRAGE_LOCK_STALE_SECS`. Invalid values fall back to the defaults.
    pub fn from_env() -> Self {
        let mut opts = Self::default();
        if let Ok(value) = std::env::var("FRAGE_LOCK_TIMEOUT_MS") {
            if let Ok(ms) = value.parse::<u64>() {
                opts.timeout = Duration::from_millis(ms);
            }
        }
        if let Ok(value) = std::env::var("FRAGE_LOCK_STALE_SECS") {
            if let Ok(secs) = value.parse::<u64>() {
                opts.stale_after = Duration::from_secs(secs);
            }
        }
        opts
    }

    pub fn immediate() -> Self {
        Self {
            timeout: Duration::ZERO,
            ..Self::default()
        }
    }
}

#[derive(Debug)]
struct RegistryEntry {
    thread: ThreadId,
    count: usize,
    token: String,
}

#[derive(Debug)]
struct LockMetadata {
    pid: u32,
    created: u64,
}

fn registry() -> &'static Mutex<HashMap<PathBuf, RegistryEntry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, RegistryEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Sidecar lock path for a regular container/image file target.
pub fn file_lock_path(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".FRAGE.lock");
    PathBuf::from(os)
}

/// Lock path for a physical device target. Device paths cannot hold sidecar
/// files next to them, so the lock lives in the per-user temp directory and is
/// keyed by a hash of the normalized device path.
pub fn device_lock_path(target: &Path) -> PathBuf {
    let text = target.to_string_lossy();
    // Windows device paths are case-insensitive; Unix device paths are not, so
    // only normalize case on Windows.
    #[cfg(windows)]
    let normalized = text.to_lowercase();
    #[cfg(not(windows))]
    let normalized = text.into_owned();
    let hash = blake3::hash(normalized.as_bytes()).to_hex();
    std::env::temp_dir().join(format!("frage-device-{}.lock", &hash[..16]))
}

/// Resolve a lock path into a stable absolute-ish key for the process
/// registry. Parent directories are canonicalized when they exist.
fn normalize_lock_path(path: &Path) -> PathBuf {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(canonical) = fs::canonicalize(parent) {
        if let Some(name) = path.file_name() {
            return canonical.join(name);
        }
    }
    path.to_path_buf()
}

/// An acquired lock file. Dropping the last handle for the current thread
/// removes the lock file if it still carries our token.
#[derive(Debug)]
pub struct LockFile {
    path: PathBuf,
    token: String,
}

impl LockFile {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Acquire with options from the environment.
    pub fn acquire(path: &Path) -> Result<Self> {
        Self::acquire_with_options(path, &LockOptions::from_env())
    }

    pub fn acquire_with_options(path: &Path, opts: &LockOptions) -> Result<Self> {
        let key = normalize_lock_path(path);
        let deadline = Instant::now() + opts.timeout;
        let mut last_reason = String::from("lock is held");
        loop {
            let mut retry_now = false;
            let mut create_failed = None;
            {
                let mut reg = registry()
                    .lock()
                    .map_err(|_| anyhow::anyhow!("lock registry was poisoned"))?;
                if let Some(entry) = reg.get_mut(&key) {
                    if entry.thread == thread::current().id() {
                        entry.count += 1;
                        return Ok(Self {
                            path: key,
                            token: entry.token.clone(),
                        });
                    }
                    last_reason = format!(
                        "lock {} is held by another thread in this process",
                        key.display()
                    );
                } else {
                    if let Some(parent) = key.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent).with_context(|| {
                                format!("creating lock directory {}", parent.display())
                            })?;
                        }
                    }
                    match OpenOptions::new().write(true).create_new(true).open(&key) {
                        Ok(mut file) => {
                            let token = random_hex(16);
                            let created = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let pid = std::process::id();
                            let content = format!(
                                "{LOCK_MAGIC}\npid={pid}\ncreated={created}\ntoken={token}\ntarget={}\n",
                                key.display()
                            );
                            let write_result = file
                                .write_all(content.as_bytes())
                                .and_then(|_| file.sync_all());
                            if let Err(err) = write_result {
                                let _ = fs::remove_file(&key);
                                return Err(err).with_context(|| {
                                    format!("writing lock file {}", key.display())
                                });
                            }
                            reg.insert(
                                key.clone(),
                                RegistryEntry {
                                    thread: thread::current().id(),
                                    count: 1,
                                    token: token.clone(),
                                },
                            );
                            return Ok(Self { path: key, token });
                        }
                        Err(err) if err.kind() == ErrorKind::AlreadyExists => match inspect(&key) {
                            Ok(meta) => {
                                if is_stale(&meta, opts.stale_after) {
                                    match fs::remove_file(&key) {
                                        Ok(()) => {
                                            retry_now = true;
                                        }
                                        Err(remove_err)
                                            if remove_err.kind() == ErrorKind::NotFound =>
                                        {
                                            retry_now = true;
                                        }
                                        Err(remove_err) => {
                                            last_reason = format!(
                                                "stale lock {} could not be removed: {remove_err}",
                                                key.display()
                                            );
                                        }
                                    }
                                } else {
                                    last_reason = format!(
                                        "target is locked by process {} (lock file {}, created {})",
                                        meta.pid,
                                        key.display(),
                                        meta.created
                                    );
                                }
                            }
                            Err(err) => {
                                last_reason = format!(
                                    "lock file {} is present but unreadable ({err}); remove it only if no other frage process is using this target",
                                    key.display()
                                );
                            }
                        },
                        Err(err) => {
                            create_failed =
                                Some(Err(err).with_context(|| {
                                    format!("creating lock file {}", key.display())
                                }));
                        }
                    }
                }
            }
            if let Some(result) = create_failed {
                return result;
            }
            if retry_now {
                continue;
            }
            let now = Instant::now();
            if now >= deadline {
                bail!(
                    "{last_reason}; timed out after {:?} waiting for {} (set FRAGE_LOCK_TIMEOUT_MS to wait longer)",
                    opts.timeout,
                    key.display()
                );
            }
            let remaining = deadline.saturating_duration_since(now);
            thread::sleep(opts.poll.min(remaining));
        }
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        let mut reg = match registry().lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let remove_file = match reg.get_mut(&self.path) {
            Some(entry) => {
                entry.count = entry.count.saturating_sub(1);
                if entry.count == 0 {
                    let token_matches = entry.token == self.token;
                    reg.remove(&self.path);
                    token_matches
                } else {
                    false
                }
            }
            None => false,
        };
        drop(reg);
        if remove_file {
            // Only remove the lock if the file still contains our token, so a
            // reclaimed/replaced lock belonging to another process is left
            // untouched.
            if let Ok(content) = fs::read_to_string(&self.path) {
                if content
                    .lines()
                    .any(|line| line == format!("token={}", self.token))
                {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }
}

fn inspect(path: &Path) -> Result<LockMetadata> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("reading lock file {}", path.display()))?;
    let mut lines = content.lines();
    if lines.next() != Some(LOCK_MAGIC) {
        bail!("lock file has an invalid header");
    }
    let mut pid = None;
    let mut created = None;
    let mut token = None;
    for line in lines {
        if let Some(value) = line.strip_prefix("pid=") {
            pid = Some(value.parse::<u32>().context("invalid lock pid")?);
        } else if let Some(value) = line.strip_prefix("created=") {
            created = Some(value.parse::<u64>().context("invalid lock timestamp")?);
        } else if let Some(value) = line.strip_prefix("token=") {
            if !value.is_empty() {
                token = Some(value.to_string());
            }
        }
    }
    if token.is_none() {
        bail!("lock file is missing token");
    }
    Ok(LockMetadata {
        pid: pid.ok_or_else(|| anyhow::anyhow!("lock file is missing pid"))?,
        created: created.ok_or_else(|| anyhow::anyhow!("lock file is missing timestamp"))?,
    })
}

fn is_stale(meta: &LockMetadata, stale_after: Duration) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now.saturating_sub(meta.created) > stale_after.as_secs() {
        return true;
    }
    matches!(process_is_alive(meta.pid), Some(false))
}

#[cfg(unix)]
fn process_is_alive(pid: u32) -> Option<bool> {
    if !Path::new("/proc").is_dir() {
        return None;
    }
    Some(Path::new("/proc").join(pid.to_string()).exists())
}

#[cfg(windows)]
fn classify_open_process_error(error: u32) -> Option<bool> {
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    match error {
        // No process with that PID exists.
        ERROR_INVALID_PARAMETER => Some(false),
        // Access denied means the process exists but cannot be queried; do not
        // treat it as dead. Unknown errors are also treated conservatively.
        ERROR_ACCESS_DENIED => None,
        _ => None,
    }
}

#[cfg(windows)]
fn process_is_alive(pid: u32) -> Option<bool> {
    type Handle = *mut std::ffi::c_void;
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn GetExitCodeProcess(handle: Handle, code: *mut u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == !0usize as Handle {
            let error = GetLastError();
            return classify_open_process_error(error);
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        if ok == 0 {
            None
        } else {
            Some(code == STILL_ACTIVE)
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn process_is_alive(_pid: u32) -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("frage-lock-{name}-{}", random_hex(6)));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn lock_is_reentrant_same_thread_and_released_on_last_drop() {
        let dir = TestDir::new("reentrant");
        let lock_path = dir.path.join("card.lock");
        let first = LockFile::acquire_with_options(&lock_path, &LockOptions::immediate()).unwrap();
        assert!(lock_path.is_file());
        let second = LockFile::acquire_with_options(&lock_path, &LockOptions::immediate()).unwrap();
        drop(first);
        assert!(
            lock_path.is_file(),
            "lock file must remain while nested handle is alive"
        );
        drop(second);
        assert!(!lock_path.exists(), "last drop must remove the lock file");
    }

    #[test]
    fn lock_conflicts_with_another_thread() {
        let dir = TestDir::new("thread-conflict");
        let lock_path = dir.path.join("card.lock");
        let (tx, rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let worker_path = lock_path.clone();
        let worker = thread::spawn(move || {
            let _lock =
                LockFile::acquire_with_options(&worker_path, &LockOptions::immediate()).unwrap();
            tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        rx.recv().unwrap();
        let err =
            LockFile::acquire_with_options(&lock_path, &LockOptions::immediate()).unwrap_err();
        assert!(format!("{err:#}").contains("another thread"));
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        assert!(!lock_path.exists());
        let reacquired =
            LockFile::acquire_with_options(&lock_path, &LockOptions::immediate()).unwrap();
        drop(reacquired);
    }

    #[test]
    fn lock_conflict_reports_owner_and_reclaims_stale_files() {
        let dir = TestDir::new("stale");
        let lock_path = dir.path.join("card.lock");
        // Simulate a lock left behind by another process with a fake PID.
        let old_created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(3600);
        fs::write(
            &lock_path,
            format!("{LOCK_MAGIC}\npid=4294967290\ncreated={old_created}\ntoken=deadbeef\n"),
        )
        .unwrap();
        let fresh_live = LockFile::acquire_with_options(
            &lock_path,
            &LockOptions {
                timeout: Duration::ZERO,
                stale_after: Duration::from_secs(600),
                poll: Duration::from_millis(1),
            },
        );
        // Fake PID is considered dead, so the stale lock is reclaimed.
        let held = fresh_live.expect("dead process lock should be reclaimed");
        assert!(lock_path.is_file());

        // A fresh lock owned by an unknown live PID cannot be acquired when the
        // stale window has not elapsed and the PID cannot be checked as dead.
        let conflict_path = dir.path.join("conflict.lock");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        fs::write(
            &conflict_path,
            format!(
                "{LOCK_MAGIC}\npid={}\ncreated={now}\ntoken=other\n",
                std::process::id()
            ),
        )
        .unwrap();
        let err = LockFile::acquire_with_options(
            &conflict_path,
            &LockOptions {
                timeout: Duration::ZERO,
                stale_after: Duration::from_secs(600),
                poll: Duration::from_millis(1),
            },
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("locked by process") || text.contains("another thread"));
        drop(held);
        let _ = fs::remove_file(&conflict_path);
    }

    #[test]
    fn unreadable_lock_file_fails_with_guidance() {
        let dir = TestDir::new("bad-lock");
        let lock_path = dir.path.join("bad.lock");
        fs::write(&lock_path, b"garbage").unwrap();
        let err =
            LockFile::acquire_with_options(&lock_path, &LockOptions::immediate()).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("unreadable") || text.contains("invalid header"));
    }

    #[test]
    fn file_and_device_lock_paths_are_stable_and_distinct() {
        let dir = TestDir::new("paths");
        let image = dir.path.join("card.FRAGE.img");
        let file_lock = file_lock_path(&image);
        assert_eq!(file_lock, dir.path.join("card.FRAGE.img.FRAGE.lock"));
        let dev_a = device_lock_path(Path::new(r"\\.\PhysicalDrive9"));
        let dev_b = device_lock_path(Path::new(r"\\.\physicaldrive9"));
        #[cfg(windows)]
        assert_eq!(dev_a, dev_b);
        #[cfg(not(windows))]
        assert_ne!(dev_a, dev_b);
        // Unix paths that differ only by case must not share a device lock.
        let unix_a = device_lock_path(Path::new("/dev/sda"));
        let unix_b = device_lock_path(Path::new("/dev/SDA"));
        #[cfg(unix)]
        assert_ne!(unix_a, unix_b);
        let _ = (dev_a, dev_b, unix_a, unix_b);
    }

    #[test]
    fn process_liveness_checks_current_and_fake_pids() {
        assert_eq!(process_is_alive(std::process::id()), Some(true));
        assert_eq!(process_is_alive(4_294_967_290), Some(false));
        #[cfg(windows)]
        {
            assert_eq!(classify_open_process_error(87), Some(false));
            assert_eq!(classify_open_process_error(5), None);
            assert_eq!(classify_open_process_error(1234), None);
        }
    }
}
