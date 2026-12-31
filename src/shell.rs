//! Interactive `frage shell` support primitives.
//!
//! This module intentionally contains no terminal loop or command execution;
//! it provides the pure pieces that can be unit-tested independently:
//! command-line tokenization compatible with Windows paths and quoted
//! arguments, history-entry sanitization, context detection, prompt
//! formatting, and a small in-memory credential cache with idle expiry.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use zeroize::Zeroizing;

use crate::util::REPO_DIR_NAME;

const MAX_CACHED_TOTP: Duration = Duration::from_secs(20);

/// Split a shell input line into arguments.
///
/// Rules:
/// - unquoted whitespace separates tokens;
/// - single and double quotes group text and are removed;
/// - inside double quotes, `\"` produces a literal quote; all other
///   backslashes are literal so Windows paths such as `"C:\work dir"` survive;
/// - outside quotes, backslashes are literal so `E:\card.FRAGE.img` and
///   `\\.\PhysicalDrive1` work without doubling;
/// - an unquoted `#` is only treated as a comment when it starts a token
///   (separated from the previous token by whitespace).
pub fn tokenize(line: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
                in_token = true;
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        current.push('"');
                    } else {
                        current.push('\\');
                    }
                } else {
                    current.push(ch);
                }
                in_token = true;
            }
            _ => {
                if ch.is_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                    continue;
                }
                if ch == '#' && !in_token {
                    break;
                }
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    in_token = true;
                    continue;
                }
                current.push(ch);
                in_token = true;
            }
        }
    }

    if quote.is_some() {
        bail!("unterminated quote in command line");
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Whether a command line may be written to interactive shell history.
///
/// Commands carrying credential values (recovery codes, enrollment invites,
/// device confirmation tokens, credential environment variables, common
/// secret flags/assignments or well-known token prefixes) are not stored at
/// all so secrets cannot leak into the history file. This is deliberately
/// conservative: a line that merely looks sensitive is dropped rather than
/// risking a persisted secret.
pub fn history_entry(command: &str) -> Option<String> {
    const SECRET_PATTERNS: &[&str] = &[
        "FRAGE-REC-",
        "FRAGE-ENROLL-",
        "FRAGE-DEVICE",
        "FRAGE_PASSPHRASE",
        "FRAGE_TOTP",
        "FRAGE_NEW_PASSPHRASE",
        "FRAGE_RECOVERY_CODE",
        "FRAGE_ENROLLMENT_CODE",
        "FRAGE_DEVICE_CONFIRM",
        "-----BEGIN ",
    ];
    const SENSITIVE_ASSIGNMENTS: &[&str] = &[
        "password=",
        "passwd=",
        "passphrase=",
        "secret=",
        "token=",
        "api_key=",
        "api-key=",
        "apikey=",
        "access_key=",
        "access-key=",
        "private_key=",
        "private-key=",
        "authorization=",
        "bearer ",
    ];
    const SECRET_FLAGS: &[&str] = &[
        "--code",
        "--recovery-code",
        "--enroll",
        "--confirm-device",
        "--password",
        "--passphrase",
        "--token",
        "--secret",
        "--api-key",
        "--api_key",
        "--auth-token",
        "--access-token",
        "--private-key",
    ];
    const TOKEN_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "akia",
        "aiza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "sk-",
    ];
    if SECRET_PATTERNS
        .iter()
        .any(|pattern| command.contains(pattern))
    {
        return None;
    }
    let lowered = command.to_ascii_lowercase();
    if SENSITIVE_ASSIGNMENTS
        .iter()
        .any(|pattern| lowered.contains(pattern))
    {
        return None;
    }
    if let Ok(tokens) = tokenize(command) {
        for token in tokens {
            let lower = token.to_ascii_lowercase();
            if SECRET_FLAGS
                .iter()
                .any(|flag| lower == *flag || lower.starts_with(&format!("{flag}=")))
            {
                return None;
            }
            // Catch unknown future secret-carrying flags by name as well.
            if token.starts_with("--") {
                let name = lower.trim_start_matches('-');
                if name.contains("password")
                    || name.contains("passphrase")
                    || name.contains("secret")
                    || name.contains("token")
                    || name.contains("recovery")
                    || name.contains("enroll")
                    || name.contains("confirm-device")
                    || name.contains("api-key")
                    || name.contains("api_key")
                    || name.contains("private-key")
                {
                    return None;
                }
            }
            if TOKEN_PREFIXES
                .iter()
                .any(|prefix| lower.starts_with(prefix) && token.len() > prefix.len() + 3)
            {
                return None;
            }
        }
    } else {
        // If the line cannot be tokenized safely, keep it out of history.
        return None;
    }
    Some(command.to_string())
}

/// Control-flow operator connecting a shell script segment to the previous one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainOp {
    /// Execute unconditionally (`;` or the first segment).
    Always,
    /// Execute only when the previous command succeeded (`&&`).
    And,
    /// Execute only when the previous command failed (`||`).
    Or,
}

/// Split a shell input line into command segments joined by `;`, `&&` or `||`.
///
/// Operators inside single/double quotes or after an unquoted `#` comment are
/// kept literal/ignored; backslashes and Windows paths are preserved for the
/// normal tokenizer to handle later.
pub fn split_command_line(line: &str) -> Result<Vec<(ChainOp, String)>> {
    let mut segments: Vec<(ChainOp, String)> = Vec::new();
    let mut current = String::new();
    let mut pending_op = ChainOp::Always;
    let mut quote: Option<char> = None;
    let mut in_token = false;
    let mut chars = line.chars().peekable();

    fn flush(
        current: &mut String,
        pending_op: ChainOp,
        segments: &mut Vec<(ChainOp, String)>,
    ) -> Result<()> {
        let trimmed = current.trim();
        if trimmed.is_empty() {
            if pending_op != ChainOp::Always {
                bail!("expected a command after `&&` or `||`");
            }
        } else {
            segments.push((pending_op, trimmed.to_string()));
        }
        current.clear();
        Ok(())
    }

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                current.push(ch);
                in_token = true;
                if ch == '\'' {
                    quote = None;
                }
            }
            Some('"') => {
                current.push(ch);
                in_token = true;
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(&next) = chars.peek() {
                        if next == '"' {
                            current.push(chars.next().unwrap());
                        }
                    }
                }
            }
            _ => {
                if ch == '#' && !in_token {
                    break;
                }
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    current.push(ch);
                    in_token = true;
                    continue;
                }
                if ch.is_whitespace() {
                    current.push(ch);
                    in_token = false;
                    continue;
                }
                if ch == ';' {
                    flush(&mut current, pending_op, &mut segments)?;
                    pending_op = ChainOp::Always;
                    in_token = false;
                    continue;
                }
                if ch == '&' && chars.peek() == Some(&'&') {
                    chars.next();
                    if current.trim().is_empty() {
                        bail!("expected a command before `&&`");
                    }
                    flush(&mut current, pending_op, &mut segments)?;
                    pending_op = ChainOp::And;
                    in_token = false;
                    continue;
                }
                if ch == '|' && chars.peek() == Some(&'|') {
                    chars.next();
                    if current.trim().is_empty() {
                        bail!("expected a command before `||`");
                    }
                    flush(&mut current, pending_op, &mut segments)?;
                    pending_op = ChainOp::Or;
                    in_token = false;
                    continue;
                }
                current.push(ch);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        bail!("unterminated quote in command line");
    }
    flush(&mut current, pending_op, &mut segments)?;
    Ok(segments)
}

/// Kind of active shell context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextKind {
    Local,
    Card,
}

/// A local repository or card context opened by the shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellContext {
    pub kind: ContextKind,
    pub path: PathBuf,
}

impl ShellContext {
    /// Detect whether `path` is a local repository, a file-mode card directory,
    /// a raw/block container image, or an explicit device path.
    pub fn detect(path: &Path) -> Result<Self> {
        if path.as_os_str().is_empty() {
            bail!("context path is empty");
        }
        if crate::device::is_device_path(path) {
            return Ok(Self {
                kind: ContextKind::Card,
                path: path.to_path_buf(),
            });
        }
        if path.is_dir() {
            if is_local_repo(path) {
                return Ok(Self {
                    kind: ContextKind::Local,
                    path: path.to_path_buf(),
                });
            }
            if is_card_dir(path) {
                return Ok(Self {
                    kind: ContextKind::Card,
                    path: path.to_path_buf(),
                });
            }
            // A card root may be passed via its nested FRAGE directory.
            if path.file_name().and_then(|name| name.to_str()) == Some(REPO_DIR_NAME)
                && path.join("ENCRYPTION_KEY_A.FRAGE").is_file()
            {
                return Ok(Self {
                    kind: ContextKind::Card,
                    path: path.to_path_buf(),
                });
            }
            bail!(
                "{} is neither a local Frage repository (.frage/STATE.FRAGE) nor a file-mode card (FRAGE/ENCRYPTION_KEY_A.FRAGE)",
                path.display()
            );
        }
        if path.is_file() {
            let mut file = File::open(path)
                .with_context(|| format!("opening potential card image {}", path.display()))?;
            let mut magic = [0u8; 9];
            let read = file
                .read(&mut magic)
                .with_context(|| format!("reading card image header {}", path.display()))?;
            if read == magic.len() && (&magic == b"FRAGEIMG1" || &magic == b"FRAGEBLK1") {
                return Ok(Self {
                    kind: ContextKind::Card,
                    path: path.to_path_buf(),
                });
            }
            bail!(
                "{} is a regular file but does not start with FRAGEIMG1 or FRAGEBLK1 card magic",
                path.display()
            );
        }
        bail!("cannot open {}: path does not exist", path.display())
    }

    /// Short display label for prompts and confirmation summaries.
    pub fn display_name(&self) -> String {
        let mut name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .map(str::to_string);
        if self.kind == ContextKind::Card && name.as_deref() == Some(REPO_DIR_NAME) {
            name = self
                .path
                .parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .map(str::to_string);
        }
        name.unwrap_or_else(|| "sd card".to_string())
    }

    /// Stable scope key used to segregate cached credentials.
    pub fn cache_scope(&self) -> String {
        let kind = match self.kind {
            ContextKind::Local => "local",
            ContextKind::Card => "card",
        };
        format!("{kind}:{}", self.path.to_string_lossy())
    }
}

fn is_local_repo(path: &Path) -> bool {
    path.join(crate::repository::LOCAL_DIR_NAME)
        .join(crate::repository::STATE_FILE_NAME)
        .is_file()
}

fn is_card_dir(path: &Path) -> bool {
    path.join(REPO_DIR_NAME)
        .join("ENCRYPTION_KEY_A.FRAGE")
        .is_file()
        || path.join("ENCRYPTION_KEY_A.FRAGE").is_file()
}

/// Climb from `path` looking for a local repository root or file-mode card.
/// Explicit image files and device paths are checked directly at `path`.
pub fn detect_context_ancestor(path: &Path) -> Result<ShellContext> {
    if let Ok(ctx) = ShellContext::detect(path) {
        return Ok(ctx);
    }
    if path.is_dir() {
        for ancestor in path.ancestors().skip(1) {
            if is_local_repo(ancestor) {
                return Ok(ShellContext {
                    kind: ContextKind::Local,
                    path: ancestor.to_path_buf(),
                });
            }
            if is_card_dir(ancestor) {
                return Ok(ShellContext {
                    kind: ContextKind::Card,
                    path: ancestor.to_path_buf(),
                });
            }
        }
    }
    ShellContext::detect(path)
}

/// Render the interactive shell prompt.
pub fn format_prompt(
    context: Option<&ShellContext>,
    branch: Option<&str>,
    pending: Option<&str>,
) -> String {
    let Some(context) = context else {
        return "frage> ".to_string();
    };
    let name = context.display_name();
    match context.kind {
        ContextKind::Card => format!("frage [{name}] card> "),
        ContextKind::Local => {
            let branch = branch.unwrap_or("?");
            match pending {
                Some(kind) if !kind.is_empty() => {
                    format!("frage [{name}] {branch} [pending {kind}]> ")
                }
                _ => format!("frage [{name}] {branch}> "),
            }
        }
    }
}

/// Parse `FRAGE_SHELL_UNLOCK_TTL` (seconds). Default is 15 minutes. A value of
/// zero disables cross-command credential caching.
pub fn unlock_ttl_from_env() -> Result<Duration> {
    match std::env::var("FRAGE_SHELL_UNLOCK_TTL") {
        Ok(raw) => {
            let raw = raw.trim();
            if raw.is_empty() {
                return Ok(Duration::from_secs(15 * 60));
            }
            let seconds: u64 = raw.parse().with_context(|| {
                format!("FRAGE_SHELL_UNLOCK_TTL must be a non-negative integer number of seconds, got '{raw}'")
            })?;
            Ok(Duration::from_secs(seconds))
        }
        Err(std::env::VarError::NotPresent) => Ok(Duration::from_secs(15 * 60)),
        Err(err) => Err(err).context("reading FRAGE_SHELL_UNLOCK_TTL"),
    }
}

/// Whether a string is a truthy environment flag.
pub fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Small in-memory cache for passphrase/TOTP values used by an interactive
/// shell. Secrets are held in `Zeroizing` wrappers, are never persisted, are
/// cleared on context changes or `lock`, and expire after the configured idle
/// TTL (TOTP values use a shorter cap so a cached code cannot outlive its
/// validity window).
pub struct CredentialCache {
    scope: Option<String>,
    active: bool,
    passphrase: Option<Zeroizing<String>>,
    totp: Option<Zeroizing<String>>,
    passphrase_expires: Option<Instant>,
    totp_expires: Option<Instant>,
    ttl: Duration,
    totp_ttl: Duration,
}

impl Default for CredentialCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(15 * 60))
    }
}

impl CredentialCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            scope: None,
            active: false,
            passphrase: None,
            totp: None,
            passphrase_expires: None,
            totp_expires: None,
            ttl,
            totp_ttl: ttl.min(MAX_CACHED_TOTP),
        }
    }

    /// Enable caching for `scope`; switching scopes clears all cached values.
    pub fn set_scope(&mut self, scope: &str) {
        if self.scope.as_deref() != Some(scope) {
            self.clear();
            self.scope = Some(scope.to_string());
        }
        self.active = true;
    }

    /// Temporarily disable cache reads/writes for a mixed or path-specific
    /// command without discarding values already cached for the context.
    pub fn disable_for_command(&mut self) {
        self.active = false;
    }

    fn prune(&mut self, now: Instant) {
        if let Some(expires) = self.passphrase_expires {
            if now >= expires {
                self.passphrase = None;
                self.passphrase_expires = None;
            }
        }
        if let Some(expires) = self.totp_expires {
            if now >= expires {
                self.totp = None;
                self.totp_expires = None;
            }
        }
        if self.passphrase.is_none() && self.totp.is_none() {
            // Keep the scope name; secrets have simply aged out.
        }
    }

    pub fn passphrase(&mut self) -> Option<Zeroizing<String>> {
        if !self.active {
            return None;
        }
        let now = Instant::now();
        self.prune(now);
        let value = self.passphrase.clone()?;
        self.passphrase_expires = Some(now + self.ttl);
        Some(value)
    }

    pub fn totp(&mut self) -> Option<Zeroizing<String>> {
        if !self.active {
            return None;
        }
        let now = Instant::now();
        self.prune(now);
        // Do not extend the TOTP expiry on read: a cached code expires at most
        // MAX_CACHED_TOTP after it was stored, independent of how often it is used.
        self.totp.clone()
    }

    pub fn store_passphrase(&mut self, value: &str) {
        if !self.active || self.scope.is_none() || self.ttl.is_zero() {
            return;
        }
        self.passphrase = Some(Zeroizing::new(value.to_string()));
        self.passphrase_expires = Some(Instant::now() + self.ttl);
    }

    pub fn store_totp(&mut self, value: &str) {
        if !self.active || self.scope.is_none() || self.ttl.is_zero() || self.totp_ttl.is_zero() {
            return;
        }
        self.totp = Some(Zeroizing::new(value.to_string()));
        self.totp_expires = Some(Instant::now() + self.totp_ttl);
    }

    /// Read cached secrets for a specific scope without changing `active`.
    /// Used for prompt refresh after a command.
    pub fn snapshot_for_scope(
        &mut self,
        scope: &str,
    ) -> (Option<Zeroizing<String>>, Option<Zeroizing<String>>) {
        let now = Instant::now();
        self.prune(now);
        if self.scope.as_deref() != Some(scope) {
            return (None, None);
        }
        (self.passphrase.clone(), self.totp.clone())
    }

    pub fn clear(&mut self) {
        self.passphrase = None;
        self.totp = None;
        self.passphrase_expires = None;
        self.totp_expires = None;
        self.active = false;
        self.scope = None;
    }

    pub fn is_empty(&self) -> bool {
        self.passphrase.is_none() && self.totp.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_handles_quotes_comments_and_windows_paths() {
        assert_eq!(
            tokenize(r#"commit -m "hello world" --yes"#).unwrap(),
            vec!["commit", "-m", "hello world", "--yes"]
        );
        assert_eq!(
            tokenize(r#"format "E:\my card\card.FRAGE.img" --mode raw"#).unwrap(),
            vec!["format", r"E:\my card\card.FRAGE.img", "--mode", "raw"]
        );
        assert_eq!(
            tokenize(r#"format \\.\PhysicalDrive1 --mode device"#).unwrap(),
            vec!["format", r"\\.\PhysicalDrive1", "--mode", "device"]
        );
        assert_eq!(
            tokenize(r#"add 'file with spaces.txt' # trailing comment"#).unwrap(),
            vec!["add", "file with spaces.txt"]
        );
        assert_eq!(
            tokenize(r#"open "C:\path with quote \" inside""#).unwrap(),
            vec!["open", r#"C:\path with quote " inside"#]
        );
        assert_eq!(tokenize("").unwrap(), Vec::<String>::new());
        assert!(tokenize("echo \"unterminated").is_err());
    }

    #[test]
    fn history_filter_excludes_secret_bearing_commands() {
        assert_eq!(history_entry("status"), Some("status".to_string()));
        assert!(history_entry("recovery unlock card --code FRAGE-REC-1234").is_none());
        assert!(history_entry("recovery unlock card --code=FRAGE-REC-1234").is_none());
        assert!(history_entry("clone card pc --enroll FRAGE-ENROLL-xyz").is_none());
        assert!(
            history_entry("format \\.\\PhysicalDrive1 --confirm-device FRAGE-DEVICE-x").is_none()
        );
        assert!(history_entry("commit -m \"has FRAGE-REC- prefix\"").is_none());
        assert!(history_entry("status \"unterminated").is_none());
        assert!(
            history_entry("remote add origin https://user:password=abc@example.test").is_none()
        );
        assert!(history_entry("clone card pc --enroll token-alpha").is_none());
        assert!(history_entry("status --encoded-value-looking-flag").is_some());
        assert!(history_entry("status --token=ghp_abcdefghijklmnopqrstuvwxyz").is_none());
        assert!(history_entry("status ghp_abcdefghijklmnopqrstuvwxyz").is_none());
        assert!(history_entry("status --future-secret-option value").is_none());
        assert!(history_entry("status --SECRET value").is_none());
        assert!(history_entry("status task-list").is_some());
    }

    #[test]
    fn command_line_splitter_handles_control_flow_without_touching_quotes() {
        assert_eq!(
            split_command_line("version && status || help").unwrap(),
            vec![
                (ChainOp::Always, "version".to_string()),
                (ChainOp::And, "status".to_string()),
                (ChainOp::Or, "help".to_string()),
            ]
        );
        assert_eq!(
            split_command_line("commit -m \"a && b; c\" ; status").unwrap(),
            vec![
                (ChainOp::Always, "commit -m \"a && b; c\"".to_string()),
                (ChainOp::Always, "status".to_string()),
            ]
        );
        assert_eq!(
            split_command_line("version # comment && status").unwrap(),
            vec![(ChainOp::Always, "version".to_string())]
        );
        assert!(split_command_line("version &&").is_err());
        assert!(split_command_line("&& version").is_err());
        assert!(split_command_line("version || || status").is_err());
        assert!(split_command_line("commit -m \"unterminated").is_err());
        assert!(split_command_line("   # comment").unwrap().is_empty());
    }

    #[test]
    fn prompt_formats_context_branch_and_pending_state() {
        assert_eq!(format_prompt(None, None, None), "frage> ");
        let local = ShellContext {
            kind: ContextKind::Local,
            path: PathBuf::from("X:/work/my-project"),
        };
        assert_eq!(
            format_prompt(Some(&local), Some("main"), None),
            "frage [my-project] main> "
        );
        assert_eq!(
            format_prompt(Some(&local), Some("main"), Some("merge")),
            "frage [my-project] main [pending merge]> "
        );
        let card = ShellContext {
            kind: ContextKind::Card,
            path: PathBuf::from("E:/cards/sd card"),
        };
        assert_eq!(
            format_prompt(Some(&card), None, None),
            "frage [sd card] card> "
        );
        let root_card = ShellContext {
            kind: ContextKind::Card,
            path: PathBuf::from("E:/cards/mycard/FRAGE"),
        };
        assert_eq!(
            format_prompt(Some(&root_card), None, None),
            "frage [mycard] card> "
        );
    }

    #[test]
    fn credential_cache_scopes_expires_and_clears() {
        let mut cache = CredentialCache::new(Duration::from_secs(60));
        cache.set_scope("local:a");
        cache.store_passphrase("secret-passphrase");
        cache.store_totp("123456");
        assert_eq!(
            cache.passphrase().as_deref().map(String::as_str),
            Some("secret-passphrase")
        );
        assert_eq!(cache.totp().as_deref().map(String::as_str), Some("123456"));

        // Switching scope clears values instead of leaking them into another repo.
        cache.set_scope("card:b");
        assert!(cache.is_empty());
        assert!(cache.passphrase().is_none());

        // Zero TTL caches nothing.
        let mut no_cache = CredentialCache::new(Duration::ZERO);
        no_cache.set_scope("local:c");
        no_cache.store_passphrase("not-stored");
        assert!(no_cache.passphrase().is_none());

        // Active TTL expiry drops the value.
        let mut short = CredentialCache::new(Duration::from_millis(1));
        short.set_scope("local:d");
        short.store_passphrase("short-lived");
        std::thread::sleep(Duration::from_millis(5));
        assert!(short.passphrase().is_none());

        // lock/clear drops secrets and scope.
        let mut locked = CredentialCache::new(Duration::from_secs(60));
        locked.set_scope("local:e");
        locked.store_passphrase("to-clear");
        locked.clear();
        assert!(locked.is_empty());
        assert!(locked.passphrase().is_none());
    }

    #[test]
    fn context_detection_recognizes_local_card_and_rejects_unknown_files() {
        let unique = crate::util::random_hex(8);
        let root = std::env::temp_dir().join(format!("frage-shell-ctx-{unique}"));
        std::fs::create_dir_all(root.join(".frage")).unwrap();
        std::fs::create_dir_all(root.join("card").join(REPO_DIR_NAME)).unwrap();
        std::fs::write(root.join(".frage").join("STATE.FRAGE"), b"state").unwrap();
        std::fs::write(
            root.join("card")
                .join(REPO_DIR_NAME)
                .join("ENCRYPTION_KEY_A.FRAGE"),
            b"key",
        )
        .unwrap();
        std::fs::write(root.join("not-a-card.bin"), b"plain data").unwrap();
        std::fs::write(root.join("fake.FRAGE.img"), b"FRAGEIMG1rest").unwrap();
        std::fs::write(root.join("fake.FRAGE.blk"), b"FRAGEBLK1rest").unwrap();

        let local = ShellContext::detect(&root).unwrap();
        assert_eq!(local.kind, ContextKind::Local);
        assert_eq!(
            local.display_name(),
            root.file_name().unwrap().to_str().unwrap()
        );

        let card = ShellContext::detect(&root.join("card")).unwrap();
        assert_eq!(card.kind, ContextKind::Card);

        let raw = ShellContext::detect(&root.join("fake.FRAGE.img")).unwrap();
        assert_eq!(raw.kind, ContextKind::Card);
        let block = ShellContext::detect(&root.join("fake.FRAGE.blk")).unwrap();
        assert_eq!(block.kind, ContextKind::Card);

        assert!(ShellContext::detect(&root.join("not-a-card.bin")).is_err());
        assert!(ShellContext::detect(&root.join("missing")).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn context_detection_climbs_to_local_repo_root() {
        let unique = crate::util::random_hex(8);
        let root = std::env::temp_dir().join(format!("frage-shell-ancestor-{unique}"));
        let nested = root.join("a").join("b");
        std::fs::create_dir_all(root.join(".frage")).unwrap();
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(root.join(".frage").join("STATE.FRAGE"), b"state").unwrap();
        let ctx = detect_context_ancestor(&nested).unwrap();
        assert_eq!(ctx.kind, ContextKind::Local);
        assert_eq!(ctx.path, root);
        let _ = std::fs::remove_dir_all(&root);
    }
}
