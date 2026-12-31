//! Card insertion watcher and per-user autostart helpers.
//!
//! Windows does not run installers or applications from inserted removable
//! media. Instead, `frage watch` is a small user-level watcher that detects a
//! Frage card on removable drives (or explicit test/extra roots) and opens an
//! interactive `frage shell` in a new terminal. It never reads credentials or
//! card contents beyond the 9-byte image magic, and never executes anything
//! stored on the card.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

const IMAGE_MAGICS: [&[u8; 9]; 2] = [b"FRAGEIMG1", b"FRAGEBLK1"];

/// How a detected card is addressed by `frage shell`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKind {
    Directory,
    Image,
}

/// One detected Frage card root or image file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedCard {
    pub path: PathBuf,
    pub kind: CardKind,
}

/// Result of one watcher poll.
#[derive(Debug, Default)]
pub struct WatchUpdate {
    /// Cards present now that were not present on the previous poll.
    pub detected: Vec<DetectedCard>,
    /// Card paths that were present previously and are gone now.
    pub removed: Vec<PathBuf>,
}

/// Stateful watcher that reports each card once per insertion and re-arms
/// after the card disappears.
#[derive(Default)]
pub struct CardWatcher {
    seen: BTreeSet<PathBuf>,
}

impl CardWatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn poll(&mut self, roots: &[PathBuf]) -> WatchUpdate {
        let cards = scan_roots(roots);
        let current: BTreeSet<PathBuf> = cards.iter().map(|card| card.path.clone()).collect();
        let detected = cards
            .into_iter()
            .filter(|card| !self.seen.contains(&card.path))
            .collect();
        let removed = self.seen.difference(&current).cloned().collect();
        self.seen = current;
        WatchUpdate { detected, removed }
    }
}

/// Scan roots (and immediate non-symlink children of directory roots) for
/// file-mode card directories and raw/block image files. Results are sorted
/// and de-duplicated.
pub fn scan_roots(roots: &[PathBuf]) -> Vec<DetectedCard> {
    let mut found: Vec<DetectedCard> = Vec::new();
    let mut seen = BTreeSet::new();

    for root in roots {
        if let Some(card) = detect_card_at(root) {
            if seen.insert(card.path.clone()) {
                found.push(card);
            }
            // If the root itself is a card, don't also emit its nested FRAGE
            // directory as a second card.
            continue;
        }
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() || !(file_type.is_dir() || file_type.is_file()) {
                continue;
            }
            if let Some(card) = detect_card_at(&entry.path()) {
                if seen.insert(card.path.clone()) {
                    found.push(card);
                }
            }
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

fn detect_card_at(path: &Path) -> Option<DetectedCard> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() {
        return None;
    }
    if metadata.is_dir() {
        let card_dir = path.join("FRAGE").join("ENCRYPTION_KEY_A.FRAGE").is_file()
            || path.join("ENCRYPTION_KEY_A.FRAGE").is_file();
        if card_dir {
            return Some(DetectedCard {
                path: path.to_path_buf(),
                kind: CardKind::Directory,
            });
        }
        return None;
    }
    if metadata.is_file() {
        let mut file = File::open(path).ok()?;
        let mut magic = [0u8; 9];
        if file.read_exact(&mut magic).is_ok() && IMAGE_MAGICS.contains(&&magic) {
            return Some(DetectedCard {
                path: path.to_path_buf(),
                kind: CardKind::Image,
            });
        }
    }
    None
}

/// Removable drive/mount roots to scan when no explicit `--root` is given.
#[cfg(windows)]
pub fn removable_roots() -> Vec<PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    const DRIVE_REMOVABLE: u32 = 2;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(root_path_name: *const u16) -> u32;
    }

    let mask = unsafe { GetLogicalDrives() };
    let mut roots = Vec::new();
    for index in 0..26u32 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let letter = (b'A' + index as u8) as u16;
        let root = [letter, b':' as u16, b'\\' as u16, 0u16];
        if unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_REMOVABLE {
            roots.push(PathBuf::from(OsString::from_wide(&root[..3])));
        }
    }
    roots
}

/// Removable drive/mount roots to scan when no explicit `--root` is given.
#[cfg(unix)]
pub fn removable_roots() -> Vec<PathBuf> {
    let mut bases: Vec<PathBuf> = vec![PathBuf::from("/mnt"), PathBuf::from("/Volumes")];
    if let Some(user) = std::env::var_os("USER") {
        bases.push(PathBuf::from("/run/media").join(&user));
        bases.push(PathBuf::from("/media").join(&user));
    }
    bases.push(PathBuf::from("/media"));
    bases.push(PathBuf::from("/run/media"));

    let mut roots = Vec::new();
    for base in bases {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() && !file_type.is_symlink() {
                let path = entry.path();
                if !roots.contains(&path) {
                    roots.push(path);
                }
            }
        }
    }
    roots.sort();
    roots
}

#[cfg(not(any(windows, unix)))]
pub fn removable_roots() -> Vec<PathBuf> {
    Vec::new()
}

/// Open an interactive `frage shell <card>` in a new terminal window.
pub fn launch_shell_in_terminal(exe: &Path, card: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let mut command = Command::new(exe);
        command.arg("shell").arg(card);
        command.creation_flags(CREATE_NEW_CONSOLE);
        command
            .spawn()
            .with_context(|| format!("starting {}", exe.display()))?;
        Ok(())
    }
    #[cfg(unix)]
    {
        let mut candidates: Vec<(OsString, Vec<OsString>)> = Vec::new();
        if let Ok(terminal) = std::env::var("FRAGE_TERMINAL") {
            let trimmed = terminal.trim();
            if !trimmed.is_empty() {
                candidates.push((OsString::from(trimmed), vec![OsString::from("-e")]));
            }
        }
        for (program, prefix) in [
            ("x-terminal-emulator", vec!["-e"]),
            ("gnome-terminal", vec!["--"]),
            ("konsole", vec!["-e"]),
            ("xfce4-terminal", vec!["-e"]),
            ("alacritty", vec!["-e"]),
            ("kitty", vec![]),
            ("xterm", vec!["-e"]),
        ] {
            candidates.push((
                OsString::from(program),
                prefix.into_iter().map(OsString::from).collect(),
            ));
        }

        let mut last_error: Option<std::io::Error> = None;
        for (program, prefix) in candidates {
            let mut command = Command::new(&program);
            command.args(&prefix);
            command.arg(exe).arg("shell").arg(card);
            match command.spawn() {
                Ok(_) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    last_error = Some(err);
                    continue;
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("starting terminal emulator {}", program.to_string_lossy())
                    });
                }
            }
        }
        let detail = last_error
            .map(|err| format!(" ({err})"))
            .unwrap_or_default();
        bail!(
            "could not find a terminal emulator to open `frage shell`{detail}; set FRAGE_TERMINAL or run `frage shell <card>` manually"
        )
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (exe, card);
        bail!("automatic terminal launch is not supported on this platform; run `frage shell <card>` manually")
    }
}

// ----------------------------------------------------------------------
// Per-user login autostart
// ----------------------------------------------------------------------

/// File name of the platform autostart entry.
pub fn autostart_filename() -> &'static str {
    #[cfg(windows)]
    {
        "FrageWatch.cmd"
    }
    #[cfg(target_os = "macos")]
    {
        "com.frage.watch.plist"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "frage-watch.desktop"
    }
    #[cfg(not(any(windows, unix)))]
    {
        "frage-watch.autostart"
    }
}

/// Resolve the per-user autostart entry path. `FRAGE_AUTOSTART_DIR` overrides
/// the platform directory (used by tests and portable setups).
pub fn autostart_entry_path() -> Result<PathBuf> {
    if let Ok(dir) = std::env::var("FRAGE_AUTOSTART_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join(autostart_filename()));
        }
    }
    #[cfg(windows)]
    {
        let appdata = std::env::var_os("APPDATA")
            .context("APPDATA is not set; cannot locate the per-user Startup folder")?;
        Ok(PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
            .join(autostart_filename()))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .context("HOME is not set; cannot locate ~/Library/LaunchAgents")?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join(autostart_filename()))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .context("XDG_CONFIG_HOME/HOME is not set; cannot locate ~/.config/autostart")?;
        Ok(base.join("autostart").join(autostart_filename()))
    }
    #[cfg(not(any(windows, unix)))]
    {
        bail!("autostart is not supported on this platform")
    }
}

/// Render the platform autostart entry that runs `frage watch --quiet`.
pub fn render_autostart_entry(exe: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        let escaped = exe.display().to_string().replace('%', "%%");
        if escaped.contains('"') {
            bail!("executable path contains a double quote");
        }
        Ok(format!(
            "@echo off\r\nstart \"\" /min \"{escaped}\" watch --quiet\r\n"
        ))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let exe = exe.to_str().context("executable path is not valid UTF-8")?;
        Ok(format!(
            "[Desktop Entry]\nType=Application\nName=Frage Card Watch\nComment=Open frage shell when a Frage card is inserted\nExec={} watch --quiet\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            desktop_exec_arg(exe)
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let exe = exe.to_str().context("executable path is not valid UTF-8")?;
        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>com.frage.watch</string>\n  <key>ProgramArguments</key>\n  <array>\n    <string>{}</string>\n    <string>watch</string>\n    <string>--quiet</string>\n  </array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n</dict>\n</plist>\n",
            xml_escape(exe)
        ))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = exe;
        bail!("autostart is not supported on this platform")
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn desktop_exec_arg(value: &str) -> String {
    let escaped_percent = value.replace('%', "%%");
    let needs_quotes = escaped_percent.is_empty()
        || escaped_percent.chars().any(|ch| {
            matches!(
                ch,
                ' ' | '\t'
                    | '\n'
                    | '"'
                    | '\''
                    | '\\'
                    | '>'
                    | '<'
                    | '~'
                    | '|'
                    | '&'
                    | ';'
                    | '$'
                    | '*'
                    | '?'
                    | '#'
                    | '('
                    | ')'
                    | '`'
            )
        });
    if !needs_quotes {
        return escaped_percent;
    }
    let mut out = String::from("\"");
    for ch in escaped_percent.chars() {
        if matches!(ch, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

#[cfg(target_os = "macos")]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Install or replace the per-user login autostart entry.
pub fn install_autostart(exe: &Path) -> Result<PathBuf> {
    let path = autostart_entry_path()?;
    let content = render_autostart_entry(exe)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating autostart directory {}", parent.display()))?;
    }
    fs::write(&path, content)
        .with_context(|| format!("writing autostart entry {}", path.display()))?;
    Ok(path)
}

/// Remove the per-user login autostart entry. Returns the path and whether a
/// file was removed (missing entries are reported as not removed, not errors).
pub fn uninstall_autostart() -> Result<(PathBuf, bool)> {
    let path = autostart_entry_path()?;
    match fs::remove_file(&path) {
        Ok(()) => Ok((path, true)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok((path, false)),
        Err(err) => {
            Err(err).with_context(|| format!("removing autostart entry {}", path.display()))
        }
    }
}

pub fn autostart_status() -> Result<(PathBuf, bool)> {
    let path = autostart_entry_path()?;
    let installed = path.is_file();
    Ok((path, installed))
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
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "frage-launcher-{name}-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_file_card(root: &Path) {
        let frage_dir = root.join("FRAGE");
        fs::create_dir_all(&frage_dir).unwrap();
        fs::write(frage_dir.join("ENCRYPTION_KEY_A.FRAGE"), b"dummy").unwrap();
    }

    #[test]
    fn scan_detects_file_and_image_cards_and_ignores_other_files() {
        let root = TestDir::new("scan");
        let file_card = root.path.join("card-dir");
        make_file_card(&file_card);
        fs::write(root.path.join("card.FRAGE.img"), b"FRAGEIMG1payload").unwrap();
        fs::write(root.path.join("block.FRAGE.blk"), b"FRAGEBLK1payload").unwrap();
        fs::write(root.path.join("notes.txt"), b"FRAGEIMG0 not a card").unwrap();
        fs::create_dir_all(root.path.join("plain-dir")).unwrap();

        let cards = scan_roots(std::slice::from_ref(&root.path));
        let paths: Vec<PathBuf> = cards.iter().map(|card| card.path.clone()).collect();
        assert_eq!(
            paths,
            vec![
                root.path.join("block.FRAGE.blk"),
                root.path.join("card-dir"),
                root.path.join("card.FRAGE.img"),
            ]
        );
        assert_eq!(cards[0].kind, CardKind::Image);
        assert_eq!(cards[1].kind, CardKind::Directory);
        assert_eq!(cards[2].kind, CardKind::Image);
    }

    #[test]
    fn scan_root_card_is_not_duplicated_as_nested_frage_dir() {
        let root = TestDir::new("root-card");
        make_file_card(&root.path);
        let cards = scan_roots(std::slice::from_ref(&root.path));
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].path, root.path);
        assert_eq!(cards[0].kind, CardKind::Directory);
    }

    #[test]
    fn scan_accepts_explicit_image_file_root_and_nested_frage_dir() {
        let root = TestDir::new("explicit");
        let image = root.path.join("explicit.img");
        fs::write(&image, b"FRAGEBLK1payload").unwrap();
        let cards = scan_roots(std::slice::from_ref(&image));
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].path, image);

        let nested_root = TestDir::new("nested");
        make_file_card(&nested_root.path);
        let nested = nested_root.path.join("FRAGE");
        let cards = scan_roots(std::slice::from_ref(&nested));
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].path, nested);
    }

    #[cfg(unix)]
    #[test]
    fn scan_ignores_symlinked_cards() {
        use std::os::unix::fs::symlink;

        let root = TestDir::new("symlink");
        let real = TestDir::new("real-card");
        make_file_card(&real.path);
        symlink(&real.path, root.path.join("linked-card")).unwrap();
        let cards = scan_roots(std::slice::from_ref(&root.path));
        assert!(cards.is_empty());
    }

    #[test]
    fn watcher_launches_once_per_insertion_and_rearms_after_removal() {
        let root = TestDir::new("watch");
        let card = root.path.join("card");
        let mut watcher = CardWatcher::new();

        let first = watcher.poll(std::slice::from_ref(&root.path));
        assert!(first.detected.is_empty());
        assert!(first.removed.is_empty());

        make_file_card(&card);
        let inserted = watcher.poll(std::slice::from_ref(&root.path));
        assert_eq!(inserted.detected.len(), 1);
        assert_eq!(inserted.detected[0].path, card);
        assert!(inserted.removed.is_empty());

        let still_inserted = watcher.poll(std::slice::from_ref(&root.path));
        assert!(still_inserted.detected.is_empty());
        assert!(still_inserted.removed.is_empty());

        fs::remove_dir_all(&card).unwrap();
        let removed = watcher.poll(std::slice::from_ref(&root.path));
        assert!(removed.detected.is_empty());
        assert_eq!(removed.removed, vec![card.clone()]);

        make_file_card(&card);
        let reinserted = watcher.poll(std::slice::from_ref(&root.path));
        assert_eq!(reinserted.detected.len(), 1);
        assert_eq!(reinserted.detected[0].path, card);
    }

    #[test]
    fn autostart_entry_mentions_executable_and_watch_quiet() {
        let exe = Path::new("/tmp/frage path/frage");
        let content = render_autostart_entry(exe).unwrap();
        assert!(content.contains("watch"));
        assert!(content.contains("--quiet"));
        assert!(content.contains("frage path"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn desktop_exec_quoting_handles_spaces_percent_and_specials() {
        assert_eq!(desktop_exec_arg("/usr/bin/frage"), "/usr/bin/frage");
        assert_eq!(
            desktop_exec_arg("/opt/Frage App/frage"),
            "\"/opt/Frage App/frage\""
        );
        assert_eq!(desktop_exec_arg("/tmp/100%/frage"), "/tmp/100%%/frage");
        assert_eq!(desktop_exec_arg("/tmp/a\"b/frage"), "\"/tmp/a\\\"b/frage\"");
    }
}
