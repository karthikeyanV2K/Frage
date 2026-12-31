use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use frage::crypto::KdfConfig;
use frage::pull_request::default_author;
use frage::remote::{
    check_card, clone_repository, clone_repository_with_enrollment,
    clone_repository_with_recovery_code, compact_card_with_options, pull_repository_with_options,
    push_repository_with_options, recover_card, rotate_card_key, CardCheckReport, SyncOptions,
};
use frage::repository::{
    render_diff, validate_ref_name, MergeOutcome, PendingOperation, RebaseContinueOutcome,
    RebaseOutcome, Repository, LOCAL_DIR_NAME, STATE_FILE_NAME,
};
use frage::session::{self, DEFAULT_SESSION_TTL_SECONDS};
use frage::store::CardStore;
use frage::totp;
use frage::util::{now_unix, REPO_DIR_NAME};

#[path = "shell_cli.rs"]
mod shell_cli;

#[derive(Parser, Debug)]
#[command(
    name = "frage",
    version,
    about = "Frage — local GitHub-style encrypted repository on removable storage"
)]
struct Cli {
    /// Path to the local working repository (defaults to current directory).
    #[arg(long, global = true)]
    repository: Option<PathBuf>,
    /// Explicit typed confirmation token for physical device mode (or set
    /// FRAGE_DEVICE_CONFIRM). Device operations are refused without it.
    #[arg(long, global = true)]
    confirm_device: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Version,
    /// Initialize a local repository on the PC.
    Init {
        path: PathBuf,
    },
    /// Initialize an encrypted card repository in file, raw-image, seekable
    /// block-container or explicit physical-device mode.
    Format {
        path: PathBuf,
        /// Storage mode: file | raw | block | device.
        #[arg(long, default_value = "file")]
        mode: String,
        /// Fixed capacity in MiB for `--mode block` (sparse/preallocated) or
        /// required `--mode device`. `--mode block` without it grows on demand.
        #[arg(long)]
        preallocate_mib: Option<u64>,
        /// Explicitly allow claiming a non-blank physical device in device mode
        /// (existing data on the device will be overwritten).
        #[arg(long)]
        force_claim: bool,
    },
    /// Clone a card repository to a local working directory.
    Clone {
        card: PathBuf,
        destination: PathBuf,
        /// Clone using a recovery code instead of passphrase + TOTP.
        #[arg(long)]
        recovery_code: Option<String>,
        /// Claim a one-time device enrollment invite while cloning.
        #[arg(long)]
        enroll: Option<String>,
    },
    /// Unlock a card repository and create a local PC session.
    Unlock {
        path: PathBuf,
    },
    /// Manage repository recovery codes.
    Recovery {
        #[command(subcommand)]
        action: RecoveryAction,
    },
    /// Manage the repository passphrase.
    Passphrase {
        #[command(subcommand)]
        action: PassphraseAction,
    },
    /// Rotate the repository data key and re-encrypt existing local or card data.
    RotateKey {
        /// Local repository or card path (defaults to the local repository).
        path: Option<PathBuf>,
    },
    /// Manage enrolled devices on a card key envelope.
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
    /// Verify a local repository or card repository.
    Check {
        path: PathBuf,
    },
    /// Recover a card repository to its newest valid metadata generation.
    Recover {
        path: PathBuf,
    },
    /// Compact a card repository (or local object store with `--local`):
    /// rewrite/verify live objects and remove unreachable data.
    Compact {
        path: Option<PathBuf>,
        #[arg(long)]
        local: bool,
        /// When compacting a card, keep the previous metadata generation and
        /// the segments it references so `recover` can still fall back to it.
        #[arg(long)]
        keep_previous: bool,
    },
    /// Show local working tree status.
    Status,
    /// Stage files, directories or deletions.
    Add {
        paths: Vec<String>,
    },
    /// Create a commit from the index.
    Commit {
        #[arg(short, long)]
        message: String,
    },
    /// Show commit history.
    Log {
        reference: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Show one commit.
    Show {
        reference: String,
    },
    /// Show working changes or differences between two revisions.
    Diff {
        first: Option<String>,
        second: Option<String>,
    },
    /// Manage branches.
    Branch {
        #[command(subcommand)]
        action: BranchAction,
    },
    /// Switch to an existing branch and materialize its files.
    Switch {
        name: String,
    },
    /// Manage tags.
    Tag {
        #[command(subcommand)]
        action: TagAction,
    },
    /// Restore paths from HEAD.
    Restore {
        paths: Vec<String>,
    },
    /// Merge a source branch into a target branch (default: current branch).
    Merge {
        source: Option<String>,
        #[arg(long)]
        target: Option<String>,
        /// Continue an interactive merge after staging resolved conflicts.
        #[arg(long = "continue", conflicts_with = "abort")]
        continue_operation: bool,
        /// Abort an in-progress interactive merge.
        #[arg(long, conflicts_with = "continue_operation")]
        abort: bool,
    },
    /// Replay the current branch onto another branch, tag or commit.
    Rebase {
        upstream: Option<String>,
        /// Continue an interactive rebase after staging resolved conflicts.
        #[arg(long = "continue", conflicts_with = "abort")]
        continue_operation: bool,
        /// Abort an in-progress interactive rebase.
        #[arg(long, conflicts_with = "continue_operation")]
        abort: bool,
    },
    /// Manage card remotes.
    Remote {
        #[command(subcommand)]
        action: RemoteAction,
    },
    /// Push local branches, tags, pull requests and objects to a card remote.
    Push {
        remote: Option<String>,
        #[arg(long)]
        accept_rollback: bool,
        #[arg(long)]
        force: bool,
    },
    /// Pull new commits, objects and pull requests from a card remote.
    Pull {
        remote: Option<String>,
        #[arg(long)]
        accept_rollback: bool,
        #[arg(long)]
        force: bool,
    },
    /// Pull, then fast-forward push.
    Sync {
        remote: Option<String>,
        #[arg(long)]
        accept_rollback: bool,
        #[arg(long)]
        force: bool,
    },
    /// Manage pull requests and reviews.
    PullRequest {
        #[command(subcommand)]
        action: PullRequestAction,
    },
    /// Serve a minimal local web interface.
    Serve {
        #[arg(long, default_value_t = 7070)]
        port: u16,
        #[arg(long)]
        allow_write: bool,
        /// Required inside `frage shell` to acknowledge that serving blocks the shell.
        #[arg(long)]
        foreground: bool,
    },
    /// Watch removable drives (or explicit roots) and open `frage shell` when
    /// a Frage card is inserted.
    Watch {
        /// Scan only these roots (files or directories) instead of auto-detected
        /// removable drives. Repeatable.
        #[arg(long)]
        root: Vec<PathBuf>,
        /// Poll interval in seconds (minimum 1).
        #[arg(long, default_value_t = 2)]
        interval: u64,
        /// Scan once, launch for every currently detected card, and exit.
        #[arg(long)]
        once: bool,
        /// Print what would be launched without starting terminal windows.
        #[arg(long)]
        dry_run: bool,
        /// Suppress routine watcher status messages.
        #[arg(long)]
        quiet: bool,
    },
    /// Manage the per-user login autostart entry for `frage watch`.
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Start an interactive, Git-like shell exposing every non-blocking Frage command.
    Shell {
        /// Local repository or card path to open as the initial shell context.
        path: Option<PathBuf>,
        /// Run a shell command line and exit (repeatable, non-interactive).
        #[arg(long = "command", short = 'c', allow_hyphen_values = true)]
        commands: Vec<String>,
        /// In scripted/one-shot mode, keep running after a failed command.
        #[arg(long)]
        continue_on_error: bool,
        /// Do not load or save interactive shell history.
        #[arg(long)]
        no_history: bool,
        /// Confirm destructive shell operations without prompting.
        #[arg(long)]
        yes: bool,
        /// Emit machine-readable JSON Lines command results (non-interactive modes).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AutostartAction {
    /// Install or replace the current user's login autostart entry.
    Install,
    /// Remove the current user's login autostart entry.
    Uninstall,
    /// Show whether the current user's autostart entry is installed.
    Status,
}

#[derive(Subcommand, Debug)]
enum RecoveryAction {
    /// Generate new recovery codes, invalidating all previous codes.
    Generate {
        /// Local repository or card path (defaults to the local repository).
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 6)]
        count: usize,
    },
    /// Verify a recovery code by unlocking a local repository or card.
    Unlock {
        path: PathBuf,
        /// Recovery code (or set FRAGE_RECOVERY_CODE).
        #[arg(long)]
        code: Option<String>,
    },
    /// Show the TOTP enrollment secret after unlocking with a recovery code.
    Totp {
        /// Local repository or card path (defaults to the local repository).
        path: Option<PathBuf>,
        /// Recovery code (or set FRAGE_RECOVERY_CODE).
        #[arg(long)]
        code: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum PassphraseAction {
    /// Change the primary passphrase using the current passphrase + TOTP.
    Change {
        /// Local repository or card path (defaults to the local repository).
        path: Option<PathBuf>,
    },
    /// Reset the primary passphrase using a recovery code (no TOTP needed).
    Reset {
        /// Local repository or card path (defaults to the local repository).
        path: Option<PathBuf>,
        /// Recovery code (or set FRAGE_RECOVERY_CODE).
        #[arg(long)]
        recovery_code: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum DeviceAction {
    /// Create a short-lived one-time enrollment invite on a card.
    Invite {
        card: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long, default_value_t = 600)]
        ttl: u64,
    },
    /// List enrolled device slots, recovery slots and pending invites.
    List { card: PathBuf },
    /// Revoke one enrolled device credential slot.
    Revoke { card: PathBuf, slot_id: String },
}

#[derive(Subcommand, Debug)]
enum BranchAction {
    List,
    Create {
        name: String,
        #[arg(long)]
        start: Option<String>,
    },
    Delete {
        name: String,
    },
}

#[derive(Subcommand, Debug)]
enum TagAction {
    List,
    Create {
        name: String,
        target: Option<String>,
    },
    Delete {
        name: String,
    },
}

#[derive(Subcommand, Debug)]
enum RemoteAction {
    Add { name: String, path: PathBuf },
    List,
    Remove { name: String },
}

#[derive(Subcommand, Debug)]
enum PullRequestAction {
    Create {
        #[arg(long)]
        source: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        description: String,
    },
    List,
    Show {
        id: u64,
    },
    Comment {
        id: u64,
        #[arg(long)]
        message: String,
    },
    Review {
        id: u64,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        request_changes: bool,
        #[arg(long)]
        comment: bool,
        #[arg(long, default_value = "")]
        message: String,
    },
    Merge {
        id: u64,
    },
    Close {
        id: u64,
    },
}

pub fn run_main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let Cli {
        repository,
        confirm_device,
        command,
    } = Cli::parse();
    if let Command::Shell {
        path,
        commands,
        continue_on_error,
        no_history,
        yes,
        json,
    } = command
    {
        return shell_cli::run_shell(
            repository,
            path,
            commands,
            continue_on_error,
            no_history,
            yes,
            json,
        );
    }
    frage::device::set_process_confirmation(confirm_device.as_deref());
    dispatch_command(repository.as_deref(), command)
}

fn dispatch_command(repository: Option<&Path>, command: Command) -> Result<()> {
    match command {
        Command::Version => {
            println!("frage {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Init { path } => cmd_init(path),
        Command::Format {
            path,
            mode,
            preallocate_mib,
            force_claim,
        } => cmd_format(path, &mode, preallocate_mib, force_claim),
        Command::Clone {
            card,
            destination,
            recovery_code,
            enroll,
        } => cmd_clone(card, destination, recovery_code, enroll),
        Command::Unlock { path } => cmd_unlock(path),
        Command::Recovery { action } => cmd_recovery(repository, action),
        Command::Passphrase { action } => cmd_passphrase(repository, action),
        Command::RotateKey { path } => cmd_rotate_key(repository, path),
        Command::Device { action } => cmd_device(action),
        Command::Check { path } => cmd_check(path),
        Command::Recover { path } => cmd_recover(path),
        Command::Compact {
            path,
            local,
            keep_previous,
        } => cmd_compact(repository, path, local, keep_previous),
        Command::Status => cmd_status(repository),
        Command::Add { paths } => cmd_add(repository, paths),
        Command::Commit { message } => cmd_commit(repository, &message),
        Command::Log {
            reference,
            all,
            limit,
        } => cmd_log(repository, reference.as_deref(), all, limit),
        Command::Show { reference } => cmd_show(repository, &reference),
        Command::Diff { first, second } => {
            cmd_diff(repository, first.as_deref(), second.as_deref())
        }
        Command::Branch { action } => cmd_branch(repository, action),
        Command::Switch { name } => cmd_switch(repository, &name),
        Command::Tag { action } => cmd_tag(repository, action),
        Command::Restore { paths } => cmd_restore(repository, paths),
        Command::Merge {
            source,
            target,
            continue_operation,
            abort,
        } => cmd_merge(
            repository,
            source.as_deref(),
            target.as_deref(),
            continue_operation,
            abort,
        ),
        Command::Rebase {
            upstream,
            continue_operation,
            abort,
        } => cmd_rebase(repository, upstream.as_deref(), continue_operation, abort),
        Command::Remote { action } => cmd_remote(repository, action),
        Command::Push {
            remote,
            accept_rollback,
            force,
        } => cmd_push(repository, remote.as_deref(), accept_rollback, force),
        Command::Pull {
            remote,
            accept_rollback,
            force,
        } => cmd_pull(repository, remote.as_deref(), accept_rollback, force),
        Command::Sync {
            remote,
            accept_rollback,
            force,
        } => cmd_sync(repository, remote.as_deref(), accept_rollback, force),
        Command::PullRequest { action } => cmd_pull_request(repository, action),
        Command::Serve {
            port, allow_write, ..
        } => cmd_serve(repository, port, allow_write),
        Command::Watch {
            root,
            interval,
            once,
            dry_run,
            quiet,
        } => cmd_watch(root, interval, once, dry_run, quiet),
        Command::Autostart { action } => cmd_autostart(action),
        Command::Shell { .. } => bail!("`shell` cannot be nested inside an existing shell"),
    }
}

// ----------------------------------------------------------------------
// Input helpers
// ----------------------------------------------------------------------

static CREDENTIAL_CACHE: OnceLock<Mutex<frage::shell::CredentialCache>> = OnceLock::new();

fn credential_cache() -> &'static Mutex<frage::shell::CredentialCache> {
    CREDENTIAL_CACHE.get_or_init(|| Mutex::new(frage::shell::CredentialCache::default()))
}

fn clear_credential_cache() {
    if let Ok(mut cache) = credential_cache().lock() {
        cache.clear();
    }
}

fn cached_passphrase() -> Option<Zeroizing<String>> {
    credential_cache()
        .lock()
        .ok()
        .and_then(|mut cache| cache.passphrase())
}

fn cached_totp() -> Option<String> {
    credential_cache()
        .lock()
        .ok()
        .and_then(|mut cache| cache.totp())
        .map(|value| value.to_string())
}

fn cache_passphrase(value: &str) {
    if let Ok(mut cache) = credential_cache().lock() {
        cache.store_passphrase(value);
    }
}

fn cache_totp(value: &str) {
    if let Ok(mut cache) = credential_cache().lock() {
        cache.store_totp(value);
    }
}

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>> {
    let value = rpassword::prompt_password(prompt).context("reading hidden input")?;
    Ok(Zeroizing::new(value))
}

fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(value) = std::env::var("FRAGE_PASSPHRASE") {
        return Ok(Zeroizing::new(value));
    }
    if let Some(value) = cached_passphrase() {
        return Ok(value);
    }
    let value = prompt_secret(prompt)?;
    cache_passphrase(&value);
    Ok(value)
}

fn read_new_passphrase() -> Result<Zeroizing<String>> {
    read_confirmed_new_passphrase(
        "FRAGE_PASSPHRASE",
        "New repository passphrase (minimum 12 characters): ",
        "Repeat repository passphrase: ",
    )
}

fn read_confirmed_new_passphrase(
    env_name: &str,
    prompt: &str,
    repeat_prompt: &str,
) -> Result<Zeroizing<String>> {
    if let Ok(value) = std::env::var(env_name) {
        if value.chars().count() < 12 {
            bail!("{env_name} must be at least 12 characters");
        }
        return Ok(Zeroizing::new(value));
    }
    let first = prompt_secret(prompt)?;
    if first.chars().count() < 12 {
        bail!("passphrase must be at least 12 characters");
    }
    let second = prompt_secret(repeat_prompt)?;
    if *first != *second {
        bail!("passphrases do not match");
    }
    Ok(first)
}

fn read_new_passphrase_from_env() -> Result<Zeroizing<String>> {
    read_confirmed_new_passphrase(
        "FRAGE_NEW_PASSPHRASE",
        "New repository passphrase (minimum 12 characters): ",
        "Repeat new repository passphrase: ",
    )
}

/// Passphrase to protect the rotated data key. If FRAGE_NEW_PASSPHRASE is not
/// set, the current passphrase is kept.
fn read_rotation_passphrase(current: &str) -> Result<Zeroizing<String>> {
    if let Ok(value) = std::env::var("FRAGE_NEW_PASSPHRASE") {
        if value.chars().count() < 12 {
            bail!("FRAGE_NEW_PASSPHRASE must be at least 12 characters");
        }
        return Ok(Zeroizing::new(value));
    }
    Ok(Zeroizing::new(current.to_string()))
}

fn read_totp_code(prompt: &str) -> Result<String> {
    if let Ok(value) = std::env::var("FRAGE_TOTP") {
        return Ok(value);
    }
    if let Some(value) = cached_totp() {
        return Ok(value);
    }
    let value = prompt_secret(prompt)?.to_string();
    cache_totp(&value);
    Ok(value)
}

fn read_code(flag: Option<String>, env_name: &str, flag_name: &str) -> Result<String> {
    if let Some(value) = flag {
        return Ok(value);
    }
    if let Ok(value) = std::env::var(env_name) {
        if !value.trim().is_empty() {
            return Ok(value);
        }
    }
    bail!("missing {flag_name} (pass the flag or set {env_name})")
}

fn read_optional_code(flag: Option<String>, env_name: &str) -> Option<String> {
    if let Some(value) = flag {
        return Some(value);
    }
    std::env::var(env_name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

enum RepoLocation {
    Local(PathBuf),
    Card(PathBuf),
}

fn classify_repo_path(repository: Option<&Path>, path: Option<&Path>) -> Result<RepoLocation> {
    match path {
        Some(path) => {
            if path.join(LOCAL_DIR_NAME).join(STATE_FILE_NAME).is_file() {
                Ok(RepoLocation::Local(path.to_path_buf()))
            } else {
                Ok(RepoLocation::Card(path.to_path_buf()))
            }
        }
        None => Ok(RepoLocation::Local(local_root(repository)?)),
    }
}

fn local_root(repository: Option<&Path>) -> Result<PathBuf> {
    match repository {
        Some(path) => Ok(path.to_path_buf()),
        None => std::env::current_dir().context("getting current directory"),
    }
}

fn open_local(repository: Option<&Path>) -> Result<Repository> {
    let root = local_root(repository)?;
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    Repository::open(&root, &passphrase, &code, now_unix())
}

fn resolve_remote(repo: &Repository, requested: Option<&str>) -> Result<(String, String)> {
    let name = match requested {
        Some(name) => name.to_string(),
        None => {
            if repo.state.remotes.contains_key("sd") {
                "sd".to_string()
            } else if repo.state.remotes.len() == 1 {
                repo.state.remotes.keys().next().unwrap().clone()
            } else if repo.state.remotes.is_empty() {
                bail!("no remote configured; use `frage remote add sd <card-path>`");
            } else {
                bail!(
                    "multiple remotes configured; specify one of: {}",
                    repo.state
                        .remotes
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    };
    let path = repo
        .state
        .remotes
        .get(&name)
        .cloned()
        .ok_or_else(|| anyhow!("remote does not exist: {name}"))?;
    Ok((name, path))
}

fn print_totp_enrollment(secret: &[u8]) -> Result<()> {
    println!();
    println!("Frage first-time TOTP enrollment");
    println!("Add this secret to your authenticator app before continuing:");
    println!("  Secret: {}", totp::encode_secret(secret));
    println!("  URI:    {}", totp::otpauth_uri("Frage:card", secret));
    println!();
    println!("The TOTP secret is shown once. It is stored only encrypted under the");
    println!("repository data key. Losing both passphrase and TOTP enrollment means");
    println!("the repository cannot be unlocked.");
    println!();
    Ok(())
}

fn confirm_totp(secret: &[u8], prompt: &str) -> Result<String> {
    let code = read_totp_code(prompt)?;
    if !totp::verify(secret, &code, now_unix())? {
        bail!("TOTP code did not verify; initialization aborted");
    }
    Ok(code)
}

// ----------------------------------------------------------------------
// Init / format / clone / unlock / check / recover
// ----------------------------------------------------------------------

fn cmd_init(path: PathBuf) -> Result<()> {
    let passphrase = read_new_passphrase()?;
    let secret = totp::generate_secret();
    print_totp_enrollment(&secret[..])?;
    let code = confirm_totp(
        &secret[..],
        "Enter the current 6-digit TOTP code to confirm enrollment: ",
    )?;
    let repo =
        Repository::initialize_local(&path, &passphrase, &secret[..], KdfConfig::generate())?;
    // Verify immediate unlock works (also checks clock window).
    Repository::open(&path, &passphrase, &code, now_unix())?;
    println!("Initialized local Frage repository.");
    println!("  Repository ID: {}", repo.state.repo_id);
    println!("  Directory:     {}", path.display());
    println!("  Branch:        {}", repo.state.head);
    Ok(())
}

fn confirm_device_token(info: &frage::device::DeviceInfo) -> Result<String> {
    let expected = info.confirmation_token();
    if let Some(provided) = frage::device::provided_confirmation() {
        return Ok(provided);
    }
    println!();
    println!("Type this exact confirmation token to authorize the physical device:");
    println!("  {expected}");
    print!("Confirmation token: ");
    std::io::Write::flush(&mut std::io::stdout()).context("flushing device prompt")?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("reading device confirmation token")?;
    let token = line.trim().to_string();
    if token != expected {
        bail!("device confirmation token did not match; refusing to touch the device");
    }
    Ok(token)
}

fn cmd_format(
    path: PathBuf,
    mode: &str,
    preallocate_mib: Option<u64>,
    force_claim: bool,
) -> Result<()> {
    if !matches!(mode, "file" | "raw" | "block" | "device") {
        bail!("unsupported storage mode '{mode}' (expected 'file', 'raw', 'block' or 'device')");
    }
    if preallocate_mib.is_some() && mode != "block" && mode != "device" {
        bail!("--preallocate-mib is only valid with --mode block or --mode device");
    }
    if force_claim && mode != "device" {
        bail!("--force-claim is only valid with --mode device");
    }
    if mode == "device" && preallocate_mib.is_none() {
        bail!("--mode device requires an explicit non-zero --preallocate-mib capacity");
    }

    // Preflight the target before prompting for or displaying credentials.
    // These checks are read-only and never create repository files.
    match mode {
        "file" => {
            CardStore::preflight_initialize_file(&path)?;
        }
        "raw" => {
            frage::raw::RawImage::preflight_create_target(&path)?;
        }
        "block" => {
            frage::block::BlockContainer::preflight_create_target(&path, preallocate_mib)?;
        }
        "device" => {}
        _ => unreachable!(),
    }

    let device_info = if mode == "device" {
        Some(frage::device::inspect_device(&path)?)
    } else {
        None
    };
    if let Some(info) = &device_info {
        println!();
        println!("Physical device selected for Frage container initialization");
        println!("  Device: {}", info.path.display());
        println!(
            "  Size:   {} bytes ({} MiB)",
            info.size_bytes,
            info.size_mib()
        );
        println!("  Model:  {}", info.model);
        println!("  Serial: {}", info.serial);
        if let Some(mib) = preallocate_mib {
            let requested = mib
                .checked_mul(1024 * 1024)
                .ok_or_else(|| anyhow!("device container capacity is too large"))?;
            if requested > info.size_bytes {
                bail!(
                    "requested container capacity {mib} MiB exceeds probed device size {} MiB",
                    info.size_mib()
                );
            }
        }
    }
    let device_token = match &device_info {
        Some(info) => Some(confirm_device_token(info)?),
        None => None,
    };
    if mode == "device" {
        let capacity_mib =
            preallocate_mib.ok_or_else(|| anyhow!("device mode requires --preallocate-mib"))?;
        let token = device_token
            .as_deref()
            .ok_or_else(|| anyhow!("missing device confirmation token"))?;
        let authorized =
            frage::device::authorize_new_container(&path, capacity_mib, Some(token), force_claim)?;
        if let Some(info) = &device_info {
            info.ensure_matches(&authorized)?;
        }
    }

    let passphrase = read_new_passphrase()?;
    let secret = totp::generate_secret();
    println!();
    println!("Frage first-time TOTP enrollment");
    match mode {
        "file" => {
            let repo_dir = if path.file_name().and_then(|name| name.to_str()) == Some(REPO_DIR_NAME)
            {
                path.clone()
            } else {
                path.join(REPO_DIR_NAME)
            };
            println!("Repository directory: {}", repo_dir.display());
        }
        "raw" => println!("Raw image file: {}", path.display()),
        "block" => {
            println!("Block container file: {}", path.display());
            match preallocate_mib {
                Some(mib) => println!("Container capacity:   {mib} MiB (preallocated)"),
                None => println!("Container capacity:   grows on demand"),
            }
        }
        "device" => {
            let info = device_info
                .as_ref()
                .ok_or_else(|| anyhow!("missing physical device inspection result"))?;
            println!("Block container on device: {}", info.path.display());
            println!(
                "Container capacity: {} MiB (existing device data will be overwritten)",
                preallocate_mib.unwrap_or_default()
            );
        }
        _ => unreachable!(),
    }
    print_totp_enrollment(&secret[..])?;
    let code = confirm_totp(
        &secret[..],
        "Enter the current 6-digit TOTP code to confirm enrollment: ",
    )?;
    let store = match mode {
        "file" => CardStore::initialize(&path, &passphrase, &secret[..], KdfConfig::generate())?,
        "raw" => CardStore::initialize_raw(&path, &passphrase, &secret[..], KdfConfig::generate())?,
        "block" => CardStore::initialize_block(
            &path,
            preallocate_mib,
            &passphrase,
            &secret[..],
            KdfConfig::generate(),
        )?,
        "device" => {
            let capacity_mib =
                preallocate_mib.ok_or_else(|| anyhow!("device mode requires --preallocate-mib"))?;
            let token = device_token.unwrap_or_default();
            CardStore::initialize_device(
                &path,
                capacity_mib,
                force_claim,
                &passphrase,
                &secret[..],
                KdfConfig::generate(),
                |_| Ok(token.clone()),
            )?
        }
        _ => unreachable!(),
    };
    let unlocked = store.unlock(&passphrase, &code, now_unix())?;
    println!("Initialized Frage card repository.");
    println!("  Repository ID: {}", store.envelope.repo_id);
    if let Some(info) = store.block_info() {
        let info = info?;
        println!("  Container:     {}", info.path.display());
        if info.is_device {
            println!("  Storage mode:  device block container");
        } else if info.capacity_mib.is_some() {
            println!("  Storage mode:  block container (preallocated)");
        } else {
            println!("  Storage mode:  block container (auto-growing)");
        }
        if let Some(capacity) = info.capacity_mib {
            println!("  Capacity:      {capacity} MiB");
        }
        println!("  Generation:    {}", unlocked.superblock.generation);
        println!("  Container gen: {}", info.generation);
    } else if let Some(image) = store.raw_image_path() {
        println!("  Image file:    {}", image.display());
        println!("  Storage mode:  raw image");
        println!("  Generation:    {}", unlocked.superblock.generation);
    } else {
        println!("  Directory:     {}", store.repo_dir.display());
        println!("  Storage mode:  file");
        println!("  Generation:    {}", unlocked.superblock.generation);
    }
    println!();
    println!(
        "Next: `frage clone {} <local-directory>` to create the PC working clone.",
        path.display()
    );
    Ok(())
}

fn print_clone_report(report: &frage::remote::CloneReport, destination: &Path) {
    let repo = &report.repository;
    println!("Cloned Frage repository.");
    println!("  Repository ID:     {}", repo.state.repo_id);
    println!("  Working directory: {}", destination.display());
    println!("  Head branch:       {}", repo.state.head);
    println!("  Objects fetched:   {}", report.objects_fetched);
    println!("  Card generation:   {}", report.generation);
    println!("  Card remote:       sd");
}

fn print_totp_secret(secret: &[u8]) {
    println!();
    println!("Repository TOTP secret (shown once; add it to your authenticator):");
    println!("  Secret: {}", totp::encode_secret(secret));
    println!("  URI:    {}", totp::otpauth_uri("Frage:card", secret));
    println!();
}

fn cmd_clone(
    card: PathBuf,
    destination: PathBuf,
    recovery_code: Option<String>,
    enroll: Option<String>,
) -> Result<()> {
    let recovery_code = read_optional_code(recovery_code, "FRAGE_RECOVERY_CODE");
    let enroll = read_optional_code(enroll, "FRAGE_ENROLLMENT_CODE");
    if recovery_code.is_some() && enroll.is_some() {
        bail!("use either --recovery-code or --enroll, not both");
    }
    let now = now_unix();
    if let Some(invite) = enroll {
        let device_passphrase = read_confirmed_new_passphrase(
            "FRAGE_NEW_PASSPHRASE",
            "New device passphrase (minimum 12 characters): ",
            "Repeat new device passphrase: ",
        )?;
        let report = clone_repository_with_enrollment(
            &card,
            &destination,
            &invite,
            &device_passphrase,
            now,
            KdfConfig::generate,
        )?;
        print_clone_report(&report.clone, &destination);
        println!("  Device slot:       {}", report.slot.id);
        println!("  Device label:      {}", report.slot.label);
        println!();
        println!("This PC can now unlock with its device passphrase + TOTP.");
        print_totp_secret(&report.totp_secret);
        return Ok(());
    }
    if let Some(code) = recovery_code {
        let report = clone_repository_with_recovery_code(&card, &destination, &code, now)?;
        print_clone_report(&report, &destination);
        println!();
        println!("Cloned using a recovery code. The local envelope still has the card's");
        println!("primary passphrase; use `frage passphrase reset` with a recovery code");
        println!("to set a new passphrase for this card.");
        return Ok(());
    }
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let report = clone_repository(&card, &destination, &passphrase, &code, now)?;
    print_clone_report(&report, &destination);
    Ok(())
}

fn cmd_recovery(repository: Option<&Path>, action: RecoveryAction) -> Result<()> {
    let now = now_unix();
    match action {
        RecoveryAction::Generate { path, count } => {
            let codes = match classify_repo_path(repository, path.as_deref())? {
                RepoLocation::Local(root) => {
                    let passphrase = read_passphrase("Repository passphrase: ")?;
                    let code = read_totp_code("Current 6-digit TOTP code: ")?;
                    let mut repo = Repository::open(&root, &passphrase, &code, now)?;
                    repo.generate_recovery_codes(count, now, KdfConfig::generate)?
                }
                RepoLocation::Card(card) => {
                    let passphrase = read_passphrase("Repository passphrase: ")?;
                    let code = read_totp_code("Current 6-digit TOTP code: ")?;
                    let mut store = CardStore::open(&card)?;
                    store.generate_recovery_codes(
                        &passphrase,
                        &code,
                        count,
                        now,
                        KdfConfig::generate,
                    )?
                }
            };
            println!("Generated {} recovery code(s).", codes.len());
            println!(
                "Each code unlocks without TOTP until new codes are generated, and all are shown only now."
            );
            println!(
                "Generating new codes invalidates every previous recovery code in this envelope."
            );
            println!();
            for code in codes {
                println!("{code}");
            }
            Ok(())
        }
        RecoveryAction::Unlock { path, code } => {
            let code = read_code(code, "FRAGE_RECOVERY_CODE", "--code")?;
            match classify_repo_path(repository, Some(&path))? {
                RepoLocation::Local(root) => {
                    let repo = Repository::open_with_recovery_code(&root, &code, now)?;
                    println!("Recovery code accepted for local repository.");
                    println!("  Repository ID:   {}", repo.state.repo_id);
                    println!("  Head branch:     {}", repo.state.head);
                    println!(
                        "  Data key check:  {}",
                        frage::envelope::key_check_value(&repo.data_key)
                    );
                }
                RepoLocation::Card(card) => {
                    let store = CardStore::open(&card)?;
                    let unlocked = store.unlock_with_recovery_code(&code, now)?;
                    println!("Recovery code accepted for card repository.");
                    println!("  Repository ID:   {}", store.envelope.repo_id);
                    println!("  Generation:      {}", unlocked.superblock.generation);
                    println!(
                        "  Data key check:  {}",
                        frage::envelope::key_check_value(&unlocked.data_key)
                    );
                }
            }
            Ok(())
        }
        RecoveryAction::Totp { path, code } => {
            let code = read_code(code, "FRAGE_RECOVERY_CODE", "--code")?;
            let secret = match classify_repo_path(repository, path.as_deref())? {
                RepoLocation::Local(root) => {
                    Repository::open_with_recovery_code(&root, &code, now)?.decrypt_totp_secret()?
                }
                RepoLocation::Card(card) => {
                    let store = CardStore::open(&card)?;
                    let unlocked = store.unlock_with_recovery_code(&code, now)?;
                    unlocked
                        .store
                        .envelope
                        .decrypt_totp_secret(&unlocked.data_key)?
                }
            };
            print_totp_secret(&secret);
            Ok(())
        }
    }
}

fn cmd_passphrase(repository: Option<&Path>, action: PassphraseAction) -> Result<()> {
    let now = now_unix();
    match action {
        PassphraseAction::Change { path } => {
            let old_passphrase = read_passphrase("Current repository passphrase: ")?;
            let totp_code = read_totp_code("Current 6-digit TOTP code: ")?;
            let new_passphrase = read_new_passphrase_from_env()?;
            match classify_repo_path(repository, path.as_deref())? {
                RepoLocation::Local(root) => {
                    let mut repo = Repository::open(&root, &old_passphrase, &totp_code, now)?;
                    repo.change_passphrase(
                        &old_passphrase,
                        &totp_code,
                        &new_passphrase,
                        now,
                        KdfConfig::generate(),
                    )?;
                }
                RepoLocation::Card(card) => {
                    let mut store = CardStore::open(&card)?;
                    store.change_passphrase(
                        &old_passphrase,
                        &totp_code,
                        &new_passphrase,
                        now,
                        KdfConfig::generate(),
                    )?;
                }
            }
            println!(
                "Passphrase changed. Recovery codes, device slots and TOTP secret were preserved."
            );
            Ok(())
        }
        PassphraseAction::Reset {
            path,
            recovery_code,
        } => {
            let recovery_code = read_code(recovery_code, "FRAGE_RECOVERY_CODE", "--recovery-code")?;
            let new_passphrase = read_new_passphrase_from_env()?;
            match classify_repo_path(repository, path.as_deref())? {
                RepoLocation::Local(root) => {
                    let mut repo = Repository::open_with_recovery_code(&root, &recovery_code, now)?;
                    repo.reset_passphrase_with_recovery_code(
                        &recovery_code,
                        &new_passphrase,
                        now,
                        KdfConfig::generate(),
                    )?;
                }
                RepoLocation::Card(card) => {
                    let mut store = CardStore::open(&card)?;
                    store.reset_passphrase_with_recovery_code(
                        &recovery_code,
                        &new_passphrase,
                        now,
                        KdfConfig::generate(),
                    )?;
                }
            }
            println!("Passphrase reset using a recovery code.");
            println!("The old passphrase no longer unlocks the primary slot; recovery codes and devices are unchanged.");
            Ok(())
        }
    }
}

fn cmd_rotate_key(repository: Option<&Path>, path: Option<PathBuf>) -> Result<()> {
    let old_passphrase = read_passphrase("Current repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let new_passphrase = read_rotation_passphrase(&old_passphrase)?;
    let now = now_unix();
    match classify_repo_path(repository, path.as_deref())? {
        RepoLocation::Local(root) => {
            let mut repo = Repository::open(&root, &old_passphrase, &code, now)?;
            let report = repo.rotate_data_key(&new_passphrase, KdfConfig::generate())?;
            println!("Rotated local repository data key.");
            println!("  Repository ID:          {}", report.repo_id);
            println!("  Objects re-encrypted:   {}", report.objects_reencrypted);
            println!("  Device slots cleared:   {}", report.device_slots_removed);
            println!(
                "  Recovery codes cleared: {}",
                report.recovery_codes_removed
            );
            println!(
                "  Enrollment invites cleared: {}",
                report.enrollment_grants_removed
            );
        }
        RepoLocation::Card(card) => {
            let report = rotate_card_key(
                &card,
                &old_passphrase,
                &code,
                &new_passphrase,
                now,
                KdfConfig::generate(),
            )?;
            println!(
                "Rotated card repository data key to generation {}.",
                report.generation
            );
            println!("  Repository ID:          {}", report.repository_id);
            println!("  Objects re-encrypted:   {}", report.objects_reencrypted);
            println!("  Chunks re-encrypted:    {}", report.chunks_reencrypted);
            println!("  Segments written:       {}", report.segments_written);
            println!("  Old segments removed:   {}", report.segments_removed);
            println!(
                "  Old metadata files removed: {}",
                report.metadata_files_removed
            );
            println!(
                "  Stale partials removed: {}",
                report.stale_partials_removed
            );
            println!("  Device slots cleared:   {}", report.device_slots_removed);
            println!(
                "  Recovery codes cleared: {}",
                report.recovery_codes_removed
            );
            println!(
                "  Enrollment invites cleared: {}",
                report.enrollment_grants_removed
            );
        }
    }
    println!("Object IDs and refs are unchanged.");
    println!(
        "The envelope now uses the new data key; old recovery codes, device credentials and enrollment invites are invalid."
    );
    Ok(())
}

fn cmd_device(action: DeviceAction) -> Result<()> {
    let now = now_unix();
    match action {
        DeviceAction::Invite { card, label, ttl } => {
            if ttl == 0 || ttl > 86_400 {
                bail!("enrollment invite lifetime must be between 1 and 86400 seconds");
            }
            let passphrase = read_passphrase("Repository passphrase: ")?;
            let code = read_totp_code("Current 6-digit TOTP code: ")?;
            let mut store = CardStore::open(&card)?;
            let invite = store.create_enrollment_grant(
                &passphrase,
                &code,
                &label,
                ttl,
                now,
                KdfConfig::generate,
            )?;
            println!("Enrollment invite created for device '{label}'.");
            println!("  Invite code: {invite}");
            println!(
                "  Expires at:  {} (unix time, in {} seconds)",
                now + ttl,
                ttl
            );
            println!(
                "  This one-time code is consumed by `frage clone <card> <dir> --enroll <code>`."
            );
            Ok(())
        }
        DeviceAction::List { card } => {
            let passphrase = read_passphrase("Repository passphrase: ")?;
            let code = read_totp_code("Current 6-digit TOTP code: ")?;
            let store = CardStore::open(&card)?;
            let _unlocked = store.unlock(&passphrase, &code, now)?;
            let envelope = &store.envelope;
            println!("Key envelope for repository {}", envelope.repo_id);
            println!("  Primary passphrase slot: present");
            println!("  Device slots:            {}", envelope.device_slots.len());
            for slot in &envelope.device_slots {
                println!(
                    "    - {}  label='{}'  created_at={}",
                    slot.id, slot.label, slot.created_at
                );
            }
            println!(
                "  Recovery code slots:     {}",
                envelope.recovery_codes.len()
            );
            let pending: Vec<_> = envelope
                .enrollment_grants
                .iter()
                .filter(|grant| grant.expires_at > now)
                .collect();
            println!("  Pending invites:         {}", pending.len());
            for grant in pending {
                println!(
                    "    - {}  label='{}'  expires_at={}",
                    grant.id, grant.label, grant.expires_at
                );
            }
            Ok(())
        }
        DeviceAction::Revoke { card, slot_id } => {
            let passphrase = read_passphrase("Repository passphrase: ")?;
            let code = read_totp_code("Current 6-digit TOTP code: ")?;
            let mut store = CardStore::open(&card)?;
            store.revoke_device(&passphrase, &code, &slot_id, now)?;
            println!("Revoked device slot {slot_id}.");
            println!("That device passphrase can no longer unlock the card envelope; the");
            println!(
                "primary passphrase and other slots remain. Already-copied data cannot be erased."
            );
            Ok(())
        }
    }
}

fn cmd_unlock(path: PathBuf) -> Result<()> {
    let store = CardStore::open(&path)?;
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let now = now_unix();
    let unlocked = store.unlock(&passphrase, &code, now)?;
    let state_dir = session::default_state_dir()?;
    let new_session = session::create_session(
        &state_dir,
        &store.envelope.repo_id,
        DEFAULT_SESSION_TTL_SECONDS,
        "local PC session",
        now,
    )?;
    println!("Unlocked Frage card repository.");
    println!("  Repository ID:  {}", store.envelope.repo_id);
    println!("  Directory:      {}", store.repo_dir.display());
    println!("  Generation:     {}", unlocked.superblock.generation);
    println!(
        "  Session file:   {}",
        state_dir.join("sessions.json").display()
    );
    println!(
        "  Session expires: {} (unix time)",
        new_session.record.expires_at
    );
    println!("  Session token:  {}", new_session.token);
    println!();
    println!(
        "The session token is stored only on this PC (hashed). It is not written to the card."
    );
    Ok(())
}

fn cmd_check(path: PathBuf) -> Result<()> {
    let local_meta = path.join(LOCAL_DIR_NAME).join(STATE_FILE_NAME);
    if local_meta.is_file() {
        let passphrase = read_passphrase("Repository passphrase: ")?;
        let code = read_totp_code("Current 6-digit TOTP code: ")?;
        let repo = Repository::open(&path, &passphrase, &code, now_unix())?;
        let report = repo.check_local()?;
        println!("Local repository check passed.");
        println!("  Repository ID:   {}", report.repo_id);
        println!("  Objects checked: {}", report.objects_checked);
        println!("  Branches:        {}", report.branches_checked);
        println!("  Tags:            {}", report.tags_checked);
        println!("  Index entries:   {}", report.index_entries);
        println!("  Pull requests:   {}", report.pull_requests);
        return Ok(());
    }
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let report = check_card(&path, &passphrase, &code, now_unix())?;
    print_card_check(&report);
    Ok(())
}

fn print_card_check(report: &CardCheckReport) {
    println!("Card repository check passed.");
    println!("  Repository ID:          {}", report.repository_id);
    println!("  Generation:             {}", report.generation);
    println!(
        "  Key envelope copies:    {}",
        report.key_envelope_copies_checked
    );
    println!(
        "  Superblock copies:      {}",
        report.superblock_copies_checked
    );
    println!(
        "  Metadata copies:        {}",
        report.metadata_copies_checked
    );
    println!("  Objects checked:        {}", report.objects_checked);
    println!("  Chunks checked:         {}", report.chunks_checked);
}

fn cmd_recover(path: PathBuf) -> Result<()> {
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let report = recover_card(&path, &passphrase, &code, now_unix())?;
    println!(
        "Recovered card repository to generation {}.",
        report.generation
    );
    println!("  Metadata repaired:   {}", report.metadata_repaired);
    println!("  Superblocks repaired: {}", report.superblocks_repaired);
    println!(
        "  Key envelopes repaired: {}",
        report.key_envelopes_repaired
    );
    Ok(())
}

fn cmd_compact(
    repository: Option<&Path>,
    path: Option<PathBuf>,
    local: bool,
    keep_previous: bool,
) -> Result<()> {
    if local {
        let root = match path {
            Some(path) => path,
            None => local_root(repository)?,
        };
        let mut repo = open_local(Some(&root))?;
        let report = repo.compact_local()?;
        println!("Compacted local object store.");
        println!("  Objects before:  {}", report.objects_before);
        println!("  Objects kept:    {}", report.objects_kept);
        println!("  Objects removed: {}", report.objects_removed);
        return Ok(());
    }
    let path = path
        .or_else(|| repository.map(Path::to_path_buf))
        .ok_or_else(|| {
            anyhow!("compact needs a card path (or --local for the local object store)")
        })?;
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let report = compact_card_with_options(&path, &passphrase, &code, now_unix(), keep_previous)?;
    println!(
        "Compacted card repository to generation {}.",
        report.generation
    );
    println!("  Objects before:         {}", report.objects_before);
    println!("  Objects kept:           {}", report.objects_kept);
    println!("  Objects removed:        {}", report.objects_removed);
    println!("  Chunks before:          {}", report.chunks_before);
    println!("  Chunks kept:            {}", report.chunks_kept);
    println!("  Chunks removed:         {}", report.chunks_removed);
    println!("  Segments before:        {}", report.segments_before);
    println!("  Segments written:       {}", report.segments_written);
    println!("  Old segments removed:   {}", report.segments_removed);
    println!(
        "  Old metadata files removed: {}",
        report.metadata_files_removed
    );
    println!(
        "  Stale partials removed: {}",
        report.stale_partials_removed
    );
    if keep_previous {
        println!("  Previous generation kept for recovery fallback.");
    }
    Ok(())
}

// ----------------------------------------------------------------------
// Local commands
// ----------------------------------------------------------------------

fn cmd_status(repository: Option<&Path>) -> Result<()> {
    let repo = open_local(repository)?;
    let status = repo.status()?;
    println!("On branch {}", status.branch);
    match &status.head_commit {
        Some(id) => println!("HEAD commit: {id}"),
        None => println!("No commits yet"),
    }
    if status.staged.is_empty() && status.unstaged.is_empty() && status.untracked.is_empty() {
        println!("Working tree clean.");
        print_pending_operation(repo.pending_operation());
        return Ok(());
    }
    if !status.staged.is_empty() {
        println!("\nChanges staged for commit:");
        for change in status.staged {
            println!("  {} {}", change_marker(change.status), change.path);
        }
    }
    if !status.unstaged.is_empty() {
        println!("\nChanges not staged:");
        for change in status.unstaged {
            println!("  {} {}", change_marker(change.status), change.path);
        }
    }
    if !status.untracked.is_empty() {
        println!("\nUntracked files:");
        for path in status.untracked {
            println!("  ? {path}");
        }
    }
    print_pending_operation(repo.pending_operation());
    Ok(())
}

fn print_pending_operation(pending: Option<&PendingOperation>) {
    let Some(pending) = pending else {
        return;
    };
    let title = match pending.kind() {
        "merge" => "Merge",
        _ => "Rebase",
    };
    println!("\n{title} in progress.");
    let conflicts = pending.conflict_paths();
    if conflicts.is_empty() {
        println!(
            "All conflicts resolved. Run `frage {} --continue` to finish or `frage {} --abort` to cancel.",
            pending.kind(),
            pending.kind()
        );
    } else {
        println!("Unresolved conflicts:");
        for path in conflicts {
            println!("  U {path}");
        }
        println!(
            "Resolve markers, stage each path with `frage add <path>`, then run `frage {} --continue` (or `frage {} --abort`).",
            pending.kind(),
            pending.kind()
        );
    }
}

fn change_marker(status: &str) -> char {
    match status {
        "added" => 'A',
        "deleted" => 'D',
        _ => 'M',
    }
}

fn cmd_add(repository: Option<&Path>, paths: Vec<String>) -> Result<()> {
    let mut repo = open_local(repository)?;
    let count = repo.add_paths(&paths)?;
    println!("Staged {count} path(s).");
    Ok(())
}

fn cmd_commit(repository: Option<&Path>, message: &str) -> Result<()> {
    let mut repo = open_local(repository)?;
    let author = default_author();
    let id = repo.commit(message, &author)?;
    println!(
        "[{} {}] {}",
        repo.state.head,
        &id[..12.min(id.len())],
        message.lines().next().unwrap_or("")
    );
    Ok(())
}

fn cmd_log(
    repository: Option<&Path>,
    reference: Option<&str>,
    all: bool,
    limit: usize,
) -> Result<()> {
    let repo = open_local(repository)?;
    let entries = repo.history(reference, all, limit)?;
    if entries.is_empty() {
        println!("No commits yet.");
        return Ok(());
    }
    for entry in entries {
        let short = &entry.id[..12.min(entry.id.len())];
        let first_line = entry.commit.message.lines().next().unwrap_or("");
        let parents = if entry.commit.parents.is_empty() {
            String::new()
        } else {
            format!(
                " (parents: {})",
                entry
                    .commit
                    .parents
                    .iter()
                    .map(|p| &p[..7.min(p.len())])
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        };
        println!(
            "{} {} {} {}{}",
            short, entry.commit.timestamp, entry.commit.author, first_line, parents
        );
    }
    Ok(())
}

fn cmd_show(repository: Option<&Path>, reference: &str) -> Result<()> {
    let repo = open_local(repository)?;
    let (id, commit) = repo.show(reference)?;
    println!("commit {id}");
    println!("Tree: {}", commit.tree);
    if !commit.parents.is_empty() {
        println!("Parents: {}", commit.parents.join(" "));
    }
    println!("Author: {} <{}>", commit.author, commit.timestamp);
    println!();
    println!("{}", commit.message);
    Ok(())
}

fn cmd_diff(repository: Option<&Path>, first: Option<&str>, second: Option<&str>) -> Result<()> {
    let repo = open_local(repository)?;
    let diffs = match (first, second) {
        (None, None) => repo.diff_working()?,
        (Some(a), Some(b)) => repo.diff_snapshots(a, b)?,
        _ => bail!("diff expects either no arguments (working diff) or two revisions"),
    };
    print!("{}", render_diff(&diffs));
    Ok(())
}

fn cmd_branch(repository: Option<&Path>, action: BranchAction) -> Result<()> {
    let mut repo = open_local(repository)?;
    match action {
        BranchAction::List => {
            for (name, commit) in &repo.state.branches {
                let marker = if *name == repo.state.head { "*" } else { " " };
                println!("{marker} {} {}", name, &commit[..12.min(commit.len())]);
            }
            if repo.state.branches.is_empty() {
                println!("No branches yet (unborn: {}).", repo.state.head);
            }
        }
        BranchAction::Create { name, start } => {
            validate_ref_name(&name)?;
            repo.create_branch(&name, start.as_deref())?;
            println!("Created branch {name}.");
        }
        BranchAction::Delete { name } => {
            repo.delete_branch(&name)?;
            println!("Deleted branch {name}.");
        }
    }
    Ok(())
}

fn cmd_switch(repository: Option<&Path>, name: &str) -> Result<()> {
    let mut repo = open_local(repository)?;
    repo.switch_branch(name)?;
    println!("Switched to branch {name}.");
    Ok(())
}

fn cmd_tag(repository: Option<&Path>, action: TagAction) -> Result<()> {
    let mut repo = open_local(repository)?;
    match action {
        TagAction::List => {
            for (name, commit) in &repo.state.tags {
                println!("{} {}", name, &commit[..12.min(commit.len())]);
            }
            if repo.state.tags.is_empty() {
                println!("No tags.");
            }
        }
        TagAction::Create { name, target } => {
            validate_ref_name(&name)?;
            let commit = repo.create_tag(&name, target.as_deref())?;
            println!("Created tag {name} -> {}", &commit[..12.min(commit.len())]);
        }
        TagAction::Delete { name } => {
            repo.delete_tag(&name)?;
            println!("Deleted tag {name}.");
        }
    }
    Ok(())
}

fn cmd_restore(repository: Option<&Path>, paths: Vec<String>) -> Result<()> {
    let mut repo = open_local(repository)?;
    let count = repo.restore_paths(&paths)?;
    println!("Restored {count} path(s) from HEAD.");
    Ok(())
}

fn cmd_merge(
    repository: Option<&Path>,
    source: Option<&str>,
    target: Option<&str>,
    continue_operation: bool,
    abort: bool,
) -> Result<()> {
    let mut repo = open_local(repository)?;
    if continue_operation {
        let commit = repo.merge_continue()?;
        println!("Merge completed: {}", &commit[..12.min(commit.len())]);
        return Ok(());
    }
    if abort {
        repo.merge_abort()?;
        println!("Merge aborted.");
        return Ok(());
    }
    let source = source
        .ok_or_else(|| anyhow!("merge requires a source branch (or `--continue` / `--abort`)"))?;
    let target = target
        .map(|s| s.to_string())
        .unwrap_or_else(|| repo.state.head.clone());
    let message = format!("Merge branch '{source}' into '{target}'");
    let author = default_author();
    match repo.merge_branches_interactive(source, &target, &author, &message)? {
        MergeOutcome::UpToDate => println!("Already up to date."),
        MergeOutcome::FastForward { commit } => {
            println!(
                "Fast-forward {target} to {}",
                &commit[..12.min(commit.len())]
            );
        }
        MergeOutcome::Merged { commit } => {
            println!(
                "Merged {source} into {target}: {}",
                &commit[..12.min(commit.len())]
            );
        }
        MergeOutcome::Conflict { paths } => {
            if repo.has_pending_operation() {
                eprintln!("Merge stopped with conflicts in: {}", paths.join(", "));
                eprintln!(
                    "Resolve the conflict markers in those files, stage each resolved path with `frage add <path>`, then run `frage merge --continue` (or `frage merge --abort`)."
                );
            }
            bail!("merge conflicts: {}", paths.join(", "))
        }
    }
    Ok(())
}

fn cmd_rebase(
    repository: Option<&Path>,
    upstream: Option<&str>,
    continue_operation: bool,
    abort: bool,
) -> Result<()> {
    let mut repo = open_local(repository)?;
    if continue_operation {
        match repo.rebase_continue()? {
            RebaseContinueOutcome::Completed {
                commit,
                commits_replayed,
            } => {
                println!(
                    "Rebase completed: {commits_replayed} commit(s) replayed, HEAD is now {}",
                    &commit[..12.min(commit.len())]
                );
            }
            RebaseContinueOutcome::Conflict { commit, paths } => {
                eprintln!(
                    "Rebase stopped with conflicts applying commit {} in: {}",
                    &commit[..12.min(commit.len())],
                    paths.join(", ")
                );
                eprintln!(
                    "Resolve the conflict markers in those files, stage each resolved path with `frage add <path>`, then run `frage rebase --continue` (or `frage rebase --abort`)."
                );
                bail!(
                    "rebase conflict applying commit {}: {}",
                    &commit[..12.min(commit.len())],
                    paths.join(", ")
                )
            }
        }
        return Ok(());
    }
    if abort {
        repo.rebase_abort()?;
        println!("Rebase aborted.");
        return Ok(());
    }
    let upstream = upstream.ok_or_else(|| {
        anyhow!("rebase requires an upstream branch, tag or commit (or `--continue` / `--abort`)")
    })?;
    match repo.rebase_onto_interactive(upstream)? {
        RebaseOutcome::UpToDate => println!("Already up to date."),
        RebaseOutcome::FastForward { commit } => {
            println!(
                "Fast-forward {} to {}",
                repo.state.head,
                &commit[..12.min(commit.len())]
            );
        }
        RebaseOutcome::Rebased {
            commit,
            commits_replayed,
        } => {
            println!(
                "Rebased {commits_replayed} commit(s) onto {upstream}: {}",
                &commit[..12.min(commit.len())]
            );
        }
        RebaseOutcome::Conflict { commit, paths } => {
            eprintln!(
                "Rebase stopped with conflicts applying commit {} in: {}",
                &commit[..12.min(commit.len())],
                paths.join(", ")
            );
            eprintln!(
                "Resolve the conflict markers in those files, stage each resolved path with `frage add <path>`, then run `frage rebase --continue` (or `frage rebase --abort`)."
            );
            bail!(
                "rebase conflict applying commit {}: {}",
                &commit[..12.min(commit.len())],
                paths.join(", ")
            )
        }
    }
    Ok(())
}

fn cmd_remote(repository: Option<&Path>, action: RemoteAction) -> Result<()> {
    let mut repo = open_local(repository)?;
    match action {
        RemoteAction::Add { name, path } => {
            if name.trim().is_empty() || name.contains(char::is_whitespace) {
                bail!("invalid remote name");
            }
            let store = CardStore::open(&path)?;
            let resolved = std::fs::canonicalize(&store.repo_dir).unwrap_or(store.repo_dir);
            repo.state
                .remotes
                .insert(name.clone(), resolved.to_string_lossy().to_string());
            repo.save_state()?;
            println!("Remote {name} -> {}", resolved.display());
        }
        RemoteAction::List => {
            for (name, path) in &repo.state.remotes {
                println!("{name} {path}");
            }
            if repo.state.remotes.is_empty() {
                println!("No remotes configured.");
            }
        }
        RemoteAction::Remove { name } => {
            if repo.state.remotes.remove(&name).is_none() {
                bail!("remote does not exist: {name}");
            }
            repo.save_state()?;
            println!("Removed remote {name}.");
        }
    }
    Ok(())
}

fn cmd_push(
    repository: Option<&Path>,
    remote: Option<&str>,
    accept_rollback: bool,
    force: bool,
) -> Result<()> {
    let mut repo = open_local(repository)?;
    let (name, path) = resolve_remote(&repo, remote)?;
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let options = SyncOptions {
        accept_rollback,
        force,
    };
    let report = push_repository_with_options(
        &mut repo,
        Path::new(&path),
        &passphrase,
        &code,
        now_unix(),
        options,
    )?;
    println!("Pushed to {name}.");
    println!("  New generation:       {}", report.generation);
    println!("  Objects pushed:       {}", report.objects_pushed);
    println!("  Chunks pushed:        {}", report.chunks_pushed);
    println!("  Chunks reused:        {}", report.chunks_reused);
    println!("  Segments written:     {}", report.segments_written);
    println!("  Branches updated:     {}", report.branches_updated);
    println!("  Branches deleted:     {}", report.branches_deleted);
    println!("  Tags deleted:         {}", report.tags_deleted);
    println!("  Pull requests updated: {}", report.pull_requests_updated);
    Ok(())
}

fn cmd_pull(
    repository: Option<&Path>,
    remote: Option<&str>,
    accept_rollback: bool,
    force: bool,
) -> Result<()> {
    let mut repo = open_local(repository)?;
    let (name, path) = resolve_remote(&repo, remote)?;
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let options = SyncOptions {
        accept_rollback,
        force,
    };
    let report = pull_repository_with_options(
        &mut repo,
        Path::new(&path),
        &passphrase,
        &code,
        now_unix(),
        options,
    )?;
    println!("Pulled from {name}.");
    println!("  Card generation:       {}", report.generation);
    println!("  Objects fetched:       {}", report.objects_fetched);
    println!("  Branches updated:      {}", report.branches_updated);
    println!("  Branches deleted:      {}", report.branches_deleted);
    println!("  Tags deleted:          {}", report.tags_deleted);
    println!("  Pull requests updated: {}", report.pull_requests_updated);
    Ok(())
}

fn cmd_sync(
    repository: Option<&Path>,
    remote: Option<&str>,
    accept_rollback: bool,
    force: bool,
) -> Result<()> {
    let mut repo = open_local(repository)?;
    let (name, path) = resolve_remote(&repo, remote)?;
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let now = now_unix();
    let options = SyncOptions {
        accept_rollback,
        force,
    };
    let pull_report = pull_repository_with_options(
        &mut repo,
        Path::new(&path),
        &passphrase,
        &code,
        now,
        options,
    )?;
    println!(
        "Pulled from {name}: {} object(s), {} branch update(s), {} branch deletion(s), {} tag deletion(s).",
        pull_report.objects_fetched,
        pull_report.branches_updated,
        pull_report.branches_deleted,
        pull_report.tags_deleted
    );
    let push_report = push_repository_with_options(
        &mut repo,
        Path::new(&path),
        &passphrase,
        &code,
        now,
        options,
    )?;
    println!("Pushed to {name}.");
    println!("  New generation:       {}", push_report.generation);
    println!("  Objects pushed:       {}", push_report.objects_pushed);
    println!("  Chunks pushed:        {}", push_report.chunks_pushed);
    println!("  Chunks reused:        {}", push_report.chunks_reused);
    println!("  Segments written:     {}", push_report.segments_written);
    println!("  Branches updated:     {}", push_report.branches_updated);
    println!("  Branches deleted:     {}", push_report.branches_deleted);
    println!("  Tags deleted:         {}", push_report.tags_deleted);
    println!(
        "  Pull requests updated: {}",
        push_report.pull_requests_updated
    );
    Ok(())
}

fn cmd_pull_request(repository: Option<&Path>, action: PullRequestAction) -> Result<()> {
    let mut repo = open_local(repository)?;
    let author = default_author();
    match action {
        PullRequestAction::Create {
            source,
            target,
            title,
            description,
        } => {
            let pr = repo.pull_request_create(&source, &target, &title, &description, &author)?;
            println!("Created pull request #{}: {}", pr.id, pr.title);
        }
        PullRequestAction::List => {
            if repo.state.pull_requests.is_empty() {
                println!("No pull requests.");
            }
            for pr in &repo.state.pull_requests {
                println!(
                    "#{} [{}] {} ({} -> {})",
                    pr.id,
                    pr_state_label(&pr.state),
                    pr.title,
                    pr.source_branch,
                    pr.target_branch
                );
            }
        }
        PullRequestAction::Show { id } => {
            let pr = repo.pull_request_get(id)?.clone();
            println!("Pull request #{}: {}", pr.id, pr.title);
            println!("State:   {}", pr_state_label(&pr.state));
            println!("Author:  {}", pr.author);
            println!("Branches: {} -> {}", pr.source_branch, pr.target_branch);
            println!("Revision: {}", pr.revision);
            if !pr.description.is_empty() {
                println!();
                println!("{}", pr.description);
            }
            if let Some(commit) = &pr.merge_commit {
                println!("Merge commit: {commit}");
            }
            if !pr.comments.is_empty() {
                println!();
                println!("Comments:");
                for comment in &pr.comments {
                    println!(
                        "  {} ({}): {}",
                        comment.author, comment.created_at, comment.body
                    );
                }
            }
            if !pr.reviews.is_empty() {
                println!();
                println!("Reviews:");
                for review in &pr.reviews {
                    println!(
                        "  {} [{}] ({}): {}",
                        review.author, review.verdict, review.created_at, review.body
                    );
                }
            }
        }
        PullRequestAction::Comment { id, message } => {
            repo.pull_request_comment(id, &author, &message)?;
            println!("Commented on pull request #{id}.");
        }
        PullRequestAction::Review {
            id,
            approve,
            request_changes,
            comment,
            message,
        } => {
            let count = [approve, request_changes, comment]
                .iter()
                .filter(|b| **b)
                .count();
            if count != 1 {
                bail!("review requires exactly one of --approve, --request-changes or --comment");
            }
            let verdict = if approve {
                "approve"
            } else if request_changes {
                "request-changes"
            } else {
                "comment"
            };
            repo.pull_request_review(id, &author, verdict, &message)?;
            println!("Recorded {verdict} review on pull request #{id}.");
        }
        PullRequestAction::Merge { id } => {
            let pr = repo.pull_request_merge(id, &author)?;
            println!(
                "Merged pull request #{} (merge commit {}).",
                id,
                pr.merge_commit.as_deref().unwrap_or("none")
            );
        }
        PullRequestAction::Close { id } => {
            repo.pull_request_close(id)?;
            println!("Closed pull request #{id}.");
        }
    }
    Ok(())
}

fn pr_state_label(state: &frage::repository::PullRequestState) -> &'static str {
    use frage::repository::PullRequestState::*;
    match state {
        Open => "open",
        Merged => "merged",
        Closed => "closed",
    }
}

fn cmd_watch(
    roots: Vec<PathBuf>,
    interval: u64,
    once: bool,
    dry_run: bool,
    quiet: bool,
) -> Result<()> {
    if interval == 0 {
        bail!("--interval must be at least 1 second");
    }
    for root in &roots {
        if !root.exists() {
            bail!("watch root does not exist: {}", root.display());
        }
    }
    let exe = std::env::current_exe().context("locating the running frage executable")?;
    let mut watcher = frage::launcher::CardWatcher::new();
    if !once && !quiet {
        if roots.is_empty() {
            println!("Watching removable drives for Frage cards (Ctrl+C to exit)...");
        } else {
            println!(
                "Watching {} path(s) for Frage cards (Ctrl+C to exit)...",
                roots.len()
            );
        }
    }
    loop {
        let scan_roots = if roots.is_empty() {
            frage::launcher::removable_roots()
        } else {
            roots.clone()
        };
        let update = watcher.poll(&scan_roots);
        for card in &update.detected {
            if !quiet {
                println!("Detected Frage card: {}", card.path.display());
            }
            if dry_run {
                println!(
                    "would launch: {} shell {}",
                    exe.display(),
                    card.path.display()
                );
            } else {
                match frage::launcher::launch_shell_in_terminal(&exe, &card.path) {
                    Ok(()) => {
                        if !quiet {
                            println!("Launched frage shell for {}", card.path.display());
                        }
                    }
                    Err(err) if once => {
                        return Err(err).with_context(|| {
                            format!("launching frage shell for {}", card.path.display())
                        });
                    }
                    Err(err) => {
                        eprintln!(
                            "warning: could not launch frage shell for {}: {err:#}",
                            card.path.display()
                        );
                    }
                }
            }
        }
        if !quiet {
            for path in &update.removed {
                println!("Removed Frage card: {}", path.display());
            }
        }
        if once {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

fn cmd_autostart(action: AutostartAction) -> Result<()> {
    match action {
        AutostartAction::Install => {
            let exe = std::env::current_exe().context("locating the running frage executable")?;
            let path = frage::launcher::install_autostart(&exe)?;
            println!("Installed autostart entry: {}", path.display());
        }
        AutostartAction::Uninstall => {
            let (path, removed) = frage::launcher::uninstall_autostart()?;
            if removed {
                println!("Removed autostart entry: {}", path.display());
            } else {
                println!("Autostart entry not installed: {}", path.display());
            }
        }
        AutostartAction::Status => {
            let (path, installed) = frage::launcher::autostart_status()?;
            if installed {
                println!("Autostart installed: {}", path.display());
            } else {
                println!("Autostart not installed: {}", path.display());
            }
        }
    }
    Ok(())
}

fn cmd_serve(repository: Option<&Path>, port: u16, allow_write: bool) -> Result<()> {
    let repo = open_local(repository)?;
    let state_dir = session::default_state_dir()?;
    frage::web::serve_repository(repo, state_dir, port, allow_write)
}
