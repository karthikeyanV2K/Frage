use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use frage::crypto::KdfConfig;
use frage::pull_request::default_author;
use frage::remote::{
    check_card, clone_repository, compact_card_with_options, pull_repository_with_options,
    push_repository_with_options, recover_card, CardCheckReport, SyncOptions,
};
use frage::repository::{
    render_diff, validate_ref_name, MergeOutcome, RebaseOutcome, Repository, LOCAL_DIR_NAME,
    STATE_FILE_NAME,
};
use frage::session::{self, DEFAULT_SESSION_TTL_SECONDS};
use frage::store::CardStore;
use frage::totp;
use frage::util::{now_unix, REPO_DIR_NAME};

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
    /// Initialize an encrypted card repository at <path>/FRAGE.
    Format {
        path: PathBuf,
        #[arg(long, default_value = "file")]
        mode: String,
    },
    /// Clone a card repository to a local working directory.
    Clone {
        card: PathBuf,
        destination: PathBuf,
    },
    /// Unlock a card repository and create a local PC session.
    Unlock {
        path: PathBuf,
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
        source: String,
        #[arg(long)]
        target: Option<String>,
    },
    /// Replay the current branch onto another branch, tag or commit.
    Rebase {
        upstream: String,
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
    },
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

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let repository = cli.repository.clone();
    match cli.command {
        Command::Version => {
            println!("frage {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Init { path } => cmd_init(path),
        Command::Format { path, mode } => cmd_format(path, &mode),
        Command::Clone { card, destination } => cmd_clone(card, destination),
        Command::Unlock { path } => cmd_unlock(path),
        Command::Check { path } => cmd_check(path),
        Command::Recover { path } => cmd_recover(path),
        Command::Compact {
            path,
            local,
            keep_previous,
        } => cmd_compact(repository.as_deref(), path, local, keep_previous),
        Command::Status => cmd_status(repository.as_deref()),
        Command::Add { paths } => cmd_add(repository.as_deref(), paths),
        Command::Commit { message } => cmd_commit(repository.as_deref(), &message),
        Command::Log {
            reference,
            all,
            limit,
        } => cmd_log(repository.as_deref(), reference.as_deref(), all, limit),
        Command::Show { reference } => cmd_show(repository.as_deref(), &reference),
        Command::Diff { first, second } => {
            cmd_diff(repository.as_deref(), first.as_deref(), second.as_deref())
        }
        Command::Branch { action } => cmd_branch(repository.as_deref(), action),
        Command::Switch { name } => cmd_switch(repository.as_deref(), &name),
        Command::Tag { action } => cmd_tag(repository.as_deref(), action),
        Command::Restore { paths } => cmd_restore(repository.as_deref(), paths),
        Command::Merge { source, target } => {
            cmd_merge(repository.as_deref(), &source, target.as_deref())
        }
        Command::Rebase { upstream } => cmd_rebase(repository.as_deref(), &upstream),
        Command::Remote { action } => cmd_remote(repository.as_deref(), action),
        Command::Push {
            remote,
            accept_rollback,
            force,
        } => cmd_push(
            repository.as_deref(),
            remote.as_deref(),
            accept_rollback,
            force,
        ),
        Command::Pull {
            remote,
            accept_rollback,
            force,
        } => cmd_pull(
            repository.as_deref(),
            remote.as_deref(),
            accept_rollback,
            force,
        ),
        Command::Sync {
            remote,
            accept_rollback,
            force,
        } => cmd_sync(
            repository.as_deref(),
            remote.as_deref(),
            accept_rollback,
            force,
        ),
        Command::PullRequest { action } => cmd_pull_request(repository.as_deref(), action),
        Command::Serve { port, allow_write } => cmd_serve(repository.as_deref(), port, allow_write),
    }
}

// ----------------------------------------------------------------------
// Input helpers
// ----------------------------------------------------------------------

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>> {
    let value = rpassword::prompt_password(prompt).context("reading hidden input")?;
    Ok(Zeroizing::new(value))
}

fn read_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(value) = std::env::var("FRAGE_PASSPHRASE") {
        return Ok(Zeroizing::new(value));
    }
    prompt_secret(prompt)
}

fn read_new_passphrase() -> Result<Zeroizing<String>> {
    if let Ok(value) = std::env::var("FRAGE_PASSPHRASE") {
        if value.chars().count() < 12 {
            bail!("FRAGE_PASSPHRASE must be at least 12 characters");
        }
        return Ok(Zeroizing::new(value));
    }
    let first = prompt_secret("New repository passphrase (minimum 12 characters): ")?;
    if first.chars().count() < 12 {
        bail!("passphrase must be at least 12 characters");
    }
    let second = prompt_secret("Repeat repository passphrase: ")?;
    if *first != *second {
        bail!("passphrases do not match");
    }
    Ok(first)
}

fn read_totp_code(prompt: &str) -> Result<String> {
    if let Ok(value) = std::env::var("FRAGE_TOTP") {
        return Ok(value);
    }
    Ok(prompt_secret(prompt)?.to_string())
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

fn cmd_format(path: PathBuf, mode: &str) -> Result<()> {
    if mode != "file" {
        bail!("storage mode '{mode}' is not implemented yet; this milestone supports --mode file");
    }
    let passphrase = read_new_passphrase()?;
    let secret = totp::generate_secret();
    let repo_dir = if path.file_name().and_then(|name| name.to_str()) == Some(REPO_DIR_NAME) {
        path.clone()
    } else {
        path.join(REPO_DIR_NAME)
    };
    println!();
    println!("Frage first-time TOTP enrollment");
    println!("Repository directory: {}", repo_dir.display());
    print_totp_enrollment(&secret[..])?;
    let code = confirm_totp(
        &secret[..],
        "Enter the current 6-digit TOTP code to confirm enrollment: ",
    )?;
    let store = CardStore::initialize(&path, &passphrase, &secret[..], KdfConfig::generate())?;
    let unlocked = store.unlock(&passphrase, &code, now_unix())?;
    println!("Initialized Frage card repository.");
    println!("  Repository ID: {}", store.envelope.repo_id);
    println!("  Directory:     {}", store.repo_dir.display());
    println!("  Generation:    {}", unlocked.superblock.generation);
    println!();
    println!(
        "Next: `frage clone {} <local-directory>` to create the PC working clone.",
        path.display()
    );
    Ok(())
}

fn cmd_clone(card: PathBuf, destination: PathBuf) -> Result<()> {
    let passphrase = read_passphrase("Repository passphrase: ")?;
    let code = read_totp_code("Current 6-digit TOTP code: ")?;
    let report = clone_repository(&card, &destination, &passphrase, &code, now_unix())?;
    let repo = &report.repository;
    println!("Cloned Frage repository.");
    println!("  Repository ID:     {}", repo.state.repo_id);
    println!("  Working directory: {}", destination.display());
    println!("  Head branch:       {}", repo.state.head);
    println!("  Objects fetched:   {}", report.objects_fetched);
    println!("  Card generation:   {}", report.generation);
    println!("  Card remote:       sd");
    Ok(())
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
    Ok(())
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

fn cmd_merge(repository: Option<&Path>, source: &str, target: Option<&str>) -> Result<()> {
    let mut repo = open_local(repository)?;
    let target = target
        .map(|s| s.to_string())
        .unwrap_or_else(|| repo.state.head.clone());
    let message = format!("Merge branch '{source}' into '{target}'");
    let author = default_author();
    match repo.merge_branches(source, &target, &author, &message)? {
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
            bail!("merge conflicts: {}", paths.join(", "))
        }
    }
    Ok(())
}

fn cmd_rebase(repository: Option<&Path>, upstream: &str) -> Result<()> {
    let mut repo = open_local(repository)?;
    match repo.rebase_onto(upstream)? {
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

fn cmd_serve(repository: Option<&Path>, port: u16, allow_write: bool) -> Result<()> {
    let repo = open_local(repository)?;
    let state_dir = session::default_state_dir()?;
    frage::web::serve_repository(repo, state_dir, port, allow_write)
}
