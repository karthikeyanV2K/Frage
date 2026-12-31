//! Interactive and scripted `frage shell` runtime.
//!
//! This module is a child of `cli.rs` so the shell can reuse the existing clap
//! definitions, dispatch function and credential helpers directly.

use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::DefaultHistory;
use rustyline::validate::Validator;
use rustyline::{
    CompletionType, Config as RustylineConfig, Context as RustylineContext, Editor, Helper,
};
use zeroize::Zeroizing;

use frage::repository::{Repository, LOCAL_DIR_NAME, STATE_FILE_NAME};
use frage::session;
use frage::shell::{self, ContextKind, CredentialCache, ShellContext};
use frage::util::now_unix;

use super::{
    clear_credential_cache, credential_cache, dispatch_command, Cli, Command, DeviceAction,
    RecoveryAction,
};

const SHELL_BUILTINS: &[&str] = &[
    "help", "clear", "pwd", "context", "open", "use", "cd", "close", "lock", "exit", "quit",
];

const GLOBAL_VALUE_FLAGS: &[&str] = &["--repository", "--confirm-device"];

#[derive(Clone, Default)]
struct CompletionState {
    branches: Vec<String>,
    tags: Vec<String>,
}

struct ShellHelper {
    state: Arc<Mutex<CompletionState>>,
}

impl Completer for ShellHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &RustylineContext<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let before = &line[..pos];
        let start = before
            .char_indices()
            .rev()
            .find(|(_, ch)| ch.is_whitespace())
            .map(|(idx, ch)| idx + ch.len_utf8())
            .unwrap_or(0);
        let prefix = &before[start..];
        let words: Vec<&str> = before[..start].split_whitespace().collect();
        let mut candidates: Vec<String> = Vec::new();

        if words.is_empty() {
            let mut names: Vec<String> = Cli::command()
                .get_subcommands()
                .filter(|sub| !sub.is_hide_set())
                .map(|sub| sub.get_name().to_string())
                .collect();
            names.extend(SHELL_BUILTINS.iter().map(|name| name.to_string()));
            names.sort();
            names.dedup();
            candidates.extend(names);
        } else {
            let state = self
                .state
                .lock()
                .map(|state| state.clone())
                .unwrap_or_default();
            let prev = *words.last().unwrap();
            let prev2 = if words.len() >= 2 {
                Some(words[words.len() - 2])
            } else {
                None
            };
            match prev {
                "switch" | "merge" | "rebase" | "show" | "log" => {
                    candidates.extend(state.branches.iter().cloned());
                    candidates.extend(state.tags.iter().cloned());
                }
                "delete" if prev2 == Some("branch") => {
                    candidates.extend(state.branches.iter().cloned());
                }
                "delete" if prev2 == Some("tag") => {
                    candidates.extend(state.tags.iter().cloned());
                }
                _ => {}
            }
            if candidates.is_empty() {
                candidates.extend(complete_path_candidates(prefix));
            }
        }

        let candidates = candidates
            .into_iter()
            .filter(|candidate| candidate.starts_with(prefix))
            .map(|candidate| Pair {
                display: candidate.clone(),
                replacement: candidate,
            })
            .collect();
        Ok((start, candidates))
    }
}

impl Hinter for ShellHelper {
    type Hint = String;
}

impl Highlighter for ShellHelper {}

impl Validator for ShellHelper {}

impl Helper for ShellHelper {}

fn complete_path_candidates(prefix: &str) -> Vec<String> {
    let separator = prefix.rfind(['/', '\\']);
    let (directory, stem) = match separator {
        Some(index) => (Some(PathBuf::from(&prefix[..=index])), &prefix[index + 1..]),
        None => (None, prefix),
    };
    let entries = match &directory {
        Some(dir) => std::fs::read_dir(dir),
        None => std::fs::read_dir("."),
    };
    let Ok(entries) = entries else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(stem) {
            continue;
        }
        let mut candidate = match &directory {
            Some(dir) => dir.to_string_lossy().to_string(),
            None => String::new(),
        };
        candidate.push_str(&name);
        if entry.path().is_dir() {
            candidate.push(std::path::MAIN_SEPARATOR);
        }
        out.push(candidate);
    }
    out
}

struct PreparedShellTokens {
    tokens: Vec<String>,
    yes: bool,
    cache_allowed: bool,
}

fn find_command_token_index(tokens: &[String]) -> Option<usize> {
    let mut index = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if token == "--repository" || token == "--confirm-device" {
            index += 2;
            continue;
        }
        if token.starts_with("--repository=") || token.starts_with("--confirm-device=") {
            index += 1;
            continue;
        }
        if token.starts_with('-') {
            return None;
        }
        return Some(index);
    }
    None
}

fn positional_indices(tokens: &[String], start: usize, value_flags: &[&str]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut index = start;
    while index < tokens.len() {
        let token = &tokens[index];
        if token == "--" {
            for trailing in (index + 1)..tokens.len() {
                out.push(trailing);
            }
            break;
        }
        if token.starts_with('-') && token != "-" {
            let name = token.split('=').next().unwrap_or(token);
            if !token.contains('=')
                && (value_flags.contains(&name) || GLOBAL_VALUE_FLAGS.contains(&name))
            {
                index += 2;
                continue;
            }
            index += 1;
            continue;
        }
        out.push(index);
        index += 1;
    }
    out
}

fn prepare_shell_tokens(
    mut tokens: Vec<String>,
    context: Option<&ShellContext>,
) -> PreparedShellTokens {
    let mut yes = false;
    tokens.retain(|token| {
        if token == "--yes" {
            yes = true;
            false
        } else {
            true
        }
    });
    let Some(context) = context else {
        return PreparedShellTokens {
            tokens,
            yes,
            cache_allowed: false,
        };
    };
    let Some(command_index) = find_command_token_index(&tokens) else {
        return PreparedShellTokens {
            tokens,
            yes,
            cache_allowed: false,
        };
    };
    let command = tokens[command_index].clone();
    // Git-style shorthand: bare `branch`, `tag`, `remote` and `pull-request`
    // list their entries just like their explicit `list` subcommands.
    if matches!(
        command.as_str(),
        "branch" | "tag" | "remote" | "pull-request"
    ) && positional_indices(&tokens, command_index + 1, &[]).is_empty()
    {
        tokens.insert(command_index + 1, "list".to_string());
    }
    let context_path = context.path.to_string_lossy().to_string();
    let mixed_target = matches!(
        command.as_str(),
        "push" | "pull" | "sync" | "clone" | "format" | "init"
    );
    let mut cache_allowed = false;
    let mut inject: Option<(usize, String)> = None;
    let mut append: Option<String> = None;

    match context.kind {
        ContextKind::Card => match command.as_str() {
            "check" | "recover" | "unlock" | "rotate-key" => {
                let positionals = positional_indices(&tokens, command_index + 1, &[]);
                if positionals.is_empty() {
                    append = Some(context_path.clone());
                    cache_allowed = true;
                }
            }
            "compact" => {
                let is_local = tokens[command_index + 1..].iter().any(|t| t == "--local");
                if !is_local {
                    let positionals = positional_indices(&tokens, command_index + 1, &[]);
                    if positionals.is_empty() {
                        append = Some(context_path.clone());
                        cache_allowed = true;
                    }
                }
            }
            "recovery" => {
                if let Some(action) = tokens.get(command_index + 1).cloned() {
                    if matches!(action.as_str(), "generate" | "unlock" | "totp") {
                        let flags: &[&str] = match action.as_str() {
                            "generate" => &["--count"],
                            _ => &["--code"],
                        };
                        let positionals = positional_indices(&tokens, command_index + 2, flags);
                        if positionals.is_empty() {
                            append = Some(context_path.clone());
                            cache_allowed = true;
                        }
                    }
                }
            }
            "passphrase" => {
                if let Some(action) = tokens.get(command_index + 1).cloned() {
                    if matches!(action.as_str(), "change" | "reset") {
                        let flags: &[&str] = if action == "reset" {
                            &["--recovery-code"]
                        } else {
                            &[]
                        };
                        let positionals = positional_indices(&tokens, command_index + 2, flags);
                        if positionals.is_empty() {
                            append = Some(context_path.clone());
                            cache_allowed = true;
                        }
                    }
                }
            }
            "device" => {
                if let Some(action) = tokens.get(command_index + 1).cloned() {
                    match action.as_str() {
                        "invite" => {
                            let positionals = positional_indices(
                                &tokens,
                                command_index + 2,
                                &["--label", "--ttl"],
                            );
                            if positionals.is_empty() {
                                append = Some(context_path.clone());
                                cache_allowed = true;
                            }
                        }
                        "list" => {
                            let positionals = positional_indices(&tokens, command_index + 2, &[]);
                            if positionals.is_empty() {
                                append = Some(context_path.clone());
                                cache_allowed = true;
                            }
                        }
                        "revoke" => {
                            let positionals = positional_indices(&tokens, command_index + 2, &[]);
                            match positionals.len() {
                                0 => {
                                    append = Some(context_path.clone());
                                    cache_allowed = true;
                                }
                                1 => {
                                    let candidate = Path::new(&tokens[positionals[0]]);
                                    if !frage::device::is_device_path(candidate)
                                        && !candidate.exists()
                                    {
                                        inject = Some((positionals[0], context_path.clone()));
                                        cache_allowed = true;
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
            "clone" => {
                let positionals = positional_indices(
                    &tokens,
                    command_index + 1,
                    &["--recovery-code", "--enroll"],
                );
                if positionals.len() == 1 {
                    inject = Some((positionals[0], context_path.clone()));
                }
            }
            "remote" if tokens.get(command_index + 1).map(String::as_str) == Some("add") => {
                let positionals = positional_indices(&tokens, command_index + 2, &[]);
                if positionals.len() == 1 {
                    append = Some(context_path.clone());
                }
            }
            _ => {}
        },
        ContextKind::Local => match command.as_str() {
            "check" => {
                let positionals = positional_indices(&tokens, command_index + 1, &[]);
                if positionals.is_empty() {
                    append = Some(context_path.clone());
                    cache_allowed = true;
                }
            }
            "recovery" => {
                if let Some(action) = tokens.get(command_index + 1).cloned() {
                    if matches!(action.as_str(), "generate" | "unlock" | "totp") {
                        let flags: &[&str] = match action.as_str() {
                            "generate" => &["--count"],
                            _ => &["--code"],
                        };
                        let positionals = positional_indices(&tokens, command_index + 2, flags);
                        cache_allowed = positionals.is_empty() && action.as_str() != "unlock";
                    }
                }
            }
            "passphrase" => {
                if let Some(action) = tokens.get(command_index + 1).cloned() {
                    if matches!(action.as_str(), "change" | "reset") {
                        let flags: &[&str] = if action == "reset" {
                            &["--recovery-code"]
                        } else {
                            &[]
                        };
                        let positionals = positional_indices(&tokens, command_index + 2, flags);
                        cache_allowed = positionals.is_empty();
                    }
                }
            }
            "rotate-key" => {
                let positionals = positional_indices(&tokens, command_index + 1, &[]);
                cache_allowed = positionals.is_empty();
            }
            "compact" => {
                let is_local = tokens[command_index + 1..].iter().any(|t| t == "--local");
                if is_local {
                    let positionals = positional_indices(&tokens, command_index + 1, &[]);
                    cache_allowed = positionals.is_empty();
                }
            }
            "unlock" | "recover" | "device" => {}
            _ => {
                cache_allowed = !mixed_target;
            }
        },
    }

    if let Some((index, value)) = inject {
        tokens.insert(index, value);
    } else if let Some(value) = append {
        tokens.push(value);
    }
    PreparedShellTokens {
        tokens,
        yes,
        cache_allowed,
    }
}

enum PostCommandContext {
    Local(PathBuf),
    Card(PathBuf),
}

fn post_command_context(command: &Command) -> Option<PostCommandContext> {
    match command {
        Command::Init { path } => Some(PostCommandContext::Local(path.clone())),
        Command::Format { path, .. } => Some(PostCommandContext::Card(path.clone())),
        Command::Clone { destination, .. } => Some(PostCommandContext::Local(destination.clone())),
        _ => None,
    }
}

fn command_requires_local_repo(command: &Command) -> bool {
    matches!(
        command,
        Command::Status
            | Command::Add { .. }
            | Command::Commit { .. }
            | Command::Log { .. }
            | Command::Show { .. }
            | Command::Diff { .. }
            | Command::Branch { .. }
            | Command::Switch { .. }
            | Command::Tag { .. }
            | Command::Restore { .. }
            | Command::Merge { .. }
            | Command::Rebase { .. }
            | Command::Remote { .. }
            | Command::Push { .. }
            | Command::Pull { .. }
            | Command::Sync { .. }
            | Command::PullRequest { .. }
            | Command::Serve { .. }
            | Command::Compact { local: true, .. }
    )
}

fn command_clears_credentials(command: &Command) -> bool {
    matches!(
        command,
        Command::Init { .. }
            | Command::Format { .. }
            | Command::Clone { .. }
            | Command::RotateKey { .. }
            | Command::Passphrase { .. }
            | Command::Recovery {
                action: RecoveryAction::Generate { .. }
            }
            | Command::Device {
                action: DeviceAction::Invite { .. } | DeviceAction::Revoke { .. }
            }
    )
}

fn destructive_command_summary(command: &Command) -> Option<String> {
    match command {
        Command::Format { path, mode, .. } => {
            Some(format!("format {} (mode {mode})", path.display()))
        }
        Command::RotateKey { path } => Some(match path {
            Some(path) => format!("rotate-key {}", path.display()),
            None => "rotate-key on the active repository".to_string(),
        }),
        Command::Compact { path, local, .. } => Some(match path {
            Some(path) => format!("compact {}", path.display()),
            None if *local => "compact --local on the active local repository".to_string(),
            None => "compact on the active card".to_string(),
        }),
        Command::Recover { path } => Some(format!("recover {}", path.display())),
        Command::Push {
            remote,
            force: true,
            ..
        } => Some(match remote {
            Some(remote) => format!("push --force to remote '{remote}'"),
            None => "push --force".to_string(),
        }),
        Command::Pull {
            remote,
            force: true,
            ..
        } => Some(match remote {
            Some(remote) => format!("pull --force from remote '{remote}'"),
            None => "pull --force".to_string(),
        }),
        Command::Sync {
            remote,
            force: true,
            ..
        } => Some(match remote {
            Some(remote) => format!("sync --force with remote '{remote}'"),
            None => "sync --force".to_string(),
        }),
        Command::Device {
            action: DeviceAction::Revoke { card, slot_id },
        } => Some(format!("device revoke {} (slot {slot_id})", card.display())),
        _ => None,
    }
}

fn confirm_destructive(summary: &str, assume_yes: bool) -> Result<()> {
    if assume_yes {
        return Ok(());
    }
    if !io::stdin().is_terminal() {
        bail!(
            "destructive command `{summary}` requires confirmation; pass `--yes` or set FRAGE_SHELL_YES=1"
        );
    }
    println!("Destructive command: {summary}");
    print!("Type 'yes' to confirm: ");
    io::stdout()
        .flush()
        .context("flushing confirmation prompt")?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .context("reading destructive-command confirmation")?;
    if answer.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        bail!("destructive command cancelled")
    }
}

fn absolutize_shell_path(path: &Path) -> PathBuf {
    if path.is_absolute() || frage::device::is_device_path(path) {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

enum LineAction {
    Continue,
    Exit,
}

struct ShellRuntime {
    context: Option<ShellContext>,
    branch: Option<String>,
    pending: Option<String>,
    assume_yes: bool,
    interactive: bool,
    json: bool,
    unlock_attempted: bool,
    completion: Arc<Mutex<CompletionState>>,
}

impl ShellRuntime {
    fn new(context: Option<ShellContext>, assume_yes: bool, interactive: bool, json: bool) -> Self {
        let completion = Arc::new(Mutex::new(CompletionState::default()));
        let mut runtime = Self {
            context: None,
            branch: None,
            pending: None,
            assume_yes,
            interactive,
            json,
            unlock_attempted: false,
            completion,
        };
        runtime.set_context(context);
        runtime
    }

    fn set_context(&mut self, context: Option<ShellContext>) {
        clear_credential_cache();
        self.context = context;
        self.branch = None;
        self.pending = None;
        self.unlock_attempted = false;
        if let Ok(mut state) = self.completion.lock() {
            state.branches.clear();
            state.tags.clear();
        }
        if self.interactive {
            if let Some(context) = self.context.as_ref() {
                if context.kind == ContextKind::Local {
                    if let Ok(mut cache) = credential_cache().lock() {
                        cache.set_scope(&context.cache_scope());
                    }
                }
            }
        }
        self.refresh_prompt_state();
    }

    fn apply_prompt_repo(&mut self, repo: Repository) {
        self.branch = Some(repo.state.head.clone());
        self.pending = repo
            .pending_operation()
            .map(|pending| pending.kind().to_string());
        if let Ok(mut state) = self.completion.lock() {
            state.branches = repo.state.branches.keys().cloned().collect();
            state.tags = repo.state.tags.keys().cloned().collect();
        }
    }

    fn try_refresh_prompt_state(&mut self) -> bool {
        let Some(context) = self.context.as_ref() else {
            self.branch = None;
            self.pending = None;
            return true;
        };
        if context.kind != ContextKind::Local {
            return true;
        }
        let path = context.path.clone();
        let scope = context.cache_scope();
        let (cached_passphrase, cached_totp) = credential_cache()
            .lock()
            .map(|mut cache| cache.snapshot_for_scope(&scope))
            .unwrap_or((None, None));
        let passphrase = std::env::var("FRAGE_PASSPHRASE")
            .ok()
            .map(Zeroizing::new)
            .or(cached_passphrase);
        let totp = std::env::var("FRAGE_TOTP")
            .ok()
            .or_else(|| cached_totp.map(|value| value.to_string()));
        let (Some(passphrase), Some(totp)) = (passphrase, totp) else {
            return false;
        };
        let Ok(repo) = Repository::open(&path, &passphrase, &totp, now_unix()) else {
            return false;
        };
        self.apply_prompt_repo(repo);
        true
    }

    fn refresh_prompt_state(&mut self) {
        if self.try_refresh_prompt_state() {
            return;
        }
        let Some(context) = self.context.clone() else {
            return;
        };
        if self.branch.is_some() || !self.interactive || self.unlock_attempted {
            return;
        }
        self.unlock_attempted = true;
        if let Ok(mut cache) = credential_cache().lock() {
            cache.set_scope(&context.cache_scope());
        }
        let passphrase = match super::read_passphrase("Repository passphrase: ") {
            Ok(value) => value,
            Err(err) => {
                clear_credential_cache();
                eprintln!("warning: could not read passphrase for prompt context: {err:#}");
                return;
            }
        };
        let totp = match super::read_totp_code("Current 6-digit TOTP code: ") {
            Ok(value) => value,
            Err(err) => {
                clear_credential_cache();
                eprintln!("warning: could not read TOTP for prompt context: {err:#}");
                return;
            }
        };
        let Ok(repo) = Repository::open(&context.path, &passphrase, &totp, now_unix()) else {
            clear_credential_cache();
            eprintln!(
                "warning: could not unlock {} for prompt branch state",
                context.path.display()
            );
            return;
        };
        self.apply_prompt_repo(repo);
        if let Ok(mut cache) = credential_cache().lock() {
            cache.set_scope(&context.cache_scope());
        }
    }

    fn prompt(&self) -> String {
        shell::format_prompt(
            self.context.as_ref(),
            self.branch.as_deref(),
            self.pending.as_deref(),
        )
    }

    fn print_context(&mut self) {
        self.refresh_prompt_state();
        let Some(context) = self.context.as_ref() else {
            println!("No repository or card context is open.");
            return;
        };
        let kind = match context.kind {
            ContextKind::Local => "local repository",
            ContextKind::Card => "card repository",
        };
        println!("Context: {kind}");
        println!("  Name:   {}", context.display_name());
        println!("  Path:   {}", context.path.display());
        if context.kind == ContextKind::Local {
            match &self.branch {
                Some(branch) => println!("  Branch: {branch}"),
                None => println!(
                    "  Branch: unknown (run a command or provide FRAGE_PASSPHRASE/FRAGE_TOTP)"
                ),
            }
            if let Some(pending) = &self.pending {
                println!("  Pending operation: {pending}");
            }
        }
        let cache_state = credential_cache()
            .lock()
            .map(|cache| {
                if cache.is_empty() {
                    "empty"
                } else {
                    "cached in memory"
                }
            })
            .unwrap_or("unavailable");
        println!("  Credential cache: {cache_state}");
    }

    fn builtin_open(&mut self, args: &[String]) -> Result<()> {
        let raw = args
            .first()
            .ok_or_else(|| anyhow!("usage: open <repository-or-card-path>"))?;
        if args.len() > 1 {
            bail!("open expects a single path; quote paths that contain spaces");
        }
        let path = absolutize_shell_path(Path::new(raw));
        let context = shell::detect_context_ancestor(&path)?;
        let kind = match context.kind {
            ContextKind::Local => "local repository",
            ContextKind::Card => "card repository",
        };
        let name = context.display_name();
        let display_path = context.path.display().to_string();
        self.set_context(Some(context));
        println!("Opened {kind} [{name}] at {display_path}.");
        Ok(())
    }

    fn builtin_help(&self, args: &[String]) -> Result<()> {
        if let Some(name) = args.first() {
            if SHELL_BUILTINS.contains(&name.as_str()) {
                let usage = match name.as_str() {
                    "help" => "help [command]",
                    "clear" => "clear",
                    "pwd" => "pwd",
                    "context" => "context",
                    "open" | "use" | "cd" => "open <path>",
                    "close" => "close",
                    "lock" => "lock",
                    "exit" | "quit" => "exit",
                    _ => name.as_str(),
                };
                println!("{name} is a shell builtin.");
                println!("Usage: {usage}");
                return Ok(());
            }
            let mut root = Cli::command();
            if let Some(subcommand) = root.find_subcommand_mut(name.as_str()) {
                let rendered = subcommand.render_long_help().to_string();
                print!("{rendered}");
                if !rendered.ends_with('\n') {
                    println!();
                }
                return Ok(());
            }
            bail!("unknown command for help: {name}");
        }
        println!("Frage interactive shell builtins:");
        println!("  help [command]   show this help or command help");
        println!("  clear            clear the terminal screen");
        println!("  pwd              print the current working directory");
        println!("  context          show the active local repository or card context");
        println!("  open <path>      open a local repository or card as context");
        println!("  use <path>       alias for open");
        println!(
            "  cd <path>        alias for open (changes shell context, not process directory)"
        );
        println!("  close            close the active context");
        println!("  lock             clear cached credentials from memory");
        println!("  exit | quit      leave the shell (Ctrl+D also exits)");
        println!("Prefix a destructive command with `--yes` (or set FRAGE_SHELL_YES=1) to confirm it without a prompt.");
        println!();
        let rendered = Cli::command().render_help().to_string();
        print!("{rendered}");
        if !rendered.ends_with('\n') {
            println!();
        }
        Ok(())
    }

    fn execute_line(&mut self, line: &str) -> Result<LineAction> {
        let segments = match shell::split_command_line(line) {
            Ok(segments) => segments,
            Err(err) => {
                self.refresh_prompt_state();
                if self.json {
                    emit_json_record(line, false, "", "", Some(&format!("{err:#}")))?;
                }
                return Err(err);
            }
        };
        if segments.is_empty() {
            return Ok(LineAction::Continue);
        }
        let mut last_success = true;
        let mut last_error: Option<anyhow::Error> = None;
        let mut executed_any = false;
        for (op, segment) in segments {
            let should_run = match op {
                shell::ChainOp::Always => true,
                shell::ChainOp::And => last_success,
                shell::ChainOp::Or => !last_success,
            };
            if !should_run {
                continue;
            }
            if executed_any && !last_success && !self.json {
                if let Some(err) = last_error.take() {
                    eprintln!("error: {err:#}");
                }
            }
            executed_any = true;
            let (result, captured) = if self.json {
                let (result, stdout, stderr) =
                    capture_command_output(|| self.execute_single_line(&segment))?;
                (result, Some((stdout, stderr)))
            } else {
                (self.execute_single_line(&segment), None)
            };
            if let Some((stdout, stderr)) = captured {
                let error = result.as_ref().err().map(|err| format!("{err:#}"));
                emit_json_record(&segment, result.is_ok(), &stdout, &stderr, error.as_deref())?;
            }
            match result {
                Ok(LineAction::Exit) => return Ok(LineAction::Exit),
                Ok(LineAction::Continue) => {
                    last_success = true;
                    last_error = None;
                }
                Err(err) => {
                    last_success = false;
                    last_error = Some(err);
                }
            }
        }
        if last_success {
            Ok(LineAction::Continue)
        } else {
            Err(last_error.unwrap_or_else(|| anyhow!("command failed")))
        }
    }

    fn execute_single_line(&mut self, line: &str) -> Result<LineAction> {
        let tokens = match shell::tokenize(line) {
            Ok(tokens) => tokens,
            Err(err) => {
                self.refresh_prompt_state();
                return Err(err);
            }
        };
        if tokens.is_empty() {
            return Ok(LineAction::Continue);
        }
        match tokens[0].as_str() {
            "exit" | "quit" => return Ok(LineAction::Exit),
            "help" => {
                let result = self.builtin_help(&tokens[1..]);
                self.refresh_prompt_state();
                return result.map(|()| LineAction::Continue);
            }
            "clear" => {
                if io::stdout().is_terminal() {
                    print!("\x1b[2J\x1b[H");
                    let _ = io::stdout().flush();
                }
                return Ok(LineAction::Continue);
            }
            "pwd" => {
                let result = std::env::current_dir()
                    .map(|cwd| println!("{}", cwd.display()))
                    .context("getting current directory");
                return result.map(|()| LineAction::Continue);
            }
            "context" => {
                self.print_context();
                return Ok(LineAction::Continue);
            }
            "open" | "use" | "cd" => {
                let result = self.builtin_open(&tokens[1..]);
                if result.is_err() {
                    self.refresh_prompt_state();
                }
                return result.map(|()| LineAction::Continue);
            }
            "close" => {
                if self.context.is_some() {
                    self.set_context(None);
                    println!("Closed current context.");
                } else {
                    println!("No context is open.");
                }
                return Ok(LineAction::Continue);
            }
            "lock" => {
                clear_credential_cache();
                println!("Locked: cleared cached credentials.");
                return Ok(LineAction::Continue);
            }
            _ => {}
        }
        let result = self.execute_cli_tokens(tokens);
        self.refresh_prompt_state();
        result.map(|()| LineAction::Continue)
    }

    fn execute_cli_tokens(&mut self, tokens: Vec<String>) -> Result<()> {
        let prepared = prepare_shell_tokens(tokens, self.context.as_ref());
        let mut argv = Vec::with_capacity(prepared.tokens.len() + 1);
        argv.push("frage".to_string());
        argv.extend(prepared.tokens.iter().cloned());
        let cli = match Cli::try_parse_from(argv) {
            Ok(cli) => cli,
            Err(err) => {
                if matches!(
                    err.kind(),
                    ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
                ) {
                    let _ = err.print();
                    return Ok(());
                }
                let text = err.to_string();
                let text = text.strip_prefix("error: ").unwrap_or(&text).trim_end();
                bail!("{text}");
            }
        };
        frage::device::set_process_confirmation(cli.confirm_device.as_deref());
        match &cli.command {
            Command::Serve {
                foreground: false, ..
            } => bail!(
                "`serve` blocks the shell; exit and run `frage serve` in a separate terminal, or use `serve --foreground` to block this shell intentionally"
            ),
            Command::Serve {
                foreground: true, ..
            } => {}
            Command::Shell { .. } => bail!("`shell` cannot be nested inside an existing shell"),
            Command::Watch { .. } => bail!(
                "`watch` runs in the background and blocks the shell; exit and run `frage watch` in a separate terminal, or enable it with `frage autostart install`"
            ),
            _ => {}
        }
        if matches!(
            self.context.as_ref().map(|context| context.kind),
            Some(ContextKind::Local)
        ) && matches!(
            &cli.command,
            Command::Compact {
                path: None,
                local: false,
                ..
            }
        ) {
            bail!("compact needs a card path (use `compact <card>` or `compact --local`)");
        }

        let explicit_repository = cli.repository.is_some();
        if let Some(context) = self.context.as_ref() {
            if context.kind == ContextKind::Card
                && command_requires_local_repo(&cli.command)
                && !explicit_repository
            {
                bail!(
                    "this command needs a local repository context; open one with `open <path>`, pass `--repository <path>`, or run `close` first"
                );
            }
        }

        let assume_yes = self.assume_yes || prepared.yes || shell::env_flag("FRAGE_SHELL_YES");
        if let Some(summary) = destructive_command_summary(&cli.command) {
            confirm_destructive(&summary, assume_yes)?;
        }

        let clear_cache_after = command_clears_credentials(&cli.command);
        let post_context = post_command_context(&cli.command);
        let effective_repository: Option<PathBuf> = match (&self.context, cli.repository.clone()) {
            (_, Some(repo)) => Some(repo),
            (Some(context), None) if context.kind == ContextKind::Local => {
                Some(context.path.clone())
            }
            (_, repo) => repo,
        };

        let mut cache_allowed = prepared.cache_allowed && self.context.is_some();
        if let Some(context) = self.context.as_ref() {
            match context.kind {
                ContextKind::Local => {
                    if explicit_repository
                        && effective_repository.as_deref() != Some(context.path.as_path())
                    {
                        cache_allowed = false;
                    }
                }
                ContextKind::Card => {
                    if explicit_repository {
                        cache_allowed = false;
                    }
                }
            }
        }
        {
            let mut cache = credential_cache()
                .lock()
                .map_err(|_| anyhow!("credential cache lock poisoned"))?;
            if cache_allowed {
                if let Some(context) = self.context.as_ref() {
                    cache.set_scope(&context.cache_scope());
                }
            } else {
                cache.disable_for_command();
            }
        }

        let result = dispatch_command(effective_repository.as_deref(), cli.command);
        if clear_cache_after {
            clear_credential_cache();
        }
        if result.is_ok() {
            if let Some(target) = post_context {
                let (path, is_local) = match target {
                    PostCommandContext::Local(path) => (absolutize_shell_path(&path), true),
                    PostCommandContext::Card(path) => (absolutize_shell_path(&path), false),
                };
                let detected = if is_local {
                    shell::detect_context_ancestor(&path)
                } else {
                    ShellContext::detect(&path)
                };
                if let Ok(context) = detected {
                    let kind = match context.kind {
                        ContextKind::Local => "local repository",
                        ContextKind::Card => "card repository",
                    };
                    let name = context.display_name();
                    let display_path = context.path.display().to_string();
                    self.set_context(Some(context));
                    println!("Context: {kind} [{name}] at {display_path}");
                }
            }
        }
        result
    }
}

pub fn run_shell(
    repository: Option<PathBuf>,
    path: Option<PathBuf>,
    commands: Vec<String>,
    continue_on_error: bool,
    no_history: bool,
    yes: bool,
    json: bool,
) -> Result<()> {
    if path.is_some() && repository.is_some() {
        bail!(
            "specify the initial shell path either as `frage shell <path>` or with `--repository <path>`, not both"
        );
    }
    let ttl = shell::unlock_ttl_from_env()?;
    {
        let mut cache = credential_cache()
            .lock()
            .map_err(|_| anyhow!("credential cache lock poisoned"))?;
        *cache = CredentialCache::new(ttl);
    }
    clear_credential_cache();

    let initial_context = if let Some(raw) = path.as_deref().or(repository.as_deref()) {
        let resolved = absolutize_shell_path(raw);
        Some(shell::detect_context_ancestor(&resolved)?)
    } else {
        let cwd = std::env::current_dir().unwrap_or_default();
        if cwd.join(LOCAL_DIR_NAME).join(STATE_FILE_NAME).is_file() {
            Some(ShellContext::detect(&cwd)?)
        } else {
            None
        }
    };
    let interactive = commands.is_empty() && io::stdin().is_terminal();
    if json && interactive {
        bail!("`shell --json` requires `--command` or piped standard input");
    }
    let mut runtime = ShellRuntime::new(initial_context, yes, interactive, json);
    if !commands.is_empty() {
        return run_script_commands(&mut runtime, &commands, continue_on_error);
    }
    if !interactive {
        return run_piped_script(&mut runtime, continue_on_error);
    }
    let history_path = shell_history_path(no_history);
    run_interactive(&mut runtime, history_path)
}

fn emit_json_record(
    command: &str,
    ok: bool,
    stdout: &str,
    stderr: &str,
    error: Option<&str>,
) -> Result<()> {
    let mut object = serde_json::Map::new();
    object.insert(
        "command".to_string(),
        serde_json::Value::String(command.to_string()),
    );
    object.insert("ok".to_string(), serde_json::Value::Bool(ok));
    object.insert(
        "stdout".to_string(),
        serde_json::Value::String(stdout.to_string()),
    );
    object.insert(
        "stderr".to_string(),
        serde_json::Value::String(stderr.to_string()),
    );
    if let Some(error) = error {
        object.insert(
            "error".to_string(),
            serde_json::Value::String(error.to_string()),
        );
    }
    let encoded =
        serde_json::to_string(&serde_json::Value::Object(object)).context("encoding shell JSON")?;
    println!("{encoded}");
    Ok(())
}

struct CapturePaths {
    paths: Vec<PathBuf>,
}

impl Drop for CapturePaths {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn create_capture_file(path: &Path) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(any(unix, windows))]
fn capture_command_output<F, R>(f: F) -> Result<(R, String, String)>
where
    F: FnOnce() -> R,
{
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    let dir = std::env::temp_dir();
    let base = format!(
        "frage-shell-{}-{}",
        std::process::id(),
        frage::util::random_hex(8)
    );
    let stdout_path = dir.join(format!("{base}.out"));
    let stderr_path = dir.join(format!("{base}.err"));
    let mut cleanup = CapturePaths { paths: Vec::new() };
    cleanup.paths.push(stdout_path.clone());
    let stdout_file = create_capture_file(&stdout_path).context("creating shell capture file")?;
    cleanup.paths.push(stderr_path.clone());
    let stderr_file = create_capture_file(&stderr_path).context("creating shell capture file")?;
    let saved = output_capture::redirect(&stdout_file, &stderr_file)
        .context("redirecting shell command output")?;
    let value = f();
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    output_capture::restore(saved);
    drop(stdout_file);
    drop(stderr_file);
    let stdout = std::fs::read(&stdout_path).unwrap_or_default();
    let stderr = std::fs::read(&stderr_path).unwrap_or_default();
    drop(cleanup);
    Ok((
        value,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    ))
}

#[cfg(not(any(unix, windows)))]
fn capture_command_output<F, R>(_f: F) -> Result<(R, String, String)>
where
    F: FnOnce() -> R,
{
    bail!("`shell --json` output capture is not supported on this platform")
}

#[cfg(windows)]
mod output_capture {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;

    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn SetStdHandle(n_std_handle: u32, h_handle: *mut c_void) -> i32;
    }

    pub struct Saved {
        stdout: *mut c_void,
        stderr: *mut c_void,
    }

    pub fn redirect(stdout: &File, stderr: &File) -> io::Result<Saved> {
        unsafe {
            let saved_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
            let saved_stderr = GetStdHandle(STD_ERROR_HANDLE);
            if saved_stdout.is_null()
                || saved_stdout == INVALID_HANDLE_VALUE
                || saved_stderr.is_null()
                || saved_stderr == INVALID_HANDLE_VALUE
            {
                return Err(io::Error::other("standard stream handle is unavailable"));
            }
            if SetStdHandle(STD_OUTPUT_HANDLE, stdout.as_raw_handle()) == 0 {
                return Err(io::Error::last_os_error());
            }
            if SetStdHandle(STD_ERROR_HANDLE, stderr.as_raw_handle()) == 0 {
                let err = io::Error::last_os_error();
                let _ = SetStdHandle(STD_OUTPUT_HANDLE, saved_stdout);
                return Err(err);
            }
            Ok(Saved {
                stdout: saved_stdout,
                stderr: saved_stderr,
            })
        }
    }

    pub fn restore(saved: Saved) {
        unsafe {
            let _ = SetStdHandle(STD_OUTPUT_HANDLE, saved.stdout);
            let _ = SetStdHandle(STD_ERROR_HANDLE, saved.stderr);
        }
    }
}

#[cfg(unix)]
mod output_capture {
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;

    extern "C" {
        fn dup(fd: i32) -> i32;
        fn dup2(oldfd: i32, newfd: i32) -> i32;
        fn close(fd: i32) -> i32;
    }

    pub struct Saved {
        stdout: i32,
        stderr: i32,
    }

    pub fn redirect(stdout: &File, stderr: &File) -> io::Result<Saved> {
        unsafe {
            let saved_stdout = dup(1);
            if saved_stdout < 0 {
                return Err(io::Error::last_os_error());
            }
            let saved_stderr = dup(2);
            if saved_stderr < 0 {
                let err = io::Error::last_os_error();
                close(saved_stdout);
                return Err(err);
            }
            if dup2(stdout.as_raw_fd(), 1) < 0 {
                let err = io::Error::last_os_error();
                close(saved_stdout);
                close(saved_stderr);
                return Err(err);
            }
            if dup2(stderr.as_raw_fd(), 2) < 0 {
                let err = io::Error::last_os_error();
                let _ = dup2(saved_stdout, 1);
                close(saved_stdout);
                close(saved_stderr);
                return Err(err);
            }
            Ok(Saved {
                stdout: saved_stdout,
                stderr: saved_stderr,
            })
        }
    }

    pub fn restore(saved: Saved) {
        unsafe {
            let _ = dup2(saved.stdout, 1);
            let _ = dup2(saved.stderr, 2);
            let _ = close(saved.stdout);
            let _ = close(saved.stderr);
        }
    }
}

fn run_script_commands(
    runtime: &mut ShellRuntime,
    commands: &[String],
    continue_on_error: bool,
) -> Result<()> {
    let mut failed = false;
    for command in commands {
        match runtime.execute_line(command) {
            Ok(LineAction::Exit) => break,
            Ok(LineAction::Continue) => {}
            Err(err) => {
                if !continue_on_error {
                    return Err(err);
                }
                eprintln!("error: {err:#}");
                failed = true;
            }
        }
    }
    if failed {
        bail!("one or more shell commands failed");
    }
    Ok(())
}

fn run_piped_script(runtime: &mut ShellRuntime, continue_on_error: bool) -> Result<()> {
    let stdin = io::stdin();
    let mut failed = false;
    for line in BufReader::new(stdin.lock()).lines() {
        let line = line.context("reading shell input")?;
        match runtime.execute_line(&line) {
            Ok(LineAction::Exit) => break,
            Ok(LineAction::Continue) => {}
            Err(err) => {
                if !continue_on_error {
                    return Err(err);
                }
                eprintln!("error: {err:#}");
                failed = true;
            }
        }
    }
    if failed {
        bail!("one or more shell commands failed");
    }
    Ok(())
}

fn shell_history_path(no_history: bool) -> Option<PathBuf> {
    if no_history || shell::env_flag("FRAGE_SHELL_NO_HISTORY") {
        return None;
    }
    if let Ok(path) = std::env::var("FRAGE_HISTORY_FILE") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    match session::default_state_dir() {
        Ok(dir) => Some(dir.join("shell_history")),
        Err(err) => {
            eprintln!("warning: shell history disabled: {err:#}");
            None
        }
    }
}

fn prepare_history_file(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let _file = OpenOptions::new().create(true).append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn run_interactive(runtime: &mut ShellRuntime, history_path: Option<PathBuf>) -> Result<()> {
    let config = RustylineConfig::builder()
        .completion_type(CompletionType::List)
        .auto_add_history(false)
        .build();
    let mut editor: Editor<ShellHelper, DefaultHistory> =
        Editor::with_config(config).context("initializing shell line editor")?;
    editor.set_helper(Some(ShellHelper {
        state: runtime.completion.clone(),
    }));

    let mut history_path = history_path;
    if let Some(path) = history_path.as_deref() {
        if let Err(err) = prepare_history_file(path) {
            eprintln!(
                "warning: shell history disabled ({}): {err}",
                path.display()
            );
            history_path = None;
        } else if let Err(err) = editor.load_history(path) {
            eprintln!(
                "warning: could not load shell history ({}): {err}",
                path.display()
            );
        }
    }

    loop {
        let prompt = runtime.prompt();
        match editor.readline(&prompt) {
            Ok(line) => {
                if let Some(entry) = shell::history_entry(&line) {
                    if !entry.trim().is_empty() {
                        let _ = editor.add_history_entry(entry);
                    }
                }
                match runtime.execute_line(&line) {
                    Ok(LineAction::Exit) => break,
                    Ok(LineAction::Continue) => {}
                    Err(err) => eprintln!("error: {err:#}"),
                }
            }
            Err(ReadlineError::Eof) => break,
            Err(ReadlineError::Interrupted) => {
                println!();
                continue;
            }
            Err(err) => return Err(anyhow!("reading shell input: {err}")),
        }
    }

    if let Some(path) = history_path.as_deref() {
        if let Err(err) = editor.save_history(path) {
            eprintln!(
                "warning: could not save shell history ({}): {err}",
                path.display()
            );
        }
    }
    Ok(())
}
