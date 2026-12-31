use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use frage::crypto::KdfConfig;
use frage::remote::{check_card, clone_repository, push_repository, CardRemote};
use frage::repository::Repository;
use frage::store::CardStore;
use frage::totp;
use frage::util::{now_unix, random_hex};
use portable_pty::{native_pty_system, CommandBuilder, PtySize};

const PASSPHRASE: &str = "correct horse battery staple 42";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("frage-cli-{name}-{}", random_hex(8)));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn http_get(port: u16, target: &str, cookie: Option<&str>) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut request =
        format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    if let Some(cookie) = cookie {
        request.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn cli_serve_end_to_end_login_and_overview() {
    let root = TempDir::new("repo");
    let state = TempDir::new("state");
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();
    fs::write(root.path.join("hello.txt"), "hello from cli\n").unwrap();
    repo.add_paths(&[".".to_string()]).unwrap();
    repo.commit("cli smoke commit", "alice").unwrap();
    let repo_id = repo.state.repo_id.clone();

    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_frage"))
        .args([
            "--repository",
            root.path.to_str().unwrap(),
            "serve",
            "--port",
            "0",
        ])
        .env("FRAGE_PASSPHRASE", PASSPHRASE)
        .env("FRAGE_TOTP", &code)
        .env("FRAGE_STATE_DIR", &state.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = ChildGuard(child);
    let mut reader = BufReader::new(stdout);

    let mut login_url: Option<String> = None;
    for _ in 0..20 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        if read == 0 {
            break;
        }
        if let Some(url) = line.trim().strip_prefix("One-time login URL: ") {
            login_url = Some(url.to_string());
            break;
        }
    }
    let login_url = match login_url {
        Some(url) => url,
        None => {
            let mut stderr = String::new();
            if let Some(mut pipe) = guard.0.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("server did not print a login URL; stderr: {stderr}");
        }
    };

    let rest = login_url
        .strip_prefix("http://")
        .expect("login URL should use http://");
    let (addr, path) = rest.split_once('/').expect("login URL should have a path");
    let port: u16 = addr
        .rsplit_once(':')
        .expect("address should include a port")
        .1
        .parse()
        .unwrap();
    let token = path
        .strip_prefix("login?token=")
        .expect("login path should include the token");
    let target = format!("/{path}");

    let login = http_get(port, &target, None);
    assert!(login.starts_with("HTTP/1.1 302 Found\r\n"), "{login}");
    assert!(
        login.contains(&format!("Set-Cookie: frage_session={token}")),
        "{login}"
    );

    let cookie = format!("frage_session={token}");
    let overview = http_get(port, "/", Some(&cookie));
    assert!(overview.starts_with("HTTP/1.1 200 OK\r\n"), "{overview}");
    assert!(overview.contains(&repo_id), "{overview}");
    assert!(overview.contains("cli smoke commit"), "{overview}");

    let commits = http_get(port, "/commits", Some(&cookie));
    assert!(commits.starts_with("HTTP/1.1 200 OK\r\n"), "{commits}");
    assert!(commits.contains("cli smoke commit"), "{commits}");

    let tree = http_get(port, "/tree/main/hello.txt", Some(&cookie));
    assert!(tree.starts_with("HTTP/1.1 200 OK\r\n"), "{tree}");
    assert!(tree.contains("hello from cli"), "{tree}");

    let unauthorized = http_get(port, "/", None);
    assert!(
        unauthorized.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{unauthorized}"
    );
    drop(guard);

    // `serve --foreground` is accepted inside the shell as an explicit
    // blocking opt-in.
    let mut shell_child = Command::new(env!("CARGO_BIN_EXE_frage"))
        .args([
            "--repository",
            root.path.to_str().unwrap(),
            "shell",
            "-c",
            "serve --foreground --port 0",
        ])
        .env("FRAGE_PASSPHRASE", PASSPHRASE)
        .env("FRAGE_TOTP", &code)
        .env("FRAGE_STATE_DIR", &state.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = shell_child.stdout.take().unwrap();
    let mut shell_guard = ChildGuard(shell_child);
    let mut reader = BufReader::new(stdout);
    let mut shell_login = None;
    for _ in 0..20 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        if read == 0 {
            break;
        }
        if let Some(url) = line.trim().strip_prefix("One-time login URL: ") {
            shell_login = Some(url.to_string());
            break;
        }
    }
    if shell_login.is_none() {
        let mut stderr = String::new();
        if let Some(mut pipe) = shell_guard.0.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        panic!("shell serve --foreground did not print a login URL; stderr: {stderr}");
    }
}

#[test]
fn cli_compact_command_rewrites_card() {
    let card = TempDir::new("compact-card");
    let pc = TempDir::new("compact-pc");
    let state = TempDir::new("compact-state");
    let secret = totp::generate_secret();
    let card_store =
        CardStore::initialize(&card.path, PASSPHRASE, &secret[..], KdfConfig::for_tests()).unwrap();
    assert!(card_store.repo_dir.is_dir());
    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let mut local = clone_repository(&card.path, &pc.path, PASSPHRASE, &code, now_unix())
        .unwrap()
        .repository;
    fs::write(pc.path.join("hello.txt"), "hello\n").unwrap();
    local.add_paths(&["hello.txt".to_string()]).unwrap();
    local.commit("cli compact smoke", "alice").unwrap();
    let pushed = push_repository(&mut local, &card.path, PASSPHRASE, &code, now_unix()).unwrap();
    assert_eq!(pushed.generation, 2);
    // Release the file-mode card lock before invoking a separate CLI process.
    drop(card_store);

    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_frage"))
        .args(["compact", card.path.to_str().unwrap()])
        .env("FRAGE_PASSPHRASE", PASSPHRASE)
        .env("FRAGE_TOTP", &code)
        .env("FRAGE_STATE_DIR", &state.path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "compact failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("Compacted card repository to generation 3."),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("Objects removed:"), "stdout: {stdout}");
    assert!(
        stdout.contains("Old metadata files removed:"),
        "stdout: {stdout}"
    );

    let check = check_card(&card.path, PASSPHRASE, &code, now_unix()).unwrap();
    assert_eq!(check.generation, 3);
    assert_eq!(check.objects_checked, pushed.objects_pushed);
}

#[test]
fn cli_rebase_command_replays_onto_upstream() {
    let root = TempDir::new("rebase-repo");
    let state = TempDir::new("rebase-state");
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();
    fs::write(root.path.join("base.txt"), "base\n").unwrap();
    repo.add_paths(&["base.txt".to_string()]).unwrap();
    repo.commit("base", "alice").unwrap();
    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    fs::write(root.path.join("feature.txt"), "feature\n").unwrap();
    repo.add_paths(&["feature.txt".to_string()]).unwrap();
    repo.commit("feature work", "alice").unwrap();
    repo.switch_branch("main").unwrap();
    fs::write(root.path.join("main.txt"), "main\n").unwrap();
    repo.add_paths(&["main.txt".to_string()]).unwrap();
    repo.commit("main work", "alice").unwrap();
    repo.switch_branch("feature").unwrap();
    let old_tip = repo.head_commit().unwrap();

    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_frage"))
        .args([
            "--repository",
            root.path.to_str().unwrap(),
            "rebase",
            "main",
        ])
        .env("FRAGE_PASSPHRASE", PASSPHRASE)
        .env("FRAGE_TOTP", &code)
        .env("FRAGE_STATE_DIR", &state.path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "rebase failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("Rebased 1 commit(s) onto main:"),
        "stdout: {stdout}"
    );

    let reopened = Repository::open(&root.path, PASSPHRASE, &code, now_unix()).unwrap();
    assert_eq!(reopened.state.head, "feature");
    assert_ne!(reopened.head_commit().unwrap(), old_tip);
    assert_eq!(
        fs::read_to_string(root.path.join("feature.txt")).unwrap(),
        "feature\n"
    );
    assert_eq!(
        fs::read_to_string(root.path.join("main.txt")).unwrap(),
        "main\n"
    );
    let status = reopened.status().unwrap();
    assert!(status.staged.is_empty());
    assert!(status.unstaged.is_empty());
    assert!(status.untracked.is_empty());
}

#[test]
fn cli_recovery_passphrase_and_device_enrollment_flow() {
    let card = TempDir::new("cli-enroll-card");
    let pc1 = TempDir::new("cli-enroll-pc1");
    let pc2 = TempDir::new("cli-enroll-pc2");
    let pc3 = TempDir::new("cli-enroll-pc3");
    let state = TempDir::new("cli-enroll-state");
    let secret = totp::generate_secret();
    CardStore::initialize(&card.path, PASSPHRASE, &secret[..], KdfConfig::for_tests()).unwrap();
    let totp_now = || totp::code_at(&secret[..], now_unix()).unwrap();
    let mut repo = clone_repository(&card.path, &pc1.path, PASSPHRASE, &totp_now(), now_unix())
        .unwrap()
        .repository;
    fs::write(pc1.path.join("a.txt"), "a\n").unwrap();
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    repo.commit("a", "alice").unwrap();
    push_repository(&mut repo, &card.path, PASSPHRASE, &totp_now(), now_unix()).unwrap();

    let first_line = |stdout: &str, prefix: &str| -> String {
        stdout
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix(prefix)
                    .map(|s| s.trim().to_string())
            })
            .unwrap_or_else(|| panic!("missing line starting with {prefix}; stdout: {stdout}"))
    };

    let card_s = card.path.to_str().unwrap().to_string();

    // Recovery generate + unlock + TOTP reveal.
    let (ok, stdout, stderr) = run_frage(
        &["recovery", "generate", &card_s, "--count", "1"],
        &[
            ("FRAGE_PASSPHRASE", PASSPHRASE),
            ("FRAGE_TOTP", &totp_now()),
        ],
        &state.path,
    );
    assert!(
        ok,
        "recovery generate failed: stdout={stdout} stderr={stderr}"
    );
    let recovery = stdout
        .lines()
        .map(|line| line.trim())
        .find(|line| line.starts_with("FRAGE-REC-"))
        .unwrap_or_else(|| panic!("missing recovery code; stdout: {stdout}"))
        .to_string();

    let (ok, stdout, stderr) = run_frage(
        &["recovery", "unlock", &card_s, "--code", &recovery],
        &[],
        &state.path,
    );
    assert!(
        ok,
        "recovery unlock failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("Recovery code accepted for card repository."));

    let (ok, stdout, stderr) = run_frage(
        &["recovery", "totp", &card_s, "--code", &recovery],
        &[],
        &state.path,
    );
    assert!(ok, "recovery totp failed: stdout={stdout} stderr={stderr}");
    assert!(stdout.contains(&totp::encode_secret(&secret[..])));

    // Clone with recovery code.
    let pc3_s = pc3.path.to_str().unwrap().to_string();
    let (ok, stdout, stderr) = run_frage(
        &["clone", &card_s, &pc3_s, "--recovery-code", &recovery],
        &[],
        &state.path,
    );
    assert!(
        ok,
        "clone --recovery-code failed: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(fs::read_to_string(pc3.path.join("a.txt")).unwrap(), "a\n");

    // Device invite + enrollment clone.
    let (ok, stdout, stderr) = run_frage(
        &[
            "device",
            "invite",
            &card_s,
            "--label",
            "cli-laptop",
            "--ttl",
            "60",
        ],
        &[
            ("FRAGE_PASSPHRASE", PASSPHRASE),
            ("FRAGE_TOTP", &totp_now()),
        ],
        &state.path,
    );
    assert!(ok, "device invite failed: stdout={stdout} stderr={stderr}");
    let invite = first_line(&stdout, "Invite code:");
    assert!(invite.starts_with("FRAGE-ENROLL-"));

    const DEVICE_PASS: &str = "cli device passphrase 123";
    let pc2_s = pc2.path.to_str().unwrap().to_string();
    let (ok, stdout, stderr) = run_frage(
        &["clone", &card_s, &pc2_s, "--enroll", &invite],
        &[("FRAGE_NEW_PASSPHRASE", DEVICE_PASS)],
        &state.path,
    );
    assert!(ok, "clone --enroll failed: stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("Device label:      cli-laptop"),
        "stdout: {stdout}"
    );
    assert_eq!(fs::read_to_string(pc2.path.join("a.txt")).unwrap(), "a\n");

    let store = CardStore::open(&card.path).unwrap();
    assert_eq!(store.envelope.device_slots.len(), 1);
    assert_eq!(store.envelope.device_slots[0].label, "cli-laptop");
    let slot_id = store.envelope.device_slots[0].id.clone();
    // Release the file-mode card lock before invoking separate CLI processes.
    drop(store);

    let (ok, stdout, stderr) = run_frage(
        &["device", "list", &card_s],
        &[
            ("FRAGE_PASSPHRASE", PASSPHRASE),
            ("FRAGE_TOTP", &totp_now()),
        ],
        &state.path,
    );
    assert!(ok, "device list failed: stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("cli-laptop"), "stdout: {stdout}");
    assert!(stdout.contains("Device slots:"), "stdout: {stdout}");

    // CLI passphrase change, then reset with recovery code.
    let (ok, stdout, stderr) = run_frage(
        &["passphrase", "change", &card_s],
        &[
            ("FRAGE_PASSPHRASE", PASSPHRASE),
            ("FRAGE_TOTP", &totp_now()),
            ("FRAGE_NEW_PASSPHRASE", "cli new card passphrase 123"),
        ],
        &state.path,
    );
    assert!(
        ok,
        "passphrase change failed: stdout={stdout} stderr={stderr}"
    );
    assert!(CardRemote::open(&card.path, PASSPHRASE, &totp_now(), now_unix()).is_err());
    assert!(CardRemote::open(
        &card.path,
        "cli new card passphrase 123",
        &totp_now(),
        now_unix()
    )
    .is_ok());

    let (ok, stdout, stderr) = run_frage(
        &["passphrase", "reset", &card_s, "--recovery-code", &recovery],
        &[("FRAGE_NEW_PASSPHRASE", "cli reset card passphrase 456")],
        &state.path,
    );
    assert!(
        ok,
        "passphrase reset failed: stdout={stdout} stderr={stderr}"
    );
    assert!(CardRemote::open(
        &card.path,
        "cli new card passphrase 123",
        &totp_now(),
        now_unix()
    )
    .is_err());
    assert!(CardRemote::open(
        &card.path,
        "cli reset card passphrase 456",
        &totp_now(),
        now_unix()
    )
    .is_ok());

    // Revoke the enrolled device slot via CLI.
    let (ok, stdout, stderr) = run_frage(
        &["device", "revoke", &card_s, &slot_id],
        &[
            ("FRAGE_PASSPHRASE", "cli reset card passphrase 456"),
            ("FRAGE_TOTP", &totp_now()),
        ],
        &state.path,
    );
    assert!(ok, "device revoke failed: stdout={stdout} stderr={stderr}");
    assert!(CardRemote::open(&card.path, DEVICE_PASS, &totp_now(), now_unix()).is_err());
    assert!(CardRemote::open(
        &card.path,
        "cli reset card passphrase 456",
        &totp_now(),
        now_unix()
    )
    .is_ok());
    assert!(Repository::open(&pc2.path, DEVICE_PASS, &totp_now(), now_unix()).is_ok());
}

fn run_frage(
    args: &[&str],
    envs: &[(&str, &str)],
    state: &std::path::Path,
) -> (bool, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_frage"));
    command
        .args(args)
        .env("FRAGE_STATE_DIR", state)
        .env_remove("FRAGE_NEW_PASSPHRASE")
        .env_remove("FRAGE_DEVICE_CONFIRM")
        .stdin(Stdio::null());
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn cli_interactive_merge_and_rebase_continue_abort() {
    let root = TempDir::new("cli-conflict");
    let state = TempDir::new("cli-conflict-state");
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();
    fs::write(root.path.join("base.txt"), "base\n").unwrap();
    repo.add_paths(&["base.txt".to_string()]).unwrap();
    repo.commit("base", "alice").unwrap();
    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    fs::write(root.path.join("conflict.txt"), "feature\n").unwrap();
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    let feature_commit = repo.commit("feature work", "alice").unwrap();
    repo.switch_branch("main").unwrap();
    fs::write(root.path.join("conflict.txt"), "main\n").unwrap();
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    repo.commit("main work", "alice").unwrap();
    drop(repo);

    let root_s = root.path.to_str().unwrap().to_string();
    let mut code = totp::code_at(&secret[..], now_unix()).unwrap();

    // Merge conflict leaves markers and pending state, exits nonzero, and
    // status reports the unresolved path.
    let envs = [
        ("FRAGE_PASSPHRASE", PASSPHRASE),
        ("FRAGE_TOTP", code.as_str()),
    ];
    let (ok, _stdout, stderr) = run_frage(
        &["--repository", &root_s, "merge", "feature"],
        &envs,
        &state.path,
    );
    assert!(!ok, "merge conflict should fail");
    assert!(stderr.contains("merge conflicts"), "stderr={stderr}");
    assert!(stderr.contains("frage merge --continue"), "stderr={stderr}");
    assert_eq!(
        fs::read_to_string(root.path.join("conflict.txt")).unwrap(),
        "<<<<<<< HEAD\nmain\n=======\nfeature\n>>>>>>> feature\n"
    );
    let (ok, stdout, stderr) = run_frage(&["--repository", &root_s, "status"], &envs, &state.path);
    assert!(ok, "status failed: stderr={stderr}");
    assert!(stdout.contains("Merge in progress."), "stdout={stdout}");
    assert!(stdout.contains("Unresolved conflicts:"), "stdout={stdout}");
    assert!(stdout.contains("U conflict.txt"), "stdout={stdout}");

    fs::write(root.path.join("conflict.txt"), "cli resolved\n").unwrap();
    let (ok, _stdout, stderr) = run_frage(
        &["--repository", &root_s, "add", "conflict.txt"],
        &envs,
        &state.path,
    );
    assert!(ok, "add failed: stderr={stderr}");
    let (ok, stdout, stderr) = run_frage(
        &["--repository", &root_s, "merge", "--continue"],
        &envs,
        &state.path,
    );
    assert!(
        ok,
        "merge --continue failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("Merge completed:"), "stdout={stdout}");
    code = totp::code_at(&secret[..], now_unix()).unwrap();
    let mut repo = Repository::open(&root.path, PASSPHRASE, &code, now_unix()).unwrap();
    assert!(!repo.has_pending_operation());
    assert_eq!(repo.state.branches.get("feature"), Some(&feature_commit));
    assert_eq!(
        fs::read_to_string(root.path.join("conflict.txt")).unwrap(),
        "cli resolved\n"
    );
    assert!(repo.status().unwrap().unstaged.is_empty());

    // Prepare a conflicting rebase on top of the merge result.
    repo.switch_branch("feature").unwrap();
    fs::write(root.path.join("conflict.txt"), "feature two\n").unwrap();
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    let feature2 = repo.commit("feature two", "alice").unwrap();
    repo.switch_branch("main").unwrap();
    fs::write(root.path.join("conflict.txt"), "main two\n").unwrap();
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    repo.commit("main two", "alice").unwrap();
    repo.switch_branch("feature").unwrap();
    drop(repo);

    code = totp::code_at(&secret[..], now_unix()).unwrap();
    let envs = [
        ("FRAGE_PASSPHRASE", PASSPHRASE),
        ("FRAGE_TOTP", code.as_str()),
    ];
    let (ok, _stdout, stderr) = run_frage(
        &["--repository", &root_s, "rebase", "main"],
        &envs,
        &state.path,
    );
    assert!(!ok, "rebase conflict should fail");
    assert!(stderr.contains("rebase conflict"), "stderr={stderr}");
    assert!(
        stderr.contains("frage rebase --continue"),
        "stderr={stderr}"
    );
    let marked = fs::read_to_string(root.path.join("conflict.txt")).unwrap();
    assert!(
        marked.starts_with("<<<<<<< HEAD\nmain two\n=======\nfeature two\n>>>>>>> "),
        "{marked}"
    );

    let (ok, stdout, stderr) = run_frage(
        &["--repository", &root_s, "rebase", "--abort"],
        &envs,
        &state.path,
    );
    assert!(ok, "rebase --abort failed: stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("Rebase aborted."), "stdout={stdout}");
    code = totp::code_at(&secret[..], now_unix()).unwrap();
    let repo = Repository::open(&root.path, PASSPHRASE, &code, now_unix()).unwrap();
    assert!(!repo.has_pending_operation());
    assert_eq!(repo.state.branches.get("feature"), Some(&feature2));
    assert_eq!(
        fs::read_to_string(root.path.join("conflict.txt")).unwrap(),
        "feature two\n"
    );
    drop(repo);

    code = totp::code_at(&secret[..], now_unix()).unwrap();
    let envs = [
        ("FRAGE_PASSPHRASE", PASSPHRASE),
        ("FRAGE_TOTP", code.as_str()),
    ];
    let (ok, _stdout, stderr) = run_frage(
        &["--repository", &root_s, "rebase", "main"],
        &envs,
        &state.path,
    );
    assert!(!ok, "rebase conflict should fail again: stderr={stderr}");
    fs::write(root.path.join("conflict.txt"), "cli rebase resolved\n").unwrap();
    let (ok, _stdout, stderr) = run_frage(
        &["--repository", &root_s, "add", "conflict.txt"],
        &envs,
        &state.path,
    );
    assert!(ok, "add failed: stderr={stderr}");
    let (ok, stdout, stderr) = run_frage(
        &["--repository", &root_s, "rebase", "--continue"],
        &envs,
        &state.path,
    );
    assert!(
        ok,
        "rebase --continue failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("Rebase completed:"), "stdout={stdout}");
    code = totp::code_at(&secret[..], now_unix()).unwrap();
    let repo = Repository::open(&root.path, PASSPHRASE, &code, now_unix()).unwrap();
    assert!(!repo.has_pending_operation());
    assert_ne!(repo.state.branches.get("feature"), Some(&feature2));
    assert_eq!(
        fs::read_to_string(root.path.join("conflict.txt")).unwrap(),
        "cli rebase resolved\n"
    );
    let status = repo.status().unwrap();
    assert!(status.staged.is_empty() && status.unstaged.is_empty() && status.untracked.is_empty());
}

#[test]
fn cli_rotate_key_local_and_card() {
    let root = TempDir::new("rotate-local");
    let state = TempDir::new("rotate-state");
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();
    fs::write(root.path.join("a.txt"), "a\n").unwrap();
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    let head = repo.commit("initial", "alice").unwrap();
    let now = now_unix();
    let codes = repo
        .generate_recovery_codes(2, now, KdfConfig::for_tests)
        .unwrap();
    let old_data_key = *repo.data_key;
    drop(repo);

    let root_s = root.path.to_str().unwrap().to_string();
    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    const NEW_PASS: &str = "cli rotated local passphrase 123";
    let (ok, stdout, stderr) = run_frage(
        &["--repository", &root_s, "rotate-key"],
        &[
            ("FRAGE_PASSPHRASE", PASSPHRASE),
            ("FRAGE_TOTP", &code),
            ("FRAGE_NEW_PASSPHRASE", NEW_PASS),
        ],
        &state.path,
    );
    assert!(
        ok,
        "rotate-key local failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("Rotated local repository data key."),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("Objects re-encrypted:"), "stdout: {stdout}");
    assert!(
        stdout.contains("Recovery codes cleared: 2"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("Object IDs and refs are unchanged."),
        "stdout: {stdout}"
    );
    assert!(Repository::open(&root.path, PASSPHRASE, &code, now_unix()).is_err());
    assert!(Repository::open_with_recovery_code(&root.path, &codes[0], now_unix()).is_err());
    let reopened = Repository::open(&root.path, NEW_PASS, &code, now_unix()).unwrap();
    assert_ne!(*reopened.data_key, old_data_key);
    assert_eq!(reopened.state.branches.get("main"), Some(&head));
    assert_eq!(fs::read_to_string(root.path.join("a.txt")).unwrap(), "a\n");
    assert_eq!(*reopened.decrypt_totp_secret().unwrap(), secret[..]);
    assert!(reopened.check_local().is_ok());

    // Card rotation through the CLI: omitting FRAGE_NEW_PASSPHRASE keeps the
    // current passphrase while still rotating and re-encrypting under a fresh key.
    let card = TempDir::new("rotate-card");
    let pc = TempDir::new("rotate-pc");
    let secret = totp::generate_secret();
    let now = now_unix();
    let code = totp::code_at(&secret[..], now).unwrap();
    CardStore::initialize(&card.path, PASSPHRASE, &secret[..], KdfConfig::for_tests()).unwrap();
    let mut local = clone_repository(&card.path, &pc.path, PASSPHRASE, &code, now)
        .unwrap()
        .repository;
    fs::write(pc.path.join("card.txt"), "card data\n").unwrap();
    local.add_paths(&["card.txt".to_string()]).unwrap();
    let card_head = local.commit("card commit", "alice").unwrap();
    let pushed = push_repository(&mut local, &card.path, PASSPHRASE, &code, now).unwrap();
    assert_eq!(pushed.generation, 2);
    let old_card_key = *CardRemote::open(&card.path, PASSPHRASE, &code, now)
        .unwrap()
        .data_key;
    let mut store = CardStore::open(&card.path).unwrap();
    let card_codes = store
        .generate_recovery_codes(PASSPHRASE, &code, 1, now, KdfConfig::for_tests)
        .unwrap();
    drop(store);
    drop(local);

    let card_s = card.path.to_str().unwrap().to_string();
    let code2 = totp::code_at(&secret[..], now_unix()).unwrap();
    let (ok, stdout, stderr) = run_frage(
        &["rotate-key", &card_s],
        &[("FRAGE_PASSPHRASE", PASSPHRASE), ("FRAGE_TOTP", &code2)],
        &state.path,
    );
    assert!(
        ok,
        "rotate-key card failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("Rotated card repository data key to generation 3."),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("Chunks re-encrypted:"), "stdout: {stdout}");
    assert!(stdout.contains("Old segments removed:"), "stdout: {stdout}");
    assert!(
        stdout.contains("Recovery codes cleared: 1"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("Object IDs and refs are unchanged."),
        "stdout: {stdout}"
    );
    let check = check_card(&card.path, PASSPHRASE, &code2, now_unix()).unwrap();
    assert_eq!(check.generation, 3);
    let rotated = CardRemote::open(&card.path, PASSPHRASE, &code2, now_unix()).unwrap();
    assert_ne!(*rotated.data_key, old_card_key);
    assert_eq!(rotated.metadata.branches.get("main"), Some(&card_head));
    drop(rotated);
    assert!(CardStore::open(&card.path)
        .unwrap()
        .unlock_with_recovery_code(&card_codes[0], now_unix())
        .is_err());
    let fresh = TempDir::new("rotate-fresh");
    let fresh_repo = clone_repository(&card.path, &fresh.path, PASSPHRASE, &code2, now_unix())
        .unwrap()
        .repository;
    assert_eq!(fresh_repo.state.branches.get("main"), Some(&card_head));
    assert_eq!(
        fs::read_to_string(fresh.path.join("card.txt")).unwrap(),
        "card data\n"
    );
}

#[test]
fn cli_format_validation_and_device_guards() {
    let root = TempDir::new("cli-format");
    let state = TempDir::new("cli-format-state");
    let container = root.path.join("card.FRAGE.blk");
    let container_s = container.to_str().unwrap().to_string();
    let plain = root.path.join("plain.txt");
    fs::write(&plain, b"not a device").unwrap();
    let plain_s = plain.to_str().unwrap().to_string();

    // Flag/mode validation happens before any credentials are requested.
    let (ok, _, stderr) = run_frage(
        &["format", &container_s, "--mode", "invalid"],
        &[],
        &state.path,
    );
    assert!(!ok);
    assert!(
        stderr.contains("unsupported storage mode"),
        "stderr: {stderr}"
    );

    let (ok, _, stderr) = run_frage(
        &["format", &container_s, "--mode", "device"],
        &[],
        &state.path,
    );
    assert!(!ok);
    assert!(stderr.contains("--preallocate-mib"), "stderr: {stderr}");

    let (ok, _, stderr) = run_frage(
        &["format", &container_s, "--mode", "block", "--force-claim"],
        &[],
        &state.path,
    );
    assert!(!ok);
    assert!(
        stderr.contains("only valid with --mode device"),
        "stderr: {stderr}"
    );

    let (ok, _, stderr) = run_frage(
        &[
            "format",
            &container_s,
            "--mode",
            "raw",
            "--preallocate-mib",
            "4",
        ],
        &[],
        &state.path,
    );
    assert!(!ok);
    assert!(
        stderr.contains("only valid with --mode block or --mode device"),
        "stderr: {stderr}"
    );

    // A regular file is never accepted as a physical device target, and the
    // refusal happens before passphrase/TOTP prompts or any writes.
    let (ok, _, stderr) = run_frage(
        &[
            "format",
            &plain_s,
            "--mode",
            "device",
            "--preallocate-mib",
            "4",
        ],
        &[],
        &state.path,
    );
    assert!(!ok);
    assert!(stderr.contains("refusing"), "stderr: {stderr}");
    assert_eq!(fs::read(&plain).unwrap(), b"not a device");

    #[cfg(windows)]
    {
        let (ok, _, stderr) = run_frage(
            &[
                "format",
                r"\\.\PhysicalDrive0",
                "--mode",
                "device",
                "--preallocate-mib",
                "1",
            ],
            &[],
            &state.path,
        );
        assert!(!ok);
        assert!(stderr.contains("PhysicalDrive0"), "stderr: {stderr}");

        let (ok, _, stderr) = run_frage(
            &[
                "format",
                r"\\.\C:",
                "--mode",
                "device",
                "--preallocate-mib",
                "1",
            ],
            &[],
            &state.path,
        );
        assert!(!ok);
        assert!(stderr.contains("refusing"), "stderr: {stderr}");
    }
    #[cfg(unix)]
    {
        let (ok, _, stderr) = run_frage(
            &[
                "format",
                "/dev/null",
                "--mode",
                "device",
                "--preallocate-mib",
                "1",
            ],
            &[],
            &state.path,
        );
        assert!(!ok);
        assert!(stderr.contains("not a block device"), "stderr: {stderr}");
    }

    assert!(!container.exists());
    assert!(!root.path.join("FRAGE").exists());
}

#[test]
fn cli_format_preflight_rejects_existing_targets_before_totp() {
    let root = TempDir::new("cli-format-preflight");
    let state = TempDir::new("cli-format-preflight-state");

    // Existing non-empty file-mode repository.
    let file_card = root.path.join("existing-card");
    let file_repo = file_card.join("FRAGE");
    fs::create_dir_all(&file_repo).unwrap();
    let marker = file_repo.join("marker.txt");
    fs::write(&marker, b"keep").unwrap();
    let (ok, stdout, stderr) = run_frage(
        &["format", file_card.to_str().unwrap(), "--mode", "file"],
        &[],
        &state.path,
    );
    assert!(!ok, "existing file-mode target should be refused");
    assert!(
        stderr.contains("already exists") || stderr.contains("not empty"),
        "stderr: {stderr}"
    );
    assert!(
        !stdout.contains("Frage first-time TOTP enrollment") && !stdout.contains("Secret:"),
        "credentials/TOTP must not be shown before preflight fails; stdout: {stdout}"
    );
    assert_eq!(fs::read(&marker).unwrap(), b"keep");

    // Existing raw image target.
    let raw_image = root.path.join("existing.FRAGE.img");
    fs::write(&raw_image, b"keep raw").unwrap();
    let (ok, stdout, stderr) = run_frage(
        &["format", raw_image.to_str().unwrap(), "--mode", "raw"],
        &[],
        &state.path,
    );
    assert!(!ok, "existing raw target should be refused");
    assert!(stderr.contains("already exists"), "stderr: {stderr}");
    assert!(
        !stdout.contains("Frage first-time TOTP enrollment") && !stdout.contains("Secret:"),
        "credentials/TOTP must not be shown before raw preflight fails; stdout: {stdout}"
    );
    assert_eq!(fs::read(&raw_image).unwrap(), b"keep raw");

    // Existing block container target.
    let block_image = root.path.join("existing.FRAGE.blk");
    fs::write(&block_image, b"keep block").unwrap();
    let (ok, stdout, stderr) = run_frage(
        &["format", block_image.to_str().unwrap(), "--mode", "block"],
        &[],
        &state.path,
    );
    assert!(!ok, "existing block target should be refused");
    assert!(stderr.contains("already exists"), "stderr: {stderr}");
    assert!(
        !stdout.contains("Frage first-time TOTP enrollment") && !stdout.contains("Secret:"),
        "credentials/TOTP must not be shown before block preflight fails; stdout: {stdout}"
    );
    assert_eq!(fs::read(&block_image).unwrap(), b"keep block");

    // Too-small block capacity fails before any enrollment output.
    let tiny = root.path.join("tiny.FRAGE.blk");
    let (ok, stdout, stderr) = run_frage(
        &[
            "format",
            tiny.to_str().unwrap(),
            "--mode",
            "block",
            "--preallocate-mib",
            "0",
        ],
        &[],
        &state.path,
    );
    assert!(!ok, "zero capacity should be refused");
    assert!(stderr.contains("too small"), "stderr: {stderr}");
    assert!(
        !stdout.contains("Frage first-time TOTP enrollment") && !stdout.contains("Secret:"),
        "credentials/TOTP must not be shown before capacity preflight fails; stdout: {stdout}"
    );
    assert!(!tiny.exists());
}

fn run_frage_stdin(
    args: &[&str],
    envs: &[(&str, &str)],
    state: &std::path::Path,
    script: &str,
) -> (bool, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_frage"));
    command
        .args(args)
        .env("FRAGE_STATE_DIR", state)
        .env_remove("FRAGE_NEW_PASSPHRASE")
        .env_remove("FRAGE_DEVICE_CONFIRM")
        .env_remove("FRAGE_SHELL_YES")
        .env_remove("FRAGE_SHELL_NO_HISTORY")
        .env_remove("FRAGE_HISTORY_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        command.env(key, value);
    }
    let mut child = command.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(script.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn shell_quote(path: &std::path::Path) -> String {
    format!("\"{}\"", path.to_string_lossy())
}

#[test]
fn cli_shell_scripted_local_workflow_and_context() {
    let outer = TempDir::new("shell-local");
    let state = TempDir::new("shell-local-state");
    let root = outer.path.join("work repo");
    fs::create_dir_all(&root).unwrap();
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();
    fs::write(root.join("base.txt"), "base\n").unwrap();
    repo.add_paths(&["base.txt".to_string()]).unwrap();
    repo.commit("base commit", "alice").unwrap();
    drop(repo);
    fs::write(root.join("new file.txt"), "hello shell\n").unwrap();
    fs::write(root.join("feature.txt"), "feature work\n").unwrap();

    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let envs = [
        ("FRAGE_PASSPHRASE", PASSPHRASE),
        ("FRAGE_TOTP", code.as_str()),
    ];
    let repo_arg = shell_quote(&root);
    let script = format!(
        "pwd\n\
         context\n\
         open {repo_arg}\n\
         context\n\
         status\n\
         add \"new file.txt\"\n\
         commit -m \"shell commit message\"\n\
         branch create feature\n\
         switch feature\n\
         context\n\
         add .\n\
         commit -m \"feature commit\"\n\
         switch main\n\
         merge feature\n\
         branch\n\
         tag create v1\n\
         tag list\n\
         log --all --limit 5\n\
         show HEAD\n\
         pull-request create --source feature --target main --title \"Shell PR\" --description \"from shell\"\n\
         pull-request list\n\
         check\n\
         compact --local --yes\n\
         context\n\
         close\n\
         context\n\
         exit\n"
    );
    let (ok, stdout, stderr) = run_frage_stdin(&["shell"], &envs, &state.path, &script);
    assert!(ok, "shell script failed: stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("No repository or card context is open."),
        "{stdout}"
    );
    assert!(
        stdout.contains("Opened local repository [work repo]"),
        "{stdout}"
    );
    assert!(stdout.contains("Context: local repository"), "{stdout}");
    assert!(stdout.contains("Branch: main"), "{stdout}");
    assert!(stdout.contains("Staged 1 path(s)."), "{stdout}");
    assert!(stdout.contains("[main "), "{stdout}");
    assert!(stdout.contains("shell commit message"), "{stdout}");
    assert!(stdout.contains("Created branch feature."), "{stdout}");
    assert!(stdout.contains("Switched to branch feature."), "{stdout}");
    assert!(stdout.contains("Branch: feature"), "{stdout}");
    assert!(stdout.contains("Fast-forward main to"), "{stdout}");
    assert!(stdout.contains("* main"), "{stdout}");
    assert!(stdout.contains("Created tag v1 ->"), "{stdout}");
    assert!(
        stdout.contains("Created pull request #1: Shell PR"),
        "{stdout}"
    );
    assert!(
        stdout.contains("#1 [open] Shell PR (feature -> main)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Local repository check passed."),
        "{stdout}"
    );
    assert!(stdout.contains("Compacted local object store."), "{stdout}");
    assert!(stdout.contains("Closed current context."), "{stdout}");
    assert!(
        !contains_shell_prompt(&stdout),
        "unexpected prompt in piped output: {stdout}"
    );

    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let envs = [
        ("FRAGE_PASSPHRASE", PASSPHRASE),
        ("FRAGE_TOTP", code.as_str()),
    ];
    let (ok, stdout, stderr) = run_frage(
        &[
            "shell",
            root.to_str().unwrap(),
            "-c",
            "context",
            "-c",
            "status",
        ],
        &envs,
        &state.path,
    );
    assert!(ok, "one-shot shell failed: stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("Context: local repository"), "{stdout}");
    assert!(stdout.contains("Branch: main"), "{stdout}");
    assert!(stdout.contains("Working tree clean."), "{stdout}");
    assert!(
        !stdout.contains("Opened "),
        "initial context should not print builtin output: {stdout}"
    );
}

fn contains_shell_prompt(stdout: &str) -> bool {
    stdout
        .lines()
        .any(|line| line.trim_start().starts_with("frage>"))
}

#[test]
fn cli_shell_help_meta_commands_and_refusals() {
    let state = TempDir::new("shell-meta-state");
    let (ok, stdout, stderr) = run_frage(
        &[
            "shell",
            "-c",
            "context",
            "-c",
            "pwd",
            "-c",
            "help",
            "-c",
            "help commit",
            "-c",
            "--version",
            "-c",
            "version",
        ],
        &[],
        &state.path,
    );
    assert!(
        ok,
        "meta shell commands failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("No repository or card context is open."),
        "{stdout}"
    );
    assert!(
        stdout.contains(&std::env::current_dir().unwrap().display().to_string()),
        "{stdout}"
    );
    assert!(
        stdout.contains("Frage interactive shell builtins:"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Create a commit from the index"),
        "{stdout}"
    );
    assert!(stdout.contains("frage 0.1.0"), "{stdout}");
    assert!(!stdout.contains("error:"), "{stdout}");

    let (ok, _stdout, stderr) = run_frage(&["shell", "-c", "serve"], &[], &state.path);
    assert!(!ok);
    assert!(stderr.contains("`serve` blocks the shell"), "{stderr}");
    assert!(stderr.contains("separate terminal"), "{stderr}");
    assert!(stderr.contains("serve --foreground"), "{stderr}");

    let (ok, stdout, stderr) = run_frage(&["shell", "-c", "shell"], &[], &state.path);
    assert!(!ok);
    assert!(stderr.contains("cannot be nested"), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");

    let (ok, _stdout, stderr) = run_frage(&["shell", "-c", "bogus-command"], &[], &state.path);
    assert!(!ok);
    assert!(stderr.contains("unrecognized subcommand"), "{stderr}");
    assert!(!stderr.contains("error: error:"), "{stderr}");
}

#[test]
fn cli_shell_script_error_handling_and_continue_on_error() {
    let state = TempDir::new("shell-error-state");

    // Piped scripts stop on the first failure unless --continue-on-error.
    let (ok, stdout, stderr) = run_frage_stdin(
        &["shell"],
        &[],
        &state.path,
        "version\nbogus-command\nversion\n",
    );
    assert!(!ok);
    assert_eq!(stdout.matches("frage 0.1.0").count(), 1, "stdout={stdout}");
    assert!(stderr.contains("unrecognized subcommand"), "{stderr}");

    let (ok, stdout, stderr) = run_frage_stdin(
        &["shell", "--continue-on-error"],
        &[],
        &state.path,
        "version\nbogus-command\nversion\n",
    );
    assert!(!ok);
    assert_eq!(stdout.matches("frage 0.1.0").count(), 2, "stdout={stdout}");
    assert!(stderr.contains("unrecognized subcommand"), "{stderr}");
    assert!(
        stderr.contains("one or more shell commands failed"),
        "{stderr}"
    );

    // Repeatable -c one-shot execution follows the same error policy.
    let (ok, stdout, stderr) = run_frage(
        &[
            "shell",
            "-c",
            "bogus-command",
            "-c",
            "version",
            "--continue-on-error",
        ],
        &[],
        &state.path,
    );
    assert!(!ok);
    assert!(stdout.contains("frage 0.1.0"), "{stdout}");
    assert!(
        stderr.contains("one or more shell commands failed"),
        "{stderr}"
    );

    let (ok, stdout, _stderr) = run_frage_stdin(
        &["shell"],
        &[],
        &state.path,
        "open \"unterminated\nversion\n",
    );
    assert!(!ok);
    assert!(
        !stdout.contains("frage 0.1.0"),
        "unterminated quote should stop the script: {stdout}"
    );
}

#[test]
fn cli_shell_destructive_confirmation_and_yes_override() {
    let root = TempDir::new("shell-destructive");
    let state = TempDir::new("shell-destructive-state");
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();
    fs::write(root.path.join("a.txt"), "a\n").unwrap();
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    repo.commit("initial", "alice").unwrap();
    drop(repo);
    let root_s = root.path.to_str().unwrap().to_string();
    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let envs = [
        ("FRAGE_PASSPHRASE", PASSPHRASE),
        ("FRAGE_TOTP", code.as_str()),
    ];

    // Non-TTY destructive commands fail clearly without --yes/FRAGE_SHELL_YES.
    let (ok, stdout, stderr) = run_frage(
        &["shell", &root_s, "-c", "compact --local"],
        &envs,
        &state.path,
    );
    assert!(!ok);
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("requires confirmation"), "{stderr}");
    assert!(stderr.contains("FRAGE_SHELL_YES"), "{stderr}");

    // A trailing --yes inside the shell command confirms it.
    let (ok, stdout, stderr) = run_frage(
        &["shell", &root_s, "-c", "compact --local --yes"],
        &envs,
        &state.path,
    );
    assert!(
        ok,
        "compact --local --yes failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("Compacted local object store."), "{stdout}");

    // FRAGE_SHELL_YES also works, as does the shell startup --yes flag.
    let mut envs_yes = envs.to_vec();
    envs_yes.push(("FRAGE_SHELL_YES", "1"));
    let (ok, stdout, stderr) = run_frage(
        &["shell", &root_s, "-c", "compact --local"],
        &envs_yes,
        &state.path,
    );
    assert!(
        ok,
        "FRAGE_SHELL_YES compact failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("Compacted local object store."), "{stdout}");

    let (ok, stdout, stderr) = run_frage(
        &["shell", "--yes", &root_s, "-c", "compact --local"],
        &envs,
        &state.path,
    );
    assert!(
        ok,
        "shell --yes compact failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("Compacted local object store."), "{stdout}");

    // format is gated before any filesystem or credential work.
    let card = root.path.join("new-card");
    let (ok, stdout, stderr) = run_frage(
        &["shell", "-c", &format!("format {}", shell_quote(&card))],
        &[],
        &state.path,
    );
    assert!(!ok);
    assert!(stderr.contains("requires confirmation"), "{stderr}");
    assert!(!card.exists());
    assert!(stdout.is_empty(), "{stdout}");
}

#[test]
fn cli_shell_card_context_and_local_only_guard() {
    let root = TempDir::new("shell-card");
    let state = TempDir::new("shell-card-state");
    let card = root.path.join("my-card");
    let destination = root.path.join("cloned pc");
    let secret = totp::generate_secret();
    let store =
        CardStore::initialize(&card, PASSPHRASE, &secret[..], KdfConfig::for_tests()).unwrap();
    drop(store);
    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let envs = [
        ("FRAGE_PASSPHRASE", PASSPHRASE),
        ("FRAGE_TOTP", code.as_str()),
    ];
    let card_s = card.to_str().unwrap().to_string();

    let (ok, stdout, stderr) = run_frage(
        &[
            "shell",
            &card_s,
            "-c",
            "context",
            "-c",
            "check",
            "-c",
            "device list",
        ],
        &envs,
        &state.path,
    );
    assert!(
        ok,
        "card shell commands failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("Context: card repository"), "{stdout}");
    assert!(stdout.contains("Name:   my-card"), "{stdout}");
    assert!(stdout.contains("Card repository check passed."), "{stdout}");
    assert!(stdout.contains("Key envelope for repository"), "{stdout}");
    assert!(!stdout.contains("frage [my-card]"), "{stdout}");

    // compact injects the card path and still requires confirmation.
    let (ok, stdout, stderr) = run_frage(&["shell", &card_s, "-c", "compact"], &envs, &state.path);
    assert!(!ok);
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("requires confirmation"), "{stderr}");

    let (ok, stdout, stderr) = run_frage(
        &["shell", &card_s, "-c", "compact --yes"],
        &envs,
        &state.path,
    );
    assert!(ok, "card compact failed: stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("Compacted card repository to generation 2."),
        "{stdout}"
    );

    // recovery generate gets the card path injected and prints codes without
    // requiring shell history storage.
    let (ok, stdout, stderr) = run_frage(
        &["shell", &card_s, "-c", "recovery generate --count 1"],
        &envs,
        &state.path,
    );
    assert!(
        ok,
        "card recovery generate failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("Generated 1 recovery code(s)."), "{stdout}");
    assert!(stdout.contains("FRAGE-REC-"), "{stdout}");

    // Local-only commands are refused in card context unless --repository is explicit.
    let (ok, stdout, stderr) = run_frage(&["shell", &card_s, "-c", "status"], &envs, &state.path);
    assert!(!ok);
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("needs a local repository context"),
        "{stderr}"
    );

    // clone <destination> in card context injects the card path and adopts
    // the cloned destination as the new local context.
    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let envs = [
        ("FRAGE_PASSPHRASE", PASSPHRASE),
        ("FRAGE_TOTP", code.as_str()),
    ];
    let clone_command = format!("clone {}", shell_quote(&destination));
    let (ok, stdout, stderr) = run_frage(
        &["shell", &card_s, "-c", &clone_command, "-c", "context"],
        &envs,
        &state.path,
    );
    assert!(ok, "card clone failed: stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("Cloned Frage repository."), "{stdout}");
    assert!(
        stdout.contains("Context: local repository [cloned pc]"),
        "{stdout}"
    );
    assert!(destination.join(".frage").join("STATE.FRAGE").is_file());

    // Device revoke is a destructive shell command and needs confirmation.
    let (ok, _stdout, stderr) = run_frage(
        &["shell", &card_s, "-c", "device revoke slot-1"],
        &envs,
        &state.path,
    );
    assert!(!ok);
    assert!(stderr.contains("requires confirmation"), "{stderr}");
}

#[test]
fn cli_shell_non_interactive_modes_do_not_write_history() {
    let state = TempDir::new("shell-history-state");
    let history = state.path.join("shell_history_file");

    let envs = [("FRAGE_HISTORY_FILE", history.to_str().unwrap())];
    let (ok, stdout, stderr) = run_frage_stdin(&["shell"], &envs, &state.path, "version\n");
    assert!(ok, "piped shell failed: stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("frage 0.1.0"), "{stdout}");
    assert!(
        !history.exists(),
        "non-interactive shell must not write history"
    );

    let (ok, stdout, stderr) = run_frage(
        &["shell", "--no-history", "-c", "version"],
        &envs,
        &state.path,
    );
    assert!(ok, "one-shot shell failed: stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("frage 0.1.0"), "{stdout}");
    assert!(!history.exists(), "one-shot shell must not write history");
}

#[test]
fn cli_shell_rejects_initial_path_conflicts_and_invalid_ttl() {
    let state = TempDir::new("shell-args-state");
    let root = TempDir::new("shell-args-repo");
    let (ok, _stdout, stderr) = run_frage(
        &[
            "shell",
            "--repository",
            root.path.to_str().unwrap(),
            root.path.to_str().unwrap(),
        ],
        &[],
        &state.path,
    );
    assert!(!ok);
    assert!(stderr.contains("not both"), "{stderr}");

    let (ok, _stdout, stderr) = run_frage(
        &["shell"],
        &[("FRAGE_SHELL_UNLOCK_TTL", "not-a-number")],
        &state.path,
    );
    assert!(!ok);
    assert!(stderr.contains("FRAGE_SHELL_UNLOCK_TTL"), "{stderr}");
}

fn pty_wait_for_count(
    rx: &mpsc::Receiver<Vec<u8>>,
    output: &mut String,
    needle: &str,
    count: usize,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        if output.matches(needle).count() >= count {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            panic!("timed out waiting for {count} occurrence(s) of {needle:?}; output: {output:?}");
        }
        match rx.recv_timeout(deadline - now) {
            Ok(bytes) => output.push_str(&String::from_utf8_lossy(&bytes)),
            Err(_) => {
                panic!(
                    "timed out waiting for {count} occurrence(s) of {needle:?}; output: {output:?}"
                );
            }
        }
    }
}

#[test]
fn cli_shell_interactive_tty_prompt_unlock_and_history() {
    let root = TempDir::new("shell-pty-repo");
    let state = TempDir::new("shell-pty-state");
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();
    fs::write(root.path.join("base.txt"), "base\n").unwrap();
    repo.add_paths(&["base.txt".to_string()]).unwrap();
    repo.commit("base commit", "alice").unwrap();
    drop(repo);
    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let history = state.path.join("shell_history");

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: 40,
            cols: 240,
            pixel_width: 0,
            pixel_height: 0,
        })
        .unwrap();
    let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_frage"));
    command.arg("shell");
    command.arg(&root.path);
    command.env("FRAGE_STATE_DIR", &state.path);
    command.env("FRAGE_HISTORY_FILE", &history);
    command.env_remove("FRAGE_PASSPHRASE");
    command.env_remove("FRAGE_TOTP");
    command.env_remove("FRAGE_SHELL_NO_HISTORY");
    command.env_remove("FRAGE_SHELL_YES");
    command.env_remove("FRAGE_SHELL_UNLOCK_TTL");
    let mut child = pair.slave.spawn_command(command).unwrap();
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().unwrap();
    let writer: std::sync::Arc<std::sync::Mutex<Box<dyn Write + Send>>> =
        std::sync::Arc::new(std::sync::Mutex::new(pair.master.take_writer().unwrap()));
    let reader_writer = std::sync::Arc::clone(&writer);
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let reader_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = &buf[..n];
                    // ConPTY/rustyline query the terminal cursor position with
                    // DSR (ESC[6n); a real terminal emulator answers it.
                    if chunk.windows(4).any(|window| window == b"\x1b[6n") {
                        if let Ok(mut out) = reader_writer.lock() {
                            let _ = out.write_all(b"\x1b[1;1R");
                            let _ = out.flush();
                        }
                    }
                    if tx.send(chunk.to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let timeout = Duration::from_secs(30);
    let mut output = String::new();
    let name = root.path.file_name().unwrap().to_string_lossy().to_string();
    let prompt = format!("frage [{name}] main>");

    let write_input = |text: &str| {
        let mut out = writer.lock().unwrap();
        out.write_all(text.as_bytes()).unwrap();
        out.flush().unwrap();
    };

    // With no environment credentials, the interactive shell prompts for
    // passphrase + TOTP to display the branch in the prompt.
    pty_wait_for_count(&rx, &mut output, "Repository passphrase:", 1, timeout);
    write_input(&format!("{PASSPHRASE}\r"));
    pty_wait_for_count(&rx, &mut output, "Current 6-digit TOTP code:", 1, timeout);
    write_input(&format!("{code}\r"));
    pty_wait_for_count(&rx, &mut output, &prompt, 1, timeout);

    // Exercise line editing/history plus secret filtering under a real PTY.
    write_input("version\r");
    pty_wait_for_count(&rx, &mut output, "frage 0.1.0", 1, timeout);
    pty_wait_for_count(&rx, &mut output, &prompt, 2, timeout);

    write_input("help --secret value\r");
    pty_wait_for_count(&rx, &mut output, "unknown command for help", 1, timeout);
    pty_wait_for_count(&rx, &mut output, &prompt, 3, timeout);

    write_input("exit\r");
    let exit_deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < exit_deadline,
            "interactive shell did not exit; output: {output:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(status.success(), "interactive shell failed: {output:?}");
    drop(writer);
    drop(pair.master);
    let _ = reader_thread.join();

    let history_text = fs::read_to_string(&history).unwrap_or_default();
    assert!(
        history_text.contains("version"),
        "history missing normal command: {history_text:?}"
    );
    assert!(
        !history_text.contains("--secret"),
        "history leaked filtered secret command: {history_text:?}"
    );
    assert!(
        !history_text.contains(PASSPHRASE),
        "history leaked passphrase: {history_text:?}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&history).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "history file must be user-only");
    }
}

#[test]
fn cli_shell_scripting_control_flow_operators() {
    let state = TempDir::new("shell-chain-state");

    // `||` runs after failure; the chain recovers and reports success.
    let (ok, stdout, stderr) = run_frage(
        &["shell", "-c", "bogus-command || version && version"],
        &[],
        &state.path,
    );
    assert!(ok, "fallback chain failed: stdout={stdout} stderr={stderr}");
    assert_eq!(stdout.matches("frage 0.1.0").count(), 2, "stdout={stdout}");
    assert!(
        stderr.contains("unrecognized subcommand"),
        "stderr={stderr}"
    );

    // `;` always continues; the final command determines the line status.
    let (ok, stdout, stderr) = run_frage(
        &["shell", "-c", "bogus-command ; version"],
        &[],
        &state.path,
    );
    assert!(
        ok,
        "semicolon chain failed: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(stdout.matches("frage 0.1.0").count(), 1, "stdout={stdout}");
    assert!(
        stderr.contains("unrecognized subcommand"),
        "stderr={stderr}"
    );

    // `&&` short-circuits and preserves nonzero status when the chain ends failed.
    let (ok, stdout, stderr) = run_frage(
        &["shell", "-c", "version && bogus-command"],
        &[],
        &state.path,
    );
    assert!(
        !ok,
        "failed && chain should fail: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(stdout.matches("frage 0.1.0").count(), 1, "stdout={stdout}");
    assert!(
        stderr.contains("unrecognized subcommand"),
        "stderr={stderr}"
    );

    let (ok, stdout, stderr) = run_frage(&["shell", "-c", "version &&"], &[], &state.path);
    assert!(!ok);
    assert!(stdout.is_empty(), "stdout={stdout}");
    assert!(stderr.contains("expected a command"), "stderr={stderr}");
}

#[test]
fn cli_shell_json_output_mode_reports_structured_results() {
    let state = TempDir::new("shell-json-state");

    let (ok, stdout, stderr) = run_frage(&["shell", "--json", "-c", "version"], &[], &state.path);
    assert!(ok, "stdout={stdout} stderr={stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "stdout={stdout}");
    let record: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(record["command"], "version");
    assert_eq!(record["ok"], true);
    assert!(record["stdout"].as_str().unwrap().contains("frage 0.1.0"));
    assert_eq!(record["stderr"], "");
    assert!(record.get("error").is_none());

    // Failures are captured into the JSON record and the exit status reflects
    // the failed chain; normal command output never leaks as raw text.
    let (ok, stdout, stderr) = run_frage(
        &["shell", "--json", "-c", "version && bogus-command"],
        &[],
        &state.path,
    );
    assert!(!ok, "stdout={stdout} stderr={stderr}");
    let records: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|err| panic!("{err}: {line}")))
        .collect();
    assert_eq!(records.len(), 2, "stdout={stdout}");
    assert_eq!(records[0]["command"], "version");
    assert_eq!(records[0]["ok"], true);
    assert!(records[0]["stdout"]
        .as_str()
        .unwrap()
        .contains("frage 0.1.0"));
    assert_eq!(records[1]["command"], "bogus-command");
    assert_eq!(records[1]["ok"], false);
    assert!(records[1]["error"]
        .as_str()
        .unwrap()
        .contains("unrecognized subcommand"));
    assert!(
        stderr.contains("unrecognized subcommand"),
        "stderr={stderr}"
    );

    // `||` recovery is reflected per segment; skipped segments have no record.
    let (ok, stdout, stderr) = run_frage(
        &["shell", "--json", "-c", "bogus-command || version"],
        &[],
        &state.path,
    );
    assert!(ok, "stdout={stdout} stderr={stderr}");
    let records: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 2, "stdout={stdout}");
    assert_eq!(records[0]["ok"], false);
    assert_eq!(records[1]["command"], "version");
    assert_eq!(records[1]["ok"], true);

    // Parse errors are also reported as a single structured failure record.
    let (ok, stdout, stderr) =
        run_frage(&["shell", "--json", "-c", "version &&"], &[], &state.path);
    assert!(!ok, "stdout={stdout} stderr={stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "stdout={stdout}");
    let record: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(record["ok"], false);
    assert!(record["error"]
        .as_str()
        .unwrap()
        .contains("expected a command"));

    // Piped scripts use the same JSON Lines contract.
    let (ok, stdout, stderr) = run_frage_stdin(&["shell", "--json"], &[], &state.path, "version\n");
    assert!(ok, "stdout={stdout} stderr={stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "stdout={stdout}");
    let record: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(record["command"], "version");
    assert_eq!(record["ok"], true);
}

#[test]
fn cli_watch_once_detects_cards_and_dry_runs() {
    let root = TempDir::new("watch-root");
    let state = TempDir::new("watch-state");
    let card_dir = root.path.join("card");
    fs::create_dir_all(card_dir.join("FRAGE")).unwrap();
    fs::write(
        card_dir.join("FRAGE").join("ENCRYPTION_KEY_A.FRAGE"),
        b"dummy",
    )
    .unwrap();
    let image = root.path.join("card.FRAGE.img");
    fs::write(&image, b"FRAGEIMG1payload").unwrap();
    fs::write(root.path.join("not-a-card.txt"), b"plain text").unwrap();

    let root_s = root.path.to_str().unwrap();
    let (ok, stdout, stderr) = run_frage(
        &["watch", "--root", root_s, "--once", "--dry-run"],
        &[],
        &state.path,
    );
    assert!(ok, "watch failed: stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains(&format!("Detected Frage card: {}", card_dir.display())),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains(&format!("Detected Frage card: {}", image.display())),
        "stdout={stdout}"
    );
    assert_eq!(
        stdout.matches("would launch:").count(),
        2,
        "stdout={stdout}"
    );
    assert!(
        stdout.contains(&format!("shell {}", card_dir.display())),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains(&format!("shell {}", image.display())),
        "stdout={stdout}"
    );
    assert!(
        !stdout.contains("Launched frage shell"),
        "dry run must not launch: stdout={stdout}"
    );
}

#[test]
fn cli_watch_continuous_detects_insertion_and_reinsertion() {
    let root = TempDir::new("watch-live-root");
    let state = TempDir::new("watch-live-state");
    let root_s = root.path.to_str().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_frage"))
        .args(["watch", "--root", root_s, "--interval", "1", "--dry-run"])
        .env("FRAGE_STATE_DIR", &state.path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let guard = ChildGuard(child);
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut output = String::new();
    let wait_for = |rx: &mpsc::Receiver<String>,
                    output: &mut String,
                    needle: &str,
                    count: usize,
                    timeout: Duration| {
        let deadline = Instant::now() + timeout;
        loop {
            if output.matches(needle).count() >= count {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for {needle:?} x{count}; output: {output:?}"
            );
            match rx.recv_timeout(remaining) {
                Ok(line) => {
                    output.push_str(&line);
                    output.push('\n');
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("timed out waiting for {needle:?} x{count}; output: {output:?}")
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("watcher exited; output: {output:?}")
                }
            }
        }
    };
    let timeout = Duration::from_secs(15);
    wait_for(&rx, &mut output, "Watching 1 path(s)", 1, timeout);

    let card = root.path.join("live-card");
    fs::create_dir_all(card.join("FRAGE")).unwrap();
    fs::write(card.join("FRAGE").join("ENCRYPTION_KEY_A.FRAGE"), b"dummy").unwrap();
    wait_for(&rx, &mut output, "would launch:", 1, timeout);

    // While the card remains present it must not launch again.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(
        output.matches("would launch:").count(),
        1,
        "output={output}"
    );

    // Removing and reinserting re-arms the watcher.
    fs::remove_dir_all(&card).unwrap();
    wait_for(&rx, &mut output, "Removed Frage card:", 1, timeout);
    fs::create_dir_all(card.join("FRAGE")).unwrap();
    fs::write(card.join("FRAGE").join("ENCRYPTION_KEY_A.FRAGE"), b"dummy").unwrap();
    wait_for(&rx, &mut output, "would launch:", 2, timeout);
    drop(guard);
}

#[test]
fn cli_autostart_install_status_uninstall_round_trip() {
    let startup_dir = TempDir::new("autostart");
    let state = TempDir::new("autostart-state");
    let startup_s = startup_dir.path.to_str().unwrap();

    let (ok, stdout, stderr) = run_frage(
        &["autostart", "status"],
        &[("FRAGE_AUTOSTART_DIR", startup_s)],
        &state.path,
    );
    assert!(ok, "status failed: stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("Autostart not installed:"),
        "stdout={stdout}"
    );

    let (ok, stdout, stderr) = run_frage(
        &["autostart", "install"],
        &[("FRAGE_AUTOSTART_DIR", startup_s)],
        &state.path,
    );
    assert!(ok, "install failed: stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("Installed autostart entry:"),
        "stdout={stdout}"
    );
    let entries: Vec<_> = fs::read_dir(&startup_dir.path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "entries={entries:?}");
    let content = fs::read_to_string(&entries[0]).unwrap();
    assert!(
        content.contains("watch") && content.contains("--quiet"),
        "content={content:?}"
    );
    assert!(
        content.contains("frage"),
        "entry should reference frage executable: {content:?}"
    );

    let (ok, stdout, stderr) = run_frage(
        &["autostart", "status"],
        &[("FRAGE_AUTOSTART_DIR", startup_s)],
        &state.path,
    );
    assert!(ok);
    assert!(
        stdout.contains("Autostart installed:"),
        "stdout={stdout} stderr={stderr}"
    );

    let (ok, stdout, stderr) = run_frage(
        &["autostart", "uninstall"],
        &[("FRAGE_AUTOSTART_DIR", startup_s)],
        &state.path,
    );
    assert!(ok);
    assert!(
        stdout.contains("Removed autostart entry:"),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(fs::read_dir(&startup_dir.path).unwrap().next().is_none());

    let (ok, stdout, stderr) = run_frage(
        &["autostart", "uninstall"],
        &[("FRAGE_AUTOSTART_DIR", startup_s)],
        &state.path,
    );
    assert!(ok);
    assert!(
        stdout.contains("Autostart entry not installed:"),
        "stdout={stdout} stderr={stderr}"
    );
}

#[test]
fn cli_watch_rejects_bad_arguments_and_shell_refuses_watch() {
    let root = TempDir::new("watch-bad-root");
    let state = TempDir::new("watch-bad-state");
    let missing = root.path.join("does-not-exist");
    let missing_s = missing.to_str().unwrap();
    let (ok, _stdout, stderr) = run_frage(
        &["watch", "--root", missing_s, "--once", "--dry-run"],
        &[],
        &state.path,
    );
    assert!(!ok, "missing root should fail");
    assert!(
        stderr.contains("watch root does not exist"),
        "stderr={stderr}"
    );

    let root_s = root.path.to_str().unwrap();
    let (ok, _stdout, stderr) = run_frage(
        &[
            "watch",
            "--root",
            root_s,
            "--interval",
            "0",
            "--once",
            "--dry-run",
        ],
        &[],
        &state.path,
    );
    assert!(!ok, "zero interval should fail");
    assert!(
        stderr.contains("--interval must be at least 1"),
        "stderr={stderr}"
    );

    let (ok, _stdout, stderr) = run_frage(
        &[
            "shell",
            "-c",
            &format!("watch --once --root {root_s} --dry-run"),
        ],
        &[],
        &state.path,
    );
    assert!(!ok, "shell should refuse watch");
    assert!(stderr.contains("watch"), "stderr={stderr}");
    assert!(stderr.contains("separate terminal"), "stderr={stderr}");
}
