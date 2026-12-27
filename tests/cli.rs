use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use frage::crypto::KdfConfig;
use frage::remote::{check_card, clone_repository, push_repository, CardRemote};
use frage::repository::Repository;
use frage::store::CardStore;
use frage::totp;
use frage::util::{now_unix, random_hex};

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
