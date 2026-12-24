use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use frage::crypto::KdfConfig;
use frage::remote::{check_card, clone_repository, push_repository};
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
