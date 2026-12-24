use std::fs;
use std::path::PathBuf;

use frage::crypto::KdfConfig;
use frage::remote::{clone_repository, CardRemote};
use frage::repository::Repository;
use frage::session;
use frage::store::CardStore;
use frage::totp;
use frage::util::{now_unix, random_hex};
use frage::web::{Request, Response, WebApp};

const PASSPHRASE: &str = "correct horse battery staple 42";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("frage-web-{name}-{}", random_hex(8)));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write(root: &std::path::Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

fn body(response: &Response) -> String {
    String::from_utf8(response.body.clone()).unwrap()
}

fn header(response: &Response, name: &str) -> Option<String> {
    response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

fn get(app: &mut WebApp, token: &str, target: &str) -> Response {
    app.handle(
        &Request::new("GET", target).with_header("Cookie", &format!("frage_session={token}")),
    )
}

fn post(app: &mut WebApp, token: &str, target: &str, form: &str) -> Response {
    app.handle(
        &Request::new("POST", target)
            .with_header("Cookie", &format!("frage_session={token}"))
            .with_header("Content-Type", "application/x-www-form-urlencoded")
            .with_body(form.as_bytes().to_vec()),
    )
}

#[test]
fn web_interface_requires_session_and_renders_repository_pages() {
    let root = TempDir::new("repo");
    let state = TempDir::new("state");
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();

    write(&root.path, "a.txt", "hello <script>alert('x')</script>\n");
    write(&root.path, "sub/b.txt", "bee\n");
    repo.add_paths(&[".".to_string()]).unwrap();
    let c1 = repo.commit("first <commit> & friends", "alice").unwrap();
    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    write(&root.path, "feature.txt", "feature content\n");
    repo.add_paths(&["feature.txt".to_string()]).unwrap();
    let feature_commit = repo.commit("feature work", "alice").unwrap();
    repo.switch_branch("main").unwrap();
    let pr = repo
        .pull_request_create(
            "feature",
            "main",
            "Title <b> & stuff",
            "desc <script>bad()</script>",
            "alice",
        )
        .unwrap();
    repo.create_tag("v1", None).unwrap();

    let created = session::create_session(
        &state.path,
        &repo.state.repo_id,
        3600,
        "web test",
        now_unix(),
    )
    .unwrap();
    let token = created.token.clone();
    let repo_id = repo.state.repo_id.clone();
    let mut app = WebApp::new(repo, state.path.clone(), "csrf-test".to_string(), true);

    // Unauthenticated requests are rejected.
    let response = app.handle(&Request::new("GET", "/"));
    assert_eq!(response.status, 401);
    let response = app.handle(&Request::new("GET", "/login?token=wrong-token"));
    assert_eq!(response.status, 401);

    // The one-time login URL sets an HttpOnly session cookie and redirects.
    let response = app.handle(&Request::new("GET", &format!("/login?token={token}")));
    assert_eq!(response.status, 302);
    assert_eq!(header(&response, "Location").as_deref(), Some("/"));
    let cookie = header(&response, "Set-Cookie").unwrap();
    assert!(cookie.contains(&format!("frage_session={token}")));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));

    // Overview.
    let response = get(&mut app, &token, "/");
    assert_eq!(response.status, 200);
    let text = body(&response);
    assert!(text.contains(&repo_id));
    assert!(text.contains("first &lt;commit&gt; &amp; friends"));
    assert!(!text.contains("first <commit>"));
    assert!(header(&response, "Content-Security-Policy")
        .unwrap()
        .contains("default-src 'none'"));

    // Commits and commit detail with diff.
    let response = get(&mut app, &token, "/commits");
    assert_eq!(response.status, 200);
    assert!(body(&response).contains("feature work"));

    let response = get(&mut app, &token, &format!("/commit/{c1}"));
    assert_eq!(response.status, 200);
    let text = body(&response);
    assert!(text.contains("first &lt;commit&gt; &amp; friends"));
    assert!(text.contains("a.txt"));
    assert!(text.contains("&lt;script&gt;alert"));
    assert!(!text.contains("<script>alert"));

    // Tree and blob views, including escaped content.
    let response = get(&mut app, &token, "/tree/main");
    assert_eq!(response.status, 200);
    let text = body(&response);
    assert!(text.contains("a.txt"));
    assert!(text.contains("sub/"));
    assert!(!text.contains("feature.txt"));

    let response = get(&mut app, &token, "/tree/main/a.txt");
    assert_eq!(response.status, 200);
    let text = body(&response);
    assert!(text.contains("hello &lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
    assert!(!text.contains("<script>alert"));

    let response = get(&mut app, &token, "/tree/main/sub");
    assert_eq!(response.status, 200);
    assert!(body(&response).contains("b.txt"));

    let response = get(&mut app, &token, "/tree/main/sub/b.txt");
    assert_eq!(response.status, 200);
    assert!(body(&response).contains("bee"));

    let response = get(&mut app, &token, "/tree/main/does-not-exist");
    assert_eq!(response.status, 404);

    // Branch, tag and pull request pages.
    let response = get(&mut app, &token, "/branches");
    assert_eq!(response.status, 200);
    let text = body(&response);
    assert!(text.contains("main"));
    assert!(text.contains("feature"));
    assert!(text.contains(&feature_commit));

    let response = get(&mut app, &token, "/tags");
    assert_eq!(response.status, 200);
    assert!(body(&response).contains("v1"));

    let response = get(&mut app, &token, "/pull-requests");
    assert_eq!(response.status, 200);
    assert!(body(&response).contains("Title &lt;b&gt; &amp; stuff"));

    let response = get(&mut app, &token, "/pull-request/1");
    assert_eq!(response.status, 200);
    let text = body(&response);
    assert!(text.contains("Title &lt;b&gt; &amp; stuff"));
    assert!(text.contains("desc &lt;script&gt;bad()&lt;/script&gt;"));
    assert!(!text.contains("<script>bad()"));
    assert!(text.contains("Add comment"));

    // Write actions require a matching CSRF token.
    let response = post(
        &mut app,
        &token,
        "/pull-request/1/comment",
        "csrf=wrong&body=nope",
    );
    assert_eq!(response.status, 403);

    let response = post(
        &mut app,
        &token,
        "/pull-request/1/comment",
        "csrf=csrf-test&body=Looks+good+%3C3",
    );
    assert_eq!(response.status, 302);
    assert_eq!(
        header(&response, "Location").as_deref(),
        Some("/pull-request/1")
    );
    let text = body(&get(&mut app, &token, "/pull-request/1"));
    assert!(text.contains("Looks good &lt;3"));

    let response = post(
        &mut app,
        &token,
        "/pull-request/1/review",
        "csrf=csrf-test&verdict=approve&message=LGTM",
    );
    assert_eq!(response.status, 302);
    let text = body(&get(&mut app, &token, "/pull-request/1"));
    assert!(text.contains("approved"));
    assert!(text.contains("LGTM"));

    let response = post(&mut app, &token, "/pull-request/1/merge", "csrf=csrf-test");
    assert_eq!(response.status, 302);
    let text = body(&get(&mut app, &token, "/pull-request/1"));
    assert!(text.contains("merged"));
    assert!(text.contains("Merge commit"));

    let response = get(&mut app, &token, "/tree/main/feature.txt");
    assert_eq!(response.status, 200);
    assert!(body(&response).contains("feature content"));

    // Comments on a merged pull request are rejected with a 400 page.
    let response = post(
        &mut app,
        &token,
        "/pull-request/1/comment",
        "csrf=csrf-test&body=late",
    );
    assert_eq!(response.status, 400);

    // Signing out revokes the local session.
    let response = get(&mut app, &token, "/logout");
    assert_eq!(response.status, 200);
    assert!(body(&response).contains("Signed out"));
    let response = get(&mut app, &token, "/");
    assert_eq!(response.status, 401);

    let _ = pr;
}

#[test]
fn web_interface_is_read_only_without_allow_write() {
    let root = TempDir::new("readonly-repo");
    let state = TempDir::new("readonly-state");
    let secret = totp::generate_secret();
    let mut repo =
        Repository::initialize_local(&root.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .unwrap();
    write(&root.path, "file.txt", "content\n");
    repo.add_paths(&[".".to_string()]).unwrap();
    repo.commit("initial", "alice").unwrap();

    let created = session::create_session(
        &state.path,
        &repo.state.repo_id,
        3600,
        "web test",
        now_unix(),
    )
    .unwrap();
    let mut app = WebApp::new(repo, state.path.clone(), "csrf-test".to_string(), false);
    let response = get(&mut app, &created.token, "/pull-request/1");
    assert_eq!(response.status, 404);
    let response = post(
        &mut app,
        &created.token,
        "/pull-request/1/comment",
        "csrf=csrf-test&body=hello",
    );
    assert_eq!(response.status, 403);
    assert!(body(&response).contains("--allow-write"));
    // Reads still work.
    let response = get(&mut app, &created.token, "/commits");
    assert_eq!(response.status, 200);
    assert!(body(&response).contains("initial"));
    let response = post(
        &mut app,
        &created.token,
        "/file/save",
        "csrf=csrf-test&path=new.txt&content=nope",
    );
    assert_eq!(response.status, 403);
    assert!(!root.path.join("new.txt").exists());
}

#[test]
fn web_interface_edits_commits_and_pushes_to_card() {
    let card = TempDir::new("card");
    let root = TempDir::new("repo");
    let state = TempDir::new("state");
    let secret = totp::generate_secret();
    let card_store =
        CardStore::initialize(&card.path, PASSPHRASE, &secret[..], KdfConfig::for_tests()).unwrap();
    let code = totp::code_at(&secret[..], now_unix()).unwrap();
    let repo = clone_repository(&card.path, &root.path, PASSPHRASE, &code, now_unix())
        .unwrap()
        .repository;
    let created = session::create_session(
        &state.path,
        &repo.state.repo_id,
        3600,
        "web editor test",
        now_unix(),
    )
    .unwrap();
    let token = created.token;
    let mut app = WebApp::new(repo, state.path.clone(), "csrf-test".to_string(), true);

    // Create and stage a file in a nested directory.
    let response = post(
        &mut app,
        &token,
        "/file/save",
        "csrf=csrf-test&path=docs%2Fnew.txt&content=hello+web%0A",
    );
    assert_eq!(response.status, 302);
    assert_eq!(
        fs::read_to_string(root.path.join("docs/new.txt")).unwrap(),
        "hello web\n"
    );
    let overview = body(&get(&mut app, &token, "/"));
    assert!(overview.contains("docs/new.txt"));
    assert!(overview.contains("Commit staged changes"));

    // Path traversal and metadata paths are rejected.
    let state_path = root.path.join(".frage/STATE.FRAGE");
    let state_before = fs::read(&state_path).unwrap();
    for bad in ["..%2Fescape.txt", ".frage%2FSTATE.FRAGE", "%2Fabs.txt"] {
        let response = post(
            &mut app,
            &token,
            "/file/save",
            &format!("csrf=csrf-test&path={bad}&content=bad"),
        );
        assert_eq!(response.status, 400, "path {bad} should be rejected");
    }
    assert!(!root.path.join("escape.txt").exists());
    assert!(!root.path.join("abs.txt").exists());
    assert_eq!(fs::read(&state_path).unwrap(), state_before);

    let response = post(
        &mut app,
        &token,
        "/commit",
        "csrf=csrf-test&message=web+commit&author=Browser+User",
    );
    assert_eq!(response.status, 302);
    let head = app.repository().head_commit().unwrap();
    let commit = app.repository().read_commit(&head).unwrap();
    assert_eq!(commit.message, "web commit");
    assert_eq!(commit.author, "Browser User");
    let response = get(&mut app, &token, "/tree/main/docs/new.txt");
    assert_eq!(response.status, 200);
    let text = body(&response);
    assert!(text.contains("hello web"));
    assert!(text.contains("Edit file"));
    assert!(text.contains("Delete file"));

    // Edit and commit again.
    let response = post(
        &mut app,
        &token,
        "/file/save",
        "csrf=csrf-test&path=docs%2Fnew.txt&content=updated+%3Cb%3Eweb%3C%2Fb%3E",
    );
    assert_eq!(response.status, 302);
    let response = post(
        &mut app,
        &token,
        "/commit",
        "csrf=csrf-test&message=update+file",
    );
    assert_eq!(response.status, 302);
    let text = body(&get(&mut app, &token, "/tree/main/docs/new.txt"));
    assert!(text.contains("updated &lt;b&gt;web&lt;/b&gt;"));

    // Push to the card using the local data key (no passphrase/TOTP in the web app).
    let response = post(&mut app, &token, "/push", "csrf=csrf-test");
    assert_eq!(response.status, 302);
    let head = app.repository().head_commit().unwrap();
    let card_view = CardRemote::open(&card_store.repo_dir, PASSPHRASE, &code, now_unix()).unwrap();
    assert_eq!(card_view.metadata.branches.get("main"), Some(&head));
    drop(card_view);

    // Delete the file, commit, and push the deletion.
    let response = post(
        &mut app,
        &token,
        "/file/delete",
        "csrf=csrf-test&path=docs%2Fnew.txt",
    );
    assert_eq!(response.status, 302);
    assert!(!root.path.join("docs/new.txt").exists());
    let response = post(
        &mut app,
        &token,
        "/commit",
        "csrf=csrf-test&message=delete+file",
    );
    assert_eq!(response.status, 302);
    let response = get(&mut app, &token, "/tree/main/docs/new.txt");
    assert_eq!(response.status, 404);
    let response = post(&mut app, &token, "/push", "csrf=csrf-test");
    assert_eq!(response.status, 302);
    let card_view = CardRemote::open(&card_store.repo_dir, PASSPHRASE, &code, now_unix()).unwrap();
    assert_eq!(
        card_view.metadata.branches.get("main"),
        app.repository().head_commit().as_ref()
    );
}
