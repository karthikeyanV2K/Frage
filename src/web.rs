//! Minimal local web interface for Frage.
//!
//! The server binds only to `127.0.0.1`. Every page except the one-time login
//! route requires a valid local-PC session cookie. Session tokens are created
//! by `frage serve` (or `frage unlock`) and are verified against the per-PC
//! session store; nothing session-related is ever written to the SD card.
//!
//! The interface is read-only by default. With `--allow-write`, pull request
//! comments, reviews, merge and close actions, working-tree file edits and
//! deletions, staging, commits, and card push are available through
//! CSRF-protected HTML forms. Repository paths are normalized and `.frage`
//! metadata is never editable from the browser.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::pull_request::default_author;
use crate::remote::{push_repository_with_local_key, SyncOptions};
use crate::repository::{render_diff, IndexEntry, PullRequestState, Repository};
use crate::session::{self, SessionRecord};
use crate::util::{now_unix, random_hex};

const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_BLOB_DISPLAY: usize = 512 * 1024;

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn new(method: &str, target: &str) -> Self {
        Self {
            method: method.to_string(),
            target: target.to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .insert(name.to_ascii_lowercase(), value.to_string());
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }
}

#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn html(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "text/html; charset=utf-8".to_string(),
                ),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
                ("Referrer-Policy".to_string(), "no-referrer".to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
                (
                    "Content-Security-Policy".to_string(),
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
                        .to_string(),
                ),
            ],
            body: body.into().into_bytes(),
        }
    }

    pub fn redirect(location: &str) -> Self {
        let mut response = Self::html(
            302,
            format!(
                "<!doctype html><meta charset=\"utf-8\"><p>Redirecting to <a href=\"{}\">{}</a>.</p>",
                escape(location),
                escape(location)
            ),
        );
        response
            .headers
            .push(("Location".to_string(), location.to_string()));
        response
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

fn error_response(status: u16, message: &str) -> Response {
    Response::html(
        status,
        page(
            "Error",
            &format!("<h1>Error</h1><p>{}</p>", escape(message)),
        ),
    )
}

pub struct WebApp {
    repo: Repository,
    state_dir: PathBuf,
    csrf: String,
    allow_write: bool,
}

impl WebApp {
    pub fn new(repo: Repository, state_dir: PathBuf, csrf: String, allow_write: bool) -> Self {
        Self {
            repo,
            state_dir,
            csrf,
            allow_write,
        }
    }

    pub fn repository(&self) -> &Repository {
        &self.repo
    }

    pub fn handle(&mut self, request: &Request) -> Response {
        let method = request.method.to_ascii_uppercase();
        let (raw_path, raw_query) = match request.target.split_once('?') {
            Some((path, query)) => (path, query),
            None => (request.target.as_str(), ""),
        };
        if !raw_path.starts_with('/') {
            return error_response(400, "Request target must start with '/'.");
        }
        let path = match percent_decode(raw_path, false) {
            Ok(path) => path,
            Err(err) => return error_response(400, &format!("Invalid URL path: {err:#}")),
        };
        let query = parse_pairs(raw_query, true);
        let segments: Vec<String> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(|segment| segment.to_string())
            .collect();
        let segments: Vec<&str> = segments.iter().map(String::as_str).collect();

        match method.as_str() {
            "GET" => self.handle_get(&segments, &query, request),
            "POST" => self.handle_post(&segments, request),
            _ => Response::html(
                405,
                page("Method not allowed", "<h1>Method not allowed</h1>"),
            )
            .with_header("Allow", "GET, POST"),
        }
    }

    fn session_token(&self, request: &Request) -> Option<String> {
        let cookie = request.headers.get("cookie")?;
        for part in cookie.split(';') {
            let part = part.trim();
            if let Some((name, value)) = part.split_once('=') {
                if name.trim() == "frage_session" {
                    let value = value.trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
        None
    }

    fn valid_session(&self, token: &str) -> Option<SessionRecord> {
        if token.is_empty() {
            return None;
        }
        match session::verify_session(&self.state_dir, token, now_unix()) {
            Ok(Some(record)) if record.repo_id == self.repo.state.repo_id => Some(record),
            _ => None,
        }
    }

    fn authenticate(&self, request: &Request) -> Option<(String, SessionRecord)> {
        let token = self.session_token(request)?;
        let record = self.valid_session(&token)?;
        Some((token, record))
    }

    fn handle_get(
        &mut self,
        segments: &[&str],
        query: &BTreeMap<String, String>,
        request: &Request,
    ) -> Response {
        if segments == ["login"] {
            let token = query.get("token").map(String::as_str).unwrap_or("");
            return match self.valid_session(token) {
                Some(_) => Response::redirect("/").with_header("Set-Cookie", &session_cookie(token)),
                None => error_response(
                    401,
                    "Invalid or expired login token. Run `frage serve` again to print a fresh login URL.",
                ),
            };
        }

        if segments == ["logout"] {
            if let Some(token) = self.session_token(request) {
                let _ = session::revoke_session(&self.state_dir, &token);
            }
            return Response::html(
                200,
                page(
                    "Signed out",
                    "<h1>Signed out</h1><p>Your local session was revoked. Close this tab or run <code>frage serve</code> again for a new login URL.</p>",
                ),
            )
            .with_header(
                "Set-Cookie",
                "frage_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
            );
        }

        let Some((_token, _record)) = self.authenticate(request) else {
            return error_response(
                401,
                "Authentication required. Open the one-time login URL printed by `frage serve`.",
            );
        };

        match segments {
            [] => self.page_overview(),
            ["commits"] => self.page_commits(),
            ["branches"] => self.page_branches(),
            ["tags"] => self.page_tags(),
            ["pull-requests"] => self.page_pull_requests(),
            ["pull-request", id] => match id.parse::<u64>() {
                Ok(id) => self.page_pull_request(id),
                Err(_) => error_response(404, "Pull request not found."),
            },
            ["commit", rest @ ..] if !rest.is_empty() => self.page_commit(&rest.join("/")),
            ["tree", rest @ ..] if !rest.is_empty() => {
                let commit_ref = rest[0];
                let path = rest[1..].join("/");
                self.page_tree(commit_ref, &path)
            }
            _ => error_response(404, "Page not found."),
        }
    }

    fn handle_post(&mut self, segments: &[&str], request: &Request) -> Response {
        let Some((_token, _record)) = self.authenticate(request) else {
            return error_response(
                401,
                "Authentication required. Open the one-time login URL printed by `frage serve`.",
            );
        };
        if !self.allow_write {
            return error_response(
                403,
                "Write actions are disabled. Restart `frage serve` with --allow-write to enable pull request actions.",
            );
        }
        let body = match std::str::from_utf8(&request.body) {
            Ok(text) => text,
            Err(_) => return error_response(400, "Form body must be UTF-8."),
        };
        let form = parse_pairs(body, true);
        let csrf = form.get("csrf").map(String::as_str).unwrap_or("");
        if csrf.is_empty() || csrf != self.csrf {
            return error_response(403, "Invalid or missing CSRF token.");
        }

        match segments {
            ["pull-request", id, action] => {
                let Ok(id) = id.parse::<u64>() else {
                    return error_response(404, "Pull request not found.");
                };
                let author = default_author();
                let result: Result<()> = match *action {
                    "comment" => {
                        let body = form.get("body").map(String::as_str).unwrap_or("");
                        self.repo.pull_request_comment(id, &author, body)
                    }
                    "review" => {
                        let verdict = form.get("verdict").map(String::as_str).unwrap_or("");
                        let message = form.get("message").map(String::as_str).unwrap_or("");
                        self.repo.pull_request_review(id, &author, verdict, message)
                    }
                    "merge" => self.repo.pull_request_merge(id, &author).map(|_| ()),
                    "close" => self.repo.pull_request_close(id),
                    _ => return error_response(404, "Unknown pull request action."),
                };
                match result {
                    Ok(()) => Response::redirect(&format!("/pull-request/{id}")),
                    Err(err) => {
                        let status = if *action == "merge" { 409 } else { 400 };
                        error_response(status, &format!("{err:#}"))
                    }
                }
            }
            ["file", "save"] => {
                let path = form.get("path").map(String::as_str).unwrap_or("");
                let content = form.get("content").map(String::as_str).unwrap_or("");
                match self.repo.write_working_file(path, content.as_bytes()) {
                    Ok(_) => Response::redirect("/"),
                    Err(err) => error_response(400, &format!("{err:#}")),
                }
            }
            ["file", "delete"] => {
                let path = form.get("path").map(String::as_str).unwrap_or("");
                match self.repo.delete_working_file(path) {
                    Ok(_) => Response::redirect("/"),
                    Err(err) => error_response(400, &format!("{err:#}")),
                }
            }
            ["commit"] => {
                let message = form.get("message").map(String::as_str).unwrap_or("");
                let author = form
                    .get("author")
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(default_author);
                match self.repo.commit(message, &author) {
                    Ok(_) => Response::redirect("/"),
                    Err(err) => error_response(400, &format!("{err:#}")),
                }
            }
            ["push"] => match self.push_remote() {
                Ok(_) => Response::redirect("/"),
                Err(err) => error_response(409, &format!("{err:#}")),
            },
            _ => error_response(404, "Page not found."),
        }
    }

    fn push_remote(&mut self) -> Result<String> {
        let name = if self.repo.state.remotes.contains_key("sd") {
            "sd".to_string()
        } else if self.repo.state.remotes.len() == 1 {
            self.repo.state.remotes.keys().next().unwrap().clone()
        } else if self.repo.state.remotes.is_empty() {
            bail!("no remote configured; use `frage remote add sd <card-path>`");
        } else {
            bail!("multiple remotes configured; use the CLI push command to choose one");
        };
        let path = self
            .repo
            .state
            .remotes
            .get(&name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("remote does not exist: {name}"))?;
        let report = push_repository_with_local_key(
            &mut self.repo,
            Path::new(&path),
            SyncOptions::default(),
        )?;
        Ok(format!(
            "Pushed to {name} (generation {}).",
            report.generation
        ))
    }

    // ------------------------------------------------------------------
    // Pages
    // ------------------------------------------------------------------

    fn page_overview(&self) -> Response {
        let repo = &self.repo;
        let mut body = String::from("<h1>Repository overview</h1><dl>");
        body.push_str(&format!(
            "<dt>Repository ID</dt><dd><code>{}</code></dd>",
            escape(&repo.state.repo_id)
        ));
        body.push_str(&format!(
            "<dt>Current branch</dt><dd><code>{}</code></dd>",
            escape(&repo.state.head)
        ));
        match repo.head_commit() {
            Some(commit) => body.push_str(&format!(
                "<dt>HEAD commit</dt><dd><a href=\"/commit/{}\"><code>{}</code></a></dd>",
                escape(&commit),
                escape(&short_id(&commit))
            )),
            None => body.push_str("<dt>HEAD commit</dt><dd>No commits yet</dd>"),
        }
        body.push_str(&format!(
            "<dt>Branches</dt><dd>{}</dd>",
            repo.state.branches.len()
        ));
        body.push_str(&format!("<dt>Tags</dt><dd>{}</dd>", repo.state.tags.len()));
        body.push_str(&format!(
            "<dt>Pull requests</dt><dd>{} open, {} total</dd>",
            repo.state
                .pull_requests
                .iter()
                .filter(|pr| pr.state == PullRequestState::Open)
                .count(),
            repo.state.pull_requests.len()
        ));
        body.push_str("</dl>");

        body.push_str("<h2>Working tree</h2>");
        match self.repo.status() {
            Ok(status) => {
                if status.staged.is_empty()
                    && status.unstaged.is_empty()
                    && status.untracked.is_empty()
                {
                    body.push_str("<p class=\"muted\">Working tree clean.</p>");
                } else {
                    if !status.staged.is_empty() {
                        body.push_str("<h3>Staged</h3><ul>");
                        for change in &status.staged {
                            body.push_str(&format!(
                                "<li><code>{}</code> <span class=\"muted\">{}</span></li>",
                                escape(&change.path),
                                escape(change.status)
                            ));
                        }
                        body.push_str("</ul>");
                    }
                    if !status.unstaged.is_empty() {
                        body.push_str("<h3>Unstaged</h3><ul>");
                        for change in &status.unstaged {
                            body.push_str(&format!(
                                "<li><code>{}</code> <span class=\"muted\">{}</span></li>",
                                escape(&change.path),
                                escape(change.status)
                            ));
                        }
                        body.push_str("</ul>");
                    }
                    if !status.untracked.is_empty() {
                        body.push_str("<h3>Untracked</h3><ul>");
                        for path in &status.untracked {
                            body.push_str(&format!("<li><code>{}</code></li>", escape(path)));
                        }
                        body.push_str("</ul>");
                    }
                }
            }
            Err(err) => body.push_str(&format!(
                "<p class=\"error\">Could not read status: {}</p>",
                escape(&format!("{err:#}"))
            )),
        }
        if self.allow_write {
            let csrf = escape(&self.csrf);
            let author = escape(&default_author());
            body.push_str(&format!(
                "<h2>Create or overwrite file</h2><form method=\"post\" action=\"/file/save\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label>Path <input type=\"text\" name=\"path\" required placeholder=\"dir/file.txt\"></label><br><textarea name=\"content\" rows=\"6\"></textarea><br><button type=\"submit\">Stage file</button></form>"
            ));
            body.push_str(&format!(
                "<h2>Commit staged changes</h2><form method=\"post\" action=\"/commit\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label>Message <input type=\"text\" name=\"message\" required></label><br><label>Author <input type=\"text\" name=\"author\" value=\"{author}\"></label><br><button type=\"submit\">Commit</button></form>"
            ));
            let remotes = if self.repo.state.remotes.is_empty() {
                String::from("<p class=\"muted\">No remotes configured; add one with <code>frage remote add sd &lt;card-path&gt;</code>.</p>")
            } else {
                format!(
                    "<p class=\"muted\">Configured remote(s): {}</p>",
                    self.repo
                        .state
                        .remotes
                        .keys()
                        .map(|name| format!("<code>{}</code>", escape(name)))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            body.push_str(&format!(
                "<h2>Push to card remote</h2>{remotes}<form method=\"post\" action=\"/push\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><button type=\"submit\">Push</button></form>"
            ));
        } else {
            body.push_str("<p class=\"muted\">Read-only mode. Restart <code>frage serve</code> with <code>--allow-write</code> to edit files, commit, push, and manage pull requests from the browser.</p>");
        }

        body.push_str("<h2>Branches</h2>");
        if repo.state.branches.is_empty() {
            body.push_str("<p class=\"muted\">No branches yet.</p>");
        } else {
            body.push_str("<table><thead><tr><th>Branch</th><th>Commit</th></tr></thead><tbody>");
            for (name, commit) in &repo.state.branches {
                let marker = if *name == repo.state.head {
                    " (current)"
                } else {
                    ""
                };
                body.push_str(&format!(
                    "<tr><td><code>{}</code>{}</td><td><a href=\"/commit/{}\"><code>{}</code></a></td></tr>",
                    escape(name),
                    marker,
                    escape(commit),
                    escape(&short_id(commit))
                ));
            }
            body.push_str("</tbody></table>");
        }

        body.push_str("<h2>Recent commits</h2>");
        match repo.history(None, true, 5) {
            Ok(entries) if entries.is_empty() => {
                body.push_str("<p class=\"muted\">No commits yet.</p>")
            }
            Ok(entries) => {
                body.push_str("<ul>");
                for entry in entries {
                    body.push_str(&format!(
                        "<li><a href=\"/commit/{}\"><code>{}</code></a> {} — <span class=\"muted\">{}</span></li>",
                        escape(&entry.id),
                        escape(&short_id(&entry.id)),
                        escape(entry.commit.message.lines().next().unwrap_or("")),
                        escape(&entry.commit.author)
                    ));
                }
                body.push_str("</ul>");
            }
            Err(err) => body.push_str(&format!(
                "<p class=\"error\">Could not read history: {}</p>",
                escape(&format!("{err:#}"))
            )),
        }
        Response::html(200, page("Overview", &body))
    }

    fn page_commits(&self) -> Response {
        let entries = match self.repo.history(None, true, 100) {
            Ok(entries) => entries,
            Err(err) => return error_response(500, &format!("{err:#}")),
        };
        let mut body = String::from("<h1>Commits</h1>");
        if entries.is_empty() {
            body.push_str("<p class=\"muted\">No commits yet.</p>");
        } else {
            body.push_str("<table><thead><tr><th>Commit</th><th>When</th><th>Author</th><th>Message</th></tr></thead><tbody>");
            for entry in entries {
                let parents = if entry.commit.parents.is_empty() {
                    String::new()
                } else {
                    format!(
                        "<br><span class=\"muted\">parents: {}</span>",
                        entry
                            .commit
                            .parents
                            .iter()
                            .map(|p| format!(
                                "<a href=\"/commit/{}\"><code>{}</code></a>",
                                escape(p),
                                escape(&short_id(p))
                            ))
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                };
                body.push_str(&format!(
                    "<tr><td><a href=\"/commit/{}\"><code>{}</code></a>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape(&entry.id),
                    escape(&short_id(&entry.id)),
                    parents,
                    entry.commit.timestamp,
                    escape(&entry.commit.author),
                    escape(entry.commit.message.lines().next().unwrap_or(""))
                ));
            }
            body.push_str("</tbody></table>");
        }
        Response::html(200, page("Commits", &body))
    }

    fn page_branches(&self) -> Response {
        let mut body = String::from("<h1>Branches</h1>");
        if self.repo.state.branches.is_empty() {
            body.push_str("<p class=\"muted\">No branches yet.</p>");
        } else {
            body.push_str(
                "<table><thead><tr><th>Branch</th><th>Commit</th><th>Tree</th></tr></thead><tbody>",
            );
            for (name, commit) in &self.repo.state.branches {
                let marker = if *name == self.repo.state.head {
                    " (current)"
                } else {
                    ""
                };
                body.push_str(&format!(
                    "<tr><td><code>{}</code>{}</td><td><a href=\"/commit/{}\"><code>{}</code></a></td><td><a href=\"/tree/{}\">browse</a></td></tr>",
                    escape(name),
                    marker,
                    escape(commit),
                    escape(&short_id(commit)),
                    escape(commit)
                ));
            }
            body.push_str("</tbody></table>");
        }
        Response::html(200, page("Branches", &body))
    }

    fn page_tags(&self) -> Response {
        let mut body = String::from("<h1>Tags</h1>");
        if self.repo.state.tags.is_empty() {
            body.push_str("<p class=\"muted\">No tags.</p>");
        } else {
            body.push_str("<table><thead><tr><th>Tag</th><th>Commit</th></tr></thead><tbody>");
            for (name, commit) in &self.repo.state.tags {
                body.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><a href=\"/commit/{}\"><code>{}</code></a></td></tr>",
                    escape(name),
                    escape(commit),
                    escape(&short_id(commit))
                ));
            }
            body.push_str("</tbody></table>");
        }
        Response::html(200, page("Tags", &body))
    }

    fn page_pull_requests(&self) -> Response {
        let mut body = String::from("<h1>Pull requests</h1>");
        if self.repo.state.pull_requests.is_empty() {
            body.push_str("<p class=\"muted\">No pull requests.</p>");
        } else {
            body.push_str("<table><thead><tr><th>#</th><th>State</th><th>Title</th><th>Branches</th><th>Author</th><th>Revision</th></tr></thead><tbody>");
            for pr in &self.repo.state.pull_requests {
                body.push_str(&format!(
                    "<tr><td><a href=\"/pull-request/{}\">#{}</a></td><td>{}</td><td>{}</td><td><code>{}</code> &rarr; <code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    pr.id,
                    pr.id,
                    escape(pr_state_label(&pr.state)),
                    escape(&pr.title),
                    escape(&pr.source_branch),
                    escape(&pr.target_branch),
                    escape(&pr.author),
                    pr.revision
                ));
            }
            body.push_str("</tbody></table>");
        }
        Response::html(200, page("Pull requests", &body))
    }

    fn page_pull_request(&self, id: u64) -> Response {
        let pr = match self.repo.pull_request_get(id) {
            Ok(pr) => pr.clone(),
            Err(_) => return error_response(404, "Pull request not found."),
        };
        let mut body = format!(
            "<h1>Pull request #{}: {}</h1><dl><dt>State</dt><dd>{}</dd><dt>Author</dt><dd>{}</dd><dt>Branches</dt><dd><code>{}</code> &rarr; <code>{}</code></dd><dt>Revision</dt><dd>{}</dd>",
            pr.id,
            escape(&pr.title),
            escape(pr_state_label(&pr.state)),
            escape(&pr.author),
            escape(&pr.source_branch),
            escape(&pr.target_branch),
            pr.revision
        );
        if let Some(commit) = &pr.merge_commit {
            body.push_str(&format!(
                "<dt>Merge commit</dt><dd><a href=\"/commit/{}\"><code>{}</code></a></dd>",
                escape(commit),
                escape(&short_id(commit))
            ));
        }
        body.push_str("</dl>");
        if !pr.description.is_empty() {
            body.push_str(&format!(
                "<h2>Description</h2><pre class=\"text\">{}</pre>",
                escape(&pr.description)
            ));
        }

        body.push_str(&format!("<h2>Comments ({})</h2>", pr.comments.len()));
        if pr.comments.is_empty() {
            body.push_str("<p class=\"muted\">No comments.</p>");
        }
        for comment in &pr.comments {
            body.push_str(&format!(
                "<div class=\"comment\"><div class=\"meta\"><strong>{}</strong> at {}</div><pre class=\"text\">{}</pre></div>",
                escape(&comment.author),
                comment.created_at,
                escape(&comment.body)
            ));
        }

        body.push_str(&format!("<h2>Reviews ({})</h2>", pr.reviews.len()));
        if pr.reviews.is_empty() {
            body.push_str("<p class=\"muted\">No reviews.</p>");
        }
        for review in &pr.reviews {
            body.push_str(&format!(
                "<div class=\"comment\"><div class=\"meta\"><strong>{}</strong> <span class=\"verdict\">{}</span> at {}</div><pre class=\"text\">{}</pre></div>",
                escape(&review.author),
                escape(&review.verdict),
                review.created_at,
                escape(&review.body)
            ));
        }

        if pr.state == PullRequestState::Open {
            if self.allow_write {
                let csrf = escape(&self.csrf);
                body.push_str(&format!(
                    "<h2>Add comment</h2><form method=\"post\" action=\"/pull-request/{id}/comment\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><textarea name=\"body\" rows=\"4\" required></textarea><br><button type=\"submit\">Comment</button></form>"
                ));
                body.push_str(&format!(
                    "<h2>Add review</h2><form method=\"post\" action=\"/pull-request/{id}/review\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label>Verdict <select name=\"verdict\"><option value=\"approve\">Approve</option><option value=\"request-changes\">Request changes</option><option value=\"comment\">Comment</option></select></label><br><textarea name=\"message\" rows=\"3\"></textarea><br><button type=\"submit\">Submit review</button></form>"
                ));
                body.push_str(&format!(
                    "<h2>Actions</h2><form method=\"post\" action=\"/pull-request/{id}/merge\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><button type=\"submit\">Merge pull request</button></form><form method=\"post\" action=\"/pull-request/{id}/close\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><button type=\"submit\">Close pull request</button></form>"
                ));
            } else {
                body.push_str("<p class=\"muted\">Read-only mode. Restart <code>frage serve</code> with <code>--allow-write</code> to comment, review, merge or close pull requests from the browser.</p>");
            }
        }
        Response::html(200, page(&format!("Pull request #{}", pr.id), &body))
    }

    fn page_commit(&self, reference: &str) -> Response {
        let (id, commit) = match self.repo.show(reference) {
            Ok(value) => value,
            Err(_) => return error_response(404, "Commit not found."),
        };
        let mut body = format!(
            "<h1>Commit <code>{}</code></h1><dl><dt>Tree</dt><dd><a href=\"/tree/{}\">browse tree</a></dd>",
            escape(&id),
            escape(&id)
        );
        if !commit.parents.is_empty() {
            body.push_str("<dt>Parents</dt><dd>");
            body.push_str(
                &commit
                    .parents
                    .iter()
                    .map(|parent| {
                        format!(
                            "<a href=\"/commit/{}\"><code>{}</code></a>",
                            escape(parent),
                            escape(&short_id(parent))
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            body.push_str("</dd>");
        }
        body.push_str(&format!(
            "<dt>Author</dt><dd>{} at {}</dd></dl><h2>Message</h2><pre class=\"text\">{}</pre>",
            escape(&commit.author),
            commit.timestamp,
            escape(&commit.message)
        ));
        match self.repo.diff_commit(&id) {
            Ok(diffs) => {
                body.push_str(&format!(
                    "<h2>Changes</h2><pre class=\"diff\">{}</pre>",
                    escape(&render_diff(&diffs))
                ));
            }
            Err(err) => {
                body.push_str(&format!(
                    "<p class=\"error\">Could not render diff: {}</p>",
                    escape(&format!("{err:#}"))
                ));
            }
        }
        Response::html(200, page(&format!("Commit {}", short_id(&id)), &body))
    }

    fn page_tree(&self, commit_ref: &str, path: &str) -> Response {
        let commit_id = match self.repo.resolve_commit(commit_ref) {
            Ok(id) => id,
            Err(_) => return error_response(404, "Commit not found."),
        };
        let entries = match self.repo.flatten_commit_tree(&commit_id) {
            Ok(entries) => entries,
            Err(err) => return error_response(500, &format!("{err:#}")),
        };
        let path = path.trim_matches('/');

        if let Some(entry) = entries.get(path) {
            let bytes = match self.repo.read_blob(&entry.blob) {
                Ok(bytes) => bytes,
                Err(err) => return error_response(500, &format!("{err:#}")),
            };
            let mut body = format!(
                "<h1>File <code>{}</code></h1><p class=\"crumbs\">{}</p><p class=\"muted\">Blob <code>{}</code> &middot; mode <code>{}</code> &middot; {} bytes</p>",
                escape(path),
                breadcrumbs(&commit_id, path),
                escape(&entry.blob),
                escape(&entry.mode),
                bytes.len()
            );
            let display_len = bytes.len().min(MAX_BLOB_DISPLAY);
            match std::str::from_utf8(&bytes[..display_len]) {
                Ok(text)
                    if !bytes[..display_len].contains(&0)
                        && (display_len == bytes.len() || text.is_char_boundary(display_len)) =>
                {
                    body.push_str(&format!("<pre class=\"text\">{}</pre>", escape(text)));
                }
                _ => {
                    let preview: Vec<String> = bytes[..display_len.min(64)]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    body.push_str(&format!(
                        "<p>Binary file ({} bytes). First bytes:</p><pre class=\"diff\">{}</pre>",
                        bytes.len(),
                        escape(&preview.join(" "))
                    ));
                }
            }
            if display_len < bytes.len() {
                body.push_str(&format!(
                    "<p class=\"muted\">Display truncated to the first {} bytes.</p>",
                    MAX_BLOB_DISPLAY
                ));
            }
            if self.allow_write {
                let csrf = escape(&self.csrf);
                let editable = if bytes.len() <= MAX_BLOB_DISPLAY {
                    std::str::from_utf8(&bytes)
                        .ok()
                        .filter(|text| !text.contains('\0'))
                } else {
                    None
                };
                if let Some(text) = editable {
                    body.push_str(&format!(
                        "<h2>Edit file</h2><form method=\"post\" action=\"/file/save\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"path\" value=\"{}\"><textarea name=\"content\" rows=\"12\">{}</textarea><br><button type=\"submit\">Stage edit</button></form>",
                        escape(path),
                        escape(text)
                    ));
                } else {
                    body.push_str("<p class=\"muted\">Binary or large files cannot be edited through the browser; use the CLI.</p>");
                }
                body.push_str(&format!(
                    "<h2>Delete file</h2><form method=\"post\" action=\"/file/delete\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"path\" value=\"{}\"><button type=\"submit\">Stage deletion</button></form>",
                    escape(path)
                ));
            }
            return Response::html(200, page(&format!("File {}", path), &body));
        }

        match render_tree_listing(&commit_id, path, &entries) {
            Some(listing) => {
                let title = if path.is_empty() {
                    format!("Tree {}", short_id(&commit_id))
                } else {
                    format!("Directory {}", path)
                };
                let mut body = format!(
                    "<h1>Directory <code>{}</code></h1><p class=\"crumbs\">{}</p>{}",
                    if path.is_empty() { "/" } else { path },
                    breadcrumbs(&commit_id, path),
                    listing
                );
                if self.allow_write {
                    let csrf = escape(&self.csrf);
                    let prefix = if path.is_empty() {
                        String::new()
                    } else {
                        format!("{path}/")
                    };
                    body.push_str(&format!(
                        "<h2>Create file here</h2><form method=\"post\" action=\"/file/save\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label>Path <input type=\"text\" name=\"path\" required value=\"{}\"></label><br><textarea name=\"content\" rows=\"8\"></textarea><br><button type=\"submit\">Stage file</button></form>",
                        escape(&prefix)
                    ));
                }
                Response::html(200, page(&title, &body))
            }
            None => error_response(404, "Path not found in commit."),
        }
    }
}

fn render_tree_listing(
    commit_id: &str,
    path: &str,
    entries: &BTreeMap<String, IndexEntry>,
) -> Option<String> {
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    };
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    let mut files: Vec<(String, &IndexEntry)> = Vec::new();
    for (key, entry) in entries {
        if !key.starts_with(&prefix) {
            continue;
        }
        let rest = &key[prefix.len()..];
        if rest.is_empty() {
            continue;
        }
        match rest.split_once('/') {
            Some((dir, _)) => {
                dirs.insert(dir.to_string());
            }
            None => files.push((rest.to_string(), entry)),
        }
    }
    if dirs.is_empty() && files.is_empty() {
        return None;
    }
    let mut html = String::from(
        "<table><thead><tr><th>Name</th><th>Type</th><th>Size / Blob</th></tr></thead><tbody>",
    );
    for dir in dirs {
        let child = if path.is_empty() {
            dir.clone()
        } else {
            format!("{path}/{dir}")
        };
        let href = format!("/tree/{}/{}", encode_href(commit_id), encode_path(&child));
        html.push_str(&format!(
            "<tr><td><a href=\"{}\"><code>{}/</code></a></td><td>directory</td><td></td></tr>",
            href,
            escape(&dir)
        ));
    }
    for (name, entry) in files {
        let child = if path.is_empty() {
            name.clone()
        } else {
            format!("{path}/{name}")
        };
        let href = format!("/tree/{}/{}", encode_href(commit_id), encode_path(&child));
        html.push_str(&format!(
            "<tr><td><a href=\"{}\"><code>{}</code></a></td><td>file</td><td><code>{}</code></td></tr>",
            href,
            escape(&name),
            escape(&short_id(&entry.blob))
        ));
    }
    html.push_str("</tbody></table>");
    Some(html)
}

fn breadcrumbs(commit_id: &str, path: &str) -> String {
    let mut out = format!(
        "<a href=\"/tree/{}\"><code>{}</code></a>",
        encode_href(commit_id),
        escape(&short_id(commit_id))
    );
    if path.is_empty() {
        return out;
    }
    let mut current = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(part);
        out.push_str(" / ");
        out.push_str(&format!(
            "<a href=\"/tree/{}/{}\"><code>{}</code></a>",
            encode_href(commit_id),
            encode_path(&current),
            escape(part)
        ));
    }
    out
}

fn pr_state_label(state: &PullRequestState) -> &'static str {
    match state {
        PullRequestState::Open => "open",
        PullRequestState::Merged => "merged",
        PullRequestState::Closed => "closed",
    }
}

fn short_id(id: &str) -> String {
    id.chars().take(12).collect()
}

fn page(title: &str, body_html: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{} - Frage</title><style>{}</style></head><body><header><strong>Frage</strong><nav><a href=\"/\">Overview</a><a href=\"/commits\">Commits</a><a href=\"/branches\">Branches</a><a href=\"/tags\">Tags</a><a href=\"/pull-requests\">Pull requests</a><a href=\"/logout\">Sign out</a></nav></header><main>{}</main></body></html>",
        escape(title),
        CSS,
        body_html
    )
}

const CSS: &str = "body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:0;background:#f6f8fa;color:#1f2328}header{display:flex;gap:1.5rem;align-items:center;padding:.75rem 1.5rem;background:#24292f;color:#fff}header a{color:#fff;text-decoration:none;margin-right:1rem}main{max-width:1000px;margin:1.5rem auto;padding:0 1rem}table{border-collapse:collapse;width:100%;background:#fff}th,td{border:1px solid #d0d7de;padding:.4rem .6rem;text-align:left;vertical-align:top}th{background:#eaeef2}code{background:#eff1f3;padding:.1rem .3rem;border-radius:4px}pre.text,pre.diff{background:#fff;border:1px solid #d0d7de;border-radius:6px;padding:.75rem;overflow:auto;white-space:pre-wrap}pre.diff{white-space:pre}.muted{color:#57606a}.comment{border:1px solid #d0d7de;border-radius:6px;padding:.5rem .75rem;margin:.5rem 0;background:#fff}.meta{font-size:.9rem;color:#57606a}.verdict{background:#ddf4ff;padding:.1rem .4rem;border-radius:4px}form{margin:.75rem 0}textarea{width:100%;box-sizing:border-box;font-family:inherit}button{padding:.4rem .8rem;cursor:pointer}.crumbs{font-size:.95rem}dt{font-weight:600;margin-top:.4rem}dd{margin-left:0;margin-bottom:.4rem}";

fn session_cookie(token: &str) -> String {
    format!("frage_session={token}; HttpOnly; SameSite=Strict; Path=/")
}

// ----------------------------------------------------------------------
// Encoding and escaping helpers
// ----------------------------------------------------------------------

pub fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn encode_path(path: &str) -> String {
    path.split('/')
        .map(encode_href)
        .collect::<Vec<_>>()
        .join("/")
}

fn encode_href(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let b = *byte;
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse_pairs(input: &str, plus_as_space: bool) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key, plus_as_space).unwrap_or_default();
        let value = percent_decode(value, plus_as_space).unwrap_or_default();
        out.insert(key, value);
    }
    out
}

fn percent_decode(input: &str, plus_as_space: bool) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    bail!("truncated percent escape");
                }
                let hi = hex_value(bytes[i + 1])?;
                let lo = hex_value(bytes[i + 2])?;
                out.push(hi * 16 + lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).context("decoded URL is not valid UTF-8")
}

fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => bail!("invalid hex digit in percent escape"),
    }
}

// ----------------------------------------------------------------------
// HTTP/1.1 transport
// ----------------------------------------------------------------------

fn read_request<R: BufRead>(reader: &mut R) -> Result<Option<Request>> {
    let mut request_line = String::new();
    let read = reader.read_line(&mut request_line)?;
    if read == 0 {
        return Ok(None);
    }
    if request_line.len() > 8192 {
        bail!("request line too long");
    }
    let line = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = line.split_whitespace();
    let method = parts.next().context("missing HTTP method")?;
    let target = parts.next().context("missing request target")?;
    let _version = parts.next().context("missing HTTP version")?;
    if parts.next().is_some() {
        bail!("unexpected extra tokens in request line");
    }
    if method.len() > 16 || target.len() > 8192 {
        bail!("request line field too long");
    }

    let mut headers = BTreeMap::new();
    loop {
        let mut header_line = String::new();
        let read = reader.read_line(&mut header_line)?;
        if read == 0 {
            bail!("unexpected end of headers");
        }
        if header_line.len() > 16384 {
            bail!("header line too long");
        }
        let line = header_line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').context("malformed header line")?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            bail!("empty header name");
        }
        let value = value.trim().to_string();
        if name == "transfer-encoding" && !value.eq_ignore_ascii_case("identity") {
            bail!("chunked or encoded request bodies are not supported");
        }
        headers.insert(name, value);
    }

    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .context("invalid Content-Length header")?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        bail!("request body too large");
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok(Some(Request {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body,
    }))
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

fn write_response<W: Write>(writer: &mut W, response: &Response) -> Result<()> {
    write!(
        writer,
        "HTTP/1.1 {} {}\r\n",
        response.status,
        status_reason(response.status)
    )?;
    for (name, value) in &response.headers {
        write!(writer, "{name}: {value}\r\n")?;
    }
    write!(
        writer,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        response.body.len()
    )?;
    writer.write_all(&response.body)?;
    writer.flush()?;
    Ok(())
}

fn handle_connection(app: &Arc<Mutex<WebApp>>, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let response = match stream.try_clone() {
        Ok(clone) => {
            let mut reader = BufReader::new(clone);
            match read_request(&mut reader) {
                Ok(Some(request)) => {
                    let mut app = match app.lock() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    app.handle(&request)
                }
                Ok(None) => return,
                Err(err) => error_response(400, &format!("Bad request: {err:#}")),
            }
        }
        Err(err) => error_response(500, &format!("Connection error: {err:#}")),
    };
    if let Err(err) = write_response(&mut stream, &response) {
        eprintln!("frage serve: could not write response: {err:#}");
    }
}

/// Bind to `127.0.0.1:<port>`, create a fresh local session token, print the
/// one-time login URL, and serve requests until the process is stopped.
pub fn serve_repository(
    repo: Repository,
    state_dir: PathBuf,
    port: u16,
    allow_write: bool,
) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .with_context(|| format!("binding 127.0.0.1:{port}"))?;
    let addr = listener.local_addr().context("reading bound address")?;
    let now = now_unix();
    let new_session = session::create_session(
        &state_dir,
        &repo.state.repo_id,
        session::DEFAULT_SESSION_TTL_SECONDS,
        "frage serve",
        now,
    )?;
    let csrf = random_hex(24);
    let app = Arc::new(Mutex::new(WebApp::new(repo, state_dir, csrf, allow_write)));

    println!("Serving Frage web interface on http://{addr}/");
    println!(
        "Mode: {}",
        if allow_write {
            "read/write via --allow-write (pull requests, file editing, commits and card push)"
        } else {
            "read-only (use --allow-write to enable write actions)"
        }
    );
    println!(
        "One-time login URL: http://{addr}/login?token={}",
        new_session.token
    );
    println!(
        "The session token is stored only on this PC and expires in {} hours.",
        session::DEFAULT_SESSION_TTL_SECONDS / 3600
    );
    println!("Press Ctrl+C to stop.");
    println!();

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let app = Arc::clone(&app);
                std::thread::spawn(move || handle_connection(&app, stream));
            }
            Err(err) => eprintln!("frage serve: accept error: {err}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn escape_html_special_characters() {
        assert_eq!(
            escape("<script>alert(\"x\" & 'y')</script>"),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
        );
    }

    #[test]
    fn percent_decoding_handles_plus_and_escapes() {
        assert_eq!(percent_decode("a+b%20c", true).unwrap(), "a b c");
        assert_eq!(percent_decode("a+b%20c", false).unwrap(), "a+b c");
        assert!(percent_decode("%ZZ", true).is_err());
    }

    #[test]
    fn parses_http_request_with_body() {
        let raw = b"POST /pull-request/1/comment HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 11\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nbody=hello!";
        let mut cursor = Cursor::new(&raw[..]);
        let request = read_request(&mut cursor).unwrap().unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/pull-request/1/comment");
        assert_eq!(request.body, b"body=hello!");
        assert_eq!(
            request.headers.get("content-type").map(String::as_str),
            Some("application/x-www-form-urlencoded")
        );
    }

    #[test]
    fn writes_http_response() {
        let mut out = Vec::new();
        write_response(&mut out, &Response::html(200, "hello")).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 5\r\n"));
        assert!(text.ends_with("\r\n\r\nhello"));
    }
}
