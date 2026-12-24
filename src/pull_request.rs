//! Local pull request, comment and review operations.
//!
//! Pull requests are repository metadata, not a server feature. They sync with
//! the SD card through the encrypted metadata snapshot. A per-PR `revision`
//! counter makes concurrent edits detectable.

use anyhow::{anyhow, bail, Result};

use crate::repository::{Comment, MergeOutcome, PullRequest, PullRequestState, Repository, Review};
use crate::util::{now_unix, random_hex};

pub fn default_author() -> String {
    for key in ["FRAGE_AUTHOR", "USERNAME", "USER"] {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                return value.trim().to_string();
            }
        }
    }
    "local".to_string()
}

impl Repository {
    pub fn pull_request_create(
        &mut self,
        source_branch: &str,
        target_branch: &str,
        title: &str,
        description: &str,
        author: &str,
    ) -> Result<PullRequest> {
        if title.trim().is_empty() {
            bail!("pull request title must not be empty");
        }
        if source_branch == target_branch {
            bail!("source and target branches must differ");
        }
        if !self.state.branches.contains_key(source_branch) {
            bail!("source branch does not exist: {source_branch}");
        }
        if !self.state.branches.contains_key(target_branch) {
            bail!("target branch does not exist: {target_branch}");
        }
        let id = self.state.next_pull_request_id.max(1);
        self.state.next_pull_request_id = id + 1;
        let now = now_unix();
        let pr = PullRequest {
            id,
            title: title.trim().to_string(),
            description: description.to_string(),
            source_branch: source_branch.to_string(),
            target_branch: target_branch.to_string(),
            state: PullRequestState::Open,
            author: author.to_string(),
            created_at: now,
            updated_at: now,
            revision: 1,
            comments: Vec::new(),
            reviews: Vec::new(),
            merge_commit: None,
        };
        self.state.pull_requests.push(pr.clone());
        self.save_state()?;
        Ok(pr)
    }

    pub fn pull_request_list(&self) -> &[PullRequest] {
        &self.state.pull_requests
    }

    pub fn pull_request_get(&self, id: u64) -> Result<&PullRequest> {
        self.state
            .pull_requests
            .iter()
            .find(|pr| pr.id == id)
            .ok_or_else(|| anyhow!("pull request #{id} does not exist"))
    }

    fn pull_request_get_mut(&mut self, id: u64) -> Result<&mut PullRequest> {
        self.state
            .pull_requests
            .iter_mut()
            .find(|pr| pr.id == id)
            .ok_or_else(|| anyhow!("pull request #{id} does not exist"))
    }

    pub fn pull_request_comment(&mut self, id: u64, author: &str, body: &str) -> Result<()> {
        if body.trim().is_empty() {
            bail!("comment body must not be empty");
        }
        let now = now_unix();
        let pr = self.pull_request_get_mut(id)?;
        if pr.state != PullRequestState::Open {
            bail!("pull request #{id} is not open");
        }
        pr.comments.push(Comment {
            author: author.to_string(),
            body: body.to_string(),
            created_at: now,
        });
        pr.revision += 1;
        pr.updated_at = now;
        self.save_state()
    }

    pub fn pull_request_review(
        &mut self,
        id: u64,
        author: &str,
        verdict: &str,
        body: &str,
    ) -> Result<()> {
        let verdict = match verdict {
            "approve" | "approved" => "approved",
            "request-changes" | "request_changes" | "changes_requested" => "changes_requested",
            "comment" | "commented" => "commented",
            _ => bail!("unknown review verdict: {verdict}"),
        };
        if verdict == "changes_requested" && body.trim().is_empty() {
            bail!("requesting changes requires a message");
        }
        let now = now_unix();
        let pr = self.pull_request_get_mut(id)?;
        if pr.state != PullRequestState::Open {
            bail!("pull request #{id} is not open");
        }
        pr.reviews.push(Review {
            author: author.to_string(),
            verdict: verdict.to_string(),
            body: body.to_string(),
            created_at: now,
        });
        pr.revision += 1;
        pr.updated_at = now;
        self.save_state()
    }

    pub fn pull_request_close(&mut self, id: u64) -> Result<()> {
        let now = now_unix();
        let pr = self.pull_request_get_mut(id)?;
        if pr.state == PullRequestState::Merged {
            bail!("pull request #{id} is already merged");
        }
        if pr.state == PullRequestState::Closed {
            return Ok(());
        }
        pr.state = PullRequestState::Closed;
        pr.revision += 1;
        pr.updated_at = now;
        self.save_state()
    }

    pub fn pull_request_merge(&mut self, id: u64, author: &str) -> Result<PullRequest> {
        let pr = self.pull_request_get(id)?.clone();
        if pr.state != PullRequestState::Open {
            bail!("pull request #{id} is not open");
        }
        let message = format!(
            "Merge pull request #{id}: {}\n\n{}",
            pr.title, pr.description
        );
        let outcome = self.merge_branches(&pr.source_branch, &pr.target_branch, author, &message);
        let merge_commit = match outcome {
            Ok(MergeOutcome::Conflict { paths }) => {
                bail!(
                    "pull request #{id} has merge conflicts: {}",
                    paths.join(", ")
                )
            }
            Ok(MergeOutcome::UpToDate) => self
                .state
                .branches
                .get(&pr.target_branch)
                .cloned()
                .ok_or_else(|| anyhow!("target branch disappeared"))?,
            Ok(MergeOutcome::FastForward { commit }) => commit,
            Ok(MergeOutcome::Merged { commit }) => commit,
            Err(err) => return Err(err),
        };
        let now = now_unix();
        let stored = self.pull_request_get_mut(id)?;
        stored.state = PullRequestState::Merged;
        stored.merge_commit = Some(merge_commit);
        stored.revision += 1;
        stored.updated_at = now;
        self.save_state()?;
        self.pull_request_get(id).cloned()
    }

    pub fn next_pull_request_id(&self) -> u64 {
        self.state.next_pull_request_id.max(1)
    }
}

#[allow(dead_code)]
fn _unused_random() -> String {
    random_hex(4)
}
