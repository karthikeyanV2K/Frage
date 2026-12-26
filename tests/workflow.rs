use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use frage::crypto::KdfConfig;
use frage::remote::{
    check_card, clone_repository, clone_repository_with_enrollment,
    clone_repository_with_recovery_code, compact_card, compact_card_with_options, pull_repository,
    pull_repository_with_options, push_repository, push_repository_with_options, recover_card,
    rotate_card_key, CardRemote, SyncOptions, CHUNK_SIZE,
};
use frage::repository::{
    MergeOutcome, ObjectKind, PullRequestState, RebaseContinueOutcome, RebaseOutcome, Repository,
};
use frage::store::CardStore;
use frage::totp;
use frage::util::{now_unix, random_hex};

const PASSPHRASE: &str = "correct horse battery staple 42";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("frage-workflow-{name}-{}", random_hex(8)));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn init_card(card: &TempDir, secret: &[u8; totp::SECRET_LEN]) -> PathBuf {
    let store =
        CardStore::initialize(&card.path, PASSPHRASE, secret, KdfConfig::for_tests()).unwrap();
    store.repo_dir
}

fn init_local(root: &TempDir, secret: &[u8; totp::SECRET_LEN]) -> Repository {
    Repository::initialize_local(&root.path, PASSPHRASE, secret, KdfConfig::for_tests()).unwrap()
}

fn code(secret: &[u8; totp::SECRET_LEN]) -> String {
    totp::code_at(secret, now_unix()).unwrap()
}

fn open_local(root: &TempDir, secret: &[u8; totp::SECRET_LEN]) -> Repository {
    Repository::open(&root.path, PASSPHRASE, &code(secret), now_unix()).unwrap()
}

fn write(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

fn read(root: &Path, rel: &str) -> String {
    fs::read_to_string(root.join(rel)).unwrap()
}

fn write_bytes(root: &Path, rel: &str, content: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

fn read_bytes(root: &Path, rel: &str) -> Vec<u8> {
    fs::read(root.join(rel)).unwrap()
}

/// Build a deterministic large blob with distinct 64 KiB chunks and a short
/// tail. `seed` changes every chunk so different blobs do not collide.
fn large_blob(full_chunks: usize, tail: usize, seed: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(full_chunks * CHUNK_SIZE + tail);
    for chunk in 0..full_chunks {
        for i in 0..CHUNK_SIZE {
            out.push(((i * 31 + chunk * 17 + seed * 53) % 251) as u8);
        }
    }
    for i in 0..tail {
        out.push(((i * 7 + seed * 11 + 91) % 251) as u8);
    }
    out
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        if !dir.is_dir() {
            return;
        }
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn restore_tree(root: &Path, snapshot: &BTreeMap<String, Vec<u8>>) {
    if root.exists() {
        fs::remove_dir_all(root).unwrap();
    }
    fs::create_dir_all(root).unwrap();
    for (rel, bytes) in snapshot {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, bytes).unwrap();
    }
}

#[test]
fn local_workflow_branches_merge_tags_and_pull_requests() {
    let root = TempDir::new("local-workflow");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write(&root.path, "a.txt", "one\n");
    write(&root.path, "sub/b.txt", "bee\n");

    let status = repo.status().unwrap();
    assert_eq!(status.untracked.len(), 2);
    assert!(status.staged.is_empty());

    assert_eq!(repo.add_paths(&[".".to_string()]).unwrap(), 2);
    let status = repo.status().unwrap();
    assert_eq!(status.staged.len(), 2);
    assert!(status.untracked.is_empty());

    let first = repo.commit("first commit", "tester").unwrap();
    assert!(repo.status().unwrap().staged.is_empty());
    assert!(repo.status().unwrap().unstaged.is_empty());
    assert!(repo.status().unwrap().untracked.is_empty());

    let log = repo.history(None, false, 10).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].id, first);
    assert_eq!(repo.show("HEAD").unwrap().0, first);
    assert_eq!(repo.resolve_commit(&first[..8]).unwrap(), first);

    // Modify, diff, revert, then recommit.
    write(&root.path, "a.txt", "one\ntwo\n");
    let working = repo.diff_working().unwrap();
    assert_eq!(working.len(), 1);
    assert_eq!(working[0].path, "a.txt");
    assert!(frage::repository::render_diff(&working).contains("+two"));

    repo.restore_paths(&["a.txt".to_string()]).unwrap();
    assert_eq!(read(&root.path, "a.txt"), "one\n");
    assert!(repo.diff_working().unwrap().is_empty());

    write(&root.path, "a.txt", "one\ntwo\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    let second = repo.commit("second commit", "tester").unwrap();
    assert_ne!(first, second);
    let diffs = repo.diff_snapshots(&first, &second).unwrap();
    assert_eq!(diffs.len(), 1);
    assert_eq!(diffs[0].path, "a.txt");

    // Deletion staging.
    write(&root.path, "delete-me.txt", "bye\n");
    repo.add_paths(&["delete-me.txt".to_string()]).unwrap();
    let with_delete = repo.commit("add delete-me", "tester").unwrap();
    fs::remove_file(root.path.join("delete-me.txt")).unwrap();
    let status = repo.status().unwrap();
    assert_eq!(status.unstaged.len(), 1);
    assert_eq!(status.unstaged[0].status, "deleted");
    repo.add_paths(&["delete-me.txt".to_string()]).unwrap();
    let status = repo.status().unwrap();
    assert_eq!(status.staged.len(), 1);
    assert_eq!(status.staged[0].status, "deleted");
    let third = repo.commit("delete it", "tester").unwrap();
    assert_ne!(with_delete, third);

    // Branch + non-conflicting three-way merge.
    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    assert_eq!(repo.state.head, "feature");
    write(&root.path, "sub/b.txt", "bee\nfeature\n");
    repo.add_paths(&["sub/b.txt".to_string()]).unwrap();
    let feature_commit = repo.commit("feature work", "tester").unwrap();

    repo.switch_branch("main").unwrap();
    write(&root.path, "a.txt", "main\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    let main_commit = repo.commit("main work", "tester").unwrap();

    match repo
        .merge_branches("feature", "main", "tester", "merge feature")
        .unwrap()
    {
        MergeOutcome::Merged { commit } => {
            assert_eq!(repo.state.branches.get("main").unwrap(), &commit);
            let merge = repo.read_commit(&commit).unwrap();
            assert_eq!(
                merge.parents,
                vec![main_commit.clone(), feature_commit.clone()]
            );
        }
        other => panic!("expected three-way merge, got {other:?}"),
    }
    assert_eq!(read(&root.path, "a.txt"), "main\n");
    assert_eq!(read(&root.path, "sub/b.txt"), "bee\nfeature\n");

    // Fast-forward merge.
    repo.create_branch("ff", None).unwrap();
    repo.switch_branch("ff").unwrap();
    write(&root.path, "ff.txt", "fast\n");
    repo.add_paths(&["ff.txt".to_string()]).unwrap();
    let ff_commit = repo.commit("ff work", "tester").unwrap();
    repo.switch_branch("main").unwrap();
    match repo
        .merge_branches("ff", "main", "tester", "merge ff")
        .unwrap()
    {
        MergeOutcome::FastForward { commit } => assert_eq!(commit, ff_commit),
        other => panic!("expected fast-forward, got {other:?}"),
    }
    assert_eq!(read(&root.path, "ff.txt"), "fast\n");

    // Conflicting merge leaves the target branch unchanged.
    repo.create_branch("conflict", None).unwrap();
    repo.switch_branch("conflict").unwrap();
    write(&root.path, "a.txt", "conflict\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    repo.commit("conflict change", "tester").unwrap();
    repo.switch_branch("main").unwrap();
    write(&root.path, "a.txt", "main changed\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    repo.commit("main change", "tester").unwrap();
    let before = repo.state.branches.get("main").cloned().unwrap();
    match repo
        .merge_branches("conflict", "main", "tester", "merge conflict")
        .unwrap()
    {
        MergeOutcome::Conflict { paths } => assert_eq!(paths, vec!["a.txt".to_string()]),
        other => panic!("expected conflict, got {other:?}"),
    }
    assert_eq!(repo.state.branches.get("main").unwrap(), &before);
    assert_eq!(read(&root.path, "a.txt"), "main changed\n");

    // Tags.
    let head = repo.head_commit().unwrap();
    repo.create_tag("v1", None).unwrap();
    assert_eq!(repo.state.tags.get("v1"), Some(&head));
    assert!(repo.create_tag("v1", None).is_err());
    repo.delete_tag("v1").unwrap();
    assert!(repo.state.tags.is_empty());

    // Pull request lifecycle.
    repo.create_branch("pr-branch", None).unwrap();
    repo.switch_branch("pr-branch").unwrap();
    write(&root.path, "pr.txt", "pull request\n");
    repo.add_paths(&["pr.txt".to_string()]).unwrap();
    repo.commit("pr work", "tester").unwrap();
    repo.switch_branch("main").unwrap();
    let main_before_pr = repo.head_commit().unwrap();

    let pr = repo
        .pull_request_create("pr-branch", "main", "Add pr.txt", "body", "alice")
        .unwrap();
    assert_eq!(pr.id, 1);
    assert_eq!(pr.revision, 1);
    repo.pull_request_comment(pr.id, "bob", "looks good")
        .unwrap();
    repo.pull_request_review(pr.id, "bob", "approve", "ship it")
        .unwrap();
    let stored = repo.pull_request_get(pr.id).unwrap().clone();
    assert_eq!(stored.revision, 3);
    assert_eq!(stored.comments.len(), 1);
    assert_eq!(stored.reviews.len(), 1);
    assert_eq!(stored.reviews[0].verdict, "approved");

    let merged = repo.pull_request_merge(pr.id, "alice").unwrap();
    assert_eq!(merged.state, PullRequestState::Merged);
    assert!(merged.merge_commit.is_some());
    assert_ne!(repo.state.branches.get("main"), Some(&main_before_pr));
    assert_eq!(read(&root.path, "pr.txt"), "pull request\n");
    assert!(repo.pull_request_comment(pr.id, "bob", "late").is_err());

    let pr2 = repo
        .pull_request_create("ff", "main", "Close me", "", "alice")
        .unwrap();
    repo.pull_request_close(pr2.id).unwrap();
    assert_eq!(
        repo.pull_request_get(pr2.id).unwrap().state,
        PullRequestState::Closed
    );

    let report = repo.check_local().unwrap();
    assert!(report.objects_checked > 0);
    assert_eq!(report.branches_checked, repo.state.branches.len());
    assert_eq!(report.pull_requests, 2);

    // Local state (including PR metadata) is encrypted, not plaintext JSON.
    let state_file_text = fs::read_to_string(root.path.join(".frage").join("STATE.FRAGE")).unwrap();
    assert!(state_file_text.contains("local-state"));
    assert!(!state_file_text.contains("Add pr.txt"));
    assert!(!state_file_text.contains("pr-branch"));

    // Reopen from disk and confirm persisted state.
    let reopened = open_local(&root, &secret);
    assert_eq!(reopened.state, repo.state);
    assert!(reopened.status().unwrap().staged.is_empty());

    // A tampered state file fails authentication rather than being parsed.
    fs::write(root.path.join(".frage").join("STATE.FRAGE"), b"tampered").unwrap();
    assert!(Repository::open(&root.path, PASSPHRASE, &code(&secret), now_unix()).is_err());
}

#[test]
fn rebase_replays_linear_commits_onto_updated_upstream() {
    let root = TempDir::new("rebase");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write(&root.path, "base.txt", "base\n");
    repo.add_paths(&["base.txt".to_string()]).unwrap();
    let base_commit = repo.commit("base", "tester").unwrap();

    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    write(&root.path, "feature.txt", "feature one\n");
    repo.add_paths(&["feature.txt".to_string()]).unwrap();
    let old_feature1 = repo.commit("feature one", "alice").unwrap();
    write(&root.path, "feature2.txt", "feature two\n");
    repo.add_paths(&["feature2.txt".to_string()]).unwrap();
    let old_feature2 = repo.commit("feature two", "bob").unwrap();

    repo.switch_branch("main").unwrap();
    write(&root.path, "main.txt", "main one\n");
    repo.add_paths(&["main.txt".to_string()]).unwrap();
    let main_commit = repo.commit("main one", "tester").unwrap();

    repo.switch_branch("feature").unwrap();
    let new_tip = match repo.rebase_onto("main").unwrap() {
        RebaseOutcome::Rebased {
            commit,
            commits_replayed,
        } => {
            assert_eq!(commits_replayed, 2);
            commit
        }
        other => panic!("expected rebase, got {other:?}"),
    };
    assert_eq!(repo.state.branches.get("feature"), Some(&new_tip));
    assert_eq!(repo.state.branches.get("main"), Some(&main_commit));
    assert_ne!(new_tip, old_feature2);
    let new2 = repo.read_commit(&new_tip).unwrap();
    assert_eq!(new2.author, "bob");
    assert_eq!(new2.message, "feature two");
    assert_eq!(new2.parents.len(), 1);
    let new1_id = new2.parents[0].clone();
    assert_ne!(new1_id, old_feature1);
    let new1 = repo.read_commit(&new1_id).unwrap();
    assert_eq!(new1.author, "alice");
    assert_eq!(new1.message, "feature one");
    assert_eq!(new1.parents, vec![main_commit.clone()]);

    assert_eq!(read(&root.path, "base.txt"), "base\n");
    assert_eq!(read(&root.path, "main.txt"), "main one\n");
    assert_eq!(read(&root.path, "feature.txt"), "feature one\n");
    assert_eq!(read(&root.path, "feature2.txt"), "feature two\n");
    let status = repo.status().unwrap();
    assert!(status.staged.is_empty());
    assert!(status.unstaged.is_empty());
    assert!(status.untracked.is_empty());
    assert_eq!(repo.check_local().unwrap().branches_checked, 2);
    let history_ids: BTreeSet<String> = repo
        .history(Some("feature"), false, 10)
        .unwrap()
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    assert_eq!(
        history_ids,
        BTreeSet::from([
            new_tip.clone(),
            new1_id,
            main_commit.clone(),
            base_commit.clone()
        ])
    );

    // Rebase is idempotent once the upstream is contained.
    assert_eq!(repo.rebase_onto("main").unwrap(), RebaseOutcome::UpToDate);
    assert_eq!(repo.state.branches.get("feature"), Some(&new_tip));

    // A branch behind upstream fast-forwards with a clean worktree update.
    repo.create_branch("behind", Some(&base_commit)).unwrap();
    repo.switch_branch("behind").unwrap();
    assert!(!root.path.join("feature.txt").exists());
    let outcome = repo.rebase_onto("main").unwrap();
    assert_eq!(
        outcome,
        RebaseOutcome::FastForward {
            commit: main_commit.clone()
        }
    );
    assert_eq!(repo.state.branches.get("behind"), Some(&main_commit));
    assert_eq!(read(&root.path, "base.txt"), "base\n");
    assert_eq!(read(&root.path, "main.txt"), "main one\n");
    assert_eq!(repo.status().unwrap().untracked.len(), 0);
    assert!(repo.check_local().is_ok());
}

#[test]
fn rebase_conflicts_and_guards_leave_branch_and_worktree_unchanged() {
    let root = TempDir::new("rebase-conflict");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write(&root.path, "a.txt", "base\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    let base_commit = repo.commit("base", "tester").unwrap();

    repo.create_branch("topic", None).unwrap();
    repo.switch_branch("topic").unwrap();
    write(&root.path, "a.txt", "topic\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    let topic_commit = repo.commit("topic change", "tester").unwrap();

    repo.switch_branch("main").unwrap();
    write(&root.path, "a.txt", "main\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    let main_commit = repo.commit("main change", "tester").unwrap();

    repo.switch_branch("topic").unwrap();
    let before_snapshot = snapshot_tree(&root.path);
    match repo.rebase_onto("main").unwrap() {
        RebaseOutcome::Conflict { commit, paths } => {
            assert_eq!(commit, topic_commit);
            assert_eq!(paths, vec!["a.txt".to_string()]);
        }
        other => panic!("expected conflict, got {other:?}"),
    }
    assert_eq!(repo.state.branches.get("topic"), Some(&topic_commit));
    assert_eq!(repo.state.branches.get("main"), Some(&main_commit));
    assert_eq!(read(&root.path, "a.txt"), "topic\n");
    assert_eq!(snapshot_tree(&root.path), before_snapshot);
    assert!(repo.status().unwrap().staged.is_empty());
    assert!(repo.status().unwrap().unstaged.is_empty());
    assert!(repo.check_local().is_ok());

    // Dirty working trees are refused before any replay.
    write(&root.path, "a.txt", "dirty\n");
    let dirty_snapshot = snapshot_tree(&root.path);
    let err = repo.rebase_onto("main").unwrap_err();
    assert!(
        format!("{err:#}").contains("uncommitted changes"),
        "unexpected error: {err:#}"
    );
    assert_eq!(repo.state.branches.get("topic"), Some(&topic_commit));
    assert_eq!(snapshot_tree(&root.path), dirty_snapshot);
    repo.restore_paths(&["a.txt".to_string()]).unwrap();

    // Merge commits in the replayed range are rejected.
    repo.create_branch("side", Some(&base_commit)).unwrap();
    repo.switch_branch("side").unwrap();
    write(&root.path, "side.txt", "side\n");
    repo.add_paths(&["side.txt".to_string()]).unwrap();
    repo.commit("side work", "tester").unwrap();
    repo.switch_branch("topic").unwrap();
    match repo
        .merge_branches("side", "topic", "tester", "merge side")
        .unwrap()
    {
        MergeOutcome::Merged { .. } => {}
        other => panic!("expected merge commit, got {other:?}"),
    }
    let merged_tip = repo.state.branches.get("topic").cloned().unwrap();
    let err = repo.rebase_onto("main").unwrap_err();
    assert!(
        format!("{err:#}").contains("cannot rebase merge commit"),
        "unexpected error: {err:#}"
    );
    assert_eq!(repo.state.branches.get("topic"), Some(&merged_tip));
    assert_eq!(read(&root.path, "side.txt"), "side\n");
    assert_eq!(read(&root.path, "a.txt"), "topic\n");
}

#[test]
fn clone_push_pull_and_pr_sync_round_trip() {
    let card = TempDir::new("card-sync");
    let pc1 = TempDir::new("pc1");
    let pc2 = TempDir::new("pc2");
    let secret = totp::generate_secret();
    let _card_repo = init_card(&card, &secret);

    // Empty card clone.
    let clone1 = clone_repository(
        &card.path,
        &pc1.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(clone1.objects_fetched, 0);
    assert_eq!(clone1.generation, 1);
    let mut repo1 = clone1.repository;
    assert_eq!(repo1.state.head, "main");
    assert!(repo1.state.branches.is_empty());
    assert!(repo1.state.remotes.contains_key("sd"));

    // First commit, branch, tag and PR on PC1.
    write(&pc1.path, "main.txt", "main one\n");
    repo1.add_paths(&[".".to_string()]).unwrap();
    let c1 = repo1.commit("pc1 first", "alice").unwrap();
    repo1.create_branch("feature", None).unwrap();
    repo1.switch_branch("feature").unwrap();
    write(&pc1.path, "feature.txt", "feature one\n");
    repo1.add_paths(&["feature.txt".to_string()]).unwrap();
    repo1.commit("feature work", "alice").unwrap();
    repo1.switch_branch("main").unwrap();
    let pr1 = repo1
        .pull_request_create("feature", "main", "Feature PR", "desc", "alice")
        .unwrap();
    repo1.create_tag("v1", None).unwrap();

    let push1 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push1.generation, clone1.generation + 1);
    assert!(push1.objects_pushed >= 4);
    assert!(push1.segments_written >= 1);
    assert_eq!(push1.branches_updated, 2);
    assert_eq!(push1.pull_requests_updated, 1);

    let card_view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(card_view.metadata.generation, push1.generation);
    assert_eq!(card_view.metadata.branches.get("main"), Some(&c1));
    assert_eq!(card_view.metadata.pull_requests.len(), 1);
    assert_eq!(card_view.metadata.tags.len(), 1);
    let card_object_count = card_view.metadata.objects.len();
    drop(card_view);

    let check1 = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check1.generation, push1.generation);
    assert_eq!(check1.objects_checked, card_object_count);
    assert_eq!(check1.key_envelope_copies_checked, 2);
    assert_eq!(check1.superblock_copies_checked, 2);
    assert_eq!(check1.metadata_copies_checked, 2);

    // PC2 clones the card and sees the branch, PR and tag.
    let clone2 = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(clone2.generation, push1.generation);
    assert_eq!(clone2.objects_fetched, check1.objects_checked);
    let mut repo2 = clone2.repository;
    assert_eq!(read(&pc2.path, "main.txt"), "main one\n");
    assert_eq!(repo2.state.branches.get("main"), Some(&c1));
    assert!(repo2.state.branches.contains_key("feature"));
    assert_eq!(repo2.state.tags.get("v1"), Some(&c1));
    assert_eq!(repo2.state.pull_requests.len(), 1);
    assert_eq!(repo2.state.pull_requests[0].id, pr1.id);

    // PC2 commits on main and pushes.
    write(&pc2.path, "pc2.txt", "from pc2\n");
    repo2.add_paths(&["pc2.txt".to_string()]).unwrap();
    let c2 = repo2.commit("pc2 change", "bob").unwrap();
    let push2 = push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push2.generation, push1.generation + 1);
    assert_eq!(push2.branches_updated, 1);
    assert_eq!(push2.pull_requests_updated, 0);
    assert!(push2.objects_pushed >= 2);

    // PC1 pulls the fast-forward and materializes PC2's file.
    let pull1 = pull_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pull1.generation, push2.generation);
    assert_eq!(pull1.objects_fetched, push2.objects_pushed);
    assert_eq!(pull1.branches_updated, 1);
    assert_eq!(repo1.state.branches.get("main"), Some(&c2));
    assert_eq!(read(&pc1.path, "pc2.txt"), "from pc2\n");

    // PR revision sync: PC1 comments and pushes; PC2 pulls the comment.
    repo1
        .pull_request_comment(pr1.id, "alice", "first comment")
        .unwrap();
    let push3 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push3.objects_pushed, 0);
    assert_eq!(push3.segments_written, 0);
    assert_eq!(push3.pull_requests_updated, 1);
    assert_eq!(push3.generation, push2.generation + 1);

    let pull2 = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pull2.generation, push3.generation);
    assert_eq!(pull2.objects_fetched, 0);
    assert_eq!(pull2.pull_requests_updated, 1);
    let synced_pr = repo2.pull_request_get(pr1.id).unwrap();
    assert_eq!(synced_pr.comments.len(), 1);
    assert_eq!(synced_pr.comments[0].body, "first comment");
    assert_eq!(synced_pr.revision, pr1.revision + 1);
}

#[test]
fn recovery_from_corrupt_newest_metadata_and_copy_fallback() {
    let card = TempDir::new("recovery");
    let pc = TempDir::new("recovery-pc");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);

    let clone =
        clone_repository(&card.path, &pc.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    let mut repo = clone.repository;

    write(&pc.path, "one.txt", "one\n");
    repo.add_paths(&[".".to_string()]).unwrap();
    repo.commit("one", "alice").unwrap();
    let push1 = push_repository(
        &mut repo,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    let gen1 = push1.generation;
    assert_eq!(gen1, 2);

    write(&pc.path, "two.txt", "two\n");
    repo.add_paths(&["two.txt".to_string()]).unwrap();
    repo.commit("two", "alice").unwrap();
    let push2 = push_repository(
        &mut repo,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    let gen2 = push2.generation;
    assert_eq!(gen2, 3);

    let gen1_log = card_repo
        .join("METADATA_LOG")
        .join(format!("{gen1:08}.FRAGE"));
    let gen1_mirror = card_repo
        .join("METADATA_MIRROR")
        .join(format!("{gen1:08}.FRAGE"));
    let gen2_log = card_repo
        .join("METADATA_LOG")
        .join(format!("{gen2:08}.FRAGE"));
    let gen2_mirror = card_repo
        .join("METADATA_MIRROR")
        .join(format!("{gen2:08}.FRAGE"));
    let original_gen1_log = fs::read(&gen1_log).unwrap();
    let original_gen1_mirror = fs::read(&gen1_mirror).unwrap();
    assert_eq!(original_gen1_log, original_gen1_mirror);

    // Corrupt BOTH copies of the newest metadata generation.
    fs::write(&gen2_log, b"corrupt log").unwrap();
    fs::write(&gen2_mirror, b"corrupt mirror").unwrap();

    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_err());
    assert!(CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_err());

    let recovered = recover_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(recovered.generation, gen1);
    assert!(recovered.metadata_repaired);
    assert!(recovered.superblocks_repaired);

    let reopened = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(reopened.metadata.generation, gen1);
    assert!(!reopened.metadata.branches.is_empty());
    let check = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check.generation, gen1);
    assert!(check.objects_checked >= 3);
    assert_eq!(fs::read(&gen1_log).unwrap(), original_gen1_log);
    assert_eq!(fs::read(&gen1_mirror).unwrap(), original_gen1_mirror);

    // A single corrupt metadata mirror copy is tolerated for open, rejected by
    // strict check, and repaired by recovery.
    fs::write(&gen1_mirror, b"broken mirror").unwrap();
    let fallback = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(fallback.metadata.generation, gen1);
    drop(fallback);
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_err());
    let repaired = recover_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(repaired.generation, gen1);
    assert!(repaired.metadata_repaired);
    assert_eq!(fs::read(&gen1_mirror).unwrap(), original_gen1_mirror);
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_ok());

    // A single corrupt superblock slot is tolerated for open, rejected by
    // strict check, and repaired by recovery.
    let sb_b = card_repo.join("SUPERBLOCK_B.FRAGE");
    fs::write(&sb_b, b"torn superblock").unwrap();
    let fallback = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(fallback.metadata.generation, gen1);
    drop(fallback);
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_err());
    let repaired = recover_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(repaired.generation, gen1);
    assert!(repaired.superblocks_repaired);
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_ok());

    // A single corrupt key-envelope copy is tolerated for open, rejected by
    // strict check, and repaired by recovery.
    let key_a = card_repo.join("ENCRYPTION_KEY_A.FRAGE");
    let key_b = card_repo.join("ENCRYPTION_KEY_B.FRAGE");
    fs::write(&key_a, b"corrupt key copy").unwrap();
    let fallback = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(fallback.metadata.generation, gen1);
    drop(fallback);
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_err());
    let repaired = recover_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(repaired.generation, gen1);
    assert!(repaired.key_envelopes_repaired);
    assert_eq!(fs::read(&key_a).unwrap(), fs::read(&key_b).unwrap());
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_ok());

    // Tampered object data must be detected by check.
    let segments_dir = card_repo.join("CONTENT_SEGMENTS");
    let segment = fs::read_dir(&segments_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .next()
        .unwrap();
    let mut bytes = fs::read(&segment).unwrap();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'}' { b']' } else { b'}' };
    fs::write(&segment, &bytes).unwrap();
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_err());
}

#[test]
fn divergent_push_is_rejected_without_modifying_card() {
    let card = TempDir::new("divergent");
    let pc1 = TempDir::new("divergent-pc1");
    let pc2 = TempDir::new("divergent-pc2");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);

    let mut repo1 = clone_repository(
        &card.path,
        &pc1.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    let mut repo2 = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;

    write(&pc1.path, "f1.txt", "f1\n");
    repo1.add_paths(&[".".to_string()]).unwrap();
    repo1.commit("f1", "alice").unwrap();
    let p1 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(p1.generation, 2);

    // PC2 fast-forwards to PC1's commit.
    let pull = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pull.branches_updated, 1);
    assert_eq!(read(&pc2.path, "f1.txt"), "f1\n");

    // PC1 makes a local commit without pushing.
    write(&pc1.path, "local.txt", "local\n");
    repo1.add_paths(&["local.txt".to_string()]).unwrap();
    let local_commit = repo1.commit("local only", "alice").unwrap();

    // PC2 pushes a different commit first.
    write(&pc2.path, "remote.txt", "remote\n");
    repo2.add_paths(&["remote.txt".to_string()]).unwrap();
    let remote_commit = repo2.commit("remote win", "bob").unwrap();
    let p2 = push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(p2.generation, 3);

    let card_before = snapshot_tree(&card_repo);
    let err = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("cannot be pushed") || format!("{err:#}").contains("pull"));
    let card_after = snapshot_tree(&card_repo);
    assert_eq!(card_before, card_after, "failed push must not modify card");

    // Pull detects divergence and leaves local refs and worktree unchanged.
    let local_before = repo1.state.branches.get("main").cloned().unwrap();
    assert_eq!(local_before, local_commit);
    assert!(pull_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix()
    )
    .is_err());
    assert_eq!(repo1.state.branches.get("main"), Some(&local_commit));
    assert_eq!(read(&pc1.path, "local.txt"), "local\n");
    assert!(!pc1.path.join("remote.txt").exists());
    assert_eq!(snapshot_tree(&card_repo), card_after);

    // Card still points at PC2's commit.
    let card_view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(
        card_view.metadata.branches.get("main"),
        Some(&remote_commit)
    );
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_ok());
}

#[test]
fn concurrent_pr_edits_are_rejected_by_revision_check() {
    let card = TempDir::new("pr-conflict");
    let pc1 = TempDir::new("pr-conflict-pc1");
    let pc2 = TempDir::new("pr-conflict-pc2");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);

    let mut repo1 = clone_repository(
        &card.path,
        &pc1.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;

    write(&pc1.path, "base.txt", "base\n");
    repo1.add_paths(&[".".to_string()]).unwrap();
    repo1.commit("base", "alice").unwrap();
    repo1.create_branch("topic", None).unwrap();
    repo1.switch_branch("topic").unwrap();
    write(&pc1.path, "topic.txt", "topic\n");
    repo1.add_paths(&["topic.txt".to_string()]).unwrap();
    repo1.commit("topic", "alice").unwrap();
    repo1.switch_branch("main").unwrap();
    let pr = repo1
        .pull_request_create("topic", "main", "Topic", "", "alice")
        .unwrap();
    push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();

    let mut repo2 = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    assert_eq!(repo2.pull_request_get(pr.id).unwrap().revision, 1);

    // Both PCs comment, producing different content at the same revision.
    repo1
        .pull_request_comment(pr.id, "alice", "from pc1")
        .unwrap();
    repo2
        .pull_request_comment(pr.id, "bob", "from pc2")
        .unwrap();
    push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();

    let card_before = snapshot_tree(&card_repo);
    let err = push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("conflicts") || format!("{err:#}").contains("pull first"));
    assert_eq!(snapshot_tree(&card_repo), card_before);

    let err = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("conflicts"));

    // Card PR still has PC1's comment.
    let card_view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    let card_pr = card_view
        .metadata
        .pull_requests
        .iter()
        .find(|p| p.id == pr.id)
        .unwrap();
    assert_eq!(card_pr.comments.len(), 1);
    assert_eq!(card_pr.comments[0].body, "from pc1");
}

#[test]
fn rollback_to_older_card_generation_is_rejected_until_accepted() {
    let card = TempDir::new("rollback");
    let pc1 = TempDir::new("rollback-pc1");
    let pc2 = TempDir::new("rollback-pc2");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);

    let mut repo1 = clone_repository(
        &card.path,
        &pc1.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;

    write(&pc1.path, "one.txt", "one\n");
    repo1.add_paths(&["one.txt".to_string()]).unwrap();
    repo1.commit("one", "alice").unwrap();
    let push2 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push2.generation, 2);
    let backup_gen2 = snapshot_tree(&card_repo);

    write(&pc1.path, "two.txt", "two\n");
    repo1.add_paths(&["two.txt".to_string()]).unwrap();
    repo1.commit("two", "alice").unwrap();
    let push3 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push3.generation, 3);

    // PC2 clones at generation 3, so its rollback baseline is 3.
    let mut repo2 = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    assert_eq!(repo2.state.remote_generations.values().next(), Some(&3));

    // Simulate the card rolling back to the older generation 2 snapshot.
    restore_tree(&card_repo, &backup_gen2);
    let rolled_back = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(rolled_back.metadata.generation, 2);
    drop(rolled_back);

    let state_before = repo2.state.clone();
    let err = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("rollback"));
    assert_eq!(repo2.state, state_before);

    let card_before = snapshot_tree(&card_repo);
    let err = push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("rollback"));
    assert_eq!(snapshot_tree(&card_repo), card_before);

    // Accepting the rollback resets the baseline to generation 2.
    let pull = pull_repository_with_options(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
        SyncOptions {
            accept_rollback: true,
            force: false,
        },
    )
    .unwrap();
    assert_eq!(pull.generation, 2);
    assert_eq!(repo2.state.remote_generations.values().next(), Some(&2));

    // PC2 is ahead of the rolled-back card, so a normal push is allowed and
    // republishes generation 3.
    let push = push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push.generation, 3);
    assert_eq!(repo2.state.remote_generations.values().next(), Some(&3));
}

#[test]
fn branch_and_tag_deletions_propagate_and_can_be_recreated() {
    let card = TempDir::new("deletions");
    let pc1 = TempDir::new("deletions-pc1");
    let pc2 = TempDir::new("deletions-pc2");
    let secret = totp::generate_secret();
    let _card_repo = init_card(&card, &secret);

    let mut repo1 = clone_repository(
        &card.path,
        &pc1.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    write(&pc1.path, "base.txt", "base\n");
    repo1.add_paths(&["base.txt".to_string()]).unwrap();
    let base_commit = repo1.commit("base", "alice").unwrap();
    repo1.create_branch("feature", None).unwrap();
    repo1.switch_branch("feature").unwrap();
    write(&pc1.path, "feature.txt", "feature\n");
    repo1.add_paths(&["feature.txt".to_string()]).unwrap();
    let feature_commit = repo1.commit("feature work", "alice").unwrap();
    repo1.switch_branch("main").unwrap();
    assert_eq!(repo1.create_tag("v1", None).unwrap(), base_commit);

    let push2 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push2.generation, 2);
    assert_eq!(push2.branches_deleted, 0);
    assert_eq!(push2.tags_deleted, 0);

    let mut repo2 = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    assert_eq!(repo2.state.branches.get("feature"), Some(&feature_commit));
    assert_eq!(repo2.state.tags.get("v1"), Some(&base_commit));
    repo2.switch_branch("feature").unwrap();
    assert_eq!(read(&pc2.path, "feature.txt"), "feature\n");

    // PC1 deletes both refs; the deletions are queued locally.
    repo1.delete_branch("feature").unwrap();
    repo1.delete_tag("v1").unwrap();
    assert_eq!(
        repo1.state.deleted_branches.get("feature").unwrap().commit,
        feature_commit
    );
    assert_eq!(
        repo1.state.deleted_tags.get("v1").unwrap().commit,
        base_commit
    );

    let push3 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push3.generation, 3);
    assert_eq!(push3.branches_deleted, 1);
    assert_eq!(push3.tags_deleted, 1);
    assert!(repo1.state.deleted_branches.is_empty());
    assert!(repo1.state.deleted_tags.is_empty());

    let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert!(!view.metadata.branches.contains_key("feature"));
    assert!(!view.metadata.tags.contains_key("v1"));
    assert_eq!(
        view.metadata
            .deleted_branches
            .get("feature")
            .unwrap()
            .commit,
        feature_commit
    );
    assert_eq!(
        view.metadata.deleted_tags.get("v1").unwrap().commit,
        base_commit
    );
    drop(view);

    // PC2 cannot pull while checked out on a branch deleted on the card.
    let state_before = repo2.state.clone();
    let err = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("current branch 'feature' was deleted"));
    assert_eq!(repo2.state, state_before);

    repo2.switch_branch("main").unwrap();
    let pull = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pull.generation, 3);
    assert_eq!(pull.branches_deleted, 1);
    assert_eq!(pull.tags_deleted, 1);
    assert!(!repo2.state.branches.contains_key("feature"));
    assert!(!repo2.state.tags.contains_key("v1"));
    assert!(repo2.state.deleted_branches.is_empty());
    assert!(repo2.state.deleted_tags.is_empty());

    // PC2 recreates both refs and pushes; the card tombstones are cleared.
    repo2.create_branch("feature", None).unwrap();
    repo2.create_tag("v1", None).unwrap();
    let push4 = push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push4.generation, 4);
    assert_eq!(push4.branches_updated, 1);
    assert_eq!(push4.branches_deleted, 0);
    assert_eq!(push4.tags_deleted, 0);

    let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(view.metadata.branches.get("feature"), Some(&base_commit));
    assert_eq!(view.metadata.tags.get("v1"), Some(&base_commit));
    assert!(view.metadata.deleted_branches.is_empty());
    assert!(view.metadata.deleted_tags.is_empty());
    drop(view);

    let pull1 = pull_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pull1.generation, 4);
    assert_eq!(repo1.state.branches.get("feature"), Some(&base_commit));
    assert_eq!(repo1.state.tags.get("v1"), Some(&base_commit));
}

#[test]
fn delete_conflicts_are_rejected_and_resolved_by_pull() {
    let card = TempDir::new("delete-conflict");
    let pc1 = TempDir::new("delete-conflict-pc1");
    let pc2 = TempDir::new("delete-conflict-pc2");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);

    let mut repo1 = clone_repository(
        &card.path,
        &pc1.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    write(&pc1.path, "base.txt", "base\n");
    repo1.add_paths(&["base.txt".to_string()]).unwrap();
    let base_commit = repo1.commit("base", "alice").unwrap();
    repo1.create_branch("feature", None).unwrap();
    repo1.switch_branch("feature").unwrap();
    write(&pc1.path, "feature.txt", "feature\n");
    repo1.add_paths(&["feature.txt".to_string()]).unwrap();
    let feature_commit = repo1.commit("feature work", "alice").unwrap();
    repo1.switch_branch("main").unwrap();
    assert_eq!(repo1.create_tag("v1", None).unwrap(), base_commit);

    let push2 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push2.generation, 2);

    let mut repo2 = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    // PC2 deletes both refs locally, based on the generation 2 targets.
    repo2.delete_branch("feature").unwrap();
    repo2.delete_tag("v1").unwrap();
    assert_eq!(
        repo2.state.deleted_tags.get("v1").unwrap().commit,
        base_commit
    );

    // PC1 deletes tag v1, then recreates it at a different commit.
    repo1.delete_tag("v1").unwrap();
    let push3 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push3.generation, 3);
    assert_eq!(push3.tags_deleted, 1);

    repo1.create_tag("v1", Some(&feature_commit)).unwrap();
    let push4 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push4.generation, 4);
    assert_eq!(push4.tags_deleted, 0);

    let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(view.metadata.tags.get("v1"), Some(&feature_commit));
    assert!(!view.metadata.deleted_tags.contains_key("v1"));
    drop(view);

    // PC2's stale deletion conflicts with the recreated tag.
    let card_before = snapshot_tree(&card_repo);
    let err = push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("tag 'v1' was deleted locally"));
    assert_eq!(snapshot_tree(&card_repo), card_before);
    assert!(repo2.state.deleted_tags.contains_key("v1"));
    assert!(repo2.state.deleted_branches.contains_key("feature"));

    // Pull resolves both conflicts by restoring the card refs and clearing
    // the local pending deletions.
    let pull = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pull.generation, 4);
    assert_eq!(pull.branches_updated, 1);
    assert_eq!(repo2.state.branches.get("feature"), Some(&feature_commit));
    assert_eq!(repo2.state.tags.get("v1"), Some(&feature_commit));
    assert!(repo2.state.deleted_branches.is_empty());
    assert!(repo2.state.deleted_tags.is_empty());

    // Branch variant: PC2 deletes feature, PC1 advances it, push is rejected.
    repo2.delete_branch("feature").unwrap();
    repo1.switch_branch("feature").unwrap();
    write(&pc1.path, "feature.txt", "feature two\n");
    repo1.add_paths(&["feature.txt".to_string()]).unwrap();
    let feature2 = repo1.commit("feature two", "alice").unwrap();
    repo1.switch_branch("main").unwrap();
    let push5 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push5.generation, 5);

    let card_before = snapshot_tree(&card_repo);
    let err = push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("branch 'feature' was deleted locally"));
    assert_eq!(snapshot_tree(&card_repo), card_before);
    assert!(repo2.state.deleted_branches.contains_key("feature"));

    let pull = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pull.generation, 5);
    assert_eq!(repo2.state.branches.get("feature"), Some(&feature2));
    assert!(repo2.state.deleted_branches.is_empty());
}

#[test]
fn push_stages_segments_and_cleans_up_on_failure() {
    let card = TempDir::new("staging");
    let pc = TempDir::new("staging-pc");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);
    let mut repo = clone_repository(&card.path, &pc.path, PASSPHRASE, &code(&secret), now_unix())
        .unwrap()
        .repository;

    // A stale partial from an interrupted earlier push must be cleaned up and
    // its segment id must not be reused for the new segment.
    let segments_dir = card_repo.join("CONTENT_SEGMENTS");
    fs::create_dir_all(&segments_dir).unwrap();
    fs::write(segments_dir.join("00000000.FRAGE.part"), b"stale partial").unwrap();

    write(&pc.path, "a.txt", "a\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    repo.commit("first", "alice").unwrap();
    let push1 = push_repository(
        &mut repo,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push1.generation, 2);
    assert_eq!(push1.segments_written, 1);
    assert!(segments_dir.join("00000001.FRAGE").is_file());
    assert!(!segments_dir.join("00000000.FRAGE").exists());
    let leftover_parts: Vec<String> = fs::read_dir(&segments_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .filter(|name| name.ends_with(".part"))
        .collect();
    assert!(
        leftover_parts.is_empty(),
        "unexpected partials: {leftover_parts:?}"
    );

    // Second commit adds two new blobs. Corrupt the higher-id blob so the
    // lower-id blob is streamed into a `.part` segment before the push fails.
    write(&pc.path, "b.txt", "b\n");
    write(&pc.path, "c.txt", "c\n");
    repo.add_paths(&["b.txt".to_string(), "c.txt".to_string()])
        .unwrap();
    repo.commit("second", "alice").unwrap();

    let card_objects: BTreeSet<String> = {
        let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        view.metadata.objects.keys().cloned().collect()
    };
    let mut new_blob_ids: Vec<String> = repo
        .list_object_ids()
        .unwrap()
        .into_iter()
        .filter(|id| !card_objects.contains(id))
        .filter(|id| matches!(repo.read_object(id).unwrap().0, ObjectKind::Blob))
        .collect();
    new_blob_ids.sort();
    assert_eq!(new_blob_ids.len(), 2);
    let smaller = new_blob_ids[0].clone();
    let corrupted = new_blob_ids[1].clone();
    assert!(smaller < corrupted);

    let corrupt_path = pc
        .path
        .join(".frage")
        .join("OBJECTS")
        .join(&corrupted[..2])
        .join(format!("{corrupted}.FRAGE"));
    assert!(corrupt_path.is_file());
    fs::write(&corrupt_path, b"garbage").unwrap();

    let card_before = snapshot_tree(&card_repo);
    let err = push_repository(
        &mut repo,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("decoding object") && message.contains(&corrupted[..8]),
        "push should fail on the corrupted object: {message}"
    );
    assert_eq!(snapshot_tree(&card_repo), card_before);
    let leftover_parts: Vec<String> = fs::read_dir(&segments_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .filter(|name| name.ends_with(".part"))
        .collect();
    assert!(
        leftover_parts.is_empty(),
        "failed push left partials: {leftover_parts:?}"
    );
}

#[test]
fn compaction_rewrites_live_objects_and_removes_old_data() {
    let card = TempDir::new("compact");
    let pc1 = TempDir::new("compact-pc1");
    let pc2 = TempDir::new("compact-pc2");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);

    let mut repo1 = clone_repository(
        &card.path,
        &pc1.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;

    write(&pc1.path, "base.txt", "base\n");
    repo1.add_paths(&["base.txt".to_string()]).unwrap();
    let base_commit = repo1.commit("base", "alice").unwrap();
    assert_eq!(repo1.create_tag("v1", None).unwrap(), base_commit);

    repo1.create_branch("feature", None).unwrap();
    repo1.switch_branch("feature").unwrap();
    write(&pc1.path, "feature.txt", "feature\n");
    repo1.add_paths(&["feature.txt".to_string()]).unwrap();
    let feature_commit = repo1.commit("feature work", "alice").unwrap();
    repo1.switch_branch("main").unwrap();

    // Merge feature into a release branch that will later be deleted, but
    // whose merge commit is kept alive by the merged PR record.
    repo1.create_branch("release", Some(&base_commit)).unwrap();
    let pr = repo1
        .pull_request_create("feature", "release", "Feature into release", "", "alice")
        .unwrap();
    let merged_pr = repo1.pull_request_merge(pr.id, "alice").unwrap();
    let merge_commit = merged_pr.merge_commit.clone().unwrap();
    assert_eq!(repo1.state.branches.get("release"), Some(&merge_commit));
    assert_eq!(repo1.state.head, "main");

    // Scratch history becomes unreachable after its branch is deleted.
    repo1.create_branch("scratch", None).unwrap();
    repo1.switch_branch("scratch").unwrap();
    write(&pc1.path, "scratch.txt", "scratch only\n");
    repo1.add_paths(&["scratch.txt".to_string()]).unwrap();
    let scratch_blob = repo1.state.index.get("scratch.txt").unwrap().blob.clone();
    let scratch_commit = repo1.commit("scratch work", "alice").unwrap();
    repo1.switch_branch("main").unwrap();

    // Push all branches first, then delete them so the card records tombstones
    // and still holds the now-unreachable scratch objects.
    let push1 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push1.generation, 2);
    assert_eq!(push1.branches_updated, 4);

    repo1.delete_branch("feature").unwrap();
    repo1.delete_branch("release").unwrap();
    repo1.delete_branch("scratch").unwrap();
    let push2 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push2.generation, 3);
    assert_eq!(push2.branches_deleted, 3);
    assert_eq!(push2.objects_pushed, 0);

    let before_meta = {
        let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        assert_eq!(view.metadata.generation, 3);
        assert_eq!(view.metadata.branches.len(), 1);
        assert_eq!(view.metadata.branches.get("main"), Some(&base_commit));
        assert!(view.metadata.deleted_branches.contains_key("feature"));
        assert!(view.metadata.deleted_branches.contains_key("release"));
        assert!(view.metadata.deleted_branches.contains_key("scratch"));
        assert!(view.metadata.objects.contains_key(&scratch_commit));
        assert!(view.metadata.objects.contains_key(&scratch_blob));
        view.metadata.clone()
    };

    // Add a stale partial to make sure compact cleans it and avoids its id.
    let segments_dir = card_repo.join("CONTENT_SEGMENTS");
    fs::write(segments_dir.join("00000009.FRAGE.part"), b"stale partial").unwrap();

    let report = compact_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(report.generation, 4);
    assert_eq!(report.objects_before, before_meta.objects.len());
    assert_eq!(
        report.objects_kept,
        report.objects_before - report.objects_removed
    );
    assert!(report.objects_removed >= 3);
    assert_eq!(report.segments_before, 1);
    assert_eq!(report.segments_written, 1);
    assert_eq!(report.segments_removed, 1);
    assert_eq!(report.stale_partials_removed, 1);
    assert!(report.metadata_files_removed >= 6);

    {
        let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        assert_eq!(view.metadata.generation, 4);
        assert_eq!(view.metadata.branches, before_meta.branches);
        assert_eq!(view.metadata.tags, before_meta.tags);
        assert_eq!(view.metadata.deleted_branches, before_meta.deleted_branches);
        assert_eq!(view.metadata.deleted_tags, before_meta.deleted_tags);
        assert_eq!(view.metadata.pull_requests, before_meta.pull_requests);
        assert_eq!(view.metadata.objects.len(), report.objects_kept);
        assert!(!view.metadata.objects.contains_key(&scratch_commit));
        assert!(!view.metadata.objects.contains_key(&scratch_blob));
        assert!(view.metadata.objects.contains_key(&base_commit));
        assert!(view.metadata.objects.contains_key(&feature_commit));
        assert!(view.metadata.objects.contains_key(&merge_commit));
    }

    let check = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check.generation, 4);
    assert_eq!(check.objects_checked, report.objects_kept);

    let metadata_names = |dir: &str| -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(card_repo.join(dir))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    };
    assert_eq!(metadata_names("METADATA_LOG"), vec!["00000004.FRAGE"]);
    assert_eq!(metadata_names("METADATA_MIRROR"), vec!["00000004.FRAGE"]);
    let mut segment_names: Vec<String> = fs::read_dir(&segments_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    segment_names.sort();
    assert_eq!(segment_names.len(), 1);
    assert_eq!(segment_names, vec!["00000010.FRAGE".to_string()]);

    // A fresh clone gets exactly the kept objects and can verify itself.
    let repo2 = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    assert_eq!(repo2.state.branches.len(), 1);
    assert_eq!(repo2.state.branches.get("main"), Some(&base_commit));
    assert_eq!(repo2.state.tags.get("v1"), Some(&base_commit));
    assert_eq!(
        repo2.state.pull_requests[0].merge_commit.as_deref(),
        Some(merge_commit.as_str())
    );
    assert_eq!(read(&pc2.path, "base.txt"), "base\n");
    assert!(!pc2.path.join("scratch.txt").exists());
    assert_eq!(
        repo2.check_local().unwrap().objects_checked,
        report.objects_kept
    );

    // PC1 pulls the compaction generation, then pushes new work. Its stale
    // local scratch objects must not be uploaded again.
    let pull1 = pull_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pull1.generation, 4);
    assert_eq!(pull1.objects_fetched, 0);

    write(&pc1.path, "base.txt", "base changed\n");
    repo1.add_paths(&["base.txt".to_string()]).unwrap();
    let new_commit = repo1.commit("after compact", "alice").unwrap();
    let push3 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push3.generation, 5);
    let push_meta = {
        let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        assert_eq!(view.metadata.generation, 5);
        assert!(view.metadata.objects.contains_key(&new_commit));
        assert!(!view.metadata.objects.contains_key(&scratch_commit));
        assert!(!view.metadata.objects.contains_key(&scratch_blob));
        view.metadata.objects.len()
    };
    assert_eq!(
        check_card(&card.path, PASSPHRASE, &code(&secret), now_unix())
            .unwrap()
            .objects_checked,
        push_meta
    );

    // A second compaction has no unreachable objects left and removes the
    // previous metadata generations and segments.
    let report2 = compact_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(report2.generation, 6);
    assert_eq!(report2.objects_removed, 0);
    assert_eq!(report2.objects_kept, report2.objects_before);
    assert_eq!(report2.segments_before, 2);
    assert_eq!(report2.segments_removed, 2);
    let final_check = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(final_check.generation, 6);
    assert_eq!(final_check.objects_checked, report2.objects_kept);
    assert_eq!(metadata_names("METADATA_LOG"), vec!["00000006.FRAGE"]);
    assert_eq!(metadata_names("METADATA_MIRROR"), vec!["00000006.FRAGE"]);
}

#[test]
fn compaction_refuses_damaged_card_without_modifying_it() {
    let card = TempDir::new("compact-damaged");
    let pc = TempDir::new("compact-damaged-pc");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);
    let mut repo = clone_repository(&card.path, &pc.path, PASSPHRASE, &code(&secret), now_unix())
        .unwrap()
        .repository;

    write(&pc.path, "hello.txt", "hello\n");
    repo.add_paths(&["hello.txt".to_string()]).unwrap();
    repo.commit("hello", "alice").unwrap();
    let push = push_repository(
        &mut repo,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push.generation, 2);

    // Corrupt a segment and leave a stale partial. Strict verification must
    // fail before compact touches either file.
    let segments_dir = card_repo.join("CONTENT_SEGMENTS");
    let segment = fs::read_dir(&segments_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "FRAGE"))
        .unwrap();
    let mut bytes = fs::read(&segment).unwrap();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'}' { b']' } else { b'}' };
    fs::write(&segment, &bytes).unwrap();
    fs::write(segments_dir.join("00000009.FRAGE.part"), b"stale").unwrap();

    let before = snapshot_tree(&card_repo);
    let err = compact_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap_err();
    assert!(
        format!("{err:#}").contains("card failed strict verification before compaction"),
        "unexpected error: {err:#}"
    );
    assert_eq!(snapshot_tree(&card_repo), before);
}

#[test]
fn force_push_and_pull_reconcile_divergent_branches() {
    let card = TempDir::new("force-divergent");
    let pc1 = TempDir::new("force-divergent-pc1");
    let pc2 = TempDir::new("force-divergent-pc2");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);
    let mut repo1 = clone_repository(
        &card.path,
        &pc1.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;
    let mut repo2 = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap()
    .repository;

    write(&pc1.path, "f1.txt", "f1\n");
    repo1.add_paths(&[".".to_string()]).unwrap();
    let base_commit = repo1.commit("base", "alice").unwrap();
    assert!(!base_commit.is_empty());
    repo1.create_branch("feature", None).unwrap();
    let pushed = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(pushed.generation, 2);
    pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();

    // Diverge main on both PCs.
    write(&pc1.path, "local.txt", "local\n");
    repo1.add_paths(&["local.txt".to_string()]).unwrap();
    let local_commit = repo1.commit("local only", "alice").unwrap();
    write(&pc2.path, "remote.txt", "remote\n");
    repo2.add_paths(&["remote.txt".to_string()]).unwrap();
    let remote_commit = repo2.commit("remote win", "bob").unwrap();
    assert!(!remote_commit.is_empty());
    push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();

    let force = SyncOptions {
        accept_rollback: false,
        force: true,
    };
    let card_before = snapshot_tree(&card_repo);
    let err = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("cannot be pushed"));
    assert_eq!(snapshot_tree(&card_repo), card_before);

    let force_push = push_repository_with_options(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
        force,
    )
    .unwrap();
    assert_eq!(force_push.generation, 4);
    let card_view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(card_view.metadata.branches.get("main"), Some(&local_commit));
    drop(card_view);

    // PC2 is still on its own remote_commit, which diverged from the forced
    // card history; a plain pull must fail and leave PC2 unchanged.
    let err = pull_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("diverged"));
    assert_eq!(repo2.state.branches.get("main"), Some(&remote_commit));

    let force_pull = pull_repository_with_options(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
        force,
    )
    .unwrap();
    assert_eq!(force_pull.branches_updated, 1);
    assert_eq!(repo2.state.branches.get("main"), Some(&local_commit));
    assert_eq!(read(&pc2.path, "local.txt"), "local\n");
    assert!(!pc2.path.join("remote.txt").exists());
    assert!(repo2.check_local().is_ok());

    // A conflicting pending branch deletion is also reconciled with --force.
    repo1.delete_branch("feature").unwrap();
    repo2.switch_branch("feature").unwrap();
    write(&pc2.path, "feature.txt", "feature\n");
    repo2.add_paths(&["feature.txt".to_string()]).unwrap();
    let newer_feature = repo2.commit("feature win", "bob").unwrap();
    repo2.switch_branch("main").unwrap();
    push_repository(
        &mut repo2,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();

    let card_before = snapshot_tree(&card_repo);
    let err = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("deleted locally"));
    assert_eq!(snapshot_tree(&card_repo), card_before);

    let force_push = push_repository_with_options(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
        force,
    )
    .unwrap();
    assert_eq!(force_push.branches_deleted, 1);
    let card_view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert!(!card_view.metadata.branches.contains_key("feature"));
    assert_eq!(
        card_view
            .metadata
            .deleted_branches
            .get("feature")
            .map(|tombstone| tombstone.commit.as_str()),
        Some(newer_feature.as_str())
    );
    drop(card_view);
    assert_eq!(repo1.state.branches.get("main"), Some(&local_commit));
    assert_eq!(repo1.state.branches.get("feature"), None);
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_ok());
}

#[test]
fn local_compaction_removes_unreachable_objects_and_keeps_staged_blobs() {
    let root = TempDir::new("local-compact");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write(&root.path, "a.txt", "a\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    let first = repo.commit("first", "alice").unwrap();
    repo.create_branch("temp", None).unwrap();
    repo.switch_branch("temp").unwrap();
    write(&root.path, "temp.txt", "temp\n");
    repo.add_paths(&["temp.txt".to_string()]).unwrap();
    let temp_commit = repo.commit("temp", "alice").unwrap();
    repo.switch_branch("main").unwrap();
    repo.delete_branch("temp").unwrap();

    // A staged-but-uncommitted blob is referenced only by the index and must
    // survive compaction.
    write(&root.path, "staged.txt", "staged\n");
    repo.add_paths(&["staged.txt".to_string()]).unwrap();
    let staged_blob = repo
        .status()
        .unwrap()
        .staged
        .iter()
        .find(|change| change.path == "staged.txt")
        .map(|_| repo.state.index.get("staged.txt").unwrap().blob.clone())
        .unwrap();

    let before = repo.list_object_ids().unwrap();
    assert!(before.contains(&temp_commit));
    assert!(repo.has_object(&staged_blob));
    let report = repo.compact_local().unwrap();
    assert_eq!(report.objects_before, before.len());
    assert_eq!(
        report.objects_kept + report.objects_removed,
        report.objects_before
    );
    assert!(report.objects_removed >= 1);
    assert!(!repo.has_object(&temp_commit));
    assert!(repo.has_object(&first));
    assert!(repo.has_object(&staged_blob));
    assert!(repo
        .status()
        .unwrap()
        .staged
        .iter()
        .any(|change| change.path == "staged.txt"));
    assert!(repo.check_local().is_ok());

    // Reopening verifies persisted state and the retained objects.
    let reopened = open_local(&root, &secret);
    assert_eq!(reopened.state.branches.get("main"), Some(&first));
    assert_eq!(read(&root.path, "a.txt"), "a\n");
    assert_eq!(read(&root.path, "staged.txt"), "staged\n");
}

#[test]
fn compaction_can_keep_previous_generation_for_recovery() {
    let card = TempDir::new("compact-keep-previous");
    let pc = TempDir::new("compact-keep-previous-pc");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);
    let mut repo = clone_repository(&card.path, &pc.path, PASSPHRASE, &code(&secret), now_unix())
        .unwrap()
        .repository;

    write(&pc.path, "a.txt", "a\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    repo.commit("a", "alice").unwrap();
    push_repository(
        &mut repo,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();

    repo.create_branch("temp", None).unwrap();
    repo.switch_branch("temp").unwrap();
    write(&pc.path, "temp.txt", "temp\n");
    repo.add_paths(&["temp.txt".to_string()]).unwrap();
    let temp_commit = repo.commit("temp", "alice").unwrap();
    repo.switch_branch("main").unwrap();
    push_repository(
        &mut repo,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    repo.delete_branch("temp").unwrap();
    push_repository(
        &mut repo,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();

    let before = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(before.metadata.generation, 4);
    assert!(before.metadata.objects.contains_key(&temp_commit));
    drop(before);

    let report =
        compact_card_with_options(&card.path, PASSPHRASE, &code(&secret), now_unix(), true)
            .unwrap();
    assert_eq!(report.generation, 5);
    assert_eq!(report.previous_generation_kept, Some(4));
    assert!(report.objects_removed >= 1);
    assert!(card_repo
        .join("METADATA_LOG")
        .join("00000004.FRAGE")
        .is_file());
    assert!(card_repo
        .join("METADATA_MIRROR")
        .join("00000004.FRAGE")
        .is_file());
    assert!(card_repo
        .join("METADATA_LOG")
        .join("00000005.FRAGE")
        .is_file());

    // Simulate loss of the new metadata generation: recovery can still choose
    // generation 4 because its metadata and segments were kept.
    fs::remove_file(card_repo.join("METADATA_LOG").join("00000005.FRAGE")).unwrap();
    fs::remove_file(card_repo.join("METADATA_MIRROR").join("00000005.FRAGE")).unwrap();
    let recovered = recover_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(recovered.generation, 4);
    let card_view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(card_view.metadata.generation, 4);
    assert!(card_view.metadata.objects.contains_key(&temp_commit));
    drop(card_view);
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_ok());
}

#[test]
fn local_recovery_codes_reset_and_passphrase_change() {
    let root = TempDir::new("local-recovery");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);
    write(&root.path, "a.txt", "a\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    let head = repo.commit("a", "alice").unwrap();
    let now = now_unix();

    let codes = repo
        .generate_recovery_codes(2, now, KdfConfig::for_tests)
        .unwrap();
    assert_eq!(codes.len(), 2);
    assert!(codes[0].starts_with("FRAGE-REC-"));
    assert_ne!(codes[0], codes[1]);

    let reopened = Repository::open_with_recovery_code(&root.path, &codes[0], now).unwrap();
    assert_eq!(*reopened.data_key, *repo.data_key);
    assert_eq!(reopened.state.branches.get("main"), Some(&head));
    let decrypted = reopened.decrypt_totp_secret().unwrap();
    assert_eq!(*decrypted, secret[..]);
    assert!(
        Repository::open_with_recovery_code(&root.path, "FRAGE-REC-00000000-deadbeef", now)
            .is_err()
    );

    // Reset the primary passphrase without TOTP using a recovery code.
    repo.reset_passphrase_with_recovery_code(
        &codes[0],
        "reset local passphrase 123",
        now,
        KdfConfig::for_tests(),
    )
    .unwrap();
    assert!(Repository::open(&root.path, PASSPHRASE, &code(&secret), now).is_err());
    let reopened = Repository::open(
        &root.path,
        "reset local passphrase 123",
        &code(&secret),
        now,
    )
    .unwrap();
    assert_eq!(*reopened.data_key, *repo.data_key);
    // Recovery codes and TOTP secret survive the reset.
    assert_eq!(
        *Repository::open_with_recovery_code(&root.path, &codes[1], now)
            .unwrap()
            .data_key,
        *repo.data_key
    );
    assert_eq!(*reopened.decrypt_totp_secret().unwrap(), secret[..]);

    // Change passphrase with old passphrase + TOTP.
    let mut reopened = Repository::open(
        &root.path,
        "reset local passphrase 123",
        &code(&secret),
        now,
    )
    .unwrap();
    reopened
        .change_passphrase(
            "reset local passphrase 123",
            &code(&secret),
            "final local passphrase 456",
            now,
            KdfConfig::for_tests(),
        )
        .unwrap();
    assert!(Repository::open(
        &root.path,
        "reset local passphrase 123",
        &code(&secret),
        now
    )
    .is_err());
    assert!(Repository::open(
        &root.path,
        "final local passphrase 456",
        &code(&secret),
        now
    )
    .is_ok());
    assert!(reopened
        .change_passphrase(
            "wrong old passphrase",
            &code(&secret),
            "another passphrase 789",
            now,
            KdfConfig::for_tests(),
        )
        .is_err());

    // Rotating recovery codes invalidates all old codes.
    let rotated = reopened
        .generate_recovery_codes(1, now, KdfConfig::for_tests)
        .unwrap();
    assert!(Repository::open_with_recovery_code(&root.path, &codes[0], now).is_err());
    assert!(Repository::open_with_recovery_code(&root.path, &codes[1], now).is_err());
    assert_eq!(
        *Repository::open_with_recovery_code(&root.path, &rotated[0], now)
            .unwrap()
            .data_key,
        *repo.data_key
    );
}

#[test]
fn card_recovery_codes_reset_and_passphrase_change() {
    let card = TempDir::new("card-recovery");
    let pc = TempDir::new("card-recovery-pc");
    let recovered_pc = TempDir::new("card-recovery-clone");
    let secret = totp::generate_secret();
    let _card_repo = init_card(&card, &secret);
    let now = now_unix();
    let mut repo = clone_repository(&card.path, &pc.path, PASSPHRASE, &code(&secret), now)
        .unwrap()
        .repository;
    write(&pc.path, "a.txt", "a\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();
    repo.commit("a", "alice").unwrap();
    push_repository(&mut repo, &card.path, PASSPHRASE, &code(&secret), now).unwrap();

    let mut store = CardStore::open(&card.path).unwrap();
    let codes = store
        .generate_recovery_codes(PASSPHRASE, &code(&secret), 2, now, KdfConfig::for_tests)
        .unwrap();
    assert_eq!(codes.len(), 2);
    let unlocked = store.unlock_with_recovery_code(&codes[0], now).unwrap();
    let via_pass = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now).unwrap();
    assert_eq!(*unlocked.data_key, *via_pass.data_key);
    drop(via_pass);

    let report =
        clone_repository_with_recovery_code(&card.path, &recovered_pc.path, &codes[1], now)
            .unwrap();
    assert_eq!(read(&recovered_pc.path, "a.txt"), "a\n");
    assert_eq!(report.objects_fetched, 3);

    let mut store = CardStore::open(&card.path).unwrap();
    store
        .change_passphrase(
            PASSPHRASE,
            &code(&secret),
            "new card passphrase 123",
            now,
            KdfConfig::for_tests(),
        )
        .unwrap();
    assert!(CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now).is_err());
    let changed =
        CardRemote::open(&card.path, "new card passphrase 123", &code(&secret), now).unwrap();
    assert_eq!(*changed.data_key, *unlocked.data_key);
    drop(changed);
    // Recovery codes survive a passphrase change.
    let via_recovery = CardStore::open(&card.path)
        .unwrap()
        .unlock_with_recovery_code(&codes[0], now)
        .unwrap();
    assert_eq!(*via_recovery.data_key, *unlocked.data_key);
    drop(unlocked);

    let mut store = CardStore::open(&card.path).unwrap();
    store
        .reset_passphrase_with_recovery_code(
            &codes[0],
            "reset card passphrase 456",
            now,
            KdfConfig::for_tests(),
        )
        .unwrap();
    assert!(CardRemote::open(&card.path, "new card passphrase 123", &code(&secret), now).is_err());
    assert!(CardRemote::open(&card.path, "reset card passphrase 456", &code(&secret), now).is_ok());
    assert!(CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now).is_err());
    assert!(check_card(&card.path, "reset card passphrase 456", &code(&secret), now).is_ok());
    // Rotate recovery codes; old ones fail even though passphrase reset kept them.
    let mut store = CardStore::open(&card.path).unwrap();
    let new_codes = store
        .generate_recovery_codes(
            "reset card passphrase 456",
            &code(&secret),
            1,
            now,
            KdfConfig::for_tests,
        )
        .unwrap();
    let store = CardStore::open(&card.path).unwrap();
    assert!(store.unlock_with_recovery_code(&codes[0], now).is_err());
    assert!(store.unlock_with_recovery_code(&new_codes[0], now).is_ok());
}

#[test]
fn device_enrollment_invite_claim_expiry_and_revoke() {
    let card = TempDir::new("enroll");
    let pc1 = TempDir::new("enroll-pc1");
    let pc2 = TempDir::new("enroll-pc2");
    let pc3 = TempDir::new("enroll-pc3");
    let expired_pc = TempDir::new("enroll-expired-pc");
    let secret = totp::generate_secret();
    let _card_repo = init_card(&card, &secret);
    let now = now_unix();
    let mut repo1 = clone_repository(&card.path, &pc1.path, PASSPHRASE, &code(&secret), now)
        .unwrap()
        .repository;
    write(&pc1.path, "a.txt", "a\n");
    repo1.add_paths(&["a.txt".to_string()]).unwrap();
    repo1.commit("a", "alice").unwrap();
    push_repository(&mut repo1, &card.path, PASSPHRASE, &code(&secret), now).unwrap();

    let mut store = CardStore::open(&card.path).unwrap();
    let invite = store
        .create_enrollment_grant(PASSPHRASE, &code(&secret), "laptop-2", 60, now, || {
            KdfConfig::for_tests()
        })
        .unwrap();
    assert!(invite.starts_with("FRAGE-ENROLL-"));

    const DEVICE_PASS: &str = "device two passphrase";
    let report = clone_repository_with_enrollment(
        &card.path,
        &pc2.path,
        &invite,
        DEVICE_PASS,
        now + 1,
        KdfConfig::for_tests,
    )
    .unwrap();
    assert_eq!(report.slot.label, "laptop-2");
    assert_eq!(*report.totp_secret, secret[..]);
    assert_eq!(read(&pc2.path, "a.txt"), "a\n");

    // The device credential works for both card and local unlocks.
    let card_via_device = CardRemote::open(&card.path, DEVICE_PASS, &code(&secret), now + 2);
    assert!(card_via_device.is_ok());
    assert!(Repository::open(&pc2.path, DEVICE_PASS, &code(&secret), now + 2).is_ok());
    assert!(CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now + 2).is_ok());

    // The one-time invite is consumed.
    let err = clone_repository_with_enrollment(
        &card.path,
        &pc3.path,
        &invite,
        "device three passphrase",
        now + 2,
        KdfConfig::for_tests,
    )
    .err()
    .unwrap();
    assert!(
        format!("{err:#}").contains("already used")
            || format!("{err:#}").contains("not recognized")
    );
    assert!(!pc3.path.join(".frage").exists());

    // Expired invites are refused.
    let mut store = CardStore::open(&card.path).unwrap();
    let expired_invite = store
        .create_enrollment_grant(
            PASSPHRASE,
            &code(&secret),
            "stale-device",
            5,
            now + 3,
            KdfConfig::for_tests,
        )
        .unwrap();
    let err = clone_repository_with_enrollment(
        &card.path,
        &expired_pc.path,
        &expired_invite,
        "stale device passphrase",
        now + 10,
        KdfConfig::for_tests,
    )
    .err()
    .unwrap();
    assert!(format!("{err:#}").contains("expired"));
    assert!(!expired_pc.path.join(".frage").exists());

    // Revoking the device slot stops that device from unlocking, while the
    // primary passphrase still works.
    let mut store = CardStore::open(&card.path).unwrap();
    store
        .revoke_device(PASSPHRASE, &code(&secret), &report.slot.id, now + 5)
        .unwrap();
    assert!(CardRemote::open(&card.path, DEVICE_PASS, &code(&secret), now + 5).is_err());
    assert!(CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now + 5).is_ok());
    // A local clone carries its own envelope copy, so revoking the card slot
    // cannot erase or remotely lock data already copied to that PC.
    assert!(Repository::open(&pc2.path, DEVICE_PASS, &code(&secret), now + 5).is_ok());
    let err = store
        .revoke_device(PASSPHRASE, &code(&secret), &report.slot.id, now + 5)
        .unwrap_err();
    assert!(format!("{err:#}").contains("not found"));
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now + 5).is_ok());
}

#[test]
fn large_blobs_are_chunked_and_deduplicated_on_card() {
    let card = TempDir::new("chunk-dedup");
    let pc1 = TempDir::new("chunk-dedup-pc1");
    let pc2 = TempDir::new("chunk-dedup-pc2");
    let secret = totp::generate_secret();
    let _card_repo = init_card(&card, &secret);
    let now = now_unix();
    let mut repo1 = clone_repository(&card.path, &pc1.path, PASSPHRASE, &code(&secret), now)
        .unwrap()
        .repository;

    let big1 = large_blob(3, 777, 1);
    write_bytes(&pc1.path, "big.bin", &big1);
    repo1.add_paths(&["big.bin".to_string()]).unwrap();
    repo1.commit("first large blob", "alice").unwrap();
    let blob1 = repo1.state.index.get("big.bin").unwrap().blob.clone();
    let push1 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push1.generation, 2);
    assert_eq!(push1.chunks_pushed, 4);
    assert_eq!(push1.chunks_reused, 0);
    assert_eq!(push1.objects_pushed, 3);

    let (manifest1, check1) = {
        let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        assert!(view.metadata.manifests.contains_key(&blob1));
        assert!(!view.metadata.objects.contains_key(&blob1));
        assert_eq!(view.metadata.manifests.len(), 1);
        let manifest = view.metadata.manifests.get(&blob1).unwrap().clone();
        assert_eq!(manifest.length, big1.len() as u64);
        assert_eq!(manifest.chunks.len(), 4);
        assert_eq!(view.metadata.chunks.len(), 4);
        drop(view);
        let check = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        (manifest, check)
    };
    assert_eq!(check1.objects_checked, push1.objects_pushed);
    assert_eq!(check1.chunks_checked, 4);

    // Modify only the second 64 KiB chunk. The new blob shares three chunks
    // with the previous blob; only the modified chunk is uploaded.
    let mut big2 = big1.clone();
    for byte in &mut big2[CHUNK_SIZE..2 * CHUNK_SIZE] {
        *byte = byte.wrapping_add(97);
    }
    write_bytes(&pc1.path, "big.bin", &big2);
    repo1.add_paths(&["big.bin".to_string()]).unwrap();
    repo1.commit("modify one chunk", "bob").unwrap();
    let blob2 = repo1.state.index.get("big.bin").unwrap().blob.clone();
    assert_ne!(blob1, blob2);
    let push2 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push2.generation, 3);
    assert_eq!(push2.chunks_pushed, 1);
    assert_eq!(push2.chunks_reused, 3);
    assert_eq!(push2.objects_pushed, 3);

    let (manifest2, check2) = {
        let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        assert_eq!(view.metadata.manifests.len(), 2);
        assert_eq!(view.metadata.chunks.len(), 5);
        let manifest2 = view.metadata.manifests.get(&blob2).unwrap().clone();
        assert_eq!(manifest2.length, big2.len() as u64);
        drop(view);
        let check = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        (manifest2, check)
    };
    assert_eq!(manifest2.chunks[0], manifest1.chunks[0]);
    assert_ne!(manifest2.chunks[1], manifest1.chunks[1]);
    assert_eq!(manifest2.chunks[2], manifest1.chunks[2]);
    assert_eq!(manifest2.chunks[3], manifest1.chunks[3]);
    assert_eq!(check2.chunks_checked, 5);
    assert_eq!(check2.objects_checked, 6);

    // A fresh clone reassembles both chunked blobs and verifies its local store.
    let cloned = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(cloned.objects_fetched, check2.objects_checked);
    assert_eq!(read_bytes(&pc2.path, "big.bin"), big2);
    assert!(cloned.repository.has_object(&blob1));
    assert!(cloned.repository.has_object(&blob2));
    assert_eq!(cloned.repository.check_local().unwrap().objects_checked, 6);
}

#[test]
fn tampered_chunk_is_rejected_and_recover_falls_back_to_previous_generation() {
    let card = TempDir::new("chunk-tamper");
    let pc1 = TempDir::new("chunk-tamper-pc1");
    let pc2 = TempDir::new("chunk-tamper-pc2");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);
    let now = now_unix();
    let mut repo1 = clone_repository(&card.path, &pc1.path, PASSPHRASE, &code(&secret), now)
        .unwrap()
        .repository;

    let big1 = large_blob(2, 123, 2);
    write_bytes(&pc1.path, "big.bin", &big1);
    repo1.add_paths(&["big.bin".to_string()]).unwrap();
    repo1.commit("first blob", "alice").unwrap();
    let push1 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push1.generation, 2);
    assert_eq!(push1.chunks_pushed, 3);
    let previous_chunks = {
        let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        view.metadata.chunks.clone()
    };
    assert_eq!(previous_chunks.len(), 3);

    // A completely different large blob adds three chunks only referenced by
    // the newest generation.
    let big2 = large_blob(2, 123, 9);
    write_bytes(&pc1.path, "big.bin", &big2);
    repo1.add_paths(&["big.bin".to_string()]).unwrap();
    repo1.commit("second blob", "bob").unwrap();
    let blob2 = repo1.state.index.get("big.bin").unwrap().blob.clone();
    let push2 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push2.generation, 3);
    assert_eq!(push2.chunks_pushed, 3);
    assert_eq!(push2.chunks_reused, 0);

    // Corrupt one chunk record referenced only by generation 3.
    let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(view.metadata.chunks.len(), 6);
    let unique_loc = view
        .metadata
        .chunks
        .iter()
        .find(|(id, _)| !previous_chunks.contains_key(*id))
        .map(|(_, loc)| loc.clone())
        .unwrap();
    let segment_path = card_repo
        .join("CONTENT_SEGMENTS")
        .join(format!("{:08}.FRAGE", unique_loc.segment));
    let mut segment = fs::read(&segment_path).unwrap();
    let last = unique_loc.offset as usize + 4 + unique_loc.length as usize - 1;
    segment[last] = if segment[last] == b'}' { b']' } else { b'}' };
    fs::write(&segment_path, &segment).unwrap();
    drop(view);

    // The newest generation can no longer be read or verified, but its
    // metadata and superblocks still point at it.
    let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(view.metadata.generation, 3);
    assert!(view.read_object(&blob2).is_err());
    drop(view);
    assert!(check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).is_err());

    // Recover rejects generation 3 and falls back to generation 2 whose
    // chunks were not touched.
    let recovered = recover_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(recovered.generation, 2);
    let check = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check.generation, 2);
    assert_eq!(check.chunks_checked, previous_chunks.len());
    let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(view.metadata.generation, 2);
    assert_eq!(view.metadata.chunks.len(), previous_chunks.len());
    assert_eq!(view.metadata.manifests.len(), 1);
    drop(view);

    let cloned = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(read_bytes(&pc2.path, "big.bin"), big1);
    assert!(!cloned.repository.has_object(&blob2));
}

#[test]
fn compaction_prunes_unreachable_manifests_and_keeps_shared_chunks() {
    let card = TempDir::new("chunk-compact");
    let pc1 = TempDir::new("chunk-compact-pc1");
    let pc2 = TempDir::new("chunk-compact-pc2");
    let secret = totp::generate_secret();
    let _card_repo = init_card(&card, &secret);
    let now = now_unix();
    let mut repo1 = clone_repository(&card.path, &pc1.path, PASSPHRASE, &code(&secret), now)
        .unwrap()
        .repository;

    let big1 = large_blob(3, 777, 3);
    write_bytes(&pc1.path, "big.bin", &big1);
    repo1.add_paths(&["big.bin".to_string()]).unwrap();
    repo1.commit("main big", "alice").unwrap();
    let blob1 = repo1.state.index.get("big.bin").unwrap().blob.clone();
    let push1 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push1.generation, 2);
    assert_eq!(push1.chunks_pushed, 4);

    repo1.create_branch("scratch", None).unwrap();
    repo1.switch_branch("scratch").unwrap();
    let mut big2 = big1.clone();
    for byte in &mut big2[CHUNK_SIZE..2 * CHUNK_SIZE] {
        *byte = byte.wrapping_add(11);
    }
    write_bytes(&pc1.path, "big.bin", &big2);
    repo1.add_paths(&["big.bin".to_string()]).unwrap();
    let scratch_commit = repo1.commit("scratch big", "bob").unwrap();
    let blob2 = repo1.state.index.get("big.bin").unwrap().blob.clone();
    repo1.switch_branch("main").unwrap();
    let push2 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push2.generation, 3);
    assert_eq!(push2.chunks_pushed, 1);
    assert_eq!(push2.chunks_reused, 3);
    assert!(push2.branches_updated >= 1);

    repo1.delete_branch("scratch").unwrap();
    let push3 = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push3.generation, 4);
    assert_eq!(push3.branches_deleted, 1);
    assert_eq!(push3.objects_pushed, 0);
    assert_eq!(push3.chunks_pushed, 0);

    let before = {
        let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
        assert_eq!(view.metadata.manifests.len(), 2);
        assert_eq!(view.metadata.chunks.len(), 5);
        assert!(view.metadata.manifests.contains_key(&blob1));
        assert!(view.metadata.manifests.contains_key(&blob2));
        assert!(view.metadata.objects.contains_key(&scratch_commit));
        view.metadata.objects.len() + view.metadata.manifests.len()
    };

    let report = compact_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(report.generation, 5);
    assert_eq!(report.objects_before, before);
    assert_eq!(
        report.objects_kept + report.objects_removed,
        report.objects_before
    );
    assert!(report.objects_removed >= 3);
    assert_eq!(report.chunks_before, 5);
    assert_eq!(report.chunks_kept, 4);
    assert_eq!(report.chunks_removed, 1);
    assert!(report.segments_removed >= 1);

    let view = CardRemote::open(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(view.metadata.manifests.len(), 1);
    assert!(view.metadata.manifests.contains_key(&blob1));
    assert!(!view.metadata.manifests.contains_key(&blob2));
    assert_eq!(view.metadata.chunks.len(), 4);
    assert!(!view.metadata.objects.contains_key(&scratch_commit));
    drop(view);

    let check = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check.generation, 5);
    assert_eq!(check.chunks_checked, 4);
    assert_eq!(check.objects_checked, report.objects_kept);

    let cloned = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(read_bytes(&pc2.path, "big.bin"), big1);
    assert_eq!(
        cloned.repository.check_local().unwrap().objects_checked,
        report.objects_kept
    );
}

#[test]
fn compact_keep_previous_retains_chunk_segments_for_recovery() {
    let card = TempDir::new("chunk-keep-previous");
    let pc1 = TempDir::new("chunk-keep-previous-pc1");
    let pc2 = TempDir::new("chunk-keep-previous-pc2");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);
    let now = now_unix();
    let mut repo1 = clone_repository(&card.path, &pc1.path, PASSPHRASE, &code(&secret), now)
        .unwrap()
        .repository;
    let big = large_blob(2, 321, 5);
    write_bytes(&pc1.path, "big.bin", &big);
    repo1.add_paths(&["big.bin".to_string()]).unwrap();
    repo1.commit("big", "alice").unwrap();
    let push = push_repository(
        &mut repo1,
        &card.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(push.generation, 2);
    assert_eq!(push.chunks_pushed, 3);

    let report =
        compact_card_with_options(&card.path, PASSPHRASE, &code(&secret), now_unix(), true)
            .unwrap();
    assert_eq!(report.generation, 3);
    assert_eq!(report.previous_generation_kept, Some(2));
    assert_eq!(report.chunks_kept, 3);
    assert_eq!(report.segments_removed, 0);
    assert!(card_repo
        .join("METADATA_LOG")
        .join("00000002.FRAGE")
        .is_file());
    assert!(card_repo
        .join("METADATA_LOG")
        .join("00000003.FRAGE")
        .is_file());

    // Lose the new generation's metadata; recovery falls back to generation 2
    // and its chunk records in the retained previous segment.
    fs::remove_file(card_repo.join("METADATA_LOG").join("00000003.FRAGE")).unwrap();
    fs::remove_file(card_repo.join("METADATA_MIRROR").join("00000003.FRAGE")).unwrap();
    let recovered = recover_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(recovered.generation, 2);
    let check = check_card(&card.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check.generation, 2);
    assert_eq!(check.chunks_checked, 3);

    let cloned = clone_repository(
        &card.path,
        &pc2.path,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap();
    assert_eq!(read_bytes(&pc2.path, "big.bin"), big);
    let blob = cloned
        .repository
        .state
        .index
        .get("big.bin")
        .unwrap()
        .blob
        .clone();
    assert!(cloned.repository.has_object(&blob));
    assert_eq!(cloned.objects_fetched, check.objects_checked);
}

#[test]
fn raw_image_card_full_sync_compact_and_recover() {
    let dir = TempDir::new("raw-card");
    let pc1 = TempDir::new("raw-pc1");
    let pc2 = TempDir::new("raw-pc2");
    let secret = totp::generate_secret();
    let image = dir.path.join("card.FRAGE.img");

    let store =
        CardStore::initialize_raw(&image, PASSPHRASE, &secret[..], KdfConfig::for_tests()).unwrap();
    assert!(store.is_raw());
    assert_eq!(store.raw_image_path(), Some(image.as_path()));
    assert!(image.is_file());
    assert!(!dir.path.join("FRAGE").exists());
    drop(store);

    // The raw image path is the card identity used by clones.
    let now = now_unix();
    let mut repo1 = clone_repository(&image, &pc1.path, PASSPHRASE, &code(&secret), now)
        .unwrap()
        .repository;
    let saved_remote = repo1.state.remotes.get("sd").unwrap().clone();
    assert_eq!(
        PathBuf::from(&saved_remote),
        fs::canonicalize(&image).unwrap()
    );

    let big = large_blob(2, 555, 41);
    write_bytes(&pc1.path, "big.bin", &big);
    write(&pc1.path, "notes.txt", "raw card\n");
    repo1
        .add_paths(&["big.bin".to_string(), "notes.txt".to_string()])
        .unwrap();
    repo1.commit("raw card initial", "alice").unwrap();
    let push1 =
        push_repository(&mut repo1, &image, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(push1.generation, 2);
    assert_eq!(push1.chunks_pushed, 3);

    let check = check_card(&image, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check.generation, 2);
    assert_eq!(check.objects_checked, push1.objects_pushed);
    assert_eq!(check.chunks_checked, 3);

    let mut repo2 = clone_repository(&image, &pc2.path, PASSPHRASE, &code(&secret), now_unix())
        .unwrap()
        .repository;
    assert_eq!(read_bytes(&pc2.path, "big.bin"), big);
    assert_eq!(read(&pc2.path, "notes.txt"), "raw card\n");

    write(&pc2.path, "notes.txt", "from pc2\n");
    repo2.add_paths(&["notes.txt".to_string()]).unwrap();
    repo2.commit("raw pc2 edit", "bob").unwrap();
    let push2 =
        push_repository(&mut repo2, &image, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(push2.generation, 3);
    assert_eq!(push2.chunks_pushed, 0);

    let pull = pull_repository(&mut repo1, &image, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(pull.generation, 3);
    assert_eq!(read(&pc1.path, "notes.txt"), "from pc2\n");

    // Compaction and recovery mutations are persisted back into the image.
    let compact =
        compact_card_with_options(&image, PASSPHRASE, &code(&secret), now_unix(), true).unwrap();
    assert_eq!(compact.generation, 4);
    assert_eq!(compact.chunks_kept, 3);
    let check = check_card(&image, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check.generation, 4);
    assert_eq!(check.chunks_checked, 3);
    let recovered = recover_card(&image, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(recovered.generation, 4);
    let check = check_card(&image, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(check.generation, 4);

    // A separate cloned PC still sees the latest raw image state.
    let pc3 = TempDir::new("raw-pc3");
    clone_repository(&image, &pc3.path, PASSPHRASE, &code(&secret), now_unix()).unwrap();
    assert_eq!(read(&pc3.path, "notes.txt"), "from pc2\n");
    assert_eq!(read_bytes(&pc3.path, "big.bin"), big);
}

#[test]
fn raw_image_initialization_rejects_unsafe_targets() {
    let dir = TempDir::new("raw-unsafe");
    let secret = totp::generate_secret();
    // A mounted directory cannot be overwritten as a raw image.
    let err = CardStore::initialize_raw(&dir.path, PASSPHRASE, &secret[..], KdfConfig::for_tests())
        .err()
        .unwrap();
    assert!(format!("{err:#}").contains("directory"));
    // Existing files are not overwritten.
    let existing = dir.path.join("existing.img");
    fs::write(&existing, b"keep me").unwrap();
    assert!(
        CardStore::initialize_raw(&existing, PASSPHRASE, &secret[..], KdfConfig::for_tests())
            .is_err()
    );
    assert_eq!(fs::read(&existing).unwrap(), b"keep me");
    // Device namespaces are refused before any I/O.
    #[cfg(windows)]
    {
        assert!(CardStore::initialize_raw(
            Path::new(r"\\.\PhysicalDrive0"),
            PASSPHRASE,
            &secret[..],
            KdfConfig::for_tests()
        )
        .is_err());
    }
}

#[test]
fn interactive_merge_conflict_markers_continue_and_sync_guards() {
    let root = TempDir::new("merge-interactive");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write(&root.path, "base.txt", "base\n");
    repo.add_paths(&["base.txt".to_string()]).unwrap();
    repo.commit("base", "tester").unwrap();

    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    write(&root.path, "conflict.txt", "feature\n");
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    let feature_commit = repo.commit("feature change", "tester").unwrap();

    repo.switch_branch("main").unwrap();
    write(&root.path, "conflict.txt", "main\n");
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    let main_commit = repo.commit("main change", "tester").unwrap();

    match repo
        .merge_branches_interactive("feature", "main", "tester", "merge feature")
        .unwrap()
    {
        MergeOutcome::Conflict { paths } => assert_eq!(paths, vec!["conflict.txt".to_string()]),
        other => panic!("expected conflict, got {other:?}"),
    }
    assert_eq!(repo.pending_operation().unwrap().kind(), "merge");
    assert_eq!(repo.pending_conflicts(), vec!["conflict.txt".to_string()]);
    assert_eq!(
        read(&root.path, "conflict.txt"),
        "<<<<<<< HEAD\nmain\n=======\nfeature\n>>>>>>> feature\n"
    );

    // Pending state is encrypted/persisted and blocks conflicting commands.
    let mut reopened = open_local(&root, &secret);
    assert_eq!(
        reopened.pending_conflicts(),
        vec!["conflict.txt".to_string()]
    );
    let err = reopened.commit("blocked", "tester").unwrap_err();
    assert!(format!("{err:#}").contains("merge is in progress"));
    assert!(reopened.create_branch("x", None).is_err());
    assert!(reopened.switch_branch("feature").is_err());
    assert!(reopened.delete_branch("feature").is_err());
    let err = reopened
        .merge_branches("feature", "main", "tester", "again")
        .unwrap_err();
    assert!(format!("{err:#}").contains("merge is in progress"));
    let err = reopened.rebase_onto("feature").unwrap_err();
    assert!(format!("{err:#}").contains("merge is in progress"));
    // Remote sync is refused before touching the card.
    let missing_card = root.path.join("missing-card");
    let err = pull_repository(
        &mut reopened,
        &missing_card,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("merge is in progress"));
    let err = push_repository(
        &mut reopened,
        &missing_card,
        PASSPHRASE,
        &code(&secret),
        now_unix(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("merge is in progress"));

    // Continue before staging a resolution fails.
    let err = reopened.merge_continue().unwrap_err();
    assert!(format!("{err:#}").contains("unresolved conflicts"));

    write(&root.path, "conflict.txt", "resolved\n");
    reopened.add_paths(&["conflict.txt".to_string()]).unwrap();
    assert!(reopened.pending_conflicts().is_empty());
    assert!(reopened.has_pending_operation());

    // Unstaged edits still block continue until staged.
    write(&root.path, "conflict.txt", "resolved but not staged\n");
    let err = reopened.merge_continue().unwrap_err();
    assert!(format!("{err:#}").contains("unstaged"));
    reopened.add_paths(&["conflict.txt".to_string()]).unwrap();

    let merge_commit = reopened.merge_continue().unwrap();
    assert!(!reopened.has_pending_operation());
    assert_eq!(reopened.state.branches.get("main"), Some(&merge_commit));
    assert_eq!(
        reopened.state.branches.get("feature"),
        Some(&feature_commit)
    );
    let commit = reopened.read_commit(&merge_commit).unwrap();
    assert_eq!(commit.parents, vec![main_commit, feature_commit]);
    assert_eq!(
        read(&root.path, "conflict.txt"),
        "resolved but not staged\n"
    );
    let status = reopened.status().unwrap();
    assert!(status.staged.is_empty() && status.unstaged.is_empty() && status.untracked.is_empty());
    assert!(reopened.check_local().is_ok());
}

#[test]
fn interactive_merge_abort_and_delete_modify_resolution() {
    let root = TempDir::new("merge-abort");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write(&root.path, "keep.txt", "base keep\n");
    write(&root.path, "gone.txt", "base gone\n");
    repo.add_paths(&["keep.txt".to_string(), "gone.txt".to_string()])
        .unwrap();
    repo.commit("base", "tester").unwrap();

    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    write(&root.path, "keep.txt", "feature keep\n");
    fs::remove_file(root.path.join("gone.txt")).unwrap();
    repo.add_paths(&["keep.txt".to_string(), "gone.txt".to_string()])
        .unwrap();
    repo.commit("feature edits", "tester").unwrap();

    repo.switch_branch("main").unwrap();
    write(&root.path, "keep.txt", "main keep\n");
    write(&root.path, "gone.txt", "main gone\n");
    repo.add_paths(&["keep.txt".to_string(), "gone.txt".to_string()])
        .unwrap();
    let main_before = repo.commit("main edits", "tester").unwrap();

    match repo
        .merge_branches_interactive("feature", "main", "tester", "merge feature")
        .unwrap()
    {
        MergeOutcome::Conflict { paths } => {
            assert_eq!(paths, vec!["gone.txt".to_string(), "keep.txt".to_string()])
        }
        other => panic!("expected conflict, got {other:?}"),
    }
    assert_eq!(
        read(&root.path, "keep.txt"),
        "<<<<<<< HEAD\nmain keep\n=======\nfeature keep\n>>>>>>> feature\n"
    );
    // Modify/delete conflict still materializes a marker file with an empty
    // theirs section.
    assert_eq!(
        read(&root.path, "gone.txt"),
        "<<<<<<< HEAD\nmain gone\n=======\n>>>>>>> feature\n"
    );

    repo.merge_abort().unwrap();
    assert!(!repo.has_pending_operation());
    assert_eq!(repo.state.branches.get("main"), Some(&main_before));
    assert_eq!(read(&root.path, "keep.txt"), "main keep\n");
    assert_eq!(read(&root.path, "gone.txt"), "main gone\n");
    let status = repo.status().unwrap();
    assert!(status.staged.is_empty() && status.unstaged.is_empty() && status.untracked.is_empty());

    assert!(matches!(
        repo.merge_branches_interactive("feature", "main", "tester", "merge feature")
            .unwrap(),
        MergeOutcome::Conflict { .. }
    ));
    write(&root.path, "keep.txt", "resolved keep\n");
    repo.add_paths(&["keep.txt".to_string()]).unwrap();
    assert_eq!(repo.pending_conflicts(), vec!["gone.txt".to_string()]);
    let err = repo.merge_continue().unwrap_err();
    assert!(format!("{err:#}").contains("unresolved conflicts"));

    // Deleting the marker file and staging the deletion resolves it.
    fs::remove_file(root.path.join("gone.txt")).unwrap();
    repo.add_paths(&["gone.txt".to_string()]).unwrap();
    assert!(repo.pending_conflicts().is_empty());
    let merge_commit = repo.merge_continue().unwrap();
    assert_eq!(repo.state.branches.get("main"), Some(&merge_commit));
    assert_eq!(read(&root.path, "keep.txt"), "resolved keep\n");
    assert!(!root.path.join("gone.txt").exists());
    let entries = repo.flatten_commit_tree(&merge_commit).unwrap();
    assert!(entries.contains_key("keep.txt"));
    assert!(!entries.contains_key("gone.txt"));
    let status = repo.status().unwrap();
    assert!(status.staged.is_empty() && status.unstaged.is_empty() && status.untracked.is_empty());
}

#[test]
fn interactive_merge_binary_conflict_keeps_ours_fallback() {
    let root = TempDir::new("merge-binary");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write_bytes(&root.path, "data.bin", &[0, 1, 2, 3]);
    repo.add_paths(&["data.bin".to_string()]).unwrap();
    repo.commit("base binary", "tester").unwrap();

    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    write_bytes(&root.path, "data.bin", &[0, 1, 2, 9]);
    repo.add_paths(&["data.bin".to_string()]).unwrap();
    repo.commit("feature binary", "tester").unwrap();

    repo.switch_branch("main").unwrap();
    write_bytes(&root.path, "data.bin", &[0, 1, 2, 7]);
    repo.add_paths(&["data.bin".to_string()]).unwrap();
    repo.commit("main binary", "tester").unwrap();

    assert!(matches!(
        repo.merge_branches_interactive("feature", "main", "tester", "merge feature")
            .unwrap(),
        MergeOutcome::Conflict { .. }
    ));
    // Binary conflicts cannot carry text markers; ours bytes are kept and the
    // path still requires an explicit `frage add` to resolve.
    assert_eq!(read_bytes(&root.path, "data.bin"), vec![0, 1, 2, 7]);
    assert_eq!(repo.pending_conflicts(), vec!["data.bin".to_string()]);
    write_bytes(&root.path, "data.bin", &[0, 2, 4]);
    repo.add_paths(&["data.bin".to_string()]).unwrap();
    let commit = repo.merge_continue().unwrap();
    let entries = repo.flatten_commit_tree(&commit).unwrap();
    assert_eq!(
        repo.read_blob(&entries["data.bin"].blob).unwrap(),
        vec![0, 2, 4]
    );
}

#[test]
fn interactive_rebase_multi_commit_conflicts_continue_and_abort() {
    let root = TempDir::new("rebase-interactive");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write(&root.path, "base.txt", "base\n");
    repo.add_paths(&["base.txt".to_string()]).unwrap();
    repo.commit("base", "tester").unwrap();

    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    write(&root.path, "feature.txt", "one\n");
    repo.add_paths(&["feature.txt".to_string()]).unwrap();
    let commit1 = repo.commit("feature one", "alice").unwrap();
    write(&root.path, "shared.txt", "feature shared\n");
    repo.add_paths(&["shared.txt".to_string()]).unwrap();
    let commit2 = repo.commit("feature shared", "alice").unwrap();
    write(&root.path, "shared2.txt", "feature shared2\n");
    repo.add_paths(&["shared2.txt".to_string()]).unwrap();
    let commit3 = repo.commit("feature shared2", "alice").unwrap();
    let old_tip = repo.head_commit().unwrap();
    assert_eq!(old_tip, commit3);

    repo.switch_branch("main").unwrap();
    write(&root.path, "shared.txt", "main shared\n");
    repo.add_paths(&["shared.txt".to_string()]).unwrap();
    repo.commit("main shared", "bob").unwrap();
    write(&root.path, "shared2.txt", "main shared2\n");
    write(&root.path, "main_only.txt", "main only\n");
    repo.add_paths(&["shared2.txt".to_string(), "main_only.txt".to_string()])
        .unwrap();
    let main_tip = repo.commit("main shared2", "bob").unwrap();
    repo.switch_branch("feature").unwrap();

    match repo.rebase_onto_interactive("main").unwrap() {
        RebaseOutcome::Conflict { commit, paths } => {
            assert_eq!(commit, commit2);
            assert_eq!(paths, vec!["shared.txt".to_string()]);
        }
        other => panic!("expected conflict, got {other:?}"),
    }
    assert_eq!(repo.pending_operation().unwrap().kind(), "rebase");
    assert_eq!(repo.state.branches.get("feature"), Some(&old_tip));
    assert_eq!(read(&root.path, "feature.txt"), "one\n");
    assert_eq!(read(&root.path, "shared2.txt"), "main shared2\n");
    assert_eq!(read(&root.path, "main_only.txt"), "main only\n");
    let marker = read(&root.path, "shared.txt");
    assert!(
        marker.starts_with("<<<<<<< HEAD\nmain shared\n=======\nfeature shared\n>>>>>>> "),
        "{marker}"
    );
    assert!(marker.contains(&commit2[..12]), "{marker}");

    // No other mutating local command may run while a rebase is pending.
    assert!(repo.commit("blocked", "tester").is_err());
    assert!(repo.create_branch("x", None).is_err());
    assert!(repo.switch_branch("main").is_err());
    assert!(repo.delete_branch("feature").is_err());
    assert!(repo
        .merge_branches("main", "feature", "tester", "merge")
        .is_err());
    assert!(repo.merge_abort().is_err());
    assert!(repo.merge_continue().is_err());

    // Abort restores the original feature tip and removes files that only
    // existed in the rebased target/partial result.
    repo.rebase_abort().unwrap();
    assert!(!repo.has_pending_operation());
    assert_eq!(repo.state.branches.get("feature"), Some(&old_tip));
    assert_eq!(read(&root.path, "shared.txt"), "feature shared\n");
    assert_eq!(read(&root.path, "shared2.txt"), "feature shared2\n");
    assert_eq!(read(&root.path, "feature.txt"), "one\n");
    assert!(!root.path.join("main_only.txt").exists());
    let status = repo.status().unwrap();
    assert!(status.staged.is_empty() && status.unstaged.is_empty() && status.untracked.is_empty());

    // Re-run: first conflict is commit2, then continuing hits a second conflict
    // in commit3; branch ref stays unchanged until completion.
    match repo.rebase_onto_interactive("main").unwrap() {
        RebaseOutcome::Conflict { commit, .. } => assert_eq!(commit, commit2),
        other => panic!("expected conflict, got {other:?}"),
    }
    write(&root.path, "shared.txt", "resolved shared\n");
    repo.add_paths(&["shared.txt".to_string()]).unwrap();
    assert!(repo.pending_conflicts().is_empty());
    match repo.rebase_continue().unwrap() {
        RebaseContinueOutcome::Conflict { commit, paths } => {
            assert_eq!(commit, commit3);
            assert_eq!(paths, vec!["shared2.txt".to_string()]);
        }
        other => panic!("expected second conflict, got {other:?}"),
    }
    assert_eq!(repo.state.branches.get("feature"), Some(&old_tip));
    let marker2 = read(&root.path, "shared2.txt");
    assert!(
        marker2.starts_with("<<<<<<< HEAD\nmain shared2\n=======\nfeature shared2\n>>>>>>> "),
        "{marker2}"
    );
    write(&root.path, "shared2.txt", "resolved shared2\n");
    repo.add_paths(&["shared2.txt".to_string()]).unwrap();
    let new_tip = match repo.rebase_continue().unwrap() {
        RebaseContinueOutcome::Completed {
            commit,
            commits_replayed,
        } => {
            assert_eq!(commits_replayed, 3);
            commit
        }
        other => panic!("expected completion, got {other:?}"),
    };
    assert!(!repo.has_pending_operation());
    assert_eq!(repo.state.branches.get("feature"), Some(&new_tip));
    assert_eq!(repo.head_commit(), Some(new_tip.clone()));
    assert_eq!(read(&root.path, "base.txt"), "base\n");
    assert_eq!(read(&root.path, "feature.txt"), "one\n");
    assert_eq!(read(&root.path, "shared.txt"), "resolved shared\n");
    assert_eq!(read(&root.path, "shared2.txt"), "resolved shared2\n");
    assert_eq!(read(&root.path, "main_only.txt"), "main only\n");

    // Linear rewritten history: commit3' -> commit2' -> commit1' -> main_tip,
    // preserving original authors, messages and parent version.
    let rewritten3 = repo.read_commit(&new_tip).unwrap();
    assert_eq!(rewritten3.message, "feature shared2");
    assert_eq!(rewritten3.author, "alice");
    assert_eq!(rewritten3.parents.len(), 1);
    let rewritten2 = repo.read_commit(&rewritten3.parents[0]).unwrap();
    assert_eq!(rewritten2.message, "feature shared");
    assert_eq!(rewritten2.author, "alice");
    assert_eq!(rewritten2.parents.len(), 1);
    assert_ne!(rewritten2.parents[0], commit1);
    let rewritten1 = repo.read_commit(&rewritten2.parents[0]).unwrap();
    assert_eq!(rewritten1.message, "feature one");
    assert_eq!(rewritten1.parents, vec![main_tip]);
    assert!(repo.check_local().is_ok());
    let status = repo.status().unwrap();
    assert!(status.staged.is_empty() && status.unstaged.is_empty() && status.untracked.is_empty());
}

#[test]
fn interactive_merge_non_checked_out_target_stays_atomic() {
    let root = TempDir::new("merge-non-checked-out");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);

    write(&root.path, "conflict.txt", "base\n");
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    repo.commit("base", "tester").unwrap();

    repo.create_branch("feature", None).unwrap();
    repo.switch_branch("feature").unwrap();
    write(&root.path, "conflict.txt", "feature\n");
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    let feature_before = repo.commit("feature change", "tester").unwrap();

    repo.switch_branch("main").unwrap();
    write(&root.path, "conflict.txt", "main\n");
    repo.add_paths(&["conflict.txt".to_string()]).unwrap();
    repo.commit("main change", "tester").unwrap();

    // Merge main into feature while main is checked out: conflict must be
    // reported without writing markers or pending state to main.
    match repo
        .merge_branches_interactive("main", "feature", "tester", "merge main into feature")
        .unwrap()
    {
        MergeOutcome::Conflict { paths } => assert_eq!(paths, vec!["conflict.txt".to_string()]),
        other => panic!("expected conflict, got {other:?}"),
    }
    assert!(!repo.has_pending_operation());
    assert_eq!(repo.state.branches.get("feature"), Some(&feature_before));
    assert_eq!(read(&root.path, "conflict.txt"), "main\n");
    let status = repo.status().unwrap();
    assert!(status.staged.is_empty() && status.unstaged.is_empty() && status.untracked.is_empty());
}

#[test]
fn local_key_rotation_preserves_state_and_invalidates_credentials() {
    let root = TempDir::new("local-rotate");
    let secret = totp::generate_secret();
    let mut repo = init_local(&root, &secret);
    let now = now_unix();
    let totp_code = totp::code_at(&secret[..], now).unwrap();

    write(&root.path, "a.txt", "alpha\n");
    write(&root.path, "dir/b.txt", "beta\n");
    repo.add_paths(&["a.txt".to_string(), "dir/b.txt".to_string()])
        .unwrap();
    let first = repo.commit("initial", "alice").unwrap();
    repo.create_branch("feature", None).unwrap();
    repo.create_tag("v1", Some(&first)).unwrap();
    let pr = repo
        .pull_request_create("feature", "main", "Feature PR", "body", "alice")
        .unwrap();
    // A staged working change must survive re-encryption of the index.
    write(&root.path, "a.txt", "staged edit\n");
    repo.add_paths(&["a.txt".to_string()]).unwrap();

    let codes = repo
        .generate_recovery_codes(2, now, KdfConfig::for_tests)
        .unwrap();
    const DEVICE_PASS: &str = "secondary device passphrase 123";
    let (with_device, _slot) = repo
        .envelope
        .with_device_slot(
            &repo.data_key,
            "second-pc",
            DEVICE_PASS,
            now,
            KdfConfig::for_tests(),
        )
        .unwrap();
    let (with_grant, pending_invite) = with_device
        .with_enrollment_grant(&repo.data_key, now, "pending-pc", 600, || {
            KdfConfig::for_tests()
        })
        .unwrap();
    repo.envelope = with_grant;
    repo.envelope.write_copies(&repo.meta_dir).unwrap();

    let report_id = repo.state.repo_id.clone();
    let saved_state = repo.state.clone();
    let old_data_key = *repo.data_key;
    let stable_id_key = *repo.envelope.object_id_key(&repo.data_key).unwrap();
    let object_ids_before: BTreeSet<String> = repo.list_object_ids().unwrap().into_iter().collect();
    let before_objects = snapshot_tree(&repo.meta_dir.join("OBJECTS"));
    let before_envelope = fs::read(repo.meta_dir.join(frage::envelope::KEY_FILE_A)).unwrap();

    // Opening (and therefore rotating) requires the current TOTP.
    assert!(Repository::open(&root.path, PASSPHRASE, "000000", now).is_err());

    const NEW_PASS: &str = "rotated local passphrase 456";
    let report = repo
        .rotate_data_key(NEW_PASS, KdfConfig::for_tests())
        .unwrap();
    assert_eq!(report.repo_id, report_id);
    assert_eq!(report.objects_reencrypted, object_ids_before.len());
    assert_eq!(report.device_slots_removed, 1);
    assert_eq!(report.recovery_codes_removed, 2);
    assert_eq!(report.enrollment_grants_removed, 1);

    assert_ne!(*repo.data_key, old_data_key);
    assert_eq!(
        *repo.envelope.object_id_key(&repo.data_key).unwrap(),
        stable_id_key
    );
    assert!(repo.envelope.id_key_sealed.is_some());
    assert_eq!(repo.state, saved_state);
    assert_eq!(repo.state.branches.get("main"), Some(&first));
    assert_eq!(repo.state.tags.get("v1"), Some(&first));
    assert_eq!(repo.state.pull_requests.len(), 1);
    assert_eq!(repo.state.pull_requests[0].id, pr.id);
    let object_ids_after: BTreeSet<String> = repo.list_object_ids().unwrap().into_iter().collect();
    assert_eq!(object_ids_after, object_ids_before);
    let after_objects = snapshot_tree(&repo.meta_dir.join("OBJECTS"));
    assert_eq!(
        after_objects.keys().collect::<Vec<_>>(),
        before_objects.keys().collect::<Vec<_>>()
    );
    for (path, old_bytes) in &before_objects {
        assert_ne!(
            after_objects.get(path).unwrap(),
            old_bytes,
            "object {path} was not re-encrypted"
        );
    }
    assert_ne!(
        fs::read(repo.meta_dir.join(frage::envelope::KEY_FILE_A)).unwrap(),
        before_envelope
    );
    assert_ne!(
        fs::read(repo.meta_dir.join(frage::envelope::KEY_FILE_B)).unwrap(),
        before_envelope
    );
    assert!(repo
        .envelope
        .claim_enrollment(
            &pending_invite,
            "claim after rotation pass",
            KdfConfig::for_tests(),
            now + 1
        )
        .is_err());

    // Old credentials no longer open the repository.
    assert!(Repository::open(&root.path, PASSPHRASE, &totp_code, now).is_err());
    assert!(Repository::open(&root.path, DEVICE_PASS, &totp_code, now).is_err());
    assert!(Repository::open_with_recovery_code(&root.path, &codes[0], now).is_err());
    assert!(Repository::open_with_recovery_code(&root.path, &codes[1], now).is_err());

    // New passphrase works with the same TOTP secret, and all state/data is intact.
    let opened = Repository::open(&root.path, NEW_PASS, &totp_code, now).unwrap();
    assert_eq!(*opened.data_key, *repo.data_key);
    assert_eq!(opened.state, saved_state);
    assert_eq!(*opened.decrypt_totp_secret().unwrap(), secret[..]);
    assert!(opened.check_local().is_ok());
    assert_eq!(read(&root.path, "dir/b.txt"), "beta\n");
    assert_eq!(
        opened.state.index.get("a.txt").unwrap().blob,
        repo.state.index.get("a.txt").unwrap().blob
    );
    let log = opened.history(None, false, 10).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].id, first);
    assert!(Repository::open(&root.path, NEW_PASS, "000000", now).is_err());
}

#[test]
fn card_file_key_rotation_reencrypts_all_data_and_preserves_refs() {
    let card = TempDir::new("rotate-card-file");
    let pc1 = TempDir::new("rotate-card-pc1");
    let pc2 = TempDir::new("rotate-card-pc2");
    let pc3 = TempDir::new("rotate-card-pc3");
    let pc_invalid = TempDir::new("rotate-card-invalid");
    let secret = totp::generate_secret();
    let card_repo = init_card(&card, &secret);
    let now = now_unix();
    let totp_code = totp::code_at(&secret[..], now).unwrap();
    let mut repo1 = clone_repository(&card.path, &pc1.path, PASSPHRASE, &totp_code, now)
        .unwrap()
        .repository;

    // Two chunked blobs sharing their first two chunks, plus a small file.
    let big1 = large_blob(2, 111, 9);
    let mut big2 = big1[..CHUNK_SIZE * 2].to_vec();
    big2.extend_from_slice(&[7u8; 333]);
    write_bytes(&pc1.path, "big1.bin", &big1);
    write_bytes(&pc1.path, "big2.bin", &big2);
    write(&pc1.path, "notes.txt", "card rotation\n");
    repo1
        .add_paths(&[
            "big1.bin".to_string(),
            "big2.bin".to_string(),
            "notes.txt".to_string(),
        ])
        .unwrap();
    let main_commit = repo1.commit("initial", "alice").unwrap();
    repo1.create_branch("feature", None).unwrap();
    repo1.switch_branch("feature").unwrap();
    write(&pc1.path, "feature.txt", "feature\n");
    repo1.add_paths(&["feature.txt".to_string()]).unwrap();
    let feature_commit = repo1.commit("feature work", "alice").unwrap();
    repo1.switch_branch("main").unwrap();
    repo1.create_tag("v1", Some(&main_commit)).unwrap();
    let pr = repo1
        .pull_request_create("feature", "main", "Feature PR", "body", "alice")
        .unwrap();
    repo1
        .pull_request_comment(pr.id, "bob", "looks good")
        .unwrap();
    let push1 = push_repository(&mut repo1, &card.path, PASSPHRASE, &totp_code, now).unwrap();
    assert_eq!(push1.chunks_pushed, 4);
    assert_eq!(push1.chunks_reused, 2);

    let mut store = CardStore::open(&card.path).unwrap();
    let codes = store
        .generate_recovery_codes(PASSPHRASE, &totp_code, 2, now, KdfConfig::for_tests)
        .unwrap();
    let pending_invite = store
        .create_enrollment_grant(
            PASSPHRASE,
            &totp_code,
            "pending-pc",
            600,
            now,
            KdfConfig::for_tests,
        )
        .unwrap();
    let invite = store
        .create_enrollment_grant(
            PASSPHRASE,
            &totp_code,
            "laptop-2",
            600,
            now,
            KdfConfig::for_tests,
        )
        .unwrap();
    const DEVICE_PASS: &str = "laptop two device phrase";
    let enrolled = clone_repository_with_enrollment(
        &card.path,
        &pc2.path,
        &invite,
        DEVICE_PASS,
        now + 1,
        KdfConfig::for_tests,
    )
    .unwrap();
    assert_eq!(enrolled.slot.label, "laptop-2");

    let before = CardRemote::open(&card.path, PASSPHRASE, &totp_code, now).unwrap();
    let old_data_key = *before.data_key;
    let old_id_key = *before.id_key;
    let old_generation = before.metadata.generation;
    let old_objects: BTreeSet<String> = before.metadata.objects.keys().cloned().collect();
    let old_chunks: BTreeSet<String> = before.metadata.chunks.keys().cloned().collect();
    let old_manifests: BTreeSet<String> = before.metadata.manifests.keys().cloned().collect();
    let old_branches = before.metadata.branches.clone();
    let old_tags = before.metadata.tags.clone();
    let old_prs = before.metadata.pull_requests.clone();
    assert_eq!(old_manifests.len(), 2);
    assert_eq!(old_chunks.len(), 4);
    drop(before);
    let old_envelope_bytes = fs::read(card_repo.join("ENCRYPTION_KEY_A.FRAGE")).unwrap();
    let old_segments = snapshot_tree(&card_repo.join("CONTENT_SEGMENTS"));

    // Wrong credentials leave the card untouched.
    assert!(rotate_card_key(
        &card.path,
        "wrong card passphrase",
        &totp_code,
        "unused new card passphrase",
        now,
        KdfConfig::for_tests()
    )
    .is_err());
    assert!(rotate_card_key(
        &card.path,
        PASSPHRASE,
        "000000",
        "unused new card passphrase",
        now,
        KdfConfig::for_tests()
    )
    .is_err());
    assert_eq!(
        fs::read(card_repo.join("ENCRYPTION_KEY_A.FRAGE")).unwrap(),
        old_envelope_bytes
    );

    const NEW_CARD_PASS: &str = "rotated card passphrase 789";
    let report = rotate_card_key(
        &card.path,
        PASSPHRASE,
        &totp_code,
        NEW_CARD_PASS,
        now,
        KdfConfig::for_tests(),
    )
    .unwrap();
    assert_eq!(report.repository_id, repo1.state.repo_id);
    assert_eq!(report.generation, old_generation + 1);
    assert_eq!(
        report.objects_reencrypted,
        old_objects.len() + old_manifests.len()
    );
    assert_eq!(report.chunks_reencrypted, 4);
    assert!(report.segments_written >= 1);
    assert!(report.segments_removed >= 1);
    assert!(report.metadata_files_removed >= 1);
    assert_eq!(report.device_slots_removed, 1);
    assert_eq!(report.recovery_codes_removed, 2);
    assert_eq!(report.enrollment_grants_removed, 1);

    // All encrypted material on the card changed and is cleaned up.
    assert_ne!(
        fs::read(card_repo.join("ENCRYPTION_KEY_A.FRAGE")).unwrap(),
        old_envelope_bytes
    );
    assert_ne!(
        fs::read(card_repo.join("ENCRYPTION_KEY_B.FRAGE")).unwrap(),
        old_envelope_bytes
    );
    let new_segments = snapshot_tree(&card_repo.join("CONTENT_SEGMENTS"));
    assert!(!new_segments.is_empty());
    for path in new_segments.keys() {
        assert!(path.ends_with(".FRAGE"), "{path}");
        assert!(!old_segments.contains_key(path), "old segment kept: {path}");
    }
    assert!(!card_repo
        .join("METADATA_LOG")
        .join(format!("{:08}.FRAGE", old_generation))
        .exists());
    assert!(check_card(&card.path, NEW_CARD_PASS, &totp_code, now).is_ok());

    // Old credentials and pending invites are invalid on the card.
    assert!(CardRemote::open(&card.path, PASSPHRASE, &totp_code, now).is_err());
    assert!(CardRemote::open(&card.path, DEVICE_PASS, &totp_code, now).is_err());
    assert!(CardRemote::open(&card.path, "wrong", &totp_code, now).is_err());
    let store = CardStore::open(&card.path).unwrap();
    assert!(store.envelope.id_key_sealed.is_some());
    assert!(store.envelope.device_slots.is_empty());
    assert!(store.envelope.recovery_codes.is_empty());
    assert!(store.envelope.enrollment_grants.is_empty());
    assert!(store.unlock_with_recovery_code(&codes[0], now).is_err());
    assert!(store.unlock_with_recovery_code(&codes[1], now).is_err());
    drop(store);
    let err = clone_repository_with_enrollment(
        &card.path,
        &pc_invalid.path,
        &pending_invite,
        "invalid enroll passphrase",
        now + 2,
        KdfConfig::for_tests,
    )
    .err()
    .unwrap();
    assert!(
        format!("{err:#}").contains("not recognized") || format!("{err:#}").contains("already"),
        "{err:#}"
    );
    assert!(!pc_invalid.path.join(".frage").exists());

    // New passphrase opens the rotated card with identical IDs, chunks, refs and PRs.
    let view = CardRemote::open(&card.path, NEW_CARD_PASS, &totp_code, now).unwrap();
    assert_ne!(*view.data_key, old_data_key);
    assert_eq!(*view.id_key, old_id_key);
    assert_eq!(
        view.metadata
            .objects
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>(),
        old_objects
    );
    assert_eq!(
        view.metadata
            .chunks
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>(),
        old_chunks
    );
    assert_eq!(
        view.metadata
            .manifests
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>(),
        old_manifests
    );
    assert_eq!(view.metadata.branches, old_branches);
    assert_eq!(view.metadata.tags, old_tags);
    assert_eq!(view.metadata.pull_requests, old_prs);
    assert_eq!(
        repo1.read_commit(&feature_commit).unwrap().message,
        "feature work"
    );
    assert_eq!(view.metadata.branches.get("feature"), Some(&feature_commit));
    assert_eq!(view.metadata.branches.get("main"), Some(&main_commit));
    drop(view);

    // Existing clones keep their own local key and sync using the new card passphrase.
    let mut repo1 = Repository::open(&pc1.path, PASSPHRASE, &totp_code, now).unwrap();
    assert!(repo1.check_local().is_ok());
    assert_eq!(read_bytes(&pc1.path, "big1.bin"), big1);
    assert_eq!(read_bytes(&pc1.path, "big2.bin"), big2);
    write(&pc1.path, "after-rotate.txt", "from old clone\n");
    repo1.add_paths(&["after-rotate.txt".to_string()]).unwrap();
    repo1.commit("after rotation", "alice").unwrap();
    let push2 = push_repository(&mut repo1, &card.path, NEW_CARD_PASS, &totp_code, now).unwrap();
    assert_eq!(push2.generation, report.generation + 1);
    assert_eq!(push2.objects_pushed, 3);
    assert_eq!(push2.chunks_pushed, 0);
    assert_eq!(push2.chunks_reused, 0);
    assert!(push_repository(&mut repo1, &card.path, DEVICE_PASS, &totp_code, now).is_err());

    // A fresh clone sees every file and the preserved history/tags/PRs.
    let mut repo3 = clone_repository(&card.path, &pc3.path, NEW_CARD_PASS, &totp_code, now)
        .unwrap()
        .repository;
    assert_eq!(read(&pc3.path, "notes.txt"), "card rotation\n");
    assert_eq!(read_bytes(&pc3.path, "big1.bin"), big1);
    assert_eq!(read_bytes(&pc3.path, "big2.bin"), big2);
    assert_eq!(read(&pc3.path, "after-rotate.txt"), "from old clone\n");
    assert_eq!(repo3.state.branches.get("feature"), Some(&feature_commit));
    assert_eq!(repo3.state.tags.get("v1"), Some(&main_commit));
    let echoed = repo3.pull_request_get(pr.id).unwrap();
    assert_eq!(echoed.title, "Feature PR");
    assert_eq!(echoed.comments.len(), 1);
    assert!(repo3.check_local().is_ok());
    repo3.switch_branch("feature").unwrap();
    assert_eq!(read(&pc3.path, "feature.txt"), "feature\n");
    repo3.switch_branch("main").unwrap();
    assert!(!pc3.path.join("feature.txt").exists());

    // New push from the fresh clone can be pulled by an old clone with the new passphrase.
    write(&pc3.path, "from-pc3.txt", "new clone\n");
    repo3.add_paths(&["from-pc3.txt".to_string()]).unwrap();
    repo3.commit("from pc3", "carol").unwrap();
    push_repository(&mut repo3, &card.path, NEW_CARD_PASS, &totp_code, now).unwrap();
    let pull = pull_repository(&mut repo1, &card.path, NEW_CARD_PASS, &totp_code, now).unwrap();
    assert_eq!(read(&pc1.path, "from-pc3.txt"), "new clone\n");
    assert_eq!(read(&pc1.path, "notes.txt"), "card rotation\n");
    assert!(pull.generation >= report.generation + 2);

    // The enrolled device's local clone still unlocks locally but its old card
    // device slot no longer works against the card.
    let local2 = Repository::open(&pc2.path, DEVICE_PASS, &totp_code, now).unwrap();
    assert_eq!(read(&pc2.path, "notes.txt"), "card rotation\n");
    assert!(local2.check_local().is_ok());
    assert!(push_repository(
        &mut Repository::open(&pc2.path, DEVICE_PASS, &totp_code, now).unwrap(),
        &card.path,
        DEVICE_PASS,
        &totp_code,
        now
    )
    .is_err());
}

#[test]
fn raw_image_key_rotation_persists_to_image() {
    let dir = TempDir::new("rotate-raw");
    let pc1 = TempDir::new("rotate-raw-pc1");
    let pc2 = TempDir::new("rotate-raw-pc2");
    let secret = totp::generate_secret();
    let now = now_unix();
    let totp_code = totp::code_at(&secret[..], now).unwrap();
    let image = dir.path.join("card.FRAGE.img");

    let store =
        CardStore::initialize_raw(&image, PASSPHRASE, &secret[..], KdfConfig::for_tests()).unwrap();
    drop(store);
    let mut repo1 = clone_repository(&image, &pc1.path, PASSPHRASE, &totp_code, now)
        .unwrap()
        .repository;
    let big = large_blob(2, 222, 33);
    write_bytes(&pc1.path, "big.bin", &big);
    write(&pc1.path, "notes.txt", "raw before rotate\n");
    repo1
        .add_paths(&["big.bin".to_string(), "notes.txt".to_string()])
        .unwrap();
    repo1.commit("before rotate", "alice").unwrap();
    let push1 = push_repository(&mut repo1, &image, PASSPHRASE, &totp_code, now).unwrap();
    assert_eq!(push1.chunks_pushed, 3);
    let old_image_bytes = fs::read(&image).unwrap();
    let old_view = CardRemote::open(&image, PASSPHRASE, &totp_code, now).unwrap();
    let old_dek = *old_view.data_key;
    drop(old_view);

    // Failed rotation must leave the image byte-for-byte untouched.
    assert!(rotate_card_key(
        &image,
        "wrong passphrase",
        &totp_code,
        "new raw passphrase 123",
        now,
        KdfConfig::for_tests()
    )
    .is_err());
    assert_eq!(fs::read(&image).unwrap(), old_image_bytes);

    const NEW_PASS: &str = "rotated raw passphrase 456";
    let report = rotate_card_key(
        &image,
        PASSPHRASE,
        &totp_code,
        NEW_PASS,
        now,
        KdfConfig::for_tests(),
    )
    .unwrap();
    assert_eq!(report.chunks_reencrypted, 3);
    assert_eq!(report.generation, 3);
    let rotated_image_bytes = fs::read(&image).unwrap();
    assert_ne!(rotated_image_bytes, old_image_bytes);
    assert!(!dir.path.join("FRAGE").exists());

    assert!(CardRemote::open(&image, PASSPHRASE, &totp_code, now).is_err());
    let view = CardRemote::open(&image, NEW_PASS, &totp_code, now).unwrap();
    assert_ne!(*view.data_key, old_dek);
    assert!(view.metadata.manifests.len() == 1);
    drop(view);
    let check = check_card(&image, NEW_PASS, &totp_code, now).unwrap();
    assert_eq!(check.generation, 3);
    assert_eq!(check.chunks_checked, 3);

    // Fresh clone works; old clone still unlocks locally and can push with new passphrase.
    let repo2 = clone_repository(&image, &pc2.path, NEW_PASS, &totp_code, now)
        .unwrap()
        .repository;
    assert_eq!(read(&pc2.path, "notes.txt"), "raw before rotate\n");
    assert_eq!(read_bytes(&pc2.path, "big.bin"), big);
    let main_before = repo1.head_commit().unwrap();
    assert_eq!(repo2.state.branches.get("main"), Some(&main_before));
    let mut repo1 = Repository::open(&pc1.path, PASSPHRASE, &totp_code, now).unwrap();
    write(&pc1.path, "after.txt", "old clone raw push\n");
    repo1.add_paths(&["after.txt".to_string()]).unwrap();
    repo1.commit("after raw rotation", "alice").unwrap();
    let push2 = push_repository(&mut repo1, &image, NEW_PASS, &totp_code, now).unwrap();
    assert_eq!(push2.generation, 4);
    assert_eq!(push2.objects_pushed, 3);
    assert_ne!(fs::read(&image).unwrap(), rotated_image_bytes);
    let check = check_card(&image, NEW_PASS, &totp_code, now).unwrap();
    assert_eq!(check.generation, 4);
}

#[test]
fn block_container_card_full_sync_compact_and_recover() {
    let dir = TempDir::new("block-card");
    let pc1 = TempDir::new("block-pc1");
    let pc2 = TempDir::new("block-pc2");
    let secret = totp::generate_secret();
    let container = dir.path.join("card.FRAGE.blk");
    let capacity_mib = 8u64;

    let store = CardStore::initialize_block(
        &container,
        Some(capacity_mib),
        PASSPHRASE,
        &secret[..],
        KdfConfig::for_tests(),
    )
    .unwrap();
    assert!(store.is_block());
    assert!(!store.is_raw());
    assert!(!store.is_device());
    assert_eq!(store.block_container_path(), Some(container.as_path()));
    let info = store.block_info().unwrap().unwrap();
    assert_eq!(info.block_size, 4096);
    assert_eq!(info.capacity_mib, Some(capacity_mib));
    assert_eq!(info.generation, 1);
    assert_eq!(
        fs::metadata(&container).unwrap().len(),
        capacity_mib * 1024 * 1024
    );
    assert!(!dir.path.join("FRAGE").exists());
    drop(store);

    let now = now_unix();
    let totp_code = code(&secret);
    let mut repo1 = clone_repository(&container, &pc1.path, PASSPHRASE, &totp_code, now)
        .unwrap()
        .repository;
    assert_eq!(
        PathBuf::from(repo1.state.remotes.get("sd").unwrap()),
        fs::canonicalize(&container).unwrap()
    );

    let big = large_blob(2, 555, 41);
    write_bytes(&pc1.path, "big.bin", &big);
    write(&pc1.path, "notes.txt", "block card\n");
    repo1
        .add_paths(&["big.bin".to_string(), "notes.txt".to_string()])
        .unwrap();
    repo1.commit("block card initial", "alice").unwrap();
    let push1 =
        push_repository(&mut repo1, &container, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(push1.generation, 2);
    assert_eq!(push1.chunks_pushed, 3);

    let check = check_card(&container, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(check.generation, 2);
    assert_eq!(check.objects_checked, push1.objects_pushed);
    assert_eq!(check.chunks_checked, 3);

    let mut repo2 = clone_repository(&container, &pc2.path, PASSPHRASE, &totp_code, now_unix())
        .unwrap()
        .repository;
    assert_eq!(read_bytes(&pc2.path, "big.bin"), big);
    assert_eq!(read(&pc2.path, "notes.txt"), "block card\n");

    write(&pc2.path, "notes.txt", "from pc2\n");
    repo2.add_paths(&["notes.txt".to_string()]).unwrap();
    repo2.commit("block pc2 edit", "bob").unwrap();
    let push2 =
        push_repository(&mut repo2, &container, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(push2.generation, 3);
    assert_eq!(push2.chunks_pushed, 0);

    let pull = pull_repository(&mut repo1, &container, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(pull.generation, 3);
    assert_eq!(read(&pc1.path, "notes.txt"), "from pc2\n");

    // Compaction and recovery mutations are persisted back into the
    // fixed-capacity container without changing its preallocated length.
    let compact =
        compact_card_with_options(&container, PASSPHRASE, &totp_code, now_unix(), true).unwrap();
    assert_eq!(compact.generation, 4);
    assert_eq!(compact.chunks_kept, 3);
    let check = check_card(&container, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(check.generation, 4);
    assert_eq!(check.chunks_checked, 3);
    let recovered = recover_card(&container, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(recovered.generation, 4);
    let check = check_card(&container, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(check.generation, 4);
    assert_eq!(
        fs::metadata(&container).unwrap().len(),
        capacity_mib * 1024 * 1024
    );

    // A separate cloned PC still sees the latest block container state.
    let pc3 = TempDir::new("block-pc3");
    clone_repository(&container, &pc3.path, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(read(&pc3.path, "notes.txt"), "from pc2\n");
    assert_eq!(read_bytes(&pc3.path, "big.bin"), big);
}

#[test]
fn block_container_growing_mode_and_capacity_rejection() {
    let dir = TempDir::new("block-capacity");
    let pc = TempDir::new("block-capacity-pc");
    let secret = totp::generate_secret();

    // Auto-growing container: no fixed capacity, small initial footprint.
    let growing = dir.path.join("growing.FRAGE.blk");
    let store = CardStore::initialize_block(
        &growing,
        None,
        PASSPHRASE,
        &secret[..],
        KdfConfig::for_tests(),
    )
    .unwrap();
    let info = store.block_info().unwrap().unwrap();
    assert_eq!(info.capacity_mib, None);
    assert!(fs::metadata(&growing).unwrap().len() < 1024 * 1024);
    drop(store);

    // Fixed 1 MiB container rejects data that does not fit, leaving the
    // previous committed generation valid and cloneable.
    let bounded = dir.path.join("bounded.FRAGE.blk");
    let store = CardStore::initialize_block(
        &bounded,
        Some(1),
        PASSPHRASE,
        &secret[..],
        KdfConfig::for_tests(),
    )
    .unwrap();
    assert_eq!(store.block_info().unwrap().unwrap().capacity_mib, Some(1));
    drop(store);

    let now = now_unix();
    let totp_code = code(&secret);
    let mut repo = clone_repository(&bounded, &pc.path, PASSPHRASE, &totp_code, now)
        .unwrap()
        .repository;
    let too_big = large_blob(24, 17, 7);
    assert!(too_big.len() > 1024 * 1024);
    write_bytes(&pc.path, "too-big.bin", &too_big);
    repo.add_paths(&["too-big.bin".to_string()]).unwrap();
    repo.commit("too large", "alice").unwrap();
    let err = push_repository(&mut repo, &bounded, PASSPHRASE, &totp_code, now_unix()).unwrap_err();
    assert!(
        format!("{err:#}").contains("capacity"),
        "unexpected error: {err:#}"
    );

    // Capacity rejection must not corrupt the existing generation.
    let check = check_card(&bounded, PASSPHRASE, &totp_code, now_unix()).unwrap();
    assert_eq!(check.generation, 1);
    assert_eq!(check.objects_checked, 0);
    let pc2 = TempDir::new("block-capacity-pc2");
    clone_repository(&bounded, &pc2.path, PASSPHRASE, &totp_code, now_unix()).unwrap();

    // A failed overwrite of an existing container target leaves it intact.
    let existing = dir.path.join("existing.FRAGE.blk");
    fs::write(&existing, b"keep me").unwrap();
    let err = CardStore::initialize_block(
        &existing,
        Some(2),
        PASSPHRASE,
        &secret[..],
        KdfConfig::for_tests(),
    )
    .err()
    .unwrap();
    assert!(format!("{err:#}").contains("already exists"));
    assert_eq!(fs::read(&existing).unwrap(), b"keep me");
    assert!(CardStore::initialize_block(
        &dir.path,
        Some(2),
        PASSPHRASE,
        &secret[..],
        KdfConfig::for_tests()
    )
    .is_err());
}

#[test]
fn block_container_key_rotation_and_envelope_updates() {
    let dir = TempDir::new("rotate-block");
    let pc1 = TempDir::new("rotate-block-pc1");
    let pc2 = TempDir::new("rotate-block-pc2");
    let secret = totp::generate_secret();
    let now = now_unix();
    let totp_code = totp::code_at(&secret[..], now).unwrap();
    let container = dir.path.join("card.FRAGE.blk");
    let capacity_mib = 8u64;

    let store = CardStore::initialize_block(
        &container,
        Some(capacity_mib),
        PASSPHRASE,
        &secret[..],
        KdfConfig::for_tests(),
    )
    .unwrap();
    drop(store);
    let mut repo1 = clone_repository(&container, &pc1.path, PASSPHRASE, &totp_code, now)
        .unwrap()
        .repository;
    let big = large_blob(2, 222, 33);
    write_bytes(&pc1.path, "big.bin", &big);
    write(&pc1.path, "notes.txt", "block before rotate\n");
    repo1
        .add_paths(&["big.bin".to_string(), "notes.txt".to_string()])
        .unwrap();
    repo1.commit("before rotate", "alice").unwrap();
    let push1 = push_repository(&mut repo1, &container, PASSPHRASE, &totp_code, now).unwrap();
    assert_eq!(push1.chunks_pushed, 3);
    let old_container_bytes = fs::read(&container).unwrap();
    let old_view = CardRemote::open(&container, PASSPHRASE, &totp_code, now).unwrap();
    let old_dek = *old_view.data_key;
    drop(old_view);

    // Failed rotation leaves the container byte-for-byte untouched.
    assert!(rotate_card_key(
        &container,
        "wrong passphrase",
        &totp_code,
        "new block passphrase 123",
        now,
        KdfConfig::for_tests()
    )
    .is_err());
    assert_eq!(fs::read(&container).unwrap(), old_container_bytes);

    const NEW_PASS: &str = "rotated block passphrase 456";
    let report = rotate_card_key(
        &container,
        PASSPHRASE,
        &totp_code,
        NEW_PASS,
        now,
        KdfConfig::for_tests(),
    )
    .unwrap();
    assert_eq!(report.chunks_reencrypted, 3);
    assert_eq!(report.generation, 3);
    let rotated_container_bytes = fs::read(&container).unwrap();
    assert_ne!(rotated_container_bytes, old_container_bytes);
    assert_eq!(
        fs::metadata(&container).unwrap().len(),
        capacity_mib * 1024 * 1024
    );

    assert!(CardRemote::open(&container, PASSPHRASE, &totp_code, now).is_err());
    let view = CardRemote::open(&container, NEW_PASS, &totp_code, now).unwrap();
    assert_ne!(*view.data_key, old_dek);
    assert_eq!(view.metadata.manifests.len(), 1);
    drop(view);
    let check = check_card(&container, NEW_PASS, &totp_code, now).unwrap();
    assert_eq!(check.generation, 3);
    assert_eq!(check.chunks_checked, 3);

    // Fresh clone works; old clone still unlocks locally and pushes with new passphrase.
    let repo2 = clone_repository(&container, &pc2.path, NEW_PASS, &totp_code, now)
        .unwrap()
        .repository;
    assert_eq!(read(&pc2.path, "notes.txt"), "block before rotate\n");
    assert_eq!(read_bytes(&pc2.path, "big.bin"), big);
    let main_before = repo1.head_commit().unwrap();
    assert_eq!(repo2.state.branches.get("main"), Some(&main_before));
    let mut repo1 = Repository::open(&pc1.path, PASSPHRASE, &totp_code, now).unwrap();
    write(&pc1.path, "after.txt", "after block rotation\n");
    repo1.add_paths(&["after.txt".to_string()]).unwrap();
    repo1.commit("after block rotation", "alice").unwrap();
    let push2 = push_repository(&mut repo1, &container, NEW_PASS, &totp_code, now).unwrap();
    assert_eq!(push2.generation, 4);
    let check = check_card(&container, NEW_PASS, &totp_code, now).unwrap();
    assert_eq!(check.generation, 4);

    // Envelope-only updates (passphrase change + recovery codes) persist into
    // the block container and survive reopening.
    let mut store = CardStore::open(&container).unwrap();
    const CHANGED_PASS: &str = "block changed passphrase 789";
    store
        .change_passphrase(
            NEW_PASS,
            &totp_code,
            CHANGED_PASS,
            now,
            KdfConfig::for_tests(),
        )
        .unwrap();
    let codes = store
        .generate_recovery_codes(CHANGED_PASS, &totp_code, 2, now, KdfConfig::for_tests)
        .unwrap();
    assert_eq!(codes.len(), 2);
    drop(store);
    assert!(CardRemote::open(&container, NEW_PASS, &totp_code, now).is_err());
    check_card(&container, CHANGED_PASS, &totp_code, now).unwrap();
    let reopened = CardStore::open(&container).unwrap();
    let unlocked = reopened.unlock_with_recovery_code(&codes[0], now).unwrap();
    assert_eq!(unlocked.superblock.generation, 4);
}

#[test]
fn device_mode_refuses_unsafe_targets_before_confirmation() {
    let dir = TempDir::new("device-guard");
    let secret = totp::generate_secret();
    let plain = dir.path.join("card.FRAGE.blk");
    fs::write(&plain, b"plain file").unwrap();

    // Plain files and directories are never valid physical-device targets,
    // regardless of the supplied confirmation token.
    for target in [plain.as_path(), dir.path.as_path()] {
        let err = CardStore::initialize_device(
            target,
            1,
            false,
            PASSPHRASE,
            &secret[..],
            KdfConfig::for_tests(),
            |_| Ok("FRAGE-DEVICE unused".to_string()),
        )
        .err()
        .unwrap();
        let message = format!("{err:#}");
        assert!(
            message.contains("refusing"),
            "unexpected device refusal: {message}"
        );
    }
    assert_eq!(fs::read(&plain).unwrap(), b"plain file");

    // Zero capacity is rejected explicitly.
    let err = frage::device::authorize_new_container(&plain, 0, Some("unused"), false).unwrap_err();
    assert!(format!("{err:#}").contains("non-zero"));
    // Device authorization requires an exact token and refuses non-devices.
    assert!(frage::device::authorize_device(&plain, Some("unused")).is_err());

    #[cfg(windows)]
    {
        // The OS/boot disk and volume paths are refused before any probing or
        // confirmation prompt.
        let err = CardStore::initialize_device(
            Path::new(r"\\.\PhysicalDrive0"),
            1,
            false,
            PASSPHRASE,
            &secret[..],
            KdfConfig::for_tests(),
            |_| Ok("FRAGE-DEVICE unused".to_string()),
        )
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("PhysicalDrive0"));
        let err = CardStore::initialize_device(
            Path::new(r"\\.\C:"),
            1,
            false,
            PASSPHRASE,
            &secret[..],
            KdfConfig::for_tests(),
            |_| Ok("FRAGE-DEVICE unused".to_string()),
        )
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("refusing"));
    }
    #[cfg(unix)]
    {
        let err = CardStore::initialize_device(
            Path::new("/dev/null"),
            1,
            false,
            PASSPHRASE,
            &secret[..],
            KdfConfig::for_tests(),
            |_| Ok("FRAGE-DEVICE unused".to_string()),
        )
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains("not a block device"));
    }
}
