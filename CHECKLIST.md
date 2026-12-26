# Frage implementation checklist

Status legend: `[x]` done and tested, `[ ]` not done, `[~]` partial / documented limitation.

## 0. Foundation

- [x] Full project naming (`frage`, `.frage`, `FRAGE/`, `.FRAGE` files, full command names)
- [x] Argon2id passphrase KDF
- [x] XChaCha20-Poly1305 AEAD + BLAKE3 subkeys
- [x] Dual encrypted key envelopes with fallback on one corrupt copy
- [x] Dual authenticated superblocks with generation selection
- [x] TOTP enrollment and verification (RFC 6238, ±1 step)
- [x] Local per-PC hashed sessions and device ID
- [x] `frage version`, `frage format`, `frage unlock`, `frage check` (foundation)

## 1. Local repository (PC SSD)

- [x] Encrypted local object store (blobs, trees, commits)
- [x] Local state: HEAD, branches, tags, index, remotes, pull requests, pending merge/rebase resolution state, pending deletion intents, card-generation baseline (encrypted/authenticated in `STATE.FRAGE` under the data key)
- [x] `frage clone` from an initialized card
- [x] `frage init` local repository
- [x] `frage status`
- [x] `frage add` (files, directories, deletions)
- [x] `frage commit`
- [x] `frage log`
- [x] `frage show`
- [x] `frage diff` (snapshots and working changes)
- [x] `frage branch` list / create / delete
- [x] `frage switch` (blocks switching over staged/unstaged changes or untracked overwrite conflicts)
- [x] `frage tag` list / create / delete
- [x] `frage restore`
- [x] `frage merge [<source>] [--target <branch>]` / `frage merge --continue` / `frage merge --abort` (fast-forward + file-level three-way merge, conflict markers on checked-out target, persisted encrypted pending state, resolution staging, deletion resolution, clean-tree guard; non-checked-out targets and PR merges stay atomic)
- [x] `frage rebase <upstream>` / `frage rebase --continue` / `frage rebase --abort` (linear file-level three-way replay, fast-forward/up-to-date, multi-commit conflict stop/continue/abort with markers and persisted pending state, branch ref moved only on completion, dirty/merge-commit guards)

## 2. Card remote (GitHub-style central repository)

- [x] Append-only encrypted content segments
- [x] Encrypted metadata snapshot frames (log + mirror, 2x)
- [x] Push: new objects -> segments -> metadata log/mirror -> superblock
- [x] Read-back verification before commit (segments, metadata copies, superblocks)
- [x] Pull / clone of missing objects
- [x] Fast-forward enforcement and divergent-history protection by default; `push --force` / `pull --force` reconcile diverged/ahead branches and force resolves branch deletion conflicts (tags immutable, checked-out branch never deleted, dirty pull refused)
- [x] Local object-store compaction (`frage compact --local`) removing unreachable objects while keeping branches/tags/merged PR commits/staged index blobs
- [x] Recovery codes, passphrase change/reset, per-device credential slots and one-time device enrollment invites/revocation (implemented and tested; full data-key rotation below)
- [x] Rollback detection against the local per-card highest generation baseline, with `--accept-rollback` override on `push`/`pull`/`sync`
- [x] Branch/tag deletion propagation via local pending tombstones and card metadata tombstones, recreation clears tombstones, deletion conflicts rejected
- [x] Crash-safe segment publication: new segments staged as `.FRAGE.part`, read-back verified, promoted before metadata; staged files removed on failure and stale partials cleaned after validation
- [x] `frage remote add` / `list` / `remove`
- [x] `frage push`, `frage pull`, `frage sync`
- [x] `frage check` deep verification of segments/metadata/objects
- [x] `frage recover` from older valid metadata generation, repairing metadata copies, superblocks and one corrupt key-envelope copy
- [x] `frage compact` — strict pre-check, reachability pruning (branches/tags/merged PR merge commits), staged segment rewrite, new metadata generation, old metadata/segment/partial cleanup (tested); `--keep-previous` retains prior generation/segments for recovery
- [x] Recovery codes (`FRAGE-REC-...`) generated/rotated on local repo or card; unlock without TOTP; TOTP secret reveal; passphrase reset with recovery code
- [x] Passphrase change with old passphrase + TOTP preserving device slots, recovery codes and TOTP secret
- [x] Device enrollment invites (`FRAGE-ENROLL-...`, TTL, one-time consumption, expiry) and `clone --enroll` adding device slot and cloning with same data key; device list/revoke; `clone --recovery-code`
- [x] Legacy key-envelope compatibility via optional defaulted slot fields

## 3. Pull requests and reviews

- [x] Local PR record model (open / merged / closed, comments, reviews)
- [x] `frage pull-request create`
- [x] `frage pull-request list`
- [x] `frage pull-request show`
- [x] `frage pull-request comment`
- [x] `frage pull-request review` (approve / request changes / comment)
- [x] `frage pull-request merge`
- [x] `frage pull-request close`
- [x] PR sync through card metadata with revision conflict handling (tested in both directions)

## 4. Web interface

- [x] Local server at `127.0.0.1` (`frage serve --port 7070`)
- [x] Token/cookie session authentication (one-time login URL, HttpOnly SameSite=Strict cookie, local session store, logout revokes token)
- [x] Repository overview, branches/tags, commits, commit diff, tree/blob, PR pages
- [x] Write actions through browser: PR comment/review/merge/close, file create/edit/delete staging, commit and card push implemented with `--allow-write` + CSRF; path normalization and `.frage/` protection; web push uses local data key; binary/large files CLI-only (tested)
- [x] HTML escaping and restrictive Content-Security-Policy headers

## 5. Security, corruption defense, DLP

- [x] Tamper detection on local state, objects, segments, metadata, superblocks (AEAD + keyed object IDs; tampered state/segment tests)
- [x] One-corrupt-copy fallback tests for envelopes, superblocks and metadata mirror
- [x] Recovery from bad newest metadata generation (tested)
- [x] Push failure leaves previous card generation intact (tested for divergent-branch, PR-revision and deletion-conflict rejection via full card snapshot comparison; mid-stream object failure removes staged `.part` files and leaves the card snapshot unchanged)
- [x] Rollback detection and branch/tag deletion propagation/recreation/conflict resolution tested (workflow integration tests)
- [x] Compaction strict-refusal, live-object pruning, tombstone/PR preservation, old-file cleanup and post-compaction push tests; CLI compact test
- [x] Session tokens never written to card or in plaintext locally (unit test asserts raw token is not persisted)
- [x] `.frage`/worktree excluded from its own scans (worktree walker skips `.frage`; status test confirms)
- [x] Recovery/envelope tests: legacy envelope load, recovery-code wrap/unlock/rotation, device enrollment claim/expiry/one-time consumption/revoke, passphrase change/reset preserving recovery/device/TOTP material, card/local integration and clone with recovery/enrollment
- [x] Full data-key rotation (`frage rotate-key [<path>]`): fresh random data key, stable object/chunk/manifest ID key sealed under new key (legacy derivation preserved), local and card full re-encryption with staged read-back verification and in-process rollback, card old-metadata/segment cleanup, raw-image single final export; preserves TOTP secret/refs/PRs, clears device/recovery/enrollment slots; local/card/raw/CLI tests pass
- [x] Key-rotation credential invalidation tests: old passphrase, device passphrase, recovery codes and pending enrollment invites fail after rotation; new passphrase + same TOTP opens; existing clones keep local keys and sync via stable IDs
- [x] Content chunk deduplication (fixed 64 KiB chunks for blobs >= 64 KiB, content-addressed chunk IDs, blob manifests, dedup on push/compaction, chunk-aware check/recover)
- [x] Tamper/chunk recovery tests: tampered chunk rejected and `recover` falls back to previous generation; compaction prunes unreachable manifests and chunks shared by live blobs are kept
- [x] Interactive merge/rebase tests: conflict marker format (`HEAD`/`=======`/`source branch or commit`), persisted encrypted pending state across reopen, blocking of commit/branch/merge/rebase/pull/push while pending, unstaged and unresolved guards on `--continue`, modify/delete resolution by deletion, `--abort` restoring target/original trees, binary conflicts keeping ours bytes with explicit staging still required, non-checked-out target merge remaining atomic, and multi-commit rebase conflict/continue/abort with linear rewritten history
- [x] Documented limits: content 1x, metadata 2x, fixed-size chunk boundaries, TOTP second factor, raw mode is a whole-file container without physical block-device I/O, rotation clears credential slots and local/card keys rotate separately (separate envelopes, local clones keep old local keys, web push uses local key), in-process rollback/no crash journal, revocation cannot erase local copies, whole-file text-only conflict markers/binary ours fallback, pending state local-only, no independent audit

## 6. Raw mode

- [x] Raw-mode backend implemented and safely tested (single-image container: validated extraction to private temp dir, atomic image replace on successful mutation, rejects directories/devices/existing targets, round-trip + full sync/compact/recover tests)
- [x] Raw-mode refuses unsafe targets cleanly rather than risking a mounted directory or device

## 7. Verification

- [x] Tests for crypto, TOTP, session, objects, trees, merge (unit tests for TOTP/session/web transport + integration tests for crypto/object/tree/merge paths)
- [x] Integration tests for local workflow (including linear rebase, interactive merge/rebase conflict resolution and local key rotation), clone, push, pull, PR, recovery, divergence, corruption fallback, card/raw key rotation and web UI
- [x] `cargo test` passes (20 library unit tests + 7 foundation + 33 workflow + 3 web + 6 CLI end-to-end = 69 tests)
- [x] `cargo clippy --all-targets` clean
- [x] README updated with working command reference, storage/data model, security notes and limitations
- [x] Real removable FAT32 `F:` card non-destructive file-mode validation: dedicated test repo formatted/initialized, `check`, two clones, commits/branch/PR/chunked blob, `push`, `pull`, `compact`, `recover`, `rotate-key` with new passphrase, old-passphrase rejection, post-rotation clone/check and cleanup (only pre-existing `System Volume Information` remained on `F:`; no raw writes)

## 8. Deferred (not in v0.1 checklist)

- [x] Divergent-branch reconciliation via `--force` push/pull (including conflicting branch deletion resolution with card tombstone)
- [x] Web file editing / commit / push actions
- [x] Local object-store compaction
- [x] Card compaction keeping previous generation for recovery fallback
- [x] Raw-mode storage backend as a single container image file with explicit safety refusals (physical block-device access remains deferred)
- [x] Device enrollment (per-PC keys approved by existing device + admin TOTP)
- [x] Recovery codes, passphrase change/reset
- [x] Non-independent security self-audit documented in [SECURITY.md](SECURITY.md) (scope/threat model, implemented controls, residual risks, test evidence, out-of-scope and production-readiness caveats)
- [x] Full data-key rotation / re-encryption of existing card and local data
- [x] Content chunk deduplication (64 KiB fixed chunks, manifests, chunk-aware sync/check/recover/compaction)
- [x] Interactive merge/rebase conflict resolution (`--continue`/`--abort`, markers, persisted pending state)
- [x] Future completion/hardening roadmap documented in [ROADMAP.md](ROADMAP.md): gap register with priorities and acceptance criteria, custom seekable container v2 / safe physical device mode design options, interactive Git-like `frage shell` terminal REPL plan, fuzzing/independent audit prep, locking/journaling, web hardening, migration tooling and CI/SBOM plan
