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
- [x] Interactive shell security/safety: recognized secret-bearing history lines filtered (credential prefixes/environment names, common secret assignments, sensitive flag names, well-known token prefixes, PEM markers), piped/one-shot modes never touch history, history file precreated/prepared user-only on Unix, credential cache holds secrets in `Zeroizing<String>` in memory only with per-scope separation/idle expiry/fixed TOTP cap/zero-TTL disable/clearing and mixed-target disable, non-TTY destructive commands refuse without `--yes`/`FRAGE_SHELL_YES`, `serve` refused unless explicit `serve --foreground`, nested `shell` refused; unit + CLI E2E + automated `portable-pty` tests pass (including hidden interactive passphrase/TOTP prompt unlock and history filtering). Documented limits: history filter cannot detect arbitrary secrets typed into ordinary arguments, cache is per shell process and never persisted, non-interactive prompt branch/pending refresh needs cached/env credentials, job control intentionally absent because commands execute in-process
- [x] Documented limits: content 1x, metadata 2x, fixed-size chunk boundaries, TOTP second factor, raw mode is a whole-file container (sidecar lock/journal/backup, first-publication refusal of unexpected target/backup, no arbitrary framing salvage, still whole-image rewrite), block containers reject bounds/reference/allocation violations and same-generation payload drift and fail closed on corrupt index/data without automatic salvage within preallocated capacity (host-FS-dependent physical allocation), explicit device mode re-probes identity and fails closed on OS probe errors but remains best-effort with image-backed tests only and no destructive physical validation, rotation clears credential slots and local/card keys rotate separately (separate envelopes, local clones keep old local keys, web push uses local key), in-process rollback/no full multi-file crash journal, cooperative only sidecar locks, revocation cannot erase local copies, whole-file text-only conflict markers/binary ours fallback, pending state local-only, shell cache/history caveats above, no independent audit

## 6. Storage modes

- [x] Option A — file mode on mounted card remains the default; real FAT32 `F:` non-destructive validation (see section 7)
- [x] Option B — hardened raw mode: sidecar `.FRAGE.lock`, durable export journal, `.bak` previous image until verified promotion, read-back verification, deterministic interrupted-export rollback/completion, stale temp cleanup, first-publication refusal when target/backup appears after staging, recovery refuses unexpected new-export backup and only promotes verified temp when target absent; refuses directories/devices/existing targets; round-trip + full sync/compact/recover + journal/lock/recovery unit tests
- [x] Option C — seekable fixed-block container v2 (`FRAGEBLK1`): 4096-byte blocks, dual checksummed/authenticated superblocks, encrypted/authenticated index and data blocks with UUID/block-ID AAD, write-ahead journal replay/rollback, unchanged/freed block reuse, growing mode, full sync/compact/recover, tamper/wrong-key refusal, block-container key rotation, pre-extraction payload/index bounds validation, unique block-reference and disjoint-allocation checks before clearing work dir, same-generation payload-drift refusal, fail-closed corrupt index/data handling; unit/integration tests
- [x] Option D — explicit physical block-device backend: `--mode device --preallocate-mib N`, Windows whole-disk `PhysicalDriveN` (`N>0`) / Unix `/dev/` block devices only, refuses `PhysicalDrive0`/mounted volumes/filesystems/unknown geometry/existing `FRAGEBLK1`/non-blank data without `--force-claim`, exact typed token `FRAGE-DEVICE <path> <size> <fingerprint>` via prompt/`--confirm-device`/`FRAGE_DEVICE_CONFIRM` authorized before enrollment output, sidecar device lock, identity re-probed and matched before reads/writes/publication, Windows volume-open/extent errors and unreadable Unix `/proc/mounts` fail closed; refusal/validation/confirmation unit + CLI tests only (no destructive physical tests)
- [x] Format preflight: `frage format` validates file/raw/block targets (existing targets, non-directories, device-looking paths, block capacity) and device authorization before prompting for or displaying passphrase/TOTP enrollment material; CLI test confirms rejection leaves targets untouched and shows no secret output
- [x] Option E — preallocated/fixed-capacity block containers (`--mode block --preallocate-mib N`) with capacity rejection preserving the previous generation, plus auto-growing sparse-length mode without preallocation
- [x] Cooperative cross-process sidecar locks (`src/lock.rs`) for file/raw/block/device targets: file-mode lock retained for full `CardStore`/`CardRemote` lifecycle and reused by remote check/compact/rotate, reentrant same-thread acquisition, cross-thread conflict, stale-lock reclaim, configurable timeout/stale window, unreadable lock handling, Windows case-insensitive vs Unix case-sensitive device lock paths, PID liveness/`GetLastError` classification; unit + foundation tests
- [ ] Remaining storage roadmap items: automatic block/index salvage scan, format migration tooling between modes, large-container performance tests, manual/destructive hardware validation plan, partition/volume selection helpers (future milestones)
- [x] Git-like interactive `frage shell` terminal REPL: `frage shell [<path>] [--repository <path>]`, context detection for local repos and file/raw-image/block/device cards, prompt context (`frage> `, `frage [name] branch> `, pending merge/rebase indicator, `frage [name] card> `), interactive hidden passphrase/TOTP prompt unlock once per local context when env/cache credentials are absent, builtins (`help`, `clear`, `pwd`, `context`, `open`/`use`/`cd`, `close`, `lock`, `exit`/`quit`, Ctrl+D), tab completion, all non-blocking CLI commands via existing clap parser (nested `shell` refused; blocking `serve` refused unless explicit `serve --foreground`), Git-style bare `branch`/`tag`/`remote`/`pull-request` list shorthand, `;`/`&&`/`||` control flow outside quotes/comments, context path injection and local-only command guards, auto-context after successful `init`/`format`/`clone`, piped/non-TTY line-by-line execution without prompts/history, stop-on-error by default with `--continue-on-error`, repeatable `-c`/`--command` one-shot mode, non-interactive `--json` JSON Lines per-segment output with captured stdout/stderr/error, destructive-command confirmation (`--yes`/`FRAGE_SHELL_YES`; non-TTY refusal), interactive `rustyline` history with user-only Unix permissions/configurable path/disable controls and expanded recognized secret-line filtering, automated `portable-pty` pseudo-terminal test coverage, and in-memory zeroizing credential cache with idle `FRAGE_SHELL_UNLOCK_TTL` (default 900s, 0 disables), 20s fixed TOTP cap, context-switch/`close`/`lock`/credential-change clearing, and disabled caching for mixed-target or different-target commands

- [x] Insert-card watcher and login autostart (`frage watch`, `frage autostart install|status|uninstall`): removable-root detection on Windows/Unix plus explicit `--root` roots; file-mode directory and raw/block image-magic card detection ignoring symlinks/other files; per-insertion launch state with re-arm after removal; launches `frage shell <card>` in a new console/terminal (Windows `CREATE_NEW_CONSOLE`, Unix terminal candidates/`FRAGE_TERMINAL`), refuses/does not execute card content or handle credentials; `--once`/`--dry-run`/`--quiet`/`--interval` validation; shell refuses `watch`; per-user autostart entry rendering for Windows Startup `.cmd`, Linux XDG `.desktop` (Exec quoting), macOS LaunchAgent plist, override `FRAGE_AUTOSTART_DIR` for tests; no Windows removable-media autorun, no native GUI; unit + CLI tests (actual terminal window launch not automated)

## 7. Verification

- [x] Tests for crypto, TOTP, session, objects, trees, merge (unit tests for TOTP/session/web transport + integration tests for crypto/object/tree/merge paths)
- [x] Integration tests for local workflow (including linear rebase, interactive merge/rebase conflict resolution and local key rotation), clone, push, pull, PR, recovery, divergence, corruption fallback, card/raw key rotation, block-container sync/rotation/capacity/validation/drift refusal, file-mode lock lifecycle, raw first-publication recovery refusal and device refusal/identity guards and web UI
- [x] `cargo test` passes (61 library unit tests on Windows including 7 shell primitive and 5 launcher tests [+2 Unix-only launcher tests on Unix] + 8 foundation + 37 workflow + 3 web + 22 CLI end-to-end including 10 shell and 4 watch/autostart tests = 131 tests on Windows / 133 on Unix)
- [x] `cargo clippy --all-targets -- -D warnings` clean
- [x] `cargo fmt --all -- --check` and `git diff --check` clean
- [x] README updated with working command reference, storage/data model, storage modes, security notes and limitations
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
- [x] Git-like interactive `frage shell` terminal REPL baseline (CLI-01 implementation described in section 6; interactive/piped/one-shot modes, context prompt, history, completion, confirmation and credential cache)
- [x] Insert-card watcher and per-user login autostart baseline (`frage watch`, `frage autostart`; opens interactive shell in a new terminal on detected card insertion; no native GUI/tray app and no Windows removable-media autorun)
- [x] Future completion/hardening roadmap documented in [ROADMAP.md](ROADMAP.md): gap register with priorities and acceptance criteria, storage options A–E baseline implementation status and remaining gaps, interactive Git-like `frage shell` terminal REPL baseline plus remaining CLI gaps (per-subcommand JSON output, non-interactive format/init enrollment, `doctor`, broader parser/library test extraction, completions/man pages), fuzzing/independent audit prep, locking/journaling, web hardening, migration tooling and CI/SBOM plan
