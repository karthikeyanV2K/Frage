# Frage Future Completion, Fixes and Hardening Roadmap

Status: living planning document after v0.1 (`acc7994`), updated after the storage-mode A–E and locking/journal hardening work and the interactive `frage shell` baseline. This captures known gaps/limitations from `SECURITY.md`, `README.md`, `CHECKLIST.md`, plus additional engineering gaps identified while reviewing the codebase. Items marked implemented below are baseline implementations with automated tests; the rest remain plans and are not claims that they exist yet.

Current status baseline: 131 tests passing on Windows (133 on Unix with two Unix-only launcher tests), non-independent self-audit only, file/raw-image/seekable block-container modes implemented, explicit physical device mode implemented behind confirmation/safety gates with image-backed/refusal tests only (no destructive hardware validation), cooperative sidecar locks (file-mode handles retain their lock across the store/remote lifecycle; Windows case-insensitive vs Unix case-sensitive device lock paths) and raw/block journals/backups implemented, plus post-implementation hardening (format target/device preflight before credential enrollment output, raw first-publication recovery refusal, block payload/index bounds, unique-reference/disjoint-allocation validation, same-generation drift refusal, re-probed device identity with fail-closed OS probes), and a Git-like interactive/scripted `frage shell` baseline (context prompts, hidden prompt unlock, PTY test coverage, builtins, history/completion with expanded secret filtering, scripted/one-shot modes with `;`/`&&`/`||` control flow and JSON Lines `--json`, destructive confirmation, `serve --foreground` opt-in and in-memory credential cache) plus a polling card watcher/login autostart baseline (`frage watch` detects file/raw/block cards on removable roots or explicit roots and opens `frage shell <card>` in a new terminal; `frage autostart install|status|uninstall` manages a per-user startup entry, with no Windows removable-media autorun and no native GUI). Automatic salvage/migration/performance work and remaining CLI items (per-subcommand `--json` schemas, non-interactive format/init enrollment, `doctor`, full testable parser API, completions/man pages) remain planned; shell job control is intentionally omitted because commands execute in-process.

---

## 1. Scope and guiding rules

1. Keep full-word naming: `frage`, `.frage`, `FRAGE/`, `FRAGE1`/future format tags, `*.FRAGE`, full command names.
2. Keep the card passive: no working tree, daemon, sessions or plaintext secrets on the card.
3. Local sessions stay local per PC; never write session tokens to card or repository.
4. Never silently risk destructive writes to a physical device, mounted filesystem or operating-system disk.
5. Every new storage mode must use staged writes, read-back verification and deterministic rollback/recovery.
6. Do not claim "secure", "audited" or "production-ready" without independent evidence.
7. Every completed roadmap item updates `README.md`, `CHECKLIST.md`, `SECURITY.md` and tests in the same commit.

---

## 2. Gap register

Priority scale: **P0** = must fix before calling hardened; **P1** = high value / high risk reduction; **P2** = important feature/ergonomics; **P3** = optional/future.

### 2.1 Security, cryptography and audit

| ID | Gap | Risk | Fix plan | Acceptance criteria | Priority |
|---|---|---|---|---|---|
| SEC-01 | No independent security audit | Unknown design/implementation flaws | Prepare audit package (threat model, format spec, code map, test evidence, fuzz corpus); commission external review; track findings to closure | Independent report completed; all critical/high findings fixed and retested | P0 |
| SEC-02 | No fuzzing / property testing on parsers | Malformed input crash/DoS or parser confusion | Add `cargo-fuzz`/property tests for raw container, envelope JSON, superblocks, metadata, segments, object headers, tree/commit parsing, path normalization, CLI/HTTP parsers; seed corpus from tests; CI/local fuzz job | Fuzz targets run clean for defined time/corpus; regressions converted to tests | P0 |
| SEC-03 | No formal verification/side-channel review | Confidence gap in crypto/state machine | Document invariant list; consider symbolic/model checking for envelope generation and rotation state machine; external crypto review of KDF/AEAD/key hierarchy/AAD labels | Invariants documented and independently reviewed | P2 |
| SEC-04 | TOTP is not an offline encryption factor | Offline passphrase guessing bypasses second-factor check | Keep TOTP as online unlock check; optionally add a separate TOTP-derived wrapping factor (second wrapped DEK envelope) only with clear backup/recovery path; document threat model precisely | Decide design; if added, envelope versioned with tests; old envelopes still load; recovery flow defined | P2 |
| SEC-05 | No rate limiting or lockout for passphrase attempts | Repeated local unlock/CLI/Web attempts unthrottled | Add backoff after failed unlock attempts per repo/card state dir (local only); in-memory/Web login rate limit; never lock out recovery code paths permanently; keep no secrets on card | Backoff tested; no persistent card DoS; user can recover with recovery code | P1 |
| SEC-06 | Rotation clears device/recovery/enrollment slots | User loses enrolled devices/recovery codes after rotation | Provide guided post-rotation workflow: optional `frage rotate-key --keep-recovery-codes` if implementable by re-wrapping slots under new key during rotation; otherwise explicit warning + `recovery generate`/`device invite` reminder; document migration command | Design for re-wrapping slots (or explicit documented behavior); tests ensure old credentials fail unless explicitly preserved/re-issued | P1 |
| SEC-07 | Revocation cannot erase already-cloned/decrypted data | Compromised device keeps prior data | Document limitation; add `rotate-key` guidance for post-compromise remediation; optionally add repository ID rotation (new repo ID/clone required) | Documented remediation runbook; tests for rotation behavior | P2 |
| SEC-08 | No dependency audit / SBOM / reproducible builds / signing | Supply-chain risk | Add `cargo audit`, `cargo deny`, SBOM generation (`cargo cyclonedx`), lockfile policy, reproducible build instructions, optional signed release checksums | Local script runs audit/deny/SBOM; document output; optional release signing | P2 |
| SEC-09 | Secret handling in env vars/process args | Other local processes can read environment; shell history could leak | Add `--passphrase-file`/stdin mode, avoid passing secrets as CLI args, `zeroize` verified, shell never echoes secrets, keep env support for automation with warning | Secret scan tests; no secrets in history files; docs updated | P1 |

### 2.2 Reliability, crash safety and concurrency

| ID | Gap | Risk | Fix plan | Acceptance criteria | Priority |
|---|---|---|---|---|---|
| REL-01 | No cross-process lock | Concurrent CLI/web/processes race local repo/card/image writes | Add OS advisory lock files (`.frage/LOCK`, card `FRAGE/LOCK`, raw sidecar lock) with timeout, stale-lock diagnostics and read-only shared mode where safe; define lock ordering | Concurrency tests: second writer fails cleanly or waits; no partial writes; stale lock recovery | P0 |
| REL-02 | No crash journal / write-ahead log | Crash during rotation/publication/compaction can leave orphans or require manual repair | Add staged journal records for local swap, card metadata publication and raw export; fsync/rename ordering; startup detection + `frage recover`/`frage repair` cleanup; fault-injection tests for kill at each step | Kill-point tests for every publication step pass; recovery converges to old or new complete generation | P0 |
| REL-03 | In-process rollback only for rotation | Interrupted rotation can strand backup/staging siblings | Persist rotation intent/phase in journal; detect and resume/rollback on next open; explicit `--resume`/`--abort` guidance | Tests simulate crash between every rotation phase | P1 |
| REL-04 | No session/web state OS permission hardening | Local session JSON readable by other same-account processes; session lifecycle simple | Use OS user-only file permissions; optional OS keyring/DPAPI for session token store; review session rotation/expiry/logout-all | Tests verify restricted permissions where supported; logout/expiry/revocation coverage | P1 |
| REL-05 | Web in-memory repo state can diverge from CLI/running server | Stale UI/write conflicts | Detect repo/card generation change before writes; reload or return 409; optional file watcher | Browser write after external CLI change is refused with clear message or cleanly reloaded | P2 |
| REL-06 | No multi-user/concurrent writer coordination | Lost updates if two PCs push from stale clones | Keep single-writer model; improve conflict guidance, allow pull/rebase UI assist; document explicitly | Docs and error messages clear; tests cover concurrent push rejection | P3 |

### 2.3 Web hardening

| ID | Gap | Risk | Fix plan | Acceptance criteria | Priority |
|---|---|---|---|---|---|
| WEB-01 | Loopback plain HTTP, no TLS | Local network/browser/extension risk; cookie not Secure | Keep loopback-only by default; document threat model; optional TLS with local certificate if needed; never expose `0.0.0.0` unless explicit hardened mode | Host binding tests; docs; optional TLS design | P2 |
| WEB-02 | No Host-header allowlist / DNS-rebinding defense | Malicious site may reach loopback server via DNS rebinding | Require `Host` header in `127.0.0.1:<port>` / `localhost:<port>` allowlist; reject missing/other hosts; validate `Origin`/`Referer` on write requests | Request tests for allowed/blocked Host/Origin | P0 |
| WEB-03 | No login rate limiting/brute-force protection | One-time token endpoint can be hammered | Rate limit login attempts per socket/process, constant-time token comparison, shorter bootstrap window, explicit regenerate | Tests for throttling and token invalidation | P1 |
| WEB-04 | Session lifecycle basic | No session rotation/privilege separation/CSRF rotation | Regenerate session token on login; rotate CSRF token with session; add idle/absolute expiry config; `frage session list/revoke` docs; secure cookie flags in HTTPS mode | Tests for rotation/expiry/revocation | P1 |
| WEB-05 | Browser write feature gaps | Binary/large files, force sync, rollback options not available | Keep safe defaults; add explicit opt-in advanced actions with confirmation; chunked upload if justified | Documented and tested or intentionally kept CLI-only | P3 |
| WEB-06 | Web push uses local data key; fails after card key rotation | User confusion/error after rotating card from another PC | Detect card envelope/key mismatch, show clear "re-clone required" action/error; add helper `frage sync-card-credentials` or re-clone guidance; do not silently use stale key | Existing clone gets actionable error; docs updated; tests for mismatch | P1 |

### 2.4 Storage, card modes and physical limitations

| ID | Gap | Risk | Fix plan | Acceptance criteria | Priority |
|---|---|---|---|---|---|
| STO-01 | Raw mode is whole-image temp extraction + rewrite | Needs ~2x free space, slow on large cards, no in-place updates | **Baseline implemented:** seekable `FRAGEBLK1` container v2 with fixed header/dual superblocks + encrypted fixed-size blocks/index + journal; raw mode retained with locks/journal/backup | Remaining: large-image performance tests, dedicated salvage/space-reclamation pass, migration via STO-06 | P1 |
| STO-02 | Physical raw block-device access | Cannot target unformatted/raw SD sectors directly | **Baseline implemented:** explicit `--mode device` on whole-disc paths with mounted/OS/unknown-device refusals, blank/force-claim check, typed token and image-backed tests | Remaining: manual hardware validation plan, partition tracking/dismount/exclusive lock improvements; no destructive automated device tests | P2 |
| STO-03 | No secure erase / flash remanence handling | Deleted/rotated data may remain in flash/backups | Document clearly; add `frage sanitize` best-effort overwrite path for file/container images only; never claim physical flash erase; recommend full-card overwrite/encryption key rotation | Docs and honest warnings; tests on regular image files only | P2 |
| STO-04 | No raw-mode recovery from damaged container framing | One corrupted header/path can block all extraction | **Partially implemented:** block-container v2 dual superblocks/checksummed index/journal and raw export journal/backup with first-publication refusal recover interrupted publication; block payload/index bounds, unique-reference/disjoint-allocation and same-generation drift validation reject malformed authenticated state before extraction/persistence | Remaining: automatic salvage scan over corrupted headers/index blocks and tests for independently corrupted block containers | P1 |
| STO-05 | Container framing/path metadata not authenticated internally | Leakage/tamper of path/size framing | **Implemented for block-container index/data blocks** (authenticated/encrypted entries with UUID/block AAD); raw-image framing still plaintext | Tamper tests pass for block mode; review raw framing residual and document limits | P1 |
| STO-06 | No migration / format versioning tool | Existing cards cannot adopt chunking/v2 easily | Add explicit format/version field, `frage migrate` preflight, staged rewrite with old-generation retention and rollback; support `--check-only`, `--keep-backup`, `--to <mode/version>` | Migration tests for file and raw-image cards; interrupted migration recovers; old cards still readable or clear upgrade error | P1 |
| STO-07 | Fixed-size chunking only | Edits shift boundaries and reduce dedup | Add content-defined chunking (e.g., Buzhash/Rabin/GEAR) behind versioned chunking format; keep manifest compatibility/versioning | Re-chunk tests show reuse after insert/delete; migration path via STO-06 | P2 |
| STO-08 | Raw mode had no inter-process lock | Concurrent raw image mutations race | **Implemented baseline:** cooperative sidecar lock files for file/raw/block/device targets with reentrancy/conflict/stale-reclaim tests; file-mode handles retain `<FRAGE>/.FRAGE.lock` across the `CardStore`/`CardRemote` lifecycle and remote check/compact/rotate reuse the open store's lock; device lock paths are case-insensitive on Windows and case-sensitive on Unix | Remaining: mandatory OS locking where available; document cooperative-only limitation | P1 |
| STO-09 | Physical SD/USB performance/long-run behavior unknown | Wear, fsync semantics, removals | Add soak/fault-injection suite with removable media; measure fsync/rename behavior; document card quality requirements | Soak test report; no data loss in simulated power-loss tests | P2 |

### 2.5 Repository/workflow fixes

| ID | Gap | Risk | Fix plan | Acceptance criteria | Priority |
|---|---|---|---|---|---|
| REPO-01 | Deletion conflict detection only compares deleted commit | Stale deletion can remove a ref recreated at same commit | Add tombstone generation/revision counter or deletion timestamp/sequence in card metadata; conflict if any recreation happened after tombstone | Tests recreate same commit after delete and ensure stale tombstone does not remove it | P1 |
| REPO-02 | Tags immutable; `--force` replaces branch tip | Force sync discards unshared history | Keep safe default; add `--backup-ref` or reflog/list of overwritten tips; improve warnings/confirmation | Overwritten tip stored in encrypted local ref log or backup branch | P2 |
| REPO-03 | Rebase linear-only and rewrites IDs | Merge commits rejected; pushes after rebase need force | Documented; optionally support `--rebase-merges` later; add `--force-with-lease`-style check using expected card generation/tip | Expected-tip guard tested; optional merge-preserving rebase design | P2 |
| REPO-04 | Whole-file conflict markers, binary ours fallback | Harder resolution for large files/binary | Add hunk-level diff3-style conflict markers for text; binary conflict stores base/ours/theirs blobs accessible via `frage show`/checkout commands | Tests for multi-hunk conflicts; binary conflict can materialize both sides | P1 |
| REPO-05 | Pending merge/rebase state local-only | Another PC cannot resume pending operation | Document local-only; add `frage status` clear summary and `--abort` recovery docs; optionally allow export/import of pending patch | Docs/status output; no surprise sync; optional export | P2 |
| REPO-06 | Compaction drops recovery history except one previous generation | `recover` cannot roll back far | Add `--keep N` generations or `--keep-all` config, with disk usage warning; default remains safe | Tests for N retained generations and recover selection | P2 |
| REPO-07 | PR revision conflicts rejected without merge tooling | Concurrent PR edits require manual resolution | Add `frage pull-request show --conflicts`/field-level merge or explicit accept-theirs/theirs choice with audit record | Tests for conflict resolution commands; revisions sane | P2 |
| REPO-08 | Chunking needs re-upload | Existing cards miss dedup | Covered by STO-06 migration and normal push upgrade docs | Migration test | P2 |

### 2.6 CLI, documentation and quality-of-life

| ID | Gap | Risk | Fix plan | Acceptance criteria | Priority |
|---|---|---|---|---|---|
| CLI-01 | **No Git-like interactive Frage shell** | Users must retype `frage` per command; branch/check workflows less fluid | **Baseline implemented:** `frage shell [<path>]` / `--repository` REPL plus piped and repeatable `-c` one-shot modes, local/card context prompts, hidden interactive prompt unlock, builtins, completion/history, broad CLI command wrapping, shorthand lists, destructive confirmation, zeroizing in-memory credential cache, `;`/`&&`/`||` control flow, JSON Lines `--json` for non-interactive modes and explicit `serve --foreground` (section 4). Remaining: per-subcommand JSON schemas; job control intentionally omitted (in-process commands); history filter is pattern/flag/prefix-based only | Piped/one-shot, unit and automated `portable-pty` E2E tests pass; all non-blocking subcommands reachable (`serve` refused unless `--foreground`; nested `shell` refused); recognized secrets filtered from history; docs updated | P0 |
| CLI-02 | Monolithic `src/main.rs` owns CLI parsing/dispatch | Harder to test/refactor for shell/library | **Partially implemented:** clap definitions/dispatch moved to `src/cli.rs` with thin `src/main.rs`, shell runtime separated into `src/shell_cli.rs`, pure primitives in `src/shell.rs`. Remaining: expose a testable `execute(args, context)` API and move shared parsing/dispatch under the library if needed | No behavior regression; existing CLI tests pass; library-level parser/dispatch tests still future | P0 |
| CLI-03 | Non-interactive `format`/`init` awkward because TOTP secret is generated then confirmed via console | Automation needs helper/pty | Add documented non-interactive enrollment: `FRAGE_TOTP_SECRET`/secret file or `--print-enrollment-secret` paired with confirmation flag, with clear security warning; shell flow still prompts securely | CLI test formats card non-interactively without helper binary | P1 |
| CLI-04 | Output not machine-readable | Scripting hard | Add `--json` for `status`, `check`, `log`, `branch`, `pull-request`, sync/rotate reports; stable schemas | JSON schema tests; human output unchanged | P1 |
| CLI-05 | No `doctor`/self-test/diagnostics command | Troubleshooting difficult | Add `frage doctor [path]` checking permissions, locks, temp space, card filesystem, format version, orphan files, session store, without exposing secrets | Tests for healthy and damaged fixtures | P2 |
| CLI-06 | Help/error messages could better explain remediation | Users hit errors like web re-clone caveat | Add structured errors with suggested next command; docs cross-links | Error-message review/tests | P2 |
| CLI-07 | No shell completions/man pages | Discoverability | Generate shell completions and docs via clap; add to release artifacts | Generated files tested | P3 |
| CLI-08 | No insert-card auto-launch/native app | User must run `frage shell` manually after inserting a card; existing UI is CLI/browser only | **Baseline implemented:** polling `frage watch` detects file/raw/block cards on removable roots or explicit `--root` paths and opens `frage shell <card>` in a new terminal (Windows `CREATE_NEW_CONSOLE`, Unix terminal emulator/`FRAGE_TERMINAL`), re-arming after removal; `frage autostart install|status|uninstall` writes/removes a per-user login entry (Windows Startup `.cmd`, Linux XDG `.desktop`, macOS LaunchAgent) invoking `watch --quiet`; `--once`/`--dry-run`/`--quiet`/`--interval`; shell refuses `watch`; no card execution/credential handling by watcher. Remaining: native GUI/tray app, OS mount-event integration instead of polling, broader mount discovery, automated terminal-window launch tests, browser auto-open of the local web UI (which still serves local repositories only) | Detection/state/autostart unit + CLI tests pass with explicit `--root`/`FRAGE_AUTOSTART_DIR`; docs describe polling/no-native-GUI/no-autorun limits; actual terminal window spawn not automated | P2 |

---

## 3. Physical raw limitation and custom storage modes

The current raw mode deliberately refuses physical devices and mounted directories. It stores the normal card tree inside a framed regular image file, extracting/rewriting the entire image per mutation. This is safe but not a physical block-device driver.

The user understands physical device limitations; the following options are ordered from safest to most invasive. They can share the same encrypted repository format above a backend trait.

### Option A — **File mode on mounted SD/USB (recommended today)**
- Use `frage format F:\ --mode file` or a dedicated folder on the mounted card.
- Advantages: already implemented, tested on real FAT32 `F:`, no device-risk code, OS handles wear/fs locking.
- Limitations: filesystem exposure of file names/metadata sizes, FAT32 reliability, no raw-sector control.
- Work landed: guidance/doctor checks still future, cooperative sidecar locking and raw/block hardening for other modes; file mode remains default.
- Status: **baseline implemented and real-card validated (file mode)**.

### Option B — **Single container image on mounted card (today's raw mode, improved)**
- One `*.FRAGE.img` file on card; card filesystem sees one file.
- Work landed: sidecar lock (`*.FRAGE.lock`), durable export journal (`.journal`), previous-image backup (`*.bak`) until read-back-verified promotion, deterministic interrupted-export rollback/completion on open, stale temporary cleanup, read-back archive verification, atomic first-publication handling that refuses a target/backup appearing after staging and recovery that promotes a verified temp only when the target is absent.
- Remaining: still whole-image rewrite and free-space requirement; no framing salvage beyond journal/backup recovery.
- Status: **hardened baseline implemented and tested**.

### Option C — **Seekable fixed-block container v2 / custom mode (best near-term answer)**
Goal: overcome the main raw-image limitations without touching physical devices.
- One container file (e.g., `FRAGE.BLK`) with fixed-size 4096-byte encrypted blocks/sectors and dual superblock headers.
- Store segments/metadata as append-mostly blocks with an encrypted index; update in place by writing new blocks + journal record, then flipping superblock generation.
- Unchanged files reuse blocks; freed blocks are reused on later mutations. Optional full compaction/space reclamation remains a future enhancement beyond reclaiming freed blocks.
- No full extraction/rewrite of the whole image; works on mounted FAT/exFAT/NTFS and maps to the explicit device backend.
- Container structure implemented:
  - Plaintext header: magic `FRAGEBLK1`, version, block size, UUID, header checksum; dual superblocks A/B at blocks 0/1 carrying authenticated/encrypted metadata payload (pointer, generation, capacity, envelope pointers, index pointers/hash).
  - Encrypted/authenticated index/block map under data-key-derived subkey with AAD bound to UUID/generation/block number; index stores encrypted path/kind/size/hash/block lists.
  - Encrypted data blocks with per-block nonces and AAD binding UUID/block ID; key-envelope bootstrap blocks are plaintext checksummed per envelope format.
  - Write-ahead journal area (blocks 2..9) with authenticated commit record and read-back superblock verification; replay/rollback on open; corrupt authoritative index/data fails closed rather than silently rolling back.
  - Validation before reads/extraction/publication: payload/index bounds, unique block references including envelope chains, disjoint index/data allocation, and same-generation authenticated payload drift refusal; file-mode/raw/block/device locks wired through store/remote handles.
  - Remaining: dedicated salvage scan for independently corrupted superblocks/index beyond best-superblock/journal replay, explicit space-reclamation/compaction pass beyond freed-block reuse, large-image performance tests, migration from file/raw via STO-06.
- Benefits: O(changed data) writes, lower temp space, recoverable header/index corruption via dual copies/journal, same backend contract targets physical devices.
- Status: **baseline implemented and tested (image-backed); salvage/migration/performance remain**.

### Option D — **Physical block-device backend (future, explicit/opt-in)**
- Backend reused via the block container (`FRAGEBLK1`) with explicit device paths rather than a separate full trait abstraction yet.
- Target only a container owned by Frage on the device (whole device with `FRAGEBLK1` magic), never an OS disk or arbitrary mounted filesystem.
- Safety gates implemented:
  1. Explicit `--mode device` target path (`frage format \\.\PhysicalDriveN --mode device --preallocate-mib N` on Windows; `/dev/...` block device on Unix) and typed confirmation including path/size/model/serial/size fingerprint via prompt, `--confirm-device` or `FRAGE_DEVICE_CONFIRM`.
  2. Refuse `PhysicalDrive0`, mounted filesystems/volumes, unknown geometry, existing `FRAGEBLK1` container, and non-blank devices unless `--force-claim` is passed with clear warning; refuse capacity exceeding probed device size; authorize the device before passphrase/TOTP enrollment output.
  3. OS-specific probing (Windows volume extents + disk length + storage descriptor; Unix block-device check + size + `/proc/mounts` plain-digit/`p`-suffix partition matching); Windows volume-enumeration/extent-open errors and unreadable `/proc/mounts` fail closed; identity is re-probed and matched before reads/writes/publication (model/serial remain best-effort `unknown` where unavailable).
  4. Sidecar lock in per-user temp directory keyed by normalized device path (Windows case-insensitive, Unix case-sensitive); flush/sync via same block journal. Exclusive OS device lock/dismount and write-protection checks remain future/OS-specific gaps.
  5. Image-backed block-container tests in normal suite; refusal/validation/confirmation tests only for device paths; no destructive physical test in automated tests.
  6. Recovery/factory-reset instructions and explicit limitation docs: OS probing is best-effort, no partition management, no secure erase.
- Remaining: real-hardware validation plan, partition/volume selection helpers, exclusive device locking/dismount where possible, write-protect detection.
- Status: **explicit safety-gated baseline implemented; image-backed/refusal tests only**.

### Option E — **Preallocated file with sparse/large container**
- Implemented as `--mode block --preallocate-mib N`: fixed-capacity container with logical preallocation to `N` MiB and overflow rejection preserving the prior generation. Without `--preallocate-mib`, the container grows on demand.
- Useful on exFAT/NTFS cards where OS file locking works and as the shared format for device mode.
- Preallocation fixes logical file length/capacity; actual physical allocation depends on host filesystem; no guarantee of sparse-hole reuse beyond freed-block reuse.
- Status: **implemented baseline and tested**.

---

## 4. Git-like Frage CLI shell (terminal REPL)

Requirement: `frage shell` should feel like a Git-style interactive terminal and expose **all operations** (status, add, commit, branch, switch, merge, rebase, tag, restore, diff, log, show, remote, push, pull, sync, pull-request, check, recover, compact, recovery, passphrase, rotate-key, device, clone, init, format, unlock, serve, help/exit) with branch/repository context in the prompt.

### 4.1 User experience
- Launch: `frage shell [--repository <path>]` or `frage shell <path>`; if no repo open, prompt shows `frage>` and `open <path>`/`clone`/`init` establish context.
- Prompt examples:
  - `frage>` no repo
  - `frage [my-project] main>` local repo
  - `frage [sd card] card>` card context for card commands (`check`, `recover`, `compact`, `rotate-key`, device/recovery)
  - `frage [pending merge] main>` dirty/pending state indicator
- Commands input like Git:
  - `status`, `add .`, `commit -m "msg"` (accept both `-m`/`--message` aliases for ergonomics if compatible with clap)
  - `branch`, `branch create feature`, `switch feature`
  - `log --all --limit 10`, `diff`, `show HEAD`
  - `merge feature`, `merge --continue`, `merge --abort`
  - `rebase main`, `check`, `compact`, `pull-request list`, `push`, `pull`, `sync`
  - `help`, `help <command>`, `clear`, `pwd`/`context`, `open <path>`, `cd`/`use <repo|card>` optional, `exit`/`quit`/Ctrl+D
- Context/aliases:
  - `open <path>` detects local repo (`.frage`) vs card (`FRAGE` or raw image) and sets context; `close` returns to `frage>`.
  - Optional `branch` in prompt auto-refreshes after switch/commit/merge/rebase/checkout.
- History/completion:
  - Line editing/history via `rustyline` (or equivalent) stored in local state dir, permissions user-only, configurable `FRAGE_HISTORY_FILE`/disable flag.
  - Never write passphrases/TOTP codes/secrets to history (disable echo for secret prompts).
  - Tab completion for subcommands, local branch/tag names, paths (best-effort).
- Scripting/non-TTY:
  - If stdin is not a TTY, read commands line-by-line (no prompt/history); stop on error unless `--continue-on-error`; exit nonzero on failure.
  - Support `frage shell --command "check" --command "status"` or `-c` for one-shot commands and `--json` JSON Lines results for non-interactive shell modes.
  - Support in-process `;`, `&&` and `||` control flow outside quotes/comments with intermediate error reporting and final-segment status.
- `serve` inside shell: refuse with hint to run separate terminal, or allow explicit `serve --foreground` to block this shell intentionally; normal CLI `frage serve` remains unaffected.
- Safety:
  - Destructive commands (`format`, `rotate-key`, `compact`, `recover`, `push --force`, `pull --force`, `device revoke`) show summary/confirmation unless `--yes`/env configured.
  - Credential acquisition:
    - Reuse existing env/flag behavior for compatibility.
    - Interactive shell can securely prompt passphrase/TOTP once per command or hold an unlocked session/key in memory with zeroization and idle timeout (`FRAGE_SHELL_UNLOCK_TTL`, default e.g. 15 min), never persisted, locked after timeout.
    - Card and local contexts have separate credentials; context switch clears/does not leak cached secrets across repos.
    - Lock command `lock` clears cached keys.
  - Errors printed clearly; shell stays alive after recoverable command error, returns failure on scripted exit if any command failed.

### 4.2 Implementation plan
1. Refactor `src/main.rs` into `src/cli.rs` (clap definitions, parse/dispatch, output helpers) + thin `src/main.rs`; keep `src/lib.rs` library boundaries.
2. Introduce an execution context struct (`RepoContext`, optional `CardContext`, credential cache with `Zeroizing`, cwd, state dir, output mode).
3. Add `frage shell` subcommand with clap; implement line reader abstraction (interactive rustyline, non-interactive buffered stdin).
4. Implement tokenizer compatible with quoted strings and Windows paths; call clap parser with `no_binary_name` (or manual dispatch) so all existing commands work identically.
5. Add prompt context loader (local repo branch/head/pending; card path/generation if readable) refreshed after commands.
6. Add history, help/clear/quit/open/context/lock builtins; configurable history path/permissions.
7. Add tests:
   - Unit: tokenizer, prompt context, command parsing, history secret exclusion, `;`/`&&`/`||` command-line splitting.
   - CLI E2E: pipe script into `frage shell` (open repo, status, add, commit, branch create/switch, merge/rebase abort, log, check, compact, pull-request, exit) and verify outputs/exit codes; one-shot `-c`; control-flow chains; JSON Lines `--json` output.
   - Automated pseudo-terminal test (with `portable-pty` dev-dependency) covering hidden prompt unlock, interactive line input, prompt branch display and history writing/filtering.
   - Manual/Win+Linux interactive smoke check.
8. Update README quick-start/demo and command reference with shell usage and security notes.

### 4.3 Acceptance criteria
- `frage shell` executes every existing subcommand except blocking `serve` without explicit `--foreground` (refused with clear handling; `serve --foreground` opt-in works).
- Prompt shows repo path/branch/card context and updates immediately after branch/switch/commit/merge/rebase/check/rotate.
- Piped non-interactive scripts work and return correct exit status, including `;`/`&&`/`||` control flow and `--json` JSON Lines output.
- No secret is echoed, written to history/log files, or left in process args; interactive prompt unlock uses hidden input.
- Existing baseline tests still pass; new shell unit, CLI E2E and pseudo-terminal tests added (current total: 122).

### 4.4 Implementation status (baseline complete)
- **Implemented:** `src/shell.rs` (tokenizer, conservative history filter, `;`/`&&`/`||` splitter, context detection/ancestor climb, prompt formatting, credential cache with unit tests), `src/shell_cli.rs` (interactive/piped/one-shot runtime, hidden interactive prompt unlock, builtins, context-aware path injection, shorthand expansion, completion, destructive confirmation, history/rustyline, JSON Lines `--json` command-output capture, `serve --foreground` handling, cache policy), `src/cli.rs` (clap `Shell`/`Serve --foreground` definitions, shared parsing/dispatch/credential helpers), thin `src/main.rs`; README/CHECKLIST/SECURITY/ROADMAP updated; 10 shell CLI E2E tests (including the `portable-pty` test, control flow and JSON output) plus 7 shell unit tests added (122 total passing).
- **Accepted behavior choices:** `serve` without `--foreground` is refused inside the shell with a separate-terminal hint; `serve --foreground` runs intentionally blocking; nested `shell` is refused; destructive commands require TTY confirmation or `--yes`/`FRAGE_SHELL_YES`; non-TTY destructive commands fail; `init`/`format`/`clone` adopt the resulting context; local-only commands in card context require explicit `--repository`; secret filter covers recognized credential prefixes/flags/assignments/token prefixes/PEM markers; interactive local-context startup prompts once for passphrase/TOTP (hidden) when env/cache credentials are absent so the prompt shows branch/pending immediately; `--json` is non-interactive only and emits one JSON record per executed segment with captured stdout/stderr.
- **Remaining gaps (honest):** history filtering is pattern/flag/prefix-based and cannot detect arbitrary secrets in ordinary arguments (for example a password inside a commit message); non-interactive/piped prompt branch/pending refresh still needs cached or environment credentials; job control is intentionally omitted because commands execute in-process (no child jobs; Ctrl+C cancels input and Ctrl+D exits); per-subcommand structured JSON output does not exist beyond shell-level JSON Lines capture; `execute(args, context)` library-level parser/dispatch API remains future CLI-02 work.
- **Insert-card watcher/autostart (CLI-08) baseline implemented:** `src/launcher.rs` (card scanning/detection with symlink skipping, insert/remove state watcher, Windows removable-drive enumeration/`CREATE_NEW_CONSOLE` launch, Unix mount-root enumeration/terminal-emulator launch, platform autostart rendering/install/status/uninstall), `src/cli.rs` (`watch`/`autostart` commands), `src/shell_cli.rs` (`watch` refused inside shell); README/CHECKLIST/SECURITY/ROADMAP updated; 5 launcher unit tests on Windows (+2 Unix-only) and 4 CLI watch/autostart tests added (131 total on Windows / 133 on Unix). Deliberate limits: polling watcher, root/immediate-child scanning only, explicit `--root` for unusual mounts, no native GUI/tray app, no Windows removable-media autorun, actual terminal window spawning not automated, and Linux/macOS terminal launch needs an available emulator or `FRAGE_TERMINAL`.

---

## 5. Recommended implementation order (milestones)

### Milestone A — CLI shell and UX foundation
- CLI-01, CLI-02, CLI-03, CLI-04, CLI-05.
- `frage shell` baseline delivered; remaining work: finish testable library CLI module (`execute(args, context)`), per-subcommand `--json` output, non-interactive init/format enrollment path, `doctor`, and shell polish.
- Reason: improves usability/testing for everything that follows and directly addresses the user request.

### Milestone B — Reliability and crash safety
- REL-01, REL-02, REL-03, REL-06, STO-08.
- File locks, write-ahead journal, crash-point tests, rotation resume/rollback, raw sidecar lock.
- Reason: storage format changes and migration depend on crash-safe primitives.

### Milestone C — Web hardening
- WEB-01, WEB-02, WEB-03, WEB-04, WEB-05, WEB-06, REL-04, REL-05.
- Host/Origin checks, login rate limiting, session rotation, card-rotation mismatch error/guidance.

### Milestone D — Security verification
- SEC-01, SEC-02, SEC-04, SEC-05, SEC-06, SEC-09, SEC-08.
- Fuzz/property suite first, then external audit readiness; dependency/SBOM scripts; slot-preserving rotation design if feasible.

### Milestone E — Storage v2 custom mode and migration
- STO-01, STO-04, STO-05, STO-06, STO-07, STO-03, REPO-06.
- Block container v2 with journal, dual superblocks, encrypted block map, salvage; migration command; content-defined chunking; compaction retention.

### Milestone F — Optional physical block-device backend
- STO-02, STO-09, STO-03 device docs.
- Reuse container v2 with strict safety gates; image-backed simulation tests only; manual hardware test plan; avoid claiming secure erase.

### Milestone G — Repository and workflow polish
- SEC-07, REPO-01..REPO-08, CLI-06, CLI-07, SEC-03 optional.
- Tombstone generation fix, reflog/backup refs, better conflicts, PR conflict tools, completions/man pages.

---

## 6. Cross-cutting test and release requirements

Every milestone must ship with:
- Unit/integration/CLI tests and updated test count in `CHECKLIST.md`/`README.md`.
- `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, full `cargo test`.
- `git diff --check`.
- `SECURITY.md` update if threat model, crypto, storage format, web exposure or trust boundary changes.
- Backward compatibility decision documented: old card/local formats load or fail with actionable migration guidance.
- No GitHub Actions assumption: CI item SEC-08 is optional/later; local scripts/tests remain primary unless CI is explicitly approved.
- No shortcuts that weaken file-mode defaults or physical-device safety.

---

## 7. Definition of done for the overall product hardening

1. Independent audit completed and findings closed or documented with risk acceptance.
2. Fuzz/property suite running locally with stable corpus/regression tests.
3. Crash-safe locking/journal implemented and kill-point tested.
4. Web hardening (Host/Origin, rate limiting, session lifecycle, rotation mismatch guidance) complete.
5. Custom block/container v2 mode implemented with migration and corruption salvage; works as image file and later as optional safe physical-device backend.
6. Interactive `frage shell` covers all commands with context, history, help, non-interactive scripting and secret-safe behavior.
7. SBOM/dependency audit/reproducible-build/signing guidance available locally.
8. Honest documentation remains: no "secure" or "production ready" claims without evidence.
