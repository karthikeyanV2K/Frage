# Frage

Frage is a local, encrypted, GitHub-style repository designed around a removable SD card or USB drive as the central remote, while the working repository and working tree stay on the PC/laptop SSD.

> **Status: v0.1 file, raw-image, seekable block-container and explicit device-mode implementation.** The main local repository workflow (including linear rebase and interactive merge/rebase conflict resolution), card sync (with rollback detection, branch/tag deletion propagation, staged segment publication and `--force` reconciliation), content chunk deduplication, card and local compaction, pull requests, corruption checks/recovery, recovery codes, passphrase change/reset, per-device enrollment/revocation, full data-key rotation/re-encryption, hardened raw-image storage, a seekable fixed-block container with journal/preallocation, an explicitly confirmed physical block-device backend, and a local web interface with file editing, commits and card push are implemented and tested. A post-implementation hardening audit added file-mode lock ownership for the full store/remote lifecycle, stricter raw first-publication recovery, block-container bounds/allocation/drift validation, re-probed device identity with fail-closed OS probes, and target preflight before credential enrollment output. The on-card format is still early and has not had an independent security audit; see [SECURITY.md](SECURITY.md) for the non-independent self-audit and residual risks. Physical device mode is opt-in and uses best-effort OS safety probes; automated tests cover refusal paths and image-backed block containers only, with no destructive physical-device test. A Git-like interactive `frage shell` is implemented with local/card prompt context, builtins, history, tab completion, scripted and one-shot execution with `;`/`&&`/`||` control flow and JSON Lines `--json`, destructive-command confirmation, `serve --foreground` opt-in, interactive credential prompt unlock, and an in-memory credential cache with idle expiry. A PC-side card watcher (`frage watch`) and per-user login autostart entry (`frage autostart install`) can open an interactive `frage shell` in a new terminal when a Frage card is inserted; this works without Windows removable-media autorun and does not provide a native GUI. See [Limitations](#limitations) and [ROADMAP.md](ROADMAP.md) for the remaining hardening and CLI roadmap gaps.

## What works

- **Local repository on the PC SSD**
  - Encrypted object store (blobs, trees, commits) under `.frage/OBJECTS/`.
  - Local state in `.frage/STATE.FRAGE`: HEAD, branches, tags, index, remotes, pull requests.
  - Plaintext working tree on the PC.
  - Status, staging (files, directories, deletions), commits, history, show, diffs, branches, switching, tags, restore, file-level three-way merge and linear branch rebase, plus interactive merge/rebase conflict resolution with persisted encrypted pending state, conflict markers, `--continue` and `--abort`.
- **Card remote**
  - File-mode repository at `<card>/FRAGE/` using full-word layout names; raw-image mode (`FRAGEIMG1`) storing the same encrypted card tree inside one container file; or a seekable fixed-block container (`FRAGEBLK1`) stored as a regular file (optionally preallocated at a fixed capacity) or on an explicitly confirmed whole physical device.
  - File-mode locking: `initialize` and `open` acquire `<FRAGE>/.FRAGE.lock` and keep it for the lifetime of the `CardStore`; `CardRemote` retains that lock, and remote check/compact/rotate reuse the already-open store's lock instead of acquiring a second one. Same-thread nested opens are reentrant; another thread/process conflicts. `format` preflights file/raw/block targets before prompting for or displaying credentials.
  - Raw-image card mode (`frage format card.FRAGE.img --mode raw`): commands extract the image to a private temporary directory and atomically replace the image only after a successful validated mutation; directories, existing files and device-looking paths are refused. Mutations hold a sidecar `.FRAGE.lock`, write a durable export journal, verify the temporary image and read back the promoted image, and keep a `.bak` copy until verification succeeds; the next open rolls back or completes an interrupted export. A new export is a first publication: if the target or `.bak` appears unexpectedly before promotion, export/recovery refuses untouched rather than overwriting it.
  - Block-container mode (`frage format card.FRAGE.blk --mode block [--preallocate-mib N]`): 4096-byte encrypted blocks with dual checksummed/authenticated superblocks, an authenticated encrypted block index, a write-ahead journal, per-block AEAD AAD bound to container UUID/block ID, and reuse of unchanged/freed blocks. Before extraction, payload/index bounds are validated, block references must be unique (including envelope chains) and allocated/index blocks must be disjoint; open/persist fail closed on corrupt index/data or same-generation authenticated payload drift instead of silently falling back. Without `--preallocate-mib` the file grows on demand; with it the file has a fixed capacity (file length preallocated to that size) and mutations that exceed capacity are rejected while the previous generation is retained. A sidecar lock is held during operations.
  - Device mode (`frage format \\.\PhysicalDrive1 --mode device --preallocate-mib N` on Windows; existing `/dev/...` block devices on Unix): explicit opt-in only. It refuses plain files, directories, `PhysicalDrive0`, mounted volumes/filesystems, unknown geometry, existing `FRAGEBLK1` containers, and non-blank data unless `--force-claim` is also passed. It displays probed model/serial/size and requires the exact typed token `FRAGE-DEVICE <normalized_path> <size_bytes> <fingerprint>` via prompt, `--confirm-device` or `FRAGE_DEVICE_CONFIRM`; the token is authorized before TOTP enrollment output. Device identity is re-probed and must match before device reads/writes/publication. Windows volume-enumeration/extent-open errors and unreadable Unix `/proc/mounts` fail closed. These checks are conservative best-effort OS probes, not a substitute for operator care; model/serial may be reported as `unknown` when an OS query cannot supply them while size/geometry/mounted checks refuse errors; no destructive physical-device validation is performed by automated tests.
  - Content chunk deduplication: blobs of 64 KiB or larger are split into fixed 64 KiB chunks stored once by content-addressed chunk ID, with a blob manifest mapping each blob to its ordered chunk list.
  - Clone, push, pull and sync with read-back verification before publishing new metadata/superblocks.
  - Cooperative cross-process sidecar locks for file, raw-image, block-container and device-card operations (stale-lock reclaim, same-thread reentrancy, conflict/error reporting). Locks are cooperative, not mandatory OS byte-range locks, so do not bypass them with other tools.
  - New content segments are staged as `.FRAGE.part` and removed on a failed push; stale partials from an interrupted push are cleaned up by the next successful validation.
  - Fast-forward enforcement, divergent-branch rejection, and PR revision-conflict rejection by default; `push --force` / `pull --force` reconcile diverged or ahead branches (tags stay immutable and the checked-out branch is never deleted by a forced pull).
  - Card rollback detection: each local repository records the highest card generation seen per card path and refuses an older generation unless `--accept-rollback` is passed.
  - Branch and tag deletion propagation: local deletions are queued as pending intents, published as card tombstones, and applied by other clones; recreating a ref cancels its pending deletion and clears the card tombstone. `push --force` resolves a branch deletion conflict by removing the card branch and recording a tombstone at the card's actual commit.
  - Card compaction (`frage compact <card>`): verifies the whole card strictly, rewrites objects reachable from branches, tags and merged pull requests into fresh segments, publishes a new metadata generation, and removes old metadata generations, unreferenced segments and stale partials. Add `--keep-previous` to retain the immediately previous generation and its segments so `recover` can roll back one generation.
  - Local object-store compaction (`frage compact --local`): verifies live objects and removes local objects unreachable from branches, tags, merged PR merge commits and the index (staged blobs are kept).
- **Pull requests and reviews**
  - Local PR records with open/merged/closed state, comments, reviews (`approved`, `changes_requested`, `commented`), merge and close.
  - Synced through card metadata using a per-PR revision counter.
- **Security and corruption defense**
  - Argon2id passphrase KDF, XChaCha20-Poly1305 AEAD, BLAKE3 subkeys, per-object keyed hashes under a stable repository object-ID key.
  - TOTP second factor (RFC 6238) and per-PC hashed local sessions.
  - Dual key envelopes and dual superblocks with one-copy fallback for opening; strict `check` verifies both copies.
  - Envelope credential slots: primary passphrase, per-device passphrase slots, recovery-code slots (unlock without TOTP) and short-lived one-time device enrollment invites; legacy envelopes without the new optional fields still load.
  - Recovery codes (`FRAGE-REC-<8hex>-<40hex>`), reuse until rotated, passphrase change (rewrap same data key with fresh salt, preserving device/recovery/TOTP material) and recovery-code passphrase reset.
  - Device enrollment: an already-authorized device creates a short-lived one-time invite (`FRAGE-ENROLL-<16hex>-<40hex>`); another PC claims it, chooses a device passphrase, gets the data key/TOTP secret, adds its own slot to the card envelope and clones with the same data key. Device slots can be listed and revoked.
  - Full data-key rotation (`frage rotate-key [<path>]`): requires the current passphrase/device credential + TOTP, generates a fresh random data key, preserves the stable object/chunk/manifest ID key by sealing it under the new data key, and re-encrypts stored data under the new key. Local rotation re-encrypts local objects, encrypted state and envelope; card rotation rewrites direct objects, chunked-blob manifests, all referenced content chunks, metadata and superblocks into fresh segments/generation. Optional `FRAGE_NEW_PASSPHRASE` sets a new primary passphrase (the current one is kept if unset). Object/chunk/manifest IDs, branches, tags, pull requests and the TOTP secret are preserved; existing device slots, recovery codes and pending enrollment invites are cleared and become invalid.
  - `recover` falls back to the newest metadata generation whose referenced objects all verify, repairs both metadata copies, both superblocks and a missing/corrupt key-envelope copy.
- **Local web interface**
  - Read-only overview, commits, commit detail with diff, tree/blob browser, branches, tags and pull request pages.
  - Session-cookie authentication using local-PC session tokens; one-time login URL printed by `frage serve`.
  - Optional `--allow-write` enables PR comment, review, merge and close actions, creating/overwriting and deleting working-tree files, staging, committing, and pushing to the configured card remote, all through CSRF-protected forms. Pushes from the web server use the unlocked local data key, so the server never stores the passphrase or TOTP secret. Repository paths are normalized and `.frage/` metadata is never editable from the browser; binary/large files stay CLI-only.
- **Interactive shell (`frage shell`)**
  - Git-like REPL with local repository, file/raw/block/device card context detection, context-aware prompt (`frage> `, `frage [name] branch> `, pending merge/rebase indicator, `frage [name] card> `), builtins (`help`, `clear`, `pwd`, `context`, `open`/`use`/`cd`, `close`, `lock`, `exit`/`quit`, Ctrl+D), and tab completion for commands, branches, tags and paths.
  - Exposes all non-blocking CLI commands with the same parser semantics; `serve` is refused with a hint to run it in a separate terminal unless the explicit `serve --foreground` opt-in is used, and nested `shell` is rejected. Bare `branch`, `tag`, `remote` and `pull-request` list entries like Git. Context-aware path injection targets commands at the open local repository or card; local-only commands require a local context or explicit `--repository`.
  - Command lines support `;` (always continue), `&&` (run on success) and `||` (run on failure) chains outside quotes/comments; intermediate failures are reported to stderr and the line's exit status follows the last executed segment. Scripted/non-TTY input reads line-by-line without prompts or history, stops at the first failure unless `--continue-on-error` is passed, and exits nonzero on failure. Repeatable `--command`/`-c` runs one-shot commands. `--json` (non-interactive modes) emits one JSON Lines record per executed segment with `command`, `ok`, `stdout`, `stderr` and optional `error`; command stdout/stderr are captured instead of printed raw. `init`, `format` and `clone` adopt the resulting repository/card as context on success.
  - Destructive commands (`format`, `rotate-key`, `compact`, `recover`, `push --force`, `pull --force`, `sync --force`, `device revoke`) require typed confirmation unless `--yes` or `FRAGE_SHELL_YES` is set; non-TTY runs fail clearly without it.
  - Interactive line editing/history uses `rustyline`; history defaults to the local state directory (`shell_history`), honors `FRAGE_HISTORY_FILE`/`FRAGE_SHELL_NO_HISTORY`/`--no-history`, is created user-only on Unix, and excludes commands carrying recognized secrets (recovery/enrollment/device prefixes, credential environment names, common secret assignments, sensitive flag names, PEM markers and well-known token prefixes). Piped and one-shot modes never load or write history.
  - When no environment or cached credentials are available, an interactive shell prompts once per local context for the passphrase and current TOTP (hidden input) so the prompt can show the branch and pending state immediately; interactive editing/history/prompt refresh is covered by an automated `portable-pty` test as well as unit tests.
  - In-memory credential cache holds passphrase/TOTP values in zeroizing strings only for the active context, expires after idle `FRAGE_SHELL_UNLOCK_TTL` seconds (default 900; 0 disables caching), caps cached TOTP validity at 20 seconds without extending on read, clears on context switch/`close`/`lock` and after credential-changing commands, and is disabled for mixed-target commands (`push`, `pull`, `sync`, `clone`, `format`, `init`) or commands aimed at another path. Nothing is persisted to disk or added to process arguments.
- **Automatic card watcher and login autostart (`frage watch`, `frage autostart`)**
  - `frage watch` polls removable drives on Windows (`GetDriveTypeW` removable drives) or common mount directories on Unix, plus any explicit `--root <path>` test/extra roots. It detects file-mode card directories containing `FRAGE/ENCRYPTION_KEY_A.FRAGE` or `ENCRYPTION_KEY_A.FRAGE`, and raw/block image files whose first 9 bytes are `FRAGEIMG1`/`FRAGEBLK1`, ignoring symlinks and other files.
  - Each detected card is launched once per insertion by spawning `frage shell <card>` in a new terminal (new console on Windows; available terminal emulator on Unix, overridable with `FRAGE_TERMINAL`). The watcher tracks seen card paths and re-arms after a card disappears, so removing and reinserting the card opens the shell again. `--once` scans/launches once and exits; `--dry-run` prints what would launch without opening windows; `--quiet` suppresses routine status lines.
  - `frage autostart install` writes a per-user login entry invoking the current executable with `watch --quiet` (Windows Startup `.cmd`, Linux XDG `frage-watch.desktop`, macOS LaunchAgent plist); `status` reports whether it exists and `uninstall` removes it. `FRAGE_AUTOSTART_DIR` overrides the target directory for tests/portable setups. No elevation/admin rights, card execution or credential storage is involved; the shell still prompts for passphrase/TOTP interactively.

## Quick start

```powershell
# Build
cargo build

# Initialize a card repository (prints the TOTP secret/URI once and asks for a code)
cargo run -- format E:\ --mode file

# Other storage modes:
cargo run -- format E:\card.FRAGE.img --mode raw
cargo run -- format E:\card.FRAGE.blk --mode block                      # auto-growing
cargo run -- format E:\card.FRAGE.blk --mode block --preallocate-mib 64  # fixed capacity
# Explicit physical device mode (Windows example; exact typed confirmation token required):
cargo run -- format \\.\PhysicalDrive1 --mode device --preallocate-mib 64

# Clone the card onto this PC
cargo run -- clone E:\ C:\work\my-project

# Or initialize a PC-only repository
cargo run -- init C:\work\local-project
```

Daily workflow inside a local repository (or pass `--repository <path>`):

```powershell
frage status
frage add .
frage commit --message "first change"
frage log
frage diff
frage branch create feature
frage switch feature
frage add feature.txt
frage commit --message "feature work"
frage switch main
frage merge feature
frage push
```

Interactive merge/rebase conflict resolution:

```powershell
# On conflict, text files get <<<<<<< HEAD / ======= / >>>>>>> markers and exits nonzero.
frage merge feature
# Edit the conflicted files, stage resolutions, then finish or cancel:
frage add conflicted.txt
frage merge --continue
frage merge --abort

frage rebase main
frage add conflicted.txt
frage rebase --continue
frage rebase --abort
```

Pull requests:

```powershell
frage pull-request create --source feature --target main --title "Add feature" --description "Details"
frage pull-request list
frage pull-request show 1
frage pull-request comment 1 --message "Looks good"
frage pull-request review 1 --approve --message "LGTM"
frage pull-request merge 1
frage pull-request close 2
```

Card verification, recovery and compaction:

```powershell
frage check E:\
frage recover E:\
frage compact E:\
frage compact E:\ --keep-previous
frage compact --local
```

Recovery codes, passphrase change and device enrollment:

```powershell
# Generate recovery codes on the card (or omit E:\ / pass --repository for a local repo):
frage recovery generate E:\ --count 6
frage recovery unlock E:\ --code FRAGE-REC-xxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
frage recovery totp E:\ --code FRAGE-REC-xxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# Change passphrase with old passphrase + TOTP, or reset it with a recovery code:
frage passphrase change E:\
frage passphrase reset E:\ --recovery-code FRAGE-REC-...

# Rotate the data key and re-encrypt existing data (card, then local repo if desired):
frage rotate-key E:\
$env:FRAGE_NEW_PASSPHRASE = "new card passphrase 123"; frage rotate-key E:\
frage --repository C:\work\my-project rotate-key

# Enroll another PC from the card:
frage device invite E:\ --label laptop-2 --ttl 600
frage clone E:\ C:\work\my-project-2 --enroll FRAGE-ENROLL-...
frage device list E:\
frage device revoke E:\ <device-slot-id>

# Clone using a recovery code instead of passphrase + TOTP:
frage clone E:\ C:\work\my-project-recovered --recovery-code FRAGE-REC-...
```

Web interface:

```powershell
frage --repository C:\work\my-project serve --port 7070
# Open the printed one-time login URL in a browser.

# Enable pull request actions, file editing, commits and push from the browser:
frage --repository C:\work\my-project serve --port 7070 --allow-write
```

Interactive shell:

```powershell
# Open a local repository or card directly, or start with no context:
frage shell C:\work\my-project
frage shell E:\
frage shell

# Example session with a local repository context:
frage> open C:\work\my-project
Opened local repository [my-project] at C:\work\my-project.
frage [my-project] main> status
frage [my-project] main> add .
frage [my-project] main> commit -m "first change"
frage [my-project] main> branch
frage [my-project] main> branch create feature
frage [my-project] main> switch feature
frage [my-project] feature> log --all --limit 5
frage [my-project] feature> check
frage [my-project] feature> lock
frage [my-project] feature> exit

# Card context prompt and card-targeted commands:
frage> open E:\
Opened card repository [sd card] at E:\.
frage [sd card] card> check
frage [sd card] card> device list
frage [sd card] card> close

# Non-interactive piped script (no prompts/history; stops on first error unless --continue-on-error):
@"
status
add .
commit -m "from script"
"@ | frage shell --repository C:\work\my-project

# Repeatable one-shot commands:
frage shell C:\work\my-project -c "status" -c "branch" -c "compact --local --yes"

# Control flow, JSON Lines output for automation, and explicit foreground serving:
frage shell C:\work\my-project -c "status && branch feature || log --limit 5"
frage shell C:\work\my-project --json -c "status" -c "log --limit 5"
frage shell C:\work\my-project -c "serve --foreground --port 7070"
```

Automatic open on card insertion:

```powershell
# Explicit test/extra root scan without touching real drives:
frage watch --root E:\ --once --dry-run

# Watch removable drives (poll every 2 seconds by default), or scan once:
frage watch
frage watch --once
frage watch --root C:\path\to\card-container --interval 5

# Start the watcher automatically at this user's login (no admin rights):
frage autostart install
frage autostart status
frage autostart uninstall
```

Windows does not run applications or installers from inserted removable media, so `frage watch` is a per-user background process (started at login by `frage autostart install`) rather than removable-media autorun. When a card appears it opens a new terminal running `frage shell <card>`; the shell prompts for credentials normally. There is no native GUI or tray app.

Shell builtins are `help [command]`, `clear`, `pwd`, `context`, `open <path>`/`use`/`cd`, `close`, `lock`, `exit`/`quit`, and Ctrl+D. The shell understands quoted arguments and Windows paths, accepts `-m`/`--message` as defined by the normal CLI, and treats bare `branch`, `tag`, `remote` and `pull-request` as their `list` subcommands. Command lines support `;`, `&&` and `||` chains outside quotes/comments; `--json` requires `-c`/piped input and emits JSON Lines records. Destructive commands prompt for `yes` on a TTY unless `--yes` or `FRAGE_SHELL_YES=1` is given; piped/non-TTY scripts must opt in with `--yes`/`FRAGE_SHELL_YES`. `serve` inside the shell is refused unless `serve --foreground` is passed, `watch` is refused inside the shell because it is a long-running background command, and nested `shell` is intentionally refused; normal CLI `frage serve` is unaffected.

Automation environment variables: `FRAGE_PASSPHRASE`, `FRAGE_TOTP`, `FRAGE_NEW_PASSPHRASE` (new passphrase for change/reset/enrollment; for `rotate-key`, omitting it keeps the current passphrase while still rotating the data key), `FRAGE_RECOVERY_CODE`, `FRAGE_ENROLLMENT_CODE`, `FRAGE_AUTHOR`, `FRAGE_STATE_DIR` (local state directory, including default shell history), `FRAGE_DEVICE_CONFIRM` (exact typed physical-device confirmation token; equivalent to global `--confirm-device`), `FRAGE_LOCK_TIMEOUT_MS` / `FRAGE_LOCK_STALE_SECS` (sidecar lock wait and stale-reclaim thresholds), watcher controls `FRAGE_AUTOSTART_DIR` (override the per-user autostart entry directory) and `FRAGE_TERMINAL` (Unix terminal emulator to invoke for launched shells), and shell controls `FRAGE_SHELL_UNLOCK_TTL` (credential-cache idle seconds, default 900, `0` disables caching), `FRAGE_SHELL_YES` (confirm destructive shell commands without prompting), `FRAGE_SHELL_NO_HISTORY`, and `FRAGE_HISTORY_FILE`. Without `FRAGE_PASSPHRASE`/`FRAGE_TOTP` (or the relevant code variable), the CLI prompts on the terminal (hidden input). Device mode still requires explicit confirmation; `FRAGE_DEVICE_CONFIRM` does not bypass any refusal.

## Command reference

| Command | Purpose |
|---|---|
| `frage version` | Print version |
| `frage format <path> --mode file|raw|block|device [--preallocate-mib N] [--force-claim]` | Initialize an encrypted card repository at `<path>/FRAGE` (file), a single raw image file (raw), a seekable block container file with optional fixed capacity (block), or an explicitly confirmed physical block device requiring fixed capacity (device). `--force-claim` is device-only; `--preallocate-mib` is valid only for block/device. Global `--confirm-device <token>` (or `FRAGE_DEVICE_CONFIRM`) supplies the exact device confirmation token |
| `frage init <path>` | Initialize a local PC repository at `<path>` |
| `frage clone <card> <destination> [--recovery-code <code>] [--enroll <invite>]` | Clone card repository into a local PC repository and configure remote `sd`; optionally clone with a recovery code or claim a device enrollment invite |
| `frage unlock <path>` | Unlock a card and create a local PC session |
| `frage recovery generate [<path>] [--count N]` | Generate new recovery codes on a card or local repository (invalidates all old codes in that envelope) |
| `frage recovery unlock <path> --code <code>` | Verify a recovery code against a local repository or card |
| `frage recovery totp [<path>] [--code <code>]` | Show the TOTP secret/URI after unlocking with a recovery code |
| `frage passphrase change [<path>]` | Rewrap the primary passphrase slot with a fresh KDF salt using old passphrase + TOTP |
| `frage passphrase reset [<path>] --recovery-code <code>` | Reset the primary passphrase using a recovery code (no TOTP required) |
| `frage rotate-key [<path>]` | Rotate the repository data key and re-encrypt existing local objects/state or card objects/chunks/manifests/metadata under a fresh key; requires current passphrase/device credential + TOTP, keeps current passphrase unless `FRAGE_NEW_PASSPHRASE` is set, preserves object IDs/refs/PRs/TOTP secret, and clears device slots, recovery codes and pending enrollment invites |
| `frage device invite <card> --label <label> [--ttl seconds]` | Create a short-lived one-time device enrollment invite on a card |
| `frage device list <card>` | List device slots, recovery slots and pending enrollment invites |
| `frage device revoke <card> <slot-id>` | Remove one device credential slot from the card envelope |
| `frage check <path>` | Strict verification of a local repository or card repository |
| `frage recover <path>` | Repair a card to its newest valid metadata generation |
| `frage compact [<path>] [--local] [--keep-previous]` | Rewrite reachable card objects into fresh segments and delete old metadata generations/unreferenced segments; `--keep-previous` retains one prior generation for recovery; `--local` compacts the local PC object store |
| `frage status` | Show branch, HEAD, staged/unstaged/untracked changes |
| `frage add <paths...>` | Stage files, directories or deletions |
| `frage commit --message <text>` | Commit the current index |
| `frage log [reference] [--all] [--limit N]` | Show commit history |
| `frage show <reference>` | Show one commit |
| `frage diff [first second]` | Working diff, or diff between two revisions |
| `frage branch list` / `create <name> [--start ref]` / `delete <name>` | Manage branches |
| `frage switch <name>` | Switch branch and materialize its files |
| `frage tag list` / `create <name> [target]` / `delete <name>` | Manage tags |
| `frage restore <paths...>` | Restore tracked paths from HEAD |
| `frage merge <source> [--target <branch>]` / `frage merge --continue` / `frage merge --abort` | Fast-forward or file-level three-way merge into target (default: current branch); conflicts on a checked-out target leave conflict markers and encrypted pending state for `--continue`/`--abort` |
| `frage rebase <upstream>` / `frage rebase --continue` / `frage rebase --abort` | Replay current branch's linear commits onto `<upstream>` (fast-forwards if behind); conflicts leave partial rebased worktree with markers and pending state for `--continue`/`--abort` |
| `frage remote add <name> <card-path>` / `list` / `remove <name>` | Manage card remotes |
| `frage push [remote] [--accept-rollback] [--force]` | Push objects, branches, tags, deletions and PR records to a card (`--force` overwrites divergent card branches and resolves branch deletion conflicts) |
| `frage pull [remote] [--accept-rollback] [--force]` | Fetch objects, fast-forward branches, apply branch/tag deletions and merge PR revisions from a card (`--force` resets local ahead/diverged branches to card refs) |
| `frage sync [remote] [--accept-rollback] [--force]` | Pull, then push |
| `frage pull-request create/list/show/comment/review/merge/close` | Manage pull requests |
| `frage serve [--port 7070] [--allow-write] [--foreground]` | Serve the local web interface on `127.0.0.1` (`--foreground` is the explicit shell-safe opt-in; normal CLI serving is already foreground) |
| `frage shell [<path>] [--repository <path>] [-c/--command <line>]... [--continue-on-error] [--no-history] [--yes] [--json]` | Start the interactive Git-like shell, or run scripted/one-shot shell commands; supports `;`/`&&`/`||` chains, JSON Lines script output, `serve --foreground` opt-in and refuses nested `shell` and `watch` |
| `frage watch [--root <path>]... [--interval seconds] [--once] [--dry-run] [--quiet]` | Watch removable drives (or explicit roots) for file/raw/block Frage cards and open `frage shell <card>` in a new terminal once per insertion |
| `frage autostart install|status|uninstall` | Manage the per-user login autostart entry that runs `frage watch --quiet` |

All commands use full names; there are no shortened aliases.

## Storage layout

Local PC repository:

```text
<worktree>/
  .frage/
    ENCRYPTION_KEY_A.FRAGE
    ENCRYPTION_KEY_B.FRAGE
    STATE.FRAGE
    OBJECTS/<first-two-hex>/<object-id>.FRAGE
  <working tree files>
```

`.frage/` is excluded from worktree scans. Key material is encrypted inside authenticated envelopes; object files and local state are encrypted/authenticated; the working tree itself is plaintext on the PC.

Card repository (file mode):

```text
<card>/
  FRAGE/
    ENCRYPTION_KEY_A.FRAGE
    ENCRYPTION_KEY_B.FRAGE
    SUPERBLOCK_A.FRAGE
    SUPERBLOCK_B.FRAGE
    METADATA_LOG/
      000000.FRAGE          (empty initial placeholder)
      00000002.FRAGE        (one encrypted metadata snapshot per push)
      ...
    METADATA_MIRROR/
      000000.FRAGE
      00000002.FRAGE
      ...
    CONTENT_SEGMENTS/
      00000000.FRAGE        (append-only encrypted object records)
      00000001.FRAGE.part   (temporary staging name used during a push)
      ...
```

- Metadata is written **twice** (log + mirror) and each superblock slot points at the current generation.
- Content is stored **once** per object or content chunk in encrypted segment records; segments are append-only and roll to a new file before exceeding 512 MiB. Segments are written to `<id>.FRAGE.part`, read-back verified, then renamed to `<id>.FRAGE` before metadata publication.
- **Chunk deduplication:** blobs of at least 64 KiB (`CHUNK_SIZE`) are split into fixed 64 KiB chunks (the final chunk may be shorter). Each chunk has a keyed BLAKE3 content ID and is stored once per card; a blob manifest records the ordered chunk IDs and total length. Identical chunks shared between pushes or blobs are uploaded once (`Chunks pushed` / `Chunks reused` in push output). Small blobs, commits, trees and tags remain direct objects. Manifest lengths, chunk references, chunk IDs, reconstructed blob IDs and unreferenced chunks are all validated by open/check/recover; recovery verifies chunks and reconstructed manifests before accepting a generation. Compaction rewrites only manifest-referenced chunks and prunes chunks belonging to unreachable manifests.
- **Raw-image mode (`FRAGEIMG1`):** `--mode raw` stores the exact same encrypted repository tree (`ENCRYPTION_KEY_*.FRAGE`, superblocks, metadata copies and content segments) inside one container file. Opening the image validates its header/end markers and entry paths, extracts it to a private temporary directory, and runs the normal card code. Mutating commands hold sidecar `<image>.FRAGE.lock`, write a durable `<image>.journal`, export the updated tree to a sibling temporary file, sync and read-back verify it, move the previous image to `<image>.bak`, promote the temporary image, verify the promoted file, and only then remove `.bak` and the journal. An interrupted export is completed or rolled back deterministically from the journal on the next open. Raw mode refuses directories and device namespaces (`\\.\`, `\\?\GLOBALROOT`, `/dev/`) and never overwrites an existing path during `format`. Per-file AEAD/object verification still applies after extraction. The image is still a whole-file container: each mutation writes a full replacement image, so it needs free space roughly equal to the card tree.
- **Block container (`FRAGEBLK1`):** a regular file or explicitly confirmed physical device made of 4096-byte blocks. Blocks 0/1 are dual checksummed superblocks carrying an authenticated encrypted payload (generation, capacity, high-water mark, envelope-block pointers, index pointers/hash); blocks 2..9 are a write-ahead journal; blocks 10+ hold encrypted data chunks, encrypted index chunks and plaintext checksummed key-envelope bootstrap blocks. Entry metadata (relative paths, kinds, sizes, hashes, ordered block lists) is encrypted in the index; file data blocks are AEAD-encrypted with AAD binding container UUID and allocated block ID, and index/superblock/journal records use data-key-derived subkeys with their own AAD. Unchanged files retain their allocated blocks, so a mutation writes only changed data blocks, a new index and new superblock/journal metadata; freed blocks are reused. Opening verifies the best superblock, replays a valid newer journal or discards stale/invalid journal state, and refuses wrong keys/tampered blocks. `--preallocate-mib` gives a fixed block capacity and extends the file to that length; exceeding capacity rejects the mutation and leaves the previous generation intact. Without it the container grows on demand. A sidecar lock protects regular-file containers.
- **Explicit device mode:** opens a `FRAGEBLK1` container directly on an approved whole block device using the same block format and journal. `--mode device` requires `--preallocate-mib`; the device must be a Windows `\\.\PhysicalDriveN` with `N > 0` or an existing Unix `/dev/` block device, not mounted, not an existing `FRAGEBLK1` container, and blank unless `--force-claim` is given. The operator confirms the exact token derived from normalized path, size and model/serial fingerprint. Device locks live in the per-user temp directory (hashed device path). Device mode is experimental/best-effort and has not been validated on physical hardware in this project's automated suite.
- The card is passive storage: no daemon, working tree or session token ever lives there.

## Data model and sync semantics

- Object IDs are 20-byte keyed BLAKE3 hashes of a kind marker plus object bytes under a stable per-repository object-ID key; object kind is encoded in both the local object file and the encrypted payload. Rotated envelopes store that object-ID key sealed under the current data key, while legacy envelopes derive it from the data key, so object, chunk and manifest IDs survive data-key rotation.
- Local state is an encrypted MVCC-style snapshot file: every mutating operation loads state, applies changes and writes the updated state durably under a `frage/local-state/v1` subkey with repository-bound AAD. Branches/tags/PRs are metadata refs, not content.
- Push validates branch fast-forwards/divergence, branch/tag deletion conflicts and PR revisions **before** writing new segments. It uploads only objects reachable from local branches, tags and merged PR merge commits, so loose local objects from deleted or abandoned history are not re-uploaded. It then cleans stale `.part` files, streams new objects into staged `.part` segments, verifies each segment by read-back, renames the verified segments to their final names, writes both metadata copies, verifies both, and finally writes both superblocks and verifies the best generation.
- If a push fails before metadata publication, the staging guard removes the `.part` files and any segments already renamed for that push, and the card snapshot remains unchanged. If metadata publication itself fails after the guard is disarmed, unreferenced final segment files can remain until the next successful `frage compact`.
- **Rollback detection:** local state stores the highest card generation seen for each canonical card repository path. Clone, pull and push update this baseline. If the card's generation is lower than the baseline, pull/push/sync refuse with a rollback error unless `--accept-rollback` is passed; accepting resets the baseline to the older generation. This baseline is per local repository and path, so a fresh clone (or a deleted local state) cannot detect a rollback that happened before it cloned.
- **Branch/tag deletions:** deleting a local branch/tag records a pending `RefTombstone { commit, deleted_at }` in local state. On push, the deletion is applied to card metadata only if the card ref still points at that same commit; otherwise push rejects it as a deletion conflict unless `--force` is used. With `--force`, a branch deletion conflict removes the card branch and records a card tombstone holding the card branch's actual commit. The card records `deleted_branches`/`deleted_tags` tombstones. On pull, matching local refs are removed (a conflicting deletion is refused by default; `--force` deletes the local branch unless it is checked out, in which case pull still fails) and the card tombstone is recorded for other clones. Recreating a ref locally cancels the pending deletion; pushing the recreated ref clears the corresponding card tombstone.
- **Force sync (`--force`):** `push --force` overwrites diverged or card-ahead local branches on the card and resolves database branch deletion conflicts using the card's actual commit in the tombstone; `pull --force` resets local ahead or diverged branches to card refs. Forced pull still refuses a dirty worktree and never deletes the checked-out branch. Tags remain immutable and never force-move.
- **Compaction:** `frage compact <card>` first requires strict verification to pass (both key-envelope copies, both superblocks, both metadata copies and every referenced object), so a damaged card is left byte-for-byte untouched. It computes the objects reachable from branches, tags and merged PR merge commits; objects left behind by deleted branches/tags are dropped. Reachable objects are streamed into fresh staged `.part` segments, verified, promoted, and published as a new metadata generation; only after publication are old metadata generations, unreferenced segments and stale `.part` files deleted. A crash before publication leaves the old generation intact (staged segments are cleaned by the guard); a crash during cleanup leaves extra old files that the next compaction removes. Compaction raises the card generation, so PCs pull it normally. By default it keeps only the compacted metadata generation, so later `recover` can fall back only to that generation and later ones, not to pre-compaction history; `--keep-previous` retains the immediately previous metadata generation and all segments it references so `recover` can roll back one generation (at the cost of retaining those segments' space until the next compaction). `frage compact --local` verifies every live local object and deletes local encrypted objects unreachable from branches, tags, merged PR merge commits and the index (so staged-but-uncommitted blobs are preserved).
- Pull fetches missing objects, accepts card branch fast-forwards, keeps local-ahead branches, refuses diverged branches (unless `--force`, which resets them to the card ref), merges tags, applies branch/tag deletions, and updates PRs by revision.
- PRs sync through the encrypted metadata snapshot. A PR revision is incremented on every local change. Same-revision differing content is rejected on both push and pull; newer revisions win on pull, and push rejects local PRs older than the card. There is no automatic three-way merge of PR comments/reviews.
- **Merge:** file-level three-way merge. Paths changed on only one side take that side, identical changes merge cleanly, and fast-forwards/up-to-date cases are handled first. With the atomic `merge_branches` API and PR merges, conflicts are reported without changing branches or the worktree. The CLI uses the interactive variant: if the target branch is checked out and conflicts remain, cleanly merged files are applied and each conflicted text file is written with `<<<<<<< HEAD` / `=======` / `>>>>>>> <source-branch>` markers. Binary conflicts (NUL or non-UTF-8) cannot carry text markers and fall back to the ours bytes (or theirs when ours is absent), but the path still requires an explicit `frage add` to resolve. The pending merge is persisted in encrypted local state; while pending, `commit`, branch operations, further merge/rebase and card pull/push are refused. Stage each resolved path with `frage add <path>` (a deletion is resolved by removing the file and staging it), then `frage merge --continue` creates the merge commit, or `frage merge --abort` restores the target tree and clears the pending state. Merging into a branch that is not checked out stays atomic and never writes markers or pending state.
- **Rebase:** `frage rebase <upstream>` fast-forwards when the current branch is behind `upstream` and is a no-op when it already contains it. Otherwise it replays the current branch's linear commits not reachable from `upstream` in order onto the `upstream` tip using the same file-level three-way merge, preserving each commit's author, message and timestamp and writing new commit IDs. The CLI uses the interactive variant: a conflict stops with marker files in the worktree and a pending rebase persisted in encrypted state, while the branch ref stays at its original tip. `frage rebase --continue` commits the resolved current step and keeps replaying subsequent commits (stopping again if a later commit conflicts); only a fully completed rebase moves the branch ref and clears pending state. `frage rebase --abort` restores the original branch tip's tree and clears markers. Merge commits in the replayed range and dirty worktrees are rejected, and the same pending-state guards block other mutating commands and card sync until the rebase is finished or aborted.

## Authentication and crypto

```text
Passphrase ──Argon2id──► key-encryption key ──► unwrap data key
                                                   │
                                                   └─► decrypt TOTP secret ──► verify current code
                                                                                    │
                                                                                    ▼
                                                                       create local PC session
```

| Purpose | Algorithm / rule |
|---|---|
| Passphrase KDF | Argon2id, 64 MiB, 3 passes, 1 lane (default) |
| Key wrapping / AEAD | XChaCha20-Poly1305 |
| Subkey derivation | BLAKE3 `derive_key` with purpose-specific labels |
| Object IDs | 20-byte keyed BLAKE3 under a stable object-ID key sealed in rotated envelopes (legacy envelopes derive it from the data key) |
| TOTP | RFC 6238 HMAC-SHA1, 6 digits, 30 seconds, ±1 step window |
| Session token | 256-bit random token; only BLAKE3 hash persisted in the PC state directory |

- **Data at rest** is encrypted under a random data key. The passphrase (or device credential) unwraps that key.
- **TOTP is a second factor** for unlocking on a PC and enrolling another PC. It is not a static encryption key and is not an offline encryption factor: someone who knows the passphrase and bypasses this CLI could unwrap the data key.
- **Credential slots:** the key envelope holds the primary passphrase-wrapped data key plus optional device slots, recovery-code slots and pending enrollment grants. Each slot has its own Argon2id salt and AAD-bound wrapped data key; device slots require TOTP after unwrap, recovery slots do not. Legacy envelopes without these fields still load.
- **Recovery codes** are `FRAGE-REC-<8 hex id>-<40 hex secret>`. They are reusable until you generate a replacement set (which immediately invalidates all old codes in that envelope). A recovery code unlocks without TOTP and can reset the primary passphrase or reveal the TOTP secret; it does not rotate the data key.
- **Device enrollment:** an existing passphrase/device credential + TOTP creates a short-lived one-time invite `FRAGE-ENROLL-<16 hex id>-<40 hex secret>`. The new PC claims it with its own new device passphrase, receives the existing data key and TOTP secret, adds a device slot to the card envelope and clones with the same data key. Invites expire and are consumed atomically from the envelope; old/reused codes are rejected.
- **Passphrase change** rewraps the same data key under a new primary passphrase and fresh KDF salt while preserving device slots, recovery codes and the TOTP secret. It does not rotate the data key or re-encrypt existing objects/metadata.
- **Data-key rotation** (`frage rotate-key`) replaces the random data key and re-encrypts existing data. It requires a current passphrase or device credential plus TOTP to open the target, generates a fresh random data key, wraps it under the current passphrase unless `FRAGE_NEW_PASSPHRASE` provides a new one (with a fresh KDF salt), preserves the TOTP secret, and seals the previous stable object-ID key under the new data key. Device slots, recovery codes and pending enrollment grants are cleared and become invalid because they cannot be carried to the new key; regenerate/re-enroll them afterwards. Object/chunk/manifest IDs, branches, tags, pull requests and existing local clones remain compatible. Local rotation stages a sibling `.frage-rotate-*` metadata directory, verifies every re-encrypted object/state/envelope by reading it back, swaps it into place with a backup for rollback, then deletes the old backup. Card rotation first runs strict `check`, rewrites all direct objects and referenced chunked-blob manifests/chunks into fresh staged segments, publishes a new metadata generation with the rotated envelope and superblocks, verifies read-back, then deletes old metadata/segments; raw-image cards export the final tree to the image once at the end. Local and card data keys are independent, so run `rotate-key` separately on each.
- **Local and card envelopes are separate:** generating recovery codes, changing the passphrase or revoking a device operates on the envelope of the path you name (local repo or card). Run the command on both when both should change. Revoking a device slot only removes it from that envelope; a local clone already has its own envelope copy and data, which cannot be erased remotely.
- **Sessions are per-PC.** A token copied to another PC does not exist in that PC's local session store; the other PC must unlock with its passphrase/device credential + current TOTP (or a recovery code).
- **The SD card never receives session tokens or plaintext key material.**
- **Losing the passphrase, recovery codes and authenticator enrollment means losing access.**

## Corruption defense

- Every key envelope copy is authenticated; one corrupt copy is skipped when opening, while `frage check` requires both copies to be valid and equal.
- Superblock slots A/B are authenticated and generation-numbered; one corrupt copy is skipped when opening, while `frage check` verifies both.
- Metadata log/mirror copies for a generation are authenticated; opening tolerates one corrupt copy, while `frage check` requires both to verify and match.
- `frage recover` scans metadata generations newest-first, skips any generation whose copies disagree or whose referenced objects fail verification, selects the newest fully valid generation, repairs both metadata copies, rewrites both superblocks, and repairs a missing/corrupt key-envelope copy from the valid one.
- Failed push validation leaves the previous card generation untouched (full card-tree snapshot comparisons in tests). A failure while streaming new objects into staged `.FRAGE.part` segments removes all staged/renamed segment files for that push and leaves the card unchanged; stale `.part` files from an earlier interrupted push are removed by the next push after validation succeeds. If metadata publication itself fails after staging is disarmed, unreferenced final segment files may remain until `frage compact` removes them.
- Raw-image export and block-container publication verify staged artifacts before publication. Raw recovery refuses unexpected target/backup paths and promotes a verified temporary image only when the target is absent; block containers validate payload/index bounds, unique block references (including envelope chains) and disjoint allocation before extraction, refuse same-generation authenticated payload drift, and fail closed when the authoritative index or data is corrupt. Device identity is re-probed and must match before reads/writes/publication; Windows volume/extent-open errors and unreadable Unix `/proc/mounts` fail closed.
- File-mode card handles acquire and retain `<FRAGE>/.FRAGE.lock` until dropped; `CardRemote` retains the same lock and remote check/compact/rotate reuse it. `format` preflights file/raw/block target validity and device authorization before prompting for or displaying passphrase/TOTP enrollment material.
- `frage compact` refuses a card whose strict verification fails and does not modify it (including stale partial files). Successful compaction repacks live objects into verified staged segments before publishing a new generation, then removes older metadata files and segments; with `--keep-previous` the immediately previous generation and its segments are deliberately retained. The resulting card passes strict `frage check` and clones only the kept objects. Local compaction verifies every live object before deleting unreachable local object files.
- `frage rotate-key` verifies read-back of every re-encrypted artifact before discarding old material. Card rotation runs strict `check` first, stages fresh segments, publishes the rotated envelope/metadata/superblocks, re-reads objects, chunks, manifests, metadata copies, superblocks and envelope, and snapshots publication paths so an in-process failure restores the old envelope/superblocks/metadata and removes the new segments; old metadata/segments are deleted only after publication verifies. Local rotation builds and verifies a complete sibling metadata directory before swapping, with a backup-restore rollback; failed validation removes the staged directory. A process crash between steps can leave temporary rotation directories/files; old encrypted material is normally removed on success.
- Tampering with object payloads, segment records, metadata, superblocks or envelope ciphertext is detected via AEAD authentication and keyed object-ID checks.

## Web interface

- Binds only to `127.0.0.1` (default port 7070).
- `frage serve` opens the local repository with passphrase + TOTP, creates a fresh local-PC session and prints a one-time `/login?token=...` URL. Login sets an `HttpOnly; SameSite=Strict` cookie.
- All pages require a valid session bound to the repository ID. `frage serve` stays unlocked in memory; restart it after changing repository state with CLI commands.
- Pages: overview, commits, commit detail with diff, tree/blob browser, branches, tags, pull requests, pull request detail.
- With `--allow-write`, PR comment/review/merge/close forms, working-tree file create/edit/delete staging, commit, and card push forms require a per-process CSRF token. Paths are normalized, path traversal and `.frage/` metadata paths are rejected, and push uses the local repository's unlocked data key (no passphrase or TOTP secret is held for web use). Binary or large files (over the display limit) are not editable in the browser. HTML output is escaped and responses set a restrictive Content-Security-Policy.
- Signing out revokes the current local session token.

## Limitations

- **Raw mode is still a whole-image container:** `--mode raw` works on a regular image file; physical block devices and mounted directories are refused. Opening requires temporary free space roughly the size of the card tree, each successful mutation rewrites the image atomically (now with sidecar lock, journal and `.bak` recovery), and corrupted image framing (bad magic/truncation/unsafe paths) prevents opening because individual files cannot be extracted for recovery. Interrupted-export recovery handles the journal/backup cases but not arbitrary framing corruption; recovery refuses unexpected backup/target paths for a new export and promotes a verified temporary image only when the target is absent.
- **Block containers are not a full crash-proof filesystem:** `--mode block` avoids whole-image rewrites by writing changed blocks plus a journaled superblock publication, with dual superblocks and block reuse. The journal records the committed index/superblock payload for replay; data blocks remain allocated until a new generation publishes, so a crash before publication leaves the previous generation authoritative and a valid journal completes publication. Malformed/tampered indexes, blocks or superblocks are rejected rather than salvaged automatically (payload/index bounds, unique block references including envelope chains, disjoint allocation and same-generation payload drift are validated before extraction/publication, and corrupt authoritative index/data fails closed without silent rollback), and there is no automatic salvage scan beyond journal replay and best-superblock selection. Preallocation sets the file length/capacity; actual physical allocation depends on the host filesystem. Capacity is fixed when `--preallocate-mib` is used, and rotation of a full container needs free capacity for the rewritten generation until new superblocks publish.
- **Physical device mode is explicit but best-effort:** `--mode device` accepts only whole-disk paths, refuses `PhysicalDrive0`, mounted volumes/filesystems, unknown geometry, existing `FRAGEBLK1` containers and non-blank devices without `--force-claim`, and requires the exact typed confirmation token before enrollment output. OS probing is conservative and fails closed on Windows volume-enumeration/extent-open errors and unreadable Unix `/proc/mounts`; device identity is re-probed and must match before reads/writes/publication. Probing cannot guarantee correct identification on every controller/driver, model/serial may be reported as `unknown` when the OS cannot supply them, and operator care is still required. There is no destructive physical-device test in the automated suite, no partition-table management, and flash wear-leveling/over-provisioning means secure erase is never claimed. Device containers require a fixed `--preallocate-mib` capacity that fits the probed device.
- **Sidecar locks are cooperative only:** `.FRAGE.lock` files and device locks prevent cooperating Frage processes from racing, detect stale locks by PID/timestamp, and are reentrant on the same thread (file-mode handles retain the lock until dropped; Windows device locks normalize path case, Unix device locks are case-sensitive), but they are not OS-mandatory locks and do not protect against other tools writing the same file/device. Stale-lock reclamation after the configured window can allow concurrent access if a live process is paused longer than the stale threshold.
- **Compaction retains limited recovery history:** without `--keep-previous`, `frage compact` leaves only the compacted metadata generation, so `recover` cannot roll back to pre-compaction generations; with `--keep-previous`, only the immediately previous generation is retained. The card generation baseline still applies after compaction.
- **`rebase` is linear-only:** merge commits in the replayed range are rejected, and rebase preserves commit author, message and timestamp but rewrites commit IDs. Rebase is non-atomic in the worktree: a conflict stops with marker files and encrypted pending state until `--continue` or `--abort`, though the branch ref is not moved until completion. After rebasing a branch that was already pushed, `push --force` is required to overwrite the card branch.
- **Force sync is branch-tip replacement, not history merging:** `push --force` overwrites the card branch with the local tip and `pull --force` resets local branches to the card tip, discarding the replaced branch's unshared commits. Tags never move, and forced pull still refuses dirty worktrees and deleting the checked-out branch.
- **Deletion conflict detection compares only the deleted commit.** Deleting a ref then recreating it at the exact same commit cannot be distinguished from the old ref, so a stale deletion intent from another clone may remove the recreated ref. Tags are otherwise immutable on push (same name with a different target is rejected), and card branches only move forward unless `--force`.
- **Conflict resolution is marker/text only:** merge/rebase conflicts in the CLI write plain `<<<<<<< HEAD` / `=======` / `>>>>>>>` markers per whole conflicted file (not hunk-level diff3), and binary conflicts keep the ours bytes with no markers while still requiring `frage add` to mark resolved. Only the checked-out branch target supports interactive merge conflict resolution; PR merges and merges into non-checked-out branches stay atomic. Pending merge/rebase state is local to the PC and blocks other mutating commands and card pull/push until continued or aborted.
- **No automatic PR revision merge**; same-revision conflicts are rejected.
- **Chunk deduplication is fixed-size, not content-defined:** edits shift 64 KiB chunk boundaries from the edit point onward, so only unchanged aligned chunks are reused; the final chunk may be short. Chunking applies to blobs only and requires re-uploading existing cards through normal push; there is no in-place migration tool.
- **Web editing limits:** binary files and large files are CLI-only; the running web server keeps its in-memory repository state and does not auto-refresh after external CLI changes; push from the web uses default sync options (no `--force`/`--accept-rollback`).
- **Key rotation clears credential slots:** `frage rotate-key` drops device credential slots, recovery codes and pending enrollment invites; regenerate recovery codes and re-enroll devices afterwards. The TOTP secret is preserved and not changed by rotation.
- **Local and card keys rotate separately; web push caveat:** rotating a card does not re-encrypt local `.frage` objects or change local credentials, so existing clones keep unlocking locally with their old local passphrase/device credential. CLI pull/push/sync unlock the card with its passphrase/TOTP and stay compatible because object IDs are stable, but `frage serve --allow-write` pushes with the unlocked local data key, so web push fails against a card rotated to a different key until that PC is re-cloned from the rotated card. Rotating a local repository only changes that PC's local key and envelope; run `rotate-key` on the card and each local repository when both should rotate.
- **Key rotation rollback is mostly in-process:** card rotation restores snapshotted envelope/superblocks/metadata on in-process publication errors, exports raw images once at the end, and rewrites block-container blocks under the new key before journaled superblock publication (old blocks remain authoritative until publication). Sidecar locks now serialize cooperating processes on card targets, but rotation cleanup itself has no full multi-file crash journal: a crash during publication/cleanup may still leave orphaned segments/metadata or `.frage-rotate-*`/`.frage-backup-*` siblings and require `check`/`recover` or re-running. Rotation removes old card/local material on success best-effort; copies in filesystem snapshots, card backups or flash wear-leveling are outside its control.
- **Shell limitations:** the interactive prompt updates branch/pending context after commands by reopening the local repository with cached or environment credentials, or by prompting once per local context for the passphrase and current TOTP (hidden input) when neither is available; non-interactive/piped runs without credentials show an unknown branch. Credential caching is per-shell process memory only and is disabled for mixed-target commands (`push`, `pull`, `sync`, `clone`, `format`, `init`) and commands aimed at a different explicit path; passphrase TTL slides on use while cached TOTP is capped at 20 seconds. Secret-bearing commands are filtered from history for recognized credential prefixes/flags, sensitive assignments, well-known token prefixes and PEM markers, but the shell cannot detect arbitrary secrets typed into ordinary arguments (for example a password inside a commit message). History is not written by piped/one-shot execution and can be disabled or redirected via environment/flag. `serve` inside the shell requires the explicit `serve --foreground` opt-in (or run it in a separate terminal); `--json` is limited to non-interactive modes and captures each command's stdout/stderr into JSON Lines records. The shell intentionally has no job control: commands execute in-process (so there are no child jobs to suspend/background), Ctrl+C cancels the current input line and Ctrl+D exits; use a separate terminal or `serve --foreground` for blocking/background work.
- **Watcher and autostart limits:** `frage watch` is a polling process, not a native OS mount-event service, so card detection has up to the poll interval of latency; Windows scans removable drive roots (`GetDriveTypeW`) and Unix scans common mount directories (`/media`, `/run/media`, `/mnt`, `/Volumes`) plus immediate children. Only file-mode card directories and raw/block images at a root or its immediate non-symlink children are detected; symlinks, deeper nesting, mounted-loopback oddities and non-standard mount locations may require `--root`. Detection only reads the 9-byte image magic/checks key-file presence; the watcher never unlocks cards, reads credentials, executes card content or stores secrets, and launching delegates to the normal interactive `frage shell`. Windows opens a new console via `CREATE_NEW_CONSOLE`; Unix requires an available terminal emulator or `FRAGE_TERMINAL`. `frage autostart install` writes a per-user startup entry for the current executable path (re-run it if the binary moves) and does not elevate privileges; it only starts the watcher, not a native GUI/tray app. If no terminal emulator is available the watcher logs a launch warning and keeps running.
- **No independent security audit**; see [SECURITY.md](SECURITY.md) for the non-independent self-audit scope, findings, test evidence and production-readiness caveats. Treat this as an early implementation.

## Future work

See [ROADMAP.md](ROADMAP.md) for the complete future completion, fixes and hardening plan: gap register with priorities/acceptance criteria, storage options A–E implementation status and remaining gaps (salvage, migration tooling, performance and real-device validation), web/crash-safety/security hardening, and remaining CLI items (per-subcommand JSON output, non-interactive format/init enrollment, `doctor`, library-level parser/dispatch extraction) now that the interactive `frage shell` baseline is implemented.

## Build and test

```powershell
cargo build
cargo test
cargo clippy --all-targets
cargo run -- version
```

Current test suite (131 tests passing on Windows: 61 library unit + 8 foundation + 37 workflow + 3 web + 22 CLI; Unix adds two Unix-only launcher tests for 133 total) covers:

- Foundation: key envelopes (including one-corrupt-copy fallback, tamper rejection, and data-key rotation preserving the object-ID key/TOTP secret while clearing slots), superblocks (including one-corrupt-copy fallback), TOTP window, local session isolation, refusal to initialize over an existing repository, and the file-mode lock lifecycle (held by `initialize`/`open`/`CardRemote`, reentrant same-thread, conflicting from another thread, removed when the last handle drops).
- Local workflow: init, add/status/commit, log/show/diff/restore, branch/switch, fast-forward and three-way merge, conflict rejection, linear rebase onto updated upstream (commit metadata/parent rewrites, combined tree, up-to-date/fast-forward cases, dirty/conflict/merge-commit guards), tags, PR comments/reviews/merge/close, local check, encrypted local state, tampered-state rejection, and local data-key rotation (object IDs/object files/state/index/branches/tags/PRs preserved, objects and state re-encrypted, new passphrase/TOTP works, old passphrase/device/recovery/invite credentials fail).
- Card sync: empty clone, commit/branch/tag/PR push, strict card check, second-PC clone, push/pull fast-forward, PR revision sync, divergent push/pull rejection without card mutation, concurrent PR edit rejection, rollback rejection and `--accept-rollback` reset, branch/tag deletion propagation and recreation, deletion conflict rejection/resolution by pull, `.part` segment staging and cleanup, and `--force` push/pull reconciliation of divergent branches and conflicting pending branch deletions (with tombstone recording and card still strict-check clean).
- Card file-mode key rotation: strict pre-check, wrong-credential refusal leaving the card byte-identical, fresh segments/metadata/envelope/superblocks, old metadata/segment cleanup, shared chunk/manifests and object IDs/refs/tags/PRs/comments preserved, old passphrase/device/recovery/invite credentials invalid, `check` and fresh clone passing, and old clones syncing with the new card passphrase.
- Compaction: strict refusal on a damaged card without modifying it (including stale partials), live-object reachability pruning (deleted branch objects dropped, merged PR merge commits kept), tombstone/PR preservation, old metadata/segment removal, stale partial cleanup and id avoidance, fresh-clone verification, pull/push after compaction without re-uploading stale local objects, repeated compaction, `--keep-previous` retaining the prior generation/segments for recovery fallback, chunk manifest pruning/shared-chunk retention and retained chunk-segment recovery, and local `--local` compaction removing unreachable objects while preserving staged blobs and local check/state validity.
- Chunk deduplication: large blobs split into 64 KiB content-addressed chunks plus manifest, partial chunk reuse when one chunk changes, deduplicated push counts, check/recover verification of chunks and manifests, tampered-chunk rejection with fallback to the previous generation, legacy metadata defaulting to empty chunk fields, and compaction pruning unreachable manifests while retaining shared chunks.
- Raw-image card: container round-trip of files/directories, corrupt/truncated/non-image rejection, unsafe entry-path rejection, refusal to format over directories/existing files/device paths, a full raw-image workflow covering clone, chunked push, check, second-PC clone, pull, compact, recover and fresh clone persistence, raw-image data-key rotation (failed unlock leaves the image byte-identical, successful rotation rewrites/exports the image with new key, old passphrase fails, new clone/check and old-clone push work), plus unit tests for raw sidecar lock reentrancy/conflict/stale reclaim, export journal rollback/completion, stale-temp cleanup, backup recovery, first-publication refusal when a target/backup appears after staging, recovery refusing an unexpected new-export backup, refusing a verified temp over an existing invalid target, and completing a verified temp only when the target is absent (`src/raw.rs`/`src/lock.rs`).
- Seekable block container: fixed 4096-byte block round-trip, selective block reuse, wrong-key/tamper rejection, dual-superblock/journal replay, preallocation and fixed-capacity rejection preserving the old generation, full sync/compact/recover workflow on a preallocated container, growing mode, block-container key rotation (all blocks re-encrypted, old data-key blocks remain until new superblocks publish, capacity preserved, envelope updates persisted), and unit tests in `src/block.rs` for payload/index bounds validation, rejecting authenticated malformed payload/index fixtures, duplicate/shared/out-of-range block references and allocation overlap, and refusing same-generation authenticated payload drift.
- Explicit device mode: device-path parser and confirmation-token tests (Windows `PhysicalDrive0`/volume/plain-file refusals; Unix non-block-device refusal; exact-token requirement; token stability; Windows disk-extent parser rejecting truncated/zero responses; Unix mount matching for plain digit and `p`-suffixed partitions; device identity mismatch rejection), `CardStore::initialize_device` refusal tests on plain files/directories and OS paths, and CLI validation/guard tests for invalid modes, flag/mode combinations, device filename refusal before credentials and Windows `PhysicalDrive0`/`C:` refusal; no destructive physical-device tests.
- Cooperative locks: lock path stability/case rules (Windows device paths case-insensitive, Unix case-sensitive; `.`-relative lock paths normalized), reentrant same-thread acquisition and release on last drop, cross-thread conflict, stale-lock reclaim/owner reporting, unreadable-lock guidance, and process-liveness classification (current/fake PIDs and Windows `GetLastError` handling).
- Recovery: legacy envelope deserialization, corrupt newest metadata fallback, single corrupt metadata mirror repair, single corrupt superblock repair, single corrupt key-envelope repair, tampered segment detection; local and card recovery-code generation/rotation/TOTP reveal/passphrase reset, passphrase change preserving slots, device invite/claim/one-time consumption/expiry/device unlock/revocation, clone with recovery code or enrollment, and rotation clearing/invalidating recovery codes, device slots and pending enrollment invites while preserving TOTP.
- Web: session login/cookie auth, overview/commits/commit diff/tree/blob/branches/tags/PR pages, HTML escaping, CSRF rejection, PR comment/review/merge actions, read-only mode rejection, logout revocation, and `--allow-write` file creation/edit/delete staging, path-traversal/`.frage` rejection, commit and key-based push to a card.
- Interactive conflict resolution: merge conflict markers and persisted encrypted pending state blocking commit/branch/merge/rebase/pull/push, staging resolutions and deletion resolution for modify/delete conflicts, `--abort` restoring the target tree, binary conflicts keeping ours bytes while still needing explicit staging, non-checked-out target merges staying atomic, and multi-commit rebase replay that stops on each conflicting commit, continues to completion and aborts back to the original tip.
- Shell unit tests (`src/shell.rs`): tokenizer quotes/comments/Windows paths/errors, history secret-pattern/flag/assignment/token-prefix filtering, `;`/`&&`/`||` command-line splitting with quote/comment preservation and syntax errors, prompt formats (no context, local branch/pending, card, nested `FRAGE` card), credential-cache scope separation, idle expiry, fixed TOTP cap, zero-TTL disable and clear, and context detection/ancestor climb for local, file/raw/block cards and device paths.
- Shell CLI end-to-end: scripted local workflow via piped stdin (open/context/status/add/commit/branch/switch/merge/tag/log/show/pull-request/check/compact/close/exit), branch-context refresh, shorthand list commands, one-shot `-c`, meta commands/help and `serve`/nested-shell refusal, `serve --foreground` acceptance, script stop-on-error and `--continue-on-error`, `;`/`&&`/`||` scripting control flow, JSON Lines `--json` output for one-shot and piped scripts (including captured success/failure/parse-error records), destructive confirmation/`--yes`/`FRAGE_SHELL_YES`, card context injection/local-only guards/compact/recovery/clone/device-revoke, non-interactive no-history behavior, initial path conflict and invalid TTL rejection, and an automated `portable-pty` pseudo-terminal test covering hidden passphrase/TOTP prompt unlock, interactive prompt branch display, line input and history writing/secret filtering.
- Watcher/autostart unit tests (`src/launcher.rs`): file-mode directory and raw/block image card detection, ignoring unrelated files and symlinks (Unix), root-card nested `FRAGE` de-duplication, explicit image-file and nested `FRAGE` roots, per-insertion launch/re-arm state transitions, platform autostart entry rendering, and Linux `.desktop` Exec quoting/escaping (Unix-only test).
- Watch/autostart CLI end-to-end: `watch --once --dry-run` detection output for directory and image cards without launching, continuous watcher detecting insertion, suppressing duplicate launches while present, removal and reinsertion, `autostart install`/`status`/`uninstall` round trip using `FRAGE_AUTOSTART_DIR`, missing-root and zero-interval rejection, and shell refusal of `watch`.
- CLI end-to-end: spawns the built `frage` binary for `format` validation/device safety guards and format target preflight (existing file/raw/block targets and too-small block capacity rejected before any TOTP/secret enrollment output, with targets left untouched), `serve --port 0` (one-time login URL, HTTP login, overview, commits, tree/blob and unauthenticated rejection), for `compact <card>` (verifies output and resulting card generation), for `rebase main` (verifies output, rewritten branch tip and clean materialized worktree), for interactive `merge`/`rebase` `--continue`/`--abort` (conflict exit status, status output with unresolved paths, resolution + staging + completion or abort), for `rotate-key` on a local repository (with `FRAGE_NEW_PASSPHRASE`; old passphrase/recovery code fail, new passphrase reopens with preserved IDs/refs and data) and on a card without `FRAGE_NEW_PASSPHRASE` (keeps current passphrase, rotates generation, clears recovery codes, old and fresh clones verify) and for the recovery/device/passphrase flow (generate/unlock/totp, recovery clone, invite + enrollment clone, list, passphrase change/reset and device revoke). On Windows the `serve` spawn can be slow and the CLI recovery flow uses production Argon2id (around 50 seconds on some machines); the other tests complete in a few seconds.
