# Frage security self-audit

**Status: non-independent self-audit, not a third-party security assessment.**
This document records a source-review and test-evidence self-audit of Frage v0.1 performed by the project author/assistant against commit `74e920d` (plus documentation updates). It is not an independent audit, penetration test, cryptographic review or production-readiness certification. The design and code were not reviewed by an external party.

## Scope and method

Reviewed areas:

- Cryptographic primitives and key hierarchy (`src/crypto.rs`, `src/envelope.rs`, `src/totp.rs`).
- Local repository encryption, state, compaction and key rotation (`src/repository.rs`).
- Card storage format, sync, recovery, compaction, chunking and key rotation (`src/store.rs`, `src/remote.rs`, `src/superblock.rs`).
- Raw-image container and target validation (`src/raw.rs`).
- Local sessions (`src/session.rs`) and the loopback web server (`src/web.rs`).
- CLI credential handling and command guards (`src/main.rs`).
- Automated tests under `tests/` and unit tests in `src/`.

Method: manual source inspection of the above files, review of storage/authentication invariants, and execution of the local test suite, Clippy and formatting checks. No fuzzing, symbolic execution, fault-injection campaign, formal verification, side-channel measurement or external penetration test was performed.

## Assets and trust boundaries

| Asset | Where it lives | Protection |
|---|---|---|
| Repository data (blobs, trees, commits, metadata, refs, PRs) | PC `.frage/` and card `FRAGE/` | Encrypted under a random repository data key; AEAD authenticated; IDs keyed |
| Data key (DEK) | Wrapped inside repository key envelopes | Wrapped by passphrase/device/recovery-derived keys via Argon2id + AEAD |
| Passphrase / TOTP secret / recovery codes / enrollment invites | User / authenticator / envelope slots | Never stored in plaintext; TOTP secret sealed under data key |
| Working tree | PC filesystem | **Plaintext**; outside encryption boundary |
| Local sessions | PC user state directory | Random token returned once; only BLAKE3 hash persisted |
| Raw-image card | Single regular image file chosen by the user | Same encrypted card tree inside a framed container |

Trust assumptions:

- The PC operating system, user account, terminal, browser, process memory and filesystem are trusted. Malware, keyloggers, memory scraping, screenshots, swap/hibernation capture and an attacker who can read the unlocked working tree are out of scope.
- The user protects the passphrase, TOTP secret and recovery codes. TOTP is a second authentication check during interactive unlock, not key material.
- The SD card is treated as an **untrusted, passive, encrypted storage medium**. Anyone can read, copy, delete or modify files on it. Integrity/confidentiality rely on cryptography, not physical control.
- The repository is single-writer at a time; there is no multi-user server or distributed lock. Concurrent writes from multiple PCs are not coordinated beyond push/pull conflict rules.
- Local/card envelopes are separate trust domains: compromise of one PC's local credentials does not automatically grant card credentials, and vice versa, except where the same credential material is reused by the user.

## Implemented controls

### Cryptography and key handling

- **KDF:** Argon2id v0x13. Production default `64 MiB`, 3 iterations, 1 lane, random 16-byte salt stored with the KDF parameters. Tests use a deliberately weakened parameters helper (`KdfConfig::for_tests`).
- **AEAD:** XChaCha20-Poly1305 with a fresh random 24-byte nonce per seal. Associated data binds encryption to format, purpose, repository ID, slot/grant ID, KDF parameters or metadata generation as applicable.
- **Subkeys:** BLAKE3 `derive_key` with domain-separation labels (`frage/object/v1`, `frage/local-state/v1`, `frage/card-metadata/v1`, `frage/segment-record/v1`, `frage/superblock/v1`, `frage/totp-secret/v1`, `frage/object-id/v1`).
- **Object/chunk/manifest IDs:** keyed BLAKE3 under a stable per-repository object-ID key. Rotated envelopes seal that key under the new data key; legacy envelopes derive it from the data key. IDs are not plaintext content hashes.
- **Envelope:** dual copies (`ENCRYPTION_KEY_A.FRAGE` / `ENCRYPTION_KEY_B.FRAGE`). Opening tolerates one corrupt copy but refuses if both valid copies differ. Strict `check` requires both copies to parse and match. Envelope validation checks slot IDs, duplicates, KDF structure and required fields.
- **Key rotation:** `frage rotate-key` requires the current passphrase/device credential plus current TOTP to open the target, generates a fresh 256-bit data key, re-seals the TOTP secret and stable object-ID key under the new key, re-encrypts existing data, and clears device slots, recovery codes and pending enrollment grants. It preserves object/chunk/manifest IDs, refs, PRs and the TOTP secret. Old credentials fail afterwards.

### Storage, integrity and recovery

- Card content is stored in encrypted append-only segments; metadata snapshots are written twice (log and mirror) and are AEAD-authenticated with repository ID and generation in AAD. Superblocks are dual-copy, authenticated and generation-numbered.
- Push stages new segments as `.FRAGE.part`, verifies read-back, promotes them, writes/verifies metadata copies and superblocks, and cleans staged files on failure. Failed validation leaves the previous card generation unchanged. Stale partials are removed after successful validation.
- Pull/push detect rollback against a local highest-generation baseline unless `--accept-rollback` is explicitly supplied. Divergent branch updates and deletion conflicts are refused unless the explicit `--force` reconciliation path is used; tags are immutable.
- `frage check` performs strict verification of both envelope copies, both superblock copies, metadata log/mirror, segments, chunks, manifests and referenced objects.
- `frage recover` scans metadata generations newest-first, skips generations whose copies disagree or whose referenced data fails verification, repairs metadata copies, superblocks and a missing/corrupt envelope copy from the valid one, and records the selected generation.
- Compaction refuses cards failing strict verification and only deletes unreachable data after staging and verifying the new generation. Local compaction verifies live objects before removing unreachable local files.
- Content chunking uses fixed 64 KiB chunks with manifests for blobs at or above the threshold; deduplicated chunks are still authenticated/verified on read and write.
- Raw mode is a single regular image file (`FRAGEIMG1` framing). It rejects directories, device-looking paths (`\\.\`, `\\?\GLOBALROOT`, `/dev/` on Unix), non-regular targets and overwriting an existing initialize target. Extraction validates entry paths against traversal, duplicates, symlinks and trailing data, uses a private random temporary directory removed on drop, and replaces the image atomically via a synced temporary file. Physical raw block-device I/O is intentionally not implemented.

### Authentication, sessions and web UI

- TOTP is RFC 6238 HMAC-SHA1, 6 digits, 30-second step, acceptance window ±1 step. The secret is sealed under the data key.
- Recovery codes (`FRAGE-REC-...`) are generated from random bytes, stored only as derived/wrapped key slots, can be regenerated (invalidating old codes), unlock without TOTP by design, and can be used to reset the primary passphrase. Enrollment invites (`FRAGE-ENROLL-...`) are short-lived, one-time and expire.
- Local session tokens are 256-bit random values; only their BLAKE3 hashes are persisted in the local state directory. Sessions are bound to repository ID and expire (default 12 hours). Session files are never written to the card or to the repository.
- The web server binds only to `127.0.0.1`, requires a valid session cookie for all pages except the one-time `/login?token=...` bootstrap, uses an `HttpOnly; SameSite=Strict` cookie, a per-process CSRF token on writes, HTML escaping, `Content-Security-Policy` (`default-src 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- HTTP handling limits request line/header sizes, rejects non-identity Transfer-Encoding, caps request bodies at 1 MiB, applies 15-second socket read/write timeouts, and keeps only a bounded blob display/edit path in memory. Write mode requires `--allow-write`; file paths are normalized and traversal/`.frage` paths are rejected.

## Findings and residual risks

The following are known limitations or weaknesses found during the self-review. None were assessed by an external party.

| Area | Finding | Severity / status |
|---|---|---|
| Independence | **Self-audit only.** No external review, fuzzing or formal verification. | Open; production blocker for high-assurance use |
| TOTP role | TOTP secret is stored sealed under the data key and is checked only by application unlock paths. An attacker who obtains the wrapped envelope can brute-force the passphrase offline without proving TOTP possession; TOTP is not an offline encryption factor. | Acceptable for stated second-factor UX, but must not be treated as cryptographic protection against offline guessing |
| Offline guessing | Passphrase KDF is Argon2id 64 MiB/3 passes, which is moderate. Weak passphrases remain guessable offline; there is no rate limiting, lockout, HIBP checking or hardware-backed key. | Open; user must choose strong passphrases |
| No secure-erase | Rotation, compaction and deletion remove old files best-effort at the filesystem level. Flash wear-leveling, filesystem snapshots, backups, recoverable deleted sectors and old card images can retain old ciphertext or plaintext metadata. No secure erase is claimed. | Documented limitation |
| Rotation slots | `rotate-key` clears device slots, recovery codes and enrollment grants; the user must regenerate/re-enroll. Preserves the TOTP secret. Existing PCs keep their own local keys and credentials. | By design; documented |
| Separate keys | Local and card envelopes/keys rotate independently. Web `--allow-write` push uses the unlocked local data key, so a card rotated to a different key cannot be pushed from an old clone's web server until re-cloned. CLI sync works via stable IDs and card passphrase/TOTP. | Documented limitation |
| Crash safety | Rollback/rotation safeguards are in-process. There is no cross-process lock or crash journal; a crash during publication/cleanup may leave partial/orphan files or `.frage-rotate-*`/`.frage-backup-*` siblings requiring `check`/`recover` or re-run. | Open limitation |
| Web transport | Loopback plain HTTP, no TLS. Relies on OS/localhost isolation, unguessable one-time login token, session cookie and CSRF token. No security headers for HSTS (inapplicable on loopback), no session rotation on privilege change, no anti-DNS-rebinding Host-header allowlist, no brute-force protection on the login endpoint. | Open; keep server bound to loopback and stop when not needed |
| Local plaintext | Working tree, editor buffers, CLI process memory, environment variables used for automation and terminal scrollback are plaintext and outside Frage's encryption. Environment-variable secrets can leak via other local processes. | Documented threat boundary |
| Metadata leakage | Card metadata reveals approximate repository size, generation counts, object/chunk counts/timing and file structure through encrypted records' sizes/access patterns. File names inside trees are encrypted within object payloads, but traffic/metadata analysis is possible. | Accepted residual risk |
| Raw mode | Framing/entry metadata (relative paths and sizes) is not independently authenticated beyond the inner encrypted repository files; a corrupt container can block all extraction. Image operations require free temp space and rewrite the whole image. No physical device support. | Documented limitation |
| Concurrency | No cross-process lock on local repo, card or raw image. Concurrent processes can race writes. Web server holds in-memory state and can diverge from CLI changes until restarted. | Open limitation |
| Revocation | Revoking a device slot or rotating credentials cannot erase data already cloned/decrypted onto a device, nor prevent an attacker with a copied old data key from decrypting copied old segments. | Inherent limitation |
| Recovery scope | `recover` repairs metadata/superblock/envelope copies and falls back to older valid generations, but cannot decrypt destroyed data, recover a lost passphrase/TOTP/recovery code, or repair a corrupted raw container. Compaction can remove the history `recover` would need. | Documented limitation |
| Deletion/tombstone edge case | Deletion conflict detection compares only the deleted commit; recreating a ref at the exact same commit can collide with a stale deletion intent. | Documented low-severity limitation |
| Testing | Automated tests cover happy paths, corruption/tamper cases, rollback/conflict guards and rotation. They are not exhaustive; there are no fuzz targets, no differential/property tests at scale, and CLI tests use production Argon2id only in a subset. | Open; further hardening recommended |
| Session storage | Local session/device JSON files are not encrypted or OS-keyring protected; they contain hashed tokens and device ID only, and rely on OS account file permissions. | Low residual risk |
| Dependency/crypto supply chain | Crate versions are pinned by `Cargo.lock` but no dependency audit/SBOM/signing/reproducible-build process is documented here. | Out of scope for this self-audit |

## Verification evidence

Run in the repository on Windows against the state summarized above:

- `cargo test`: **69 passed** (20 library unit tests, 7 foundation tests, 33 workflow tests, 3 web tests, 6 CLI end-to-end tests; 0 failed).
- `cargo clippy --all-targets -- -D warnings`: clean.
- `cargo fmt --all -- --check`: clean.
- `git diff --check`: clean.

Relevant tested behaviors include: key envelope tamper rejection and one-copy fallback; superblock one-copy fallback; recovered bad-newest metadata generation; tampered local state/segment/chunk rejection; full card snapshot unchanged after rejected syncs; `.part` staging cleanup; compaction refusal on damaged card; local/card/raw data-key rotation with old credential invalidation; recovery-code, recovery-unlock, passphrase reset/change, device enrollment/expiry/one-time use/revocation; web login/cookie auth, CSRF rejection, logout revocation, path traversal/`.frage` rejection and read-only rejection; interactive merge/rebase conflict guards and pending-state persistence.

Non-destructive physical SD-card validation in file mode was performed against a real removable FAT32 `F:` card on 2026-12-27 using the built `frage` CLI: a dedicated `F:\FRAGE-VALIDATION-...` directory was initialized (file mode via the same `CardStore::initialize` call as `format`, because interactive first-time TOTP enrollment cannot be driven from a non-interactive redirected stdin), then validated with `check`, `clone`, add/commit/branch/PR, `push`, second-clone content verification (including a 150,000-byte chunked blob), `pull`, `compact`, `recover`, `check`, `rotate-key` with a new passphrase, old-passphrase rejection, post-rotation `check`, fresh post-rotation clone, and preserved PR/object data. The temporary card directory, local clones and state were removed afterward; `F:` was left with only its pre-existing `System Volume Information` entry. No raw-mode or destructive write was performed on `F:`.

## Out of scope

- Physical raw block-device access and boot/partition management.
- Secure erase, anti-forensics, flash controller behavior and hardware tamper resistance.
- Malicious OS, malware, root/admin attacker, keyloggers, cold-boot/DMA attacks and process-memory inspection.
- Side-channel/timing attacks on Argon2id, AEAD, TOTP comparisons or filesystem operations.
- Denial of service against the local machine or card filesystem.
- Multi-user server deployment, remote network hosting, TLS/PKI, enterprise identity integration, CI/CD and GitHub Actions (the project intentionally has no GitHub Actions).
- Supply-chain auditing, cryptographic library proof and legal/compliance certification.

## Production-readiness statement

Frage v0.1 is an early implementation suitable for local experimentation and controlled personal use with strong passphrases, a trusted PC and a passive card. Given the unresolved items above — especially the lack of an independent security audit, lack of fuzzing, loopback web limitations, no secure-erase/crash-journal guarantees and the TOTP/offline-guessing caveat — it should **not** be presented as audited, hardened or production-ready for high-value or adversarial environments without further review and hardening. See [ROADMAP.md](ROADMAP.md) for the planned fixes, hardening milestones, custom storage-mode options and Git-like interactive CLI shell.
