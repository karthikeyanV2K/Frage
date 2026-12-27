use std::path::PathBuf;

use frage::crypto::KdfConfig;
use frage::envelope::{KeyEnvelope, KEY_FILE_A, KEY_FILE_B};
use frage::lock::{self, LockFile, LockOptions};
use frage::remote::CardRemote;
use frage::store::CardStore;
use frage::totp;
use frage::util::{now_unix, random_hex, FORMAT};

struct TempCard {
    root: PathBuf,
}

impl TempCard {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("frage-integration-{name}-{}", random_hex(8)));
        std::fs::create_dir_all(&root).unwrap();
        Self { root }
    }
}

impl Drop for TempCard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

const PASSPHRASE: &str = "correct horse battery staple 42";

#[test]
fn initialize_unlock_and_verify_both_superblocks() {
    let card = TempCard::new("roundtrip");
    let secret = totp::generate_secret();
    let now = now_unix();
    let kdf = KdfConfig::for_tests();

    let store = CardStore::initialize(&card.root, PASSPHRASE, &*secret, kdf).unwrap();
    assert!(store.repo_dir.ends_with("FRAGE"));
    for name in [
        KEY_FILE_A,
        KEY_FILE_B,
        "SUPERBLOCK_A.FRAGE",
        "SUPERBLOCK_B.FRAGE",
        "METADATA_LOG/000000.FRAGE",
        "METADATA_MIRROR/000000.FRAGE",
    ] {
        assert!(store.repo_dir.join(name).is_file(), "missing {name}");
    }

    let opened = CardStore::open(&card.root).unwrap();
    assert_eq!(opened.envelope.repo_id, store.envelope.repo_id);
    assert_eq!(opened.envelope.format, FORMAT);

    let code = totp::code_at(&secret[..], now).unwrap();
    let unlocked = opened.unlock(PASSPHRASE, &code, now).unwrap();
    assert_eq!(unlocked.superblock.generation, 1);
    let copies = unlocked.verify_superblocks().unwrap();
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[0].1, copies[1].1);

    // A fresh open without TOTP must fail.
    assert!(opened.unlock(PASSPHRASE, "000000", now).is_err());
    assert!(opened
        .unlock("wrong passphrase entirely", &code, now)
        .is_err());
}

#[test]
fn one_corrupt_superblock_copy_is_tolerated_for_unlock() {
    let card = TempCard::new("superblock-fallback");
    let secret = totp::generate_secret();
    let now = now_unix();
    let store =
        CardStore::initialize(&card.root, PASSPHRASE, &*secret, KdfConfig::for_tests()).unwrap();
    std::fs::write(store.repo_dir.join("SUPERBLOCK_B.FRAGE"), b"torn write").unwrap();

    let code = totp::code_at(&secret[..], now).unwrap();
    let unlocked = store.unlock(PASSPHRASE, &code, now).unwrap();
    assert_eq!(unlocked.superblock.generation, 1);
    // Full verification must still surface the corrupt second copy.
    assert!(unlocked.verify_superblocks().is_err());
}

#[test]
fn one_corrupt_key_envelope_copy_is_tolerated() {
    let card = TempCard::new("envelope-fallback");
    let secret = totp::generate_secret();
    let now = now_unix();
    let store =
        CardStore::initialize(&card.root, PASSPHRASE, &*secret, KdfConfig::for_tests()).unwrap();
    std::fs::write(store.repo_dir.join(KEY_FILE_A), b"corrupt").unwrap();

    let reopened = CardStore::open(&card.root).unwrap();
    let code = totp::code_at(&secret[..], now).unwrap();
    let unlocked = reopened.unlock(PASSPHRASE, &code, now).unwrap();
    assert_eq!(unlocked.superblock.generation, 1);
}

#[test]
fn tampered_key_envelope_fails_authentication() {
    let card = TempCard::new("tamper");
    let secret = totp::generate_secret();
    let now = now_unix();
    let store =
        CardStore::initialize(&card.root, PASSPHRASE, &*secret, KdfConfig::for_tests()).unwrap();

    let path = store.repo_dir.join(KEY_FILE_A);
    let mut envelope: KeyEnvelope = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    // Flip one character in the wrapped key ciphertext, then mirror the damage
    // to the second copy so fallback cannot hide it.
    let last = envelope.wrapped_key.ciphertext.pop().unwrap();
    envelope
        .wrapped_key
        .ciphertext
        .push(if last == 'A' { 'B' } else { 'A' });
    let bytes = serde_json::to_vec_pretty(&envelope).unwrap();
    std::fs::write(store.repo_dir.join(KEY_FILE_A), &bytes).unwrap();
    std::fs::write(store.repo_dir.join(KEY_FILE_B), &bytes).unwrap();

    let reopened = CardStore::open(&card.root).unwrap();
    let code = totp::code_at(&secret[..], now).unwrap();
    assert!(reopened.unlock(PASSPHRASE, &code, now).is_err());
}

#[test]
fn refuses_to_initialize_over_existing_repository() {
    let card = TempCard::new("no-overwrite");
    let secret = totp::generate_secret();
    CardStore::initialize(&card.root, PASSPHRASE, &*secret, KdfConfig::for_tests()).unwrap();
    let second = CardStore::initialize(&card.root, PASSPHRASE, &*secret, KdfConfig::for_tests());
    assert!(second.is_err());
}

#[test]
fn old_totp_code_outside_window_is_rejected() {
    let card = TempCard::new("totp-window");
    let secret = totp::generate_secret();
    let now = now_unix();
    let store =
        CardStore::initialize(&card.root, PASSPHRASE, &*secret, KdfConfig::for_tests()).unwrap();
    let old_code = totp::code_at(&secret[..], now + 300).unwrap();
    assert!(store.unlock(PASSPHRASE, &old_code, now).is_err());
}

#[test]
fn different_pc_state_dir_has_no_session_until_unlock() {
    let state = TempCard::new("state");
    // No sessions exist in a fresh PC state directory.
    let sessions = frage::session::list_sessions(&state.root, now_unix()).unwrap();
    assert!(sessions.is_empty());
    let created = frage::session::create_session(&state.root, "repo", 60, "test PC", 100).unwrap();
    let verified = frage::session::verify_session(&state.root, &created.token, 101)
        .unwrap()
        .unwrap();
    assert_eq!(verified.repo_id, "repo");
    // A second PC state directory does not have that session.
    let other_pc = TempCard::new("state-other");
    assert!(
        frage::session::verify_session(&other_pc.root, &created.token, 101)
            .unwrap()
            .is_none()
    );
}

#[test]
fn file_mode_lock_is_held_for_card_lifecycle_and_blocks_other_threads() {
    let card = TempCard::new("file-lock-lifecycle");
    let secret = totp::generate_secret();
    let now = now_unix();
    let store =
        CardStore::initialize(&card.root, PASSPHRASE, &*secret, KdfConfig::for_tests()).unwrap();
    let repo_dir = store.repo_dir.clone();
    let lock_path = lock::file_lock_path(&repo_dir);
    assert!(lock_path.is_file(), "initialize must create the card lock");

    // Same-thread open is re-entrant while the initializer still holds the
    // lock, and the opened store takes over ownership of it.
    let reopened = CardStore::open(&card.root).unwrap();
    drop(store);
    assert!(lock_path.is_file(), "open must keep the card lock held");

    // CardRemote retains the lock even after its source store is dropped.
    let code = totp::code_at(&secret[..], now).unwrap();
    let remote = CardRemote::open(&card.root, PASSPHRASE, &code, now).unwrap();
    drop(reopened);
    assert!(
        lock_path.is_file(),
        "CardRemote must hold the file-mode lock"
    );

    // Another thread cannot acquire the same file-mode lock.
    let conflict_path = lock_path.clone();
    let error = std::thread::spawn(move || {
        let lock = LockFile::acquire_with_options(&conflict_path, &LockOptions::immediate());
        match lock {
            Ok(_) => panic!("another thread acquired a held file-mode lock"),
            Err(err) => format!("{err:#}"),
        }
    })
    .join()
    .unwrap();
    assert!(
        error.contains("another thread"),
        "unexpected conflict error: {error}"
    );

    drop(remote);
    assert!(
        !lock_path.exists(),
        "lock must be removed when the last file-mode handle drops"
    );
}
