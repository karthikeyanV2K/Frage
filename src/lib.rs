//! Frage core library.
//!
//! This crate currently implements the first milestone:
//! - encrypted key envelope with Argon2id + XChaCha20-Poly1305
//! - TOTP enrollment / verification (RFC 6238)
//! - dual key-envelope and superblock copies on a file-mode card store
//! - local, per-PC session records
//!
//! Repository objects, MVCC metadata logs, segments and sync are built on top
//! of these primitives in later milestones.

pub mod block;
pub mod crypto;
pub mod device;
pub mod envelope;
pub mod launcher;
pub mod lock;
pub mod pull_request;
pub mod raw;
pub mod remote;
pub mod repository;
pub mod session;
pub mod shell;
pub mod store;
pub mod superblock;
pub mod totp;
pub mod util;
pub mod web;
