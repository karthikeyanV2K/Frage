use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    derive_key, open_bytes, seal_bytes, subkey, unwrap_data_key, wrap_data_key, KdfConfig, Sealed,
    KEY_LEN,
};
use crate::totp;
use crate::util::{
    b64, b64_decode, random_bytes, random_hex, read_file, write_file_durable, FORMAT,
};

pub const KEY_FILE_A: &str = "ENCRYPTION_KEY_A.FRAGE";
pub const KEY_FILE_B: &str = "ENCRYPTION_KEY_B.FRAGE";
pub const ENVELOPE_KIND: &str = "key-envelope";

/// A passphrase-authorized per-device credential slot on the key envelope.
/// Each enrolled device has its own KDF salt and wraps the same repository
/// data key; the primary slot remains `KeyEnvelope::wrapped_key`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceSlot {
    pub id: String,
    pub label: String,
    pub kdf: KdfConfig,
    pub wrapped_key: Sealed,
    pub created_at: u64,
}

/// A one-time recovery code slot. Each code independently wraps the data key
/// with its own Argon2id salt and does not require the TOTP secret.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryCodeSlot {
    pub id: String,
    pub kdf: KdfConfig,
    pub wrapped_key: Sealed,
    pub created_at: u64,
}

/// A short-lived, one-time device enrollment grant sealed to an invite code.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentGrant {
    pub id: String,
    pub label: String,
    pub kdf: KdfConfig,
    pub sealed: Sealed,
    pub expires_at: u64,
    pub created_at: u64,
}

/// Result of claiming a device enrollment invite: updated envelope, data key,
/// TOTP secret and the new device credential slot.
pub type EnrollmentClaim = (
    KeyEnvelope,
    Zeroizing<[u8; KEY_LEN]>,
    Zeroizing<Vec<u8>>,
    DeviceSlot,
);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentPayload {
    pub format: String,
    pub kind: String,
    pub repo_id: String,
    /// Standard base64 encoding of the 32-byte repository data key.
    pub data_key: String,
    /// Standard base64 encoding of the 20-byte TOTP secret.
    pub totp_secret: String,
}

/// Public key-envelope stored on the card and local metadata directory.
///
/// Nothing here is secret in plaintext: the data key and TOTP secret are
/// encrypted. The passphrase is never stored anywhere.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyEnvelope {
    pub format: String,
    pub kind: String,
    pub repo_id: String,
    pub kdf_algorithm: String,
    pub kdf: KdfConfig,
    pub wrapped_key: Sealed,
    pub totp_required: bool,
    pub totp_sealed: Sealed,
    /// When present, the stable object-ID key sealed under the current data
    /// key. Legacy envelopes omit it and derive the object-ID key from the
    /// data key. Data-key rotation sets this so object, chunk and manifest
    /// IDs stay unchanged while the data key and at-rest encryption change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_key_sealed: Option<Sealed>,
    pub created_at: u64,
    /// Additional per-device wrapped copies of the data key. Empty for
    /// envelopes created before device enrollment existed.
    #[serde(default)]
    pub device_slots: Vec<DeviceSlot>,
    /// Recovery codes that wrap the data key without TOTP.
    #[serde(default)]
    pub recovery_codes: Vec<RecoveryCodeSlot>,
    /// One-time pending device enrollment grants.
    #[serde(default)]
    pub enrollment_grants: Vec<EnrollmentGrant>,
}

fn key_aad(repo_id: &str, kdf: &KdfConfig, totp_required: bool) -> Vec<u8> {
    format!(
        "{FORMAT}|{ENVELOPE_KIND}|{repo_id}|argon2id|{}|{}|{}|{}|{totp_required}",
        kdf.salt, kdf.memory_kib, kdf.iterations, kdf.parallelism
    )
    .into_bytes()
}

fn device_aad(repo_id: &str, slot_id: &str, kdf: &KdfConfig) -> Vec<u8> {
    format!(
        "{FORMAT}|{ENVELOPE_KIND}|device|{repo_id}|{slot_id}|argon2id|{}|{}|{}|{}",
        kdf.salt, kdf.memory_kib, kdf.iterations, kdf.parallelism
    )
    .into_bytes()
}

fn recovery_aad(repo_id: &str, slot_id: &str, kdf: &KdfConfig) -> Vec<u8> {
    format!(
        "{FORMAT}|{ENVELOPE_KIND}|recovery|{repo_id}|{slot_id}|argon2id|{}|{}|{}|{}",
        kdf.salt, kdf.memory_kib, kdf.iterations, kdf.parallelism
    )
    .into_bytes()
}

fn enrollment_aad(repo_id: &str, grant_id: &str, kdf: &KdfConfig) -> Vec<u8> {
    format!(
        "{FORMAT}|enrollment-grant|{repo_id}|{grant_id}|argon2id|{}|{}|{}|{}",
        kdf.salt, kdf.memory_kib, kdf.iterations, kdf.parallelism
    )
    .into_bytes()
}

fn totp_aad(repo_id: &str) -> Vec<u8> {
    format!("{FORMAT}|totp-secret|{repo_id}").into_bytes()
}

fn id_key_aad(repo_id: &str) -> Vec<u8> {
    format!("{FORMAT}|{ENVELOPE_KIND}|{repo_id}|object-id-key").into_bytes()
}

fn parse_code(code: &str, prefix: &[&str], id_len: usize) -> Result<(String, String)> {
    let compact: String = code
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let parts: Vec<&str> = compact.split('-').collect();
    if parts.len() != prefix.len() + 2 {
        bail!("invalid code format (expected {})", prefix.join("-"));
    }
    for (actual, expected) in parts.iter().zip(prefix.iter()) {
        if actual != expected {
            bail!("invalid code format (expected {})", prefix.join("-"));
        }
    }
    let id = parts[prefix.len()].to_string();
    let secret = parts[prefix.len() + 1].to_string();
    if id.len() != id_len || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid code id");
    }
    if secret.len() < 32 || !secret.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid code secret");
    }
    let canonical = format!("{}-{}-{}", prefix.join("-"), id, secret);
    Ok((id, canonical))
}

fn canon_hex_secret(bytes: usize) -> String {
    crate::util::hex(&random_bytes::<32>()[..bytes])
}

impl KeyEnvelope {
    /// Create a new envelope with a fresh data key and TOTP secret.
    /// Returns the envelope and the in-memory data key for the caller.
    pub fn create(
        repo_id: &str,
        passphrase: &str,
        totp_secret: &[u8],
        kdf: KdfConfig,
        created_at: u64,
    ) -> Result<(Self, Zeroizing<[u8; KEY_LEN]>)> {
        if totp_secret.len() != totp::SECRET_LEN {
            bail!("TOTP secret must be {} bytes", totp::SECRET_LEN);
        }
        let kek = derive_key(passphrase, &kdf)?;
        let dek = Zeroizing::new(crate::util::random_bytes::<KEY_LEN>());
        let aad = key_aad(repo_id, &kdf, true);
        let wrapped_key = wrap_data_key(&dek, &kek, &aad)?;

        let totp_key = subkey(&dek, "frage/totp-secret/v1");
        let totp_sealed = seal_bytes(&totp_key, totp_secret, &totp_aad(repo_id))?;

        Ok((
            Self {
                format: FORMAT.to_string(),
                kind: ENVELOPE_KIND.to_string(),
                repo_id: repo_id.to_string(),
                kdf_algorithm: "argon2id".to_string(),
                kdf,
                wrapped_key,
                totp_required: true,
                totp_sealed,
                id_key_sealed: None,
                created_at,
                device_slots: Vec::new(),
                recovery_codes: Vec::new(),
                enrollment_grants: Vec::new(),
            },
            dek,
        ))
    }

    /// Unwrap the data key with the primary passphrase slot.
    fn unwrap_primary(
        &self,
        passphrase: &str,
        _unix_seconds: u64,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let kek = derive_key(passphrase, &self.kdf)?;
        unwrap_data_key(
            &self.wrapped_key,
            &kek,
            &key_aad(&self.repo_id, &self.kdf, self.totp_required),
        )
        .context("could not unlock repository key (wrong passphrase or damaged card)")
    }

    fn unwrap_any_passphrase(
        &self,
        passphrase: &str,
        unix_seconds: u64,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        match self.unwrap_primary(passphrase, unix_seconds) {
            Ok(dek) => Ok(dek),
            Err(primary_err) => {
                for slot in &self.device_slots {
                    let kek = derive_key(passphrase, &slot.kdf)?;
                    if let Ok(dek) = unwrap_data_key(
                        &slot.wrapped_key,
                        &kek,
                        &device_aad(&self.repo_id, &slot.id, &slot.kdf),
                    ) {
                        return Ok(dek);
                    }
                }
                Err(primary_err)
            }
        }
    }

    fn verify_totp(&self, dek: &[u8; KEY_LEN], totp_code: &str, unix_seconds: u64) -> Result<()> {
        if self.totp_required {
            let secret = self.decrypt_totp_secret(dek)?;
            if !totp::verify(&secret, totp_code, unix_seconds)? {
                bail!("invalid TOTP code");
            }
        }
        Ok(())
    }

    /// Unwrap the data key and verify a TOTP code.
    ///
    /// The passphrase may be the primary passphrase or an enrolled device
    /// credential. The TOTP secret is decrypted only in memory, verified, and
    /// zeroized.
    pub fn unlock(
        &self,
        passphrase: &str,
        totp_code: &str,
        unix_seconds: u64,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        self.validate()?;
        let dek = self.unwrap_any_passphrase(passphrase, unix_seconds)?;
        self.verify_totp(&dek, totp_code, unix_seconds)?;
        Ok(dek)
    }

    /// Unwrap the data key with a recovery code. Recovery codes do not need
    /// the TOTP secret because they are high-entropy single-purpose secrets.
    pub fn unlock_with_recovery_code(
        &self,
        code: &str,
        unix_seconds: u64,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let _now = unix_seconds;
        self.validate()?;
        let (id, canonical) = parse_code(code, &["frage", "rec"], 8)?;
        let slot = self
            .recovery_codes
            .iter()
            .find(|slot| slot.id == id)
            .ok_or_else(|| {
                anyhow!("recovery code was not recognized (it may have been rotated)")
            })?;
        let kek = derive_key(&canonical, &slot.kdf)?;
        unwrap_data_key(
            &slot.wrapped_key,
            &kek,
            &recovery_aad(&self.repo_id, &slot.id, &slot.kdf),
        )
        .context("invalid recovery code")
    }

    pub fn decrypt_totp_secret(&self, dek: &[u8; KEY_LEN]) -> Result<Zeroizing<Vec<u8>>> {
        let totp_key = subkey(dek, "frage/totp-secret/v1");
        let secret = Zeroizing::new(open_bytes(
            &totp_key,
            &self.totp_sealed,
            &totp_aad(&self.repo_id),
        )?);
        if secret.len() != totp::SECRET_LEN {
            bail!("stored TOTP secret has wrong length");
        }
        Ok(secret)
    }

    /// Return the stable key used for object, chunk and manifest IDs. Rotated
    /// envelopes carry `id_key_sealed`; legacy envelopes derive the ID key
    /// from the data key.
    pub fn object_id_key(&self, dek: &[u8; KEY_LEN]) -> Result<Zeroizing<[u8; 32]>> {
        match &self.id_key_sealed {
            Some(sealed) => {
                let plaintext = Zeroizing::new(
                    open_bytes(dek, sealed, &id_key_aad(&self.repo_id))
                        .context("authenticating repository object-id key")?,
                );
                if plaintext.len() != 32 {
                    bail!("stored repository object-id key has wrong length");
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&plaintext);
                Ok(key)
            }
            None => Ok(subkey(dek, "frage/object-id/v1")),
        }
    }

    /// Rotate the repository data key: generate a fresh data key, rewrap it
    /// under `new_passphrase` with `new_kdf`, preserve the TOTP secret and
    /// carry the current stable object-ID key into the new envelope. Device
    /// slots, recovery codes and enrollment grants cannot be rewrapped without
    /// their secrets, so they are cleared and become invalid.
    pub fn rotate_data_key(
        &self,
        old_dek: &[u8; KEY_LEN],
        new_passphrase: &str,
        new_kdf: KdfConfig,
    ) -> Result<(Self, Zeroizing<[u8; KEY_LEN]>)> {
        self.validate()?;
        let id_key = self.object_id_key(old_dek)?;
        let totp_secret = self.decrypt_totp_secret(old_dek)?;
        let kek = derive_key(new_passphrase, &new_kdf)?;
        let new_dek = Zeroizing::new(crate::util::random_bytes::<KEY_LEN>());
        let wrapped_key = wrap_data_key(
            &new_dek,
            &kek,
            &key_aad(&self.repo_id, &new_kdf, self.totp_required),
        )?;
        let id_key_sealed = Some(seal_bytes(
            &new_dek,
            &id_key[..],
            &id_key_aad(&self.repo_id),
        )?);
        let totp_key = subkey(&new_dek, "frage/totp-secret/v1");
        let totp_sealed = seal_bytes(&totp_key, &totp_secret, &totp_aad(&self.repo_id))?;
        let updated = Self {
            format: FORMAT.to_string(),
            kind: ENVELOPE_KIND.to_string(),
            repo_id: self.repo_id.clone(),
            kdf_algorithm: "argon2id".to_string(),
            kdf: new_kdf,
            wrapped_key,
            totp_required: self.totp_required,
            totp_sealed,
            id_key_sealed,
            created_at: self.created_at,
            device_slots: Vec::new(),
            recovery_codes: Vec::new(),
            enrollment_grants: Vec::new(),
        };
        updated.validate()?;
        if updated.object_id_key(&new_dek)? != id_key {
            bail!("rotated key envelope did not preserve the object-id key");
        }
        Ok((updated, new_dek))
    }

    /// Rewrap the same data key under a new primary passphrase and fresh KDF
    /// salt. Device slots, recovery codes and the TOTP secret are preserved.
    pub fn change_passphrase(
        &self,
        old_passphrase: &str,
        totp_code: &str,
        new_passphrase: &str,
        unix_seconds: u64,
        new_kdf: KdfConfig,
    ) -> Result<Self> {
        self.validate()?;
        let dek = self.unwrap_primary(old_passphrase, unix_seconds)?;
        self.verify_totp(&dek, totp_code, unix_seconds)?;
        let kek = derive_key(new_passphrase, &new_kdf)?;
        let wrapped_key = wrap_data_key(
            &dek,
            &kek,
            &key_aad(&self.repo_id, &new_kdf, self.totp_required),
        )?;
        let mut updated = self.clone();
        updated.kdf = new_kdf;
        updated.wrapped_key = wrapped_key;
        updated.validate()?;
        Ok(updated)
    }

    /// Rewrap the same data key under a new primary passphrase and fresh KDF
    /// salt without requiring the old passphrase. Used after unlocking the
    /// data key with a recovery code. Device slots, recovery codes and the
    /// TOTP secret are preserved.
    pub fn reset_passphrase_with_data_key(
        &self,
        dek: &[u8; KEY_LEN],
        new_passphrase: &str,
        new_kdf: KdfConfig,
    ) -> Result<Self> {
        self.validate()?;
        let kek = derive_key(new_passphrase, &new_kdf)?;
        let wrapped_key = wrap_data_key(
            dek,
            &kek,
            &key_aad(&self.repo_id, &new_kdf, self.totp_required),
        )?;
        let mut updated = self.clone();
        updated.kdf = new_kdf;
        updated.wrapped_key = wrapped_key;
        updated.validate()?;
        Ok(updated)
    }

    /// Replace all recovery codes with `count` new recovery codes. Old codes
    /// immediately stop working once the returned envelope is written.
    pub fn with_new_recovery_codes<F>(
        &self,
        dek: &[u8; KEY_LEN],
        unix_seconds: u64,
        mut make_kdf: F,
        count: usize,
    ) -> Result<(Self, Vec<String>)>
    where
        F: FnMut() -> KdfConfig,
    {
        self.validate()?;
        if count == 0 || count > 32 {
            bail!("recovery code count must be between 1 and 32");
        }
        let mut slots = Vec::with_capacity(count);
        let mut codes = Vec::with_capacity(count);
        let mut seen_ids = BTreeSet::new();
        for _ in 0..count {
            let mut id = random_hex(4);
            while !seen_ids.insert(id.clone()) {
                id = random_hex(4);
            }
            let secret = canon_hex_secret(20);
            let canonical = format!("FRAGE-REC-{id}-{secret}");
            let kdf_code = format!("frage-rec-{id}-{secret}");
            let kdf = make_kdf();
            let kek = derive_key(&kdf_code, &kdf)?;
            let wrapped_key = wrap_data_key(dek, &kek, &recovery_aad(&self.repo_id, &id, &kdf))?;
            slots.push(RecoveryCodeSlot {
                id,
                kdf,
                wrapped_key,
                created_at: unix_seconds,
            });
            codes.push(canonical);
        }
        let mut updated = self.clone();
        updated.recovery_codes = slots;
        updated.validate()?;
        Ok((updated, codes))
    }

    /// Add a per-device credential slot wrapping the same data key.
    pub fn with_device_slot(
        &self,
        dek: &[u8; KEY_LEN],
        label: &str,
        device_passphrase: &str,
        unix_seconds: u64,
        kdf: KdfConfig,
    ) -> Result<(Self, DeviceSlot)> {
        self.validate()?;
        if label.trim().is_empty() {
            bail!("device label must not be empty");
        }
        let mut id = random_hex(8);
        while self.device_slots.iter().any(|slot| slot.id == id) {
            id = random_hex(8);
        }
        let kek = derive_key(device_passphrase, &kdf)?;
        let wrapped_key = wrap_data_key(dek, &kek, &device_aad(&self.repo_id, &id, &kdf))?;
        let slot = DeviceSlot {
            id,
            label: label.trim().to_string(),
            kdf,
            wrapped_key,
            created_at: unix_seconds,
        };
        let mut updated = self.clone();
        updated.device_slots.push(slot.clone());
        updated.validate()?;
        Ok((updated, slot))
    }

    /// Remove one device credential slot. The primary passphrase always
    /// remains available.
    pub fn without_device_slot(&self, id: &str) -> Result<Self> {
        self.validate()?;
        let before = self.device_slots.len();
        let mut updated = self.clone();
        updated.device_slots.retain(|slot| slot.id != id);
        if updated.device_slots.len() == before {
            bail!("device slot not found: {id}");
        }
        updated.validate()?;
        Ok(updated)
    }

    /// Create a short-lived one-time enrollment invite carrying the unlocked
    /// data key and TOTP secret sealed under a fresh invite code.
    pub fn with_enrollment_grant<F>(
        &self,
        dek: &[u8; KEY_LEN],
        unix_seconds: u64,
        label: &str,
        ttl_seconds: u64,
        make_kdf: F,
    ) -> Result<(Self, String)>
    where
        F: FnOnce() -> KdfConfig,
    {
        self.validate()?;
        if ttl_seconds == 0 {
            bail!("enrollment grant lifetime must be positive");
        }
        if label.trim().is_empty() {
            bail!("device label must not be empty");
        }
        let totp_secret = self.decrypt_totp_secret(dek)?;
        let mut id = random_hex(8);
        while self.enrollment_grants.iter().any(|grant| grant.id == id) {
            id = random_hex(8);
        }
        let secret = canon_hex_secret(20);
        let canonical = format!("FRAGE-ENROLL-{id}-{secret}");
        let kdf_code = format!("frage-enroll-{id}-{secret}");
        let kdf = make_kdf();
        let kek = derive_key(&kdf_code, &kdf)?;
        let payload = EnrollmentPayload {
            format: FORMAT.to_string(),
            kind: "enrollment-grant-payload".to_string(),
            repo_id: self.repo_id.clone(),
            data_key: b64(dek),
            totp_secret: b64(&totp_secret),
        };
        let plaintext = serde_json::to_vec(&payload).context("encoding enrollment payload")?;
        let sealed = seal_bytes(&kek, &plaintext, &enrollment_aad(&self.repo_id, &id, &kdf))?;
        let grant = EnrollmentGrant {
            id,
            label: label.trim().to_string(),
            kdf,
            sealed,
            expires_at: unix_seconds.saturating_add(ttl_seconds),
            created_at: unix_seconds,
        };
        let mut updated = self.clone();
        updated
            .enrollment_grants
            .retain(|existing| existing.expires_at > unix_seconds);
        updated.enrollment_grants.push(grant);
        updated.validate()?;
        Ok((updated, canonical))
    }

    /// Claim a one-time enrollment invite: decrypt the data key and TOTP
    /// secret, remove the consumed grant, and add a new device credential slot
    /// protected by `device_passphrase`.
    pub fn claim_enrollment(
        &self,
        code: &str,
        device_passphrase: &str,
        device_kdf: KdfConfig,
        unix_seconds: u64,
    ) -> Result<EnrollmentClaim> {
        self.validate()?;
        let (id, canonical) = parse_code(code, &["frage", "enroll"], 16)?;
        let grant = self
            .enrollment_grants
            .iter()
            .find(|grant| grant.id == id)
            .ok_or_else(|| anyhow!("enrollment invite was not recognized or was already used"))?;
        if grant.expires_at <= unix_seconds {
            bail!("enrollment invite has expired");
        }
        let kek = derive_key(&canonical, &grant.kdf)?;
        let plaintext = open_bytes(
            &kek,
            &grant.sealed,
            &enrollment_aad(&self.repo_id, &grant.id, &grant.kdf),
        )
        .context("invalid enrollment invite code")?;
        let payload: EnrollmentPayload =
            serde_json::from_slice(&plaintext).context("decoding enrollment payload")?;
        if payload.format != FORMAT || payload.kind != "enrollment-grant-payload" {
            bail!("invalid enrollment payload header");
        }
        if payload.repo_id != self.repo_id {
            bail!("enrollment invite belongs to a different repository");
        }
        let key_bytes = b64_decode(&payload.data_key).context("decoding enrollment data key")?;
        if key_bytes.len() != KEY_LEN {
            bail!("enrollment data key has wrong length");
        }
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        dek.copy_from_slice(&key_bytes);
        let totp_secret = Zeroizing::new(
            b64_decode(&payload.totp_secret).context("decoding enrollment TOTP secret")?,
        );
        if totp_secret.len() != totp::SECRET_LEN {
            bail!("enrollment TOTP secret has wrong length");
        }
        // Verify that the recovered data key actually decrypts this envelope's
        // TOTP secret before granting a device slot.
        let expected = self.decrypt_totp_secret(&dek)?;
        if *expected != *totp_secret {
            bail!("enrollment payload does not match repository key envelope");
        }

        let mut without_grant = self.clone();
        without_grant.enrollment_grants.retain(|item| item.id != id);
        let (updated, slot) = without_grant.with_device_slot(
            &dek,
            &grant.label,
            device_passphrase,
            unix_seconds,
            device_kdf,
        )?;
        Ok((updated, dek, totp_secret, slot))
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != FORMAT {
            bail!("unsupported key envelope format: {}", self.format);
        }
        if self.kind != ENVELOPE_KIND {
            bail!("unexpected key envelope kind: {}", self.kind);
        }
        if self.kdf_algorithm != "argon2id" {
            bail!("unsupported KDF algorithm: {}", self.kdf_algorithm);
        }
        if self.repo_id.is_empty() {
            bail!("key envelope has no repository id");
        }
        let mut ids = BTreeSet::new();
        for slot in &self.device_slots {
            if slot.id.is_empty() || slot.label.is_empty() {
                bail!("device slot has an empty id or label");
            }
            if !ids.insert(format!("device:{}", slot.id)) {
                bail!("duplicate device slot id: {}", slot.id);
            }
        }
        for slot in &self.recovery_codes {
            if slot.id.is_empty() {
                bail!("recovery code slot has an empty id");
            }
            if !ids.insert(format!("recovery:{}", slot.id)) {
                bail!("duplicate recovery code slot id: {}", slot.id);
            }
        }
        for grant in &self.enrollment_grants {
            if grant.id.is_empty() || grant.label.is_empty() {
                bail!("enrollment grant has an empty id or label");
            }
            if !ids.insert(format!("grant:{}", grant.id)) {
                bail!("duplicate enrollment grant id: {}", grant.id);
            }
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self).context("encoding key envelope")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let envelope: Self = serde_json::from_slice(bytes).context("decoding key envelope")?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Write both envelope copies.
    pub fn write_copies(&self, repo_dir: &Path) -> Result<()> {
        self.validate()?;
        let bytes = self.to_bytes()?;
        write_file_durable(&repo_dir.join(KEY_FILE_A), &bytes)?;
        write_file_durable(&repo_dir.join(KEY_FILE_B), &bytes)?;
        Ok(())
    }

    /// Load an envelope, using the other copy if one copy is missing/corrupt.
    /// If both copies are valid but different, refuse to guess.
    pub fn load(repo_dir: &Path) -> Result<Self> {
        let mut valid: Vec<Self> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for name in [KEY_FILE_A, KEY_FILE_B] {
            let path = repo_dir.join(name);
            match read_file(&path)
                .and_then(|bytes| Self::from_bytes(&bytes))
                .with_context(|| format!("loading {name}"))
            {
                Ok(envelope) => valid.push(envelope),
                Err(err) => errors.push(format!("{name}: {err:#}")),
            }
        }
        match valid.len() {
            0 => Err(anyhow!(
                "no valid key envelope copy found ({}): {}",
                repo_dir.display(),
                errors.join("; ")
            )),
            1 => Ok(valid.remove(0)),
            _ => {
                if valid[0] == valid[1] {
                    Ok(valid.remove(0))
                } else {
                    bail!("key envelope copies are both valid but differ; refusing to choose one")
                }
            }
        }
    }
}

/// Small helper used by tests and diagnostics to show a masked key check value.
pub fn key_check_value(dek: &[u8; KEY_LEN]) -> String {
    let digest = blake3::hash(dek);
    b64(&digest.as_bytes()[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_kdf() -> KdfConfig {
        KdfConfig::for_tests()
    }

    #[test]
    fn legacy_envelope_without_extra_fields_loads() {
        let secret = crate::totp::generate_secret();
        let (env, _) =
            KeyEnvelope::create("repo1", "passphrase-123", &secret[..], test_kdf(), 10).unwrap();
        let mut value = serde_json::to_value(&env).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("device_slots");
        obj.remove("recovery_codes");
        obj.remove("enrollment_grants");
        let legacy = KeyEnvelope::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(legacy.device_slots.is_empty());
        assert!(legacy.recovery_codes.is_empty());
        assert!(legacy.enrollment_grants.is_empty());
        assert_eq!(legacy, env);
    }

    #[test]
    fn recovery_codes_wrap_same_data_key_and_can_be_rotated() {
        let secret = crate::totp::generate_secret();
        let now = 1_700_000_000u64;
        let (env, dek) =
            KeyEnvelope::create("repo1", "old-passphrase-1", &secret[..], test_kdf(), now).unwrap();
        let (env, codes) = env.with_new_recovery_codes(&dek, now, test_kdf, 3).unwrap();
        assert_eq!(codes.len(), 3);
        let unlocked = env.unlock_with_recovery_code(&codes[1], now).unwrap();
        assert_eq!(*unlocked, *dek);
        assert!(env
            .unlock_with_recovery_code("FRAGE-REC-00000000-deadbeef", now)
            .is_err());
        let (rotated, new_codes) = env
            .with_new_recovery_codes(&dek, now + 1, test_kdf, 2)
            .unwrap();
        assert!(rotated
            .unlock_with_recovery_code(&codes[0], now + 2)
            .is_err());
        assert_eq!(
            *rotated
                .unlock_with_recovery_code(&new_codes[0], now + 2)
                .unwrap(),
            *dek
        );
    }

    #[test]
    fn device_slot_enrollment_and_revoke_work() {
        let secret = crate::totp::generate_secret();
        let now = 1_700_000_000u64;
        let (env, dek) =
            KeyEnvelope::create("repo1", "primary-passphrase", &secret[..], test_kdf(), now)
                .unwrap();
        let (with_grant, invite) = env
            .with_enrollment_grant(&dek, now, "laptop", 60, test_kdf)
            .unwrap();
        let (enrolled, claimed_dek, claimed_secret, slot) = with_grant
            .claim_enrollment(&invite, "laptop-passphrase", test_kdf(), now + 10)
            .unwrap();
        assert_eq!(*claimed_dek, *dek);
        assert_eq!(*claimed_secret, secret[..]);
        assert_eq!(slot.label, "laptop");
        assert!(enrolled
            .claim_enrollment(&invite, "another-passphrase", test_kdf(), now + 11)
            .is_err());
        assert!(enrolled.enrollment_grants.is_empty());
        let code = crate::totp::code_at(&secret[..], now + 20).unwrap();
        let via_device = enrolled
            .unlock("laptop-passphrase", &code, now + 20)
            .unwrap();
        assert_eq!(*via_device, *dek);
        let via_primary = enrolled
            .unlock("primary-passphrase", &code, now + 20)
            .unwrap();
        assert_eq!(*via_primary, *dek);
        let revoked = enrolled.without_device_slot(&slot.id).unwrap();
        assert!(revoked
            .unlock("laptop-passphrase", &code, now + 20)
            .is_err());
        assert!(revoked
            .unlock("primary-passphrase", &code, now + 20)
            .is_ok());
    }

    #[test]
    fn data_key_rotation_preserves_id_key_and_totp_and_clears_slots() {
        let secret = crate::totp::generate_secret();
        let now = 1_700_000_000u64;
        let (env, dek) =
            KeyEnvelope::create("repo1", "primary-passphrase", &secret[..], test_kdf(), now)
                .unwrap();
        let (env, codes) = env.with_new_recovery_codes(&dek, now, test_kdf, 2).unwrap();
        let (env, _slot) = env
            .with_device_slot(&dek, "laptop", "device-passphrase", now, test_kdf())
            .unwrap();
        let (env, _invite) = env
            .with_enrollment_grant(&dek, now, "pending", 60, test_kdf)
            .unwrap();
        let old_id_key = env.object_id_key(&dek).unwrap();
        assert!(env.id_key_sealed.is_none());

        let (rotated, new_dek) = env
            .rotate_data_key(&dek, "rotated-passphrase", test_kdf())
            .unwrap();
        assert_ne!(*new_dek, *dek);
        assert!(rotated.id_key_sealed.is_some());
        assert_eq!(*rotated.object_id_key(&new_dek).unwrap(), *old_id_key);
        assert_eq!(*rotated.decrypt_totp_secret(&new_dek).unwrap(), secret[..]);
        assert!(rotated.device_slots.is_empty());
        assert!(rotated.recovery_codes.is_empty());
        assert!(rotated.enrollment_grants.is_empty());
        let code = crate::totp::code_at(&secret[..], now + 5).unwrap();
        assert!(rotated
            .unlock("primary-passphrase", &code, now + 5)
            .is_err());
        assert!(rotated.unlock("device-passphrase", &code, now + 5).is_err());
        assert_eq!(
            *rotated
                .unlock("rotated-passphrase", &code, now + 5)
                .unwrap(),
            *new_dek
        );
        assert!(rotated
            .unlock_with_recovery_code(&codes[0], now + 5)
            .is_err());
    }

    #[test]
    fn expired_enrollment_invite_is_rejected() {
        let secret = crate::totp::generate_secret();
        let now = 1_700_000_000u64;
        let (env, dek) =
            KeyEnvelope::create("repo1", "primary-passphrase", &secret[..], test_kdf(), now)
                .unwrap();
        let (with_grant, invite) = env
            .with_enrollment_grant(&dek, now, "laptop", 5, test_kdf)
            .unwrap();
        let err = with_grant
            .claim_enrollment(&invite, "laptop-passphrase", test_kdf(), now + 6)
            .unwrap_err();
        assert!(format!("{err:#}").contains("expired"));
    }

    #[test]
    fn passphrase_change_rewraps_primary_and_keeps_recovery() {
        let secret = crate::totp::generate_secret();
        let now = 1_700_000_000u64;
        let (env, dek) =
            KeyEnvelope::create("repo1", "old-passphrase-1", &secret[..], test_kdf(), now).unwrap();
        let (env, codes) = env.with_new_recovery_codes(&dek, now, test_kdf, 1).unwrap();
        let code = crate::totp::code_at(&secret[..], now + 5).unwrap();
        let changed = env
            .change_passphrase(
                "old-passphrase-1",
                &code,
                "new-passphrase-2",
                now + 5,
                test_kdf(),
            )
            .unwrap();
        assert!(changed.unlock("old-passphrase-1", &code, now + 5).is_err());
        assert_eq!(
            *changed.unlock("new-passphrase-2", &code, now + 5).unwrap(),
            *dek
        );
        assert_eq!(
            *changed
                .unlock_with_recovery_code(&codes[0], now + 5)
                .unwrap(),
            *dek
        );
        assert!(env
            .change_passphrase(
                "wrong-passphrase",
                &code,
                "new-passphrase-2",
                now + 5,
                test_kdf()
            )
            .is_err());
    }
}
