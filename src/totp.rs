//! RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 seconds) with RFC 4226 dynamic
//! truncation. The TOTP secret is generated at first initialization, shown to
//! the user for enrollment in an authenticator, and stored on the card only
//! encrypted under the repository data key.

use anyhow::{anyhow, bail, Result};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::crypto::constant_time_eq;
use crate::util::random_bytes;

pub const SECRET_LEN: usize = 20;
pub const DIGITS: u32 = 6;
pub const PERIOD_SECONDS: u64 = 30;

type HmacSha1 = Hmac<Sha1>;

pub fn generate_secret() -> Zeroizing<[u8; SECRET_LEN]> {
    Zeroizing::new(random_bytes::<SECRET_LEN>())
}

pub fn encode_secret(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

pub fn decode_secret(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let normalized: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(|c| c.to_uppercase())
        .collect();
    let bytes = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|_| anyhow!("invalid base32 TOTP secret"))?;
    if bytes.len() != SECRET_LEN {
        bail!("TOTP secret must be {SECRET_LEN} bytes");
    }
    Ok(Zeroizing::new(bytes))
}

pub fn code_for_step(secret: &[u8], step: u64) -> Result<String> {
    let mut mac = HmacSha1::new_from_slice(secret).map_err(|_| anyhow!("invalid HMAC key"))?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10u32.pow(DIGITS);
    Ok(format!(
        "{:0width$}",
        binary % modulus,
        width = DIGITS as usize
    ))
}

pub fn code_at(secret: &[u8], unix_seconds: u64) -> Result<String> {
    code_for_step(secret, unix_seconds / PERIOD_SECONDS)
}

/// Verify a TOTP code with a one-step clock skew window (-1, 0, +1).
pub fn verify(secret: &[u8], code: &str, unix_seconds: u64) -> Result<bool> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return Ok(false);
    }
    let current_step = unix_seconds / PERIOD_SECONDS;
    let steps = [
        current_step.saturating_sub(1),
        current_step,
        current_step.saturating_add(1),
    ];
    for step in steps {
        let expected = code_for_step(secret, step)?;
        if constant_time_eq(expected.as_bytes(), code.as_bytes()) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn otpauth_uri(label: &str, secret: &[u8]) -> String {
    let encoded_secret = encode_secret(secret);
    // Label is fixed by the caller (currently "Frage:card"); percent-encode
    // spaces defensively without adding a URL dependency.
    let label = label.replace(' ', "%20");
    format!(
        "otpauth://totp/{label}?secret={encoded_secret}&issuer=Frage&algorithm=SHA1&digits={DIGITS}&period={PERIOD_SECONDS}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector_truncated_to_six_digits() {
        // RFC 6238 SHA1 seed "12345678901234567890", time 59s -> 94287082.
        // Our 6-digit code is the same truncated value modulo 10^6: 287082.
        let secret = b"12345678901234567890";
        assert_eq!(code_at(secret, 59).unwrap(), "287082");
        assert!(verify(secret, "287082", 59).unwrap());
        assert!(!verify(secret, "000000", 59).unwrap());
    }

    #[test]
    fn accepts_one_step_of_clock_skew() {
        let secret = b"12345678901234567890";
        let code = code_at(secret, 120).unwrap();
        assert!(verify(secret, &code, 90).unwrap());
        assert!(verify(secret, &code, 150).unwrap());
        assert!(!verify(secret, &code, 180).unwrap());
    }

    #[test]
    fn secret_round_trip() {
        let secret = generate_secret();
        let encoded = encode_secret(&*secret);
        let decoded = decode_secret(&encoded).unwrap();
        assert_eq!(&*decoded, &*secret);
    }
}
