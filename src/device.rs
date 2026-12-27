//! Explicit physical block-device safety gates.
//!
//! Physical devices are never addressed by the safe default file/raw modes.
//! Option D routes a very small set of device paths through an explicit
//! `--mode device` flow:
//!
//! - only whole-disk targets are accepted (Windows `\\.\PhysicalDriveN` with
//!   `N > 0`, or an existing Unix block device under `/dev/`);
//! - the OS/boot disk is refused;
//! - a mounted filesystem/volume on the disk is refused;
//! - device capacity, model and serial are probed where the OS exposes them;
//! - the caller must provide a typed confirmation token derived from the
//!   normalized path, probed size and device identity fingerprint.
//!
//! These checks are deliberately conservative and best-effort: they reduce
//! the chance of pointing Frage at the wrong disk, but they do not replace
//! operator care or OS-level safeguards. Physical flash also retains
//! wear-levelling and over-provisioning behaviour that software cannot erase.

#[cfg(any(unix, test))]
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::Read;
#[cfg(all(unix, not(target_os = "linux")))]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{anyhow, bail, Context, Result};

pub const DEVICE_CONFIRM_ENV: &str = "FRAGE_DEVICE_CONFIRM";
const TOKEN_PREFIX: &str = "FRAGE-DEVICE";
const PROBE_BYTES: usize = 64 * 1024;
const CONTAINER_MAGIC: &[u8] = b"FRAGEBLK1";

fn process_confirmation() -> &'static Mutex<Option<String>> {
    static CONFIRMATION: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    CONFIRMATION.get_or_init(|| Mutex::new(None))
}

/// Set (or clear) the process-wide explicit device confirmation token, used
/// by the CLI's global `--confirm-device` option.
pub fn set_process_confirmation(token: Option<&str>) {
    if let Ok(mut guard) = process_confirmation().lock() {
        *guard = token
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
    }
}

/// Return the explicit confirmation token supplied on the command line or in
/// `FRAGE_DEVICE_CONFIRM`.
pub fn provided_confirmation() -> Option<String> {
    if let Ok(guard) = process_confirmation().lock() {
        if let Some(token) = guard.as_ref() {
            return Some(token.clone());
        }
    }
    std::env::var(DEVICE_CONFIRM_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Whether a path looks like a physical-device namespace path and therefore
/// must go through the explicit device gates instead of file/raw resolution.
pub fn is_device_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.starts_with(r"\\.\") || text.starts_with(r"\\?\GLOBALROOT")
    } else {
        text.starts_with("/dev/")
    }
}

/// Probed identity of a physical device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub path: PathBuf,
    pub normalized_path: String,
    pub size_bytes: u64,
    pub model: String,
    pub serial: String,
    pub fingerprint: String,
}

impl DeviceInfo {
    /// The exact string the operator must type to authorize an operation on
    /// this device. It is derived from the normalized path, probed size and
    /// device identity fingerprint.
    pub fn confirmation_token(&self) -> String {
        format!(
            "{TOKEN_PREFIX} {} {} {}",
            self.normalized_path, self.size_bytes, self.fingerprint
        )
    }

    pub fn size_mib(&self) -> u64 {
        self.size_bytes / (1024 * 1024)
    }

    /// Verify that a freshly probed device identity matches this expected
    /// identity exactly (path, size, model, serial and fingerprint).
    pub fn ensure_matches(&self, current: &DeviceInfo) -> Result<()> {
        if self != current {
            bail!(
                "device identity changed for {}: expected path={} size={} model='{}' serial='{}' fingerprint={}; got path={} size={} model='{}' serial='{}' fingerprint={}",
                self.path.display(),
                self.normalized_path,
                self.size_bytes,
                self.model,
                self.serial,
                self.fingerprint,
                current.normalized_path,
                current.size_bytes,
                current.model,
                current.serial,
                current.fingerprint
            );
        }
        Ok(())
    }

    /// Re-probe the device and refuse to continue if its identity changed.
    pub fn verify_current(&self) -> Result<()> {
        let current = inspect_device(&self.path)?;
        self.ensure_matches(&current)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedDevicePath {
    normalized: String,
    #[cfg(windows)]
    disk_number: u32,
}

fn parse_device_path(path: &Path) -> Result<ParsedDevicePath> {
    if path.as_os_str().is_empty() {
        bail!("device path is empty");
    }
    let text = path.to_string_lossy();
    #[cfg(windows)]
    {
        let lower = text.to_ascii_lowercase();
        let rest = lower.strip_prefix(r"\\.\").ok_or_else(|| {
            anyhow!(
                "refusing device target {}: Windows device mode only accepts \\\\.\\PhysicalDriveN whole-disk paths",
                path.display()
            )
        })?;
        let digits = rest.strip_prefix("physicaldrive").ok_or_else(|| {
            anyhow!(
                "refusing device target {}: only \\\\.\\PhysicalDriveN whole-disk paths are supported (volume and partition paths are refused)",
                path.display()
            )
        })?;
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            bail!(
                "refusing device target {}: PhysicalDrive number is missing or invalid",
                path.display()
            );
        }
        let disk_number: u32 = digits.parse().map_err(|_| {
            anyhow!(
                "refusing device target {}: PhysicalDrive number is too large",
                path.display()
            )
        })?;
        if disk_number == 0 {
            bail!(
                "refusing device target {}: PhysicalDrive0 is normally the OS/system/boot disk and is never allowed",
                path.display()
            );
        }
        Ok(ParsedDevicePath {
            normalized: format!(r"\\.\PhysicalDrive{disk_number}"),
            disk_number,
        })
    }
    #[cfg(unix)]
    {
        if !text.starts_with("/dev/") || text == "/dev/" {
            bail!(
                "refusing device target {}: Unix device mode only accepts existing block devices under /dev/",
                path.display()
            );
        }
        let meta = fs::metadata(path).with_context(|| {
            format!(
                "refusing device target {}: cannot stat device path",
                path.display()
            )
        })?;
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_block_device() {
            bail!(
                "refusing device target {}: not a block device",
                path.display()
            );
        }
        Ok(ParsedDevicePath {
            normalized: text.to_string(),
        })
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = text;
        bail!("physical device mode is not supported on this platform");
    }
}

fn make_fingerprint(normalized_path: &str, size_bytes: u64, model: &str, serial: &str) -> String {
    let material = format!("{normalized_path}|{size_bytes}|{model}|{serial}");
    let hash = blake3::hash(material.as_bytes()).to_hex().to_string();
    hash[..16].to_string()
}

/// Inspect and validate a physical device without writing to it. Requires no
/// confirmation token; used to display identity and derive the token.
pub fn inspect_device(path: &Path) -> Result<DeviceInfo> {
    let parsed = parse_device_path(path)?;
    #[cfg(windows)]
    let (size_bytes, model, serial) = windows_probe(&parsed)?;
    #[cfg(unix)]
    let (size_bytes, model, serial) = unix_probe(&parsed, path)?;
    #[cfg(not(any(windows, unix)))]
    bail!("physical device mode is not supported on this platform");

    if size_bytes == 0 {
        bail!(
            "refusing device target {}: could not determine device size",
            parsed.normalized
        );
    }
    let normalized_path = parsed.normalized.clone();
    let fingerprint = make_fingerprint(&normalized_path, size_bytes, &model, &serial);
    Ok(DeviceInfo {
        path: PathBuf::from(&normalized_path),
        normalized_path,
        size_bytes,
        model,
        serial,
        fingerprint,
    })
}

/// Inspect the device and require the exact typed confirmation token.
pub fn authorize_device(path: &Path, explicit_token: Option<&str>) -> Result<DeviceInfo> {
    let info = inspect_device(path)?;
    let expected = info.confirmation_token();
    let provided = explicit_token
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(provided_confirmation);
    match provided {
        Some(token) if token == expected => Ok(info),
        Some(_) => bail!(
            "device confirmation token did not match for {}; the expected token is: {expected}",
            info.normalized_path
        ),
        None => bail!(
            "explicit typed confirmation is required before using physical device {};\n  re-run with --confirm-device \"{}\" or set {DEVICE_CONFIRM_ENV} to that exact value.\n  Before confirming, verify the path, model and serial: model='{}' serial='{}' size={} bytes.",
            info.normalized_path,
            expected,
            info.model,
            info.serial,
            info.size_bytes
        ),
    }
}

/// Validate a device target that is about to be formatted. In addition to the
/// confirmation token, require a capacity that fits the probed device and
/// refuse non-blank or already-formatted devices unless `force_claim` is set.
/// The existing Frage container magic is always refused.
pub fn authorize_new_container(
    path: &Path,
    capacity_mib: u64,
    explicit_token: Option<&str>,
    force_claim: bool,
) -> Result<DeviceInfo> {
    if capacity_mib == 0 {
        bail!("device mode requires an explicit non-zero --preallocate-mib capacity");
    }
    let info = authorize_device(path, explicit_token)?;
    let capacity_bytes = capacity_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow!("device capacity is too large"))?;
    if capacity_bytes > info.size_bytes {
        bail!(
            "requested container capacity {} MiB exceeds probed device size {} bytes ({} MiB)",
            capacity_mib,
            info.size_bytes,
            info.size_mib()
        );
    }
    let mut file = open_device_rw(&info.path)?;
    let mut probe = vec![0u8; PROBE_BYTES];
    let read = read_up_to(&mut file, &mut probe)?;
    probe.truncate(read);
    let all_zero = probe.iter().all(|byte| *byte == 0);
    if probe.len() >= CONTAINER_MAGIC.len() && &probe[..CONTAINER_MAGIC.len()] == CONTAINER_MAGIC {
        bail!(
            "refusing to initialize over {}: it already contains a FRAGEBLK1 container; open it as a device remote instead",
            info.normalized_path
        );
    }
    if !all_zero && !force_claim {
        bail!(
            "refusing to claim {}: the first {} bytes are not blank (existing filesystem/data/partition table?); verify this is a spare device or pass --force-claim with full knowledge that existing data will be overwritten",
            info.normalized_path,
            PROBE_BYTES
        );
    }
    Ok(info)
}

fn open_device_rw(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("opening physical device {}", path.display()))
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).context("reading physical device"),
        }
    }
    Ok(total)
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = !0usize as Handle;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ_WRITE: u32 = 0x0000_0003;
    const OPEN_EXISTING: u32 = 3;
    const ERROR_NO_MORE_FILES: u32 = 18;
    const ERROR_MORE_DATA: u32 = 234;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: Handle,
    }

    extern "system" {
        fn DeviceIoControl(
            handle: Handle,
            ioctl: u32,
            in_buffer: *mut c_void,
            in_size: u32,
            out_buffer: *mut c_void,
            out_size: u32,
            returned: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn FindFirstVolumeW(buffer: *mut u16, len: u32) -> Handle;
        fn FindNextVolumeW(handle: Handle, buffer: *mut u16, len: u32) -> i32;
        fn FindVolumeClose(handle: Handle) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            create: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    fn ioctl(
        handle: Handle,
        code: u32,
        input: Option<&mut [u8]>,
        output: &mut [u8],
    ) -> std::result::Result<u32, u32> {
        let mut returned = 0u32;
        let (in_ptr, in_len) = match input {
            Some(bytes) => (bytes.as_mut_ptr() as *mut c_void, bytes.len() as u32),
            None => (std::ptr::null_mut(), 0),
        };
        let ok = unsafe {
            DeviceIoControl(
                handle,
                code,
                in_ptr,
                in_len,
                output.as_mut_ptr() as *mut c_void,
                output.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(unsafe { GetLastError() })
        } else {
            Ok(returned)
        }
    }

    fn mounted_disk_numbers() -> Result<Vec<u32>> {
        let mut disks = Vec::new();
        let mut buffer = [0u16; 260];
        let find = unsafe { FindFirstVolumeW(buffer.as_mut_ptr(), buffer.len() as u32) };
        if find == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                return Ok(disks);
            }
            bail!("could not enumerate Windows volumes to check for mounted filesystems (error {err})");
        }
        loop {
            let volume = wide_path_to_string(&buffer);
            let handle = match open_volume(&volume) {
                Ok(handle) => handle,
                Err(err) => {
                    unsafe {
                        FindVolumeClose(find);
                    }
                    bail!(
                        "could not open Windows volume {volume} while checking for mounted filesystems (error {err}); refusing device operation"
                    );
                }
            };
            let mut output = vec![0u8; 1024];
            let parsed = match ioctl(
                handle,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                None,
                &mut output,
            ) {
                Ok(returned) => parse_disk_extents(&output, returned),
                Err(err) if err == ERROR_MORE_DATA => Err(anyhow!(
                    "Windows volume {volume} has too many disk extents to verify safely (error {err})"
                )),
                Err(err) => Err(anyhow!(
                    "could not query disk extents for Windows volume {volume} (error {err}); refusing device operation"
                )),
            };
            unsafe {
                CloseHandle(handle);
            }
            match parsed {
                Ok(volume_disks) => disks.extend(volume_disks),
                Err(err) => {
                    unsafe {
                        FindVolumeClose(find);
                    }
                    return Err(err);
                }
            }
            let more = unsafe { FindNextVolumeW(find, buffer.as_mut_ptr(), buffer.len() as u32) };
            if more == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_NO_MORE_FILES {
                    unsafe {
                        FindVolumeClose(find);
                    }
                    bail!("volume enumeration failed with Windows error {err}");
                }
                break;
            }
        }
        unsafe {
            FindVolumeClose(find);
        }
        disks.sort_unstable();
        disks.dedup();
        Ok(disks)
    }

    /// Parse a `VOLUME_DISK_EXTENTS` buffer after a successful
    /// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` call. Rejects truncated,
    /// zero-extent, oversized or out-of-bounds responses instead of silently
    /// dropping extents.
    pub(super) fn parse_disk_extents(output: &[u8], returned: u32) -> Result<Vec<u32>> {
        const HEADER_LEN: usize = 8;
        const EXTENT_LEN: usize = 24;
        const MAX_EXTENTS: usize = 64;
        let returned = returned as usize;
        if returned < HEADER_LEN || returned > output.len() {
            bail!(
                "Windows volume disk-extent response length {returned} is invalid for a {}-byte buffer",
                output.len()
            );
        }
        let count = u32::from_le_bytes(output[0..4].try_into().unwrap()) as usize;
        if count == 0 {
            bail!("Windows volume reported zero disk extents");
        }
        if count > MAX_EXTENTS {
            bail!("Windows volume reported an unreasonable disk extent count ({count})");
        }
        let required = count
            .checked_mul(EXTENT_LEN)
            .and_then(|value| value.checked_add(HEADER_LEN))
            .ok_or_else(|| anyhow!("Windows volume disk extent size overflow"))?;
        if returned < required || required > output.len() {
            bail!(
                "Windows volume disk-extent response is truncated: need {required} bytes for {count} extents, got {returned} bytes in a {}-byte buffer",
                output.len()
            );
        }
        let mut disks = Vec::with_capacity(count);
        for index in 0..count {
            let offset = HEADER_LEN + index * EXTENT_LEN;
            let disk = u32::from_le_bytes(output[offset..offset + 4].try_into().unwrap());
            let extent_length =
                u64::from_le_bytes(output[offset + 16..offset + 24].try_into().unwrap());
            if extent_length == 0 {
                bail!("Windows volume reported a zero-length disk extent");
            }
            disks.push(disk);
        }
        Ok(disks)
    }

    fn wide_path_to_string(buffer: &[u16]) -> String {
        let len = buffer
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..len])
    }

    fn open_volume(volume: &str) -> std::result::Result<Handle, u32> {
        let wide: Vec<u16> = volume.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            Err(unsafe { GetLastError() })
        } else {
            Ok(handle)
        }
    }

    fn read_utf8_c_string(buffer: &[u8], offset: u32) -> String {
        if offset == 0 || offset as usize >= buffer.len() {
            return "unknown".to_string();
        }
        let start = offset as usize;
        let end = buffer[start..]
            .iter()
            .position(|byte| *byte == 0)
            .map(|pos| start + pos)
            .unwrap_or(buffer.len());
        let text = String::from_utf8_lossy(&buffer[start..end])
            .trim()
            .to_string();
        if text.is_empty() {
            "unknown".to_string()
        } else {
            text
        }
    }

    pub(super) fn probe(parsed: &ParsedDevicePath) -> Result<(u64, String, String)> {
        let mounted = mounted_disk_numbers()?;
        if mounted.contains(&parsed.disk_number) {
            bail!(
                "refusing device target {}: it contains a mounted volume/partition; dismount or remove volumes first (or use --mode file/block on a container file)",
                parsed.normalized
            );
        }
        let file = open_device_rw(Path::new(&parsed.normalized))?;
        let handle = file.as_raw_handle() as Handle;

        let mut length_buffer = [0u8; 8];
        ioctl(handle, IOCTL_DISK_GET_LENGTH_INFO, None, &mut length_buffer).map_err(|err| {
            anyhow!(
                "could not query the size of {} (Windows error {err}); refusing to use a device with unknown geometry",
                parsed.normalized
            )
        })?;
        let size_signed = i64::from_le_bytes(length_buffer);
        if size_signed <= 0 {
            bail!(
                "device {} reported an invalid size ({size_signed})",
                parsed.normalized
            );
        }
        let size_bytes = size_signed as u64;

        let mut query = [0u8; 12];
        // PropertyId = StorageDeviceProperty (0), QueryType = PropertyStandardQuery (0).
        let mut output = vec![0u8; 1024];
        let (model, serial) = match ioctl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&mut query),
            &mut output,
        ) {
            Ok(returned) => {
                if returned >= 36 {
                    let vendor_offset = u32::from_le_bytes(output[12..16].try_into().unwrap());
                    let product_offset = u32::from_le_bytes(output[16..20].try_into().unwrap());
                    let revision_offset = u32::from_le_bytes(output[20..24].try_into().unwrap());
                    let serial_offset = u32::from_le_bytes(output[24..28].try_into().unwrap());
                    let vendor = read_utf8_c_string(&output, vendor_offset);
                    let product = read_utf8_c_string(&output, product_offset);
                    let revision = read_utf8_c_string(&output, revision_offset);
                    let serial = read_utf8_c_string(&output, serial_offset);
                    let model = format!("{vendor} {product} {revision}")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    let model = if model.is_empty() {
                        "unknown".to_string()
                    } else {
                        model
                    };
                    (model, serial)
                } else {
                    ("unknown".to_string(), "unknown".to_string())
                }
            }
            Err(_) => ("unknown".to_string(), "unknown".to_string()),
        };
        Ok((size_bytes, model, serial))
    }
}

#[cfg(windows)]
fn windows_probe(parsed: &ParsedDevicePath) -> Result<(u64, String, String)> {
    windows::probe(parsed)
}

#[cfg(unix)]
fn unix_probe(parsed: &ParsedDevicePath, path: &Path) -> Result<(u64, String, String)> {
    let text = fs::canonicalize(path)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| parsed.normalized.clone());
    ensure_unix_not_mounted(&parsed.normalized, &text)?;

    let file = open_device_rw(Path::new(&parsed.normalized))?;
    let size_bytes = unix_device_size(&file).with_context(|| {
        format!(
            "could not determine the size of block device {}",
            parsed.normalized
        )
    })?;

    let name = Path::new(&text)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let sys = Path::new("/sys/class/block").join(name).join("device");
    let read_attr = |attr: &str| -> String {
        fs::read_to_string(sys.join(attr))
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "unknown".to_string())
    };
    let vendor = read_attr("vendor");
    let model_attr = read_attr("model");
    let revision = read_attr("rev");
    let serial = read_attr("serial");
    let model = format!("{vendor} {model_attr} {revision}")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let model = if model.is_empty() {
        "unknown".to_string()
    } else {
        model
    };
    Ok((size_bytes, model, serial))
}

/// Return true when `candidate` is the same device path as `base` or a
/// partition of it. Handles both plain trailing digits (`/dev/sda1`) and
/// `p`-prefixed partition suffixes used when the parent name ends in a digit
/// (`/dev/nvme0n1p1`, `/dev/mmcblk0p1`).
#[cfg(any(unix, test))]
fn is_same_or_partition_of(base: &str, candidate: &str) -> bool {
    if base == candidate {
        return true;
    }
    let Some(suffix) = candidate.strip_prefix(base) else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    if suffix.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if base
        .chars()
        .last()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
    {
        if let Some(digits) = suffix.strip_prefix('p') {
            return !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit());
        }
    }
    false
}

#[cfg(unix)]
fn ensure_unix_not_mounted(original: &str, canonical: &str) -> Result<()> {
    let mounts = match fs::read_to_string("/proc/mounts") {
        Ok(text) => text,
        Err(err) => {
            #[cfg(target_os = "linux")]
            bail!(
                "refusing device target {}: could not read /proc/mounts to verify the device is not mounted ({err})",
                original
            );
            #[cfg(not(target_os = "linux"))]
            {
                let _ = err;
                return Ok(());
            }
        }
    };
    for line in mounts.lines() {
        let Some(source) = line.split_whitespace().next() else {
            continue;
        };
        let source_canonical = fs::canonicalize(source)
            .map(|path| path.to_string_lossy().to_string())
            .unwrap_or_else(|_| source.to_string());
        if is_same_or_partition_of(canonical, source)
            || is_same_or_partition_of(canonical, &source_canonical)
            || is_same_or_partition_of(original, source)
            || is_same_or_partition_of(original, &source_canonical)
        {
            bail!(
                "refusing device target {}: it (or one of its partitions) is mounted at a filesystem; unmount it first",
                original
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn unix_device_size(file: &File) -> Result<u64> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const BLKGETSIZE64: u64 = 0x8008_1272;
        extern "C" {
            fn ioctl(fd: i32, request: u64, ...) -> i32;
        }
        let mut size: u64 = 0;
        let result = unsafe { ioctl(file.as_raw_fd(), BLKGETSIZE64, &mut size as *mut u64) };
        if result != 0 {
            return Err(std::io::Error::last_os_error()).context("BLKGETSIZE64 ioctl failed");
        }
        return Ok(size);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut cloned = file.try_clone()?;
        cloned.seek(SeekFrom::End(0))?;
        Ok(cloned.stream_position()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_path_parser_refuses_os_disk_volumes_and_plain_files() {
        #[cfg(windows)]
        {
            let err = parse_device_path(Path::new(r"\\.\PhysicalDrive0")).unwrap_err();
            assert!(format!("{err:#}").contains("PhysicalDrive0"));
            assert!(parse_device_path(Path::new(r"C:\temp\card.FRAGE.blk")).is_err());
            assert!(parse_device_path(Path::new(r"\\.\C:")).is_err());
            assert!(parse_device_path(Path::new(r"\\.\PhysicalDrive")).is_err());
            assert!(parse_device_path(Path::new(r"\\.\PhysicalDrive12abc")).is_err());
            let parsed = parse_device_path(Path::new(r"\\.\physicaldrive12")).unwrap();
            assert_eq!(parsed.normalized, r"\\.\PhysicalDrive12");
            assert_eq!(parsed.disk_number, 12);
        }
        #[cfg(unix)]
        {
            assert!(parse_device_path(Path::new("/dev/")).is_err());
            assert!(parse_device_path(Path::new("/tmp/not-a-device")).is_err());
        }
        assert!(is_device_path(Path::new(r"\\.\PhysicalDrive2")) || cfg!(unix));
    }

    #[test]
    fn device_confirmation_token_is_stable_and_path_specific() {
        let info = DeviceInfo {
            path: PathBuf::from(r"\\.\PhysicalDrive2"),
            normalized_path: r"\\.\PhysicalDrive2".to_string(),
            size_bytes: 16 * 1024 * 1024 * 1024,
            model: "Test Model".to_string(),
            serial: "SN123".to_string(),
            fingerprint: "0123456789abcdef".to_string(),
        };
        let token = info.confirmation_token();
        assert!(token.starts_with("FRAGE-DEVICE "));
        assert!(token.contains("17179869184"));
        assert!(token.contains("0123456789abcdef"));
        let mut other = info.clone();
        other.size_bytes += 1;
        assert_ne!(other.confirmation_token(), token);
    }

    #[test]
    fn device_confirmation_requires_exact_token_for_non_device_paths() {
        // A plain temp file is not a device path, so authorization fails
        // before any hardware or token probing happens.
        let dir =
            std::env::temp_dir().join(format!("frage-device-test-{}", crate::util::random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("card.FRAGE.blk");
        fs::write(&path, b"FRAGEBLK1").unwrap();
        let err = authorize_device(&path, Some("any token")).unwrap_err();
        assert!(format!("{err:#}").contains("refusing") || format!("{err:#}").contains("only"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn device_info_identity_mismatch_is_rejected() {
        let info = DeviceInfo {
            path: PathBuf::from(r"\\.\PhysicalDrive4"),
            normalized_path: r"\\.\PhysicalDrive4".to_string(),
            size_bytes: 32 * 1024 * 1024 * 1024,
            model: "Disk Model".to_string(),
            serial: "SERIAL-1".to_string(),
            fingerprint: "abcdef0123456789".to_string(),
        };
        info.ensure_matches(&info).unwrap();
        let mut changed = info.clone();
        changed.serial = "SERIAL-2".to_string();
        changed.fingerprint = "abcdef0123456780".to_string();
        let err = info.ensure_matches(&changed).unwrap_err();
        assert!(format!("{err:#}").contains("device identity changed"));
        let mut changed_size = info.clone();
        changed_size.size_bytes -= 4096;
        assert!(info.ensure_matches(&changed_size).is_err());
    }

    #[test]
    fn unix_partition_matching_handles_plain_and_p_suffixes() {
        assert!(is_same_or_partition_of("/dev/sda", "/dev/sda"));
        assert!(is_same_or_partition_of("/dev/sda", "/dev/sda1"));
        assert!(is_same_or_partition_of("/dev/sda", "/dev/sda12"));
        assert!(!is_same_or_partition_of("/dev/sda", "/dev/sdaa1"));
        assert!(!is_same_or_partition_of("/dev/sda", "/dev/sdb1"));
        assert!(!is_same_or_partition_of("/dev/sda", "/dev/sda1p"));
        assert!(is_same_or_partition_of("/dev/nvme0n1", "/dev/nvme0n1p1"));
        assert!(is_same_or_partition_of("/dev/nvme0n1", "/dev/nvme0n1p12"));
        assert!(!is_same_or_partition_of("/dev/nvme0n1", "/dev/nvme0n1q1"));
        assert!(is_same_or_partition_of("/dev/mmcblk0", "/dev/mmcblk0p1"));
        assert!(!is_same_or_partition_of("/dev/mmcblk0", "/dev/mmcblk0q1"));
        assert!(!is_same_or_partition_of("/dev/mmcblk0", "/dev/mmcblk0p"));
        assert!(!is_same_or_partition_of("/dev/sda", "/dev/sdap1"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_disk_extent_parser_rejects_truncated_and_zero_responses() {
        fn buffer(extents: &[(u32, u64)]) -> Vec<u8> {
            let mut out = vec![0u8; 8 + extents.len() * 24];
            out[0..4].copy_from_slice(&(extents.len() as u32).to_le_bytes());
            for (index, (disk, length)) in extents.iter().enumerate() {
                let offset = 8 + index * 24;
                out[offset..offset + 4].copy_from_slice(&disk.to_le_bytes());
                out[offset + 16..offset + 24].copy_from_slice(&length.to_le_bytes());
            }
            out
        }
        let good = buffer(&[(3, 4096), (7, 8192)]);
        let parsed = windows::parse_disk_extents(&good, good.len() as u32).unwrap();
        assert_eq!(parsed, vec![3, 7]);
        // Shorter reported length must fail instead of dropping the second extent.
        assert!(windows::parse_disk_extents(&good, 32).is_err());
        // Reported length larger than the buffer must fail.
        assert!(windows::parse_disk_extents(&good[..40], 56).is_err());
        // Zero extents are rejected.
        let zero = buffer(&[]);
        assert!(windows::parse_disk_extents(&zero, zero.len() as u32).is_err());
        // Zero-length extents are rejected.
        let zero_len = buffer(&[(1, 0)]);
        assert!(windows::parse_disk_extents(&zero_len, zero_len.len() as u32).is_err());
        // Unreasonable counts are rejected before reading entries.
        let mut huge = vec![0u8; 8];
        huge[0..4].copy_from_slice(&65u32.to_le_bytes());
        assert!(windows::parse_disk_extents(&huge, huge.len() as u32).is_err());
    }
}
