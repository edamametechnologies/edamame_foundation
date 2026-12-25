//! P3 publisher attestation -- verified code-signing provenance for
//! process binaries.
//!
//! This module computes the structural fact that the detector's
//! name-based allowlists (`trusted_credential_helpers`,
//! `known_system_daemon_credential_maintenance_hints`,
//! `os_content_indexer_processes`, ...) have been proxying: *is this
//! binary signed by the platform publisher AND installed under a
//! canonical OS path?* An impostor can satisfy a name or path pattern;
//! it cannot satisfy a signature verification.
//!
//! Current scope: macOS implementation via `codesign` with an
//! `anchor apple` requirement (OS binaries pass; Developer ID /
//! ad-hoc / unsigned binaries fail). Windows (Authenticode) and Linux
//! (dpkg/rpm ownership) are not implemented yet; on those platforms the verdict is
//! `None` (unmeasured) -- callers MUST NOT treat `None` as either a
//! positive or a negative, per the no-permissive-`#[cfg]`-fallback
//! rule.
//!
//! Verification shells out to the platform tool, so results are cached
//! keyed by `(path, mtime, size)`; binaries change rarely and the
//! enrichment tick re-queries the same handful of paths every cycle.

use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, UNIX_EPOCH};
use undeadlock::CustomDashMap;

/// Signing/provenance verdict for one binary path.
///
/// Also the wire shape of the `attest_binaries` helper order: on the app path
/// the verification runs in the helper, outside the app's sandbox, where the
/// platform tool can read the binary and its trust settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryAttestation {
    /// Binary lives under a canonical OS install path (`/System/`,
    /// `/usr/` excluding `/usr/local/`, `/bin/`, `/sbin/`,
    /// `/Library/Apple/`, `C:\Windows\`). Computed on every platform.
    /// Deliberately tight: user-writable prefixes (`/usr/local/`,
    /// `/Applications/`, `/opt/`) are NOT canonical -- the benign
    /// credit must not be satisfiable by an impostor dropped into a
    /// writable prefix.
    pub canonical_path: bool,
    /// `Some(true)` = valid platform-publisher signature verified;
    /// `Some(false)` = verification ran and the binary is NOT
    /// platform-signed (a measured negative); `None` = the check is
    /// unimplemented on this platform or could not run (unmeasured).
    pub platform_signed: Option<bool>,
    /// The signer of a VALID signature: the first signing authority on
    /// macOS (`Authority=`, only when the signature verified; none for an
    /// ad-hoc signature), the Authenticode signer on Windows, the owning
    /// package on Linux. `Some` means the binary was installed by a named
    /// publisher or package: the INSTALLED-BY relation (2.2).
    pub publisher: Option<String>,
    /// When the file the verdict was read from last changed (Unix
    /// milliseconds, rounded up): its data, its name or its attributes. The
    /// inode's change time on Unix, NTFS's `ChangeTime` on Windows. Read
    /// before and after the verification, the later of the two.
    ///
    /// The verdict is of the file at the path now. When this is after a
    /// process's start, it is not the verdict of the file that process was
    /// started from; the reverse is a consistency check, not a proof. `None`
    /// when it was not read (no file, a filesystem without a change time, a
    /// helper that predates 2.4.0 and sends none): whose file it is, is then
    /// unmeasured.
    pub file_changed_at_ms: Option<u64>,
}

const CACHE_MAX_ENTRIES: usize = 4096;

/// Wall-clock budget of the verifications of one [`attest_binaries`] batch.
/// A cold cache costs a platform-tool spawn per binary; the binaries left
/// unverified stay unmeasured and the next call asks again (the cache keeps
/// what this one verified). A cached verdict is served whatever is left.
pub const BINARY_ATTESTATION_BUDGET: Duration = Duration::from_secs(20);

/// Most verifications one [`attest_binaries`] batch runs. A cached verdict,
/// or a path with no readable file, costs no verification and does not
/// count.
pub const MAX_ATTESTED_BINARIES: usize = 512;

/// One path's verdict in an [`AttestationBatch`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathAttestation {
    pub path: String,
    pub attestation: BinaryAttestation,
}

/// Result of one [`attest_binaries`] batch; the reply of the
/// `attest_binaries` helper order.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AttestationBatch {
    /// One entry per path with a verdict in this batch (verified now, or
    /// from the cache).
    pub attestations: Vec<PathAttestation>,
    /// Paths were left unverified because the batch's verifications reached
    /// [`BINARY_ATTESTATION_BUDGET`] or [`MAX_ATTESTED_BINARIES`]: they are
    /// unmeasured, not unsigned, and have no entry.
    pub truncated: bool,
}

lazy_static! {
    /// path -> (mtime_secs, size, attestation). The attestation holds the
    /// file's change time, compared with the file's as well: a file put in
    /// the place of another with its size and dates is verified again.
    static ref ATTESTATION_CACHE: CustomDashMap<String, (u64, u64, BinaryAttestation)> =
        CustomDashMap::new("publisher_attestation_cache");
}

/// Canonical OS install-path predicate (the canonical-path half of the
/// P3 evidence pair). See `BinaryAttestation::canonical_path`.
pub fn is_canonical_os_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    if normalized.starts_with("/usr/local/") {
        return false;
    }
    normalized.starts_with("/system/")
        || normalized.starts_with("/usr/")
        || normalized.starts_with("/bin/")
        || normalized.starts_with("/sbin/")
        || normalized.starts_with("/library/apple/")
        || normalized.starts_with("c:/windows/")
        // Defender's engine lives outside %SystemRoot% but is OS-shipped and
        // opens every process with PROCESS_VM_READ; it must count as a
        // canonical OS path for the BS-9 platform-requester rule.
        || normalized.starts_with("c:/program files/windows defender/")
        || normalized.starts_with("c:/programdata/microsoft/windows defender/")
}

/// Verify every path (deduplicated, in the order given; the verifications
/// bounded by [`BINARY_ATTESTATION_BUDGET`] and [`MAX_ATTESTED_BINARIES`],
/// the cached verdicts served past them). A caller puts first the paths it
/// can least afford to leave unverified. The standalone core calls this in
/// process; the helper serves it to the app.
pub fn attest_binaries(paths: &[String]) -> AttestationBatch {
    attest_binaries_within(paths, BINARY_ATTESTATION_BUDGET)
}

/// [`attest_binaries`] bounded by the shorter of `budget` and
/// [`BINARY_ATTESTATION_BUDGET`], for a caller with less time than the
/// batch's own budget. A zero budget verifies nothing and the batch is
/// `truncated`.
pub fn attest_binaries_within(paths: &[String], budget: Duration) -> AttestationBatch {
    let started = Instant::now();
    let budget = budget.min(BINARY_ATTESTATION_BUDGET);
    attest_binaries_until(paths, known_attestation, verify_and_cache, || {
        started.elapsed() >= budget
    })
}

/// The batch: `known` answers a path with no verification (a cached verdict,
/// no readable file) or says what a verification needs; `verify` runs one.
/// Only the verifications count against the cap and ask `out_of_time`; past
/// either, the paths that need one are left out (`truncated`) and the known
/// ones are still served.
fn attest_binaries_until<Pending>(
    paths: &[String],
    mut known: impl FnMut(&str) -> Result<BinaryAttestation, Pending>,
    mut verify: impl FnMut(&str, Pending) -> BinaryAttestation,
    mut out_of_time: impl FnMut() -> bool,
) -> AttestationBatch {
    let mut seen = std::collections::HashSet::new();
    let mut batch = AttestationBatch::default();
    let mut verifications = 0usize;
    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
            continue;
        }
        let attestation = match known(trimmed) {
            Ok(attestation) => attestation,
            Err(pending) => {
                if verifications >= MAX_ATTESTED_BINARIES || out_of_time() {
                    batch.truncated = true;
                    continue;
                }
                verifications += 1;
                verify(trimmed, pending)
            }
        };
        batch.attestations.push(PathAttestation {
            path: trimmed.to_string(),
            attestation,
        });
    }
    batch
}

/// What verifying a path needs once its cache entry is missing or stale.
struct PendingVerification {
    canonical_path: bool,
    mtime_secs: u64,
    size: u64,
    changed_at_ms: Option<u64>,
}

/// When the file at `path` last changed ([`BinaryAttestation::file_changed_at_ms`]).
#[cfg(unix)]
fn file_changed_at_ms(_path: &str, metadata: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let seconds = u64::try_from(metadata.ctime()).ok()?;
    let nanoseconds = u64::try_from(metadata.ctime_nsec()).ok()?;
    seconds
        .checked_mul(1_000)?
        .checked_add(nanoseconds.div_ceil(1_000_000))
}

#[cfg(target_os = "windows")]
fn file_changed_at_ms(path: &str, _metadata: &std::fs::Metadata) -> Option<u64> {
    windows_trust::change_time(path).and_then(unix_ms_of_filetime)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn file_changed_at_ms(_path: &str, _metadata: &std::fs::Metadata) -> Option<u64> {
    None
}

/// A Windows file time (100 ns ticks since 1601) in Unix milliseconds,
/// rounded up. `None` for zero (the filesystem keeps no change time) and for
/// a time before 1970.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn unix_ms_of_filetime(ticks: i64) -> Option<u64> {
    const TICKS_PER_MS: u64 = 10_000;
    const UNIX_EPOCH_MS: u64 = 11_644_473_600_000;
    u64::try_from(ticks)
        .ok()
        .filter(|ticks| *ticks != 0)?
        .div_ceil(TICKS_PER_MS)
        .checked_sub(UNIX_EPOCH_MS)
}

/// The verdict of `path` without a verification: its cached verdict when the
/// file is unchanged, an unmeasured one when no program is there;
/// otherwise what verifying it needs.
fn known_attestation(path: &str) -> Result<BinaryAttestation, PendingVerification> {
    let canonical_path = is_canonical_os_path(path);
    let metadata = match std::fs::metadata(path) {
        // A program or its bundle: a verifier opens nothing else.
        Ok(meta) if meta.is_file() || meta.is_dir() => meta,
        _ => {
            // Binary not readable/present: signature state unmeasured.
            return Ok(BinaryAttestation {
                canonical_path,
                platform_signed: None,
                publisher: None,
                file_changed_at_ms: None,
            });
        }
    };
    let mtime_secs = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let size = metadata.len();
    let changed_at_ms = file_changed_at_ms(path, &metadata);

    let cached = ATTESTATION_CACHE
        .get(path)
        .filter(|entry| {
            let (cached_mtime, cached_size, attestation) = entry.value();
            *cached_mtime == mtime_secs
                && *cached_size == size
                && attestation.file_changed_at_ms == changed_at_ms
        })
        .map(|entry| entry.value().2.clone());
    match cached {
        Some(attestation) => Ok(attestation),
        None => Err(PendingVerification {
            canonical_path,
            mtime_secs,
            size,
            changed_at_ms,
        }),
    }
}

/// Verify `path` and cache the verdict under its file's mtime, size and
/// change time.
fn verify_and_cache(path: &str, pending: PendingVerification) -> BinaryAttestation {
    let (platform_signed, publisher) = verify_platform_signature(path);
    // Read again: a file that changed while it was verified changed at the
    // later of the two. Gone meanwhile, whose verdict it is is unmeasured.
    let changed_after = std::fs::metadata(path)
        .ok()
        .and_then(|metadata| file_changed_at_ms(path, &metadata));
    let attestation = BinaryAttestation {
        canonical_path: pending.canonical_path,
        platform_signed,
        publisher,
        file_changed_at_ms: pending
            .changed_at_ms
            .zip(changed_after)
            .map(|(before, after)| before.max(after)),
    };
    // A file that changed meanwhile: which of the two contents the verdict
    // is of is not known, so the next ask verifies again.
    if changed_after != pending.changed_at_ms {
        ATTESTATION_CACHE.remove(path);
        return attestation;
    }
    if ATTESTATION_CACHE.len() >= CACHE_MAX_ENTRIES {
        ATTESTATION_CACHE.clear();
    }
    ATTESTATION_CACHE.insert(
        path.to_string(),
        (pending.mtime_secs, pending.size, attestation.clone()),
    );
    attestation
}

/// Verify the code-signing provenance of `path`, with caching.
///
/// Never panics; a missing/unreadable binary returns an unmeasured
/// (`platform_signed: None`) verdict.
pub fn attest_binary(path: &str) -> BinaryAttestation {
    match known_attestation(path) {
        Ok(attestation) => attestation,
        Err(pending) => verify_and_cache(path, pending),
    }
}

#[cfg(target_os = "macos")]
fn verify_platform_signature(path: &str) -> (Option<bool>, Option<String>) {
    use std::process::Command;
    // `-R=anchor apple` restricts verification to Apple's own signing
    // chain: OS binaries pass, Developer ID / ad-hoc / unsigned
    // binaries fail. A verification failure is a MEASURED negative
    // (`Some(false)`); only a failure to run codesign itself is
    // unmeasured (`None`).
    // NOTE: codesign has no `--quiet`; `.output()` already swallows
    // stdout/stderr, the exit status is the verdict.
    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "-R=anchor apple", path])
        .output();
    let (signed, exit_code) = match verify {
        Ok(output) => (
            classify_codesign_verify(
                output.status.code(),
                &String::from_utf8_lossy(&output.stderr),
            ),
            output.status.code(),
        ),
        Err(_) => return (None, None),
    };
    if signed.is_none() {
        return (None, None);
    }
    // The signer only of a signature that verified (0 Apple, 3 another
    // signer): a modified or unsigned binary still prints its old authority,
    // and a publisher must mean a valid signature on every platform (the
    // Windows arm reports one only for a verified Authenticode signer). An
    // ad-hoc signature has no authority: no publisher.
    if !matches!(exit_code, Some(0) | Some(3)) {
        return (signed, None);
    }
    let publisher = Command::new("/usr/bin/codesign")
        .args(["--display", "--verbose=2", path])
        .output()
        .ok()
        .and_then(|output| {
            let text = String::from_utf8_lossy(&output.stderr).to_string();
            text.lines()
                .find_map(|line| line.strip_prefix("Authority=").map(str::to_string))
        });
    (signed, publisher)
}

/// Verdict of `codesign --verify -R=anchor apple`: 0 is Apple's signature; 3
/// is a valid signature that is not Apple's; 1 is a measured negative only
/// when codesign says the code is unsigned or its signature is broken. Every
/// other failure (the file could not be read, the sandbox refused the
/// trust-settings lookup, codesign itself failed) measured nothing.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn classify_codesign_verify(exit_code: Option<i32>, stderr: &str) -> Option<bool> {
    match exit_code {
        Some(0) => Some(true),
        Some(3) => Some(false),
        Some(1) => {
            let text = stderr.to_ascii_lowercase();
            let measured = [
                "code object is not signed at all",
                "invalid signature",
                "a sealed resource is missing or invalid",
                "code has no resources but signature indicates they must be present",
                "main executable failed strict validation",
            ]
            .iter()
            .any(|marker| text.contains(marker));
            measured.then_some(false)
        }
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn verify_platform_signature(path: &str) -> (Option<bool>, Option<String>) {
    windows_trust::verify(path)
}

/// In-process Authenticode + catalog verification through `WinVerifyTrust`
/// (FLODBADD2 §1b.5). Replaces the PowerShell `Get-AuthenticodeSignature`
/// spawn, which was slow (a process per binary), blockable (AMSI / execution
/// policy), and blind to catalog-signed OS binaries -- `notepad.exe` and
/// most of `System32` carry no embedded signature and reported `NotSigned`.
///
/// Verdict shape: `Some(true)` when the file's embedded signature or the
/// catalog that lists its hash verifies; `Some(false)` when verification
/// ran and failed or the file is in no catalog (a measured negative);
/// `None` only when the API could not run at all.
#[cfg(target_os = "windows")]
mod windows_trust {
    use std::ffi::c_void;
    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GENERIC_READ, HANDLE, HWND, TRUST_E_NOSIGNATURE,
    };
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminEnumCatalogFromHash,
        CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
        CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows::Win32::Security::Cryptography::{
        CertGetNameStringW, BCRYPT_SHA256_ALGORITHM, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows::Win32::Security::WinTrust::{
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
        DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO,
        WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileBasicInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_NORMAL,
        FILE_BASIC_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    // Not projected by the `windows` crate, and absent from the MSVC
    // `wintrust.lib` import library: the SHA-2 aware hash for catalog lookup
    // (the plain variant is SHA-1 and misses every modern catalog). Bound
    // the way the crate binds everything else -- straight to the DLL, under
    // the name wintrust.dll actually exports (`CalcHash`, not the
    // `CalculateHash` the header documents).
    #[allow(non_snake_case)]
    unsafe fn CryptCATAdminCalculateHashFromFileHandle2(
        hcatadmin: isize,
        hfile: HANDLE,
        pcbhash: *mut u32,
        pbhash: *mut u8,
        dwflags: u32,
    ) -> i32 {
        windows::core::link!("wintrust.dll" "system" fn CryptCATAdminCalcHashFromFileHandle2(hcatadmin: isize, hfile: HANDLE, pcbhash: *mut u32, pbhash: *mut u8, dwflags: u32) -> i32);
        CryptCATAdminCalcHashFromFileHandle2(hcatadmin, hfile, pcbhash, pbhash, dwflags)
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// NTFS's `ChangeTime` of the file at `path`, as a file time. Not in the
    /// standard library's metadata; opened for its attributes only, sharing
    /// everything, so the open holds up nobody.
    pub(super) fn change_time(path: &str) -> Option<i64> {
        let path_w = wide(path);
        // SAFETY: `path_w` is NUL-terminated and outlives the call, `info` is
        // a live stack local of the size passed, and the handle is closed
        // before the result is read.
        unsafe {
            let handle = CreateFileW(
                PCWSTR(path_w.as_ptr()),
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .ok()?;
            let mut info = FILE_BASIC_INFO::default();
            let read = GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                &mut info as *mut FILE_BASIC_INFO as *mut c_void,
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            );
            let _ = CloseHandle(handle);
            read.ok()?;
            Some(info.ChangeTime)
        }
    }

    /// Outcome of one `WinVerifyTrust` call.
    enum Verdict {
        Valid(Option<String>),
        NoSignature,
        Invalid,
    }

    /// Run the verify action, pull the signer's simple display name from
    /// the provider state, and close the state handle.
    unsafe fn run_wvt(data: &mut WINTRUST_DATA) -> Verdict {
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let status = WinVerifyTrust(
            HWND::default(),
            &mut action as *mut GUID,
            data as *mut WINTRUST_DATA as *mut c_void,
        );
        let verdict = if status == 0 {
            Verdict::Valid(signer_name(data.hWVTStateData))
        } else if status == TRUST_E_NOSIGNATURE.0 {
            Verdict::NoSignature
        } else {
            Verdict::Invalid
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action as *mut GUID,
            data as *mut WINTRUST_DATA as *mut c_void,
        );
        verdict
    }

    unsafe fn signer_name(state: HANDLE) -> Option<String> {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*signer).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 256];
        let len = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
        if len <= 1 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..(len as usize - 1)]))
    }

    fn base_data() -> WINTRUST_DATA {
        let mut data = WINTRUST_DATA::default();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        data
    }

    /// Embedded Authenticode signature.
    unsafe fn verify_embedded(path_w: &[u16]) -> Verdict {
        let mut file = WINTRUST_FILE_INFO::default();
        file.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = PCWSTR(path_w.as_ptr());
        let mut data = base_data();
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file as *mut WINTRUST_FILE_INFO,
        };
        run_wvt(&mut data)
    }

    /// Catalog membership: hash the file, find a catalog listing that hash,
    /// verify the catalog with the file as the member. `None` = the file
    /// is in no catalog (or the catalog subsystem could not be used).
    unsafe fn verify_catalog(path_w: &[u16]) -> Option<Verdict> {
        let handle = CreateFileW(
            PCWSTR(path_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?;
        let result = verify_catalog_with_handle(path_w, handle);
        let _ = CloseHandle(handle);
        result
    }

    unsafe fn verify_catalog_with_handle(path_w: &[u16], handle: HANDLE) -> Option<Verdict> {
        let mut admin: isize = 0;
        CryptCATAdminAcquireContext2(
            &mut admin,
            Some(&DRIVER_ACTION_VERIFY),
            BCRYPT_SHA256_ALGORITHM,
            None,
            None,
        )
        .ok()?;
        let result = (|| {
            let mut len: u32 = 0;
            // First call sizes the buffer.
            let _ = CryptCATAdminCalculateHashFromFileHandle2(
                admin,
                handle,
                &mut len,
                std::ptr::null_mut(),
                0,
            );
            if len == 0 || len > 128 {
                return None;
            }
            let mut hash = vec![0u8; len as usize];
            if CryptCATAdminCalculateHashFromFileHandle2(
                admin,
                handle,
                &mut len,
                hash.as_mut_ptr(),
                0,
            ) == 0
            {
                return None;
            }
            hash.truncate(len as usize);
            let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
            if cat == 0 {
                return Some(Verdict::NoSignature);
            }
            let mut info = CATALOG_INFO::default();
            info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
            let verdict = if CryptCATCatalogInfoFromContext(cat, &mut info, 0).is_ok() {
                let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
                let tag_w = wide(&tag);
                let mut catalog = WINTRUST_CATALOG_INFO::default();
                catalog.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
                catalog.pcwszCatalogFilePath = PCWSTR(info.wszCatalogFile.as_ptr());
                catalog.pcwszMemberTag = PCWSTR(tag_w.as_ptr());
                catalog.pcwszMemberFilePath = PCWSTR(path_w.as_ptr());
                catalog.hMemberFile = handle;
                catalog.pbCalculatedFileHash = hash.as_mut_ptr();
                catalog.cbCalculatedFileHash = hash.len() as u32;
                catalog.hCatAdmin = admin;
                let mut data = base_data();
                data.dwUnionChoice = WTD_CHOICE_CATALOG;
                data.Anonymous = WINTRUST_DATA_0 {
                    pCatalog: &mut catalog as *mut WINTRUST_CATALOG_INFO,
                };
                run_wvt(&mut data)
            } else {
                Verdict::Invalid
            };
            let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            Some(verdict)
        })();
        let _ = CryptCATAdminReleaseContext(admin, 0);
        result
    }

    /// The platform publisher, mirroring macOS's `-R=anchor apple`: a valid
    /// signature by anyone else is a measured `false` with the signer as
    /// publisher (what `attest_binary` reports for a Developer ID binary).
    fn is_platform_signer(signer: &str) -> bool {
        signer.trim().starts_with("Microsoft ")
    }

    fn verdict_to_result(verdict: Verdict) -> (Option<bool>, Option<String>) {
        match verdict {
            Verdict::Valid(signer) => {
                let platform = signer.as_deref().is_some_and(is_platform_signer);
                (Some(platform), signer)
            }
            Verdict::Invalid | Verdict::NoSignature => (Some(false), None),
        }
    }

    pub fn verify(path: &str) -> (Option<bool>, Option<String>) {
        if path.trim().is_empty() {
            return (None, None);
        }
        let path_w = wide(path);
        // SAFETY: every pointer handed to the Win32 calls outlives the call
        // (stack locals and `path_w`), state handles are closed by `run_wvt`,
        // and the catalog / file handles are released on every path.
        unsafe {
            match verify_embedded(&path_w) {
                Verdict::NoSignature => match verify_catalog(&path_w) {
                    Some(verdict) => verdict_to_result(verdict),
                    None => (None, None),
                },
                verdict => verdict_to_result(verdict),
            }
        }
    }
}

/// Paths to ask the package manager about, in query order.
///
/// usrmerge: on Debian 12 / Ubuntu 21.04+ (and Fedora long before that)
/// `/bin`, `/sbin` and `/lib` are symlinks into `/usr`, and the package
/// database records ONLY the `/usr` form. `dpkg -S /bin/ls` therefore answers
/// "not owned" for a coreutils binary, which graded every binary reached
/// through a merged prefix as the relocated-impostor class -- a measured
/// negative on exactly the paths most likely to be legitimate. Resolve the
/// link and query both forms.
#[cfg(target_os = "linux")]
fn package_query_paths(path: &str) -> Vec<String> {
    use std::path::{Path, PathBuf};

    // The package database records whichever spelling the package shipped,
    // and that can be any hop of the link chain, not only its two ends: on a
    // usrmerge host whose coreutils are the Rust ones (Ubuntu 25.10 and
    // later) `/bin/ls` is `/usr/bin/ls`, itself a link to
    // `/usr/lib/cargo/bin/coreutils/ls`, and dpkg knows the middle spelling;
    // an `/etc/alternatives` link is owned by no package while its target
    // is. So walk the chain one hop at a time, resolving the directory part
    // first (the merged prefix) and then the file's own link, and query every
    // spelling in order, the fully resolved one last.
    fn dir_resolved(candidate: &Path) -> Option<PathBuf> {
        let parent = candidate.parent()?;
        let name = candidate.file_name()?;
        std::fs::canonicalize(parent).ok().map(|dir| dir.join(name))
    }

    let mut paths: Vec<String> = vec![path.to_string()];
    let push = |candidate: &Path, paths: &mut Vec<String>| {
        let spelled = candidate.to_string_lossy().to_string();
        if !paths.iter().any(|p| *p == spelled) {
            paths.push(spelled);
        }
    };
    let mut current = PathBuf::from(path);
    for _ in 0..16 {
        if let Some(resolved) = dir_resolved(&current) {
            if resolved != current {
                push(&resolved, &mut paths);
                current = resolved;
            }
        }
        let is_link = std::fs::symlink_metadata(&current)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if !is_link {
            break;
        }
        let Ok(target) = std::fs::read_link(&current) else {
            break;
        };
        let next = if target.is_absolute() {
            target
        } else {
            match current.parent() {
                Some(parent) => parent.join(&target),
                None => target,
            }
        };
        let next = dir_resolved(&next).unwrap_or(next);
        if next == current {
            break;
        }
        push(&next, &mut paths);
        current = next;
    }
    if let Ok(resolved) = std::fs::canonicalize(path) {
        push(&resolved, &mut paths);
    }
    paths
}

#[cfg(target_os = "linux")]
fn verify_platform_signature(path: &str) -> (Option<bool>, Option<String>) {
    use std::process::Command;
    // Linux analogue of a platform signature: package-manager ownership
    // of the binary path. A canonical-path binary owned by NO package
    // is the relocated-impostor class (locally built tools install to
    // /usr/local, which is deliberately non-canonical, so `make
    // install` artifacts never reach this check). dpkg first, rpm as
    // the fallback; a host with neither manager is unmeasured (`None`).
    // Each manager runs by its absolute path in the system directories,
    // never through PATH: posture runs this as root, and a root process
    // started with `sudo -E` keeps the caller's PATH.
    let candidates = package_query_paths(path);

    let mut dpkg_present = false;
    if let Some(dpkg) = crate::account_session::linux_system_binary("dpkg") {
        for candidate in &candidates {
            match Command::new(&dpkg)
                .args(["-S", candidate.as_str()])
                .output()
            {
                Ok(output) => {
                    dpkg_present = true;
                    if output.status.success() {
                        let text = String::from_utf8_lossy(&output.stdout);
                        let package = text
                            .split(':')
                            .next()
                            .map(|name| name.trim().to_string())
                            .filter(|name| !name.is_empty());
                        return (Some(true), package);
                    }
                    // dpkg exists and says "not owned" for this spelling of
                    // the path: try the next candidate, then rpm below.
                }
                // dpkg could not run: the remaining candidates would fail
                // the same way, so stop asking it.
                Err(_) => break,
            }
        }
    }

    let mut rpm_present = false;
    if let Some(rpm) = crate::account_session::linux_system_binary("rpm") {
        for candidate in &candidates {
            match Command::new(&rpm)
                .args(["-qf", candidate.as_str()])
                .output()
            {
                Ok(output) => {
                    rpm_present = true;
                    if output.status.success() {
                        let package = String::from_utf8_lossy(&output.stdout).trim().to_string();
                        return (Some(true), (!package.is_empty()).then_some(package));
                    }
                }
                Err(_) => break,
            }
        }
    }

    // A managed host that disclaims ownership is a measured negative; a host
    // with neither package manager asserts nothing.
    if dpkg_present || rpm_present {
        (Some(false), None)
    } else {
        (None, None)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn verify_platform_signature(_path: &str) -> (Option<bool>, Option<String>) {
    // Mobile / other platforms: unmeasured, asserts nothing (the
    // detector does not run enrichment there anyway).
    (None, None)
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    fn signed(_: &str) -> BinaryAttestation {
        BinaryAttestation {
            canonical_path: true,
            platform_signed: Some(true),
            publisher: None,
            file_changed_at_ms: Some(1_766_000_000_000),
        }
    }

    #[test]
    fn a_batch_verifies_each_distinct_path_once_in_order() {
        let paths = vec![
            "/usr/libexec/a".to_string(),
            " /usr/libexec/a ".to_string(),
            String::new(),
            "/usr/bin/b".to_string(),
        ];
        let mut asked = Vec::new();
        let batch = attest_binaries_until(
            &paths,
            |_| Err::<BinaryAttestation, ()>(()),
            |path, ()| {
                asked.push(path.to_string());
                signed(path)
            },
            || false,
        );
        assert_eq!(asked, vec!["/usr/libexec/a", "/usr/bin/b"]);
        assert_eq!(batch.attestations.len(), 2);
        assert!(!batch.truncated);
    }

    #[test]
    fn a_batch_out_of_time_leaves_the_rest_unmeasured() {
        let paths: Vec<String> = (0..5).map(|i| format!("/usr/bin/t{i}")).collect();
        let mut calls = 0;
        let batch = attest_binaries_until(
            &paths,
            |_| Err::<BinaryAttestation, ()>(()),
            |path, ()| signed(path),
            || {
                calls += 1;
                calls > 2
            },
        );
        assert_eq!(batch.attestations.len(), 2);
        assert!(batch.truncated);
    }

    /// A verdict served without a verification (cached, or no readable
    /// file) costs the batch nothing: more of them than the cap, beside a
    /// few paths to verify, leave the batch complete.
    #[test]
    fn known_verdicts_do_not_count_against_the_cap() {
        let mut paths: Vec<String> = (0..MAX_ATTESTED_BINARIES + 88)
            .map(|i| format!("/opt/known/b{i}"))
            .collect();
        paths.extend((0..5).map(|i| format!("/opt/new/b{i}")));
        let mut verified = 0;
        let batch = attest_binaries_until(
            &paths,
            |path| {
                if path.starts_with("/opt/known/") {
                    Ok(signed(path))
                } else {
                    Err(())
                }
            },
            |path, ()| {
                verified += 1;
                signed(path)
            },
            || false,
        );
        assert!(!batch.truncated);
        assert_eq!(verified, 5);
        assert_eq!(batch.attestations.len(), paths.len());
    }

    /// Past the cap the paths that need a verification are left out, and
    /// the known verdicts after them are still served.
    #[test]
    fn past_the_cap_the_known_verdicts_are_still_served() {
        let mut paths: Vec<String> = (0..MAX_ATTESTED_BINARIES + 1)
            .map(|i| format!("/opt/new/b{i}"))
            .collect();
        paths.extend((0..3).map(|i| format!("/opt/known/b{i}")));
        let mut verified = 0;
        let batch = attest_binaries_until(
            &paths,
            |path| {
                if path.starts_with("/opt/known/") {
                    Ok(signed(path))
                } else {
                    Err(())
                }
            },
            |path, ()| {
                verified += 1;
                signed(path)
            },
            || false,
        );
        assert!(batch.truncated);
        assert_eq!(verified, MAX_ATTESTED_BINARIES);
        assert_eq!(batch.attestations.len(), MAX_ATTESTED_BINARIES + 3);
        let last = format!("/opt/new/b{}", MAX_ATTESTED_BINARIES);
        assert!(batch.attestations.iter().all(|a| a.path != last));
        assert!(batch.attestations.iter().any(|a| a.path == "/opt/known/b2"));
    }

    #[test]
    fn a_batch_round_trips_on_the_wire() {
        let batch = AttestationBatch {
            attestations: vec![PathAttestation {
                path: "/usr/libexec/networkserviceproxy".to_string(),
                attestation: signed(""),
            }],
            truncated: false,
        };
        let json = serde_json::to_string(&batch).unwrap();
        assert_eq!(
            serde_json::from_str::<AttestationBatch>(&json).unwrap(),
            batch
        );
    }

    #[test]
    fn codesign_verdicts_are_measured_only_when_codesign_says_so() {
        assert_eq!(classify_codesign_verify(Some(0), ""), Some(true));
        assert_eq!(
            classify_codesign_verify(
                Some(3),
                "test-requirement: code failed to satisfy specified code requirement(s)"
            ),
            Some(false)
        );
        assert_eq!(
            classify_codesign_verify(Some(1), "/x/ls-copy: code object is not signed at all"),
            Some(false)
        );
        assert_eq!(
            classify_codesign_verify(
                Some(1),
                "/x/app: invalid signature (code or signature have been modified)"
            ),
            Some(false)
        );
        // Could not look: unmeasured, never unsigned.
        assert_eq!(
            classify_codesign_verify(Some(1), "/nonexistent/x: No such file or directory"),
            None
        );
        assert_eq!(
            classify_codesign_verify(Some(1), "Operation not permitted"),
            None
        );
        assert_eq!(classify_codesign_verify(Some(2), ""), None);
        assert_eq!(classify_codesign_verify(None, ""), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_path_rejects_writable_prefixes() {
        assert!(is_canonical_os_path("/usr/bin/security"));
        assert!(is_canonical_os_path(
            "/System/Library/CoreServices/sharingd"
        ));
        assert!(is_canonical_os_path("C:\\Windows\\System32\\svchost.exe"));
        assert!(!is_canonical_os_path("/usr/local/bin/anything"));
        assert!(!is_canonical_os_path(
            "/Applications/Foo.app/Contents/MacOS/foo"
        ));
        assert!(!is_canonical_os_path("/opt/homebrew/bin/bash"));
        assert!(!is_canonical_os_path("/tmp/usr/bin/ls"));
    }

    /// A caller's budget shorter than the batch's own bounds it: none left,
    /// nothing is verified and the batch says so.
    #[test]
    fn a_zero_caller_budget_verifies_nothing() {
        // A file this test creates: no cached verdict, so it needs a
        // verification.
        let file = std::env::temp_dir().join(format!(
            "publisher-attestation-budget-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::write(&file, b"not a binary").unwrap();
        let paths = vec![file.to_string_lossy().to_string()];
        let none = attest_binaries_within(&paths, Duration::ZERO);
        let full = attest_binaries_within(&paths, Duration::MAX);
        // A path with no file costs no verification: served even with none.
        let missing = attest_binaries_within(
            &["/nonexistent/definitely/not/here".to_string()],
            Duration::ZERO,
        );
        let _ = std::fs::remove_file(&file);
        assert!(none.truncated, "{none:?}");
        assert!(none.attestations.is_empty(), "{none:?}");
        assert!(!full.truncated, "{full:?}");
        assert_eq!(full.attestations.len(), 1, "{full:?}");
        assert!(!missing.truncated, "{missing:?}");
        assert_eq!(missing.attestations.len(), 1, "{missing:?}");
        assert_eq!(missing.attestations[0].attestation.platform_signed, None);
    }

    /// A file replaced while it was verified, by one of the same size and
    /// date: which of the two the verdict is of is not known, so it is not
    /// kept, and the next ask verifies the file that is there.
    #[cfg(unix)]
    #[test]
    fn a_verdict_of_a_file_that_changed_meanwhile_is_not_kept() {
        let file = std::env::temp_dir().join(format!(
            "publisher-attestation-changed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        let path = file.to_string_lossy().to_string();
        std::fs::write(&file, b"first").unwrap();
        let written = std::fs::metadata(&file).unwrap().modified().unwrap();
        let pending = known_attestation(&path).expect_err("a new file");
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&file, b"other").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&file)
            .and_then(|f| f.set_modified(written))
            .unwrap();
        let _ = verify_and_cache(&path, pending);
        let kept = known_attestation(&path).is_ok();
        // Unchanged since: this one is kept.
        if let Err(pending) = known_attestation(&path) {
            let _ = verify_and_cache(&path, pending);
        }
        let then_kept = known_attestation(&path).is_ok();
        let _ = std::fs::remove_file(&file);
        assert!(!kept);
        assert!(then_kept);
    }

    /// The cache answers an unchanged file with no verification, and a
    /// changed one needs one again: a zero budget serves the first and
    /// leaves the second out. The change here is one appended byte with the
    /// mtime set back, so the size alone tells it.
    #[test]
    fn an_unchanged_file_is_served_from_the_cache_and_a_changed_one_is_not() {
        let file = std::env::temp_dir().join(format!(
            "publisher-attestation-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::write(&file, b"not a binary").unwrap();
        let paths = vec![file.to_string_lossy().to_string()];
        let first = attest_binaries_within(&paths, Duration::MAX);
        let cached = attest_binaries_within(&paths, Duration::ZERO);
        {
            use std::io::Write;
            let modified = std::fs::metadata(&file).unwrap().modified().unwrap();
            let mut handle = std::fs::OpenOptions::new()
                .append(true)
                .open(&file)
                .unwrap();
            handle.write_all(b"!").unwrap();
            handle.set_modified(modified).unwrap();
        }
        let changed = attest_binaries_within(&paths, Duration::ZERO);
        let _ = std::fs::remove_file(&file);
        assert!(!first.truncated, "{first:?}");
        assert_eq!(first.attestations.len(), 1, "{first:?}");
        assert!(!cached.truncated, "{cached:?}");
        assert_eq!(cached.attestations, first.attestations);
        assert!(changed.truncated, "{changed:?}");
        assert!(changed.attestations.is_empty(), "{changed:?}");
    }

    #[test]
    fn missing_binary_is_unmeasured() {
        let attestation = attest_binary("/nonexistent/definitely/not/here");
        assert_eq!(attestation.platform_signed, None);
        assert_eq!(attestation.file_changed_at_ms, None);
        assert!(!attestation.canonical_path);
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_is_no_program_is_unmeasured() {
        use crate::regular_file::testing::{answers, put_a_pipe_at};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("tool");
        put_a_pipe_at(&path);
        let path = path.to_string_lossy().into_owned();
        assert!(known_attestation(&path).is_ok());
        let attestation = answers("a signature", move || attest_binary(&path));
        assert_eq!(attestation.platform_signed, None);
    }

    /// A verdict says when its file last changed, and a file put in the
    /// place of another with the same size and the same dates is another
    /// file: it is verified again, and its change time is after the moment
    /// it took the name. Setting a file's dates back does not move it.
    #[cfg(unix)]
    #[test]
    fn a_file_put_in_the_place_of_another_changed_after_it() {
        let stamp = format!(
            "publisher-attestation-replaced-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        );
        let now_ms = || {
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_default()
        };
        let file = std::env::temp_dir().join(&stamp);
        let other = std::env::temp_dir().join(format!("{stamp}-other"));
        std::fs::write(&file, b"the first file").unwrap();
        std::fs::write(&other, b"the other file").unwrap();
        let dates = std::fs::metadata(&file).unwrap().modified().unwrap();
        std::fs::File::options()
            .write(true)
            .open(&other)
            .unwrap()
            .set_modified(dates)
            .unwrap();
        let paths = vec![file.to_string_lossy().to_string()];
        let first = attest_binaries_within(&paths, Duration::MAX);
        // A change time is rounded up to the next millisecond: past it.
        std::thread::sleep(Duration::from_millis(30));
        let started_ms = now_ms();
        std::thread::sleep(Duration::from_millis(30));
        std::fs::rename(&other, &file).unwrap();
        let same_dates = std::fs::metadata(&file).unwrap().modified().unwrap() == dates;
        let unverified = attest_binaries_within(&paths, Duration::ZERO);
        let second = attest_binaries_within(&paths, Duration::MAX);
        let served = attest_binaries_within(&paths, Duration::ZERO);
        let _ = std::fs::remove_file(&file);
        let changed = |batch: &AttestationBatch| {
            batch.attestations[0]
                .attestation
                .file_changed_at_ms
                .expect("a change time")
        };
        assert!(same_dates, "the two files share size and dates");
        assert!(changed(&first) <= started_ms, "{first:?} {started_ms}");
        assert!(unverified.truncated, "another file: {unverified:?}");
        assert!(changed(&second) > started_ms, "{second:?} {started_ms}");
        assert_eq!(served.attestations, second.attestations);
    }

    /// A file that changes while it is verified changed at the later time,
    /// and the verdict of one that is gone when the verification ends is
    /// nobody's: neither passes for the file that was there before.
    #[cfg(unix)]
    #[test]
    fn a_file_that_changes_under_its_verification_changed_after_it() {
        let file = std::env::temp_dir().join(format!(
            "publisher-attestation-under-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        let path = file.to_string_lossy().to_string();
        let pending = || known_attestation(&path).expect_err("not verified yet");
        std::fs::write(&file, b"the first file").unwrap();
        let before = pending();
        let read_before = before.changed_at_ms.expect("a change time");
        std::thread::sleep(Duration::from_millis(30));
        std::fs::write(&file, b"another file").unwrap();
        let changed = verify_and_cache(&path, before).file_changed_at_ms;
        ATTESTATION_CACHE.remove(&path);
        let before = pending();
        std::fs::remove_file(&file).unwrap();
        let gone = verify_and_cache(&path, before).file_changed_at_ms;
        ATTESTATION_CACHE.remove(&path);
        assert!(changed > Some(read_before), "{changed:?} {read_before}");
        assert_eq!(gone, None);
    }

    /// Windows file times: 100 ns ticks since 1601, rounded up to the
    /// millisecond; zero is a filesystem that keeps none.
    #[test]
    fn a_windows_file_time_reads_as_unix_milliseconds() {
        // 1970-01-01, one tick after it, 2026-12-28T00:00:00Z.
        assert_eq!(unix_ms_of_filetime(116_444_736_000_000_000), Some(0));
        assert_eq!(unix_ms_of_filetime(116_444_736_000_000_001), Some(1));
        assert_eq!(
            unix_ms_of_filetime(134_428_896_000_000_000),
            Some(1_798_416_000_000)
        );
        assert_eq!(unix_ms_of_filetime(0), None);
        assert_eq!(unix_ms_of_filetime(-1), None);
        assert_eq!(unix_ms_of_filetime(1), None);
    }

    /// A helper that predates the change time sends none, and one that sends
    /// it to an older core is still read: unmeasured, never an error.
    #[test]
    fn a_verdict_without_a_change_time_still_parses() {
        let older = r#"{"attestations":[{"path":"/x/y","attestation":
            {"canonical_path":false,"platform_signed":false,"publisher":"A"}}],
            "truncated":false}"#;
        let batch: AttestationBatch = serde_json::from_str(older).unwrap();
        assert_eq!(batch.attestations[0].attestation.file_changed_at_ms, None);
        assert_eq!(
            batch.attestations[0].attestation.publisher.as_deref(),
            Some("A")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_platform_binary_attests_signed_and_canonical() {
        let attestation = attest_binary("/bin/ls");
        assert!(attestation.canonical_path, "/bin/ls must be canonical");
        assert_eq!(
            attestation.platform_signed,
            Some(true),
            "/bin/ls must verify against anchor apple"
        );
        // Cache hit must return the same verdict.
        let cached = attest_binary("/bin/ls");
        assert_eq!(attestation, cached);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_copied_platform_binary_loses_canonical_path() {
        // A copied Apple binary keeps its embedded signature, which is
        // exactly why the evidence pair requires canonical_path AND
        // platform_signed: the copy in a writable prefix loses the
        // canonical half and earns no benign credit.
        let dir = std::env::temp_dir().join("edamame_pubattest_test");
        let _ = std::fs::create_dir_all(&dir);
        let copy = dir.join("ls_copy");
        std::fs::copy("/bin/ls", &copy).expect("copy /bin/ls");
        let attestation = attest_binary(copy.to_str().unwrap());
        assert!(!attestation.canonical_path);
        let _ = std::fs::remove_file(&copy);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn package_query_paths_include_the_usrmerge_resolution() {
        // `/bin/ls` is the canonical usrmerge case: the package database
        // records `/usr/bin/ls`, so querying only the literal path reports a
        // coreutils binary as unowned. On Ubuntu 25.10 and later `/usr/bin/ls`
        // is itself a link to the Rust coreutils, so the chain has a middle
        // hop and the fully resolved path is a third spelling.
        let paths = package_query_paths("/bin/ls");
        assert_eq!(paths.first().map(String::as_str), Some("/bin/ls"));
        if std::path::Path::new("/bin").is_symlink() {
            assert!(
                paths.iter().any(|p| p == "/usr/bin/ls"),
                "usrmerge host must also be queried as /usr/bin/ls: {paths:?}"
            );
        }
        let canonical = std::fs::canonicalize("/bin/ls")
            .expect("/bin/ls exists on a Linux host")
            .to_string_lossy()
            .to_string();
        assert_eq!(
            paths.last().map(String::as_str),
            Some(canonical.as_str()),
            "the fully resolved path comes last: {paths:?}"
        );
        // A path that is already fully resolved yields exactly one candidate.
        let single = package_query_paths(&canonical);
        assert_eq!(single, vec![canonical]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_package_owned_binary_attests_owned_and_canonical() {
        // CI ubuntu / dogfood mint are dpkg systems; /bin/ls is owned
        // by coreutils. On a host with neither dpkg nor rpm the verdict
        // is unmeasured and the assertion below still holds (skip).
        let attestation = attest_binary("/bin/ls");
        assert!(attestation.canonical_path, "/bin/ls must be canonical");
        if let Some(signed) = attestation.platform_signed {
            assert!(signed, "/bin/ls must be package-owned on dpkg/rpm systems");
            assert!(attestation.publisher.is_some(), "package name expected");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial(process_path)]
    fn package_managers_never_come_from_path() {
        // A directory first in PATH holding a dpkg and an rpm that leave a
        // mark: the attestation runs the system's own, never these.
        let dir =
            std::env::temp_dir().join(format!("edamame_pubattest_path_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("planted directory");
        let mark = dir.join("ran");
        for name in ["dpkg", "rpm"] {
            let program = dir.join(name);
            std::fs::write(
                &program,
                format!("#!/bin/sh\necho {name} >> '{}'\nexit 1\n", mark.display()),
            )
            .expect("planted program");
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
                .expect("planted program mode");
        }
        let target = dir.join("subject");
        std::fs::write(&target, b"#!/bin/sh\n").expect("subject");
        let saved = std::env::var_os("PATH");
        let mut path = std::ffi::OsString::from(dir.as_os_str());
        if let Some(saved) = &saved {
            path.push(":");
            path.push(saved);
        }
        std::env::set_var("PATH", &path);
        let (_, _) = verify_platform_signature(target.to_str().unwrap());
        match &saved {
            Some(saved) => std::env::set_var("PATH", saved),
            None => std::env::remove_var("PATH"),
        }
        let ran = std::fs::read_to_string(&mark).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ran, "", "a package manager from PATH ran");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_unowned_file_is_measured_negative_on_managed_hosts() {
        let dir = std::env::temp_dir().join("edamame_pubattest_test");
        let _ = std::fs::create_dir_all(&dir);
        let junk = dir.join("junk_binary");
        std::fs::write(&junk, b"#!/bin/sh\necho hi\n").expect("write junk");
        let attestation = attest_binary(junk.to_str().unwrap());
        // On dpkg/rpm hosts this is Some(false); on unmanaged hosts None.
        assert_ne!(attestation.platform_signed, Some(true));
        assert!(!attestation.canonical_path);
        let _ = std::fs::remove_file(&junk);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_platform_binary_attests_signed_and_canonical() {
        let attestation = attest_binary("C:\\Windows\\System32\\notepad.exe");
        assert!(attestation.canonical_path, "notepad must be canonical");
        // notepad carries no embedded signature: this is the catalog path,
        // which the PowerShell Get-AuthenticodeSignature spawn reported as
        // NotSigned. In-process WinVerifyTrust resolves the catalog.
        assert_eq!(
            attestation.platform_signed,
            Some(true),
            "catalog-signed OS binary must verify: {:?}",
            attestation
        );
        assert!(
            attestation
                .publisher
                .as_deref()
                .is_some_and(|p| p.contains("Microsoft")),
            "signer must be Microsoft: {:?}",
            attestation.publisher
        );
        // An embedded Authenticode signature (kernel32 is catalog-signed too;
        // PowerShell's own host binary carries an embedded one).
        let embedded =
            attest_binary("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        assert_eq!(embedded.platform_signed, Some(true), "{:?}", embedded);
        let dir = std::env::temp_dir().join("edamame_pubattest_test");
        let _ = std::fs::create_dir_all(&dir);
        let junk = dir.join("junk_binary.ps1");
        std::fs::write(&junk, b"Write-Output hi\n").expect("write junk");
        let junk_attestation = attest_binary(junk.to_str().unwrap());
        assert_eq!(junk_attestation.platform_signed, Some(false));
        assert!(!junk_attestation.canonical_path);
        let _ = std::fs::remove_file(&junk);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_unsigned_file_is_measured_negative() {
        let dir = std::env::temp_dir().join("edamame_pubattest_test");
        let _ = std::fs::create_dir_all(&dir);
        let junk = dir.join("junk_binary");
        std::fs::write(&junk, b"#!/bin/sh\necho hi\n").expect("write junk");
        let attestation = attest_binary(junk.to_str().unwrap());
        assert_eq!(
            attestation.platform_signed,
            Some(false),
            "an unsigned file must be a measured negative, not unmeasured"
        );
        let _ = std::fs::remove_file(&junk);
    }
}

#[cfg(test)]
mod canonical_path_tests {
    use super::is_canonical_os_path;

    #[test]
    fn defender_roots_are_canonical() {
        assert!(is_canonical_os_path(r"C:\Windows\System32\csrss.exe"));
        assert!(is_canonical_os_path(
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"
        ));
        assert!(is_canonical_os_path(
            r"C:\Program Files\Windows Defender\MsMpEng.exe"
        ));
        assert!(!is_canonical_os_path(
            r"C:\Users\me\AppData\Local\Temp\stealer.exe"
        ));
    }
}
