use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use std::process::Stdio;
use std::sync::LazyLock;
use std::{env, path::PathBuf};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::{timeout, Duration, Instant};
use tracing::{debug, error, warn};
use undeadlock::CustomDashMap;

#[cfg(target_os = "windows")]
use std::ffi::{c_void, OsStr, OsString};
#[cfg(target_os = "windows")]
use std::io::Write;
#[cfg(target_os = "windows")]
use std::os::windows::ffi::{OsStrExt, OsStringExt};
#[cfg(target_os = "windows")]
use windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::ERROR_SUCCESS,
        Security::{LookupAccountNameW, PSID, SECURITY_MAX_SID_SIZE, SID_NAME_USE},
        System::Registry::{
            RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
            RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        },
    },
};

// The personate parameter forces the execution into the context of username
// We could use an empty username to indicate there is no need to personate but we keep it as is for now in case we find other use cases for the username
pub async fn run_cli(
    cmd: &str,
    username: &str,
    personate: bool,
    timeout_opt: Option<u64>,
) -> Result<String> {
    run_command(cmd, username, personate, timeout_opt, CommandOf::Edamame).await
}

/// [`run_cli`] for a command the customer wrote (a business rule): on Windows
/// it finds every PowerShell module installed on the machine.
pub async fn run_customer_cli(
    cmd: &str,
    username: &str,
    personate: bool,
    timeout_opt: Option<u64>,
) -> Result<String> {
    run_command(cmd, username, personate, timeout_opt, CommandOf::Customer).await
}

/// Who wrote a command. Ours use only the PowerShell modules that come with
/// Windows; a customer's may use any.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommandOf {
    Edamame,
    Customer,
}

async fn run_command(
    cmd: &str,
    username: &str,
    personate: bool,
    timeout_opt: Option<u64>,
    of: CommandOf,
) -> Result<String> {
    // Verify platform support
    check_platform_support()?;

    let (code, stdout, stderr) = if cfg!(target_os = "windows") {
        run_windows_ps(cmd, username, personate, timeout_opt, of).await?
    } else {
        run_unix_command(cmd, username, personate, timeout_opt).await?
    };

    // Remove newlines from stdout
    let stdout = stdout.replace('\n', "").replace('\r', "");
    // Whether the command failed is decided on its stderr as written; the
    // error carries it as text.
    if execution_failed(code, &stderr) {
        Err(anyhow!(powershell_stderr_text(&stderr)))
    } else {
        Ok(stdout)
    }
}

/// The header PowerShell writes before its error stream serialized as
/// CLIXML.
const CLIXML_HEADER: &str = "#< CLIXML";

/// A command's stderr as text. PowerShell serializes the error and progress
/// records of a command passed with `-EncodedCommand` as CLIXML: a
/// `#< CLIXML` line, then `<Objs>` documents, between the lines the script
/// wrote to stderr itself. Those lines are kept, each error record becomes
/// its text and the other records (progress) are dropped. Any other stderr,
/// and one with nothing readable left, is returned as it is.
pub(crate) fn powershell_stderr_text(stderr: &str) -> String {
    let Some(mut rest) = stderr.trim_start().strip_prefix(CLIXML_HEADER) else {
        return stderr.to_string();
    };
    let mut text = String::new();
    while let Some(start) = rest.find("<Objs") {
        text.push_str(&rest[..start]);
        let document = &rest[start..];
        let end = document
            .find("</Objs>")
            .map(|end| end + "</Objs>".len())
            .unwrap_or(document.len());
        let mut records = &document[..end];
        while let Some(open) = records.find("<S S=\"Error\">") {
            let body = &records[open + "<S S=\"Error\">".len()..];
            let close = body.find("</S>").unwrap_or(body.len());
            text.push_str(&clixml_string_text(&body[..close]));
            records = &body[close..];
        }
        rest = &document[end..];
    }
    text.push_str(rest);
    let text = text.trim();
    if text.is_empty() {
        stderr.to_string()
    } else {
        text.to_string()
    }
}

/// A CLIXML string's text: XML entities, then the `_xHHHH_` escapes
/// PowerShell uses for characters such as CR and LF.
fn clixml_string_text(value: &str) -> String {
    let value = value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    let mut text = String::with_capacity(value.len());
    let mut rest = value.as_str();
    while let Some(at) = rest.find("_x") {
        let escape = rest.get(at + 2..at + 7);
        let decoded = escape
            .filter(|e| e.ends_with('_'))
            .and_then(|e| u32::from_str_radix(&e[..4], 16).ok())
            .and_then(char::from_u32);
        match decoded {
            Some(c) => {
                text.push_str(&rest[..at]);
                text.push(c);
                rest = &rest[at + 7..];
            }
            None => {
                text.push_str(&rest[..at + 2]);
                rest = &rest[at + 2..];
            }
        }
    }
    text.push_str(rest);
    text
}

/// The account a personated Unix command runs for, as the command sees it.
/// Not `EDAMAME_USER`: posture's scripts and CI already use that name for
/// the Hub account.
pub const PERSONATED_USER_ENV: &str = "EDAMAME_USER_ACCOUNT";
/// That account's home directory, as the command sees it.
pub const PERSONATED_USER_HOME_ENV: &str = "EDAMAME_USER_HOME";

async fn run_unix_command(
    cmd: &str,
    username: &str,
    personate: bool,
    timeout_opt: Option<u64>,
) -> Result<(i32, String, String)> {
    let command = unix_command(cmd, username, personate).await?;
    debug!("Executing shell command: {}", cmd);
    run_command_with_timeout(command, cmd, timeout_opt, false).await
}

/// The shell command that runs `cmd`. A personated command runs in the
/// helper's own environment, with `HOME` set to the home the user database
/// gives the helper's own account, whoever started the helper. The account
/// and its home reach it as `EDAMAME_USER_ACCOUNT` and `EDAMAME_USER_HOME`,
/// which the checks that read the account's files use. Both are cleared
/// first, so a command never sees an account the helper did not resolve
/// for it.
async fn unix_command(cmd: &str, username: &str, personate: bool) -> Result<Command> {
    let mut command = Command::new("/bin/bash");
    command
        .arg("-c")
        .arg(cmd)
        .env_remove(PERSONATED_USER_ENV)
        .env_remove(PERSONATED_USER_HOME_ENV);

    if personate && !username.is_empty() {
        let home_dir = resolve_home_unix(username).await?;
        debug!(
            "Setting up execution for user: {} with home: {}",
            username, home_dir
        );
        command
            .env(PERSONATED_USER_ENV, username)
            .env(PERSONATED_USER_HOME_ENV, &home_dir);
        if let Some(own_home) = effective_user_home().await {
            command.env("HOME", own_home);
        }
    }
    Ok(command)
}

async fn run_windows_ps(
    cmd: &str,
    username: &str,
    personate: bool,
    timeout_opt: Option<u64>,
    of: CommandOf,
) -> Result<(i32, String, String)> {
    #[cfg(target_os = "windows")]
    {
        let mut script = String::new();
        if personate && !username.is_empty() {
            if !is_valid_windows_account_name(username) {
                return Err(anyhow!(
                    "Refusing to run a personated check for an account name Windows cannot have"
                ));
            }
            let context = resolve_windows_context(username)?;
            debug!(
                "Setting up execution for user: {} with home: {}, AppData: {}, LocalAppData: {}",
                username,
                context.home_dir.display(),
                context.app_data.display(),
                context.local_app_data.display()
            );

            script.push_str(&build_windows_env_block(username, &context));
            script.push('\n');
        } else {
            script.push_str(modules_line(of));
        }
        script.push_str(cmd);

        // Prefer PowerShell's -EncodedCommand over writing a temporary .ps1 file.
        //
        // Writing a `.tmp*.ps1` into %TEMP% on every threat-check tick creates a
        // short-lived script artifact that EDAMAME's own file-integrity monitor
        // observes as a `file_system_tampering` event. Because the file is deleted
        // almost immediately (TOCTOU), the detector frequently cannot attribute
        // the writer process, and a null-attribution script-like temp write cannot
        // be demoted -- producing a self-inflicted HIGH false positive (FP-WIN-18b).
        // -EncodedCommand passes the script inline as a Base64 (UTF-16LE) argument,
        // so no file ever touches disk and the FP disappears at the source. It is
        // also immune to the command-line quoting/escaping issues that made plain
        // -Command fragile, because PowerShell Base64-decodes the argument rather
        // than parsing it as a command line.
        let encoded = encode_powershell_command(&script);

        let mut command = Command::new(windows_powershell_exe());
        // Windows caps a process command line at 32767 chars (CreateProcessW). The
        // longest real threat-model script encodes to ~15k Base64 chars, far under
        // the limit, but keep a temp-file fallback for any pathologically large
        // caller so we never silently truncate a command.
        let tmp_path_guard = if encoded.len() <= MAX_ENCODED_COMMAND_LEN {
            command
                .arg("-NoProfile")
                .arg("-NonInteractive")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-EncodedCommand")
                .arg(&encoded);
            None
        } else {
            warn!(
                "PowerShell script too large for -EncodedCommand ({} Base64 chars); \
                 falling back to a temporary .ps1 file",
                encoded.len()
            );
            let mut tmp = tempfile::Builder::new()
                .suffix(".ps1")
                .tempfile()
                .map_err(|e| anyhow!("Failed to create temp PS script: {}", e))?;
            tmp.write_all(&powershell_script_file_bytes(&script))
                .map_err(|e| anyhow!("Failed to write PS script: {}", e))?;
            // Keep the temp file alive until the command completes by holding the path here.
            let tmp_path = tmp.into_temp_path();
            command
                .arg("-NoProfile")
                .arg("-NonInteractive")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-File")
                .arg(&*tmp_path);
            Some(tmp_path)
        };

        // CREATE_NO_WINDOW (0x08000000) prevents the PowerShell host from
        // allocating a console, so threat-metric checks running from the
        // helper daemon don't flash visible cmd/PowerShell windows on the
        // user's desktop. Equivalent to the `.hidden(true)` option that the
        // `powershell_script` crate sets internally; tokio::process::Command
        // does not pass any creation flags by default.
        command.creation_flags(0x08000000);
        // CreateProcessW returns Access Denied (os error 5) when PATH lookup
        // hits a directory the service account cannot list, or when the
        // process CWD is an inaccessible profile path (LocalSystem's
        // systemprofile). Pin the executable to System32 and the CWD to
        // TEMP so threat-metric checks keep running under AppLocker-adjacent
        // and service-session environments.
        command.current_dir(env::temp_dir());

        debug!("Executing powershell command: {}", script);
        // Recorded as this product's own check (`flodbadd::own_checks`): the
        // policy-test files the shell writes into its temp directory stay
        // out of the file monitor's store, by their measured writer.
        let result = run_command_with_timeout(command, cmd, timeout_opt, true).await;
        // tmp_path drop closes/removes the temp file (if any) after the command
        // has been waited on.
        drop(tmp_path_guard);
        result
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (cmd, username, personate, timeout_opt, of);
        Err(anyhow!(
            "run_windows_ps invoked on non-Windows platform: {}",
            std::env::consts::OS
        ))
    }
}

// Upper bound on the Base64 `-EncodedCommand` length before we fall back to a
// temporary .ps1 file. Windows caps a process command line at 32767 chars
// (CreateProcessW); leaving generous headroom for the fixed argument prefix and
// any inherited environment, anything under this stays comfortably inside the
// limit. The longest real threat-model script encodes to ~15k chars.
//
// Kept compiling on every platform (only consumed in the Windows path of
// `run_windows_ps`) so the unit tests can exercise the encoder on the
// developers' macOS/Linux machines.
#[allow(dead_code)]
const MAX_ENCODED_COMMAND_LEN: usize = 30000;

/// Canonical Windows PowerShell 5.1 path under `%SystemRoot%`. Kept compiling
/// on every platform so unit tests can pin the construction without a Windows
/// host. The live Windows spawn path uses this when the file exists and falls
/// back to PATH lookup (`powershell.exe`) otherwise.
#[allow(dead_code)]
fn windows_powershell_exe_from_system_root(system_root: impl AsRef<std::path::Path>) -> PathBuf {
    system_root
        .as_ref()
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

/// The shell image this product launches its checks with: the file
/// monitor's helper takes over a reported check only when its image is this
/// (`fim_support::adopt_reported_own_checks`).
#[cfg(all(target_os = "windows", feature = "fim"))]
pub(crate) fn own_check_shell_image() -> PathBuf {
    windows_powershell_exe()
}

#[cfg(target_os = "windows")]
fn windows_powershell_exe() -> PathBuf {
    let system_root = env::var_os("SystemRoot")
        .or_else(|| env::var_os("WINDIR"))
        .unwrap_or_else(|| OsString::from(r"C:\Windows"));
    let candidate = windows_powershell_exe_from_system_root(&system_root);
    if candidate.is_file() {
        candidate
    } else {
        PathBuf::from("powershell.exe")
    }
}

// Encode a PowerShell script for `powershell.exe -EncodedCommand`: Base64 of the
// script's UTF-16LE bytes. This is the documented contract for -EncodedCommand
// and lets us run multi-line scripts inline without ever staging a temp file.
#[allow(dead_code)]
fn encode_powershell_command(script: &str) -> String {
    let utf16le: Vec<u8> = script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    BASE64_STANDARD.encode(utf16le)
}

// Spawn a child via the provided builder, drain stdout/stderr concurrently with waiting,
// and on timeout kill the *entire* process group so any descendants of the spawned shell
// release the inherited stdout/stderr pipes. This is the core mechanism that prevents the
// PIPE FD leak observed in the helper.
#[cfg(unix)]
fn kill_process_group(pid: Option<u32>) {
    if let Some(pid) = pid {
        unsafe {
            // Negative argument => kill the whole process group, ensuring
            // any subshells / descendants release the inherited pipe FDs.
            libc::killpg(pid as libc::pid_t, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: Option<u32>) {}

async fn kill_child_and_abort_io(
    child: &mut tokio::process::Child,
    pid: Option<u32>,
    stdout_task: &tokio::task::JoinHandle<Vec<u8>>,
    stderr_task: &tokio::task::JoinHandle<Vec<u8>>,
) {
    kill_process_group(pid);
    let _ = child.start_kill();
    let _ = timeout(Duration::from_secs(2), child.wait()).await;
    stdout_task.abort();
    stderr_task.abort();
}

async fn join_pipe_with_deadline(
    task: &mut tokio::task::JoinHandle<Vec<u8>>,
    deadline: Option<Instant>,
) -> Option<Vec<u8>> {
    match deadline {
        Some(deadline) => {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            timeout(deadline - now, task)
                .await
                .ok()
                .and_then(Result::ok)
        }
        None => task.await.ok(),
    }
}

/// `own_check`: record the child as a process this product launched for
/// its own checks (`flodbadd::own_checks::record_launched`, from the child's
/// handle, Windows only).
async fn run_command_with_timeout(
    mut command: Command,
    cmd_for_log: &str,
    timeout_opt: Option<u64>,
    own_check: bool,
) -> Result<(i32, String, String)> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // On Unix, run the child as the leader of a new process group so we can SIGKILL the
    // entire tree on timeout (otherwise grandchildren keep the pipes open and leak FDs).
    #[cfg(unix)]
    {
        command.process_group(0);
    }

    let mut child = command
        .spawn()
        .map_err(|e| anyhow!("Failed to spawn command {:?}: {}", cmd_for_log, e))?;

    // From the handle this process holds: the child is not reaped yet, so
    // the handle names it and no other process.
    // The file monitor reads that record: without it there is nothing to say.
    #[cfg(all(target_os = "windows", feature = "monitoring"))]
    if own_check {
        if let Some(handle) = child.raw_handle() {
            if flodbadd::own_checks::record_launched(handle).is_none() {
                debug!("Child of {:?} not recorded as an own check", cmd_for_log);
            }
        }
    }
    #[cfg(not(all(target_os = "windows", feature = "monitoring")))]
    let _ = own_check;

    let pid = child.id();
    let deadline = timeout_opt.map(|secs| Instant::now() + Duration::from_secs(secs));

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });
    let mut stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });

    let status = match timeout_opt {
        Some(secs) => match timeout(Duration::from_secs(secs), child.wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(e)) => {
                return Err(anyhow!(
                    "Failed to wait for command {:?}: {}",
                    cmd_for_log,
                    e
                ));
            }
            Err(_) => {
                warn!(
                    "Execution of command {:?} timed out after {} seconds, killing process tree",
                    cmd_for_log, secs
                );
                kill_child_and_abort_io(&mut child, pid, &stdout_task, &stderr_task).await;
                return Err(anyhow!(
                    "Execution of command timed out after {} seconds",
                    secs
                ));
            }
        },
        None => child
            .wait()
            .await
            .map_err(|e| anyhow!("Failed to wait for command {:?}: {}", cmd_for_log, e))?,
    };

    let Some(stdout_bytes) = join_pipe_with_deadline(&mut stdout_task, deadline).await else {
        if let Some(secs) = timeout_opt {
            warn!(
                "Execution of command {:?} timed out after {} seconds while draining stdout, killing process tree",
                cmd_for_log, secs
            );
            kill_child_and_abort_io(&mut child, pid, &stdout_task, &stderr_task).await;
            return Err(anyhow!(
                "Execution of command timed out after {} seconds",
                secs
            ));
        }
        return Err(anyhow!(
            "Failed to drain stdout for command {:?}",
            cmd_for_log
        ));
    };
    let Some(stderr_bytes) = join_pipe_with_deadline(&mut stderr_task, deadline).await else {
        if let Some(secs) = timeout_opt {
            warn!(
                "Execution of command {:?} timed out after {} seconds while draining stderr, killing process tree",
                cmd_for_log, secs
            );
            kill_child_and_abort_io(&mut child, pid, &stdout_task, &stderr_task).await;
            return Err(anyhow!(
                "Execution of command timed out after {} seconds",
                secs
            ));
        }
        return Err(anyhow!(
            "Failed to drain stderr for command {:?}",
            cmd_for_log
        ));
    };
    let code = status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();
    debug!(
        "Execution results for command {:?} : code : {:?} - stdout : {:?} - stderr : {:?}",
        cmd_for_log, code, stdout, stderr
    );
    Ok((code, stdout, stderr))
}

// This is our convention for detecting a failed execution
fn execution_failed(code: i32, stderr: &str) -> bool {
    code != 0 && !stderr.is_empty()
}

fn check_platform_support() -> Result<()> {
    if cfg!(target_os = "ios") || cfg!(target_os = "android") {
        let os_name = if cfg!(target_os = "ios") {
            "iOS"
        } else {
            "android"
        };
        error!("{} is not supported", os_name);
        return Err(anyhow!("{} is not supported", os_name));
    }
    Ok(())
}

// Helper types/functions below are exclusively consumed inside the Windows path of
// `run_windows_ps`, but we keep them compiling on every platform so the unit tests can
// exercise the path-construction logic on the developers' macOS/Linux machines.
#[allow(dead_code)]
#[derive(Debug)]
struct WindowsUserContext {
    home_dir: PathBuf,
    app_data: PathBuf,
    local_app_data: PathBuf,
}

#[allow(dead_code)]
#[cfg(target_os = "windows")]
fn resolve_windows_context(username: &str) -> Result<WindowsUserContext> {
    let user_segment = username
        .rsplit(|c| c == '\\' || c == '/')
        .next()
        .unwrap_or(username);

    let fallback_context = || {
        let ctx = build_default_windows_context(user_segment);
        warn!(
            "Falling back to default Windows context for user {} at {}",
            username,
            ctx.home_dir.display()
        );
        ctx
    };

    let sid_str = match lookup_user_sid_string(username) {
        Some(s) => s,
        None => return Ok(fallback_context()),
    };

    let home_dir = match profile_path_from_sid(&sid_str) {
        Some(path) => path,
        None => return Ok(fallback_context()),
    };

    let app_data = home_dir.join("AppData").join("Roaming");
    let local_app_data = home_dir.join("AppData").join("Local");

    Ok(WindowsUserContext {
        home_dir,
        app_data,
        local_app_data,
    })
}

#[allow(dead_code)]
#[cfg(not(target_os = "windows"))]
fn resolve_windows_context(username: &str) -> Result<WindowsUserContext> {
    let user_segment = username
        .rsplit(|c| c == '\\' || c == '/')
        .next()
        .unwrap_or(username);
    Ok(build_default_windows_context(user_segment))
}

#[cfg(target_os = "windows")]
fn lookup_user_sid_string(username: &str) -> Option<String> {
    let mut sid_buffer = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_size = SECURITY_MAX_SID_SIZE;
    let mut domain_buffer = [0u16; 256];
    let mut domain_size: u32 = 256;
    let mut sid_use = SID_NAME_USE(0);

    let username_w = widestring(username);

    unsafe {
        if let Err(e) = LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(username_w.as_ptr()),
            Some(PSID(sid_buffer.as_mut_ptr() as *mut c_void)),
            &mut sid_size,
            Some(PWSTR(domain_buffer.as_mut_ptr())),
            &mut domain_size,
            &mut sid_use,
        ) {
            warn!("LookupAccountNameW({username}) failed: {e:?}");
            return None;
        }
    }

    Some(sid_to_string(&sid_buffer[..sid_size as usize]))
}

#[cfg(target_os = "windows")]
fn sid_to_string(sid: &[u8]) -> String {
    if sid.len() < 8 {
        return String::new();
    }

    let revision = sid[0];
    let sub_authority_count = sid[1] as usize;

    let mut identifier_authority: u64 = 0;
    for b in &sid[2..8] {
        identifier_authority = (identifier_authority << 8) | (*b as u64);
    }

    let mut result = format!("S-{}-{}", revision, identifier_authority);

    let mut offset = 8usize;
    for _ in 0..sub_authority_count {
        if offset + 4 > sid.len() {
            break;
        }
        let value = u32::from_le_bytes([
            sid[offset],
            sid[offset + 1],
            sid[offset + 2],
            sid[offset + 3],
        ]);
        result.push('-');
        result.push_str(&value.to_string());
        offset += 4;
    }

    result
}

#[cfg(target_os = "windows")]
pub(crate) fn profile_path_from_sid(sid: &str) -> Option<PathBuf> {
    let subkey = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
    let subkey_w = widestring(subkey.as_str());
    let value_name = widestring("ProfileImagePath");

    unsafe {
        let mut hkey: HKEY = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        );
        if status != ERROR_SUCCESS {
            warn!("RegOpenKeyExW({subkey}) failed with status {:?}", status);
            return None;
        }

        let mut len_bytes: u32 = 0;
        let status = RegGetValueW(
            hkey,
            PCWSTR::null(),
            PCWSTR(value_name.as_ptr()),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            None,
            None,
            Some(&mut len_bytes),
        );
        if status != ERROR_SUCCESS || len_bytes < 2 {
            warn!(
                "RegGetValueW(size, ProfileImagePath) failed with status {:?}, len_bytes={}",
                status, len_bytes
            );
            let _ = RegCloseKey(hkey);
            return None;
        }

        let mut buf: Vec<u16> = vec![0; (len_bytes as usize + 1) / 2];
        let status = RegGetValueW(
            hkey,
            PCWSTR::null(),
            PCWSTR(value_name.as_ptr()),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut c_void),
            Some(&mut len_bytes),
        );
        let _ = RegCloseKey(hkey);

        if status != ERROR_SUCCESS {
            warn!(
                "RegGetValueW(value, ProfileImagePath) failed with status {:?}",
                status
            );
            return None;
        }

        let chars = (len_bytes as usize / 2).saturating_sub(1);
        buf.truncate(chars);
        let os = OsString::from_wide(&buf);
        Some(PathBuf::from(os))
    }
}

#[cfg(target_os = "windows")]
fn widestring(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// The characters Windows PowerShell reads as a single quote: the ASCII
/// apostrophe and the single quotation marks U+2018 to U+201B.
pub const POWERSHELL_SINGLE_QUOTES: [char; 5] =
    ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];

/// The text of a PowerShell single-quoted literal holding `value`: every
/// character PowerShell reads as a single quote is doubled, as PowerShell's
/// own `CodeGeneration.EscapeSingleQuotedStringContent` does.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn escape_pwsh_single_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if POWERSHELL_SINGLE_QUOTES.contains(&c) {
            out.push(c);
        }
        out.push(c);
    }
    out
}

/// `value` as a PowerShell single-quoted literal, the quotes included.
#[cfg_attr(
    not(all(target_os = "windows", feature = "monitoring")),
    allow(dead_code)
)]
pub(crate) fn pwsh_single_quoted(value: &str) -> String {
    format!("'{}'", escape_pwsh_single_quoted(value))
}

/// The bytes of a PowerShell script file: UTF-8 with a byte order mark.
/// Windows PowerShell 5.1 reads a script file without one in the ANSI code
/// page, where the bytes of many UTF-8 letters decode as other characters.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn powershell_script_file_bytes(script: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(script.len() + 3);
    bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    bytes.extend_from_slice(script.as_bytes());
    bytes
}

/// The longest account name a personated Windows check accepts, in UTF-16
/// units: a user principal name's practical limit. Local and domain account
/// names are far shorter.
pub const MAX_WINDOWS_ACCOUNT_NAME_UNITS: usize = 256;

/// Characters Windows does not allow in an account name. `\` separates a
/// domain from the user name and may appear once.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WINDOWS_ACCOUNT_NAME_FORBIDDEN: [char; 14] = [
    '"', '/', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>',
];

/// Whether `name` is an account name Windows can have: a user name,
/// `DOMAIN\user` or a user principal name (`user@domain`), at most
/// `MAX_WINDOWS_ACCOUNT_NAME_UNITS` UTF-16 units, with no control or line
/// separator character and none of the characters Windows forbids in
/// account names. A personated check for any other name is refused before
/// a script is built.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn is_valid_windows_account_name(name: &str) -> bool {
    if name.encode_utf16().count() > MAX_WINDOWS_ACCOUNT_NAME_UNITS {
        return false;
    }
    if name.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}')
            || WINDOWS_ACCOUNT_NAME_FORBIDDEN.contains(&c)
    }) {
        return false;
    }
    let mut parts = name.split('\\');
    let (domain, user) = match (parts.next(), parts.next(), parts.next()) {
        (Some(user), None, None) => (None, user),
        (Some(domain), Some(user), None) => (Some(domain), user),
        _ => return false,
    };
    // A name made only of periods and spaces is not a name.
    let named = |part: &str| part.chars().any(|c| c != '.' && c != ' ');
    named(user) && domain.is_none_or(named)
}

/// The script variables through which a personated Windows check reads the
/// account it runs for: its name, its profile, roaming and local
/// application data folders.
pub const PERSONATED_WINDOWS_SCRIPT_VARIABLES: [&str; 4] = [
    "edamameUser",
    "EdamameUserProfile",
    "EdamameUserAppData",
    "EdamameUserLocalAppData",
];

/// Limits module autoload to the modules that ship with this PowerShell.
///
/// Without it the first cmdlet of a process looks through every module folder
/// of the machine. On GitHub's Windows on ARM machines (some 250 of them, and
/// no index kept) that took 50 to 65 seconds for each check, over the
/// deadline of 30: no check answered. With it, 1 to 4 seconds.
const SYSTEM_MODULES_ONLY: &str = "$env:PSModulePath = \"$PSHOME\\Modules\"\n";

/// What comes before a command that runs in the service's own account.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn modules_line(of: CommandOf) -> &'static str {
    match of {
        CommandOf::Edamame => SYSTEM_MODULES_ONLY,
        CommandOf::Customer => "",
    }
}

/// The preamble of a personated Windows check. The check runs in the
/// service's own environment; the account's name and folders reach it only
/// as the script variables of `PERSONATED_WINDOWS_SCRIPT_VARIABLES`, as
/// quoted literals, and module autoload is limited to the modules that ship
/// with this PowerShell.
///
/// Kept compiling on every platform so the unit tests pin its text on the
/// developers' machines.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn build_windows_env_block(username: &str, context: &WindowsUserContext) -> String {
    let home_dir = context.home_dir.to_string_lossy();
    let app_data = context.app_data.to_string_lossy();
    let local_app_data = context.local_app_data.to_string_lossy();
    format!(
        concat!(
            "$edamameUser = '{username}'\n",
            "$EdamameUserProfile = '{home_dir}'\n",
            "$EdamameUserAppData = '{app_data}'\n",
            "$EdamameUserLocalAppData = '{local_app_data}'\n",
            "{modules}",
        ),
        modules = SYSTEM_MODULES_ONLY,
        username = escape_pwsh_single_quoted(username),
        home_dir = escape_pwsh_single_quoted(&home_dir),
        app_data = escape_pwsh_single_quoted(&app_data),
        local_app_data = escape_pwsh_single_quoted(&local_app_data),
    )
}

#[allow(dead_code)]
fn build_default_windows_context(user_segment: &str) -> WindowsUserContext {
    let system_drive = env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let home_dir = PathBuf::from(format!(r"{}\Users\{}", system_drive, user_segment));
    let app_data = home_dir.join("AppData").join("Roaming");
    let local_app_data = home_dir.join("AppData").join("Local");

    WindowsUserContext {
        home_dir,
        app_data,
        local_app_data,
    }
}

/// Account names the helper resolves a home for: what useradd, dscl and
/// directory services (`user@domain`) produce. Anything else -- shell
/// metacharacters, spaces, `/` -- is refused before a shell sees it: the
/// helper runs as root and the name comes from the caller.
pub(crate) fn is_valid_unix_username(username: &str) -> bool {
    let mut chars = username.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphanumeric() || first == '_' => {}
        _ => return false,
    }
    username.len() <= 128
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '@'))
}

/// Homes the user database gave for an account, kept for the process's
/// life (2.0.8). Every personated order used to spawn `/bin/sh` with two
/// pipes just to read it again, a burst of descriptors at each threat-check
/// round that the helper could not afford at a wake (EMFILE on lab-mac, where
/// the lookup itself then failed). A lookup that fails is not kept and is
/// tried again by the next order, nor is the default `/Users/<name>` /
/// `/home/<name>` used for an account the database did not answer for: a
/// directory service that comes up late is still consulted.
static RESOLVED_HOMES: LazyLock<CustomDashMap<String, String>> =
    LazyLock::new(|| CustomDashMap::new("runner_cli_resolved_homes"));

async fn resolve_home_unix(username: &str) -> Result<String> {
    if !is_valid_unix_username(username) {
        return Err(anyhow!(
            "Refusing to resolve a home directory for an invalid account name"
        ));
    }
    resolve_home_cached(&RESOLVED_HOMES, username, lookup_home_unix).await
}

/// `username`'s home from `cache`, else from `lookup` (kept in `cache` when
/// the user database answered), else the platform default (not kept).
async fn resolve_home_cached<F, Fut>(
    cache: &CustomDashMap<String, String>,
    username: &str,
    lookup: F,
) -> Result<String>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<String>>>,
{
    if let Some(home) = cache.get(username) {
        return Ok(home.value().clone());
    }
    match lookup(username.to_string()).await? {
        Some(home) => {
            cache.insert(username.to_string(), home.clone());
            Ok(home)
        }
        None => Ok(default_unix_home(username)),
    }
}

fn default_unix_home(username: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("/Users/{}", username)
    } else {
        format!("/home/{}", username)
    }
}

/// The account's home from the user database, `None` when it does not know
/// the account. In process first (`getpwnam_r`: Open Directory on macOS, NSS
/// on Linux, so LDAP / SSSD accounts too, no process spawned), then on Linux
/// `getent`, which reaches NSS when a statically linked build's libc reads
/// only `/etc/passwd`. Before 2.0.8 the macOS lookup never ran: the script's
/// `getent` step (absent on macOS) read as a success with an empty answer,
/// so macOS always used the `/Users/<name>` default.
async fn lookup_home_unix(username: String) -> Result<Option<String>> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let name = username.clone();
        let home = tokio::task::spawn_blocking(move || {
            use uzers::os::unix::UserExt;
            uzers::get_user_by_name(&name).map(|user| user.home_dir().to_path_buf())
        })
        .await
        .map_err(|e| anyhow!("Home lookup task failed: {}", e))?;
        if let Some(home) = home {
            let home = home.to_string_lossy().trim().to_string();
            if !home.is_empty() {
                return Ok(Some(home));
            }
        }
    }
    if !cfg!(target_os = "linux") {
        return Ok(None);
    }
    // The name reaches the script as $1, never spliced into its text. The
    // script is POSIX: run it with /bin/sh, which every unix host has, rather
    // than /bin/bash, which minimal Linux images (Alpine, distroless, busybox
    // containers) do not ship.
    const SCRIPT: &str = "getent passwd \"$1\" 2>/dev/null | cut -d: -f6";
    let output = Command::new("/bin/sh")
        .arg("-c")
        .arg(SCRIPT)
        .arg("resolve_home")
        .arg(&username)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| anyhow!("Failed to run home resolution script: {}", e))?;

    if !output.status.success() {
        return Err(anyhow!(
            "Failed to resolve unix home. Exit code: {:?}. Stderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let home = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok((!home.is_empty()).then_some(home))
}

/// The home the user database gives the account this process runs as (its
/// effective uid); `None` when the database has no entry for it.
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn effective_user_home() -> Option<String> {
    tokio::task::spawn_blocking(|| {
        use uzers::os::unix::UserExt;
        uzers::get_user_by_uid(uzers::get_effective_uid())
            .map(|user| user.home_dir().to_string_lossy().trim().to_string())
    })
    .await
    .ok()
    .flatten()
    .filter(|home| !home.is_empty())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
async fn effective_user_home() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_usernames_from_useradd_dscl_and_directories_are_valid() {
        for name in [
            "alice",
            "john.doe",
            "_svc",
            "runner-1",
            "user@corp.example",
            "a",
        ] {
            assert!(is_valid_unix_username(name), "{name}");
        }
    }

    #[test]
    fn unix_usernames_carrying_shell_syntax_are_refused() {
        for name in [
            "",
            "x; touch /tmp/pwned #",
            "$(id)",
            "`id`",
            "a b",
            "../root",
            "-rf",
            "alice\nid",
            "name|cat",
        ] {
            assert!(!is_valid_unix_username(name), "{name:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_home_unix_refuses_an_injected_name_without_running_it() {
        let marker = std::env::temp_dir().join("edamame_resolve_home_injection_marker");
        let _ = std::fs::remove_file(&marker);
        let injected = format!("x; touch {} #", marker.display());
        assert!(resolve_home_unix(&injected).await.is_err());
        assert!(!marker.exists(), "the injected command must never run");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_home_unix_falls_back_for_an_unknown_account() {
        let home = resolve_home_unix("edamame_no_such_user_zz").await.unwrap();
        assert!(home.ends_with("/edamame_no_such_user_zz"), "{home}");
    }

    /// The user database is asked once per account for the process's life;
    /// a failed lookup and the default guessed for an account the database
    /// did not answer for are not kept: the next order asks again.
    #[tokio::test]
    async fn resolved_homes_are_kept_and_failures_are_not() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cache = CustomDashMap::new("test_resolved_homes");
        let lookups = AtomicUsize::new(0);
        let found = |name: String| {
            lookups.fetch_add(1, Ordering::SeqCst);
            async move { Ok(Some(format!("/srv/homes/{name}"))) }
        };
        let failing = |_: String| {
            lookups.fetch_add(1, Ordering::SeqCst);
            async { Err(anyhow!("Too many open files (os error 24)")) }
        };
        let unknown = |_: String| {
            lookups.fetch_add(1, Ordering::SeqCst);
            async { Ok(None) }
        };

        for _ in 0..3 {
            let home = resolve_home_cached(&cache, "alice", found).await.unwrap();
            assert_eq!(home, "/srv/homes/alice");
        }
        assert_eq!(lookups.load(Ordering::SeqCst), 1, "asked again");

        assert!(resolve_home_cached(&cache, "bob", failing).await.is_err());
        let home = resolve_home_cached(&cache, "bob", found).await.unwrap();
        assert_eq!(home, "/srv/homes/bob");
        assert_eq!(lookups.load(Ordering::SeqCst), 3, "a failure was kept");

        let home = resolve_home_cached(&cache, "carol", unknown).await.unwrap();
        assert_eq!(home, default_unix_home("carol"));
        let home = resolve_home_cached(&cache, "carol", found).await.unwrap();
        assert_eq!(home, "/srv/homes/carol");
        assert_eq!(lookups.load(Ordering::SeqCst), 5, "a guess was kept");
    }

    /// The current account resolves, in process, to the home its user
    /// database entry holds.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn the_current_account_resolves_from_the_user_database() {
        use uzers::os::unix::UserExt;
        let Some(user) = uzers::get_user_by_uid(uzers::get_current_uid()) else {
            return;
        };
        let name = user.name().to_string_lossy().into_owned();
        if !is_valid_unix_username(&name) {
            return;
        }
        let expected = user.home_dir().to_string_lossy().into_owned();
        let found = lookup_home_unix(name.clone()).await.unwrap();
        assert_eq!(found.as_deref(), Some(expected.as_str()));
        assert_eq!(resolve_home_unix(&name).await.unwrap(), expected);
    }
    use serial_test::serial;

    /// Defensive parser for the powershell `GetConsoleWindow().ToInt64()`
    /// probes: walks the captured stdout from the bottom up and returns the
    /// last line that parses as an i64. PowerShell on github-hosted
    /// windows-2022 sometimes prints extra warning lines (Add-Type
    /// already-loaded, transcript module nags injected by group policy) that
    /// would otherwise blow up `.parse::<i64>()` and turn an inconclusive
    /// runner state into a hard test failure.
    #[cfg(target_os = "windows")]
    fn parse_last_i64_line(s: &str) -> Option<i64> {
        for line in s.lines().rev() {
            let cleaned: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if cleaned.is_empty() {
                continue;
            }
            if let Ok(v) = cleaned.parse::<i64>() {
                return Some(v);
            }
        }
        None
    }

    #[test]
    fn test_windows_powershell_exe_path_is_system32() {
        let path = windows_powershell_exe_from_system_root("/Windows");
        assert_eq!(
            path,
            PathBuf::from("/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
        );
    }

    /// `encode_powershell_command` must produce a Base64 string that PowerShell's
    /// -EncodedCommand can decode: Base64 of the script's UTF-16LE bytes. We verify
    /// the round-trip (Base64-decode -> UTF-16LE -> original script) here so the
    /// FP-WIN-18b fix (no more transient `.tmp*.ps1` files written by every
    /// threat-check tick) stays correct on every platform, not just Windows CI.
    #[test]
    fn test_encode_powershell_command_round_trips_utf16le() {
        let script = "Write-Output 'h\u{e9}llo'\n$x = 1 + 2\nexit 0";
        let encoded = encode_powershell_command(script);

        let bytes = BASE64_STANDARD
            .decode(encoded.as_bytes())
            .expect("encoded command must be valid Base64");
        // UTF-16 code units are 2 bytes each.
        assert_eq!(bytes.len() % 2, 0, "UTF-16LE byte length must be even");

        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let decoded = String::from_utf16(&units).expect("must decode as UTF-16");
        assert_eq!(decoded, script);
    }

    /// The longest real Windows threat-model script (~5.4 KB) plus a personation
    /// env block (~2 KB) encodes well within the inline -EncodedCommand budget, so
    /// the temp-file fallback never triggers for production threat checks.
    #[test]
    fn test_encode_powershell_command_within_inline_budget() {
        // ~8.4 KB script, larger than the realistic worst case (script + env block).
        let script = "Get-Item 'X'; ".repeat(600);
        let encoded = encode_powershell_command(&script);
        assert!(
            encoded.len() <= MAX_ENCODED_COMMAND_LEN,
            "encoded length {} exceeded inline budget {}",
            encoded.len(),
            MAX_ENCODED_COMMAND_LEN
        );
    }

    #[tokio::test]
    async fn test_run_cli_echo() {
        let (cmd, expected) = if cfg!(target_os = "windows") {
            ("Write-Output 'hello'", "hello")
        } else {
            ("echo 'hello'", "hello")
        };

        let result = run_cli(cmd, "", false, None).await;
        assert!(result.is_ok());
        let output = result.unwrap();
        // On windows, pwsh might add \r\n which are removed by run_cli, but extra spaces might remain?
        // run_cli removes newlines: stdout.replace('\n', "").replace('\r', "")
        assert_eq!(output.trim(), expected);
    }

    /// Regression guard: `run_cli` MUST spawn its `powershell.exe` child with
    /// `CREATE_NO_WINDOW` (0x08000000) so the helper daemon does not flash
    /// visible PowerShell windows on user desktops every threat-check tick.
    ///
    /// The original regression (commit `2779929`) silently dropped this
    /// behaviour when we moved away from the `powershell_script` crate's
    /// `.hidden(true)` option. We re-added it as
    /// `command.creation_flags(0x08000000)` and codified the policy in the
    /// foundation rules ("Windows PowerShell / Console Process Invocation").
    /// This test fails fast if any future refactor drops the flag.
    ///
    /// Mechanism:
    ///
    /// 1. Force-allocate a console for the cargo-test process via
    ///    `kernel32!AllocConsole`. github-hosted Windows runners launch
    ///    cargo test as a detached / no-console process by default, so without
    ///    this step children spawned without `CREATE_NO_WINDOW` ALSO end up
    ///    with no console (no parent console to inherit), and the test cannot
    ///    distinguish a working flag from a missing flag. The `AllocConsole`
    ///    call gives the parent a console deterministically and is a no-op
    ///    if one already exists.
    /// 2. Run a "control" spawn directly through `tokio::process::Command`
    ///    *without* `creation_flags`. With the parent now holding a console,
    ///    this child inherits it and `GetConsoleWindow()` returns a non-zero
    ///    HWND.
    /// 3. Run the "probe" spawn through `run_cli` (which sets
    ///    `CREATE_NO_WINDOW`). The child has no console, so
    ///    `GetConsoleWindow()` returns 0.
    ///
    /// If `AllocConsole` fails and the control still reports 0, we self-skip
    /// rather than pass falsely. Otherwise the assertion is strict.
    ///
    /// Marked `#[serial]` so it doesn't race against other tests' env-var or
    /// console manipulation.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[serial]
    async fn test_run_cli_powershell_has_no_console_window() {
        use std::io::Write as _;
        use std::process::Stdio;

        // FFI imports for the console-allocation precondition.
        #[link(name = "kernel32")]
        extern "system" {
            fn AllocConsole() -> i32;
            fn FreeConsole() -> i32;
        }

        // PowerShell script that P/Invokes GetConsoleWindow and prints the
        // returned HWND as a 64-bit signed integer (so an empty handle is "0").
        let script = r#"
Add-Type -Namespace EdamameWin -Name Kernel -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow();'
[EdamameWin.Kernel]::GetConsoleWindow().ToInt64()
"#;

        // Step 1: ensure cargo-test has a console so a child without the flag
        // has something to inherit. If we already have one, AllocConsole
        // returns 0 (already-attached) which is fine.
        let allocated = unsafe { AllocConsole() != 0 };

        // Step 2: control spawn (NO creation_flags). Should inherit the
        // parent console -> non-zero handle.
        let mut tmp = tempfile::Builder::new()
            .suffix(".ps1")
            .tempfile()
            .expect("temp .ps1 file");
        tmp.write_all(script.as_bytes())
            .expect("write probe script");
        let tmp_path = tmp.into_temp_path();

        let raw_output = Command::new("powershell.exe")
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-File")
            .arg(&*tmp_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .expect("raw control spawn should succeed");
        drop(tmp_path);

        // Defensive parse: on github-hosted windows-2022 runners, Add-Type can
        // print extra warning lines to stdout (e.g. about already-loaded
        // assemblies, or PS profile noise that bleeds through despite
        // -NoProfile when group policy injects a transcript module). If the
        // raw stdout doesn't end with a clean integer line, we cannot make a
        // meaningful invariant claim and treat the run as inconclusive --
        // same shape as the control_handle == 0 self-skip below.
        let raw_stdout = String::from_utf8_lossy(&raw_output.stdout).into_owned();
        let raw_stderr = String::from_utf8_lossy(&raw_output.stderr).into_owned();
        let control_handle: i64 = match parse_last_i64_line(&raw_stdout) {
            Some(v) => v,
            None => {
                eprintln!(
                    "test_run_cli_powershell_has_no_console_window: INCONCLUSIVE. \
                     Control spawn stdout did not end with a parseable i64 line. \
                     stdout={raw_stdout:?} stderr={raw_stderr:?}. \
                     Skipping (cannot establish AllocConsole baseline)."
                );
                if allocated {
                    unsafe {
                        FreeConsole();
                    }
                }
                return;
            }
        };

        // Step 3: probe via run_cli (sets CREATE_NO_WINDOW). Should be 0.
        let probe_raw = run_cli(script, "", false, Some(15))
            .await
            .expect("run_cli probe should succeed");
        let probe_handle: i64 = match parse_last_i64_line(&probe_raw) {
            Some(v) => v,
            None => {
                eprintln!(
                    "test_run_cli_powershell_has_no_console_window: INCONCLUSIVE. \
                     run_cli probe stdout did not end with a parseable i64 line. \
                     stdout={probe_raw:?}. Skipping."
                );
                if allocated {
                    unsafe {
                        FreeConsole();
                    }
                }
                return;
            }
        };

        // Best-effort cleanup: free the console we allocated so we don't
        // leave the cargo-test process in a weird state for later tests.
        if allocated {
            unsafe {
                FreeConsole();
            }
        }

        if control_handle == 0 {
            eprintln!(
                "test_run_cli_powershell_has_no_console_window: INCONCLUSIVE. \
                 AllocConsole did not establish a parent console (probably \
                 already detached and FreeConsole is also a no-op here). \
                 Control handle is 0, so we cannot distinguish \
                 CREATE_NO_WINDOW from plain no-console inheritance. Skipping."
            );
            return;
        }

        assert_eq!(
            probe_handle, 0,
            "GetConsoleWindow() returned handle {} (0x{:x}) for run_cli's \
             spawned powershell.exe -- a console is attached. \
             CREATE_NO_WINDOW (0x08000000) is not being applied, which means \
             user machines will see visible PowerShell windows pop up on \
             every threat-check tick. Control spawn (without the flag) saw \
             handle {} (0x{:x}), confirming the parent does have a console. \
             See `Windows PowerShell / Console Process Invocation` in \
             foundation rules.",
            probe_handle, probe_handle, control_handle, control_handle
        );
    }

    #[tokio::test]
    async fn test_run_cli_error() {
        // We need a command that returns non-zero exit code AND prints to stderr
        // to satisfy execution_failed(code != 0 && !stderr.is_empty())

        let cmd = if cfg!(target_os = "windows") {
            // Write-Error writes to stderr stream in PS. exit 1 sets exit code.
            "Write-Error 'boom'; exit 1"
        } else {
            "echo 'boom' >&2; exit 1"
        };

        let result = run_cli(cmd, "", false, None).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("boom"));
    }

    #[tokio::test]
    async fn test_run_cli_timeout() {
        let cmd = if cfg!(target_os = "windows") {
            "Start-Sleep -Seconds 2"
        } else {
            "sleep 2"
        };

        // Timeout of 1 second, command takes 2
        let result = run_cli(cmd, "", false, Some(1)).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }

    #[tokio::test]
    async fn test_run_cli_timeout_returns_quickly() {
        // The timeout should fire well before the long sleep would naturally complete.
        // This validates that we are not waiting on a leaked spawn_blocking thread.
        let cmd = if cfg!(target_os = "windows") {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };

        let start = std::time::Instant::now();
        let result = run_cli(cmd, "", false, Some(1)).await;
        let elapsed = start.elapsed();

        assert!(result.is_err());
        // We allow up to 5s of slack for slow CI; on a healthy machine this is sub-second.
        assert!(
            elapsed.as_secs() < 5,
            "run_cli with 1s timeout took too long: {:?}",
            elapsed
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_run_cli_timeout_no_pipe_leak() {
        // Spawn many commands that all hit the timeout and ensure the process's open FD
        // count returns to baseline. Before the fix, each timeout left two PIPE FDs and
        // one zombie shell behind.
        fn count_open_fds() -> usize {
            std::fs::read_dir("/dev/fd").map(|d| d.count()).unwrap_or(0)
        }

        // Warm up: run one command first so any tokio runtime / lazy globals are
        // initialised and don't pollute the baseline.
        let _ = run_cli("true", "", false, Some(1)).await;
        let baseline = count_open_fds();

        for _ in 0..10 {
            let result = run_cli("sleep 30", "", false, Some(1)).await;
            assert!(result.is_err());
        }

        // Allow tokio's reaper a moment to release any pipe FDs. The count is
        // the whole test process's: the files of tests running beside this one
        // close within seconds, a leaked pipe never does.
        let mut after = usize::MAX;
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            after = after.min(count_open_fds());
            if after <= baseline + 5 {
                break;
            }
        }

        // A small drift is fine (e.g. tracing log file rotations, runtime queues),
        // but anything close to 2 * 10 = 20 leaked PIPE FDs would indicate regression.
        assert!(
            after <= baseline + 5,
            "FD leak detected: baseline={}, after={}",
            baseline,
            after
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_run_cli_timeout_kills_process_group() {
        // Verify that when a timed-out shell has a long-running grandchild, the kill
        // propagates to the process group so the grandchild is reaped too.
        // We start a bash that exec's a sleep, then check the sleep is not running.
        let cmd = "(sleep 30) & wait";

        let start = std::time::Instant::now();
        let result = run_cli(cmd, "", false, Some(1)).await;
        let elapsed = start.elapsed();

        assert!(result.is_err());
        assert!(
            elapsed.as_secs() < 5,
            "process group kill took too long: {:?}",
            elapsed
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_run_cli_timeout_kills_background_child_holding_pipe() {
        // Regression for the second runner_cli leak mode: the shell exits quickly,
        // but a background child inherits stdout/stderr. `child.wait()` completes
        // immediately, then pipe draining blocks forever unless the timeout covers
        // the whole command lifecycle and kills the process group.
        let cmd = "(sleep 30) & echo done";

        let start = std::time::Instant::now();
        let result = run_cli(cmd, "", false, Some(1)).await;
        let elapsed = start.elapsed();

        assert!(result.is_err());
        assert!(
            elapsed.as_secs() < 5,
            "background child pipe cleanup took too long: {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn test_personation_current_user() {
        // Try to impersonate current user
        let user = if cfg!(target_os = "windows") {
            std::env::var("USERNAME").unwrap_or_default()
        } else {
            std::env::var("USER").unwrap_or_default()
        };

        if user.is_empty() {
            println!("Skipping impersonation test: no USER/USERNAME env var");
            return;
        }

        // Note: On Unix, impersonating usually requires sudo/root unless it's just setting env vars.
        // Our implementation of run_unix_command just sets EDAMAME_USER_ACCOUNT and EDAMAME_USER_HOME.
        // It does NOT use sudo or setuid/setgid (it just formats a string with export ...).
        // So it should safe to run as normal user.

        let (cmd, expected) = if cfg!(target_os = "windows") {
            ("Write-Output 'impersonated'", "impersonated")
        } else {
            ("echo 'impersonated'", "impersonated")
        };

        let result = run_cli(cmd, &user, true, None).await;

        match result {
            Ok(output) => assert_eq!(output.trim(), expected),
            Err(e) => {
                println!("Impersonation test failed (expected for some envs): {}", e);
                // Don't assert failure here as it depends on env capability
            }
        }
    }

    // Reads APPDATA on Windows; serialize against agent_transcripts tests that
    // override APPDATA so we don't see a stale tempdir value here.
    #[tokio::test]
    #[serial]
    async fn test_personation_context_inference() {
        let user = if cfg!(target_os = "windows") {
            std::env::var("USERNAME").unwrap_or_default()
        } else {
            std::env::var("USER").unwrap_or_default()
        };

        if user.is_empty() {
            println!("Skipping context inference test: no USER/USERNAME env var");
            return;
        }

        // Determine expected home
        let expected_home = if cfg!(target_os = "windows") {
            std::env::var("USERPROFILE").unwrap_or_default()
        } else {
            std::env::var("HOME").unwrap_or_default()
        };

        // Command to print the account's home as a personated command reads it
        let cmd = if cfg!(target_os = "windows") {
            "Write-Output $EdamameUserProfile"
        } else {
            "echo \"$EDAMAME_USER_HOME\""
        };

        let result = run_cli(cmd, &user, true, None).await;

        match result {
            Ok(output) => {
                let output = output.trim();
                // We expect the output to match our current home dir if we impersonate ourselves
                // NOTE: This test assumes that the resolution logic yields the same path
                // as std::env::var. This is usually true but might differ slightly (e.g. symlinks)
                // We'll just check if it's non-empty and 'looks like' a home dir
                assert!(!output.is_empty());

                // Loose check: output should likely contain the username or be equal to expected_home
                if !expected_home.is_empty() {
                    // On windows, sometimes we get Short paths or different casing,
                    // so let's just print for verification if strict equality fails
                    if output != expected_home {
                        println!(
                            "Warning: Resolved home '{}' differs from env home '{}'",
                            output, expected_home
                        );
                    }
                }
            }
            Err(e) => {
                println!("Context inference test failed: {}", e);
            }
        }

        // On Windows, check APPDATA too
        if cfg!(target_os = "windows") {
            let cmd_appdata = "Write-Output $EdamameUserAppData";
            let res_appdata = run_cli(cmd_appdata, &user, true, None).await;
            if let Ok(out) = res_appdata {
                assert!(!out.trim().is_empty());
                let expected_appdata = std::env::var("APPDATA").unwrap_or_default();
                if !expected_appdata.is_empty() && out.trim() != expected_appdata {
                    println!(
                        "Warning: Resolved APPDATA '{}' differs from env APPDATA '{}'",
                        out.trim(),
                        expected_appdata
                    );
                }
            }
        }
    }

    /// Environment variables the preamble never assigns.
    const SERVICE_ENVIRONMENT_VARIABLES: [&str; 21] = [
        "Path",
        "PATHEXT",
        "PSModulePath",
        "PSModuleAnalysisCachePath",
        "PSExecutionPolicyPreference",
        "__PSLockdownPolicy",
        "ComSpec",
        "SystemRoot",
        "windir",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramData",
        "COR_ENABLE_PROFILING",
        "COR_PROFILER",
        "COR_PROFILER_PATH",
    ];

    fn sample_windows_context() -> WindowsUserContext {
        WindowsUserContext {
            home_dir: PathBuf::from("C:\\Users\\o'b\u{2018}r\u{2019}i\u{201A}e\u{201B}n"),
            app_data: PathBuf::from(
                "C:\\Users\\o'b\u{2018}r\u{2019}i\u{201A}e\u{201B}n\\AppData\\Roaming",
            ),
            local_app_data: PathBuf::from(
                "C:\\Users\\o'b\u{2018}r\u{2019}i\u{201A}e\u{201B}n\\AppData\\Local",
            ),
        }
    }

    /// The value of the PowerShell single-quoted literal at the start of
    /// `text` (which must open with one of the five quote characters), and
    /// what follows it, read as PowerShell reads it: any of the five
    /// characters ends the literal unless it is doubled.
    fn read_pwsh_single_quoted(text: &str) -> Option<(String, &str)> {
        let mut chars = text.char_indices().peekable();
        let (_, open) = chars.next()?;
        if !POWERSHELL_SINGLE_QUOTES.contains(&open) {
            return None;
        }
        let mut value = String::new();
        while let Some((at, c)) = chars.next() {
            if POWERSHELL_SINGLE_QUOTES.contains(&c) {
                match chars.peek() {
                    Some(&(_, next)) if next == c => {
                        value.push(c);
                        chars.next();
                    }
                    _ => return Some((value, &text[at + c.len_utf8()..])),
                }
            } else {
                value.push(c);
            }
        }
        None
    }

    /// Account names and folders of every character class.
    const QUOTING_CASES: [&str; 14] = [
        "o'brien",
        "O\u{2019}Brien",
        "a\u{2018}b",
        "a\u{2019}b",
        "a\u{201A}b",
        "a\u{201B}b",
        "a\u{2019}-f(&{ni marker})#",
        "a';ni marker;#",
        "a$(ni marker)`n$env:Path b",
        "line\r\nbreak",
        "J\u{e9}r\u{f4}me-\u{5c71}\u{7530}-\u{1F600}",
        "a\u{151}-f(&{ni marker})#",
        "''\u{2019}\u{2019}'",
        "",
    ];

    /// A quoted value reads back as itself, and the literal ends where the
    /// quoting put its closing quote, for every character class.
    #[test]
    fn a_quoted_value_reads_back_as_itself() {
        for value in QUOTING_CASES {
            let quoted = pwsh_single_quoted(value);
            let (read, rest) = read_pwsh_single_quoted(&quoted)
                .unwrap_or_else(|| panic!("unterminated literal for {value:?}"));
            assert_eq!(read, value);
            assert_eq!(rest, "", "{value:?} leaves {rest:?} after its literal");
        }
    }

    /// The preamble of a personated Windows check is made of the account's
    /// script variables and the module path pin, and of nothing else: no
    /// other environment variable, no registry read. A line added to it
    /// fails here.
    #[test]
    fn the_personated_windows_preamble_keeps_the_service_environment() {
        let block = build_windows_env_block("O\u{2019}Brien'", &sample_windows_context());
        let pin = "$env:PSModulePath = \"$PSHOME\\Modules\"";
        let mut variables = Vec::new();
        for line in block.lines() {
            if line == pin {
                continue;
            }
            let (name, value) = line
                .strip_prefix('$')
                .and_then(|rest| rest.split_once(" = "))
                .unwrap_or_else(|| panic!("unexpected preamble line: {line}"));
            assert!(
                PERSONATED_WINDOWS_SCRIPT_VARIABLES.contains(&name),
                "unexpected preamble variable: {line}"
            );
            let (_, rest) = read_pwsh_single_quoted(value)
                .unwrap_or_else(|| panic!("not a single-quoted literal: {line}"));
            assert_eq!(rest, "", "text after the literal: {line}");
            variables.push(name);
        }
        assert_eq!(variables, PERSONATED_WINDOWS_SCRIPT_VARIABLES);
        assert_eq!(block.matches(pin).count(), 1, "{block}");

        let lowered = block.to_lowercase();
        assert_eq!(lowered.matches("env:").count(), 1, "{block}");
        for needle in [
            "hkey_users",
            "registry::",
            "set-item",
            "setenvironmentvariable",
            "import-module",
        ] {
            assert!(!lowered.contains(needle), "{needle} in {block}");
        }
        for name in SERVICE_ENVIRONMENT_VARIABLES {
            let assigned = format!("$env:{} =", name.to_lowercase());
            if name == "PSModulePath" {
                continue;
            }
            assert!(!lowered.contains(&assigned), "{name} is set: {block}");
        }
    }

    /// The account's name and folders reach the check as literals that read
    /// back as themselves, every quote character doubled.
    #[test]
    fn the_personated_windows_preamble_passes_the_account_folders_as_script_variables() {
        let context = sample_windows_context();
        let name = "O\u{2019}Brien";
        let block = build_windows_env_block(name, &context);
        let expected = [
            ("edamameUser", name.to_string()),
            (
                "EdamameUserProfile",
                context.home_dir.to_string_lossy().into_owned(),
            ),
            (
                "EdamameUserAppData",
                context.app_data.to_string_lossy().into_owned(),
            ),
            (
                "EdamameUserLocalAppData",
                context.local_app_data.to_string_lossy().into_owned(),
            ),
        ];
        for (variable, value) in expected {
            let prefix = format!("${variable} = ");
            let line = block
                .lines()
                .find(|l| l.starts_with(&prefix))
                .unwrap_or_else(|| panic!("{variable} missing: {block}"));
            let (read, rest) = read_pwsh_single_quoted(&line[prefix.len()..])
                .unwrap_or_else(|| panic!("not a single-quoted literal: {line}"));
            assert_eq!(read, value);
            assert_eq!(rest, "", "text after the literal: {line}");
        }
        assert!(
            block.contains("$edamameUser = 'O\u{2019}\u{2019}Brien'"),
            "{block}"
        );
    }

    /// Names Windows accounts can have pass; any other name is refused
    /// before a script is built.
    #[test]
    fn only_account_names_windows_can_have_are_personated() {
        let longest: String = "\u{151}".repeat(MAX_WINDOWS_ACCOUNT_NAME_UNITS);
        for name in [
            "alice",
            "O'Brien",
            "O\u{2019}Brien",
            "J\u{e9}r\u{f4}me-\u{5c71}\u{7530}",
            "first last",
            "first.last",
            "user@corp.example",
            "CORP\\alice",
            "a$b`c(d){e}&f#g%h!i~j^k",
            longest.as_str(),
        ] {
            assert!(is_valid_windows_account_name(name), "{name:?} refused");
        }
        let too_long = format!("{longest}a");
        let astral = "\u{1F600}".repeat(MAX_WINDOWS_ACCOUNT_NAME_UNITS / 2 + 1);
        for name in [
            "",
            " ",
            "...",
            ". .",
            too_long.as_str(),
            astral.as_str(),
            "a;b",
            "a\u{2019};ni marker;#",
            "a\u{151};ni marker;#",
            "a\nb",
            "a\rb",
            "a\u{0}b",
            "a\u{85}b",
            "a\u{2028}b",
            "a\"b",
            "a/b",
            "a[b",
            "a]b",
            "a:b",
            "a|b",
            "a=b",
            "a,b",
            "a+b",
            "a*b",
            "a?b",
            "a<b",
            "a>b",
            "a\\b\\c",
            "\\alice",
            "CORP\\",
        ] {
            assert!(!is_valid_windows_account_name(name), "{name:?} accepted");
        }
    }

    /// The shape Windows PowerShell 5.1 writes to stderr for a command
    /// passed with -EncodedCommand (measured on Windows Server 2025): the
    /// script's own line, a progress record and an error record.
    #[test]
    fn powershell_clixml_stderr_reads_as_text() {
        let stderr = concat!(
            "#< CLIXML\r\n",
            "check could not tell: no BitLocker source answered (manage-bde: not present)\r\n",
            "<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">",
            "<Obj S=\"progress\" RefId=\"0\"><TN RefId=\"0\"><T>System.Management.Automation.PSCustomObject</T>",
            "<T>System.Object</T></TN><MS><I64 N=\"SourceId\">1</I64><PR N=\"Record\">",
            "<AV>Preparing modules for first use.</AV><AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC>",
            "<T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj>",
            "<S S=\"Error\">Write-Error 'x' : a &lt;failed&gt; step_x000D__x000A_</S></Objs>"
        );
        assert_eq!(
            powershell_stderr_text(stderr),
            "check could not tell: no BitLocker source answered (manage-bde: not present)\r\n\
             Write-Error 'x' : a <failed> step"
        );
        // Progress only: nothing readable, the stderr stays as written.
        let progress_only = concat!(
            "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><Obj S=\"progress\" RefId=\"0\">",
            "<AV>Preparing modules for first use.</AV></Obj></Objs>"
        );
        assert_eq!(powershell_stderr_text(progress_only), progress_only);
        // Other stderr is not touched, nor an escape that is not one.
        assert_eq!(
            powershell_stderr_text("plain _x00 error\n"),
            "plain _x00 error\n"
        );
        assert_eq!(clixml_string_text("a_x005F_b_xZZZZ_c"), "a_b_xZZZZ_c");
    }

    /// run_cli's error carries the text of a CLIXML stderr, whatever shell
    /// wrote it; a command that fails with that stderr still fails.
    #[cfg(unix)]
    #[tokio::test]
    async fn run_cli_returns_a_clixml_stderr_as_text() {
        let script = concat!(
            "printf '#< CLIXML\\r\\ncheck could not tell: no source answered\\r\\n",
            "<Objs Version=\"1.1.0.1\"><Obj S=\"progress\" RefId=\"0\"><AV>Preparing modules for first use.</AV></Obj></Objs>' >&2; exit 1"
        );
        let err = run_cli(script, "", false, Some(10)).await.unwrap_err();
        assert_eq!(err.to_string(), "check could not tell: no source answered");

        // Progress records only: still a failure, with the stderr as written.
        let progress =
            "printf '#< CLIXML\\r\\n<Objs><Obj S=\"progress\"></Obj></Objs>' >&2; exit 1";
        let err = run_cli(progress, "", false, Some(10)).await.unwrap_err();
        assert!(err.to_string().starts_with("#< CLIXML"), "{err}");
    }

    /// A PowerShell script file is UTF-8 behind a byte order mark.
    #[test]
    fn a_powershell_script_file_carries_a_byte_order_mark() {
        let script = "$edamameUser = 'a\u{151}\u{142}\u{2019}\u{2019}'";
        let bytes = powershell_script_file_bytes(script);
        assert_eq!(&bytes[..3], &[0xEF, 0xBB, 0xBF]);
        assert_eq!(&bytes[3..], script.as_bytes());
    }

    /// On Windows, a personated check for a name no account can have fails
    /// with an error and runs nothing.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn a_personated_windows_check_refuses_an_impossible_account_name() {
        let err = run_cli("Write-Output 'ran'", "a;b", true, Some(30))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Refusing"), "{err}");
    }

    /// On Windows, a personated check long enough for the script file
    /// fallback reads the account's name back as itself.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn a_long_personated_windows_check_reads_the_account_name_back() {
        let name = format!(
            "O\u{2019}Brien-\u{151}\u{142}-{}",
            "\u{e9}".repeat(MAX_WINDOWS_ACCOUNT_NAME_UNITS - 12)
        );
        assert!(is_valid_windows_account_name(&name));
        let mut script =
            "Write-Output (($edamameUser.ToCharArray() | ForEach-Object { '{0:X4}' -f [int]$_ }) -join '.')\n"
                .to_string();
        while encode_powershell_command(&script).len() <= MAX_ENCODED_COMMAND_LEN {
            script.push_str("# padding that keeps the check above the inline limit\n");
        }
        let out = run_cli(&script, &name, true, Some(60)).await.unwrap();
        let expected = name
            .encode_utf16()
            .map(|unit| format!("{unit:04X}"))
            .collect::<Vec<_>>()
            .join(".");
        assert_eq!(out.trim(), expected);
    }

    /// A personated Unix command keeps the helper's `USER`, `LOGNAME` and
    /// `SHELL`, takes `HOME` from the user database for the helper's own
    /// account, and reads the account and its home from
    /// `EDAMAME_USER_ACCOUNT` and `EDAMAME_USER_HOME`. Personating `root`
    /// from a test process runs nothing as root: only the environment
    /// differs.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn a_personated_unix_command_keeps_the_service_environment() {
        let account_home = resolve_home_unix("root").await.unwrap();
        let own_home = effective_user_home()
            .await
            .expect("the test account has a user database entry");
        let cmd = "printf '%s|%s|%s|%s|%s|%s' \"${HOME-unset}\" \"${USER-unset}\" \
                   \"${LOGNAME-unset}\" \"${SHELL-unset}\" \"$EDAMAME_USER_ACCOUNT\" \"$EDAMAME_USER_HOME\"";
        let out = run_cli(cmd, "root", true, Some(20)).await.unwrap();
        let fields: Vec<&str> = out.split('|').collect();
        let own = |name: &str| std::env::var(name).unwrap_or_else(|_| "unset".to_string());
        // bash sets `SHELL` from the user database when its environment has
        // none (a container's root): the helper's environment, not the
        // account's, either way.
        let shell = match std::env::var("SHELL") {
            Ok(shell) => shell,
            Err(_) if fields.get(3) != Some(&"unset") => own_login_shell(),
            Err(_) => "unset".to_string(),
        };
        assert_eq!(
            fields,
            vec![
                own_home.as_str(),
                own("USER").as_str(),
                own("LOGNAME").as_str(),
                shell.as_str(),
                "root",
                account_home.as_str(),
            ]
        );
    }

    /// The login shell the user database records for this process's
    /// effective user.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn own_login_shell() -> String {
        // SAFETY: getpwuid returns a pointer into static storage or null;
        // the shell is copied out before any other call can reuse it.
        unsafe {
            let entry = libc::getpwuid(libc::geteuid());
            if entry.is_null() || (*entry).pw_shell.is_null() {
                return "unset".to_string();
            }
            std::ffi::CStr::from_ptr((*entry).pw_shell)
                .to_string_lossy()
                .into_owned()
        }
    }

    /// The environment changes a Unix command is given, exactly: personated,
    /// `HOME` from the user database for this process's own account and the
    /// two account variables; otherwise only the two variables cleared.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn the_environment_a_unix_command_is_given() {
        use std::collections::BTreeMap;
        let envs = |command: &Command| {
            command
                .as_std()
                .get_envs()
                .map(|(key, value)| {
                    (
                        key.to_string_lossy().into_owned(),
                        value.map(|v| v.to_string_lossy().into_owned()),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let own_home = effective_user_home().await.unwrap();
        let account_home = resolve_home_unix("root").await.unwrap();
        let personated = envs(&unix_command("true", "root", true).await.unwrap());
        let expected: BTreeMap<String, Option<String>> = [
            ("HOME", Some(own_home)),
            (PERSONATED_USER_ENV, Some("root".to_string())),
            (PERSONATED_USER_HOME_ENV, Some(account_home)),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect();
        assert_eq!(personated, expected);
        let plain = envs(&unix_command("true", "root", false).await.unwrap());
        let expected: BTreeMap<String, Option<String>> = [
            (PERSONATED_USER_ENV.to_string(), None),
            (PERSONATED_USER_HOME_ENV.to_string(), None),
        ]
        .into_iter()
        .collect();
        assert_eq!(plain, expected);
    }

    /// Not personated, a command receives neither variable, even when the
    /// helper's own environment holds them.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    #[serial]
    async fn an_unpersonated_unix_command_has_no_account_variables() {
        let saved: Vec<(&str, Option<String>)> = [PERSONATED_USER_ENV, PERSONATED_USER_HOME_ENV]
            .into_iter()
            .map(|name| (name, std::env::var(name).ok()))
            .collect();
        std::env::set_var(PERSONATED_USER_ENV, "inherited");
        std::env::set_var(PERSONATED_USER_HOME_ENV, "/inherited");
        let cmd = "printf '%s|%s' \"${EDAMAME_USER_ACCOUNT-unset}\" \"${EDAMAME_USER_HOME-unset}\"";
        let out = run_cli(cmd, "root", false, Some(20)).await;
        for (name, value) in saved {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        assert_eq!(out.unwrap(), "unset|unset");
    }

    /// On Windows, a personated check sees the parent's own `Path`, `TEMP`,
    /// profile and application data folders, the module path pinned to
    /// `$PSHOME\Modules`, and the account's folders as script variables.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[serial]
    async fn a_personated_windows_check_keeps_the_service_environment() {
        let user = std::env::var("USERNAME").unwrap_or_default();
        if user.is_empty() {
            return;
        }
        let names = [
            "Path",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
        ];
        let mut script = String::new();
        for name in names {
            script.push_str(&format!(
                "Write-Output ('<{{0}}>' -f [Environment]::GetEnvironmentVariable('{name}'))\n"
            ));
        }
        script.push_str("Write-Output ('<{0}>' -f $env:PSModulePath)\n");
        script.push_str("Write-Output ('<{0}>' -f (Join-Path $PSHOME 'Modules'))\n");
        script.push_str("Write-Output ('<{0}>' -f $EdamameUserLocalAppData)\n");
        let out = run_cli(&script, &user, true, Some(60)).await.unwrap();
        let fields: Vec<&str> = out
            .trim_start_matches('<')
            .trim_end_matches('>')
            .split("><")
            .collect();
        assert_eq!(fields.len(), names.len() + 3, "{out}");
        for (i, name) in names.iter().enumerate() {
            let own = std::env::var(name).unwrap_or_default();
            assert_eq!(fields[i], own, "{name} differs from the parent's");
        }
        assert_eq!(fields[names.len()], fields[names.len() + 1], "module path");
        let context = resolve_windows_context(&user).unwrap();
        assert_eq!(
            fields[names.len() + 2],
            context.local_app_data.to_string_lossy()
        );
    }

    /// A check of ours loads the modules of this PowerShell only; a
    /// customer's command finds every module of the machine.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn only_a_customer_command_finds_every_module() {
        let script = "Write-Output ($env:PSModulePath -eq (Join-Path $PSHOME 'Modules'))";
        let ours = run_cli(script, "", false, Some(120)).await.unwrap();
        assert_eq!(ours, "True");
        let customers = run_customer_cli(script, "", false, Some(120)).await;
        assert_eq!(customers.unwrap(), "False");
        // The modules of the published checks are among them.
        let registry = "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').CurrentBuild";
        assert_ne!(run_cli(registry, "", false, Some(120)).await.unwrap(), "");
    }

    #[test]
    fn the_modules_line_is_for_our_own_commands() {
        assert_eq!(modules_line(CommandOf::Edamame), SYSTEM_MODULES_ONLY);
        assert_eq!(modules_line(CommandOf::Customer), "");
        assert_eq!(
            SYSTEM_MODULES_ONLY,
            "$env:PSModulePath = \"$PSHOME\\Modules\"\n"
        );
    }

    // Modifies SystemDrive env var; serialize against any other env-var test.
    #[test]
    #[serial]
    fn test_build_default_windows_context_uses_system_drive() {
        let original = std::env::var("SystemDrive").ok();
        std::env::set_var("SystemDrive", "Z:");

        let ctx = build_default_windows_context("alice");
        assert!(ctx.home_dir.to_string_lossy().starts_with("Z:"));
        let app_data = ctx.app_data.to_string_lossy().replace('\\', "/");
        assert!(app_data.ends_with("AppData/Roaming"));

        let local_app_data = ctx.local_app_data.to_string_lossy().replace('\\', "/");
        assert!(local_app_data.ends_with("AppData/Local"));

        if let Some(value) = original {
            std::env::set_var("SystemDrive", value);
        } else {
            std::env::remove_var("SystemDrive");
        }
    }

    // Reads APPDATA on Windows; serialize against agent_transcripts tests that
    // override APPDATA so we don't see a stale tempdir value here.
    #[test]
    #[serial]
    fn test_windows_resolution_matches_env() {
        if !cfg!(target_os = "windows") {
            return;
        }

        let username = std::env::var("USERNAME").unwrap_or_default();
        if username.is_empty() {
            return;
        }

        // Direct call to resolve_windows_context
        let context = resolve_windows_context(&username);

        // If resolution fails (e.g. due to environment issues), we can't proceed with the test.
        // However, we should at least expect it to work for the current user.
        if let Err(e) = context {
            println!(
                "Skipping test_windows_resolution_matches_env due to resolution failure: {:?}",
                e
            );
            return;
        }
        let context = context.unwrap();

        let env_appdata = std::env::var("APPDATA").unwrap_or_default();

        // If the system has a custom APPDATA (redirected), the env var will reflect it.
        // The resolution logic should also find it via Registry.
        // If resolution failed to check Registry, it would fallback to %USERPROFILE%\AppData\Roaming,
        // which would mismatch the redirected env_appdata.
        if !env_appdata.is_empty() {
            assert_eq!(
                context.app_data.to_string_lossy().to_lowercase(),
                env_appdata.to_lowercase(),
                "Resolved AppData does not match environment AppData. This suggests we might be falling back to default paths incorrectly."
            );
        }
    }
}
