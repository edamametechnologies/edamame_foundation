//! Reveal a path in the operator's file manager (Finder / Explorer / xdg-open).
//!
//! Used by the sandboxed EDAMAME app: transcript folders and instruction roots
//! live outside the app container, so Reveal MUST run on the privileged /
//! standalone side (helper daemon or `standalone` core), never via
//! `Uri.file` from Flutter.
//!
//! The file manager runs as the account that owns the home, never as root or
//! SYSTEM ([`crate::account_session`]): a root helper crosses into that
//! account's GUI session as the account (`launchctl asuser` + `sudo -u` on
//! macOS, `sudo -u` on Linux), the Windows helper starts Explorer with the
//! logon token of a session the account has open, matching
//! `agent_cli_insight`'s interactive Terminal spawn. A home of root, of a
//! system account or of no account is refused before any path is resolved.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracing::info;

/// Result of a reveal attempt. Serialized across the helper gRPC boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevealPathResult {
    pub success: bool,
    /// Absolute path that was opened (folder, or file for select/reveal).
    pub opened_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RevealPathResult {
    pub fn ok(opened: impl Into<String>) -> Self {
        Self {
            success: true,
            opened_path: opened.into(),
            error: None,
        }
    }

    pub fn err(path: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            success: false,
            opened_path: path.into(),
            error: Some(error.into()),
        }
    }
}

/// Resolve `path` to an on-disk target under `home`, then open it in the
/// file manager. Accepts:
/// - Absolute file/dir paths under `home`
/// - Dash-encoded Claude/Cursor workspace slugs (`-Users-me-code-repo`)
///   resolved to `~/.claude/projects/<slug>` (etc.) when that dir exists
pub fn reveal_path_in_file_manager(path: &str, home: &Path) -> RevealPathResult {
    // Decided first: who opens the file manager, and the home the target is
    // resolved under (the account's, never the caller's path again).
    let (run_as, home) = match file_manager_identity(home) {
        Ok(decided) => decided,
        Err(e) => return RevealPathResult::err(path, e.to_string()),
    };
    match resolve_reveal_target(path, &home) {
        Ok(target) => match open_in_file_manager(&target, run_as) {
            Ok(()) => {
                info!("file_reveal: opened {} (input={})", target.display(), path);
                RevealPathResult::ok(target.to_string_lossy())
            }
            Err(e) => RevealPathResult::err(target.to_string_lossy(), e.to_string()),
        },
        Err(e) => RevealPathResult::err(path, e.to_string()),
    }
}

fn resolve_reveal_target(path: &str, home: &Path) -> Result<PathBuf> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty path"));
    }

    let looks_like_slug =
        trimmed.starts_with('-') && !trimmed.contains('/') && !trimmed.contains('\\');

    if looks_like_slug {
        for rel in [
            format!(".claude/projects/{trimmed}"),
            format!(".cursor/projects/{trimmed}"),
            format!(".codex/sessions/{trimmed}"),
        ] {
            let candidate = home.join(&rel);
            if candidate.is_dir() {
                return ensure_under_home(candidate, home);
            }
        }
        // Prefer Claude projects even when not yet visible -- helper may see
        // it while the app cannot; existence is re-checked at open time.
        return ensure_under_home(home.join(".claude/projects").join(trimmed), home);
    }

    let raw = PathBuf::from(trimmed);
    let abs = if raw.is_absolute() {
        raw
    } else {
        home.join(&raw)
    };

    // If it's a file, reveal the file (Finder -R / Explorer /select).
    // If missing, try its parent directory.
    if abs.exists() {
        return ensure_under_home(abs, home);
    }
    if let Some(parent) = abs.parent() {
        if parent.exists() {
            return ensure_under_home(parent.to_path_buf(), home);
        }
    }
    Err(anyhow!("path not found under home: {}", abs.display()))
}

fn ensure_under_home(path: PathBuf, home: &Path) -> Result<PathBuf> {
    let home_canon = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    let path_canon = path.canonicalize().unwrap_or_else(|_| path.clone());
    if !path_canon.starts_with(&home_canon) {
        return Err(anyhow!(
            "refusing to reveal path outside home: {}",
            path.display()
        ));
    }
    Ok(path_canon)
}

/// Who the file manager runs as on this platform.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
type FileManagerIdentity = crate::account_session::RunAs;
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
type FileManagerIdentity = ();

/// The account the file manager runs as (the home's owner) and the home the
/// decision returned, or a refusal. The file manager opens a window, so on
/// Windows only a session the person is connected to will do.
fn file_manager_identity(home: &Path) -> Result<(FileManagerIdentity, PathBuf)> {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        let launch = crate::account_session::launch_for_home(
            Some(home),
            crate::account_session::StartKind::Window,
        )
        .map_err(|e| anyhow!("file manager not opened: {e}"))?;
        let decided_home = launch
            .home
            .ok_or_else(|| anyhow!("file manager not opened: no home was decided"))?;
        Ok((launch.run_as, decided_home))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Ok(((), home.to_path_buf()))
    }
}

fn open_in_file_manager(path: &Path, run_as: FileManagerIdentity) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        return open_macos(path, &run_as);
    }
    #[cfg(target_os = "windows")]
    {
        return open_windows(path, run_as);
    }
    #[cfg(target_os = "linux")]
    {
        return open_linux(path, &run_as);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (path, run_as);
        Err(anyhow!(
            "reveal_path_in_file_manager unsupported on this platform"
        ))
    }
}

#[cfg(target_os = "macos")]
fn open_macos(path: &Path, run_as: &crate::account_session::RunAs) -> Result<()> {
    let path_str = path.to_string_lossy().to_string();
    // Reveal file in Finder when it's a file; open the folder otherwise.
    let reveal_file = path.is_file();
    // As the account, in its Aqua session.
    let mut cmd = crate::account_session::macos_open_command(run_as);
    if reveal_file {
        cmd.arg("-R").arg(&path_str);
    } else {
        cmd.arg(&path_str);
    }
    let status = cmd
        .status()
        .map_err(|e| anyhow!("Failed to spawn open: {e}"))?;
    if !status.success() {
        return Err(anyhow!(
            "{}",
            crate::account_session::macos_open_failure(run_as, status)
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn open_windows(path: &Path, run_as: crate::account_session::RunAs) -> Result<()> {
    use crate::account_session::{quote_windows_arg, without_verbatim_prefix, RunAs};
    let path_str = without_verbatim_prefix(&path.to_string_lossy());
    let target = if path.is_file() {
        format!("/select,{}", quote_windows_arg(&path_str))
    } else {
        quote_windows_arg(&path_str)
    };
    let explorer = crate::account_session::windows_dir().join("explorer.exe");
    match run_as {
        // A service: Explorer with the account's session token, in its
        // session. Explorer hands the window to the session's shell.
        RunAs::Session { account, token } => {
            crate::account_session::spawn_in_session(
                &token,
                &explorer,
                &format!("explorer.exe {target}"),
                &crate::account_session::windows_dir(),
                false,
            )
            .map_err(|e| anyhow!("Failed to start Explorer for {account}: {e}"))?;
        }
        // The process is the account itself.
        RunAs::Process => {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            // explorer often exits non-zero even on success: only a failed
            // start is an error.
            std::process::Command::new(&explorer)
                .raw_arg(&target)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| anyhow!("Failed to spawn explorer: {e}"))?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_linux(path: &Path, run_as: &crate::account_session::RunAs) -> Result<()> {
    let dir = if path.is_file() {
        path.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let dir_str = dir.to_string_lossy().to_string();

    // Every program by its absolute system path: a root process may carry a
    // user's PATH.
    let system = |name: &str| {
        crate::account_session::linux_system_binary(name)
            .ok_or_else(|| anyhow!("{name} not found in the system directories"))
    };
    let xdg_open = system("xdg-open")?;
    let mut cmd = match run_as {
        // root -> the account's graphical session, as the account.
        crate::account_session::UnixRunAs::Account(account) => {
            let display = std::env::var("DISPLAY").unwrap_or_else(|_| ":0".to_string());
            let mut c = std::process::Command::new(system("sudo")?);
            c.arg("-u")
                .arg(&account.name)
                .arg("--")
                .arg(system("env")?)
                .arg(format!("DISPLAY={display}"));
            let xauth = account.home.join(".Xauthority");
            if xauth.is_file() {
                c.arg(format!("XAUTHORITY={}", xauth.to_string_lossy()));
            }
            c.arg(&xdg_open).arg(&dir_str);
            c
        }
        crate::account_session::UnixRunAs::Process => {
            let mut c = std::process::Command::new(&xdg_open);
            c.arg(&dir_str);
            c
        }
    };
    let status = cmd
        .status()
        .map_err(|e| anyhow!("Failed to spawn xdg-open: {e}"))?;
    if !status.success() {
        return Err(anyhow!("xdg-open exited with {status}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_path_outside_home() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let outside = tmp.path().join("other");
        fs::create_dir_all(&outside).unwrap();
        let err = resolve_reveal_target(outside.to_str().unwrap(), &home).unwrap_err();
        assert!(err.to_string().contains("outside home"));
    }

    /// A home root owns is refused before any path is resolved or any
    /// program starts, whoever runs the test. The path does not exist, so
    /// even a missing check could not open a window.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn refuses_a_root_home_before_opening_anything() {
        let result = reveal_path_in_file_manager("/nonexistent-wu-reveal/x", Path::new("/"));
        assert!(!result.success);
        let error = result.error.unwrap_or_default();
        assert!(error.contains("file manager not opened"), "{error}");
        assert!(error.contains("belongs to root"), "{error}");
    }

    #[test]
    fn resolves_dash_slug_under_claude_projects() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let slug = "-Users-me-code-repo";
        let project = home.join(".claude/projects").join(slug);
        fs::create_dir_all(&project).unwrap();
        let resolved = resolve_reveal_target(slug, &home).unwrap();
        assert_eq!(resolved, project.canonicalize().unwrap());
    }
}
