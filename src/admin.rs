#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform_impl {
    use std::process::Command;
    use std::str;

    pub fn is_admin() -> bool {
        // Run the "id -u" command to check the user ID
        match Command::new("id").arg("-u").output() {
            Ok(output) => {
                if output.status.success() {
                    let uid = str::from_utf8(&output.stdout).unwrap_or("").trim();
                    if uid == "0" {
                        true
                    } else {
                        // Check if the process has the SUDO_USER environment variable
                        if std::env::var("SUDO_USER").is_ok() {
                            true
                        } else {
                            false
                        }
                    }
                } else {
                    false
                }
            }
            Err(e) => {
                tracing::error!("Error running id -u: {}", e);
                false
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod platform_impl {
    use std::mem;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub fn is_admin() -> bool {
        elevation().unwrap_or(false)
    }

    /// Whether this process's token is elevated (an administrator's elevated
    /// process, SYSTEM); `None` when the token cannot be read, which a
    /// caller deciding where privileged state may live must not read as
    /// "not elevated".
    pub fn elevation() -> Option<bool> {
        let mut token_handle: HANDLE = HANDLE::default();
        // SAFETY: the pseudo handle of this process, a query of its own
        // token, closed below.
        unsafe {
            let process_handle = GetCurrentProcess();
            OpenProcessToken(process_handle, TOKEN_QUERY, &mut token_handle).ok()?;
            let mut elevation: TOKEN_ELEVATION = mem::zeroed();
            let mut return_length = 0;
            let read = GetTokenInformation(
                token_handle,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut _),
                mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_length,
            );
            let _ = CloseHandle(token_handle);
            read.ok()?;
            Some(elevation.TokenIsElevated != 0)
        }
    }
}

// Re-export a single platform-agnostic function name
/// Whether this Windows process is elevated, `None` when its token cannot be
/// read.
#[cfg(target_os = "windows")]
pub use platform_impl::elevation as windows_elevation;
pub use platform_impl::is_admin as get_admin_status;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_admin_status() {
        let status = get_admin_status();
        println!("Admin status: {}", status);
        // We do not assert here because different test environments might have different privileges.
    }
}
