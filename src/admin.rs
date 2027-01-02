#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform_impl {
    /// Whether this process acts as root: what `sudo <program>` gives. The
    /// account it acts as decides alone. `SUDO_USER` does not: `sudo -u
    /// <account>` sets it for a program that has that account's rights and no
    /// more, and any account can set it by hand.
    pub fn is_admin() -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        euid == 0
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

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod account_tests {
    use super::get_admin_status;
    use std::process::Command;

    const CHILD: &str = "EDAMAME_TEST_ADMIN_CHILD";

    /// The answer in a process started with `SUDO_USER`: this test runs
    /// itself again, since the environment is one for the whole process.
    #[test]
    fn the_account_decides_and_not_sudo_user() {
        if std::env::var_os(CHILD).is_some() {
            println!("answer={}", get_admin_status());
            return;
        }
        let id = Command::new("id").arg("-u").output().expect("id runs");
        let root = String::from_utf8_lossy(&id.stdout).trim() == "0";
        assert_eq!(get_admin_status(), root);
        let child = Command::new(std::env::current_exe().expect("this test program"))
            .args([
                "--exact",
                "admin::account_tests::the_account_decides_and_not_sudo_user",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("SUDO_USER", "someone")
            .output()
            .expect("this test runs again");
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(said.contains(&format!("answer={root}")), "{said}");
    }
}
