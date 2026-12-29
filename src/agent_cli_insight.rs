//! Agent-CLI transport for the Enlightenment Coach and the fix runner.
//!
//! Two spawn disciplines share the binary-resolution and parsing logic:
//!
//! - **Insight** (`run_agent_cli_insight`): read-only, ephemeral, tools
//!   disabled, prompt on stdin, waits for completion and extracts the model's
//!   text answer from the CLI's structured stdout. Used ONLY when no
//!   `LLMClient` provider is configured -- the observed agent grades its own
//!   homework, which the caller must badge visibly.
//! - **Fix** (`run_agent_cli_fix_interactive`): user-initiated, workspace cwd,
//!   normal tool permissions, session persistence ON (the resulting session is
//!   recorded and re-graded by the transcript observer like any other). Opens
//!   the agent's interactive TUI in the operator's GUI session -- the agent's
//!   own approval UI gates every tool call -- and returns the spawn
//!   confirmation, never the output.
//!
//! Both standalone core and the helper daemon converge on these functions per
//! the Standalone vs Helper Dispatch Pattern.
//!
//! The CLI is a program the account chose (it is resolved from the account's
//! own install locations), so both disciplines run it, and the terminal that
//! hosts a fix run, as the account that owns the home, never as root or
//! SYSTEM: [`crate::account_session`] names that account or refuses before
//! anything is resolved, written or started, and every later step (the CLI's
//! search, `HOME`, the run's files) takes the home the decision returned,
//! never the path the caller gave.

use crate::account_session::{launch_for_home, AccountLaunch, StartKind};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::{timeout, Duration};
use tracing::info;

/// Wall-clock budget for a blocking insight generation.
pub const INSIGHT_TIMEOUT_SECS: u64 = 180;

/// Agent types with a known headless CLI, in detection preference order.
/// (agent_type, binary name). Cursor ranks last for the insight transport:
/// `cursor-agent` has no ephemeral-session flag, so its insight runs land in
/// the observed transcript corpus (ask-mode read-only, but still recorded).
const AGENT_CLI_BINARIES: &[(&str, &str)] = &[
    ("claude_code", "claude"),
    ("codex", "codex"),
    ("cursor", "cursor-agent"),
];

/// The CLI binary name for a supported agent type, if it has one.
pub fn agent_cli_binary_name(agent_type: &str) -> Option<&'static str> {
    AGENT_CLI_BINARIES
        .iter()
        .find(|(t, _)| *t == agent_type)
        .map(|(_, b)| *b)
}

/// Candidate directories to search besides `$PATH`. The helper daemon runs
/// as root with a minimal PATH, so the user's standard install locations
/// (npm globals, homebrew, ~/.local) must be probed explicitly against the
/// provided real home.
fn candidate_bin_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(path_env) = std::env::var("PATH") {
        dirs.extend(std::env::split_paths(&path_env));
    }
    for fixed in [
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/usr/bin",
        "/bin",
        "/snap/bin",
    ] {
        dirs.push(PathBuf::from(fixed));
    }
    if let Some(home) = home {
        for rel in [
            ".local/bin",
            ".npm-global/bin",
            ".volta/bin",
            ".bun/bin",
            "bin",
            "AppData/Roaming/npm",
            "AppData/Local/Programs/claude/bin",
        ] {
            dirs.push(home.join(rel));
        }
    }
    dirs
}

fn binary_file_names(binary: &str) -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        vec![
            format!("{}.exe", binary),
            format!("{}.cmd", binary),
            format!("{}.bat", binary),
            binary.to_string(),
        ]
    }
    #[cfg(not(target_os = "windows"))]
    {
        vec![binary.to_string()]
    }
}

/// Resolve the absolute path of the agent's CLI binary, or `None` when it is
/// not installed. `home` is the (real) user home used to probe user-level
/// install locations; pass `None` to rely on `$PATH` + fixed system dirs.
pub fn resolve_agent_cli_binary(agent_type: &str, home: Option<&Path>) -> Option<PathBuf> {
    let binary = agent_cli_binary_name(agent_type)?;
    let names = binary_file_names(binary);
    for dir in candidate_bin_dirs(home) {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Which of the given agent types have a detected CLI on this host, in the
/// canonical preference order (claude_code, then codex, then cursor).
/// Unknown agent types are skipped.
pub fn detect_agent_clis(agent_types: &[String], home: Option<&Path>) -> Vec<String> {
    AGENT_CLI_BINARIES
        .iter()
        .filter(|(t, _)| agent_types.iter().any(|a| a == t))
        .filter(|(t, _)| resolve_agent_cli_binary(t, home).is_some())
        .map(|(t, _)| t.to_string())
        .collect()
}

/// Spawn confirmation for an interactive fix run. The resulting session shows
/// up in the transcript observer and gets graded by the normal pipeline; the
/// run's live output is watched by the operator directly in the terminal
/// window opened in their desktop session (there is no captured log file).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCliFixSpawn {
    pub agent_type: String,
    pub binary: String,
    pub workspace_path: String,
    pub pid: u32,
    /// The exact argv (binary + args) shown to the user in the confirmation
    /// dialog and logged for the audit trail.
    pub command: Vec<String>,
}

/// Sanitize an arbitrary string into a filesystem-safe log filename fragment
/// (ASCII alphanumerics, `-` and `_` kept; everything else collapsed to `-`).
fn sanitize_log_fragment(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "run".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

/// Write a new fix-run asset (the prompt, the launch script). In the user's
/// home it goes through [`crate::user_home_fs`]: created as the home's owner,
/// every missing folder too, so the user's own EDAMAME can always write
/// `~/.edamame`; never through a symlink and never over an existing file (the
/// helper writes as root, and the run's names are predictable). Without a
/// home, a new file in the temp fallback.
fn write_fix_run_file(
    home: Option<&Path>,
    run_dir: &Path,
    name: &str,
    contents: &[u8],
    mode: u32,
) -> Result<PathBuf> {
    if let Some(home) = home {
        return crate::user_home_fs::create_user_file(
            home,
            &fix_run_relative_dir(),
            name,
            contents,
            mode,
        )
        .map_err(|e| {
            anyhow!(
                "Failed to write {} under {}: {}",
                name,
                run_dir.display(),
                e
            )
        });
    }
    std::fs::create_dir_all(run_dir)
        .map_err(|e| anyhow!("Failed to create fix-run dir {}: {}", run_dir.display(), e))?;
    let path = run_dir.join(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| anyhow!("Failed to create {}: {}", path.display(), e))?;
    std::io::Write::write_all(&mut file, contents)
        .map_err(|e| anyhow!("Failed to write {}: {}", path.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(path)
}

fn insight_args(agent_type: &str) -> Vec<String> {
    match agent_type {
        // Prompt on stdin, JSON result on stdout, no session persistence,
        // all tools disabled -- the coach transport must never mutate state
        // or pollute the observed transcript corpus.
        "claude_code" => vec![
            "-p".into(),
            "--output-format".into(),
            "json".into(),
            "--no-session-persistence".into(),
            "--tools".into(),
            String::new(),
        ],
        // Prompt on stdin (trailing `-`), JSONL events on stdout, read-only
        // sandbox, ephemeral session.
        "codex" => vec![
            "exec".into(),
            "--json".into(),
            "--sandbox".into(),
            "read-only".into(),
            "--skip-git-repo-check".into(),
            "--ephemeral".into(),
            "-".into(),
        ],
        // Prompt on stdin, plain-text answer on stdout (no structured parse
        // needed), ask mode = read-only Q&A. No ephemeral flag exists, so the
        // run is recorded in Cursor's session history -- acceptable for the
        // last-resort transport, and why cursor ranks last in preference.
        "cursor" => vec![
            "-p".into(),
            "--output-format".into(),
            "text".into(),
            "--mode".into(),
            "ask".into(),
            "--trust".into(),
        ],
        _ => Vec::new(),
    }
}

/// Interactive (human-in-the-loop) CLI invocation for a fix run. These
/// intentionally OMIT any auto-approve / print-mode flags (`-p`, `--force`,
/// `--trust`, `exec`) so the agent launches its normal interactive TUI and its
/// own approval UI gates each tool call. Returns the flag list (the prompt is
/// NOT included -- the launching app seeds it) and how the prompt should be
/// delivered: `"arg"` (trailing positional) or `"stdin"`. Returns `None` for
/// agent types with no interactive invocation.
fn interactive_fix_args(agent_type: &str) -> Option<(Vec<String>, &'static str)> {
    match agent_type {
        // `claude "<prompt>"` opens the interactive REPL seeded with the
        // initial turn; dropping `-p` keeps it interactive.
        "claude_code" => Some((Vec::new(), "arg")),
        // `codex "<prompt>"` (no `exec`) opens the interactive TUI seeded with
        // the prompt.
        "codex" => Some((Vec::new(), "arg")),
        // `cursor-agent "<prompt>"` (no `-p/--force/--trust`) opens the
        // interactive TUI; the native trust + per-action approval prompts then
        // gate the run.
        "cursor" => Some((Vec::new(), "arg")),
        _ => None,
    }
}

/// Directory for interactive fix-run launch assets (the seeded prompt file and
/// the generated launcher script): `<home>/.edamame/agent-fix-runs/`, falling
/// back to the system temp dir when no home is known. The prompt is written
/// here and read back by the launcher script at launch time, so a multi-line
/// prompt never has to be embedded in a command line (side-stepping every
/// shell / PowerShell escaping hazard).
fn fix_run_dir(home: Option<&Path>) -> PathBuf {
    match home {
        Some(h) => h.join(fix_run_relative_dir()),
        None => std::env::temp_dir().join("edamame-agent-fix-runs"),
    }
}

/// [`fix_run_dir`] relative to the home.
fn fix_run_relative_dir() -> PathBuf {
    Path::new(crate::user_home_fs::EDAMAME_HOME_DIR).join("agent-fix-runs")
}

/// Single-quote a string for safe inclusion in a POSIX shell script.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Single-quote a string for safe inclusion in a PowerShell script: every
/// character PowerShell reads as a single quote is doubled.
#[cfg(target_os = "windows")]
fn ps_single_quote(s: &str) -> String {
    crate::runner_cli::pwsh_single_quoted(s)
}

/// Format a failed insight CLI exit so operators see useful diagnostics.
/// Many agent CLIs print auth/flag errors on stdout and leave stderr empty;
/// always include both streams (truncated) plus the binary path.
fn format_insight_cli_failure(
    binary: &Path,
    status: &std::process::ExitStatus,
    stdout: &str,
    stderr: &str,
) -> String {
    let trim = |s: &str| -> String {
        let t = s.trim();
        if t.is_empty() {
            "(empty)".to_string()
        } else {
            t.chars().take(500).collect()
        }
    };
    format!(
        "Agent CLI {} exited with {}: stderr={} stdout={}",
        binary.display(),
        status,
        trim(stderr),
        trim(stdout)
    )
}

/// Launch an INTERACTIVE fix run for `agent_type` in `workspace_path`, seeded
/// with `prompt`. This opens a real terminal window IN THE OPERATOR'S GUI SESSION
/// and starts the agent's normal interactive TUI, so the agent's own approval
/// UI gates every tool call -- the operator reads and confirms each step.
///
/// Called from the privileged side only (the helper daemon in app mode, or
/// `edamame_posture` in standalone mode), NEVER from the sandboxed app. A root
/// LaunchDaemon (macOS), a SYSTEM service (Windows, session-0 isolated), and a
/// `User=root` systemd unit (Linux) are all OUTSIDE the operator's GUI session,
/// so each platform crosses back into it:
///
/// - **macOS**: `launchctl asuser <uid> sudo -H -u <account> open -a Terminal
///   <script>` when root (the account's Aqua session, as the account); a
///   direct `open` when the process is the account. An `open` that does not
///   accept the request (no desktop session of the account) is an error.
/// - **Linux**: a detected terminal emulator, via `sudo -u <account> env
///   DISPLAY=.. XAUTHORITY=..` when root, every program by its absolute system
///   path; a direct launch when the process is the account.
/// - **Windows**: from a service, `CreateProcessAsUserW` with the logon token
///   of a session the account is connected to, into that session's
///   `winsta0\default`; no such session refuses the run. A
///   `CREATE_NEW_CONSOLE` spawn when the process is the account itself and
///   not elevated.
///
/// The account is the home's owner ([`crate::account_session`]); a home of
/// root, of a system account or of no account is refused, and every later
/// step uses the account's home from the decision.
///
/// The prompt is written to a file and read back by the launcher script, so it
/// never crosses a command line. Returns an [`AgentCliFixSpawn`] whose `pid` is
/// the launcher's (interactive output lives in the operator's terminal, not a
/// captured file). Observer grading is unchanged: the resulting session is
/// recorded on disk like any other run.
pub fn run_agent_cli_fix_interactive(
    agent_type: &str,
    workspace_path: &str,
    prompt: &str,
    home: Option<&Path>,
) -> Result<AgentCliFixSpawn> {
    // Decided first: who the terminal and the CLI run as, and the home every
    // later step uses. Refused before anything is resolved, written or
    // started; the caller's `home` is not read again.
    let launch = launch_for_home(home, StartKind::Window)
        .map_err(|e| anyhow!("Interactive fix run not started: {e}"))?;
    let home = launch.home.as_deref();
    let binary = require_agent_cli_binary(agent_type, home)?;
    let workspace = Path::new(workspace_path);
    if !workspace.is_dir() {
        return Err(anyhow!(
            "Workspace path '{}' is not a directory",
            workspace_path
        ));
    }
    let (extra_argv, prompt_via) = interactive_fix_args(agent_type).ok_or_else(|| {
        anyhow!(
            "Agent type '{}' has no interactive CLI invocation",
            agent_type
        )
    })?;

    // Write the seeded prompt into a user-owned assets dir.
    let run_dir = fix_run_dir(home);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let slug = sanitize_log_fragment(agent_type);
    let prompt_path = write_fix_run_file(
        home,
        &run_dir,
        &format!("{}-{}.prompt.txt", slug, ts),
        prompt.as_bytes(),
        0o600,
    )?;

    let binary_str = binary.to_string_lossy().to_string();
    let human_command = {
        let mut c = vec![binary_str.clone()];
        c.extend(extra_argv.iter().cloned());
        c.push("<seeded prompt>".to_string());
        c
    };

    let pid = launch_interactive_terminal(LaunchCtx {
        binary: &binary_str,
        extra_argv: &extra_argv,
        prompt_via,
        workspace,
        prompt_path: &prompt_path,
        run_dir: &run_dir,
        slug: &slug,
        ts,
        home,
        run_as: &launch.run_as,
    })?;

    info!(
        "Launched interactive fix run: agent={} pid={} workspace={} binary={}",
        agent_type, pid, workspace_path, binary_str
    );

    Ok(AgentCliFixSpawn {
        agent_type: agent_type.to_string(),
        binary: binary_str,
        workspace_path: workspace_path.to_string(),
        pid,
        command: human_command,
    })
}

/// Bundle of resolved parameters handed to the per-platform terminal launcher
/// (avoids a `too_many_arguments` signature across the `#[cfg]` variants).
struct LaunchCtx<'a> {
    binary: &'a str,
    extra_argv: &'a [String],
    prompt_via: &'a str,
    workspace: &'a Path,
    prompt_path: &'a Path,
    run_dir: &'a Path,
    slug: &'a str,
    ts: u64,
    // The account's home: every launcher writes its launch script under it,
    // created as the home's owner (`user_home_fs`).
    home: Option<&'a Path>,
    /// Who the terminal and the CLI run as.
    run_as: &'a crate::account_session::RunAs,
}

/// Write a POSIX `#!/bin/bash` launcher script that `cd`s into the workspace,
/// reads the seeded prompt back from its file, and `exec`s the agent CLI with
/// the operator's interactive TUI. Returns the script path (0755, chowned to
/// the user when created as root). Shared by the macOS and Linux launchers.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_posix_launch_script(ctx: &LaunchCtx, ext: &str) -> Result<PathBuf> {
    let mut argv_str = sh_single_quote(ctx.binary);
    for a in ctx.extra_argv {
        argv_str.push(' ');
        argv_str.push_str(&sh_single_quote(a));
    }
    let prompt_q = sh_single_quote(&ctx.prompt_path.to_string_lossy());
    let invoke = if ctx.prompt_via == "stdin" {
        format!("exec {} < {}", argv_str, prompt_q)
    } else {
        format!("exec {} \"$(cat {})\"", argv_str, prompt_q)
    };
    let body = format!(
        "#!/bin/bash\ncd {} || {{ echo 'EDAMAME: workspace not found'; exec \"$SHELL\"; }}\nclear\necho 'EDAMAME interactive fix run -- review each step; the agent asks before acting.'\necho\n{}\n",
        sh_single_quote(&ctx.workspace.to_string_lossy()),
        invoke,
    );
    write_fix_run_file(
        ctx.home,
        ctx.run_dir,
        &format!("{}-{}.{}", ctx.slug, ctx.ts, ext),
        body.as_bytes(),
        0o755,
    )
}

#[cfg(target_os = "macos")]
fn launch_interactive_terminal(ctx: LaunchCtx) -> Result<u32> {
    let script = write_posix_launch_script(&ctx, "command")?;
    let script_str = script.to_string_lossy().to_string();
    // As the account, in its Aqua session.
    let mut cmd = crate::account_session::macos_open_command(ctx.run_as);
    cmd.arg("-a").arg("Terminal").arg(&script_str);
    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow!("Failed to open Terminal: {}", e))?;
    let pid = child.id();
    // `open` returns once LaunchServices accepted or refused the request; a
    // refusal (no desktop session of the account) is an error, not a run.
    let status = child
        .wait()
        .map_err(|e| anyhow!("Failed to open Terminal: {}", e))?;
    if !status.success() {
        return Err(anyhow!(
            "Terminal not opened: {}",
            crate::account_session::macos_open_failure(ctx.run_as, status)
        ));
    }
    Ok(pid)
}

#[cfg(target_os = "linux")]
fn launch_interactive_terminal(ctx: LaunchCtx) -> Result<u32> {
    let script = write_posix_launch_script(&ctx, "sh")?;
    let script_str = script.to_string_lossy().to_string();
    let (term_bin, exec_flag) = detect_linux_terminal().ok_or_else(|| {
        anyhow!("No terminal emulator found (tried x-terminal-emulator, gnome-terminal, konsole, xfce4-terminal, alacritty, xterm)")
    })?;

    let mut cmd = match ctx.run_as {
        crate::account_session::UnixRunAs::Account(account) => {
            // root -> the account's graphical session, as the account:
            // sudo -u <account> env DISPLAY/XAUTHORITY. Every program by its
            // absolute system path: a root process may carry a user's PATH.
            let system = |name: &str| {
                crate::account_session::linux_system_binary(name)
                    .ok_or_else(|| anyhow!("{name} not found in the system directories"))
            };
            let display = detect_user_display().unwrap_or_else(|| ":0".to_string());
            let mut c = std::process::Command::new(system("sudo")?);
            c.arg("-u")
                .arg(&account.name)
                .arg("--")
                .arg(system("env")?)
                .arg(format!("DISPLAY={}", display));
            let xauth = account.home.join(".Xauthority");
            if xauth.is_file() {
                c.arg(format!("XAUTHORITY={}", xauth.to_string_lossy()));
            }
            c.arg(&term_bin).arg(exec_flag).arg(&script_str);
            c
        }
        crate::account_session::UnixRunAs::Process => {
            let mut c = std::process::Command::new(&term_bin);
            c.arg(exec_flag).arg(&script_str);
            c
        }
    };
    let child = cmd
        .spawn()
        .map_err(|e| anyhow!("Failed to launch terminal '{}': {}", term_bin.display(), e))?;
    let pid = child.id();
    // The terminal runs on its own and nobody waits for it here: the reaper
    // thread waits for it when it ends (a dropped `Child` is never waited
    // for: each closed terminal stayed `<defunct>` under the helper until it
    // exited).
    flodbadd::child_reap::reap_later(child);
    Ok(pid)
}

/// First installed terminal emulator (its absolute path in the system
/// directories) and its "run this command" flag.
#[cfg(target_os = "linux")]
fn detect_linux_terminal() -> Option<(PathBuf, &'static str)> {
    const CANDIDATES: &[(&str, &str)] = &[
        ("x-terminal-emulator", "-e"),
        ("gnome-terminal", "--"),
        ("konsole", "-e"),
        ("xfce4-terminal", "-x"),
        ("alacritty", "-e"),
        ("xterm", "-e"),
    ];
    CANDIDATES.iter().find_map(|(bin, flag)| {
        crate::account_session::linux_system_binary(bin).map(|path| (path, *flag))
    })
}

/// Best-effort DISPLAY for the active graphical session (via logind), so a root
/// launcher can target the console user's X/Wayland display. Falls back to the
/// inherited `$DISPLAY`, then `None`.
#[cfg(target_os = "linux")]
fn detect_user_display() -> Option<String> {
    if let Ok(d) = std::env::var("DISPLAY") {
        if !d.is_empty() {
            return Some(d);
        }
    }
    // One logind walk, shared with `console_user::console_user_home` so the
    // two "who is on this desktop" questions cannot drift apart.
    crate::console_user::pick_console_display(&crate::console_user::enumerate_sessions())
}

/// The launch script's line that reads the seeded prompt back from its file
/// (`quoted_path`, already quoted for PowerShell). The file is UTF-8 without a
/// byte order mark, which Windows PowerShell 5.1 reads in the ANSI code page
/// unless told otherwise.
#[cfg(any(target_os = "windows", test))]
fn prompt_read_line(quoted_path: &str) -> String {
    format!("$EdamamePrompt = Get-Content -Raw -Encoding UTF8 -LiteralPath {quoted_path}")
}

#[cfg(target_os = "windows")]
fn launch_interactive_terminal(ctx: LaunchCtx) -> Result<u32> {
    // PowerShell launcher: cd, read the seeded prompt from its file, invoke the
    // agent. `-NoExit` keeps the window open after the agent exits so the
    // operator can read the final output.
    let mut invoke = format!("& {}", ps_single_quote(ctx.binary));
    for a in ctx.extra_argv {
        invoke.push(' ');
        invoke.push_str(&ps_single_quote(a));
    }
    let prompt_read = prompt_read_line(&ps_single_quote(&ctx.prompt_path.to_string_lossy()));
    let call = if ctx.prompt_via == "stdin" {
        format!("$EdamamePrompt | {}", invoke)
    } else {
        format!("{} $EdamamePrompt", invoke)
    };
    let body = format!(
        "Set-Location -LiteralPath {}\r\nWrite-Host 'EDAMAME interactive fix run -- review each step; the agent asks before acting.'\r\n{}\r\n{}\r\n",
        ps_single_quote(&ctx.workspace.to_string_lossy()),
        prompt_read,
        call,
    );
    let script = write_fix_run_file(
        ctx.home,
        ctx.run_dir,
        &format!("{}-{}.ps1", ctx.slug, ctx.ts),
        &crate::runner_cli::powershell_script_file_bytes(&body),
        0o755,
    )?;
    let script_str = script.to_string_lossy().to_string();
    let powershell =
        crate::account_session::system_dir().join(r"WindowsPowerShell\v1.0\powershell.exe");

    match ctx.run_as {
        // A service (the helper as SYSTEM): the account's own logon token, in
        // the account's own session. Never the service's identity.
        crate::account_session::RunAs::Session { account, token } => {
            let cmdline = format!(
                "powershell.exe -NoExit -NoProfile -ExecutionPolicy Bypass -File {}",
                crate::account_session::quote_windows_arg(&script_str)
            );
            let pid = crate::account_session::spawn_in_session(
                token,
                &powershell,
                &cmdline,
                ctx.workspace,
                true,
            )
            .map_err(|e| anyhow!("Failed to open a PowerShell window for {}: {}", account, e))?;
            info!(
                "Interactive launch for {} in session {}",
                account, token.session_id
            );
            Ok(pid)
        }
        // The process is the account itself (a posture run by the user).
        crate::account_session::RunAs::Process => {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
            let child = std::process::Command::new(&powershell)
                .args([
                    "-NoExit",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    &script_str,
                ])
                .current_dir(ctx.workspace)
                .creation_flags(CREATE_NEW_CONSOLE)
                .spawn()
                .map_err(|e| anyhow!("Failed to launch PowerShell console: {}", e))?;
            Ok(child.id())
        }
    }
}

fn configure_command(
    command: &mut Command,
    home: Option<&Path>,
    run_as: &crate::account_session::RunAs,
) {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(home) = home {
        command.env("HOME", home);
        // Make user-level installs resolvable from the helper's minimal PATH.
        if let Ok(path_env) = std::env::var("PATH") {
            let mut paths: Vec<PathBuf> = std::env::split_paths(&path_env).collect();
            paths.extend(candidate_bin_dirs(Some(home)));
            if let Ok(joined) = std::env::join_paths(paths) {
                command.env("PATH", joined);
            }
        }
    }
    // A root process (the helper, a root posture) runs the CLI as the
    // account that owns `home`, with that account's uid and primary group
    // from the user database (supplementary groups are dropped with the
    // uid). The CLI then reads the account's own auth (keychain, ~/.claude).
    #[cfg(unix)]
    if let crate::account_session::UnixRunAs::Account(account) = run_as {
        command.uid(account.uid);
        command.gid(account.gid);
        command.env("USER", &account.name);
        command.env("LOGNAME", &account.name);
    }
    // On Windows this path is the process running as the account itself;
    // a service runs the CLI through `run_insight_in_session` instead.
    #[cfg(target_os = "windows")]
    {
        let _ = run_as;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
}

/// Run a read-only, ephemeral insight generation through the detected agent
/// CLI. The prompt goes to stdin; the returned string is the extracted model
/// text (the caller validates it against the coach envelope schema).
pub async fn run_agent_cli_insight(
    agent_type: &str,
    prompt: &str,
    home: Option<&Path>,
) -> Result<String> {
    let prepared = prepare_agent_cli(agent_type, home, StartKind::Background)?;
    run_prepared_agent_cli_insight(agent_type, prepared, prompt).await
}

/// A decided and resolved agent CLI run: who it runs as, the home every later
/// step uses, and the CLI found from that home.
pub struct PreparedCli {
    pub launch: AccountLaunch,
    pub binary: PathBuf,
}

/// Decide who runs the agent CLI for `home` ([`crate::account_session`]),
/// then find the CLI from the home the decision returned, never from `home`
/// itself. Blocking file probes: the helper calls it on its blocking pool.
pub fn prepare_agent_cli(
    agent_type: &str,
    home: Option<&Path>,
    kind: StartKind,
) -> Result<PreparedCli> {
    prepare_agent_cli_with(agent_type, home, kind, require_agent_cli_binary)
}

/// [`prepare_agent_cli`] with the CLI lookup given, so a test can see the
/// home the lookup receives.
fn prepare_agent_cli_with(
    agent_type: &str,
    home: Option<&Path>,
    kind: StartKind,
    resolve: impl FnOnce(&str, Option<&Path>) -> Result<PathBuf>,
) -> Result<PreparedCli> {
    let launch = launch_for_home(home, kind).map_err(|e| anyhow!("Agent CLI not started: {e}"))?;
    let binary = resolve(agent_type, launch.home.as_deref())?;
    Ok(PreparedCli { launch, binary })
}

/// [`resolve_agent_cli_binary`], or the error an insight or fix run gives
/// when no CLI is installed. A file probe per search directory and binary
/// name: the helper calls it on its blocking pool.
pub fn require_agent_cli_binary(agent_type: &str, home: Option<&Path>) -> Result<PathBuf> {
    resolve_agent_cli_binary(agent_type, home)
        .ok_or_else(|| anyhow!("No CLI detected for agent type '{}'", agent_type))
}

/// [`run_agent_cli_insight`] for a run [`prepare_agent_cli`] decided and
/// resolved: the CLI runs as the decided account, with the decided home.
pub async fn run_prepared_agent_cli_insight(
    agent_type: &str,
    prepared: PreparedCli,
    prompt: &str,
) -> Result<String> {
    let PreparedCli { launch, binary } = prepared;
    let args = insight_args(agent_type);
    if args.is_empty() {
        return Err(anyhow!(
            "Agent type '{}' has no insight CLI invocation",
            agent_type
        ));
    }
    let home = launch.home;
    let run_as = launch.run_as;

    info!(
        "Running agent-CLI insight via {} ({} bytes of prompt)",
        binary.display(),
        prompt.len()
    );
    #[cfg(target_os = "windows")]
    let run_as = match run_as {
        crate::account_session::RunAs::Session { account, token } => {
            info!(
                "Agent-CLI insight for {} in session {}",
                account, token.session_id
            );
            let workdir = home
                .clone()
                .unwrap_or_else(crate::account_session::windows_dir);
            let (status, stdout, stderr) =
                run_insight_in_session(token, &binary, &args, prompt, workdir).await?;
            return insight_text(agent_type, &binary, &status, &stdout, &stderr);
        }
        process => process,
    };
    let mut command = Command::new(&binary);
    command.args(&args);
    configure_command(&mut command, home.as_deref(), &run_as);

    let mut child = command
        .spawn()
        .map_err(|e| anyhow!("Failed to spawn {}: {}", binary.display(), e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(prompt.as_bytes())
            .await
            .map_err(|e| anyhow!("Failed to write prompt to agent CLI stdin: {}", e))?;
        drop(stdin);
    }

    let output = timeout(
        Duration::from_secs(INSIGHT_TIMEOUT_SECS),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "Agent CLI insight timed out after {}s",
            INSIGHT_TIMEOUT_SECS
        )
    })?
    .map_err(|e| anyhow!("Agent CLI insight failed: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    insight_text(agent_type, &binary, &output.status, &stdout, &stderr)
}

/// The model's answer from a finished insight run, or the run's failure.
fn insight_text(
    agent_type: &str,
    binary: &Path,
    status: &std::process::ExitStatus,
    stdout: &str,
    stderr: &str,
) -> Result<String> {
    if !status.success() {
        return Err(anyhow!(format_insight_cli_failure(
            binary, status, stdout, stderr,
        )));
    }
    let text = parse_agent_cli_output(agent_type, stdout);
    if text.trim().is_empty() {
        return Err(anyhow!(
            "Agent CLI {} produced no extractable output (stdout truncated): {}",
            binary.display(),
            stdout.chars().take(300).collect::<String>()
        ));
    }
    Ok(text)
}

/// Windows, from a service: the insight run with the account's session token,
/// in its session, with no window; the prompt on stdin, both output streams
/// captured.
#[cfg(target_os = "windows")]
async fn run_insight_in_session(
    token: crate::account_session::SessionToken,
    binary: &Path,
    args: &[String],
    prompt: &str,
    workdir: PathBuf,
) -> Result<(std::process::ExitStatus, String, String)> {
    use std::os::windows::process::ExitStatusExt;
    let (application, command_line) = crate::account_session::windows_command_line(
        binary,
        args,
        &crate::account_session::system_dir(),
    )
    .map_err(|e| anyhow!("Agent CLI not started: {e}"))?;
    let input = prompt.as_bytes().to_vec();
    let captured = tokio::task::spawn_blocking(move || {
        crate::account_session::run_in_session_captured(
            &token,
            &application,
            &command_line,
            &workdir,
            input,
            Duration::from_secs(INSIGHT_TIMEOUT_SECS),
        )
    })
    .await
    .map_err(|e| anyhow!("Agent CLI insight failed: {}", e))?
    .map_err(|e| match e {
        crate::account_session::CaptureError::TimedOut => anyhow!(
            "Agent CLI insight timed out after {}s",
            INSIGHT_TIMEOUT_SECS
        ),
        crate::account_session::CaptureError::Failed(reason) => {
            anyhow!("Agent CLI insight failed: {}", reason)
        }
    })?;
    Ok((
        std::process::ExitStatus::from_raw(captured.exit_code),
        String::from_utf8_lossy(&captured.stdout).to_string(),
        String::from_utf8_lossy(&captured.stderr).to_string(),
    ))
}

/// Extract the model's text answer from the CLI's structured stdout.
///
/// - Claude (`--output-format json`): a single JSON object with a `result`
///   string, OR (older CLI versions) a JSON array of events where the last
///   `{"type":"result"}` entry carries the text.
/// - Codex (`--json`): JSONL events; the answer is the last agent-message
///   item (`item.completed` with `item.type == "agent_message"`, or an
///   `agent_message` / `AgentMessage` event with a text/message field).
///
/// Falls back to the raw stdout when no structured shape matches, so the
/// downstream envelope validator still gets a chance.
pub fn parse_agent_cli_output(agent_type: &str, stdout: &str) -> String {
    let trimmed = stdout.trim();
    match agent_type {
        "claude_code" => {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if let Some(text) = claude_result_text(&value) {
                    return text;
                }
            }
            trimmed.to_string()
        }
        "codex" => {
            let mut last_message: Option<String> = None;
            for line in trimmed.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                if let Some(text) = codex_event_text(&value) {
                    last_message = Some(text);
                }
            }
            last_message.unwrap_or_else(|| trimmed.to_string())
        }
        _ => trimmed.to_string(),
    }
}

fn claude_result_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Object(map) => map
            .get("result")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string()),
        serde_json::Value::Array(events) => events
            .iter()
            .rev()
            .find(|e| e.get("type").and_then(|t| t.as_str()) == Some("result"))
            .and_then(|e| e.get("result"))
            .and_then(|r| r.as_str())
            .map(|s| s.to_string()),
        _ => None,
    }
}

fn codex_event_text(value: &serde_json::Value) -> Option<String> {
    // Shape 1: {"type":"item.completed","item":{"type":"agent_message","text":"..."}}
    if value.get("type").and_then(|t| t.as_str()) == Some("item.completed") {
        let item = value.get("item")?;
        if item.get("type").and_then(|t| t.as_str()) == Some("agent_message") {
            return item
                .get("text")
                .and_then(|t| t.as_str())
                .map(|s| s.to_string());
        }
        return None;
    }
    // Shape 2: {"msg":{"type":"agent_message","message":"..."}} (event stream)
    if let Some(msg) = value.get("msg") {
        if msg.get("type").and_then(|t| t.as_str()) == Some("agent_message") {
            return msg
                .get("message")
                .or_else(|| msg.get("text"))
                .and_then(|t| t.as_str())
                .map(|s| s.to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes `text` as an executable at `path`, for a test that then starts
    /// it. A child process writes the file, never this one: a file this
    /// process holds open for writing is inherited by any process another
    /// test starts at that moment, until that process has replaced its image,
    /// and Linux refuses to start a program that is open for writing
    /// (ETXTBSY, "Text file busy").
    #[cfg(unix)]
    fn write_program(path: &Path, text: &str) {
        use std::io::Write;
        let mut writer = std::process::Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        assert!(writer.wait().unwrap().success());
    }

    /// A program a test wrote starts while other tests start programs of
    /// their own: with `std::fs::write` some of these starts are refused on
    /// Linux.
    #[cfg(unix)]
    #[test]
    fn a_program_a_test_wrote_starts_beside_other_starts() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let done = AtomicBool::new(false);
        let refused: Vec<String> = std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        let _ = std::process::Command::new("/bin/sh")
                            .args(["-c", ":"])
                            .status();
                    }
                });
            }
            let refused = (0..200)
                .filter_map(|i| {
                    let program = dir.path().join(format!("program-{i}"));
                    write_program(&program, "#!/bin/sh\nexit 0\n");
                    std::process::Command::new(&program)
                        .status()
                        .err()
                        .map(|e| e.to_string())
                })
                .collect();
            done.store(true, Ordering::Relaxed);
            refused
        });
        assert!(refused.is_empty(), "{} refused: {refused:?}", refused.len());
    }

    #[test]
    fn claude_object_result_is_extracted() {
        let out = r#"{"type":"result","subtype":"success","result":"{\"summary\":\"ok\"}","total_cost_usd":0.01}"#;
        assert_eq!(
            parse_agent_cli_output("claude_code", out),
            "{\"summary\":\"ok\"}"
        );
    }

    #[test]
    fn claude_event_array_result_is_extracted() {
        let out = r#"[
            {"type":"system","subtype":"init"},
            {"type":"assistant","message":{"content":[{"type":"text","text":"thinking"}]}},
            {"type":"result","subtype":"success","result":"FINAL ANSWER"}
        ]"#;
        assert_eq!(parse_agent_cli_output("claude_code", out), "FINAL ANSWER");
    }

    #[test]
    fn claude_unstructured_output_falls_back_to_raw() {
        let out = "plain text answer";
        assert_eq!(parse_agent_cli_output("claude_code", out), out);
    }

    #[test]
    fn codex_jsonl_last_agent_message_wins() {
        let out = r#"{"type":"thread.started","thread_id":"t1"}
{"type":"item.completed","item":{"type":"reasoning","text":"hmm"}}
{"type":"item.completed","item":{"type":"agent_message","text":"first"}}
{"type":"item.completed","item":{"type":"agent_message","text":"LAST"}}
{"type":"turn.completed","usage":{"input_tokens":10}}"#;
        assert_eq!(parse_agent_cli_output("codex", out), "LAST");
    }

    #[test]
    fn codex_msg_event_shape_is_extracted() {
        let out = r#"{"id":"0","msg":{"type":"task_started"}}
{"id":"1","msg":{"type":"agent_message","message":"answer body"}}"#;
        assert_eq!(parse_agent_cli_output("codex", out), "answer body");
    }

    #[test]
    fn codex_no_agent_message_falls_back_to_raw() {
        let out = r#"{"type":"turn.completed"}"#;
        assert_eq!(parse_agent_cli_output("codex", out), out);
    }

    #[test]
    fn binary_names_map_known_agents_only() {
        assert_eq!(agent_cli_binary_name("claude_code"), Some("claude"));
        assert_eq!(agent_cli_binary_name("codex"), Some("codex"));
        assert_eq!(agent_cli_binary_name("cursor"), Some("cursor-agent"));
        assert_eq!(agent_cli_binary_name("openclaw"), None);
    }

    #[test]
    fn detect_skips_unknown_and_missing() {
        // "hermes" has no CLI mapping; a nonexistent home yields no user dirs
        // and an empty PATH hit for the mapped types.
        let detected = detect_agent_clis(
            &["hermes".to_string(), "openclaw".to_string()],
            Some(Path::new("/nonexistent")),
        );
        assert!(detected.is_empty());
    }

    #[test]
    fn insight_args_are_read_only_and_ephemeral() {
        let claude = insight_args("claude_code");
        assert!(claude.contains(&"--no-session-persistence".to_string()));
        assert!(claude.contains(&"--tools".to_string()));

        let codex = insight_args("codex");
        assert!(codex.contains(&"read-only".to_string()));
        assert!(codex.contains(&"--ephemeral".to_string()));

        // Cursor has no ephemeral flag; ask mode is its read-only discipline.
        let cursor = insight_args("cursor");
        assert!(cursor.contains(&"ask".to_string()));
        assert!(!cursor.contains(&"--force".to_string()));

        assert!(insight_args("hermes").is_empty());
    }

    #[test]
    fn interactive_fix_args_are_human_in_the_loop() {
        // The interactive invocation must OMIT the auto-approve / print-mode
        // flags so the agent's own approval UI gates every tool call. The
        // prompt is delivered as a trailing positional ("arg"), never a flag.
        for agent in ["claude_code", "codex", "cursor"] {
            let (argv, prompt_via) = interactive_fix_args(agent)
                .unwrap_or_else(|| panic!("{agent} should have an interactive invocation"));
            assert_eq!(prompt_via, "arg");
            assert!(!argv.iter().any(|a| a == "-p"));
            assert!(!argv.iter().any(|a| a == "--force"));
            assert!(!argv.iter().any(|a| a == "--trust"));
            assert!(!argv.iter().any(|a| a == "exec"));
        }
        assert!(interactive_fix_args("hermes").is_none());
    }

    #[test]
    fn interactive_fix_rejects_undetected_agent() {
        // The process's own home passes the account check; the agent has no
        // CLI. (As root, as some CI runs, the planted home is root's, and on
        // Windows a temporary directory is no profile: the check refuses
        // first.)
        let dir = tempfile::tempdir().unwrap();
        let err = run_agent_cli_fix_interactive("hermes", "/tmp", "fix it", Some(dir.path()))
            .unwrap_err()
            .to_string();
        if running_as_root() || cfg!(target_os = "windows") {
            assert!(err.contains("not started"), "got: {err}");
            return;
        }
        assert!(err.contains("No CLI detected"), "got: {err}");
    }

    fn running_as_root() -> bool {
        #[cfg(unix)]
        // SAFETY: geteuid has no preconditions and cannot fail.
        return unsafe { libc::geteuid() } == 0;
        #[cfg(not(unix))]
        return false;
    }

    #[test]
    fn the_prompt_is_read_back_as_utf8() {
        let line = prompt_read_line("'C:\\Users\\a\\p.prompt.txt'");
        assert!(
            line.contains("Get-Content -Raw -Encoding UTF8 -LiteralPath"),
            "{line}"
        );
        assert!(line.ends_with("'C:\\Users\\a\\p.prompt.txt'"), "{line}");
    }

    /// Windows PowerShell 5.1 reads a UTF-8 file without a byte order mark in
    /// the ANSI code page unless told otherwise: the launcher's line reads a
    /// non-ASCII prompt back unchanged.
    #[cfg(target_os = "windows")]
    #[test]
    fn a_non_ascii_prompt_reads_back_unchanged_in_windows_powershell() {
        let dir = tempfile::tempdir().unwrap();
        let prompt =
            "R\u{e9}sum\u{e9}: \u{e9}t\u{e9} \u{fc} \u{6f22}\u{5b57} \u{2018}quoted\u{2019}";
        let input = dir.path().join("p.prompt.txt");
        let output = dir.path().join("out.txt");
        std::fs::write(&input, prompt.as_bytes()).unwrap();
        let script = format!(
            "{}; [IO.File]::WriteAllText({}, $EdamamePrompt, (New-Object System.Text.UTF8Encoding $false))",
            prompt_read_line(&ps_single_quote(&input.to_string_lossy())),
            ps_single_quote(&output.to_string_lossy())
        );
        let status = std::process::Command::new(
            crate::account_session::system_dir().join(r"WindowsPowerShell\v1.0\powershell.exe"),
        )
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read_to_string(&output).unwrap(), prompt);
    }

    #[test]
    fn insight_failure_includes_stdout_when_stderr_empty() {
        // Synthetic ExitStatus via a real short-lived process so we exercise
        // the Display shape agents emit (`exit status: 1`).
        let status = std::process::Command::new("sh")
            .args(["-c", "exit 1"])
            .status()
            .expect("spawn sh");
        assert!(!status.success());
        let msg = format_insight_cli_failure(
            Path::new("/usr/local/bin/claude"),
            &status,
            "Error: Not logged in. Run /login",
            "",
        );
        assert!(
            msg.contains("stdout=Error: Not logged in"),
            "expected stdout in failure, got: {msg}"
        );
        assert!(
            msg.contains("stderr=(empty)"),
            "expected empty-stderr marker, got: {msg}"
        );
        assert!(
            msg.contains("/usr/local/bin/claude"),
            "expected binary path, got: {msg}"
        );
    }

    /// A home root owns is refused before the CLI starts, whoever runs the
    /// test (a developer, or CI as root).
    #[cfg(unix)]
    #[tokio::test]
    async fn insight_refuses_a_root_home_before_the_cli_starts() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("started");
        let cli = dir.path().join("claude");
        write_program(
            &cli,
            &format!("#!/bin/sh\ntouch '{}'\necho '{{}}'\n", marker.display()),
        );
        let mut looked_up = false;
        let err = match prepare_agent_cli_with(
            "claude_code",
            Some(Path::new("/")),
            StartKind::Background,
            |_, _| {
                looked_up = true;
                Ok(cli.clone())
            },
        ) {
            Ok(prepared) => run_prepared_agent_cli_insight("claude_code", prepared, "p")
                .await
                .unwrap_err(),
            Err(err) => err,
        };
        assert!(err.to_string().contains("Agent CLI not started"), "{err}");
        assert!(err.to_string().contains("belongs to root"), "{err}");
        assert!(!looked_up, "the CLI was looked up for a root home");
        assert!(!marker.exists(), "the CLI started for a root home");
    }

    /// A link the caller names, resolved by the check: the CLI is looked up
    /// in the directory the check resolved, and runs with it as `HOME`, even
    /// when the link points elsewhere by the time the CLI starts.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_cli_takes_the_home_the_check_resolved() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            // As root a planted directory is root's: refused, covered above.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (real, other, link) = (
            dir.path().join("real"),
            dir.path().join("other"),
            dir.path().join("link"),
        );
        std::fs::create_dir(&real).unwrap();
        std::fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let seen = dir.path().join("seen-home");
        let cli = dir.path().join("claude");
        write_program(
            &cli,
            &format!(
                "#!/bin/sh\ncat >/dev/null\nprintf '%s' \"$HOME\" > '{}'\necho '{{\"type\":\"result\",\"result\":\"ok\"}}'\n",
                seen.display()
            ),
        );

        let mut lookup_home = None;
        let prepared = prepare_agent_cli_with(
            "claude_code",
            Some(&link),
            StartKind::Background,
            |_, home| {
                lookup_home = home.map(Path::to_path_buf);
                Ok(cli.clone())
            },
        )
        .unwrap();
        let resolved = real.canonicalize().unwrap();
        assert_eq!(lookup_home.as_deref(), Some(resolved.as_path()));
        assert!(candidate_bin_dirs(prepared.launch.home.as_deref())
            .contains(&resolved.join(".local/bin")));

        // The link changes between the check and the run.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();
        let text = run_prepared_agent_cli_insight("claude_code", prepared, "p")
            .await
            .unwrap();
        assert_eq!(text, "ok");
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap(),
            resolved.to_string_lossy()
        );
    }

    /// The process's own home runs the CLI (as the process when it is not
    /// root).
    #[cfg(unix)]
    #[tokio::test]
    async fn insight_runs_for_the_process_own_home() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            // As root a planted directory is root's: covered above.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let cli = dir.path().join("claude");
        write_program(
            &cli,
            "#!/bin/sh\ncat >/dev/null\necho '{\"type\":\"result\",\"result\":\"ok\"}'\n",
        );
        let prepared = prepare_agent_cli_with(
            "claude_code",
            Some(dir.path()),
            StartKind::Background,
            |_, _| Ok(cli.clone()),
        )
        .unwrap();
        let text = run_prepared_agent_cli_insight("claude_code", prepared, "p")
            .await
            .unwrap();
        assert_eq!(text, "ok");
    }
}
