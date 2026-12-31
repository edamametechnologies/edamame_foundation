//! Stopping the processes of an AI agent, by agent slug.
//!
//! One function for both dispatch paths: a standalone core calls
//! [`stop_agent_processes`] directly, the sandboxed app reaches it through
//! the helper's `agent_stop` utility order, a thin delegate to the same
//! function. Like the operator kill beside it, it is not an MCP tool.
//!
//! A request names agents by slug only. What a slug's processes are comes
//! from the published stop plans (`agent_visibility_params::agent_stop_plan`),
//! read in the process that stops: a caller never passes a process name.
//!
//! What is stopped:
//! - without a `root`, every running process a plan's `separable` entries
//!   recognise, with its descendants; the `host` program (an editor, a
//!   desktop application) only when no separable process is running;
//! - with a `root`, the one instance of the agent that process belongs to
//!   (the process itself or its nearest ancestor a plan recognises), with its
//!   descendants. The pid, the start and the image of the root must all be
//!   those of the running process.
//!
//! What is never stopped, each with its reason in the report: this process
//! and its ancestors, the programs of this product (by name and by installed
//! path), system and session processes, a process that runs as the system
//! account unless the plan says so. What a process that is never stopped has
//! started is not touched, and a host program whose top process is never
//! stopped is left whole. An ancestor of the agent (the shell or terminal it
//! was started from, a login or remote session) is never a target: only what
//! a plan recognises and what that started is.
//!
//! An agent that runs inside an editor has no process of its own there. A
//! probe names that editor in a row of its own ([`ROLE_EMBEDDED`],
//! [`OUTCOME_LEFT_OPEN`]), found by the published `agent_embedded_hosts`;
//! a stop never does, and never acts on it.
//!
//! A service of the system that an agent's application brings runs without
//! the application (published as `agent_stop_services`, Windows only). A
//! caller that asks for it ([`AgentStopRequest::services`]) has it named by a
//! probe and ended by a stop of whole agents, in a row of its own
//! ([`ROLE_SERVICE`]); [`AgentStopAction::StartServices`] starts it again.
//! For any other caller it is left alone and not named, as before it was
//! known.
//!
//! A fact that could not be read is never taken for a match nor for an
//! absence: a process that may be the agent's and could not be told apart is
//! reported `refused` with what could not be read, and a process table that
//! could not be read gives `measured: false` and stops nothing.
//!
//! Every signal is sent to a process bound by its pid and its start, checked
//! again right before the signal, so a pid handed out again is never
//! signalled. A stop asks to quit first (`SIGTERM`), the deepest processes
//! first, and waits up to the grace period; a host application is asked at
//! its top process only, so that it closes what it started itself. What still
//! runs is then forced (`SIGKILL`) from the top down, so that a process is
//! ended before it can start again what was ended under it. On Windows a
//! service has no request to quit that reaches
//! a program of a user session (a window message does not cross sessions,
//! and a console event would reach the programs that share the console), so
//! the process is terminated at once and the outcome says so.

use serde::{Deserialize, Serialize};
use std::time::Duration;

#[cfg(any(test, target_os = "macos", target_os = "linux", target_os = "windows"))]
mod editors;
#[cfg(any(test, target_os = "macos", target_os = "linux", target_os = "windows"))]
mod engine;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod homes;
#[cfg(any(test, target_os = "windows"))]
mod services;
#[cfg(target_os = "windows")]
mod services_windows;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(super) use engine::{is_own_program, may_name};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
mod system;
#[cfg(test)]
mod tests;

/// The helper utility order that runs [`stop_agent_processes`].
pub const AGENT_STOP_ORDER: &str = "agent_stop";

/// A process a stop plan's `separable` entries recognise: stopped without
/// closing the program that hosts it.
pub const ROLE_SEPARABLE: &str = "separable";
/// A process a stop plan's `host` entries recognise: the program the agent
/// cannot be separated from, stopped only when no separable process matched.
pub const ROLE_HOST: &str = "host";
/// A process started, directly or not, by a separable or host process.
pub const ROLE_DESCENDANT: &str = "descendant";

/// An editor that holds the agent's extension: the agent has no process of
/// its own there. Named by a probe of whole agents only, never stopped. An
/// agent with rows of this role alone was found inside an editor only.
pub const ROLE_EMBEDDED: &str = "embedded";
/// A service of the system the agent's application brings: it runs whether
/// or not the agent does, so rows of this role alone do not say that the
/// agent runs. Named and ended only for a caller that asked
/// ([`AgentStopRequest::services`]). The detail names the service. Without
/// a process, the pid is 0.
pub const ROLE_SERVICE: &str = "service";

/// `Probe`: the process runs and a stop would act on it.
pub const OUTCOME_RUNNING: &str = "running";
/// The process exited after it was asked to quit.
pub const OUTCOME_STOPPED: &str = "stopped";
/// The process was terminated: it did not quit in time, or the platform has
/// no request to quit (the detail says which).
pub const OUTCOME_FORCED: &str = "forced";
/// The process is never stopped, or could not be told apart: the detail
/// gives the reason. Nothing was sent to it.
pub const OUTCOME_REFUSED: &str = "refused";
/// The stop was tried and the process still runs, or the system refused it.
pub const OUTCOME_FAILED: &str = "failed";
/// The process runs and no stop acts on it: an editor ([`ROLE_EMBEDDED`]).
pub const OUTCOME_LEFT_OPEN: &str = "left_open";
/// The process ended, or its pid went to another process, before a signal.
pub const OUTCOME_GONE: &str = "gone";
/// `StartServices`: the service ([`ROLE_SERVICE`]) was stopped and runs
/// again. One that ran already is `running`, one that is not installed is
/// `gone`.
pub const OUTCOME_STARTED: &str = "started";

/// The longest wait between the request to quit and the forced stop; a
/// larger `grace_ms` is read as this.
pub const AGENT_STOP_MAX_GRACE_MS: u64 = 30_000;

/// How long after a forced stop the process is looked for before the stop
/// counts as failed.
const FORCE_CONFIRM: Duration = Duration::from_secs(2);

/// What reading the process table and the signals themselves may take, on
/// top of the waits.
const CALL_OVERHEAD: Duration = Duration::from_secs(5);

/// What a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStopAction {
    /// List what a stop would act on; stop nothing.
    Probe,
    /// Ask to quit, wait, then force.
    Stop,
    /// Start the services of the agents ([`ROLE_SERVICE`]) again: those that
    /// are stopped and that the system starts with the machine. It stops
    /// nothing, and does nothing for a service that runs. A helper from
    /// before it refuses the request.
    StartServices,
}

/// One running process, bound by its pid, its start and its image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRef {
    pub pid: u32,
    /// The process's start as `flodbadd::process_events::process_start_ms`
    /// reads it (milliseconds since the Unix epoch).
    pub start_ms: u64,
    /// The image path.
    pub image: String,
}

/// A stop (or probe) of agents' processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStopRequest {
    /// Agent slugs. Each is resolved to its published stop plan by the
    /// process that stops.
    pub agents: Vec<String>,
    pub action: AgentStopAction,
    /// Stop this instance of the agent and its descendants only. Without
    /// it, every running process of the agents.
    pub root: Option<ProcessRef>,
    /// The wait between the request to quit and the forced stop, at most
    /// [`AGENT_STOP_MAX_GRACE_MS`].
    pub grace_ms: u64,
    /// Whether a probe names, and a stop ends, the services the agents'
    /// applications bring ([`ROLE_SERVICE`]); for whole agents only. A
    /// caller that does not know of them says nothing, and they are left
    /// alone: it could not start them again, and would take a service that
    /// always runs for the agent. A helper from before this ignores it.
    pub services: Option<bool>,
}

/// What happened to one process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProcessOutcome {
    pub agent: String,
    pub pid: u32,
    /// 0 when the start could not be read.
    pub start_ms: u64,
    /// Empty when the image could not be read.
    pub image: String,
    /// [`ROLE_SEPARABLE`], [`ROLE_HOST`], [`ROLE_DESCENDANT`],
    /// [`ROLE_EMBEDDED`] or [`ROLE_SERVICE`].
    pub role: String,
    /// One of the `OUTCOME_*` values.
    pub outcome: String,
    pub detail: String,
}

/// The answer to a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStopReport {
    /// `false`: the process table could not be read (or this platform has
    /// none to read) and nothing was stopped. Never "nothing runs".
    pub measured: bool,
    pub detail: String,
    pub processes: Vec<AgentProcessOutcome>,
}

/// The detail of the report on a platform with no process table to read.
pub const AGENT_STOP_UNSUPPORTED: &str = "not supported on this platform";

impl AgentStopReport {
    fn unmeasured(detail: &str) -> Self {
        Self {
            measured: false,
            detail: detail.to_string(),
            processes: Vec::new(),
        }
    }
}

/// The longest a call with this `grace_ms` runs: what a caller that bounds
/// the call (the helper order's timeout) waits for.
pub fn agent_stop_call_budget(grace_ms: u64) -> Duration {
    Duration::from_millis(grace_ms.min(AGENT_STOP_MAX_GRACE_MS)) + FORCE_CONFIRM + CALL_OVERHEAD
}

/// Stop (or probe) the running processes of the agents a request names, or
/// start their services again.
/// Blocking: process table reads and the waits; a caller on an async
/// runtime runs it on the blocking pool. It returns within
/// [`agent_stop_call_budget`] of the request's grace period.
pub fn stop_agent_processes(request: &AgentStopRequest) -> AgentStopReport {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        let rules = engine::Rules::published(&request.agents);
        engine::run(request, &rules, &system::System)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = request;
        AgentStopReport::unmeasured(AGENT_STOP_UNSUPPORTED)
    }
}
