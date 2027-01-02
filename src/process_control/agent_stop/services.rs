//! The services of the system an agent's application brings: ended with the
//! agent, and started again when it is allowed again. Windows only; the
//! other platforms have none.
//!
//! Such a service runs without the application and as the system account, so
//! no stop plan finds it. It is found by its published name
//! (`agent_stop_services`), and it is the agent's only when the program the
//! system runs for it lies where the application is installed. A service of
//! that name that runs another program is another product's: it is named in
//! the report and never touched, like one that shares its process with other
//! services, one of the system, and one of ours.
//!
//! It is asked to stop through the service manager, after the application's
//! own processes ended, and its process is ended when it did not follow in
//! time. Its start type is never changed: one that starts with the machine
//! comes back with it.

use super::engine::{
    is_a_place, normalize_path, Guard, Host, OfSystem, Owner, Sent, Signal, SHORTEST_PATH_NEEDLE,
};
use super::{
    AgentProcessOutcome, FORCE_CONFIRM, OUTCOME_FAILED, OUTCOME_FORCED, OUTCOME_GONE,
    OUTCOME_REFUSED, OUTCOME_RUNNING, OUTCOME_STARTED, OUTCOME_STOPPED, ROLE_SERVICE,
};
use crate::agent_visibility_params::AgentStopServiceJSON;
use crate::published_agents::names_a_product;
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

/// The most services one request acts on.
const MAX_SERVICES: usize = 8;
/// The longest name the system takes for a service.
const LONGEST_NAME: usize = 256;
/// How often a service that was asked for something is looked at.
const POLL: Duration = Duration::from_millis(100);
/// How often a service that could not take the request to stop is asked
/// again.
const ASK_AGAIN: Duration = Duration::from_millis(500);

const NOT_PERMITTED: &str = "not permitted to act on this service";
const NO_TIME_LEFT: &str = "no time was left to look at it";
const ANOTHER_PROGRAM: &str = "a service of this name runs another program";
const PROGRAM_UNREADABLE: &str = "the program it runs could not be read";

/// Where a service is between stopped and running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServiceState {
    Stopped,
    Starting,
    /// Running, or paused: it has its process.
    Running,
    Stopping,
}

/// When the system starts a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Starts {
    WithTheMachine,
    /// When something asks for it.
    OnDemand,
    /// An administrator turned it off.
    Never,
}

/// What the system says of an installed service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Service {
    pub state: ServiceState,
    /// The process it runs in, while it has one.
    pub pid: Option<u32>,
    /// Whether that process is its own, not one it shares with other
    /// services.
    pub alone: bool,
    pub starts: Starts,
    /// The real path of the program it is set to run; `None` when that
    /// cannot be told, or the program is not there.
    pub program: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ServiceReading {
    /// No service of that name.
    Absent,
    /// The system did not say: neither installed nor absent.
    Unreadable(String),
    Installed(Service),
}

/// What became of a request to stop or start a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Asked {
    /// The request was taken. The service follows, or does not.
    Taken,
    /// It is in the state asked for already.
    Already,
    /// It takes no request right now: it is starting or stopping.
    NotNow,
    Denied,
    Failed(String),
}

/// The service manager of the system.
pub(super) trait ServiceManager {
    fn read(&self, name: &str) -> ServiceReading;
    fn stop(&self, name: &str) -> Asked;
    fn start(&self, name: &str) -> Asked;
}

/// One service an agent brings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Wanted {
    agent: String,
    name: String,
    image_needles: Vec<String>,
}

/// The services of one platform the agents asked for bring.
#[derive(Default)]
pub(super) struct Services {
    wanted: Vec<Wanted>,
    /// The agents with an entry that cannot be used: it was left out.
    pub with_unsound_entry: Vec<String>,
}

/// Whether an entry can be used as published: it names services that are not
/// ours, and places that are one product's.
fn entry_is_sound(entry: &AgentStopServiceJSON) -> bool {
    !entry.names.is_empty()
        && entry.names.iter().all(|name| {
            (2..=LONGEST_NAME).contains(&name.chars().count())
                && !name.contains(['/', '\\', '*', '?'])
                && !name.chars().any(char::is_control)
                && !name.to_ascii_lowercase().starts_with("edamame")
        })
        && !entry.image_needles.is_empty()
        && entry
            .image_needles
            .iter()
            .all(|needle| is_a_place(needle, SHORTEST_PATH_NEEDLE) && names_a_product(needle))
}

impl Services {
    /// The services of `platform` among `services` (by agent) for `agents`,
    /// those of a request that have a stop plan. An agent this build has no
    /// code for has none: what a published file alone names is never a
    /// service.
    pub(super) fn of<'a>(
        agents: impl Iterator<Item = &'a str>,
        services: &BTreeMap<String, Vec<AgentStopServiceJSON>>,
        published_only: impl Fn(&str) -> bool,
        platform: &str,
    ) -> Self {
        let mut found = Self::default();
        for agent in agents {
            if published_only(agent) {
                continue;
            }
            for entry in services.get(agent).into_iter().flatten() {
                if !entry.platforms.iter().any(|name| name == platform) {
                    continue;
                }
                if !entry_is_sound(entry) {
                    if !found.with_unsound_entry.iter().any(|known| known == agent) {
                        found.with_unsound_entry.push(agent.to_string());
                    }
                    continue;
                }
                for name in &entry.names {
                    found.add(agent, name, &entry.image_needles);
                }
            }
        }
        found
    }

    /// The published ones.
    pub(super) fn published<'a>(agents: impl Iterator<Item = &'a str>, platform: &str) -> Self {
        Self::of(
            agents,
            &crate::agent_visibility_params::agent_stop_services(),
            crate::published_agents::known_only_from_published_files,
            platform,
        )
    }

    fn add(&mut self, agent: &str, name: &str, needles: &[String]) {
        // The system tells no two names apart by their case.
        if let Some(known) = self
            .wanted
            .iter_mut()
            .find(|known| known.agent == agent && known.name.eq_ignore_ascii_case(name))
        {
            known.image_needles.extend_from_slice(needles);
        } else if self.wanted.len() < MAX_SERVICES {
            self.wanted.push(Wanted {
                agent: agent.to_string(),
                name: name.to_string(),
                image_needles: needles.to_vec(),
            });
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Progress {
    Running,
    /// Never touched, or not told apart: why.
    Refused(String),
    /// Not installed, or it ended before it was asked.
    Gone,
    Stopped,
    /// Its process was ended: why the request was not enough.
    Forced(String),
    /// It runs again.
    Started,
    Failed(String),
}

/// One service, bound to the process it ran in when it was read.
#[derive(Debug, Clone)]
pub(super) struct Found {
    agent: String,
    name: String,
    /// 0 without a process.
    pid: u32,
    start_ms: u64,
    image: String,
    progress: Progress,
}

impl Found {
    fn new(wanted: &Wanted, progress: Progress) -> Self {
        Self {
            agent: wanted.agent.clone(),
            name: wanted.name.clone(),
            pid: 0,
            start_ms: 0,
            image: String::new(),
            progress,
        }
    }

    pub(super) fn row(&self) -> AgentProcessOutcome {
        let (outcome, detail) = match &self.progress {
            Progress::Running => (OUTCOME_RUNNING, ""),
            Progress::Refused(reason) => (OUTCOME_REFUSED, reason.as_str()),
            Progress::Gone => (OUTCOME_GONE, ""),
            Progress::Stopped => (OUTCOME_STOPPED, "stopped when asked"),
            Progress::Forced(reason) => (OUTCOME_FORCED, reason.as_str()),
            Progress::Started => (OUTCOME_STARTED, "runs again"),
            Progress::Failed(error) => (OUTCOME_FAILED, error.as_str()),
        };
        AgentProcessOutcome {
            agent: self.agent.clone(),
            pid: self.pid,
            start_ms: self.start_ms,
            image: self.image.clone(),
            role: ROLE_SERVICE.to_string(),
            outcome: outcome.to_string(),
            // Which service: an agent may bring more than one.
            detail: if detail.is_empty() {
                format!("service {}", self.name)
            } else {
                format!("service {}: {detail}", self.name)
            },
        }
    }
}

/// Whether a path lies in the system's own folder, on whatever drive.
fn is_the_systems(path: &str) -> bool {
    path.get(1..)
        .is_some_and(|rest| rest.starts_with(":/windows/"))
}

/// Why `image` is not the program of `wanted`'s service; `None` when it is.
fn not_its_program(wanted: &Wanted, image: &str) -> Option<&'static str> {
    let path = normalize_path(image);
    if is_the_systems(&path)
        || !wanted
            .image_needles
            .iter()
            .any(|needle| path.contains(needle.as_str()))
    {
        return Some(ANOTHER_PROGRAM);
    }
    None
}

/// Reads and acts on services within one request.
pub(super) struct Round<'a> {
    pub host: &'a dyn Host,
    pub manager: &'a dyn ServiceManager,
    pub guard: &'a Guard,
    /// When the request must have been answered.
    pub deadline: Instant,
}

impl Round<'_> {
    fn has_time(&self) -> bool {
        Instant::now() < self.deadline
    }

    /// The service bound to the process it runs in, or the row that says why
    /// it is left alone. `None` when it is not installed or has no process.
    fn bound(&self, wanted: &Wanted, service: &Service) -> Option<Found> {
        let refused =
            |reason: &str| Some(Found::new(wanted, Progress::Refused(reason.to_string())));
        let pid = service.pid?;
        let Some(detail) = self.host.details(&[pid]).remove(&pid) else {
            // Not read: it ended meanwhile, or it is not ours to read.
            return self
                .host
                .alive(pid)
                .then(|| refused(PROGRAM_UNREADABLE))
                .flatten();
        };
        // The number the service manager gave is of the process that was
        // read only when it still gives it.
        match self.manager.read(&wanted.name) {
            ServiceReading::Installed(again) if again.pid == Some(pid) => {}
            ServiceReading::Unreadable(error) => return refused(&error),
            _ => return None,
        }
        let found = |progress: Progress| {
            Some(Found {
                pid,
                start_ms: detail.start_ms,
                image: detail.image.clone().unwrap_or_default(),
                ..Found::new(wanted, progress)
            })
        };
        let Some(image) = detail.image.as_deref() else {
            return found(Progress::Refused(PROGRAM_UNREADABLE.to_string()));
        };
        let reason = not_its_program(wanted, image)
            .map(str::to_string)
            .or_else(|| {
                (!service.alone).then(|| "it shares its process with other services".to_string())
            })
            // A service runs as a system account: that alone keeps nothing.
            .or_else(|| {
                self.guard
                    .refusal(pid, Some(image), Owner::Privileged, OfSystem::Stopped)
            });
        found(reason.map_or(Progress::Running, Progress::Refused))
    }

    /// The services that run now, each bound to its process, and those that
    /// are left alone, each with why. One in `taken` is a target already.
    pub(super) fn running(&self, services: &Services, taken: &HashSet<u32>) -> Vec<Found> {
        services
            .wanted
            .iter()
            .filter_map(|wanted| {
                if !self.has_time() {
                    return Some(Found::new(
                        wanted,
                        Progress::Refused(NO_TIME_LEFT.to_string()),
                    ));
                }
                match self.manager.read(&wanted.name) {
                    ServiceReading::Absent => None,
                    ServiceReading::Unreadable(error) => {
                        Some(Found::new(wanted, Progress::Refused(error)))
                    }
                    ServiceReading::Installed(service) => self.bound(wanted, &service),
                }
            })
            .filter(|found| found.pid == 0 || !taken.contains(&found.pid))
            .collect()
    }

    /// Asks the services in `found` to stop, waits up to `grace`, then ends
    /// the processes of those that did not follow.
    pub(super) fn stop(&self, found: &mut [Found], grace: Duration) {
        // The forced stop and its confirmation still fit in the request.
        let latest = self
            .deadline
            .checked_sub(FORCE_CONFIRM)
            .unwrap_or(self.deadline);
        let until = (Instant::now() + grace).min(latest);
        let mut waiting: Vec<(usize, Asked)> = Vec::new();
        for (index, service) in found.iter_mut().enumerate() {
            if service.progress != Progress::Running {
                continue;
            }
            if !self.host.running(service.pid, service.start_ms) {
                service.progress = Progress::Gone;
                continue;
            }
            match self.manager.stop(&service.name) {
                Asked::Denied => service.progress = Progress::Failed(NOT_PERMITTED.to_string()),
                asked => waiting.push((index, asked)),
            }
        }
        let mut asked_at = Instant::now();
        loop {
            let ask_again = asked_at.elapsed() >= ASK_AGAIN;
            let mut left = false;
            for (index, asked) in &mut waiting {
                let service = &mut found[*index];
                if service.progress != Progress::Running {
                    continue;
                }
                if !self.host.running(service.pid, service.start_ms) {
                    service.progress = Progress::Stopped;
                    continue;
                }
                if ask_again && *asked == Asked::NotNow {
                    *asked = self.manager.stop(&service.name);
                }
                // One that refuses the request does not end by itself.
                left |= !matches!(asked, Asked::Failed(_) | Asked::Denied);
            }
            if ask_again {
                asked_at = Instant::now();
            }
            if !left || Instant::now() >= until {
                break;
            }
            self.host.sleep(POLL);
        }
        self.force(found, &waiting, grace);
    }

    /// Ends the processes of the services that still run.
    fn force(&self, found: &mut [Found], waiting: &[(usize, Asked)], grace: Duration) {
        let mut forcing: Vec<(usize, String, String)> = Vec::new();
        for (index, asked) in waiting {
            let service = &mut found[*index];
            if service.progress != Progress::Running {
                continue;
            }
            let why = match asked {
                Asked::Failed(error) => format!("its process was ended: {error}"),
                Asked::NotNow => "its process was ended: it took no request to stop".to_string(),
                _ => format!(
                    "its process was ended: it did not stop within {} ms",
                    grace.as_millis()
                ),
            };
            let still = "still running after the forced stop".to_string();
            match self
                .host
                .signal(service.pid, service.start_ms, Signal::Force)
            {
                Sent::Gone => service.progress = Progress::Stopped,
                Sent::Delivered => forcing.push((*index, why, still)),
                // It may be ending already, which the system reports as a
                // refusal.
                Sent::Denied => forcing.push((*index, why, NOT_PERMITTED.to_string())),
                Sent::Failed(error) => forcing.push((*index, why, error)),
            }
        }
        let until = (Instant::now() + FORCE_CONFIRM).min(self.deadline);
        while !forcing.is_empty() {
            forcing.retain(|(index, why, _)| {
                let service = &mut found[*index];
                let runs = self.host.running(service.pid, service.start_ms);
                if !runs {
                    service.progress = Progress::Forced(why.clone());
                }
                runs
            });
            if forcing.is_empty() || Instant::now() >= until {
                break;
            }
            self.host.sleep(POLL);
        }
        for (index, _, reason) in forcing {
            found[index].progress = Progress::Failed(reason);
        }
    }

    /// Starts each service again that is installed, stopped, and the agent's,
    /// when the system would start it with the machine or, for a caller that
    /// `ended` it while it ran, also when it starts on demand. One that runs
    /// already is left as it is.
    pub(super) fn start(&self, services: &Services, ended: bool) -> Vec<Found> {
        services
            .wanted
            .iter()
            .map(|wanted| self.start_one(wanted, ended))
            .collect()
    }

    fn start_one(&self, wanted: &Wanted, ended: bool) -> Found {
        let as_found = |progress: Progress| Found::new(wanted, progress);
        let failed = |error: &str| as_found(Progress::Failed(error.to_string()));
        let mut asked = false;
        // Whether it left the stopped state since it was asked.
        let mut on_its_way = false;
        loop {
            if !self.has_time() {
                return failed(if asked {
                    "it was started and did not run in time"
                } else {
                    NO_TIME_LEFT
                });
            }
            let service = match self.manager.read(&wanted.name) {
                ServiceReading::Absent => return as_found(Progress::Gone),
                ServiceReading::Unreadable(error) => return failed(&error),
                ServiceReading::Installed(service) => service,
            };
            match service.state {
                ServiceState::Running => match self.bound(wanted, &service) {
                    Some(found) if found.progress == Progress::Running => {
                        return Found {
                            progress: if asked {
                                Progress::Started
                            } else {
                                Progress::Running
                            },
                            ..found
                        }
                    }
                    Some(found) => return found,
                    // It ended between two readings.
                    None => on_its_way = true,
                },
                ServiceState::Starting => on_its_way = true,
                // Not asked yet: it can be once it stopped.
                ServiceState::Stopping if !asked => {}
                ServiceState::Stopping => on_its_way = true,
                ServiceState::Stopped if asked && on_its_way => {
                    return failed("it was started and stopped again");
                }
                ServiceState::Stopped if asked => {}
                ServiceState::Stopped => {
                    if let Some(left) = self.not_started(wanted, &service, ended) {
                        return as_found(left);
                    }
                    match self.manager.start(&wanted.name) {
                        Asked::Taken | Asked::Already => asked = true,
                        Asked::NotNow => {}
                        Asked::Denied => return failed(NOT_PERMITTED),
                        Asked::Failed(error) => return failed(&error),
                    }
                }
            }
            self.host.sleep(POLL);
        }
    }

    /// What becomes of a stopped service that is not started; `None` when it
    /// is. A program that cannot be read says nothing of whose it is (the
    /// application may be updated right now): a failure, to try again.
    fn not_started(&self, wanted: &Wanted, service: &Service, ended: bool) -> Option<Progress> {
        let refused = |reason: &str| Some(Progress::Refused(reason.to_string()));
        match service.starts {
            Starts::Never => return refused("it is turned off"),
            Starts::OnDemand if !ended => {
                return refused("it is not set to start with the machine");
            }
            Starts::OnDemand | Starts::WithTheMachine => {}
        }
        if !service.alone {
            return refused("it shares its process with other services");
        }
        let Some(program) = service.program.as_deref() else {
            return Some(Progress::Failed(PROGRAM_UNREADABLE.to_string()));
        };
        not_its_program(wanted, program)
            .map(str::to_string)
            .or_else(|| self.guard.refusal_of_program(program))
            .map(Progress::Refused)
    }
}

/// The program of the command line a service is set to run, on a drive of
/// this machine: what is between the quotes, or what stands before the first
/// space. A path with a space and no quotes may be read in more than one
/// way, and gives none.
pub(super) fn program_of(command: &str) -> Option<&str> {
    let command = command.trim();
    let program = match command.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"')?.0,
        None => {
            let first = command.split_whitespace().next()?;
            let whole = first.to_ascii_lowercase().ends_with(".exe");
            whole.then_some(first)?
        }
    };
    let mut start = program.chars();
    let on_a_drive = start
        .next()
        .is_some_and(|drive| drive.is_ascii_alphabetic())
        && start.next() == Some(':')
        && matches!(start.next(), Some('\\' | '/'));
    on_a_drive.then_some(program)
}
