//! The helper's rule on the peers of its channel.
//!
//! The helper runs privileged and acts on orders. Its one legitimate peer is
//! the installed application (whose core sends the orders); any other local
//! process that obtained the client certificate could otherwise drive it.
//! The rule reads each connection when it is accepted, before the TLS
//! handshake: every process the read names (the kernel's record of the
//! client end and its holders, `flodbadd::local_peer`) must be the
//! application:
//!
//! - macOS: its running code passes `anchor apple generic and identifier
//!   "<the application's bundle id>"` with the leaf certificate of a
//!   Developer ID or Mac App Store signature (a development signature does
//!   not pass), its code directory carries the publisher's team identifier,
//!   and its bundle lies under an install root. The process's start is read
//!   again after the signature check, so a pid taken by another process
//!   during the check is never accepted.
//! - Windows: its image is signed by the publisher (Authenticode), and the
//!   process belongs to one of the application's package families (its
//!   package identity, read from the process); when the identity cannot be
//!   read, its image lies in the application's package directory under the
//!   system's own `WindowsApps` root.
//! - The version (the sealed `Info.plist` on macOS, the version resource on
//!   Windows) gates nothing while the published minimum
//!   (`vuln_detector_params::caller_check_helper_minimum_peer_version`) is
//!   `0.0.0`. A published minimum above it refuses an older application, or
//!   one whose version could not be read: the application and its helper
//!   update separately, so the minimum is raised only once the applications
//!   in use have updated.
//!
//! The identity is compiled in. A connection the read cannot settle (no
//! holder, no kernel record, a process gone or started after the accept),
//! a peer whose identity could not be measured, and a connection whose check
//! did not end within its deadline or found no room in the check queue
//! (`unchecked`) are refused: never accepted by default.
//!
//! The rule is defence in depth on the image: it proves which signed program
//! a peer's process was started from, not the code running in it. Code
//! injected into the application's own process passes it.
//!
//! The mode is the helper's own (`vuln_detector_params::caller_check_helper_mode`):
//! `enforce` drops a refused connection before TLS. `record` logs the refusal
//! `enforce` would have made and looks at the peer's account instead
//! ([`by_account`]): the helper acts as root, so it takes the orders
//! of an account that may act as root ([`crate::caller_account`]) and drops
//! any other's, and one whose account could not be read. The installed
//! application is served whatever the account it runs in. No mode, parameter
//! or policy turns that off. A helper built with the
//! `caller-check-test-peers` feature (development and test machines only,
//! never a shipping build) accepts every peer whatever the mode.

use crate::caller_account::Standing;
use crate::pre_handshake::{
    AcceptErrorLog, ConnectionLimits, KnownPeers, PreHandshakeCount, PreHandshakePlace,
};
use crate::rpc_peer::LineBudget;
use crate::vuln_detector_params::CallerCheckMode;
use flodbadd::local_peer::{AcceptedPeer, KernelNamed, KernelRecord, Unresolved};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

/// The application's bundle identifier (macOS).
pub const APPLICATION_BUNDLE_ID: &str = "com.edamametechnologies.edamame";
/// The publisher's team identifier in the application's code directory
/// (macOS): the same for the Developer ID and the App Store signatures.
pub const APPLICATION_TEAM_ID: &str = "WSL782B48J";
/// The leaf certificate markers of a distribution signature (macOS): a
/// Developer ID application and the Mac App Store. A development signature
/// carries neither.
pub const MACOS_DISTRIBUTION_LEAF_MARKERS: &[&str] =
    &["1.2.840.113635.100.6.1.13", "1.2.840.113635.100.6.1.9"];
/// Where the installed application lies (macOS): its bundle, where the PKG
/// and the App Store both install it, not all of `/Applications`.
pub const MACOS_INSTALL_ROOTS: &[&str] = &["/Applications/EDAMAME Security.app"];
/// The Authenticode signer of the application's executable (Windows).
pub const WINDOWS_PUBLISHER: &str = "EDAMAME TECHNOLOGIES SAS";
/// The application's package name (Windows).
pub const WINDOWS_PACKAGE_NAME: &str = "EDAMAMETechnologies.EDAMAMESecurity";
/// The publisher identifiers of the application's packages (Windows), as
/// the system derives them from the package's publisher: the Store package
/// and the package distributed outside the Store.
pub const WINDOWS_PACKAGE_PUBLISHER_IDS: &[&str] = &["ydj36hqfg5erw", "rx2dyyqk4mc6r"];

/// Whether this build can tell which process calls it: the `caller-lookup`
/// feature. Without it no caller is measured, so the helper refuses to build.
pub const CALLER_LOOKUP: bool = cfg!(feature = "caller-lookup");

/// Whether this helper accepts the peers its rule refuses (and logs what it
/// would have refused): the `caller-check-test-peers` feature, for the
/// helpers of development and test machines. Never in a shipping build.
pub const TEST_PEERS: bool = cfg!(feature = "caller-check-test-peers");

/// A string present only in a build with the test feature, which two release
/// checks look for in the artefact (`tools/check_shipping_helper.sh`,
/// `tools/check_signed_helper.ps1`).
#[cfg(any(test, feature = "caller-check-test-peers"))]
pub const TEST_PEERS_BUILD_MARKER: &str = "edamame-helper-caller-check-test-peers-build";

/// At most this many checks run at once.
pub const CHECK_CONCURRENCY: usize = 4;
/// At most this many accepted connections wait for or run a check; past it
/// a connection is `unchecked` at once.
pub const CHECK_QUEUE_MAX: usize = 64;
/// A check that has not ended this long after the accept is `unchecked`.
pub const CHECK_DEADLINE: Duration = Duration::from_secs(2);
/// The account of a peer the rule does not let through is read by this many
/// at once, each within this time of its turn and the read.
const ACCOUNT_READS: usize = 4;
const ACCOUNT_DEADLINE: Duration = Duration::from_secs(5);
/// The warn lines of one peer image per minute; past them the lines are
/// counted and the count said with the next line written.
pub const LOG_LINES_PER_IMAGE_PER_MINUTE: u32 = 20;
/// The warn lines of every peer image together per minute. Past them the
/// lines are counted, the line that reaches the cap says so, and the next
/// line written gives the count.
pub const LOG_LINES_PER_MINUTE: u32 = 60;

/// What the rule did since the helper started.
#[derive(Debug, Default)]
struct RuleCounters {
    checked: AtomicU64,
    accepted: AtomicU64,
    would_refuse: AtomicU64,
    refused: AtomicU64,
    unchecked: AtomicU64,
}

static COUNTERS: once_cell::sync::Lazy<RuleCounters> =
    once_cell::sync::Lazy::new(RuleCounters::default);

/// The rule's counters: connections checked, accepted, accepted although
/// `enforce` would have refused them, refused, and unchecked (among the
/// would-refuse or refused ones).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCounts {
    pub checked: u64,
    pub accepted: u64,
    pub would_refuse: u64,
    pub refused: u64,
    pub unchecked: u64,
}

pub fn rule_counts() -> RuleCounts {
    let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    RuleCounts {
        checked: load(&COUNTERS.checked),
        accepted: load(&COUNTERS.accepted),
        would_refuse: load(&COUNTERS.would_refuse),
        refused: load(&COUNTERS.refused),
        unchecked: load(&COUNTERS.unchecked),
    }
}

/// Count one action.
fn note_action(action: &PeerAction) {
    COUNTERS.checked.fetch_add(1, Ordering::Relaxed);
    let refusal = match action {
        PeerAction::Accept => {
            COUNTERS.accepted.fetch_add(1, Ordering::Relaxed);
            return;
        }
        PeerAction::AcceptRecorded { would_refuse } => {
            COUNTERS.accepted.fetch_add(1, Ordering::Relaxed);
            COUNTERS.would_refuse.fetch_add(1, Ordering::Relaxed);
            would_refuse
        }
        PeerAction::Refuse { refusal } => {
            COUNTERS.refused.fetch_add(1, Ordering::Relaxed);
            refusal
        }
    };
    if matches!(refusal, PeerRefusal::Unchecked { .. }) {
        COUNTERS.unchecked.fetch_add(1, Ordering::Relaxed);
    }
}

/// The `helper_flags` entries of the rule: the test feature, and the
/// connections accepted although `enforce` would have refused them, refused,
/// and unchecked since the helper started.
pub fn helper_flag() -> String {
    let counts = rule_counts();
    format!(
        "caller_check_test_peers={TEST_PEERS},caller_check_would_refuse={},caller_check_refused={},caller_check_unchecked={}",
        counts.would_refuse, counts.refused, counts.unchecked
    )
}

/// Say at the helper's start how its rule runs (its mode, the test
/// feature, the minimum version).
pub fn log_rule_at_start() {
    info!(
        "Helper peer rule: mode {}, caller_check_test_peers={}, minimum application version {}",
        crate::vuln_detector_params::caller_check_helper_mode().as_str(),
        TEST_PEERS,
        minimum_peer_version()
    );
    #[cfg(feature = "caller-check-test-peers")]
    warn!(
        "Helper peer rule: test build ({}): refused peers are accepted and logged",
        TEST_PEERS_BUILD_MARKER
    );
}

/// A version as `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PeerVersion(pub u32, pub u32, pub u32);

impl std::fmt::Display for PeerVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

impl PeerVersion {
    /// The version that gates nothing.
    pub const NONE: PeerVersion = PeerVersion(0, 0, 0);

    /// `major.minor.patch` at the start of `text` (`2.3.4`, `2.3.4.0`,
    /// `2.3.4+56`); `None` when it does not start so.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text
            .trim()
            .split(|c: char| !c.is_ascii_digit())
            .map(|part| part.parse::<u32>().ok());
        Some(PeerVersion(parts.next()??, parts.next()??, parts.next()??))
    }

    /// Exactly `major.minor.patch`, as the published minimum is written.
    pub fn parse_exact(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.trim().split('.').collect();
        if parts.len() != 3
            || parts
                .iter()
                .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        Some(PeerVersion(
            parts[0].parse().ok()?,
            parts[1].parse().ok()?,
            parts[2].parse().ok()?,
        ))
    }
}

/// The oldest application version the rule accepts: the published minimum.
/// One that does not read as a version gates nothing (said once): the
/// gate's purpose is to keep the helper usable by applications that have
/// not updated, and the publication's validator rejects such a value.
pub fn minimum_peer_version() -> PeerVersion {
    let text = crate::vuln_detector_params::caller_check_helper_minimum_peer_version();
    PeerVersion::parse_exact(&text).unwrap_or_else(|| {
        static SAID: AtomicBool = AtomicBool::new(false);
        if !SAID.swap(true, Ordering::AcqRel) {
            warn!(
                "Helper peer rule: the minimum application version '{}' does not read as a version; no version is required",
                text
            );
        }
        PeerVersion::NONE
    })
}

/// What was measured of one process the read named. `None`: not measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerFacts {
    pub pid: u32,
    pub start_ms: Option<u64>,
    pub image: Option<String>,
    /// The code is the application's (macOS: the requirement, a
    /// distribution leaf and the team identifier; Windows: the publisher's
    /// valid signature).
    pub signed_as_application: Option<bool>,
    /// The image lies under an install root (macOS), or the process belongs
    /// to the application's package (Windows).
    pub under_install_root: Option<bool>,
    pub version: Option<PeerVersion>,
    /// The pid still holds the process of `start_ms` after the measure.
    pub same_process_after: Option<bool>,
}

/// Why a peer is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum PeerRefusal {
    /// The read could not settle who is on the other end.
    Unresolved { why: String },
    /// The read named no process.
    NoProcess,
    /// A process's signature could not be measured.
    SignatureUnmeasured { pid: u32 },
    /// A process is not the application.
    NotTheApplication { pid: u32 },
    /// Where a process's image lies could not be read.
    InstallRootUnmeasured { pid: u32 },
    /// A process's image lies outside the install roots (outside the
    /// application's package).
    OutsideInstallRoot { pid: u32 },
    /// A process's version could not be read, under a minimum.
    VersionUnmeasured { pid: u32 },
    /// A process is an application older than the minimum.
    VersionBelowMinimum { pid: u32, version: PeerVersion },
    /// The pid held another process after the measure (or none).
    ProcessReplaced { pid: u32 },
    /// The check did not end in time, or found no room in its queue.
    Unchecked { why: String },
    /// The peer is not known as the application, and its account may not act
    /// as root.
    OtherAccount { who: String },
    /// The peer is not known as the application, and its account could not
    /// be read.
    AccountUnread { why: String },
}

/// The rule: the read settled the caller, and every process named is the
/// application (its signature, where it lies, the same process after the
/// measure); under a published minimum, at that version or later. The first
/// failure, in the order of `facts`, is the refusal.
pub fn judge(
    unresolved: Option<Unresolved>,
    facts: &[PeerFacts],
    minimum: PeerVersion,
) -> Result<(), PeerRefusal> {
    if let Some(why) = unresolved {
        return Err(PeerRefusal::Unresolved {
            why: why.as_str().to_string(),
        });
    }
    if facts.is_empty() {
        return Err(PeerRefusal::NoProcess);
    }
    for fact in facts {
        let pid = fact.pid;
        match fact.signed_as_application {
            None => return Err(PeerRefusal::SignatureUnmeasured { pid }),
            Some(false) => return Err(PeerRefusal::NotTheApplication { pid }),
            Some(true) => {}
        }
        match fact.under_install_root {
            None => return Err(PeerRefusal::InstallRootUnmeasured { pid }),
            Some(false) => return Err(PeerRefusal::OutsideInstallRoot { pid }),
            Some(true) => {}
        }
        if minimum > PeerVersion::NONE {
            match fact.version {
                None => return Err(PeerRefusal::VersionUnmeasured { pid }),
                Some(version) if version < minimum => {
                    return Err(PeerRefusal::VersionBelowMinimum { pid, version })
                }
                Some(_) => {}
            }
        }
        if fact.same_process_after != Some(true) {
            return Err(PeerRefusal::ProcessReplaced { pid });
        }
    }
    Ok(())
}

/// What the helper does with a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PeerAction {
    Accept,
    /// Accepted although the rule refuses it (`record` and an account that
    /// may act as root, or a test build): logged with the refusal `enforce`
    /// would have made.
    AcceptRecorded {
        would_refuse: PeerRefusal,
    },
    /// Dropped before TLS.
    Refuse {
        refusal: PeerRefusal,
    },
}

/// The action for a judgement, by the mode and the test feature.
pub fn act(
    judgement: Result<(), PeerRefusal>,
    mode: CallerCheckMode,
    test_peers: bool,
) -> PeerAction {
    match judgement {
        Ok(()) => PeerAction::Accept,
        Err(refusal) if mode == CallerCheckMode::Enforce && !test_peers => {
            PeerAction::Refuse { refusal }
        }
        Err(refusal) => PeerAction::AcceptRecorded {
            would_refuse: refusal,
        },
    }
}

/// `action` for a peer of an account with this standing. One the rule only
/// records is let through when its account may act as root, or when
/// `is_the_application` says so after all: a check that missed its deadline
/// says nothing of the peer, and the application may run in an account that
/// administers nothing.
pub fn by_account(
    action: PeerAction,
    account: Standing,
    is_the_application: impl FnOnce() -> bool,
) -> PeerAction {
    if !matches!(action, PeerAction::AcceptRecorded { .. }) {
        return action;
    }
    let refusal = match account {
        Standing::Operator => return action,
        Standing::Other { who } => PeerRefusal::OtherAccount { who },
        Standing::Unread { why } => PeerRefusal::AccountUnread {
            why: why.to_string(),
        },
    };
    if is_the_application() {
        action
    } else {
        PeerAction::Refuse { refusal }
    }
}

/// [`by_account`] for the connection accepted on `server_local` from `peer`,
/// its account read now, off the async workers and within its deadline: one
/// that could not be read in time is refused.
async fn account_checked(
    action: PeerAction,
    server_local: Option<SocketAddr>,
    peer: SocketAddr,
    accepted_at_ms: u64,
) -> PeerAction {
    static READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(ACCOUNT_READS);
    if TEST_PEERS || !matches!(action, PeerAction::AcceptRecorded { .. }) {
        return action;
    }
    let unread = |why: &'static str| Standing::Unread { why };
    let Some(server_local) = server_local else {
        return by_account(action, unread("the connection has no address"), || false);
    };
    let recorded = action.clone();
    let checked = tokio::time::timeout(ACCOUNT_DEADLINE, async move {
        let permit = READS.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || {
            // Held while the read runs, one past its deadline included.
            let _permit = permit;
            by_account(
                recorded,
                crate::caller_account::standing(server_local, peer, accepted_at_ms),
                || is_the_applications(server_local, peer),
            )
        })
        .await
        .ok()
    })
    .await;
    match checked {
        Ok(Some(checked)) => checked,
        Ok(None) => by_account(action, unread("the read failed"), || false),
        Err(_) => by_account(action, unread("the read did not end in time"), || false),
    }
}

/// Whether the connection accepted on `server_local` from `peer` is the
/// installed application's ([`known_application_peers`]).
fn is_the_applications(server_local: SocketAddr, peer: SocketAddr) -> bool {
    let known = std::cell::Cell::new(false);
    known_application_peers(&[(server_local, peer)], &|_| known.set(true));
    known.get()
}

/// The action for a connection that could not be checked, in the helper's
/// mode.
pub fn unchecked_action(why: &str) -> PeerAction {
    act(
        Err(PeerRefusal::Unchecked {
            why: why.to_string(),
        }),
        crate::vuln_detector_params::caller_check_helper_mode(),
        TEST_PEERS,
    )
}

/// Read and judge the connection accepted on `server_local` from `peer`,
/// in the helper's mode. Blocking (a socket sweep, signature checks).
pub fn check_accepted_peer(
    server_local: SocketAddr,
    peer: SocketAddr,
) -> (PeerAction, AcceptedPeer, Vec<PeerFacts>) {
    let accepted = AcceptedPeer::read_at_accept(server_local, peer);
    let facts: Vec<PeerFacts> = accepted
        .processes()
        .into_iter()
        .map(|(pid, start_ms, image)| measure_peer(pid, start_ms, image))
        .collect();
    let judgement = judge(accepted.unresolved(), &facts, minimum_peer_version());
    let action = act(
        judgement,
        crate::vuln_detector_params::caller_check_helper_mode(),
        TEST_PEERS,
    );
    (action, accepted, facts)
}

static LOG_BUDGET: once_cell::sync::Lazy<LineBudget> = once_cell::sync::Lazy::new(|| {
    LineBudget::with_cap(LOG_LINES_PER_IMAGE_PER_MINUTE, 256, LOG_LINES_PER_MINUTE)
});

/// Count and log a connection's action: a refusal, or what `enforce` would
/// have refused, at warn with the processes named (pids, images), within
/// the lines of its first image per minute and the lines of all images per
/// minute; an accepted peer at debug.
pub async fn log_action(action: &PeerAction, facts: &[PeerFacts]) {
    note_action(action);
    let named: Vec<String> = facts
        .iter()
        .map(|fact| {
            format!(
                "{} {}",
                fact.pid,
                fact.image.as_deref().unwrap_or("<unread>")
            )
        })
        .collect();
    if let PeerAction::Accept = action {
        tracing::debug!("Helper peer rule: accepted {:?}", named);
        return;
    }
    let image = facts
        .first()
        .and_then(|fact| fact.image.as_deref())
        .unwrap_or("<none>");
    let Some(taken) = LOG_BUDGET
        .take(image, flodbadd::process_events::now_ms())
        .await
    else {
        return;
    };
    let dropped = taken.note("lines of this image", LOG_BUDGET.cap());
    match action {
        PeerAction::Accept => {}
        PeerAction::AcceptRecorded { would_refuse } => {
            if let PeerRefusal::Unchecked { why } = would_refuse {
                warn!(
                    "Helper peer rule: would refuse (unchecked: {}) {:?}; accepted (mode record or test build){}",
                    why, named, dropped
                )
            } else {
                warn!(
                    "Helper peer rule: would refuse {:?} ({:?}); accepted (mode record or test build){}",
                    named, would_refuse, dropped
                )
            }
        }
        PeerAction::Refuse { refusal } => {
            warn!(
                "Helper peer rule: refused {:?} ({:?}){}",
                named, refusal, dropped
            )
        }
    }
}

/// Measure one process the read named.
pub fn measure_peer(pid: u32, start_ms: Option<u64>, image: Option<String>) -> PeerFacts {
    let measured = platform::measure(pid, image.as_deref());
    let same_process_after = start_ms.map(|start| {
        flodbadd::process_events::process_start_ms(pid)
            .is_some_and(|now| !flodbadd::process_events::starts_differ(Some(start), Some(now)))
    });
    PeerFacts {
        pid,
        start_ms,
        image: measured.image.or(image),
        signed_as_application: measured.signed_as_application,
        under_install_root: measured.under_install_root,
        version: measured.version,
        same_process_after,
    }
}

/// What a platform measured of a process.
#[derive(Debug, Default)]
struct Measured {
    image: Option<String>,
    signed_as_application: Option<bool>,
    under_install_root: Option<bool>,
    version: Option<PeerVersion>,
}

/// Whether a macOS path is an install root or lies below one: the bundle
/// (the running code's path) or a file in it (the process's image).
pub fn macos_under_install_root(path: &str) -> bool {
    !path.contains("/../")
        && MACOS_INSTALL_ROOTS.iter().any(|root| {
            path.strip_prefix(root)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
}

/// The code requirement a macOS peer's running code must pass.
pub fn macos_requirement() -> String {
    let leaves: Vec<String> = MACOS_DISTRIBUTION_LEAF_MARKERS
        .iter()
        .map(|marker| format!("certificate leaf[field.{marker}] exists"))
        .collect();
    format!(
        "anchor apple generic and identifier \"{APPLICATION_BUNDLE_ID}\" and ({})",
        leaves.join(" or ")
    )
}

/// The publisher identifier the system derives from a package's publisher
/// (Windows): the first 64 bits of the SHA-256 of the publisher in UTF-16LE,
/// with a zero bit appended, in Crockford's base 32.
pub fn windows_publisher_id(publisher: &str) -> String {
    use sha2::{Digest, Sha256};
    const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let utf16: Vec<u8> = publisher
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let digest = Sha256::digest(&utf16);
    let first: [u8; 8] = <[u8; 8]>::try_from(&digest[..8]).expect("eight bytes");
    let mut bits = u128::from(u64::from_be_bytes(first));
    bits <<= 1;
    (0..13)
        .rev()
        .map(|index| ALPHABET[((bits >> (index * 5)) & 0x1f) as usize] as char)
        .collect()
}

/// Whether a package family is one of the application's (Windows).
pub fn windows_family_is_application(family: &str) -> bool {
    let Some((name, publisher_id)) = family.rsplit_once('_') else {
        return false;
    };
    name.eq_ignore_ascii_case(WINDOWS_PACKAGE_NAME)
        && WINDOWS_PACKAGE_PUBLISHER_IDS
            .iter()
            .any(|id| publisher_id.eq_ignore_ascii_case(id))
}

/// Whether a Windows image lies in one of the application's package
/// directories directly under `windows_apps_root` (the system's own
/// `WindowsApps`): `<root>\<name>_<version>_<arch>_<resource>_<publisher id>\...`.
pub fn windows_in_package_dir(path: &str, windows_apps_root: &str) -> bool {
    let normalize = |text: &str| {
        let text = text.replace('/', "\\");
        let text = text
            .strip_prefix("\\\\?\\")
            .map(str::to_string)
            .unwrap_or(text);
        text.trim_end_matches('\\').to_ascii_lowercase()
    };
    let path = normalize(path);
    let root = normalize(windows_apps_root);
    if root.is_empty() {
        return false;
    }
    let Some(rest) = path.strip_prefix(&format!("{root}\\")) else {
        return false;
    };
    let mut components = rest.split('\\');
    let Some(directory) = components.next() else {
        return false;
    };
    let below: Vec<&str> = components.collect();
    if below.is_empty()
        || below
            .iter()
            .any(|component| component.is_empty() || *component == "." || *component == "..")
    {
        return false;
    }
    let prefix = format!("{}_", WINDOWS_PACKAGE_NAME.to_ascii_lowercase());
    directory.starts_with(&prefix)
        && WINDOWS_PACKAGE_PUBLISHER_IDS
            .iter()
            .any(|id| directory.ends_with(&format!("__{id}")))
}

#[cfg(target_os = "macos")]
pub(crate) use platform::check_bundle as macos_check_bundle;

#[cfg(target_os = "macos")]
mod platform {
    use super::{Measured, PeerVersion, APPLICATION_TEAM_ID};
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::string::{CFString, CFStringRef};
    use core_foundation::url::CFURL;
    use security_framework::os::macos::code_signing::{
        Flags, GuestAttributes, SecCode, SecRequirement, SecStaticCode,
    };
    use std::str::FromStr;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecCodeCopySigningInformation(
            code: *const std::ffi::c_void,
            flags: u32,
            information: *mut CFDictionaryRef,
        ) -> i32;
        static kSecCodeInfoTeamIdentifier: CFStringRef;
        static kSecCodeInfoPList: CFStringRef;
    }

    /// `kSecCSSigningInformation`.
    const SIGNING_INFORMATION: u32 = 1 << 1;

    /// The signing information of a code object that outlives the call.
    fn signing_information(
        code: *const std::ffi::c_void,
    ) -> Option<CFDictionary<CFString, CFType>> {
        let mut information: CFDictionaryRef = std::ptr::null();
        // SAFETY: `code` is a live code object; the dictionary the call
        // returns is owned by this function (create rule).
        let status =
            unsafe { SecCodeCopySigningInformation(code, SIGNING_INFORMATION, &mut information) };
        (status == 0 && !information.is_null())
            .then(|| unsafe { CFDictionary::wrap_under_create_rule(information) })
    }

    fn team_identifier(information: &CFDictionary<CFString, CFType>) -> Option<String> {
        information
            .find(unsafe { CFString::wrap_under_get_rule(kSecCodeInfoTeamIdentifier) })
            .and_then(|value| value.downcast::<CFString>())
            .map(|team| team.to_string())
    }

    /// Whether the bundle at `bundle` is the application: its files as they
    /// were signed, for every architecture and with the code it contains,
    /// under the requirement a peer's running code must pass
    /// ([`super::macos_requirement`]), and the publisher's team identifier.
    /// Reads the whole bundle; asks no server.
    pub(crate) fn check_bundle(bundle: &std::path::Path) -> Result<(), String> {
        let url = CFURL::from_path(bundle, true).ok_or("its path does not read")?;
        let code = SecStaticCode::from_path(&url, Flags::NONE)
            .map_err(|e| format!("its signature does not read: {e}"))?;
        let requirement = SecRequirement::from_str(&super::macos_requirement())
            .map_err(|e| format!("the requirement does not read: {e}"))?;
        code.check_validity(
            Flags::CHECK_ALL_ARCHITECTURES | Flags::CHECK_NESTED_CODE | Flags::NO_NETWORK_ACCESS,
            &requirement,
        )
        .map_err(|e| format!("it is not our application as it was signed: {e}"))?;
        let team = signing_information(code.as_concrete_TypeRef() as *const std::ffi::c_void)
            .and_then(|information| team_identifier(&information));
        if team.as_deref() == Some(APPLICATION_TEAM_ID) {
            Ok(())
        } else {
            Err("it is signed by another publisher".to_string())
        }
    }

    /// The running code of `pid`: the requirement, the team identifier in
    /// its signing information, its bundle path and the version its sealed
    /// `Info.plist` carries.
    pub(super) fn measure(pid: u32, _image: Option<&str>) -> Measured {
        let mut attributes = GuestAttributes::new();
        attributes.set_pid(pid as i32);
        let Ok(code) = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE) else {
            return Measured::default();
        };
        let requirement = SecRequirement::from_str(&super::macos_requirement());
        let requirement_met = requirement
            .ok()
            .map(|requirement| code.check_validity(Flags::NONE, &requirement).is_ok());
        let information =
            signing_information(code.as_concrete_TypeRef() as *const std::ffi::c_void);
        let (team, version) = if let Some(information) = information {
            let team = team_identifier(&information);
            let version = information
                .find(unsafe { CFString::wrap_under_get_rule(kSecCodeInfoPList) })
                .and_then(|value| value.downcast::<CFDictionary>())
                .and_then(|plist| {
                    let plist: CFDictionary<CFString, CFType> =
                        unsafe { CFDictionary::wrap_under_get_rule(plist.as_concrete_TypeRef()) };
                    plist
                        .find(CFString::from_static_string("CFBundleShortVersionString"))
                        .and_then(|value| value.downcast::<CFString>())
                        .and_then(|text| PeerVersion::parse(&text.to_string()))
                });
            (Some(team), version)
        } else {
            (None, None)
        };
        let signed_as_application = match (requirement_met, team) {
            (Some(true), Some(Some(team))) => Some(team == APPLICATION_TEAM_ID),
            (Some(true), Some(None)) => Some(false),
            (Some(false), _) => Some(false),
            _ => None,
        };
        let image = code
            .path(Flags::NONE)
            .ok()
            .and_then(|url| url.to_path())
            .map(|path| path.to_string_lossy().to_string());
        Measured {
            under_install_root: image.as_deref().map(super::macos_under_install_root),
            image,
            signed_as_application,
            version,
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::{Measured, PeerVersion, WINDOWS_PUBLISHER};

    /// The image's Authenticode signer and version resource; the process's
    /// package family, else where its image lies.
    pub(super) fn measure(pid: u32, image: Option<&str>) -> Measured {
        let Some(image) = image.filter(|image| !image.is_empty()) else {
            return Measured::default();
        };
        let attestation = crate::publisher_attestation::attest_binary(image);
        let signed_as_application = match (&attestation.publisher, attestation.platform_signed) {
            (Some(publisher), _) => Some(publisher.trim() == WINDOWS_PUBLISHER),
            (None, Some(_)) => Some(false),
            (None, None) => None,
        };
        let under_install_root = match package_family(pid) {
            PackageFamily::Named(family) => Some(super::windows_family_is_application(&family)),
            PackageFamily::NoPackage => Some(false),
            PackageFamily::Unread => {
                windows_apps_root().map(|root| super::windows_in_package_dir(image, &root))
            }
        };
        Measured {
            image: Some(image.to_string()),
            signed_as_application,
            under_install_root,
            version: file_version(image),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum PackageFamily {
        Named(String),
        /// The process has no package identity.
        NoPackage,
        /// The identity could not be read.
        Unread,
    }

    /// The package family of the process `pid`, read on a limited-query
    /// handle.
    pub(super) fn package_family(pid: u32) -> PackageFamily {
        use windows::Win32::Foundation::{
            CloseHandle, APPMODEL_ERROR_NO_PACKAGE, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS,
            HANDLE, WIN32_ERROR,
        };
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        windows::core::link!("kernel32.dll" "system" fn GetPackageFamilyName(hprocess: HANDLE, packagefamilynamelength: *mut u32, packagefamilyname: windows::core::PWSTR) -> WIN32_ERROR);
        // SAFETY: the handle is closed before return; the buffer is sized
        // by the first call and outlives the second.
        unsafe {
            let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return PackageFamily::Unread;
            };
            let mut length: u32 = 0;
            let first = GetPackageFamilyName(process, &mut length, windows::core::PWSTR::null());
            let family = if first == APPMODEL_ERROR_NO_PACKAGE {
                PackageFamily::NoPackage
            } else if first == ERROR_INSUFFICIENT_BUFFER && length > 0 && length < 1024 {
                let mut buffer = vec![0u16; length as usize];
                let second = GetPackageFamilyName(
                    process,
                    &mut length,
                    windows::core::PWSTR(buffer.as_mut_ptr()),
                );
                if second == ERROR_SUCCESS {
                    let end = buffer
                        .iter()
                        .position(|unit| *unit == 0)
                        .unwrap_or(buffer.len());
                    PackageFamily::Named(String::from_utf16_lossy(&buffer[..end]))
                } else {
                    PackageFamily::Unread
                }
            } else {
                PackageFamily::Unread
            };
            let _ = CloseHandle(process);
            family
        }
    }

    /// The system's own `WindowsApps` root: under the Program Files known
    /// folder, resolved at run time.
    pub(super) fn windows_apps_root() -> Option<String> {
        use windows::Win32::System::Com::CoTaskMemFree;
        use windows::Win32::UI::Shell::{
            FOLDERID_ProgramFiles, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
        };
        // SAFETY: the returned string is read, then freed as the call asks.
        unsafe {
            let path = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None).ok()?;
            let text = path.to_string().ok();
            CoTaskMemFree(Some(path.0 as *const std::ffi::c_void));
            text.filter(|text| !text.is_empty())
                .map(|text| format!("{}\\WindowsApps", text.trim_end_matches('\\')))
        }
    }

    /// The fixed file version of the image's version resource.
    fn file_version(path: &str) -> Option<PeerVersion> {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
        };
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: the buffer is sized by the first call and outlives the
        // query; the fixed info pointer points into it and is read while it
        // lives.
        unsafe {
            let size = GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None);
            if size == 0 {
                return None;
            }
            let mut buffer = vec![0u8; size as usize];
            GetFileVersionInfoW(
                PCWSTR(wide.as_ptr()),
                None,
                size,
                buffer.as_mut_ptr().cast(),
            )
            .ok()?;
            let mut info: *mut std::ffi::c_void = std::ptr::null_mut();
            let mut length: u32 = 0;
            let root: Vec<u16> = "\\".encode_utf16().chain(std::iter::once(0)).collect();
            if !VerQueryValueW(
                buffer.as_ptr().cast(),
                PCWSTR(root.as_ptr()),
                &mut info,
                &mut length,
            )
            .as_bool()
                || info.is_null()
                || (length as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
            {
                return None;
            }
            let fixed = &*(info as *const VS_FIXEDFILEINFO);
            Some(PeerVersion(
                fixed.dwFileVersionMS >> 16,
                fixed.dwFileVersionMS & 0xffff,
                fixed.dwFileVersionLS >> 16,
            ))
        }
    }
}

/// No application path here: nothing is measured, so every peer is
/// refused in `enforce`.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    use super::Measured;

    pub(super) fn measure(_pid: u32, _image: Option<&str>) -> Measured {
        Measured::default()
    }
}

/// The verdicts of [`known_application_peers`], by (pid, start): whether
/// the process is the application, and the order the verdict was kept in.
static JUDGED: once_cell::sync::Lazy<undeadlock::CustomDashMap<(u32, u64), (bool, u64)>> =
    once_cell::sync::Lazy::new(|| undeadlock::CustomDashMap::new("helper_known_peers"));

/// The order of the next verdict kept in [`JUDGED`].
static JUDGED_ORDER: AtomicU64 = AtomicU64::new(0);

/// At most this many processes' verdicts are kept; past it the oldest
/// refusal is dropped (the oldest verdict when none is a refusal), so an
/// account that starts many processes cannot push the application's out.
const JUDGED_MAX: usize = 256;

/// Which of the connections accepted on (`server_local`, `peer`) come from
/// the installed application, for the places the helper keeps for it
/// ([`crate::pre_handshake`]): the kernel's record of the client end names
/// processes, and each is the application by the rule's own measure
/// ([`measure_peer`], [`judge`] at the published minimum). A priority, not
/// the rule: a connection admitted this way is checked by the rule like any
/// other. The socket table is read once for the batch; a process's verdict
/// is kept by (pid, start), and the connections whose verdicts are kept are
/// named before any process is measured, so a process that connects again
/// costs a read of the table, not a measure. A process that cannot be the
/// application is refused before its measure: on macOS an image outside
/// the install roots, on Windows a process outside the application's
/// package. Blocking.
pub fn known_application_peers(pairs: &[(SocketAddr, SocketAddr)], named: &dyn Fn(usize)) {
    let minimum = minimum_peer_version();
    let records = flodbadd::local_peer::kernel_client_records(pairs);
    let mut to_measure = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let KernelRecord::Named { processes } = record else {
            continue;
        };
        if processes.is_empty() {
            continue;
        }
        let kept: Vec<Option<bool>> = processes.iter().map(kept_verdict).collect();
        if kept.contains(&Some(false)) {
            continue;
        }
        if kept.iter().all(|verdict| *verdict == Some(true)) {
            named(index);
        } else {
            to_measure.push(index);
        }
    }
    for index in to_measure {
        let KernelRecord::Named { processes } = &records[index] else {
            continue;
        };
        if processes
            .iter()
            .all(|process| is_the_application(process, minimum))
        {
            named(index);
        }
    }
}

/// The verdict kept for a process the kernel named; a process without a
/// start time is never the application.
fn kept_verdict(named: &KernelNamed) -> Option<bool> {
    let Some(start_ms) = named.start_ms else {
        return Some(false);
    };
    JUDGED.get(&(named.pid, start_ms)).map(|kept| kept.0)
}

/// Whether a process the kernel named is the application (the kept verdict
/// first, then a refusal that needs no measure, then the measure); the
/// verdict is kept.
fn is_the_application(named: &KernelNamed, minimum: PeerVersion) -> bool {
    let Some(start_ms) = named.start_ms else {
        return false;
    };
    if let Some(verdict) = kept_verdict(named) {
        return verdict;
    }
    let verdict = !cannot_be_the_application(named)
        && judge(
            None,
            &[measure_peer(named.pid, Some(start_ms), named.image.clone())],
            minimum,
        )
        .is_ok();
    keep_verdict((named.pid, start_ms), verdict);
    verdict
}

/// A process the rule would refuse whatever its measure: on macOS an image
/// outside the application's bundle, on Windows a process with no package or
/// another package than the application's (`judge` refuses both as
/// outside the install root). An unread package is measured.
fn cannot_be_the_application(named: &KernelNamed) -> bool {
    #[cfg(target_os = "macos")]
    {
        named
            .image
            .as_deref()
            .is_some_and(|image| !macos_under_install_root(image))
    }
    #[cfg(target_os = "windows")]
    {
        match platform::package_family(named.pid) {
            platform::PackageFamily::NoPackage => true,
            platform::PackageFamily::Named(family) => !windows_family_is_application(&family),
            platform::PackageFamily::Unread => false,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = named;
        false
    }
}

/// Keep a verdict; past [`JUDGED_MAX`], drop the oldest refusal (the
/// oldest verdict when every one kept is the application's).
fn keep_verdict(key: (u32, u64), verdict: bool) {
    if JUDGED.len() >= JUDGED_MAX && !JUDGED.contains_key(&key) {
        let mut oldest: Option<((u32, u64), bool, u64)> = None;
        for entry in JUDGED.iter() {
            let (kept, order) = *entry.value();
            let older = match oldest {
                None => true,
                // A refusal goes before the application's verdict, then
                // the older first.
                Some((_, oldest_kept, oldest_order)) => (kept, order) < (oldest_kept, oldest_order),
            };
            if older {
                oldest = Some((*entry.key(), kept, order));
            }
        }
        if let Some((oldest, _, _)) = oldest {
            JUDGED.remove(&oldest);
        }
    }
    JUDGED.insert(key, (verdict, JUDGED_ORDER.fetch_add(1, Ordering::Relaxed)));
}

/// The peers the helper keeps places for: the installed application where
/// the kernel's record and the rule's measure exist (macOS and Windows,
/// with `caller-lookup`); none elsewhere, where no place is kept.
fn known_peers() -> Option<KnownPeers> {
    if CALLER_LOOKUP && cfg!(any(target_os = "macos", target_os = "windows")) {
        Some(Arc::new(known_application_peers))
    } else {
        None
    }
}

/// A connection the helper accepted, holding one of its listener's places
/// ([`crate::pre_handshake`]) until it is dropped; its pre-handshake part
/// comes back when tonic reads its connect info (once its TLS handshake has
/// completed). Reads and writes go to the TCP stream; the connect info is the TCP
/// stream's, so the server's handlers read the peer as before.
pub struct AcceptedConnection {
    stream: tokio::net::TcpStream,
    place: PreHandshakePlace,
}

impl AcceptedConnection {
    /// The TCP stream (a test reads its options).
    pub fn tcp(&self) -> &tokio::net::TcpStream {
        &self.stream
    }
}

impl tokio::io::AsyncRead for AcceptedConnection {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for AcceptedConnection {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl tonic::transport::server::Connected for AcceptedConnection {
    type ConnectInfo = tonic::transport::server::TcpConnectInfo;

    /// Read by the server once the TLS handshake completed: the connection
    /// gives its pre-handshake place back (it keeps its open place).
    fn connect_info(&self) -> Self::ConnectInfo {
        self.place.release();
        <tokio::net::TcpStream as tonic::transport::server::Connected>::connect_info(&self.stream)
    }
}

/// The connections a listener accepts that the rule lets through, in the
/// order their checks end. At most [`CHECK_CONCURRENCY`] checks run at once
/// and at most [`CHECK_QUEUE_MAX`] connections wait for or run one; a
/// connection past the queue, or whose check has not ended
/// [`CHECK_DEADLINE`] after the accept, is `unchecked` (refused in
/// `enforce`, judged by its account in `record`). Each connection waits on
/// its own task, so a slow check never holds the others. A refused
/// connection is dropped before the TLS handshake.
///
/// Every connection holds a place from its accept until it closes
/// (`crate::pre_handshake`, [`ConnectionLimits::LOCAL_SERVER`]): one beyond
/// the places is closed at accept, whatever the mode, but the places kept
/// for the installed application ([`known_application_peers`]).
pub fn filtered_incoming(
    listener: tokio::net::TcpListener,
) -> impl futures::Stream<Item = Result<AcceptedConnection, std::io::Error>> + Send + 'static {
    filtered_incoming_counting(
        listener,
        PreHandshakeCount::with_limits("Helper", ConnectionLimits::LOCAL_SERVER, known_peers()),
    )
}

/// [`filtered_incoming`], with the places of `places` (a test gives its
/// own, and reads them).
pub fn filtered_incoming_counting(
    listener: tokio::net::TcpListener,
    places: PreHandshakeCount,
) -> impl futures::Stream<Item = Result<AcceptedConnection, std::io::Error>> + Send + 'static {
    let (sender, receiver) =
        tokio::sync::mpsc::channel::<Result<AcceptedConnection, std::io::Error>>(64);
    let checks = PeerChecks {
        sender,
        permits: Arc::new(tokio::sync::Semaphore::new(CHECK_CONCURRENCY)),
        queued: Arc::new(AtomicUsize::new(0)),
    };
    tokio::spawn(async move {
        let mut admission = places.admission::<(tokio::net::TcpStream, SocketAddr)>();
        let mut accept_errors = AcceptErrorLog::default();
        loop {
            tokio::select! {
                admitted = admission.checked() => {
                    for ((stream, peer), place) in admitted {
                        checks.hand_on(stream, peer, place);
                    }
                }
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        if let Some(line) = accept_errors.accepted() {
                            info!("Helper: {}", line);
                        }
                        let local = stream.local_addr().ok();
                        // No place: the connection is closed here, before
                        // it costs more than this accept (counted and
                        // logged by the count), or it waits for a check of
                        // its peer.
                        if let Some(((stream, peer), place)) =
                            admission.offer((stream, peer), local, peer)
                        {
                            checks.hand_on(stream, peer, place);
                        }
                    }
                    Err(e) => {
                        // Out of descriptors fails at every try: logged
                        // when it is news.
                        if let Some(line) = accept_errors.failed(&e, std::time::Instant::now()) {
                            warn!("Helper: {}", line);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                },
            }
            if checks.sender.is_closed() {
                return;
            }
        }
    });
    futures::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    })
}

/// The rule's checks of the connections that have a place, and where the
/// connections it lets through go.
struct PeerChecks {
    sender: tokio::sync::mpsc::Sender<Result<AcceptedConnection, std::io::Error>>,
    permits: Arc<tokio::sync::Semaphore>,
    queued: Arc<AtomicUsize>,
}

impl PeerChecks {
    /// Check a connection that has its place, on a task of its own, and
    /// hand it on unless the rule refuses it.
    fn hand_on(&self, stream: tokio::net::TcpStream, peer: SocketAddr, place: PreHandshakePlace) {
        // As the server's own listener did (`serve(addr)`): no Nagle delay
        // on the helper's side of an order.
        if let Err(e) = stream.set_nodelay(true) {
            tracing::debug!("Helper: TCP_NODELAY not set on a connection: {}", e);
        }
        let accepted_at_ms = flodbadd::process_events::now_ms();
        let local = stream.local_addr().ok();
        let stream = AcceptedConnection { stream, place };
        let sender = self.sender.clone();
        if self.queued.fetch_add(1, Ordering::AcqRel) >= CHECK_QUEUE_MAX {
            self.queued.fetch_sub(1, Ordering::AcqRel);
            tokio::spawn(async move {
                let action = unchecked_action("check queue full");
                let action = account_checked(action, local, peer, accepted_at_ms).await;
                log_action(&action, &[]).await;
                if !matches!(action, PeerAction::Refuse { .. }) {
                    let _ = sender.send(Ok(stream)).await;
                }
            });
            return;
        }
        let permits = self.permits.clone();
        let queued = self.queued.clone();
        tokio::spawn(async move {
            let checked = match local {
                Some(local) => {
                    tokio::time::timeout(CHECK_DEADLINE, async move {
                        let permit = permits.acquire_owned().await.ok()?;
                        tokio::task::spawn_blocking(move || {
                            // The permit is held while the check runs, a
                            // check past its deadline included.
                            let _permit = permit;
                            let (action, _, facts) = check_accepted_peer(local, peer);
                            (action, facts)
                        })
                        .await
                        .ok()
                    })
                    .await
                }
                None => Ok(None),
            };
            queued.fetch_sub(1, Ordering::AcqRel);
            let (action, facts) = match checked {
                Ok(Some(checked)) => checked,
                // The check itself failed (a panic), or the accepted socket
                // could not be read.
                Ok(None) => (unchecked_action("the check failed"), Vec::new()),
                Err(_) => (
                    unchecked_action("the check missed its deadline"),
                    Vec::new(),
                ),
            };
            let action = account_checked(action, local, peer, accepted_at_ms).await;
            log_action(&action, &facts).await;
            if !matches!(action, PeerAction::Refuse { .. }) {
                let _ = sender.send(Ok(stream)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CallerCheckMode::{Enforce, Record};

    /// A script that looks for another string passes every test build.
    #[test]
    fn the_release_checks_look_for_the_test_builds_marker() {
        for (script, text) in [
            (
                "check_shipping_helper.sh",
                include_str!("../tools/check_shipping_helper.sh"),
            ),
            (
                "check_signed_helper.ps1",
                include_str!("../tools/check_signed_helper.ps1"),
            ),
        ] {
            assert!(text.contains(TEST_PEERS_BUILD_MARKER), "{script}");
        }
    }

    fn application(pid: u32) -> PeerFacts {
        PeerFacts {
            pid,
            start_ms: Some(1_000),
            image: Some("/Applications/EDAMAME Security.app".to_string()),
            signed_as_application: Some(true),
            under_install_root: Some(true),
            version: Some(PeerVersion(2, 3, 4)),
            same_process_after: Some(true),
        }
    }

    /// Every input of the rule: the read's settlement, each measured fact
    /// measured true, false or not at all, the process kept or replaced,
    /// several processes (the first failure counts). The version gates
    /// nothing under the `0.0.0` minimum, an older or unread version
    /// included.
    #[test]
    fn the_rule_accepts_the_application_alone() {
        let none = PeerVersion::NONE;
        assert_eq!(judge(None, &[application(10)], none), Ok(()));
        assert_eq!(
            judge(None, &[application(10), application(11)], none),
            Ok(())
        );
        assert_eq!(judge(None, &[], none), Err(PeerRefusal::NoProcess));
        for why in [
            Unresolved::Holderless,
            Unresolved::HoldersUnmeasured,
            Unresolved::KernelRecordMissing,
            Unresolved::StartedAfterAccept,
            Unresolved::Gone,
        ] {
            assert_eq!(
                judge(Some(why), &[application(10)], none),
                Err(PeerRefusal::Unresolved {
                    why: why.as_str().to_string()
                })
            );
        }
        let with = |edit: fn(&mut PeerFacts), minimum: PeerVersion| {
            let mut facts = application(10);
            edit(&mut facts);
            judge(None, &[facts], minimum)
        };
        assert_eq!(
            with(|f| f.signed_as_application = None, none),
            Err(PeerRefusal::SignatureUnmeasured { pid: 10 })
        );
        assert_eq!(
            with(|f| f.signed_as_application = Some(false), none),
            Err(PeerRefusal::NotTheApplication { pid: 10 })
        );
        assert_eq!(
            with(|f| f.under_install_root = None, none),
            Err(PeerRefusal::InstallRootUnmeasured { pid: 10 })
        );
        assert_eq!(
            with(|f| f.under_install_root = Some(false), none),
            Err(PeerRefusal::OutsideInstallRoot { pid: 10 })
        );
        assert_eq!(
            with(|f| f.same_process_after = Some(false), none),
            Err(PeerRefusal::ProcessReplaced { pid: 10 })
        );
        assert_eq!(
            with(|f| f.same_process_after = None, none),
            Err(PeerRefusal::ProcessReplaced { pid: 10 })
        );
        // The version gates nothing under `0.0.0`.
        assert_eq!(with(|f| f.version = None, none), Ok(()));
        assert_eq!(
            with(|f| f.version = Some(PeerVersion(1, 0, 0)), none),
            Ok(())
        );
        // The application and another process: refused for the other.
        let mut other = application(11);
        other.signed_as_application = Some(false);
        assert_eq!(
            judge(None, &[application(10), other], none),
            Err(PeerRefusal::NotTheApplication { pid: 11 })
        );
    }

    /// A published minimum refuses an older application and one whose
    /// version could not be read; the minimum itself and later pass.
    #[test]
    fn a_published_minimum_gates_the_version() {
        let minimum = PeerVersion(2, 3, 4);
        let with = |version: Option<PeerVersion>| {
            let mut facts = application(10);
            facts.version = version;
            judge(None, &[facts], minimum)
        };
        assert_eq!(with(None), Err(PeerRefusal::VersionUnmeasured { pid: 10 }));
        for older in [PeerVersion(2, 3, 3), PeerVersion(1, 99, 99)] {
            assert_eq!(
                with(Some(older)),
                Err(PeerRefusal::VersionBelowMinimum {
                    pid: 10,
                    version: older
                })
            );
        }
        for newer in [
            PeerVersion(2, 3, 4),
            PeerVersion(2, 3, 5),
            PeerVersion(3, 0, 0),
        ] {
            assert_eq!(with(Some(newer)), Ok(()));
        }
        // An identity failure comes before the version.
        let mut other = application(10);
        other.signed_as_application = Some(false);
        other.version = Some(PeerVersion(1, 0, 0));
        assert_eq!(
            judge(None, &[other], minimum),
            Err(PeerRefusal::NotTheApplication { pid: 10 })
        );
    }

    /// The minimum in force is the published one: this build's embedded
    /// `0.0.0`.
    #[test]
    fn the_embedded_minimum_gates_nothing() {
        assert_eq!(minimum_peer_version(), PeerVersion::NONE);
    }

    /// The action: `enforce` drops what the rule refuses; `record` and a
    /// test build accept it and log the refusal; an accepted peer is
    /// accepted in every mode. An unchecked connection is a refusal like
    /// any other.
    #[test]
    fn the_mode_and_the_test_build_decide_the_action() {
        for refusal in [
            PeerRefusal::NotTheApplication { pid: 10 },
            PeerRefusal::Unchecked {
                why: "the check missed its deadline".to_string(),
            },
        ] {
            for mode in [Record, Enforce] {
                for test_peers in [false, true] {
                    assert_eq!(act(Ok(()), mode, test_peers), PeerAction::Accept);
                    let action = act(Err(refusal.clone()), mode, test_peers);
                    if mode == Enforce && !test_peers {
                        assert_eq!(
                            action,
                            PeerAction::Refuse {
                                refusal: refusal.clone()
                            }
                        );
                    } else {
                        assert_eq!(
                            action,
                            PeerAction::AcceptRecorded {
                                would_refuse: refusal.clone()
                            }
                        );
                    }
                }
            }
        }
        // The helper's embedded mode is `record`: an unchecked connection
        // is accepted and logged in this build.
        assert!(!matches!(
            unchecked_action("test"),
            PeerAction::Refuse { .. }
        ));
        // The test feature is what turns `TEST_PEERS` on, and a build with
        // it carries the marker the release check looks for.
        assert_eq!(TEST_PEERS, cfg!(feature = "caller-check-test-peers"));
        #[cfg(feature = "caller-check-test-peers")]
        assert!(
            helper_flag().starts_with("caller_check_test_peers=true,")
                && TEST_PEERS_BUILD_MARKER.contains("test-peers")
        );
        #[cfg(not(feature = "caller-check-test-peers"))]
        assert!(helper_flag().starts_with("caller_check_test_peers=false,"));
    }

    /// A peer the rule only records is let through for its account or as the
    /// application after all, and refused otherwise; the account changes
    /// nothing for a peer the rule accepted or refused.
    #[test]
    fn a_recorded_peer_is_let_through_by_its_account_alone() {
        let recorded = || PeerAction::AcceptRecorded {
            would_refuse: PeerRefusal::NotTheApplication { pid: 10 },
        };
        let other = || Standing::Other {
            who: "uid 501".to_string(),
        };
        let not_asked = || -> bool { panic!("asked for an account that may act as root") };
        assert_eq!(
            by_account(recorded(), Standing::Operator, not_asked),
            recorded()
        );
        assert_eq!(
            by_account(recorded(), other(), || false),
            PeerAction::Refuse {
                refusal: PeerRefusal::OtherAccount {
                    who: "uid 501".to_string()
                }
            }
        );
        assert_eq!(
            by_account(recorded(), Standing::Unread { why: "gone" }, || false),
            PeerAction::Refuse {
                refusal: PeerRefusal::AccountUnread {
                    why: "gone".to_string()
                }
            }
        );
        // The application, in an account that administers nothing.
        assert_eq!(by_account(recorded(), other(), || true), recorded());
        let refused = || PeerAction::Refuse {
            refusal: PeerRefusal::NoProcess,
        };
        for settled in [PeerAction::Accept, refused()] {
            for account in [Standing::Operator, other()] {
                let judged = by_account(settled.clone(), account, not_asked);
                assert_eq!(judged, settled);
            }
        }
    }

    /// A connection whose account nothing can read is not handed on, whatever
    /// the mode; this process's own is.
    #[cfg(any(target_os = "linux", target_os = "macos", feature = "caller-lookup"))]
    #[tokio::test]
    async fn the_account_of_a_recorded_peer_is_read() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (_accepted, peer) = listener.accept().await.unwrap();
        let now = flodbadd::process_events::now_ms();
        let recorded = PeerAction::AcceptRecorded {
            would_refuse: PeerRefusal::NoProcess,
        };
        let own = account_checked(recorded.clone(), Some(addr), peer, now).await;
        assert_eq!(own, recorded);
        let nobody = SocketAddr::new(peer.ip(), 1);
        for server_local in [Some(addr), None] {
            let action = account_checked(recorded.clone(), server_local, nobody, now).await;
            assert_eq!(matches!(action, PeerAction::Refuse { .. }), !TEST_PEERS);
        }
    }

    /// The helper's flags carry the rule's counts, each `key=value`, split
    /// on commas as the core reads them.
    #[tokio::test]
    async fn the_flags_carry_the_counts() {
        let before = rule_counts();
        log_action(
            &PeerAction::AcceptRecorded {
                would_refuse: PeerRefusal::Unchecked {
                    why: "test".to_string(),
                },
            },
            &[],
        )
        .await;
        let after = rule_counts();
        assert!(after.would_refuse > before.would_refuse);
        assert!(after.unchecked > before.unchecked);
        let flags = helper_flag();
        let pairs: Vec<(&str, &str)> = flags
            .split(',')
            .filter_map(|flag| flag.split_once('='))
            .collect();
        for key in [
            "caller_check_test_peers",
            "caller_check_would_refuse",
            "caller_check_refused",
            "caller_check_unchecked",
        ] {
            assert!(pairs.iter().any(|(name, _)| *name == key), "{flags}");
        }
    }

    /// Connections from many images, each within its own budget, log at
    /// most the cap of all images a minute.
    #[test]
    fn many_images_log_a_bounded_number_of_lines() {
        use tracing_subscriber::prelude::*;
        struct CountWarnings(Arc<AtomicU64>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountWarnings {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _context: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if *event.metadata().level() == tracing::Level::WARN
                    && event.metadata().target() == module_path!().trim_end_matches("::tests")
                {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let warnings = Arc::new(AtomicU64::new(0));
        let subscriber = tracing_subscriber::registry().with(CountWarnings(warnings.clone()));
        // With one subscriber alive, a log line that another thread reaches first is
        // asked about on that thread, which has none, and stays off for all: a second
        // one makes tracing ask every subscriber.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async {
                for image in 0..500u32 {
                    let pid = 40_000 + image;
                    let facts = [PeerFacts {
                        pid,
                        start_ms: None,
                        image: Some(format!("/tmp/links/agent-{image}")),
                        signed_as_application: Some(false),
                        under_install_root: Some(false),
                        version: None,
                        same_process_after: Some(true),
                    }];
                    let action = PeerAction::AcceptRecorded {
                        would_refuse: PeerRefusal::NotTheApplication { pid },
                    };
                    for _ in 0..3 {
                        log_action(&action, &facts).await;
                    }
                }
            })
        });
        let lines = warnings.load(Ordering::Relaxed);
        // At most the cap, twice when a minute turned during the loop.
        assert!(
            (1..=2 * LOG_LINES_PER_MINUTE as u64).contains(&lines),
            "{lines}"
        );
    }

    /// Versions as the platforms write them, and the published minimum as
    /// it is written.
    #[test]
    fn versions_parse_as_written() {
        assert_eq!(PeerVersion::parse("2.3.4"), Some(PeerVersion(2, 3, 4)));
        assert_eq!(PeerVersion::parse("2.3.4.0"), Some(PeerVersion(2, 3, 4)));
        assert_eq!(PeerVersion::parse("2.3.10+56"), Some(PeerVersion(2, 3, 10)));
        assert_eq!(PeerVersion::parse("2.3"), None);
        assert_eq!(PeerVersion::parse("beta"), None);
        assert!(PeerVersion(2, 3, 10) > PeerVersion(2, 3, 4));
        assert_eq!(PeerVersion::parse_exact("0.0.0"), Some(PeerVersion::NONE));
        assert_eq!(
            PeerVersion::parse_exact("2.3.4"),
            Some(PeerVersion(2, 3, 4))
        );
        for wrong in ["2.3", "2.3.4.0", "2.3.4+1", "v2.3.4", "2..4", ""] {
            assert_eq!(PeerVersion::parse_exact(wrong), None, "{wrong}");
        }
    }

    /// The install roots: the application's bundle in `/Applications` and
    /// what lies in it, nothing else (another application there, a bundle
    /// whose name only begins the same), no climbing out, a user's own
    /// `~/Applications` not.
    #[test]
    fn the_macos_install_roots_hold_the_application_alone() {
        assert!(macos_under_install_root(
            "/Applications/EDAMAME Security.app"
        ));
        assert!(macos_under_install_root(
            "/Applications/EDAMAME Security.app/Contents/MacOS/EDAMAME Security"
        ));
        assert!(!macos_under_install_root(
            "/Applications/Other.app/Contents/MacOS/Other"
        ));
        assert!(!macos_under_install_root("/Applications/agent"));
        assert!(!macos_under_install_root(
            "/Applications/EDAMAME Security.app copy/Contents/MacOS/EDAMAME Security"
        ));
        assert!(!macos_under_install_root(
            "/Applications/EDAMAME Security.app/../Other.app/Contents/MacOS/Other"
        ));
        assert!(!macos_under_install_root(
            "/Users/me/Downloads/EDAMAME Security.app"
        ));
        assert!(!macos_under_install_root(
            "/Users/me/Applications/EDAMAME Security.app"
        ));
        assert!(!macos_under_install_root(
            "/Applications/../tmp/EDAMAME Security.app"
        ));
    }

    /// The requirement names the bundle and requires a distribution leaf
    /// (Developer ID, Mac App Store), and compiles.
    #[test]
    fn the_macos_requirement_needs_a_distribution_leaf() {
        let requirement = macos_requirement();
        // Either distribution leaf, never both: no application carries both
        // markers, so an "and" would refuse every peer.
        assert_eq!(
            requirement,
            "anchor apple generic and identifier \"com.edamametechnologies.edamame\" and \
             (certificate leaf[field.1.2.840.113635.100.6.1.13] exists or \
             certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"
        );
        assert!(requirement.contains(APPLICATION_BUNDLE_ID));
        for marker in MACOS_DISTRIBUTION_LEAF_MARKERS {
            assert!(requirement.contains(marker), "{requirement}");
        }
        assert!(!requirement.contains("1.2.840.113635.100.6.1.12"));
        #[cfg(target_os = "macos")]
        {
            use std::str::FromStr;
            assert!(
                security_framework::os::macos::code_signing::SecRequirement::from_str(&requirement)
                    .is_ok(),
                "{requirement}"
            );
        }
    }

    /// The package families: the name and one of the publisher
    /// identifiers, which are the system's derivation of the packages'
    /// publishers.
    #[test]
    fn the_windows_package_families_are_the_application_alone() {
        // The derivation, on a publisher whose identifier is documented.
        assert_eq!(
            windows_publisher_id(
                "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
            ),
            "8wekyb3d8bbwe"
        );
        assert_eq!(
            windows_publisher_id("CN=01FE767E-1522-4FF9-8ED1-FD8BFC270E37"),
            WINDOWS_PACKAGE_PUBLISHER_IDS[0]
        );
        assert_eq!(
            windows_publisher_id(
                "CN=EDAMAME TECHNOLOGIES SAS, O=EDAMAME TECHNOLOGIES SAS, L=Châtenay-Malabry, S=Hauts-de-Seine, C=FR"
            ),
            WINDOWS_PACKAGE_PUBLISHER_IDS[1]
        );
        assert!(windows_family_is_application(
            "EDAMAMETechnologies.EDAMAMESecurity_ydj36hqfg5erw"
        ));
        assert!(windows_family_is_application(
            "EDAMAMETechnologies.EDAMAMESecurity_rx2dyyqk4mc6r"
        ));
        assert!(!windows_family_is_application(
            "EDAMAMETechnologies.EDAMAMESecurity_8wekyb3d8bbwe"
        ));
        assert!(!windows_family_is_application("Other.App_ydj36hqfg5erw"));
        assert!(!windows_family_is_application(
            "EDAMAMETechnologies.EDAMAMESecurity"
        ));
    }

    /// The package directory: directly under the system's `WindowsApps`
    /// root, the application's name and one of its publisher identifiers;
    /// no copy under another directory named like it, no climbing out.
    #[test]
    fn the_windows_package_directory_is_under_the_system_root() {
        let root = "C:\\Program Files\\WindowsApps";
        let installed = "C:\\Program Files\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__ydj36hqfg5erw\\edamame.exe";
        assert!(windows_in_package_dir(installed, root));
        assert!(windows_in_package_dir(
            &format!("\\\\?\\{installed}"),
            "C:\\Program Files\\WindowsApps\\"
        ));
        assert!(windows_in_package_dir(
            &installed.to_ascii_lowercase(),
            root
        ));
        for copied in [
            "C:\\Users\\me\\AppData\\Local\\Temp\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_9.9.9.9_x64__ydj36hqfg5erw\\edamame.exe",
            "D:\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__ydj36hqfg5erw\\edamame.exe",
            "\\\\?\\C:\\Users\\me\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_\\edamame.exe",
            "C:\\Program Files\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__8wekyb3d8bbwe\\edamame.exe",
            "C:\\Program Files\\WindowsApps\\Other.App_1.0.0.0_x64__ydj36hqfg5erw\\edamame.exe",
            "C:\\Program Files\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__ydj36hqfg5erw\\..\\..\\me\\edamame.exe",
            "C:\\Program Files\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__ydj36hqfg5erw",
            "C:\\Users\\me\\edamame.exe",
        ] {
            assert!(!windows_in_package_dir(copied, root), "{copied}");
        }
        assert!(!windows_in_package_dir(installed, ""));
    }

    /// A connection the rule hands on keeps no Nagle delay.
    #[tokio::test]
    async fn an_accepted_connection_is_handed_on_without_nagle() {
        use futures::StreamExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut incoming = Box::pin(filtered_incoming(listener));
        let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(10), incoming.next())
            .await
            .expect("handed on (the embedded mode is record)")
            .unwrap()
            .unwrap();
        assert!(stream.tcp().nodelay().unwrap());
    }

    /// At most the cap of connections are held between their
    /// accept and the end of their TLS handshake; one beyond is closed at
    /// accept and counted; a place comes back when the server reads the
    /// connect info (after the handshake) or the connection is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connections_beyond_the_pre_handshake_cap_are_closed_at_accept() {
        use futures::StreamExt;
        use tokio::io::AsyncReadExt;
        use tonic::transport::server::Connected;
        const CAP: usize = 4;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let places = PreHandshakeCount::new("test helper", CAP);
        let mut incoming = Box::pin(filtered_incoming_counting(listener, places.clone()));
        let mut clients = Vec::new();
        for _ in 0..CAP + 6 {
            clients.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        let mut handed = Vec::new();
        for _ in 0..CAP {
            let connection = tokio::time::timeout(Duration::from_secs(10), incoming.next())
                .await
                .expect("handed on (the embedded mode is record)")
                .unwrap()
                .unwrap();
            handed.push(connection);
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while places.closed_at_accept() < 6 {
            assert!(
                std::time::Instant::now() < deadline,
                "{}",
                places.closed_at_accept()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(places.held(), CAP);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), incoming.next())
                .await
                .is_err(),
            "no connection beyond the cap is handed on"
        );
        // The clients beyond the cap see their connection closed (the
        // connections are handed on in the order their checks end, not
        // necessarily the order they were made).
        let handed_peers: Vec<SocketAddr> = handed
            .iter()
            .map(|connection| connection.tcp().peer_addr().unwrap())
            .collect();
        let mut closed = 0;
        for client in clients.iter_mut() {
            if handed_peers.contains(&client.local_addr().unwrap()) {
                continue;
            }
            let mut byte = [0u8; 1];
            if let Ok(Ok(0) | Err(_)) =
                tokio::time::timeout(Duration::from_secs(5), client.read(&mut byte)).await
            {
                closed += 1;
            }
        }
        assert_eq!(closed, 6);
        // A handshake that completed gives its place back, once.
        let info = handed[0].connect_info();
        assert_eq!(info.remote_addr, Some(handed_peers[0]));
        let _ = handed[0].connect_info();
        assert_eq!(places.held(), CAP - 1);
        // So does a dropped connection; a new one is then handed on.
        handed.truncate(2);
        assert_eq!(places.held(), 1);
        let _late = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), incoming.next())
            .await
            .expect("a place was free")
            .unwrap()
            .unwrap();
        assert_eq!(places.closed_at_accept(), 6);
    }

    /// Past its bound the verdict cache drops the oldest refusal: an
    /// account that starts many processes never pushes the application's
    /// verdict out while a refusal is kept.
    #[test]
    fn the_verdict_cache_keeps_the_application_through_a_flood_of_refusals() {
        let application = (u32::MAX, 1);
        keep_verdict(application, true);
        let refusals = 2 * JUDGED_MAX as u32;
        for pid in 0..refusals {
            keep_verdict((u32::MAX - 1 - pid, 7), false);
        }
        assert!(JUDGED.len() <= JUDGED_MAX);
        assert_eq!(JUDGED.get(&application).map(|kept| kept.0), Some(true));
        assert!(
            JUDGED.get(&(u32::MAX - 1, 7)).is_none(),
            "the oldest went first"
        );
        assert_eq!(
            JUDGED.get(&(u32::MAX - refusals, 7)).map(|kept| kept.0),
            Some(false),
            "the newest is kept"
        );
    }

    /// An account keeps every general place taken and takes each freed one
    /// back at once (its connections held 1 s, as a silent client's TLS
    /// deadline would); a known peer that connects meanwhile, every 100 ms,
    /// still gets a reserved place nearly every time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_known_peer_gets_in_while_an_account_refills_the_places() {
        use futures::StreamExt;
        use tokio::io::AsyncReadExt;
        let known_ports: Arc<undeadlock::CustomDashMap<u16, ()>> =
            Arc::new(undeadlock::CustomDashMap::new("test_known_ports"));
        let known: KnownPeers = {
            let known_ports = known_ports.clone();
            Arc::new(
                move |pairs: &[(SocketAddr, SocketAddr)], named: &dyn Fn(usize)| {
                    for (index, (_, peer)) in pairs.iter().enumerate() {
                        if known_ports.get(&peer.port()).is_some() {
                            named(index);
                        }
                    }
                },
            )
        };
        let places = PreHandshakeCount::with_limits(
            "test helper",
            ConnectionLimits {
                open: 32,
                pre_handshake: 16,
                reserved: 4,
            },
            Some(known),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut incoming = Box::pin(filtered_incoming_counting(listener, places.clone()));
        let handed_known = Arc::new(AtomicUsize::new(0));
        {
            let known_ports = known_ports.clone();
            let handed_known = handed_known.clone();
            tokio::spawn(async move {
                while let Some(Ok(connection)) = incoming.next().await {
                    let known = connection
                        .tcp()
                        .peer_addr()
                        .is_ok_and(|peer| known_ports.get(&peer.port()).is_some());
                    if known {
                        handed_known.fetch_add(1, Ordering::Relaxed);
                    }
                    let hold = Duration::from_millis(if known { 200 } else { 1000 });
                    tokio::spawn(async move {
                        tokio::time::sleep(hold).await;
                        drop(connection);
                    });
                }
            });
        }
        let stop = Arc::new(AtomicBool::new(false));
        for _ in 0..48 {
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(mut stream) = tokio::net::TcpStream::connect(addr).await {
                        let _ =
                            tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
                                .await;
                    }
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let closed_before = places.closed_at_accept();
        let mut attempts = 0usize;
        let mut clients = Vec::new();
        for _ in 0..40 {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            known_ports.insert(socket.local_addr().unwrap().port(), ());
            if let Ok(stream) = socket.connect(addr).await {
                clients.push(stream);
            }
            attempts += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        stop.store(true, Ordering::Relaxed);
        let handed = handed_known.load(Ordering::Relaxed);
        assert!(
            places.closed_at_accept() > closed_before + 100,
            "the account kept the places full ({} closed)",
            places.closed_at_accept() - closed_before
        );
        assert!(handed * 4 >= attempts * 3, "{handed} of {attempts}");
        assert!(places.open() <= 32);
    }

    /// A process that is not the application (this test binary) is not
    /// measured as it, on the platforms that measure.
    #[test]
    fn this_test_process_is_not_the_application() {
        let pid = std::process::id();
        let facts = measure_peer(
            pid,
            flodbadd::process_events::process_start_ms(pid),
            std::env::current_exe()
                .ok()
                .map(|path| path.to_string_lossy().to_string()),
        );
        println!("this test process measured as: {facts:?}");
        assert_ne!(facts.signed_as_application, Some(true));
        assert!(judge(None, &[facts], PeerVersion::NONE).is_err());
    }

    /// Windows: this process has no package identity (so it is not the
    /// application's package), and the system's own `WindowsApps` root
    /// resolves under the Program Files known folder.
    #[cfg(target_os = "windows")]
    #[test]
    fn the_package_identity_and_the_system_root_read_on_this_host() {
        let family = platform::package_family(std::process::id());
        println!("this test process's package family: {family:?}");
        assert_eq!(family, platform::PackageFamily::NoPackage);
        let root = platform::windows_apps_root();
        println!("the system's WindowsApps root: {root:?}");
        let root = root.expect("the Program Files known folder");
        assert!(
            root.to_ascii_lowercase().ends_with("\\windowsapps"),
            "{root}"
        );
        assert!(!windows_in_package_dir(
            "C:\\Users\\me\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__ydj36hqfg5erw\\edamame.exe",
            &root
        ));
    }
}
