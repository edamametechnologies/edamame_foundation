use crate::agent_visibility_params::{DesktopPlatform, TranscriptStoreJSON};
use flodbadd::fim::{self, FimConfig, FimMode, FimWatchRoots, FimWatcher, StoreReplacement};
use flodbadd::store_writers::StoreSpec;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use undeadlock::{CustomMutex, CustomRwLock};

/// The config both FIM startup paths (standalone core, helper daemon) take.
/// The probe file prefixes are the runtime-probe filename patterns of every
/// platform: such a file, written by a process this product launched for its
/// own checks, stays out of the store (`flodbadd::own_checks`). That happens
/// on Windows only, the one platform where those processes are recorded.
/// Like the hash threshold, a published change applies at the next watcher
/// start. The start adds the temp directories it resolved for its user
/// ([`own_check_temp_dirs`]).
pub fn current_fim_config() -> FimConfig {
    FimConfig {
        hash_size_threshold: crate::vuln_detector_params::fim_hash_size_threshold(),
        layout_hash_scope: Some(burn_layout_hash_scope()),
        delivery_probe_dir: delivery_probe_dir(),
        own_check_file_prefixes: crate::vuln_detector_params::own_check_file_prefixes(),
        ..Default::default()
    }
}

/// The writes outside the sensitive set that the file monitor hashes, with
/// their writer's image: an executable in an engine directory of a WiX Burn
/// layout directly in a Windows temp root
/// (`vuln_detector_params::wix_burn_layout`, `os_temp_roots`' Windows
/// markers), each read bounded by `executable_hash_max_bytes`, measured over
/// `executable_hash_looks` looks `executable_hash_look_interval_ms` apart.
/// The attack-pattern detector reads an executable whose content equals its
/// writer's image as the bundle copying itself, and one the monitor found to
/// be the engine copy that image makes of itself, with at most
/// `engine_copy_max_patched_bytes` bytes rewritten, as the bundle copying its
/// engine. Both startup paths (standalone core, helper daemon) take it through
/// [`current_fim_config`]; like the hash threshold, a published change
/// applies at the next watcher start. The monitor uses it on Windows only.
pub fn burn_layout_hash_scope() -> fim::FimLayoutHashScope {
    let layout = crate::vuln_detector_params::wix_burn_layout();
    let temp_roots = crate::vuln_detector_params::os_temp_roots();
    fim::FimLayoutHashScope {
        folder_prefix: layout.folder_prefix,
        folder_suffix: layout.folder_suffix,
        engine_directories: layout.engine_directories,
        executable_extensions: layout.executable_extensions,
        temp_root_markers: [
            temp_roots.windows_user_temp_marker,
            temp_roots.windows_system_temp_marker,
        ]
        .into_iter()
        .filter(|marker| !marker.is_empty())
        .collect(),
        max_bytes: layout.executable_hash_max_bytes,
        looks: layout.executable_hash_looks,
        look_interval_ms: layout.executable_hash_look_interval_ms,
        max_patched_bytes: layout.engine_copy_max_patched_bytes,
    }
}

/// The config a file monitor starts with ([`current_fim_config`]), after
/// handing the sensors of this process the params they read
/// (`vuln_detector_params::sync_capture_params`). Starting the file monitor
/// starts the process sensor where it is not running yet (Endpoint Security
/// on macOS), with or without the capture, and that sensor reads the runtime
/// switch names in each exec and in its first reading of the running
/// processes: given after it started, they would reach only the processes
/// started later. Both FIM startup paths (standalone core, helper daemon)
/// start through it.
pub fn file_monitor_start_config() -> FimConfig {
    crate::vuln_detector_params::sync_capture_params();
    current_fim_config()
}

/// The temp directories the file monitor judges the probe files of this
/// product's own checks in (`FimConfig::own_check_temp_dirs`): this
/// process's own, the user profile's (`user_home` and the published Windows
/// user temp marker) and the system's (the system drive and the published
/// Windows system temp marker). A probe file directly in one of them, and
/// in no other directory, can be kept out of the store. Both FIM startup
/// paths (standalone core, helper daemon) and the application's copy of the
/// store take them from here.
pub fn own_check_temp_dirs(user_home: Option<&Path>) -> Vec<PathBuf> {
    let markers = crate::vuln_detector_params::os_temp_roots();
    let mut dirs = vec![std::env::temp_dir()];
    let user_marker = markers.windows_user_temp_marker.trim_matches('/');
    if let Some(home) = user_home.filter(|_| !user_marker.is_empty()) {
        dirs.push(
            user_marker
                .split('/')
                .fold(home.to_path_buf(), |dir, part| dir.join(part)),
        );
    }
    let system_marker = markers.windows_system_temp_marker.trim_matches('/');
    if let Ok(drive) = std::env::var("SystemDrive") {
        let drive = drive.trim().trim_end_matches(['\\', '/']).to_string();
        if !drive.is_empty() && !system_marker.is_empty() {
            dirs.push(PathBuf::from(format!("{drive}/{system_marker}")));
        }
    }
    dirs.sort();
    dirs.dedup();
    dirs
}

/// Take over the checks the application launched and reports (the helper's
/// `record_own_check_processes` order): each one only when this process
/// measures it as the shell this product launches its checks with
/// (`runner_cli`'s Windows PowerShell image), created, by the kernel's
/// verified record, by this process or by the installed product: an image
/// [`crate::vuln_detector_params::is_product_install_image`] names below the
/// machine's Program Files directory (its known folder), signed
/// (Authenticode, verified) by the signer of this process's own image. A
/// creator, a signer or a Program Files directory that is not measured
/// refuses; a creation record not delivered yet leaves the check pending.
/// Refused off Windows.
///
/// A product image refused because this process's own image carries no
/// verified signer is counted ([`own_check_adoption_status`]) and said once
/// in the log: every check the application launches is then refused.
pub fn adopt_reported_own_checks(
    processes: &[flodbadd::own_checks::OwnCheckProcess],
) -> flodbadd::own_checks::OwnCheckAdoption {
    // Measured on Windows only: elsewhere nothing is taken over, and an
    // empty shell and no signer refuse every report.
    #[cfg(target_os = "windows")]
    let (shell, own_signer, program_files) = (
        crate::runner_cli::own_check_shell_image()
            .to_string_lossy()
            .to_string(),
        own_signer(),
        program_files_dir(),
    );
    #[cfg(not(target_os = "windows"))]
    let (shell, own_signer, program_files): (String, Option<String>, Option<String>) =
        (String::new(), None, None);
    flodbadd::own_checks::adopt_reported_with(processes, &shell, |creator_image| {
        admit_product_creator(
            creator_image,
            program_files.as_deref(),
            own_signer.as_deref(),
            signer_of,
        )
    })
}

/// The admission [`adopt_reported_own_checks`] hands the adoption: whether a
/// check's creator, measured as `creator_image`, is the installed product
/// ([`product_creator_admission`]), with `program_files` and `own_signer`
/// as this process measured them. A creator refused because `own_signer`
/// is missing is counted ([`own_check_adoption_status`]).
fn admit_product_creator(
    creator_image: &str,
    program_files: Option<&str>,
    own_signer: Option<&str>,
    signer_of: impl Fn(&str) -> Option<String>,
) -> bool {
    match product_creator_admission(creator_image, program_files, own_signer, signer_of) {
        CreatorAdmission::Admitted => true,
        CreatorAdmission::NotTheProduct => false,
        CreatorAdmission::NoOwnSigner => {
            note_refused_without_own_signer();
            false
        }
    }
}

/// The verified Authenticode signer of this process's own image, the one a
/// check's creator must carry ([`signer_of`], cached by
/// `publisher_attestation` under the image's mtime and size).
#[cfg(target_os = "windows")]
fn own_signer() -> Option<String> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| signer_of(&exe.to_string_lossy()))
}

/// The machine's Program Files directory, from the shell's known folder
/// (the machine's registry), never from the environment: `None` when the
/// shell does not answer.
#[cfg(target_os = "windows")]
fn program_files_dir() -> Option<String> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath, KF_FLAG_DEFAULT};
    // SAFETY: a known folder id and the default flags; the returned buffer
    // is the caller's to free with CoTaskMemFree, once read.
    let path =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None) }.ok()?;
    // SAFETY: a NUL-terminated wide string the shell allocated.
    let read = unsafe { path.to_string() };
    // SAFETY: the shell's allocation, freed once.
    unsafe { CoTaskMemFree(Some(path.0 as *const std::ffi::c_void)) };
    read.ok().filter(|path| !path.trim().is_empty())
}

/// The reports of the product's checks refused because this process's own
/// image carries no verified signer to compare their creator's with.
static OWN_CHECK_REFUSED_WITHOUT_OWN_SIGNER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Count a report refused for want of an own signer; the first one is said
/// in the log.
fn note_refused_without_own_signer() {
    use std::sync::atomic::Ordering;
    if OWN_CHECK_REFUSED_WITHOUT_OWN_SIGNER.fetch_add(1, Ordering::Relaxed) == 0 {
        tracing::info!(
            "Own checks: this process's image carries no verified signer, so the product's \
             checks it is asked to take over are refused (their probe files stay in the \
             file monitor's store)"
        );
    }
}

/// How this process takes over the checks the application reports, for the
/// file monitor's status (`get_file_monitor_status`, `own_check_adoption`):
/// whether its own image carries a verified signer, without which every
/// report from the application is refused, and how many reports were
/// refused for that reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OwnCheckAdoptionStatus {
    pub own_signer_measured: bool,
    pub refused_without_own_signer: u64,
}

/// [`OwnCheckAdoptionStatus`] now; `None` off Windows, where nothing is
/// taken over. Reads this process's own signer (a cached verification).
pub fn own_check_adoption_status() -> Option<OwnCheckAdoptionStatus> {
    #[cfg(target_os = "windows")]
    {
        Some(OwnCheckAdoptionStatus {
            own_signer_measured: own_signer().is_some(),
            refused_without_own_signer: OWN_CHECK_REFUSED_WITHOUT_OWN_SIGNER
                .load(std::sync::atomic::Ordering::Relaxed),
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// The verified Authenticode signer of `path` (`publisher_attestation`):
/// `None` when unsigned, invalid or unmeasured.
fn signer_of(path: &str) -> Option<String> {
    crate::publisher_attestation::attest_binary(path)
        .publisher
        .filter(|signer| !signer.trim().is_empty())
}

/// What [`product_creator_admission`] made of a check's creator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreatorAdmission {
    /// The installed product, signed by the judge's own signer.
    Admitted,
    /// Not an install image of the product, or not signed by the judge's
    /// signer.
    NotTheProduct,
    /// An install image of the product, but the judge's own image carries no
    /// verified signer to compare its signer with.
    NoOwnSigner,
}

/// Whether a check's creator, measured as `creator_image`, is the installed
/// product: an install image of the product below `program_files` (the
/// machine's Program Files directory; `None` refuses) signed by `own_signer`
/// (the signer of the process that judges, measured; `None` refuses).
fn product_creator_admission(
    creator_image: &str,
    program_files: Option<&str>,
    own_signer: Option<&str>,
    signer_of: impl Fn(&str) -> Option<String>,
) -> CreatorAdmission {
    if !program_files.is_some_and(|program_files| {
        crate::vuln_detector_params::is_product_install_image(creator_image, program_files)
    }) {
        return CreatorAdmission::NotTheProduct;
    }
    let Some(own_signer) = own_signer.filter(|signer| !signer.trim().is_empty()) else {
        return CreatorAdmission::NoOwnSigner;
    };
    if signer_of(creator_image).is_some_and(|signer| signer == own_signer) {
        CreatorAdmission::Admitted
    } else {
        CreatorAdmission::NotTheProduct
    }
}

/// Where the file monitor's delivery probe writes (`flodbadd::fim_delivery`):
/// the process's own application data, never a temp or watched home tree,
/// so another file monitor on the host drops the probe's events. A root
/// process uses root's home from the user database, not an inherited
/// `$HOME` (as `secret_store::secrets_location`): `sudo` keeps the calling
/// user's home on macOS. Both FIM startup paths (standalone core, helper
/// daemon) take it through [`file_monitor_start_config`].
pub fn delivery_probe_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        crate::secret_store::account_home_dir(crate::secret_store::effective_uid())
            .map(|home| home.join("Library/Application Support/EDAMAME/fim-probe"))
    }
    #[cfg(target_os = "linux")]
    {
        crate::secret_store::account_home_dir(crate::secret_store::effective_uid())
            .map(|home| home.join(".local/share/edamame/fim-probe"))
    }
    #[cfg(target_os = "windows")]
    {
        dirs::data_local_dir().map(|dir| dir.join("EDAMAME").join("fim-probe"))
    }
}

/// Resolve the effective FIM watch paths.
///
/// Both the standalone (`core_manager_fim`) and helper-daemon
/// (`helper_rx_utility`) FIM startup paths call this with the same arguments:
/// explicit `paths` win, otherwise we delegate to the single shared
/// `flodbadd::fim` default helpers so the two paths watch exactly the same
/// directories. See `edamame_core/.cursor/rules/detection-data.mdc` --
/// "Content-Based Detection Heuristics MUST Be Pre-Enriched".
pub fn resolve_fim_watch_paths(
    paths: &[String],
    user_home: Option<&Path>,
    mode: FimMode,
) -> Vec<PathBuf> {
    if !paths.is_empty() {
        return paths.iter().map(PathBuf::from).collect();
    }

    match user_home {
        Some(home) => default_watch_paths_for_home(home),
        None => fim::default_watch_paths(mode),
    }
}

/// [`resolve_fim_watch_paths`] with who chose each root ([`FimWatchRoots`]):
/// explicit `paths` are the operator's and keep every event; the default
/// roots are split by `sensitive-paths-db.json::watch_roots_early_drop`, the
/// generic application-data trees taking the watcher's early drop. Both FIM
/// startup paths (standalone core, helper daemon) call this with the same
/// arguments.
///
/// The agent transcript stores are attached whatever the other roots are
/// ([`attach_stores`], under `user_home`): explicit paths replace the default
/// roots, never the stores.
pub fn resolve_fim_watch_roots(
    paths: &[String],
    user_home: Option<&Path>,
    mode: FimMode,
) -> FimWatchRoots {
    resolve_fim_watch_roots_with(
        paths,
        user_home,
        mode,
        crate::vuln_detector_params::transcript_write_trust_enabled(),
    )
}

/// [`resolve_fim_watch_roots`] with the transcript write trust switched on
/// or off (`transcript_write_trust_enabled`): off, no store is attached.
pub fn resolve_fim_watch_roots_with(
    paths: &[String],
    user_home: Option<&Path>,
    mode: FimMode,
    stores_switched_on: bool,
) -> FimWatchRoots {
    let roots = if !paths.is_empty() {
        FimWatchRoots::operator(paths.iter().map(PathBuf::from).collect())
    } else {
        match user_home {
            Some(home) => default_watch_roots_for_home(home),
            None => fim::default_watch_roots(mode),
        }
    };
    attach_stores_with(roots, user_home.ok_or(NO_HOME), stores_switched_on)
}

/// Why no home was resolved for the stores: the caller gave none.
pub const NO_HOME: &str = "no_home";

/// `roots` with the agent transcript stores a file monitor started for
/// `stores_home` records the writers of (`flodbadd::store_writers`): the
/// published `transcript_stores` under that home.
///
/// The home is the caller's to give: none is resolved here. A caller that
/// has none gives why (a word the status shows) and gets roots that say the
/// stores were not resolved ([`FimWatchRoots::with_unresolved_stores`]),
/// which the file monitor publishes as such. While the trust is switched
/// off on this platform (`transcript_write_trust_enabled`: this platform
/// among the published `transcript_write_trust_platforms`), or no published
/// store has a root here, there is no store to resolve, with or without a
/// home.
///
/// A caller whose roots need no home (explicit paths, the CI roots) passes
/// the home it resolved for the stores here.
pub fn attach_stores(roots: FimWatchRoots, stores_home: Result<&Path, &str>) -> FimWatchRoots {
    attach_stores_with(
        roots,
        stores_home,
        crate::vuln_detector_params::transcript_write_trust_enabled(),
    )
}

/// [`attach_stores`] with the transcript write trust switched on or off.
/// Off: no store, resolved or not. The file monitor then publishes none, so
/// nothing is recorded, no sensor subscribes to or marks anything for the
/// stores, and the transcript reader does not start.
pub fn attach_stores_with(
    roots: FimWatchRoots,
    stores_home: Result<&Path, &str>,
    switched_on: bool,
) -> FimWatchRoots {
    attach_stores_for(
        roots,
        stores_home,
        switched_on,
        !crate::agent_visibility_params::agents_with_a_store_here().is_empty(),
    )
}

/// [`attach_stores_with`], given whether any published store has a root on
/// this platform (`agents_with_a_store_here`). Where none has, there is no
/// store to resolve: no store is attached, and a missing home is not
/// reported as stores left unresolved.
fn attach_stores_for(
    roots: FimWatchRoots,
    stores_home: Result<&Path, &str>,
    switched_on: bool,
    a_store_here: bool,
) -> FimWatchRoots {
    if !switched_on || !a_store_here {
        return roots.with_stores(Vec::new());
    }
    match stores_home {
        Ok(home) => roots.with_stores(store_specs_for_home(home)),
        Err(reason) => roots.with_unresolved_stores(reason),
    }
}

/// The published `transcript_stores` under `home`, one per agent type with
/// a root on this platform: the store roots and the pid-file roots joined
/// onto the home, the path segment and the endings as published, and the
/// published `transcript_capture.creation_reorder_ms`. A root reached
/// through a symbolic link is adopted only when the link leads into a
/// directory the home's owner owns (on Windows, never): the reader reads
/// what the stores hold.
pub fn store_specs_for_home(home: &Path) -> Vec<StoreSpec> {
    store_specs_for_home_on(
        home,
        &crate::agent_visibility_params::transcript_stores(),
        DesktopPlatform::current(),
    )
}

/// [`store_specs_for_home`] for `stores` as published on `platform` (`None`
/// off the desktop: no store).
pub fn store_specs_for_home_on(
    home: &Path,
    stores: &BTreeMap<String, TranscriptStoreJSON>,
    platform: Option<DesktopPlatform>,
) -> Vec<StoreSpec> {
    let home_owner = path_owner(home);
    let mut refused = 0usize;
    let mut adopt = |root: PathBuf| -> Option<PathBuf> {
        if root_is_adoptable(home, &root, home_owner) {
            Some(root)
        } else {
            refused += 1;
            None
        }
    };
    let specs = store_specs_under(home, stores, platform, &mut adopt);
    if refused > 0 {
        tracing::warn!(
            "agent stores: {} root(s) refused (reached through a link that leads out of the home owner's directories)",
            refused
        );
    }
    specs
}

/// The owner of the file or directory at `path` (its uid, following links),
/// where accounts have one.
#[cfg(unix)]
fn path_owner(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|meta| meta.uid())
}

#[cfg(not(unix))]
fn path_owner(_path: &Path) -> Option<u32> {
    None
}

/// Whether `root`, below `home`, may be adopted as a store root: every
/// component between them that exists and is a symbolic link leads into a
/// directory `home_owner` owns (Unix); on a platform without owners, no
/// component is a link. A component that does not exist yet ends the walk
/// (the root is awaited; what is created later at it is matched by the
/// spelling adopted now).
fn root_is_adoptable(home: &Path, root: &Path, home_owner: Option<u32>) -> bool {
    let Ok(below) = root.strip_prefix(home) else {
        return false;
    };
    let mut path = home.to_path_buf();
    for component in below.components() {
        path.push(component);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return true;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        match (home_owner, path_owner(&path)) {
            (Some(owner), Some(target_owner)) if owner == target_owner => {}
            _ => return false,
        }
    }
    true
}

fn store_specs_under(
    home: &Path,
    stores: &BTreeMap<String, TranscriptStoreJSON>,
    platform: Option<DesktopPlatform>,
    adopt: &mut dyn FnMut(PathBuf) -> Option<PathBuf>,
) -> Vec<StoreSpec> {
    // Component by component, so the separators are the platform's.
    let under_home = |relative: &String| -> PathBuf {
        relative
            .split('/')
            .filter(|part| !part.is_empty())
            .fold(home.to_path_buf(), |path, part| path.join(part))
    };
    let creation_reorder_ms =
        crate::agent_visibility_params::transcript_capture().creation_reorder_ms;
    stores
        .iter()
        .map(|(agent, store)| (agent.clone(), store.clone()))
        .filter_map(|(agent, store)| {
            let roots: Vec<PathBuf> = platform
                .map(|platform| store.roots.for_platform(platform))
                .unwrap_or_default()
                .iter()
                .map(under_home)
                .filter_map(&mut *adopt)
                .collect();
            if roots.is_empty() {
                return None;
            }
            Some(StoreSpec {
                agent,
                roots,
                path_segment: store.path_segment,
                excluded_segments: store.excluded_segments,
                file_suffixes: store.file_suffixes,
                pid_file_roots: store
                    .pid_file_roots
                    .iter()
                    .map(under_home)
                    .filter_map(&mut *adopt)
                    .collect(),
                pid_file_suffixes: store.pid_file_suffixes,
                creation_reorder_ms,
            })
        })
        .collect()
}

/// [`default_watch_paths_for_home`] with who chose each root, as in
/// [`resolve_fim_watch_roots`].
/// The transcript reader (`agent_transcripts::capture`) beside the file
/// monitor: started when a monitor that published the transcript stores
/// starts, while the trust is switched on here (`transcript_write_trust_enabled`:
/// this platform among the published `transcript_write_trust_platforms`), and
/// started again at each start of the monitor (the stores are published
/// again, another record instance). Reads only the files of the account
/// that owns `stores_home`. The helper and the standalone core both call it.
/// Returns whether the reader runs.
pub fn start_transcript_capture(stores_home: Option<&Path>) -> bool {
    use crate::agent_transcripts::capture;
    capture::stop();
    if !reader_runs(
        flodbadd::store_writers::is_configured(),
        crate::vuln_detector_params::transcript_write_trust_enabled(),
    ) {
        return false;
    }
    let max_calls =
        usize::try_from(crate::vuln_detector_params::session_binding_max_calls_per_transcript())
            .unwrap_or(usize::MAX);
    capture::start(
        capture::ShellCallExtractor,
        capture::CaptureConfig::from_params(max_calls, stores_home.and_then(home_owner_uid)),
    )
}

/// Whether the transcript reader runs beside a file monitor: only while the
/// monitor published the stores and the trust is switched on.
fn reader_runs(stores_published: bool, switched_on: bool) -> bool {
    stores_published && switched_on
}

/// Stop the transcript reader with the file monitor.
pub fn stop_transcript_capture() {
    crate::agent_transcripts::capture::stop();
}

/// The account that owns the stores' home.
#[cfg(unix)]
fn home_owner_uid(home: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(home).ok().map(|meta| meta.uid())
}

/// Accounts have no uid here (Windows).
#[cfg(not(unix))]
fn home_owner_uid(_home: &Path) -> Option<u32> {
    None
}

/// The stores a file monitor started now would publish for `stores_home`
/// ([`attach_stores`]): the published stores with a root on this platform,
/// while `transcript_write_trust_enabled` reads on (it reads off while the
/// params switches are held at a start); or none, not resolved, with why.
pub fn stores_now(stores_home: Result<&Path, &str>) -> (Vec<StoreSpec>, Option<String>) {
    let attached = attach_stores(FimWatchRoots::default(), stores_home);
    (attached.stores, attached.stores_unresolved)
}

/// A file monitor's slot: the helper's and the standalone core's.
pub type WatcherSlot = Arc<CustomRwLock<Option<FimWatcher>>>;

/// Keeps a running file monitor's transcript stores what they are now
/// ([`follow_stores`]). Dropped, it stops.
pub struct StoreFollower {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StoreFollower {
    fn drop(&mut self) {
        self.task.abort();
    }
}

static FOLLOWER: once_cell::sync::Lazy<CustomMutex<Option<StoreFollower>>> =
    once_cell::sync::Lazy::new(|| CustomMutex::new(None));

/// Follow the stores of the file monitor in `slot` started as
/// `roots_generation` for `stores_home`: at once, then each time what they
/// depend on may have changed (a params refresh, the release of the switches
/// held at a start; `switch_hold::store_inputs_changed`), the stores are
/// brought to [`stores_now`] on the running monitor
/// (`FimWatcher::replace_stores`): attached when the switch reads on and the
/// stores have a root here, detached when it reads off, changed with the
/// published stores and their roots. The other roots are untouched. The
/// transcript reader follows them ([`start_transcript_capture`]). One per
/// process: it replaces the follower of an earlier start. The helper's file
/// monitor and the standalone core's both call it.
pub async fn follow_stores(
    slot: WatcherSlot,
    roots_generation: u64,
    stores_home: Result<PathBuf, String>,
) {
    let follower = follow_stores_with(
        slot,
        roots_generation,
        stores_home,
        crate::switch_hold::subscribe_store_inputs(),
        stores_now,
    );
    *FOLLOWER.lock().await = Some(follower);
}

/// Stop following the stores (the file monitor stops).
pub async fn stop_following_stores() {
    FOLLOWER.lock().await.take();
}

/// [`follow_stores`] with the changes it waits for (`inputs`) and what the
/// stores should be (`desired`) given: the follower itself, returned rather
/// than kept as the process's.
pub fn follow_stores_with<D>(
    slot: WatcherSlot,
    roots_generation: u64,
    stores_home: Result<PathBuf, String>,
    mut inputs: tokio::sync::watch::Receiver<u64>,
    desired: D,
) -> StoreFollower
where
    D: Fn(Result<&Path, &str>) -> (Vec<StoreSpec>, Option<String>) + Send + Sync + 'static,
{
    let task = tokio::spawn(async move {
        loop {
            let home = match &stores_home {
                Ok(home) => Ok(home.as_path()),
                Err(reason) => Err(reason.as_str()),
            };
            // The stores' roots resolved under the home (a read of each
            // root's metadata, links followed), then the replacement on the
            // running monitor (the store roots registered with the OS, the
            // Linux marks): in place, off the worker's queue
            // ([`run_in_place`]). This task runs on the async workers of
            // the helper and of the standalone core.
            let (stores, unresolved) = run_in_place(|| desired(home));
            let replaced = {
                let mut guard = slot.write().await;
                match guard.as_mut() {
                    Some(watcher) if watcher.roots_generation() == roots_generation => {
                        run_in_place(|| watcher.replace_stores(stores, unresolved))
                    }
                    // Stopped, or replaced by a later start (which follows
                    // its own stores).
                    _ => return,
                }
            };
            if let StoreReplacement::Replaced { before, after } = replaced {
                tracing::info!(
                    "File monitor: transcript stores {} -> {} on the running monitor",
                    before,
                    after
                );
                start_transcript_capture(home.ok());
            }
            if inputs.changed().await.is_err() {
                return;
            }
        }
    });
    StoreFollower { task }
}

/// Run `section`, which may borrow the caller's state, without holding the
/// queue of the runtime worker it runs on: through `block_in_place` on a
/// multi-thread runtime (the worker's queue, the task it woke last
/// included, goes to another thread first; the section stays on this
/// thread, so a guard the caller holds is held as long as before, and an
/// abort of the caller's task cannot cut the section short), inline on a
/// current-thread runtime or outside a runtime. A blocking section run
/// inline on an async worker holds every task queued behind it, the
/// orders' among them in the helper.
fn run_in_place<T>(section: impl FnOnce() -> T) -> T {
    let multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    if multi_thread {
        tokio::task::block_in_place(section)
    } else {
        section()
    }
}

pub fn default_watch_roots_for_home(home: &Path) -> FimWatchRoots {
    fim::default_watch_roots_for_home(home)
}

pub fn default_watch_paths_for_home(home: &Path) -> Vec<PathBuf> {
    // Delegate to the shared flodbadd helper so the helper path (called here
    // with an explicit home) and the standalone path (which calls
    // `fim::default_watch_paths(Desktop)`) converge on the same default set.
    //
    // The directory list itself is sourced from the CloudModel
    // (`sensitive-paths-db.json::watch_roots`) -- there are intentionally NO
    // hardcoded directory literals on this side either. On Windows that
    // previously included an inline `AppData/Roaming` + `AppData/Local`
    // append; that list now lives in `watch_roots.windows_home_relative`
    // and is returned by the shared helper, so the inline append was
    // strictly redundant. Avoiding hardcoded `&str` literals also keeps
    // the helper binary's rodata clean of credential-store reconnaissance
    // fingerprints (`Trojan:Win32/Stealga.HAK!MTB`).
    let mut paths = fim::default_sensitive_watch_paths_for_home(home);

    for p in fim::default_temp_watch_paths() {
        if !paths.contains(&p) {
            paths.push(p);
        }
    }

    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The roots with the transcript write trust switched on: what the
    /// stores' tests read, whatever the published switch says.
    fn resolve_fim_watch_roots_on(
        paths: &[String],
        user_home: Option<&Path>,
        mode: FimMode,
    ) -> FimWatchRoots {
        resolve_fim_watch_roots_with(paths, user_home, mode, true)
    }

    /// Switched off (as published), no store is attached to any
    /// roots, with or without a home, and the transcript reader does not
    /// start: the file monitor publishes no store, so nothing of the write
    /// provenance runs in the sensors.
    #[test]
    fn switched_off_attaches_no_store_and_starts_no_reader() {
        assert!(!crate::vuln_detector_params::transcript_write_trust_enabled());
        let home = temp_home("switched-off");
        for paths in [
            Vec::new(),
            vec![home.join("audit").to_string_lossy().to_string()],
        ] {
            for user_home in [Some(home.as_path()), None] {
                let roots = resolve_fim_watch_roots(&paths, user_home, FimMode::Desktop);
                assert!(roots.stores.is_empty());
                assert!(roots.stores_unresolved.is_none());
                assert!(roots.store_only_roots().is_empty());
            }
        }
        let attached = attach_stores(FimWatchRoots::operator(Vec::new()), Ok(&home));
        assert!(attached.stores.is_empty());
        assert!(attached.stores_unresolved.is_none());
        let attached = attach_stores(FimWatchRoots::operator(Vec::new()), Err("no_home"));
        assert!(attached.stores_unresolved.is_none());
        // The reader runs only beside published stores, switched on.
        assert!(!reader_runs(true, false));
        assert!(!reader_runs(false, true));
        assert!(reader_runs(true, true));
        let _ = std::fs::remove_dir_all(&home);
    }

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "edamame-fim-support-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn assert_well_formed(paths: &[PathBuf], home: &Path) {
        for p in paths {
            assert!(
                !p.as_os_str().is_empty(),
                "watch path list must not contain empty entries: {:?}",
                paths
            );
            assert!(p.is_absolute(), "watch path must be absolute: {:?}", p);
            assert!(
                p.starts_with(home) || fim::default_temp_watch_paths().contains(p),
                "watch path {:?} is neither under home {:?} nor a temp root",
                p,
                home
            );
        }
        let mut dedup = paths.to_vec();
        dedup.sort();
        dedup.dedup();
        assert_eq!(
            dedup.len(),
            paths.len(),
            "duplicate watch paths: {:?}",
            paths
        );
    }

    #[test]
    fn test_default_watch_paths_for_home_includes_existing_sensitive_dirs() {
        let home = temp_home("sensitive");
        // `.ssh` is in `watch_roots.common_home_relative` on every platform;
        // only directories that exist under the home are watched.
        std::fs::create_dir_all(home.join(".ssh")).unwrap();

        let paths = default_watch_paths_for_home(&home);
        assert!(!paths.is_empty());
        assert!(
            paths.contains(&home.join(".ssh")),
            "existing ~/.ssh must be watched: {:?}",
            paths
        );
        assert_well_formed(&paths, &home);

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_default_watch_paths_for_home_skips_missing_dirs() {
        let home = temp_home("empty");
        let paths = default_watch_paths_for_home(&home);
        // Nothing under the home exists, so only the (existing) temp roots
        // can be returned -- never a path under home that does not exist.
        assert!(
            paths.iter().all(|p| !p.starts_with(&home)),
            "no non-existent home-relative path may be watched: {:?}",
            paths
        );
        for p in &paths {
            assert!(p.exists(), "returned watch path must exist: {:?}", p);
        }
        assert_well_formed(&paths, &home);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_default_watch_paths_for_home_appends_temp_roots_once() {
        let home = temp_home("temp");
        let paths = default_watch_paths_for_home(&home);
        for t in fim::default_temp_watch_paths() {
            assert_eq!(
                paths.iter().filter(|p| **p == t).count(),
                1,
                "temp root {:?} must appear exactly once in {:?}",
                t,
                paths
            );
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The roots split the same directories the plain paths list, each
    /// once, and explicit paths stay the operator's whole.
    #[test]
    fn test_resolve_fim_watch_roots_matches_the_paths() {
        let home = temp_home("roots");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let paths = resolve_fim_watch_paths(&[], Some(&home), FimMode::Desktop);
        let roots = resolve_fim_watch_roots_on(&[], Some(&home), FimMode::Desktop);
        let mut split = roots.all();
        let mut plain = paths.clone();
        split.sort();
        plain.sort();
        assert_eq!(split, plain);
        assert!(roots.operator.contains(&home.join(".ssh")));

        let explicit = vec![home.join("project").to_string_lossy().to_string()];
        let roots = resolve_fim_watch_roots_on(&explicit, Some(&home), FimMode::Desktop);
        assert_eq!(
            roots,
            FimWatchRoots::operator(vec![home.join("project")])
                .with_stores(store_specs_for_home(&home))
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Where no published store has a root on the
    /// platform, nothing is left to resolve, so a monitor started without a
    /// home publishes no store rather than stores left unresolved. Where one
    /// has, a missing home is still reported as such.
    #[test]
    fn no_store_here_is_not_reported_as_unresolved() {
        let none_here = attach_stores_for(
            FimWatchRoots::operator(Vec::new()),
            Err(NO_HOME),
            true,
            false,
        );
        assert!(none_here.stores.is_empty());
        assert!(none_here.stores_unresolved.is_none());
        let unresolved = attach_stores_for(
            FimWatchRoots::operator(Vec::new()),
            Err(NO_HOME),
            true,
            true,
        );
        assert!(unresolved.stores.is_empty());
        assert_eq!(unresolved.stores_unresolved.as_deref(), Some(NO_HOME));
        let off = attach_stores_for(
            FimWatchRoots::operator(Vec::new()),
            Err(NO_HOME),
            false,
            true,
        );
        assert!(off.stores_unresolved.is_none());
    }

    /// The stores are attached to the default roots and to explicit paths
    /// alike, under the home the caller gave: every published agent type
    /// with its roots joined onto it, and the pid-file roots of the agents
    /// that have them.
    #[test]
    fn test_the_transcript_stores_are_attached_whatever_the_roots() {
        let home = temp_home("stores");
        let specs = store_specs_for_home(&home);
        let agents: Vec<&str> = specs.iter().map(|spec| spec.agent.as_str()).collect();
        // Every store published with a root on this platform, and only those
        // (`agents_with_a_store_here`: a store published for another
        // platform alone is attached there only).
        let here = crate::agent_visibility_params::agents_with_a_store_here();
        assert_eq!(agents, here.iter().map(String::as_str).collect::<Vec<_>>());
        if !here.contains("claude_code") {
            let _ = std::fs::remove_dir_all(&home);
            return;
        }
        assert_eq!(
            agents,
            vec![
                "claude_code",
                "claude_desktop",
                "codex",
                "cursor",
                "hermes",
                "openclaw"
            ]
        );
        for spec in &specs {
            assert!(!spec.roots.is_empty(), "{}", spec.agent);
            assert!(!spec.file_suffixes.is_empty(), "{}", spec.agent);
            for root in spec.roots.iter().chain(spec.pid_file_roots.iter()) {
                assert!(root.starts_with(&home), "{:?} is not under the home", root);
                assert!(root.is_absolute());
            }
        }
        let claude = &specs[0];
        assert_eq!(claude.roots, vec![home.join(".claude").join("projects")]);
        assert_eq!(
            claude.pid_file_roots,
            vec![home.join(".claude").join("sessions")]
        );
        assert_eq!(claude.pid_file_suffixes, vec![".json".to_string()]);
        let cursor = specs.iter().find(|spec| spec.agent == "cursor").unwrap();
        assert_eq!(cursor.path_segment, "agent-transcripts");
        // Every store carries the published reorder bound.
        let reorder = crate::agent_visibility_params::transcript_capture().creation_reorder_ms;
        assert_eq!(reorder, 1_000);
        assert!(specs.iter().all(|spec| spec.creation_reorder_ms == reorder));

        for explicit in [
            Vec::new(),
            vec![home.join("audit").to_string_lossy().to_string()],
        ] {
            let roots = resolve_fim_watch_roots_on(&explicit, Some(&home), FimMode::Desktop);
            assert_eq!(roots.stores, specs, "explicit paths: {:?}", explicit);
            assert!(roots.stores_unresolved.is_none());
        }
        // A store root under a watched root is delivered with it; the others
        // are watched for the record only.
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let mut roots = resolve_fim_watch_roots_on(&[], Some(&home), FimMode::Desktop);
        // The test home lies in the temp directory, itself a default root on
        // Linux (/tmp) and Windows (%TEMP%): set the temp roots aside, or
        // every store reads as covered by them.
        let temp_roots = fim::default_temp_watch_paths();
        roots.operator.retain(|root| !temp_roots.contains(root));
        roots.defaults.retain(|root| !temp_roots.contains(root));
        let only = roots.store_only_roots();
        assert!(!only.contains(&home.join(".claude").join("projects")));
        assert!(only.contains(&home.join(".codex").join("sessions")));
        let _ = std::fs::remove_dir_all(&home);
    }

    /// No home is resolved here for the stores. A caller that gives none
    /// gets no store and roots that say so, whatever its other roots are;
    /// a caller whose roots need no home attaches the stores under the home
    /// it resolved.
    #[test]
    fn test_the_stores_are_resolved_under_the_callers_home_only() {
        let home = temp_home("stores-home");
        let explicit = vec![home.join("audit").to_string_lossy().to_string()];
        for (paths, mode) in [
            (explicit.clone(), FimMode::Desktop),
            (explicit.clone(), FimMode::CI),
            (Vec::new(), FimMode::CI),
            (Vec::new(), FimMode::Desktop),
        ] {
            let roots = resolve_fim_watch_roots_on(&paths, None, mode);
            assert!(roots.stores.is_empty(), "{:?} {:?}", paths, mode);
            assert_eq!(
                roots.stores_unresolved.as_deref(),
                Some(NO_HOME),
                "{:?} {:?}",
                paths,
                mode
            );
            assert!(roots.store_only_roots().is_empty());

            // The same roots, with the stores under a home the caller
            // resolved: the watch roots are unchanged.
            let attached = attach_stores_with(roots.clone(), Ok(&home), true);
            assert_eq!(attached.stores, store_specs_for_home(&home));
            assert!(attached.stores_unresolved.is_none());
            assert_eq!(attached.operator, roots.operator);
            assert_eq!(attached.defaults, roots.defaults);
        }
        // None of the stores lies under a home this process could resolve
        // for itself.
        let attached = attach_stores_with(
            FimWatchRoots::operator(Vec::new()),
            Err("privileged_account"),
            true,
        );
        assert!(attached.stores.is_empty());
        assert_eq!(
            attached.stores_unresolved.as_deref(),
            Some("privileged_account")
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A watch root out of the temp directories (a temp path's events take
    /// the live writer lookup), under the crate's target directory.
    fn plain_root(tag: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("fim-support-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while !condition() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "not within 15s: {what}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    async fn event_arrives(slot: &WatcherSlot, name: &str) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let seen = slot.read().await.as_ref().is_some_and(|watcher| {
                watcher
                    .store()
                    .get_all_events()
                    .iter()
                    .any(|event| event.path.ends_with(name))
            });
            if seen {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no event for {name} within 15s"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// The follower resolves the stores and replaces them off its worker's
    /// queue: on a runtime with one async worker, a resolution that blocks
    /// for 600 ms (standing in for the roots' metadata reads and their
    /// registration with the OS) does not hold a timer task ticking every
    /// 20 ms beside it. The control, the same block inline, holds it.
    #[test]
    fn the_store_follower_blocks_no_async_worker() {
        const WORK: std::time::Duration = std::time::Duration::from_millis(600);
        let longest_gap = |in_place: bool| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async move {
                let ticks = Arc::new(CustomMutex::new(Vec::<std::time::Instant>::new()));
                let recorder = ticks.clone();
                let ticker = tokio::spawn(async move {
                    loop {
                        recorder.lock().await.push(std::time::Instant::now());
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                });
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let slot: WatcherSlot = Arc::new(CustomRwLock::new(None));
                let (_inputs, rx) = tokio::sync::watch::channel(0u64);
                let follower = if in_place {
                    follow_stores_with(slot, 1, Err(NO_HOME.to_string()), rx, |_| {
                        std::thread::sleep(WORK);
                        (Vec::new(), None)
                    })
                } else {
                    StoreFollower {
                        task: tokio::spawn(async {
                            std::thread::sleep(WORK);
                        }),
                    }
                };
                tokio::time::sleep(WORK + std::time::Duration::from_millis(300)).await;
                drop(follower);
                ticker.abort();
                let ticks = ticks.lock().await.clone();
                ticks
                    .windows(2)
                    .map(|pair| pair[1] - pair[0])
                    .max()
                    .expect("ticks")
            })
        };
        let held = longest_gap(false);
        assert!(
            held >= std::time::Duration::from_millis(500),
            "the measure did not see a held worker: {held:?}"
        );
        let gap = longest_gap(true);
        assert!(
            gap < std::time::Duration::from_millis(300),
            "the follower held the async worker: the timer waited {gap:?}"
        );
    }

    /// The shared function both file monitors run (the helper's and the
    /// standalone core's): the switch turned on, then off, while the
    /// monitor runs. The stores are attached, then detached, on the running
    /// monitor, and its watch root keeps delivering into the same event
    /// store throughout.
    #[tokio::test]
    #[serial_test::serial(store_writers)]
    async fn the_switch_turned_on_then_off_attaches_then_detaches_the_stores_on_the_running_monitor(
    ) {
        let home = temp_home("follow-switch");
        std::fs::create_dir_all(home.join(".claude").join("projects")).unwrap();
        let watched = plain_root("follow-switch");
        let watcher = FimWatcher::start_with_roots(
            FimWatchRoots::operator(vec![watched.clone()]),
            FimConfig::default(),
        )
        .expect("start watcher");
        let generation = watcher.roots_generation();
        let slot: WatcherSlot = Arc::new(CustomRwLock::new(Some(watcher)));
        let switch = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (inputs, rx) = tokio::sync::watch::channel(0u64);
        let reads = switch.clone();
        let follower = follow_stores_with(
            slot.clone(),
            generation,
            Ok(home.clone()),
            rx,
            move |home| {
                let attached = attach_stores_with(
                    FimWatchRoots::default(),
                    home,
                    reads.load(std::sync::atomic::Ordering::SeqCst),
                );
                (attached.stores, attached.stores_unresolved)
            },
        );
        let transcript = home
            .join(".claude")
            .join("projects")
            .join("p")
            .join("s.jsonl")
            .to_string_lossy()
            .to_string();
        let here = !store_specs_for_home(&home).is_empty();

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!flodbadd::store_writers::is_configured());

        // On: attached.
        switch.store(true, std::sync::atomic::Ordering::SeqCst);
        inputs.send_modify(|g| *g += 1);
        if here {
            eventually(
                "the stores attached",
                flodbadd::store_writers::is_configured,
            )
            .await;
            assert!(flodbadd::store_writers::classify(&transcript).is_some());
            assert_eq!(
                slot.read().await.as_ref().unwrap().stores(),
                store_specs_for_home(&home).as_slice()
            );
        }
        assert_eq!(
            slot.read().await.as_ref().unwrap().watch_paths(),
            &[watched.clone()]
        );
        std::fs::write(watched.join("while-on.txt"), "on").unwrap();
        event_arrives(&slot, "while-on.txt").await;

        // Off: detached, nothing published.
        switch.store(false, std::sync::atomic::Ordering::SeqCst);
        inputs.send_modify(|g| *g += 1);
        eventually("the stores detached", || {
            !flodbadd::store_writers::is_configured()
        })
        .await;
        assert_eq!(flodbadd::store_writers::classify(&transcript), None);
        assert!(slot.read().await.as_ref().unwrap().stores().is_empty());
        std::fs::write(watched.join("while-off.txt"), "off").unwrap();
        event_arrives(&slot, "while-off.txt").await;
        event_arrives(&slot, "while-on.txt").await;

        drop(follower);
        if let Some(watcher) = slot.write().await.take() {
            watcher.stop();
        }
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&watched);
    }

    /// A refresh that publishes the stores with roots on another platform
    /// only: the running monitor, switched on, detaches them here, and
    /// attaches none for a platform with no root.
    #[tokio::test]
    #[serial_test::serial(store_writers)]
    async fn after_a_refresh_no_store_is_attached_on_a_platform_with_no_root() {
        let Some(here) = DesktopPlatform::current() else {
            return;
        };
        let elsewhere = DesktopPlatform::ALL
            .into_iter()
            .find(|platform| *platform != here)
            .unwrap();
        let published = crate::agent_visibility_params::transcript_stores();
        let rooted_elsewhere: BTreeMap<String, TranscriptStoreJSON> = published
            .iter()
            .map(|(agent, store)| {
                let mut store = store.clone();
                let roots = store.roots.for_platform(here);
                store.roots = crate::agent_visibility_params::TranscriptStoreRootsJSON {
                    common: Vec::new(),
                    macos: Vec::new(),
                    linux: Vec::new(),
                    windows: Vec::new(),
                };
                match elsewhere {
                    DesktopPlatform::Macos => store.roots.macos = roots,
                    DesktopPlatform::Linux => store.roots.linux = roots,
                    DesktopPlatform::Windows => store.roots.windows = roots,
                }
                (agent.clone(), store)
            })
            .collect();
        assert!(crate::agent_visibility_params::agents_with_a_store_on(
            &rooted_elsewhere,
            Some(here)
        )
        .is_empty());

        let home = temp_home("follow-platform");
        let watched = plain_root("follow-platform");
        let watcher = FimWatcher::start_with_roots(
            FimWatchRoots::operator(vec![watched.clone()]),
            FimConfig::default(),
        )
        .expect("start watcher");
        let generation = watcher.roots_generation();
        let slot: WatcherSlot = Arc::new(CustomRwLock::new(Some(watcher)));
        let refreshed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (inputs, rx) = tokio::sync::watch::channel(0u64);
        let reads = refreshed.clone();
        let follower = follow_stores_with(
            slot.clone(),
            generation,
            Ok(home.clone()),
            rx,
            move |home| {
                let stores = if reads.load(std::sync::atomic::Ordering::SeqCst) {
                    &rooted_elsewhere
                } else {
                    &published
                };
                let specs = match home {
                    Ok(home) => store_specs_for_home_on(home, stores, Some(here)),
                    Err(_) => Vec::new(),
                };
                (specs, None)
            },
        );
        let attached_before = !store_specs_for_home(&home).is_empty();
        if attached_before {
            eventually(
                "the published stores attached",
                flodbadd::store_writers::is_configured,
            )
            .await;
        }

        refreshed.store(true, std::sync::atomic::Ordering::SeqCst);
        inputs.send_modify(|g| *g += 1);
        eventually("no store attached here", || {
            !flodbadd::store_writers::is_configured()
        })
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(slot.read().await.as_ref().unwrap().stores().is_empty());
        assert!(!flodbadd::store_writers::is_configured());

        drop(follower);
        if let Some(watcher) = slot.write().await.take() {
            watcher.stop();
        }
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&watched);
    }

    #[test]
    fn test_resolve_fim_watch_paths_explicit_paths_win() {
        let home = temp_home("explicit");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let explicit = vec!["/nonexistent/a".to_string(), "/nonexistent/b".to_string()];

        for mode in [FimMode::CI, FimMode::Desktop] {
            for user_home in [Some(home.as_path()), None] {
                let got = resolve_fim_watch_paths(&explicit, user_home, mode);
                assert_eq!(
                    got,
                    vec![
                        PathBuf::from("/nonexistent/a"),
                        PathBuf::from("/nonexistent/b")
                    ],
                    "explicit paths must be returned verbatim (mode {:?}, home {:?})",
                    mode,
                    user_home
                );
            }
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_resolve_fim_watch_paths_with_home_uses_home_defaults() {
        let home = temp_home("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();

        for mode in [FimMode::CI, FimMode::Desktop] {
            let got = resolve_fim_watch_paths(&[], Some(&home), mode);
            assert_eq!(
                got,
                default_watch_paths_for_home(&home),
                "an explicit home must delegate to default_watch_paths_for_home regardless of mode"
            );
            assert!(got.contains(&home.join(".ssh")));
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_resolve_fim_watch_paths_without_home_uses_mode_defaults() {
        for mode in [FimMode::CI, FimMode::Desktop] {
            let got = resolve_fim_watch_paths(&[], None, mode);
            assert_eq!(
                got,
                fim::default_watch_paths(mode),
                "no home must delegate to flodbadd's per-mode defaults"
            );
            for p in &got {
                assert!(!p.as_os_str().is_empty());
                assert!(p.is_absolute(), "{:?}", p);
            }
        }
    }

    /// The own checks' temp directories: this process's own, the user
    /// profile's from the published marker, the system's on the system
    /// drive.
    #[test]
    fn the_own_check_temp_dirs_are_resolved_from_the_published_markers() {
        let home = Path::new("/Users/u");
        let dirs = own_check_temp_dirs(Some(home));
        assert!(dirs.contains(&std::env::temp_dir()));
        let marker = crate::vuln_detector_params::os_temp_roots().windows_user_temp_marker;
        let user = marker
            .trim_matches('/')
            .split('/')
            .fold(home.to_path_buf(), |dir, part| dir.join(part));
        assert!(dirs.contains(&user), "{dirs:?}");
        assert!(user
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with("temp"));
        if std::env::var("SystemDrive").is_ok() {
            assert_eq!(dirs.len(), 3, "{dirs:?}");
        }
        let without_home = own_check_temp_dirs(None);
        assert!(!without_home.contains(&user));
    }

    /// A check's creator is admitted as the product only when its image is
    /// an install image of the product and it is signed by the judge's own
    /// signer, both measured. A product image refused because the judge's
    /// own image carries no signer is told apart (counted).
    #[test]
    fn a_creator_is_the_product_by_its_install_image_and_the_judges_signer() {
        use CreatorAdmission::*;
        let program_files = Some(r"C:\Program Files");
        let product = r"C:\Program Files\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__rx2dyyqk4mc6r\edamame.exe";
        let signed_as = |signer: Option<&'static str>| move |_: &str| signer.map(str::to_string);
        let admission = |image: &str, program_files: Option<&str>, own: Option<&str>, signer| {
            product_creator_admission(image, program_files, own, signed_as(signer))
        };
        assert_eq!(
            admission(product, program_files, Some("EDAMAME"), Some("EDAMAME")),
            Admitted
        );
        // Another signer, no signature.
        assert_eq!(
            admission(product, program_files, Some("EDAMAME"), Some("Other")),
            NotTheProduct
        );
        assert_eq!(
            admission(product, program_files, Some("EDAMAME"), None),
            NotTheProduct
        );
        // No measured judge signer: refused for that reason.
        assert_eq!(
            admission(product, program_files, None, Some("EDAMAME")),
            NoOwnSigner
        );
        assert_eq!(
            admission(product, program_files, Some(" "), Some(" ")),
            NoOwnSigner
        );
        // Signed by the product, but not an install image (a download, or
        // Program Files not resolved), with or without a judge signer.
        for own_signer in [Some("EDAMAME"), None] {
            assert_eq!(
                admission(
                    r"C:\Users\u\Downloads\edamame.exe",
                    program_files,
                    own_signer,
                    Some("EDAMAME")
                ),
                NotTheProduct,
                "{own_signer:?}"
            );
            assert_eq!(
                admission(product, None, own_signer, Some("EDAMAME")),
                NotTheProduct,
                "{own_signer:?}"
            );
        }
    }

    fn refused_without_own_signer() -> u64 {
        OWN_CHECK_REFUSED_WITHOUT_OWN_SIGNER.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The admission the adoption is given counts a product creator refused
    /// for want of an own signer, and nothing else: an admitted creator, or
    /// one that is not the product, leaves the count as it was.
    #[test]
    #[serial_test::serial(own_check_refusal_count)]
    fn the_adoption_counts_a_product_creator_refused_without_an_own_signer() {
        let program_files = Some(r"C:\Program Files");
        let product = r"C:\Program Files\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__rx2dyyqk4mc6r\edamame.exe";
        let signed = |_: &str| Some("EDAMAME".to_string());
        let before = refused_without_own_signer();
        assert!(admit_product_creator(
            product,
            program_files,
            Some("EDAMAME"),
            signed
        ));
        assert!(!admit_product_creator(
            r"C:\Users\u\Downloads\edamame.exe",
            program_files,
            None,
            signed
        ));
        assert!(!admit_product_creator(product, None, None, signed));
        assert!(!admit_product_creator(
            product,
            program_files,
            Some("EDAMAME"),
            |_: &str| None
        ));
        assert_eq!(
            refused_without_own_signer(),
            before,
            "only a missing own signer counts"
        );
        assert!(!admit_product_creator(product, program_files, None, signed));
        assert!(!admit_product_creator(
            product,
            program_files,
            Some(" "),
            signed
        ));
        assert_eq!(refused_without_own_signer(), before + 2);
    }

    /// The status serves the count on Windows, with whether this process's
    /// own image is signed; off Windows there is no status.
    #[test]
    #[serial_test::serial(own_check_refusal_count)]
    fn a_refusal_without_an_own_signer_is_counted() {
        let before = refused_without_own_signer();
        note_refused_without_own_signer();
        note_refused_without_own_signer();
        assert_eq!(refused_without_own_signer(), before + 2);
        let status = own_check_adoption_status();
        #[cfg(target_os = "windows")]
        {
            let status = status.expect("measured on Windows");
            assert_eq!(status.refused_without_own_signer, before + 2);
            // Measured independently: this test binary's own signer. A test
            // build is not signed.
            let measured = std::env::current_exe()
                .ok()
                .and_then(|exe| signer_of(&exe.to_string_lossy()));
            assert_eq!(status.own_signer_measured, measured.is_some());
            assert!(!status.own_signer_measured, "a test build is not signed");
        }
        #[cfg(not(target_os = "windows"))]
        assert_eq!(status, None);
    }

    /// Off Windows nothing is taken over.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn no_check_is_adopted_off_windows() {
        let adoption = adopt_reported_own_checks(&[flodbadd::own_checks::OwnCheckProcess {
            pid: std::process::id(),
            created: 1,
        }]);
        assert_eq!((adoption.adopted, adoption.refused), (0, 1));
    }

    #[test]
    fn test_current_fim_config_uses_params_threshold() {
        let cfg = current_fim_config();
        assert_eq!(
            cfg.hash_size_threshold,
            crate::vuln_detector_params::fim_hash_size_threshold()
        );
        // The own checks' probe files: this platform's probe prefixes.
        assert_eq!(
            cfg.own_check_file_prefixes,
            crate::vuln_detector_params::own_check_file_prefixes()
        );
        assert!(cfg.recursive, "default FIM config is recursive");
        // The Burn layout's engine copies are hashed, scoped by
        // the params.
        let scope = cfg.layout_hash_scope.expect("the Burn layout hash scope");
        assert_eq!(scope, burn_layout_hash_scope());
        assert!(scope.matches(
            "C:\\Users\\u\\AppData\\Local\\Temp\\{76826394-CFF1-43D4-BFEE-E57D554D4E7A}\\.cr\\setup.exe"
        ));
        assert!(!scope.matches(
            "C:\\Users\\u\\AppData\\Local\\Temp\\{76826394-CFF1-43D4-BFEE-E57D554D4E7A}\\.ba\\setup.exe"
        ));
        // The SYSTEM temp root too, and no temp root of another platform.
        assert!(scope
            .matches("C:\\Windows\\Temp\\{76826394-CFF1-43D4-BFEE-E57D554D4E7A}\\.be\\setup.exe"));
        for posix in [
            "/tmp/{76826394-CFF1-43D4-BFEE-E57D554D4E7A}/.cr/setup.exe",
            "/private/var/folders/ab/cdef/T/{76826394-CFF1-43D4-BFEE-E57D554D4E7A}/.cr/setup.exe",
        ] {
            assert!(!scope.matches(posix), "{posix}");
        }
        // The measurement's budget is the params'.
        let layout = crate::vuln_detector_params::wix_burn_layout();
        assert_eq!(scope.looks, layout.executable_hash_looks);
        assert_eq!(
            scope.look_interval_ms,
            layout.executable_hash_look_interval_ms
        );
        assert!(scope.looks > 0 && scope.look_interval_ms > 0);
        // FP-WIN-58: the bound on the bytes an engine copy rewrites.
        assert_eq!(
            scope.max_patched_bytes,
            layout.engine_copy_max_patched_bytes
        );
    }

    /// The file monitor started while the capture is off: the process
    /// sensor it starts reads the agents' published runtime switches (and
    /// the start tolerance), handed over by the start itself. Handed over at
    /// a capture start only, every process the sensor recorded under the
    /// file monitor alone would read "environment not read". The params in
    /// force publish a tolerance the sensor does not hold until it is handed
    /// over, so the hand-over of each value is seen; the embedded snapshot
    /// is put back after. Serial: it changes process-wide values.
    #[test]
    #[serial_test::serial]
    fn a_file_monitor_start_hands_the_process_sensor_its_params() {
        use crate::cve_detection_params_db::CVE_DETECTION_PARAMS_DB;
        struct PutBack;
        impl Drop for PutBack {
            fn drop(&mut self) {
                crate::vuln_detector_params::install_params_snapshot_from_json(
                    &CVE_DETECTION_PARAMS_DB,
                )
                .expect("the embedded snapshot");
                crate::vuln_detector_params::sync_capture_params();
            }
        }
        let _put_back = PutBack;
        let mut value: serde_json::Value =
            serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("the embedded snapshot");
        let embedded = value["process_start_event_tolerance_ms"]
            .as_u64()
            .expect("a tolerance");
        let tolerance = embedded + 1_500;
        value["process_start_event_tolerance_ms"] = serde_json::json!(tolerance);
        crate::vuln_detector_params::install_params_snapshot_from_json(&value.to_string())
            .expect("the edited snapshot");
        assert_eq!(
            crate::vuln_detector_params::params().process_start_event_tolerance_ms,
            tolerance
        );
        flodbadd::process_events::set_runtime_switch_names(&[]);
        flodbadd::process_events::set_start_event_tolerance_ms(embedded);
        assert!(flodbadd::process_events::runtime_switch_names().is_empty());

        let cfg = file_monitor_start_config();
        assert_eq!(
            cfg.hash_size_threshold,
            crate::vuln_detector_params::fim_hash_size_threshold()
        );
        assert_eq!(cfg.delivery_probe_dir, delivery_probe_dir());
        let mut published = crate::vuln_detector_params::runtime_switch_names();
        published.sort();
        published.dedup();
        assert!(!published.is_empty(), "no runtime switch is published");
        assert_eq!(*flodbadd::process_events::runtime_switch_names(), published);
        assert_eq!(
            flodbadd::process_events::start_event_tolerance_ms(),
            tolerance
        );
    }

    /// Both file-monitor starts go through [`file_monitor_start_config`]:
    /// the helper's order here, and the standalone core's start, which the
    /// core pins with a test of its own.
    #[test]
    fn the_helpers_file_monitor_order_starts_through_the_start_config() {
        let source = include_str!("helper_rx_utility.rs");
        let start = source
            .find("pub async fn utility_start_file_monitor(")
            .expect("utility_start_file_monitor");
        let body = &source[start..];
        let body = &body[..body
            .find("pub async fn utility_stop_file_monitor(")
            .expect("utility_stop_file_monitor")];
        // The order hands `file_monitor_start_config` to the start as its
        // config maker, and the start calls it before it starts the watcher
        // with that config (the own checks' temp directories added), so the
        // params are handed over before the watcher runs.
        let config = body
            .find("crate::fim_support::file_monitor_start_config,")
            .expect("the order takes its config from file_monitor_start_config");
        let made = body
            .find("let mut config = make_config();")
            .expect("the start makes its config with the maker");
        let temp_dirs = body
            .find("config.own_check_temp_dirs = crate::fim_support::own_check_temp_dirs(")
            .expect("the start adds the own checks' temp directories");
        let watcher = body
            .find("FimWatcher::start_with_roots(watch_roots, config)")
            .expect("the order starts a watcher with that config");
        assert!(
            config < made && made < temp_dirs && temp_dirs < watcher,
            "the params are handed over after the start"
        );
        assert!(!body.contains("current_fim_config()"));
    }

    /// A store root reached through a symbolic link is adopted only when the
    /// link leads into a directory the home's owner owns; a root that does
    /// not exist yet is awaited.
    #[cfg(unix)]
    #[test]
    fn a_store_root_is_not_adopted_through_a_link_out_of_the_owners_directories() {
        let home = temp_home("root-links");
        let mine = path_owner(&home);
        std::fs::create_dir_all(home.join(".claude").join("projects")).unwrap();
        std::fs::create_dir_all(home.join("dotfiles").join("codex")).unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles").join("codex"), home.join(".codex"))
            .unwrap();
        let plain = home.join(".claude").join("projects");
        let linked = home.join(".codex").join("sessions");
        let missing = home.join(".hermes").join("sessions");
        assert!(root_is_adoptable(&home, &plain, mine));
        assert!(root_is_adoptable(&home, &linked, mine));
        assert!(root_is_adoptable(&home, &missing, mine));
        // The link's target owned by another account than the home's.
        let other = mine.map(|uid| uid.wrapping_add(1));
        assert!(root_is_adoptable(&home, &plain, other));
        assert!(!root_is_adoptable(&home, &linked, other));
        // Not below the home: never.
        assert!(!root_is_adoptable(&home, Path::new("/etc"), mine));
        let _ = std::fs::remove_dir_all(&home);
    }
}
