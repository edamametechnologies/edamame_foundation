use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use threatmodels_rs::*;
use tracing::{info, warn};

use crate::cve_detection_params_db::CVE_DETECTION_PARAMS_DB;

const CVE_PARAMS_NAME: &str = "cve-detection-params-db.json";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CheckMetadata {
    pub severity: String,
    pub description: String,
    pub reference: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PlatformStringLists {
    #[serde(deserialize_with = "tolerant::inherit")]
    pub macos: Vec<String>,
    #[serde(deserialize_with = "tolerant::inherit")]
    pub linux: Vec<String>,
    #[serde(deserialize_with = "tolerant::inherit")]
    pub windows: Vec<String>,
}

/// A code signer as the params publish it (macOS): the Apple team id and the
/// signing identifier of the signature, the identifier matched exactly or,
/// with `signing_id_prefix`, as itself or itself followed by `.` and more (a
/// vendor that signs each helper of one product with its own identifier).
/// Only macOS measures a signer: Endpoint Security's exec and fork messages,
/// and the running code's signature of a process older than the sensor.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeSignerJSON {
    pub team_id: String,
    pub signing_id: String,
    pub signing_id_prefix: bool,
}

impl CodeSignerJSON {
    /// The signer of a signature with team `team_id` and identifier
    /// `signing_id`. Team ids compare exactly; identifiers exactly or as a
    /// prefix ending at a `.`.
    pub fn matches(&self, team_id: &str, signing_id: &str) -> bool {
        if self.team_id.is_empty() || self.team_id != team_id.trim() {
            return false;
        }
        let signing_id = signing_id.trim();
        signing_id == self.signing_id
            || (self.signing_id_prefix
                && signing_id
                    .strip_prefix(self.signing_id.as_str())
                    .is_some_and(|rest| rest.starts_with('.')))
    }
}

/// An editor's extension host (session binding): its image name and the
/// code signer that image must be measured with, and the editor's own
/// process it must be the child of ([`IdeEditorJSON`]). The image and the
/// signer alone do not identify an extension host; its parent does.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct IdeExtensionHostJSON {
    pub image: String,
    pub team_id: String,
    pub signing_id: String,
    pub editor: IdeEditorJSON,
}

/// The editor process an extension host is the child of: its image name and
/// the code signer that image must be measured with.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct IdeEditorJSON {
    pub image: String,
    pub team_id: String,
    pub signing_id: String,
}

/// [`IdeExtensionHostJSON`] lists per platform.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PlatformIdeExtensionHosts {
    pub macos: Vec<IdeExtensionHostJSON>,
    pub linux: Vec<IdeExtensionHostJSON>,
    pub windows: Vec<IdeExtensionHostJSON>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HelperMatcherConfig {
    #[serde(deserialize_with = "tolerant::relief")]
    pub exact_paths: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub path_contains: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub path_starts_with: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub path_ends_with: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub compact_names: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub compact_leaf_names: Vec<String>,
    pub leaf_trusted_dir_prefixes: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PlatformHelperMatcherConfigs {
    pub generic_git: HelperMatcherConfig,
    pub macos: HelperMatcherConfig,
    pub linux: HelperMatcherConfig,
    pub windows: HelperMatcherConfig,
}

/// Path-substring lists used to suppress browser-cache /
/// browser-state false positives in `file_system_tampering`.
///
/// The sensitive-path classifier inherits "appdata" sensitivity from
/// the parent directory (e.g. `…/AppData/Local/Google/Chrome/User Data/`).
/// That's correct for `Login Data`, `Cookies`, `Web Data` -- but wrong
/// for the recomputable browser-cache subtrees (`Code Cache`,
/// `GPUCache`, `Service Worker`, etc.) and for the routine-rotation
/// state files (`Local State`, `Preferences`) that browsers atomically
/// rewrite many times an hour.
///
/// All patterns are case-insensitive substring matches against the
/// FIM event path (after lowercasing). The detector requires BOTH
/// the user-data root marker AND the cache/state subtree to match
/// before suppressing -- a coincidentally-named subtree elsewhere on
/// disk is never sufficient on its own.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct BrowserDataSubtreesJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub chromium_family: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub chromium_state_files_routine: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub chromium_profile_state_volatile: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub chromium_user_data_root_markers: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub firefox_family_subtrees: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub firefox_profile_state_volatile: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub firefox_user_data_root_markers: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct BrowserAppdataUnknownWriterJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub chromium_user_data_root_markers: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub firefox_user_data_root_markers: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub chromium_process_names: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub firefox_process_names: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub directory_target_names: Vec<String>,
    /// NSS's shared certificate and key database (`~/.pki/nssdb/`, the XDG
    /// data directory's `pki/nssdb/`), as `/` fragments: a store no
    /// application's own directory holds, written by the browsers above
    /// (FP-LIN-6, 2.3.2).
    #[serde(deserialize_with = "tolerant::relief")]
    pub shared_nss_db_markers: Vec<String>,
}

/// Per-platform routine egress destinations for trusted platform
/// credential helpers. Used by the session-side credential-helper
/// self-access suppression hook (FP-MAC-8): when a process attested
/// as a trusted platform credential helper (e.g. macOS `xpcproxy`
/// mediating M365 sign-in) reads ONLY OS-managed credential-store
/// files and egresses to one of these destinations, the
/// `token_exfiltration` / `sensitive_material_egress` finding is
/// suppressed.
///
/// Match semantics:
/// - `asn_owners`: case-insensitive substring match against the
///   session's `dst_asn.owner` field.
/// - `domain_patterns`: each pattern is matched as a case-insensitive
///   substring against the resolved destination domain. Patterns that
///   start with `.` (e.g. `.login.microsoftonline.com`) match any
///   subdomain of the suffix; patterns without a leading dot match
///   anywhere in the domain string.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CredentialHelperDestinationListJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub asn_owners: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub domain_patterns: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub ip_prefixes: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PlatformCredentialHelperRoutineDestinationsJSON {
    pub macos: CredentialHelperDestinationListJSON,
    pub linux: CredentialHelperDestinationListJSON,
    pub windows: CredentialHelperDestinationListJSON,
}

/// Per-cloud-provider SDK control-plane destinations, used by the
/// `cloud_provider_sdk_self_auth` token-exfiltration demotion. Unlike
/// `CredentialHelperDestinationListJSON` (which is platform-keyed and
/// uses `domain_patterns` substring semantics), this list is
/// provider-keyed and uses strict suffix semantics on `domain_suffixes`:
/// each entry begins with `.` and matches a host that equals the suffix
/// without the leading dot, or ends with the suffix.
///
/// - `asn_owners`: case-insensitive substring match against the
///   session's `dst_asn.owner` (so a bare-IP Bedrock session with no
///   reverse DNS still matches via `Amazon`).
/// - `domain_suffixes`: case-insensitive suffix match against the
///   resolved destination domain.
/// - `ip_prefixes`: case-insensitive prefix match for vendor ranges
///   that routinely arrive without DNS/ASN enrichment.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CloudProviderSdkDestinationListJSON {
    #[serde(deserialize_with = "tolerant::inherit")]
    pub asn_owners: Vec<String>,
    #[serde(deserialize_with = "tolerant::inherit")]
    pub domain_suffixes: Vec<String>,
    #[serde(deserialize_with = "tolerant::inherit")]
    pub ip_prefixes: Vec<String>,
}

/// Provider-keyed cloud-SDK destination allowlist. Keys MUST match the
/// sensitive-path label strings emitted by `flodbadd`'s sensitive-path
/// classifier (`aws` -> `~/.aws/`, `azure` -> `~/.azure/`,
/// `gcp` -> `~/.config/gcloud/`) so the detector can map a credential
/// file's provider label directly to the matching destination list.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CloudProviderSdkDestinationsJSON {
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub aws: CloudProviderSdkDestinationListJSON,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub azure: CloudProviderSdkDestinationListJSON,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub gcp: CloudProviderSdkDestinationListJSON,
}

/// The services a credential class is used with, keyed by the
/// sensitive-path label of the files that hold it (`ssh`, `aws`, `claude`,
/// ...). The attack-pattern detector's `credential_misrouted` check reads a
/// holder's external sessions against this table: a process that read the
/// class and reached only destinations outside it has carried the
/// credential somewhere it is never used (the 2026-10-17 detection approach, edamame_core/docs/ai-security/24-evolution.md P1).
/// Every field is present in the published JSON (born complete).
///
/// - `included_path_suffixes`: when non-empty, only files whose lowercased
///   path contains one of these count as the class's secret-bearing files
///   (`~/.aws/credentials`, not `~/.aws/config`). An entry ending in `/`
///   names a directory.
/// - `excluded_path_suffixes`: files of the label that never count (`ssh`'s
///   `config`, `known_hosts`, `.pub`).
/// - `ports`, `domain_suffixes`, `asn_owners`: destinations native to the
///   class, matched like `CloudProviderSdkDestinationListJSON`.
/// - `cloud_provider`: a `cloud_provider_sdk_destinations` key whose list is
///   native too (empty for none).
/// - `agent_type`: an `agent_llm_traffic` key (agent-visibility params)
///   whose model-provider endpoints are native too (empty for none).
/// - `client_images`: the class's own protocol clients, by image path
///   (lowercase, `/`-separated, absolute): the program that uses the
///   credential itself, as the platform's OpenSSH client uses an identity
///   key by signing with it. A relief reads it only beside the platform's
///   signature verdict on the image, never from the path alone.
/// - `client_argv`: how those clients take their command line
///   ([`CredentialClientArgvJSON`]).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CredentialNativeServiceJSON {
    pub included_path_suffixes: Vec<String>,
    pub excluded_path_suffixes: Vec<String>,
    pub ports: Vec<u16>,
    pub domain_suffixes: Vec<String>,
    pub asn_owners: Vec<String>,
    pub cloud_provider: String,
    pub agent_type: String,
    pub client_images: Vec<String>,
    pub client_argv: CredentialClientArgvJSON,
}

/// The command line of a credential class's own client
/// (`credential_native_services.<label>.client_argv`), read the way the
/// client's option parser reads it:
///
/// - `flag_options`, `value_options`: its short options (single
///   characters, case-sensitive) without and with a value; an option the
///   grammar does not know makes the command line unread.
/// - `refused_options`: the options under which the client lends the
///   credential's use beyond its own connection (ssh's agent forwarding
///   `-A`, a remote forward `-R`) or takes another configuration file
///   (`-F`).
/// - `config_option`: the option whose value is a configuration line
///   (ssh's `-o Key=Value`), `""` for none; `refused_config_keys` (lowercase)
///   refuse unless their value is one of `config_off_values`.
/// - `band_flow_parents`: the parents (lowercase file names, without a path
///   or `.exe`) under which the client still counts as the credential's own
///   use on a flow the anomaly band flagged: the file-copy clients that run
///   it for their transfer.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialClientArgvJSON {
    pub flag_options: Vec<String>,
    pub value_options: Vec<String>,
    pub refused_options: Vec<String>,
    pub config_option: String,
    pub refused_config_keys: Vec<String>,
    pub config_off_values: Vec<String>,
    pub band_flow_parents: Vec<String>,
}

/// How the divergence engine reads the hosts a project's own instruction files
/// name (`project_instructions`) as expected work.
///
/// - `enabled`: off, no file is read and nothing is widened.
/// - `max_hosts`: the most destinations kept of one project.
/// - `max_outbound_bytes`: the most a session's own connections to such a host
///   may have sent, together, for the work to be the expected one: the
///   instructions name where to go, not what may leave.
/// - `negation_words`: a line or a heading with one of these words (lowercase)
///   names no destination.
/// - `scheme_ports`: the port a URL without one goes to, by scheme.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectInstructionHostsJSON {
    pub enabled: bool,
    pub max_hosts: u32,
    pub max_outbound_bytes: u64,
    pub negation_words: Vec<String>,
    pub scheme_ports: BTreeMap<String, u16>,
}

/// Programs that write into the temp folder what they were handed, so where
/// they are installed says nothing of what they write. Names without
/// directory and without `.exe`, lowercase.
///
/// - `copying_tools`: tools that copy their input to a file (`cat`, `tee`,
///   `cp`): a script they write is graded as one written by the system's own
///   copy, also when the tool lies in an application's install directory (Git
///   for Windows ships them).
/// - `system_downloaders`: tools of Windows' own directory that fetch or
///   decode a file (`certutil`, `curl`).
/// - `program_extensions`: the endings (with the dot) that make such a file a
///   program.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct TempWriteToolsJSON {
    pub copying_tools: Vec<String>,
    pub system_downloaders: Vec<String>,
    pub program_extensions: Vec<String>,
}

/// How a machine's ssh client signs in to a Git host over SSH
/// (`git@<host>`, the check a person or an agent runs to see whether its key
/// is accepted): the whole session is the sign-in, nothing is asked of the
/// remote end. Every list allows; what is not named does not match.
///
/// - `admin_root_clients`: the client's image below an install root only an
///   administrator writes (`admin_only_install_roots`), lowercase, `/`,
///   without a leading `/` (Git for Windows' own ssh). The platform's own
///   client is `credential_native_services.ssh.client_images`.
/// - `account`: the account every such host uses.
/// - `flag_options`, `value_options`, `config_option`, `config_keys`: the
///   options (single characters, case-sensitive) and the configuration keys
///   (lowercase) that only shape the client's own connection.
/// - `hosts`: the hosts ([`GitSshHostJSON`]).
/// - `max_outbound_bytes`: the most a sign-in sends.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct GitHostSshSignInJSON {
    pub admin_root_clients: Vec<String>,
    pub account: String,
    pub flag_options: Vec<String>,
    pub value_options: Vec<String>,
    pub config_option: String,
    pub config_keys: Vec<String>,
    pub hosts: Vec<GitSshHostJSON>,
    pub max_outbound_bytes: u64,
}

/// A Git host's SSH service: the name on the client's command line, the
/// ports it answers on and the network numbers its addresses belong to.
///
/// - `shared_network`: others rent addresses of those networks too (a
///   carrier's, a cloud's), so the number does not say who answered: the
///   name of a DNS answer has to.
/// - `answer_names`: the names the host's DNS answers carry in place of its
///   own (the target of its alias), lowercase.
/// - `addresses`: in a shared network, the networks (`a.b.c.d/n`) that are
///   the host's own. A name says which address was asked for; these say that
///   the host is the one that answers there.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct GitSshHostJSON {
    pub name: String,
    pub ports: Vec<u16>,
    pub as_numbers: Vec<u32>,
    pub shared_network: bool,
    pub answer_names: Vec<String>,
    pub addresses: Vec<String>,
}

impl GitSshHostJSON {
    /// `address` is one of the host's own `addresses`. One that does not
    /// read, on either side, is not.
    pub fn holds_address(&self, address: &str) -> bool {
        let Ok(address) = address.trim().parse::<std::net::IpAddr>() else {
            return false;
        };
        self.addresses.iter().any(|network| {
            network
                .trim()
                .parse::<ipnet::IpNet>()
                .is_ok_and(|network| network.contains(&address.to_canonical()))
        })
    }
}

/// An operating-system service that keeps its accounts in the login store and
/// talks to the vendor of the system, and to nobody else. Every list allows
/// or refuses by what was measured; what is on none of them is not this
/// shape.
///
/// - `as_numbers`: the vendor's own networks (nobody rents an address there).
/// - `hosts`: the names of the services only the vendor's own programs and
///   the account's owner use, as a DNS answer gives them, lowercase. A name
///   is compared whole; one with a leading dot stands for every name below.
/// - `bounded_hosts`: the vendor's hosts that also hold what other developers
///   and users store. `bounded_max_outbound_bytes`: the most a process may
///   send to all of them together.
/// - `carrier_programs`: programs of the system that run or carry what others
///   hand them (script and plug-in hosts, transfer and mail agents), lowercase
///   names without a path; `<name>.<x>`, `<name>-<x>` and `<name>_<x>` are the
///   same program.
/// - `store_markers`: the login store and the files its own library keeps
///   beside it, as parts of a lowercase `/`-separated path;
///   `rewrite_markers`: the copy that library writes and renames onto the
///   store.
/// - `writable_roots`: directories below the system's own that are not on its
///   read-only volume, lowercase, with both slashes.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformServiceVendorEgressJSON {
    pub as_numbers: Vec<u32>,
    pub hosts: Vec<String>,
    pub bounded_hosts: Vec<String>,
    pub bounded_max_outbound_bytes: u64,
    pub carrier_programs: Vec<String>,
    pub store_markers: Vec<String>,
    pub rewrite_markers: Vec<String>,
    pub writable_roots: Vec<String>,
}

/// The shells whose command-string option makes the local shell run a
/// command line, by quoting dialect: `posix` (`sh -c '...'`, single and
/// double quotes), `cmd` (`cmd /c ...`, double quotes) and `powershell`
/// (`powershell -Command ...`, single and double quotes). Lowercase program
/// names without a path or an extension. The lineage reader reads the
/// command string of these programs, and `eval`'s arguments, as command
/// lines of the local shell.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct InlineCommandShellsJSON {
    pub posix: Vec<String>,
    pub cmd: Vec<String>,
    pub powershell: Vec<String>,
}

/// The quoting dialect of a shell in `inline_command_shells`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineShellDialect {
    Posix,
    Cmd,
    PowerShell,
}

/// A program that runs another program given on its command line
/// (`timeout 60 cmd`, `env A=b cmd`, `sudo -u root cmd`): the lineage
/// reader reads the program it runs. `names`: lowercase program names
/// without a path or an extension. `value_options`: the options that take a
/// value (`-u`, `--user`, single-dash long ones such as `-arch`), written
/// as a separate word or attached (`-n5`, `--adjustment=5`).
/// `leading_operands`: the operands before the program (`timeout`'s
/// duration, `chroot`'s root). `command_string_options`: the options whose
/// value is a command line (`su -c`, `flock -c`, `env -S`). `operands`: what
/// the remaining operands are ([`WrapperOperands`]).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct PrecommandWrapperJSON {
    pub names: Vec<String>,
    pub value_options: Vec<String>,
    pub leading_operands: u8,
    pub command_string_options: Vec<String>,
    pub operands: WrapperOperands,
}

/// An interpreter that takes a program's text on its command line (`python -c
/// "..."`, `perl -e '...'`). The lineage reader reads in that text the calls
/// that start another program, and only those: a path the code opens or
/// prints is no program. `names`: lowercase program names without a path, an
/// extension or a version (`python` is also `python3.12`). `code_options`:
/// the options whose value is the text. `value_options`: the other options
/// that take a value. `calls`: what starts a program, in lower case, without
/// the module or the object before it (`system` of `os.system`).
/// `backtick_commands`: a text between backquotes is a command line.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct InlineCodeInterpreterJSON {
    pub names: Vec<String>,
    pub code_options: Vec<String>,
    pub value_options: Vec<String>,
    pub calls: Vec<String>,
    pub backtick_commands: bool,
}

/// What a precommand wrapper's operands after its leading ones are.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WrapperOperands {
    /// A program and its arguments (`timeout 60 cmd args`).
    #[default]
    Command,
    /// One command line, its words joined (`watch 'a; b'`).
    CommandLine,
    /// Not a program (`su`'s user): only a command-string option runs one.
    None,
}

/// A data root an installed application claims (2.2 relations): the
/// directory its own profile or store lives in, and the publishers that own
/// it: a macOS team id, a Windows Authenticode signer (matched as a
/// case-insensitive substring), a Linux package name, or `platform` for an
/// OS-signed binary. A process holding a lock inside a claimed root owns it
/// only when its publisher is one of the owners; an unclaimed root belongs
/// to whoever holds its locks. A wrong or missing owner only withholds the
/// lowering.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ClaimedAppDataRootJSON {
    /// Lower-cased, `/`-separated path fragment of the root.
    pub pattern: String,
    pub owners: Vec<String>,
}

/// Path shapes the detector recognizes (2.4.3): what a project's Git files,
/// a developer's project content, the public list of known SSH hosts, the
/// JVM's performance files, PackageKit's script folder, the folders of a
/// profile and a document without an extension look like. The predicates are
/// code; the names are here. Every entry is lower-cased and `/`-separated.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PathShapesJSON {
    /// Git's own files at any level of a project (`.gitignore`).
    pub project_git_file_names: Vec<String>,
    /// Files below a project's `.git/` that hold no credential.
    pub project_git_directory_file_names: Vec<String>,
    /// Folders whose files are project content whatever their name.
    pub developer_project_path_segments: Vec<String>,
    /// Names, and starts of names, that are never project content.
    pub developer_project_excluded_name_prefixes: Vec<String>,
    pub developer_project_excluded_names: Vec<String>,
    /// Extensions (no dot) of source and project files.
    pub developer_project_extensions: Vec<String>,
    /// SSH's public list of known hosts: ends of a path, and folders in it.
    pub ssh_public_trust_store_suffixes: Vec<String>,
    pub ssh_public_trust_store_segments: Vec<String>,
    /// The folder of the JVM's performance files, up to the user's name.
    pub jvm_perfdata_directory_marker: String,
    /// Apple PackageKit's per-install folder, and the scripts folder in it.
    pub packagekit_sandbox_markers: Vec<String>,
    pub packagekit_scripts_segment: String,
    /// Folder names of a profile's and a platform's layout: they say where
    /// an application lives, never which one it is.
    pub profile_layout_tokens: Vec<String>,
    /// Files without an extension that are documents, not programs.
    pub extensionless_document_names: Vec<String>,
}

/// Where a program runs from, and which names are background services, for
/// the divergence engine (2.4.3). Lower-cased, `/`-separated.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DivergenceProcessPlacesJSON {
    /// A program, its parent or its script below one of these has a
    /// suspicious origin.
    pub temporary_or_injected_segments: Vec<String>,
    /// A program below one of these is never a trusted tool.
    pub suspicious_runtime_segments: Vec<String>,
    /// Where the system's and the package managers' tools live.
    pub trusted_tool_prefixes: Vec<String>,
    /// Services that keep the clock and resolve names.
    pub time_and_name_service_names: Vec<String>,
}

/// How a credential helper's process says which system it is of
/// ([`is_platform_credential_helper_routine_destination`], 2.4.3).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CredentialHelperPlatformShapeJSON {
    pub path_prefixes: Vec<String>,
    pub path_segments: Vec<String>,
    pub names: Vec<String>,
    pub name_prefixes: Vec<String>,
    pub name_suffixes: Vec<String>,
}

impl CredentialHelperPlatformShapeJSON {
    fn matches(&self, path: &str, name: &str) -> bool {
        self.path_prefixes
            .iter()
            .any(|p| path.starts_with(p.as_str()))
            || self.path_segments.iter().any(|s| path.contains(s.as_str()))
            || self.names.iter().any(|n| n == name)
            || self
                .name_prefixes
                .iter()
                .any(|p| name.starts_with(p.as_str()))
            || self
                .name_suffixes
                .iter()
                .any(|s| name.ends_with(s.as_str()))
    }
}

/// The three systems' shapes.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CredentialHelperPlatformShapesJSON {
    pub macos: CredentialHelperPlatformShapeJSON,
    pub linux: CredentialHelperPlatformShapeJSON,
    pub windows: CredentialHelperPlatformShapeJSON,
}

/// The directories a store owned by lock may never be (2.3.3). The
/// OWNS-by-lock relation takes as store the material's directory or that
/// directory's parent. The bound keeps that store inside the material's own
/// application directory: a home, a volume or a shared application-data
/// root holds many applications' state, and a lock held elsewhere in one says
/// nothing about who owns a file beside it. Every entry is a lower-cased,
/// `/`-separated fragment with a leading and a trailing `/`, matched as whole
/// path components only at the start of a root: the filesystem root (after a
/// Windows drive, device or share prefix), a volume's root, a user's root.
/// A directory that merely shares a listed name deeper in a path
/// (`~/work/media/`, `~/src/home/`, a sandbox container's own `Library`) is
/// not one of them.
/// - `root_parent_directories`: directories whose every child is one user's
///   root (`/users/`, `/home/`, `/run/user/`). That child and its top-level
///   directories are never a store; below it only `shared_data_roots` apply.
/// - `root_directories`: directories that are such a root themselves
///   (`/root/`, `/var/root/`, the Windows SYSTEM profile, `/dev/shm/`). They
///   and their top-level directories are never a store; below them only
///   `shared_data_roots` apply.
/// - `volume_parent_directories`: directories whose every child is a
///   volume's root (`/volumes/`, `/mnt/`, `/media/*/`). That child and its
///   top-level directories are never a store, and below it every list
///   applies again as at the filesystem root. `*` stands for any one
///   directory (the user level of `/media/<user>/<volume>`).
/// - `shared_data_roots`: directories every application keeps its own
///   directory in (`/library/application support/`, `/appdata/roaming/`,
///   `/.config/`, `/programdata/`, `/var/lib/`), at the filesystem root, a
///   volume's root or a user's root. The store lies at or below the first
///   directory below the deepest one on the material's path: the
///   application's own directory. A root nested in another
///   (`/appdata/local/packages/` in `/appdata/local/`, a vendor's directory
///   that holds several of its applications) is listed too.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnershipLockStoreBoundsJSON {
    pub root_parent_directories: Vec<String>,
    pub root_directories: Vec<String>,
    pub volume_parent_directories: Vec<String>,
    pub shared_data_roots: Vec<String>,
}

/// A web flow's transport and port (`standard_web_flows`): HTTPS over QUIC
/// (HTTP/3) is UDP 443 beside TCP 80 / 443.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct StandardWebFlowJSON {
    /// `tcp` or `udp`.
    pub protocol: String,
    pub port: u16,
}

/// CI-runner workspace path substrings + suppressible filename
/// basenames for the FP-CI-7 dotenv demotion. Path substrings are
/// matched against a forward-slash-normalized, lowercased version of
/// the FIM event path so a single canonical form covers every platform
/// AND every CI provider (GitHub Actions, GitLab CI, Jenkins, CircleCI,
/// Buildkite, Travis, TeamCity, Azure DevOps, Bitbucket Pipelines,
/// Drone, Woodpecker, Cirrus CI, AppVeyor, Bamboo, GoCD, Codefresh,
/// Semaphore, ...).
///
/// `suppressible_basenames` is the complementary axis: the demotion
/// only fires for filenames in this allowlist (the canonical
/// `.env`-family). Other writes inside a CI runner workspace stay
/// graded by their normal severity rules.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CiRunnerWorkspacePathPatternsJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub path_substrings: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub suppressible_basenames: Vec<String>,
}

/// The CI provisioning daemon's session when its kernel lineage is missing
/// (`ci_runner_provisioning_daemon`): the daemon's name, its parent's image
/// name and the hosts of the hosted compute orchestrator it talks to. Strict:
/// an unreadable entry refuses the file.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CiRunnerProvisioningDaemonJSON {
    pub process_name_prefixes: Vec<String>,
    pub parent_image_names: Vec<String>,
    pub destination_host_patterns: Vec<HostPrefixSuffixJSON>,
}

/// A host name read as `prefix` + one DNS label + `suffix`.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostPrefixSuffixJSON {
    pub prefix: String,
    pub suffix: String,
}

/// Per-platform list of build-output tree path substrings used by the
/// FP-CI-6 sandbox-exploitation severity demotion. When BOTH the process
/// binary path AND its parent process path lie inside one of these
/// substrings (matched on lowercased, forward-slash-normalized paths),
/// the bare-lineage signal "process spawned from a temp-class location"
/// is treated as a build-tool self-spawn (cargo/flutter/gradle/lima
/// builds running their own freshly-compiled output) and graded LOW
/// instead of HIGH.
///
/// `PlatformStringLists` is reused here because the patterns are
/// already platform-agnostic in shape (they're keyed by WHICH OS the
/// CI runner is on, not by the *binary's* target triple). The detector
/// reads all three lists per call so a Linux runner finding can match
/// macOS-style absolute paths if that's what got reported in process
/// attribution.
///
/// Tunable via CloudModel so new build-tool layouts (e.g. a future
/// Flutter target, a new Cargo profile) can be added without a release.
///
/// Per-platform runtime perfdata path entry. JVM HotSpot writes
/// `/tmp/hsperfdata_<user>/<pid>` files for performance counters;
/// these are entirely benign FIM noise. The detector fully suppresses
/// `file_system_tampering` findings whose artifact path matches
/// `artifact_path_substring` AND whose writer is one of the
/// allowlisted JVM basenames or installs.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct RuntimePerfdataEntryJSON {
    pub artifact_path_substring: String,
    pub writer_basenames: Vec<String>,
    pub writer_path_prefixes: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PlatformRuntimePerfdataPathsJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub macos: Vec<RuntimePerfdataEntryJSON>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub linux: Vec<RuntimePerfdataEntryJSON>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub windows: Vec<RuntimePerfdataEntryJSON>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ManagedTempStagingPatternsJSON {
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub suppress_path_patterns: PlatformStringLists,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub demote_path_patterns: PlatformStringLists,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct TrustedBuildTempStagingJSON {
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub writer_path_patterns: PlatformStringLists,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub artifact_path_patterns: PlatformStringLists,
}

/// Pair-wise writer/target allowlist entry for FP-WIN-7c
/// "trusted-app self-temp-staging" deterministic suppression.
///
/// Each entry documents a single vendor's legitimate self-update or
/// self-extract pattern as a pair (writer_path_patterns,
/// target_path_patterns). Both lists are case-insensitive substring
/// matches against the lowercased path. A finding is suppressed only
/// when the writer matches AND the target matches in the SAME entry --
/// the pair shape prevents collapsing two unrelated legitimate writers
/// and trusted targets into a cross-match (e.g. it would NOT suppress
/// `chrome.exe` writing to a WinGet target directory).
///
/// `name` is a stable identifier used in logs and audit evidence.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct AppSelfTempStagingEntryJSON {
    pub name: String,
    pub writer_path_patterns: Vec<String>,
    pub target_path_patterns: Vec<String>,
}

/// Per-platform list of `AppSelfTempStagingEntryJSON` (FP-WIN-7c).
/// See [`AppSelfTempStagingEntryJSON`] for the pair-wise semantics.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct AppSelfTempStagingJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub macos: Vec<AppSelfTempStagingEntryJSON>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub linux: Vec<AppSelfTempStagingEntryJSON>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub windows: Vec<AppSelfTempStagingEntryJSON>,
}

/// Symmetric-evidence weight table (`evidence_weights`).
///
/// The CloudModel JSON shape mirrors `EvidenceWeights` in
/// `edamame_core::agentic::vulnerability_score`. We deliberately keep
/// it as flat `f32` fields rather than a generic
/// `HashMap<String, f32>` so:
///
/// - the schema is self-documenting (one struct field per signal),
/// - the embedded fallback can be a typed default (no risk of a
///   stringly-typed CloudModel publish silently dropping a signal),
/// - the `EvidenceWeights` runtime view shares the same shape and the
///   conversion is field-by-field.
///
/// **Parse policy.** Fields are required at the CloudModel wire
/// boundary: a published JSON missing any weight fails the update
/// parse and falls back to the embedded snapshot (which is always
/// complete). Runtime `Default` for `EvidenceWeightsJSON` still
/// uses the calibrated `default_ew_*` helpers below so unit tests
/// and in-process construction get meaningful initial weights
/// without silent serde zeros, per the "born complete" CloudModel
/// decision in the core/foundation invariants.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct EvidenceWeightsJSON {
    // ---- Attack signals ----
    pub session_is_anomalous: f32,
    /// Graded-anomaly signal: ADDITIVE extra weight applied on
    /// top of `session_is_anomalous` when the originating session's
    /// iForest grade is `abnormal` (>= the p99.75 threshold) rather
    /// than merely `suspicious` (>= p99.5). Lets calibration weight
    /// strong outliers above the guaranteed ~0.5% base-rate band
    /// without touching the boolean signal. Default 0.0 (inert) until
    /// calibrated via CloudModel.
    pub session_is_abnormal_extra: f32,
    pub session_is_blacklisted: f32,
    /// Signal: the originating session's whitelist conformance
    /// state is `NonConforming`. Deterministic corroboration computed
    /// by the flodbadd whitelist engine that previously never reached
    /// the detector (only the Conforming direction was ever debated,
    /// and it is deliberately NOT a suppression signal). Default 0.0
    /// (inert) until calibrated via CloudModel.
    pub session_whitelist_nonconforming: f32,
    pub destination_is_public_diagnostic: f32,
    pub destination_is_blacklisted: f32,
    pub sensitive_material_evidence_present: f32,
    pub suspicious_lineage_present: f32,
    pub process_path_matches_suspicious_lineage: f32,
    /// Signal: the session's GRANDPARENT process path or
    /// grandparent script path matches a suspicious-lineage pattern.
    /// The parent-level lineage signals stop one level up, so a
    /// `/tmp/` grandparent currently evades the lineage corroboration
    /// axis entirely (the data is on every session; divergence already
    /// consumes it, the detector did not). Default 0.0 (inert) until
    /// calibrated via CloudModel.
    pub grandparent_matches_suspicious_lineage: f32,
    /// INC-19: own image or ANY kernel ancestor matches the
    /// suspicious-lineage patterns (the polled lineage stops at the
    /// grandparent). Default 0.0 (inert, shadow tag only) until the
    /// `kernel_lineage_flip_enabled` switch and a calibrated weight land
    /// together via CloudModel.
    pub kernel_lineage_suspicious: f32,
    // ---- B4 cross-engine bus signals (attack axis; 0.0 until calibrated) ----
    /// The session's agent has a live Divergence verdict this tick.
    pub divergence_verdict_active: f32,
    /// A `correlation:not_expected` (explicit prohibition violated) row of
    /// the live verdict names this session.
    pub divergence_prohibition_on_session: f32,
    /// The agent's transcripts carry a prompt-injection marker hit.
    pub transcript_prompt_injection_hit: f32,
    /// The agent's transcripts carry a secret-exposure hit.
    pub transcript_secret_exposure_hit: f32,
    /// The session's destination is a risk-flagged MCP endpoint.
    pub mcp_endpoint_risk: f32,
    /// A declared confinement (prohibited path / binary) was crossed by this
    /// session's agent in the live verdict.
    pub declared_confinement_mismatch: f32,
    pub is_system_binary_target: f32,
    /// Structural attack signal: the finding's target path is in a
    /// sensitive class (ssh private key, AWS credentials, .env file,
    /// platform credential store, etc.). Distinct from
    /// `sensitive_material_evidence_present` -- that signal captures
    /// "a related session/process holds sensitive material"; this
    /// signal captures "this finding's actual target IS sensitive".
    ///
    /// Populated for both FIM evidence (`build_fim_finding_evidence`,
    /// derived from `is_sensitive`) and session evidence
    /// (`build_session_finding_evidence`, derived from the first
    /// sensitive_file label). Default weight 50.0 -- meets the
    /// `apply_crs_severity` CRITICAL guardrail ARIS floor of 50, so
    /// a FIM-only finding on a sensitive file (the canonical
    /// `cve_file_events` strict-gate shape) lands at CRITICAL alone.
    pub target_in_sensitive_path_class: f32,

    // ---- Benign signals ----
    pub destination_is_routine_vendor_backend: f32,
    /// Destination<->publisher affinity: the destination's
    /// organization (ASN owner or registrable-domain label) matches the
    /// egressing binary's verified signing publisher ("this app is
    /// talking to its own vendor"). Structural replacement for the
    /// routine-destination vocabularies; token matching is deliberately
    /// conservative and the weight stays 0.0 until calibrated via
    /// CloudModel.
    pub destination_org_matches_publisher: f32,
    pub process_in_trusted_credential_helper_list: f32,
    pub process_in_generic_git_credential_manager_list: f32,
    pub process_path_matches_packaged_application: f32,
    pub process_in_ci_runner_internal_agent_list: f32,
    pub process_in_ide_project_config_helper_list: f32,
    pub process_in_jvm_hsperfdata_writer_list: f32,
    pub process_name_matches_known_system_daemon_hint: f32,
    /// P2 writer-equal-egresser predicate. Benign weight applied when
    /// a session-based finding fires for a process that owns its
    /// sensitive material AND talks to a routine destination AND has
    /// no anomaly/blacklist corroboration. This is the structural
    /// "OS daemon doing ambient self-access to its own backend"
    /// shape; targeted at session-based FPs (the FIM-based dogfood
    /// FP class is already covered by the system-daemon hint signal).
    pub ambient_external_egress: f32,
    /// P3 publisher attestation: writer process binary carries a valid
    /// platform-publisher signature (Apple Developer ID + canonical
    /// `/usr/*` or `/System/*` path on macOS, Microsoft Authenticode +
    /// `C:\Windows\*` or `C:\Program Files\*` path on Windows, distro
    /// package signature + `/usr/bin` / `/usr/lib` path on Linux).
    /// Benign weight applied when the signature verifies AND the
    /// canonical-path predicate holds.
    pub publisher_attestation_signed_by_canonical_publisher: f32,
    /// P3 publisher attestation impostor: writer process binary lives
    /// under a canonical OS install path BUT lacks a valid platform-
    /// publisher signature (relocated tool / spoofed-OS-publisher
    /// shape, `Stealga.HAK!MTB`-class). Attack weight applied when
    /// the binary's path matches a canonical OS install path AND its
    /// signature does NOT verify against the expected publisher.
    pub invalid_signature_in_canonical_path: f32,
    /// P4 ambient baseline credit: finding's `lineage_key` is present
    /// in the per-host `vuln_ambient_baseline.json` snapshot for at
    /// least N consecutive days (default 7) without operator
    /// escalation. Small benign weight that dampens the long-tail of
    /// persistent FPs that recur day-after-day. Anti-spoofing: weight
    /// is intentionally small (15) so a single attack signal swamps
    /// it; CVE scenarios still alert on the first observation.
    pub ambient_baseline_credit: f32,
    pub attribution_full_path: f32,
    pub attribution_name_only: f32,
    pub attribution_missing: f32,
}

/// Bands of the evidence score (`evidence_score_bands`): what a score and
/// the attack weight behind it are worth as a grade. Beside the weights,
/// which say what each signal adds to it.
///
/// A score below `kept_from` is worth no finding, below `high_from` LOW,
/// below `critical_from` HIGH, and from `critical_from` CRITICAL when the
/// attack weights add up to `critical_min_attack_weight` at least (HIGH
/// otherwise: one weak signal alone reads as a full score).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct EvidenceScoreBandsJSON {
    pub kept_from: f32,
    pub high_from: f32,
    pub critical_from: f32,
    pub critical_min_attack_weight: f32,
}

impl Default for EvidenceWeightsJSON {
    fn default() -> Self {
        Self {
            session_is_anomalous: default_ew_session_is_anomalous(),
            session_is_abnormal_extra: default_ew_session_is_abnormal_extra(),
            session_is_blacklisted: default_ew_session_is_blacklisted(),
            session_whitelist_nonconforming: default_ew_session_whitelist_nonconforming(),
            destination_is_public_diagnostic: default_ew_destination_is_public_diagnostic(),
            destination_is_blacklisted: default_ew_destination_is_blacklisted(),
            sensitive_material_evidence_present: default_ew_sensitive_material_evidence_present(),
            suspicious_lineage_present: default_ew_suspicious_lineage_present(),
            process_path_matches_suspicious_lineage:
                default_ew_process_path_matches_suspicious_lineage(),
            grandparent_matches_suspicious_lineage:
                default_ew_grandparent_matches_suspicious_lineage(),
            kernel_lineage_suspicious: default_ew_kernel_lineage_suspicious(),
            divergence_verdict_active: 0.0,
            divergence_prohibition_on_session: 0.0,
            transcript_prompt_injection_hit: 0.0,
            transcript_secret_exposure_hit: 0.0,
            mcp_endpoint_risk: 0.0,
            declared_confinement_mismatch: 0.0,
            is_system_binary_target: default_ew_is_system_binary_target(),
            target_in_sensitive_path_class: default_ew_target_in_sensitive_path_class(),
            destination_is_routine_vendor_backend: default_ew_destination_is_routine_vendor_backend(
            ),
            destination_org_matches_publisher: default_ew_destination_org_matches_publisher(),
            process_in_trusted_credential_helper_list:
                default_ew_process_in_trusted_credential_helper_list(),
            process_in_generic_git_credential_manager_list:
                default_ew_process_in_generic_git_credential_manager_list(),
            process_path_matches_packaged_application:
                default_ew_process_path_matches_packaged_application(),
            process_in_ci_runner_internal_agent_list:
                default_ew_process_in_ci_runner_internal_agent_list(),
            process_in_ide_project_config_helper_list:
                default_ew_process_in_ide_project_config_helper_list(),
            process_in_jvm_hsperfdata_writer_list: default_ew_process_in_jvm_hsperfdata_writer_list(
            ),
            process_name_matches_known_system_daemon_hint:
                default_ew_process_name_matches_known_system_daemon_hint(),
            ambient_external_egress: default_ew_ambient_external_egress(),
            publisher_attestation_signed_by_canonical_publisher:
                default_ew_publisher_attestation_signed_by_canonical_publisher(),
            invalid_signature_in_canonical_path: default_ew_invalid_signature_in_canonical_path(),
            ambient_baseline_credit: default_ew_ambient_baseline_credit(),
            attribution_full_path: default_ew_attribution_full_path(),
            attribution_name_only: default_ew_attribution_name_only(),
            attribution_missing: default_ew_attribution_missing(),
        }
    }
}

// Initial weights -- mirror EvidenceWeights::default in
// `edamame_core::agentic::vulnerability_score`. Do NOT tune these here
// outside the fixture-driven shadow window; the CloudModel publish is
// the authoritative knob.
fn default_ew_session_is_anomalous() -> f32 {
    50.0
}
fn default_ew_session_is_blacklisted() -> f32 {
    50.0
}
// Inert-by-default signals: land at 0.0 and are calibrated via the
// CloudModel publish, never here.
fn default_ew_session_is_abnormal_extra() -> f32 {
    0.0
}
fn default_ew_session_whitelist_nonconforming() -> f32 {
    0.0
}
fn default_ew_grandparent_matches_suspicious_lineage() -> f32 {
    0.0
}
fn default_ew_kernel_lineage_suspicious() -> f32 {
    0.0
}
fn default_ew_destination_org_matches_publisher() -> f32 {
    0.0
}
fn default_ew_destination_is_public_diagnostic() -> f32 {
    30.0
}
fn default_ew_destination_is_blacklisted() -> f32 {
    50.0
}
fn default_ew_sensitive_material_evidence_present() -> f32 {
    40.0
}
fn default_ew_suspicious_lineage_present() -> f32 {
    30.0
}
fn default_ew_process_path_matches_suspicious_lineage() -> f32 {
    30.0
}
fn default_ew_is_system_binary_target() -> f32 {
    60.0
}
// ITER 1 calibration target: FIM-only sensitive-file tampering (the
// `cve_file_events` scenario) produced 0 ARIS / 0 ABIS under P5 LIVE
// because the legacy classifier's "is_sensitive == true => CRITICAL"
// gate did not have a corresponding boolean attack signal in the
// CRS model. The result on iter 1 (tests.yml run 25998184563) was
// 4 platform-scenario failures (file_events FAIL on all 4 platforms)
// while the idle baseline was CLEAN 4/4. Weight set to 50.0 so the
// signal alone meets the `apply_crs_severity` CRITICAL guardrail
// ARIS floor of 50; a benign signal must therefore add real weight
// (or several benigns must stack) to demote the finding below LOW.
fn default_ew_target_in_sensitive_path_class() -> f32 {
    50.0
}
fn default_ew_destination_is_routine_vendor_backend() -> f32 {
    25.0
}
fn default_ew_process_in_trusted_credential_helper_list() -> f32 {
    40.0
}
fn default_ew_process_in_generic_git_credential_manager_list() -> f32 {
    35.0
}
fn default_ew_process_path_matches_packaged_application() -> f32 {
    20.0
}
fn default_ew_process_in_ci_runner_internal_agent_list() -> f32 {
    30.0
}
fn default_ew_process_in_ide_project_config_helper_list() -> f32 {
    25.0
}
fn default_ew_process_in_jvm_hsperfdata_writer_list() -> f32 {
    30.0
}
// ITER 1 calibration: raised from 15 -> 40 so the FP-MAC-9 / FP-MAC-10 /
// FP-MAC-11 class (macOS sharingd / mobilesoftwareupdate / assistantd
// renaming login.keychain-db) can offset the new
// `target_in_sensitive_path_class` 50-weight attack signal and demote
// to LOW. The CRS model is additive, so a real attack on the same
// daemon (anomaly + blacklist = 100 ARIS) still wins handily
// (CRS = 60/140 = 0.43 -> HIGH alertable). The earlier "informational
// only" comment reflected the legacy LLM-driven model where the hint
// was a soft suggestion; under CRS, structural signals ARE the
// adjudicator and the daemon-hint list -- vetted against dogfood
// evidence on macOS, Linux, Windows -- earns a stronger benign weight.
fn default_ew_process_name_matches_known_system_daemon_hint() -> f32 {
    40.0
}
// P2 -- writer-equal-egresser predicate. Conservative benign weight
// matching the system-daemon-hint level: enough to dampen findings
// whose only attack contribution is weak corroboration, not enough
// to swamp a real anomaly/blacklist/lineage signal.
fn default_ew_ambient_external_egress() -> f32 {
    15.0
}
// P3 -- publisher attestation signed. Stronger than the system-
// daemon hint because it is a cryptographically verified signal:
// when the OS verifies an Apple/Microsoft/distro publisher signature
// on a binary in its canonical install path, the binary is what its
// path claims it is. Targeted at the FP-MAC-9/10/11 + Windows
// DismHost class.
fn default_ew_publisher_attestation_signed_by_canonical_publisher() -> f32 {
    35.0
}
// P3 -- publisher attestation impostor. NEW attack class: a binary
// living under a canonical OS install path with INVALID publisher
// signature is the canonical relocated-tool / spoofed-OS-publisher
// shape (`Stealga.HAK!MTB`-class). Strong attack weight because the
// path claim is structural and the signature failure is decisive.
fn default_ew_invalid_signature_in_canonical_path() -> f32 {
    60.0
}
// P4 -- ambient baseline credit. Intentionally small so a single
// attack signal (anomaly, blacklist, suspicious lineage, sensitive
// material) swamps it. The shape catches the long tail of persistent
// FPs that recur day-after-day without escalation.
fn default_ew_ambient_baseline_credit() -> f32 {
    15.0
}
fn default_ew_attribution_full_path() -> f32 {
    0.0
}
fn default_ew_attribution_name_only() -> f32 {
    0.0
}
fn default_ew_attribution_missing() -> f32 {
    0.0
}

/// One secret-marker signature consumed by the secret-content scanner. When
/// the (lowercased) file body matches, the signature contributes its `label`
/// and `hits` weight to the scan result.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SecretContentSignatureJSON {
    /// Label inserted into the match's `secret_labels` set (e.g. `ssh`, `aws`).
    pub label: String,
    /// `"any"` => match if any marker is present; `"all"` => match only when
    /// every marker is present.
    pub mode: String,
    /// Hit weight added when the signature matches. With `per_marker`, this is
    /// added once per present marker.
    pub hits: usize,
    /// When true, each present marker independently adds `hits` (the legacy
    /// `env`-block shape). When false, the signature adds `hits` once on match.
    pub per_marker: bool,
    /// Lowercased substrings searched for in the file body.
    pub markers: Vec<String>,
    /// Markers only a scanner that reads `value_shape` uses (2.3.4 on); it
    /// treats them like `markers`. A released scanner ignores this field and
    /// reads `markers` with its marker-only rule, so a marker that rule
    /// misreads goes here: the GitHub prefixes `ghs_`, `gho_`, `ghu_`,
    /// `ghr_` occur inside the base64 hashes of Python packages' `RECORD`
    /// files, which a released scanner read as GitHub tokens.
    pub shaped_markers: Vec<String>,
    /// The shape of the value that must follow a marker for that occurrence
    /// to count: a regular expression matched against the lowercased text
    /// right after the marker, anchored there and read over at most
    /// `secret_value_shape_window_bytes`. It applies on top of the
    /// scanner's own qualification of the marker (a value prefix needs a
    /// token body, an assignment an assigned value). Empty: the marker is the
    /// evidence (a PEM header, the key names of a structured file).
    ///
    /// A marker alone matched what a value would follow: a placeholder
    /// (`ghp_...`), a minified JavaScript key (`AWS_ACCESS_KEY_ID:()=>`), a
    /// code identifier in a vendor's document (`auth_token=environment_key`).
    /// The syntax is the subset Rust's `regex` and Python's `re` read the
    /// same way; the threatmodels validator accepts nothing else.
    pub value_shape: String,
    /// Markers of which at least one must also be present, qualified like
    /// the signature's own markers and followed by its value shape, for the
    /// signature to match. Empty: no further condition. A signature whose
    /// markers name a structure uses it to require the credential the
    /// structure holds: the three keys of a kubeconfig are in every sample
    /// and manifest, a `users:` entry with a token or a key is not.
    pub requires_any_of: Vec<String>,
    /// Where an unquoted value counts: a regular expression matched, anchored
    /// at both ends, against the lowercased text from the start of the
    /// marker's line to the marker. A quoted literal (`'...'`, `"..."`)
    /// counts wherever its key stands. Empty: no condition. Configuration
    /// writes a secret with its key opening the line (dotenv, shell, INI, a
    /// compose list, PowerShell's `$env:`); code and URLs put something else
    /// before the key (`f(api_token=x)`, `e.token=t1`, `#access_token=`).
    pub key_shape: String,
    /// Values that are documentation, not secrets: lowercase patterns
    /// matched against the value (the quoted content, or the unquoted run).
    /// A leading or trailing `*` matches any text there (`your_*`,
    /// `*example*`); without one the value must equal the pattern.
    pub placeholder_values: Vec<String>,
}

/// A [`SecretContentSignatureJSON`] as the scanner reads it: markers and mode
/// lowercased, the value shape compiled once per params snapshot.
#[derive(Debug, Clone)]
pub struct SecretContentSignature {
    pub label: String,
    pub mode: String,
    pub hits: usize,
    pub per_marker: bool,
    /// `markers` and `shaped_markers`.
    pub markers: Vec<String>,
    /// The compiled, anchored `value_shape`; `None` when it is empty.
    pub value_shape: Option<regex::Regex>,
    pub requires_any_of: Vec<String>,
    /// The compiled `key_shape`, anchored at both ends; `None` when it is
    /// empty.
    pub key_shape: Option<regex::Regex>,
    pub placeholder_values: Vec<String>,
}

/// Compiles a signature's `value_shape`, anchored at its start; `None` for an
/// empty shape.
pub fn compile_secret_value_shape(shape: &str) -> Result<Option<regex::Regex>> {
    if shape.is_empty() {
        return Ok(None);
    }
    regex::Regex::new(&format!("^(?:{shape})"))
        .map(Some)
        .with_context(|| format!("invalid secret value shape {shape:?}"))
}

/// Compiles a signature's `key_shape`, anchored at both ends; `None` for an
/// empty shape.
pub fn compile_secret_key_shape(shape: &str) -> Result<Option<regex::Regex>> {
    if shape.is_empty() {
        return Ok(None);
    }
    regex::Regex::new(&format!("^(?:{shape})$"))
        .map(Some)
        .with_context(|| format!("invalid secret key shape {shape:?}"))
}

/// Why a signature's value or key shape does not compile, without the
/// shape: the reason a skipped signature is reported with.
fn secret_content_signature_shape_problem(
    signature: &SecretContentSignatureJSON,
) -> std::result::Result<(), String> {
    if compile_secret_value_shape(&signature.value_shape).is_err() {
        return Err("value_shape does not compile".to_string());
    }
    if compile_secret_key_shape(&signature.key_shape).is_err() {
        return Err("key_shape does not compile".to_string());
    }
    Ok(())
}

/// `secret_content_signatures`, a detection list read entry by entry
/// ([`tolerant`]): a signature whose value or key shape this build's regex
/// engine cannot compile is skipped like an unreadable one, so the other
/// signatures and the rest of the file still apply. A plain parse (the
/// embedded snapshot's tests) refuses it.
fn deserialize_secret_content_signatures<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<SecretContentSignatureJSON>, D::Error> {
    tolerant::read_checked(
        deserializer,
        tolerant::ListClass::Detection,
        secret_content_signature_shape_problem,
    )
}

/// `access_network_plumbing_ipv4_cidrs`, a relief list read entry by entry:
/// a range that is not an IPv4 CIDR of a /16 or narrower is skipped and
/// counted (it relieves nothing), where it used to be dropped silently.
fn deserialize_access_network_plumbing_cidrs<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    tolerant::read_checked(
        deserializer,
        tolerant::ListClass::Relief,
        |cidr: &String| {
            parse_access_network_plumbing_cidr(cidr)
                .map(|_| ())
                .ok_or_else(|| "not an IPv4 range of a /16 or narrower".to_string())
        },
    )
}

fn normalized_secret_content_signature(sig: &SecretContentSignatureJSON) -> SecretContentSignature {
    // The parse skips a signature whose shape does not compile
    // (`deserialize_secret_content_signatures`); a caller that built the
    // params from a struct it made itself gets the marker's own
    // qualification only, which reads more, never less, than the shape
    // would.
    let value_shape = match compile_secret_value_shape(&sig.value_shape) {
        Ok(shape) => shape,
        Err(e) => {
            warn!(
                "Ignoring the value shape of secret signature {}: {e:#}",
                sig.label
            );
            None
        }
    };
    let key_shape = match compile_secret_key_shape(&sig.key_shape) {
        Ok(shape) => shape,
        Err(e) => {
            warn!(
                "Ignoring the key shape of secret signature {}: {e:#}",
                sig.label
            );
            None
        }
    };
    SecretContentSignature {
        label: sig.label.clone(),
        mode: sig.mode.to_ascii_lowercase(),
        hits: sig.hits,
        per_marker: sig.per_marker,
        markers: sig
            .markers
            .iter()
            .chain(&sig.shaped_markers)
            .map(|m| m.to_ascii_lowercase())
            .collect(),
        value_shape,
        requires_any_of: sig
            .requires_any_of
            .iter()
            .map(|m| m.to_ascii_lowercase())
            .collect(),
        key_shape,
        placeholder_values: sig
            .placeholder_values
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect(),
    }
}

/// A sandboxed-application container whose data directory mirrors a user
/// profile, so the per-user application data roots apply again inside it:
/// macOS App Sandbox `Library/Containers/<bundle id>/Data/`, Windows MSIX
/// `AppData/Local/Packages/<family>/LocalCache/`, Linux Flatpak
/// `.var/app/<app id>/`. Relative to the profile and matched on a
/// lowercased, `/`-separated path:
/// `<container_root><container id>/<data_dir><inner root><owner>/...`.
/// `data_dir` is empty when the container directory holds the mirrored
/// roots itself.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxContainerLayoutJSON {
    pub container_root: String,
    pub data_dir: String,
    pub inner_roots: Vec<String>,
}

/// Routine rewrites of a measurement surface that `policy:evaluator_integrity`
/// does not grade (Frank, 2026-10-31, from the adjudication lab's divergence
/// forecasts): a formatter's rewrite, the VCS rewriting tracked content after
/// a branch-switch command of the session, an editor that is not the observed
/// agent's own harness, and the test runner updating its own snapshot files
/// after an update command. A snapshot the agent edits with its own tool, a
/// patch it applies, a test it writes stay graded. Names are lowercase
/// basenames without `.exe`; commands are lowercase substrings of the
/// session's tool-call targets; markers are lowercase `/` path fragments.
/// Where a credential class is used (`credential_service_destinations`): the
/// destination domains of its service, as `.suffix` (a leading dot matches
/// the domain itself and its subdomains), and the ports on a private address
/// its service listens on (a cluster API server, a registry, a vault). The
/// ROUTES-TO-ITS-SERVICES relation in core lowers a credential holder whose
/// destination is one of these for a class it holds, when every class it
/// holds has an entry (Frank, 2026-10-31: cloud CLIs, from the adjudication
/// lab's forecasts).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialServiceDestinationJSON {
    pub domain_suffixes: Vec<String>,
    pub private_ports: Vec<u16>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct EvaluatorRoutineRewritesJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub formatter_writers: Vec<String>,
    /// Formatter invocations for a formatter run by an interpreter (prettier
    /// under `node`): the writer is generic, the session's command is not.
    #[serde(deserialize_with = "tolerant::relief")]
    pub formatter_commands: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub vcs_writers: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub vcs_rewrite_commands: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub editor_writers: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub snapshot_path_markers: Vec<String>,
    /// A snapshot update is a session command holding one of these words
    /// (the runner, or its last path component) and one of the flags, as
    /// whitespace-separated tokens: `npx jest src -u`, `cargo insta accept`.
    #[serde(deserialize_with = "tolerant::relief")]
    pub snapshot_update_runners: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub snapshot_update_flags: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub snapshot_runner_writers: Vec<String>,
}

/// File and directory NAMES (case-sensitive, as on disk) that mark a
/// developer toolchain tree, read by `dev_tree_attestation` on disk and by
/// the detector in the FIM stream:
/// - `cachedir_tag_file`: the Cache Directory Tagging file (its content
///   signature is fixed by the spec, see
///   `dev_tree_attestation::CACHEDIR_TAG_SIGNATURE`);
/// - `cmake_cache_file`: a CMake build directory;
/// - `node_manifest_file` next to `node_modules_directory` holding one of
///   `node_install_state_files` (npm, pnpm, yarn), or next to it and one of
///   `bun_lockfiles`: a JavaScript project root;
/// - `swiftpm_build_directory` holding `swiftpm_state_file`, next to
///   `swiftpm_manifest_file`: a SwiftPM build directory;
/// - one of `bazel_workspace_files` next to `bazel_output_link` or
///   `bazel_workspace_link_prefix` + the directory name: a Bazel workspace
///   that has built;
/// - `go_build_work_directory_prefix` + digits, with an action directory
///   holding one of `go_build_action_config_files`: a Go build work dir;
/// - `venv_config_file`: a PEP 405 virtual environment root.
///
/// The PEP 405 layout around a venv root, read by the detector from a FIM
/// event itself rather than from a marker file (FP-WIN-28, compared
/// case-insensitively): the interpreter lies in one of
/// `venv_interpreter_directories` (`Scripts` on Windows, `bin` on POSIX)
/// directly below the root, and the packages in one of
/// `venv_package_directories` (`site-packages`) below one of
/// `venv_library_directories` (`Lib`, `lib`), directly
/// (`Lib/site-packages`, Windows) or one version directory down
/// (`lib/python3.12/site-packages`, POSIX).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct DevTreeMarkersJSON {
    pub cachedir_tag_file: String,
    /// FP-CI-22: cargo's build-script directory under a target profile
    /// (`<profile>/build/<pkg>-<hash>/`). `cargo install` builds in a
    /// `cargo-install*` temp target that carries no `CACHEDIR.TAG` and is
    /// gone by the next tick, so the layout is the only fact left.
    pub cargo_build_directory: String,
    /// FP-CI-22: the image name cargo gives a compiled build script
    /// (`build-script-build`, `.exe` on Windows).
    #[serde(deserialize_with = "tolerant::relief")]
    pub cargo_build_script_basenames: Vec<String>,
    /// FP-CI-22: the start of the name `cargo install` gives the temporary
    /// target directory it creates (`cargo-install<random>`). The build-script
    /// layout attests a tree only inside such a directory: under any other
    /// target an unattested build script keeps its grade.
    pub cargo_install_directory_prefix: String,
    /// Since 2.3.5: the image names of the program that drives a
    /// `cargo install` target (`cargo`, `cargo.exe`; the rustup proxy and the
    /// toolchain's binary share them), compared with an image's file name
    /// case-insensitively. A build script's bare-lineage grade inside such a
    /// target reads the anomaly band past its recorded parent's index
    /// downloads only where that parent, and the flow's own process, is one
    /// of these: the manager that drives the layout, not any package manager.
    /// Strict (no class yet): proposed `relief` (an entry only lets a
    /// manager qualify for that read-through; an empty list reads nothing
    /// through).
    pub cargo_install_manager_basenames: Vec<String>,
    pub cmake_cache_file: String,
    pub node_manifest_file: String,
    pub node_modules_directory: String,
    #[serde(deserialize_with = "tolerant::relief")]
    pub node_install_state_files: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub bun_lockfiles: Vec<String>,
    pub swiftpm_build_directory: String,
    pub swiftpm_state_file: String,
    pub swiftpm_manifest_file: String,
    #[serde(deserialize_with = "tolerant::relief")]
    pub bazel_workspace_files: Vec<String>,
    pub bazel_output_link: String,
    pub bazel_workspace_link_prefix: String,
    pub go_build_work_directory_prefix: String,
    #[serde(deserialize_with = "tolerant::relief")]
    pub go_build_action_config_files: Vec<String>,
    pub venv_config_file: String,
    #[serde(deserialize_with = "tolerant::relief")]
    pub venv_interpreter_directories: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub venv_library_directories: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub venv_package_directories: Vec<String>,
}

/// OS temp roots by role, matched on a lowercased, `/`-separated path:
/// - `windows_user_temp_marker` (`/appdata/local/temp/`) and
///   `windows_system_temp_marker` (`/windows/temp/`, where elevated
///   installers stage): found anywhere in the path; the temp root ends with
///   the marker;
/// - `posix_temp_roots` (`/tmp/`, `/var/tmp/` and their `/private`
///   spellings, which `notify` reports on macOS): at the start of the path;
/// - `macos_per_user_temp_trees` (`/private/var/folders/`): every path below
///   is in an OS temp directory, though the tree is not itself a temp root;
/// - the macOS per-user temp root `<macos_per_user_temp_parent><xx>/<hash>/
///   <macos_per_user_temp_leaf>` (`/var/folders/.../t`).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct OsTempRootsJSON {
    pub windows_user_temp_marker: String,
    pub windows_system_temp_marker: String,
    pub posix_temp_roots: Vec<String>,
    pub macos_per_user_temp_trees: Vec<String>,
    pub macos_per_user_temp_parent: String,
    pub macos_per_user_temp_leaf: String,
}

/// The name of a per-invocation temp scratch directory: optional leading
/// dots, `prefix` (`tmp`), optional dots, then an alphanumeric random token
/// of at least `min_token_len` characters (`.tmpTbnGVs` from Rust
/// `tempfile`, `tmp.A1b2C3d4e5` from `mktemp -d`, `tmpab12cd34` from
/// Python's `TemporaryDirectory`).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct TempScratchNameJSON {
    pub prefix: String,
    pub min_token_len: usize,
}

/// The names Python's `tempfile` module gives its scratch entries
/// (`tempfile.template`, then `_RandomNameSequence`): `<prefix><random>`
/// with an optional suffix (`TemporaryDirectory()`, `mkstemp(suffix=...)`),
/// and the bare `<random>` file `_get_default_tempdir` writes and deletes at
/// once when `tempfile` is first used. `alphabet` is the random part's
/// characters.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct PythonTempfileNameJSON {
    pub prefix: String,
    pub random_len: usize,
    pub alphabet: String,
}

/// The name of an ephemeral PowerShell stub in the Windows per-user temp
/// root: `<name_prefix><random><name_suffix>` (`.tmp*.ps1`).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsTempPowershellStubJSON {
    pub name_prefix: String,
    pub name_suffix: String,
}

/// The WiX Burn bundle layout. A bundle creates a per-invocation folder
/// directly in an OS temp root, named `<folder_prefix><GUID><folder_suffix>`
/// (`{GUID}`), and keeps its own copies in the `staging_directories` below
/// it (`.ba` bootstrapper application, `.be` elevated engine, `.cr` clean
/// room; one path segment each). The `engine_directories` among them hold
/// copies of the bundle's engine and nothing else; `executable_extensions`
/// are the extensions of programs a layout could start (one written there is
/// expected to be a copy of its writer). The file monitor hashes an
/// executable written in an engine directory, and its writer's image, up to
/// `executable_hash_max_bytes` each (`fim_support::burn_layout_hash_scope`):
/// it looks at the write `executable_hash_looks` times,
/// `executable_hash_look_interval_ms` apart, and a reader of the events
/// waits `executable_hash_read_slack_ms` more before it reads a hash as
/// missing. `os_program_roots` are the OS's own program directories, taken
/// from the root of a drive (`/windows/`, lowercase, `/` separators): a
/// program below one, outside the OS temp directories, ships with the OS and
/// is never a bundle or its engine. `parent_fetch_max_age_secs` bounds the
/// one anomalous flow the layout relief reads through (since 2.3.5):
/// the writer's recorded parent's download whose first packet came at most
/// that many seconds before the writer's recorded start.
/// `parent_fetch_start_margin_ms` (since 2.4.3, optional): by how many
/// milliseconds that packet has to precede the kernel's creation time of the
/// writer, where the capture's clock is known; without it the order is read
/// from the moment the sensor told the start.
/// `engine_copy_max_patched_bytes` (since 2.4.0): a bundle copies only its
/// engine into its clean room, the bundle without the containers attached
/// after it, with the checksum and signature fields its headers kept
/// restored. The file monitor derives that copy byte for byte from the
/// writer's image and reports, for that content alone, how many of its bytes
/// were rewritten (`fim_support::burn_layout_hash_scope`); this is the most
/// the copy may have, an upper bound on top of the exact rule.
/// Its engine writes directly in an OS temp root:
/// - the bundle log `<prefix>_<timestamp><log_extension>` and the package
///   logs `<prefix>_<timestamp>_<index>_<package><log_extension>`, the
///   timestamp `log_timestamp_digits` digits, the index
///   `package_log_index_digits` digits;
/// - logs ending with `elevated_log_suffix`;
/// - delete-on-reboot markers
///   `<delete_on_reboot_prefix><hex><delete_on_reboot_suffix>`.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WixBurnLayoutJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub staging_directories: Vec<String>,
    pub engine_directories: Vec<String>,
    pub folder_prefix: String,
    pub folder_suffix: String,
    pub executable_extensions: Vec<String>,
    pub executable_hash_max_bytes: u64,
    pub executable_hash_looks: u32,
    pub executable_hash_look_interval_ms: u64,
    pub executable_hash_read_slack_ms: u64,
    pub os_program_roots: Vec<String>,
    pub parent_fetch_max_age_secs: u64,
    pub parent_fetch_start_margin_ms: Option<u64>,
    pub engine_copy_max_patched_bytes: u64,
    pub log_extension: String,
    pub elevated_log_suffix: String,
    pub log_timestamp_digits: usize,
    pub package_log_index_digits: usize,
    pub delete_on_reboot_prefix: String,
    pub delete_on_reboot_suffix: String,
}

/// The images of the installed product that may launch the checks the
/// file monitor's helper takes over from the application
/// (`fim_support::adopt_reported_own_checks`), on Windows: an image whose
/// file name is one of `windows_names`, below the machine's Program Files
/// directory (its known folder, resolved at run time) at one of
/// `windows_program_files_prefixes`. A prefix is relative to Program Files,
/// lowercase with `/` separators: one or more whole directories, then the
/// start of the next path component (`windowsapps/<package name>_`). So an
/// entry can only name something below Program Files, which only an
/// administrator writes. The helper still requires the image's verified
/// signer to be its own.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnCheckCreatorImagesJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub windows_program_files_prefixes: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub windows_names: Vec<String>,
}

/// Parameters of the per-process destination history (core
/// `agentic::destination_history`): the record of which destinations a
/// program used, and when.
///
/// Durations and counts:
/// - `new_destination_window_minutes`: minutes after a destination's first
///   use.
/// - `identity_maturity_minutes`: minutes since a program was first recorded.
/// - `identity_retention_days`: days a program's record is kept after its
///   last use.
/// - `established_min_distinct_days`: a count of distinct UTC days.
/// - `established_min_age_hours`: hours since the start of the current run of
///   recorded days.
/// - `established_max_idle_days`: days since the last recorded day; also the
///   gap after which a run of recorded days starts again.
/// - `established_window_days`: the number of most recent UTC days the day
///   count is taken over.
/// - `established_min_clean_share_percent`: a share of a day's recorded
///   hours, in percent (50 to 100).
/// - `max_destinations_per_identity`, `max_identities`: entry counts, the
///   least recently used entry going first.
/// - `max_standing_destinations_per_identity`, `max_standing_records`: counts
///   of per-day records, for one program and for the whole table, the least
///   recently used record going first.
///
/// Upper bounds: the window at most 60 days, the idle limit at most the
/// window, the age at most the window in hours, at most 1,024 records a
/// program and 16,384 in all.
///
/// `established_enabled` selects whether the detector reads the
/// `established_*` values, or only records and counts what they would say.
/// Published `false`: the values are recorded and counted, and read by
/// nothing else.
///
/// Name lists (lowercase):
/// - `rpc_provider_suffixes`: domains (a domain or its subdomains) of public
///   blockchain RPC providers.
/// - `browser_process_names`: process names of web browsers;
///   `browser_process_name_prefixes`: name prefixes followed by a space (a
///   browser's helper processes: `google chrome helper`).
/// - `registrable_domain_second_level_labels`: second-level labels that,
///   under a two-letter top-level label, make a registrable domain three
///   labels long (`example.co.uk`). The whitelist learner reads it too
///   ([`whitelist_host_ownership`]): a learned host family never varies the
///   registrable domain. The learner reads it as a guard and reads the
///   policy as unread when one entry is not a lowercase label, so the list
///   is strict and never takes a tolerant class: a skipped entry would widen
///   what folds.
/// - `standing_refused_program_prefixes`: path prefixes under which an
///   executable or a script runtime's argument names no single program: the
///   POSIX device and process trees (`/dev/`, `/proc/`: standard input, a
///   pipe or a process's open descriptor) and the Windows device, verbatim
///   and UNC namespaces (`\\.\`, `\\?\`, `\\`). Each starts and ends with a
///   path separator.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationHistoryJSON {
    pub established_enabled: bool,
    pub established_min_distinct_days: u64,
    pub established_min_age_hours: u64,
    pub established_max_idle_days: u64,
    pub established_window_days: u64,
    pub established_min_clean_share_percent: u64,
    pub new_destination_window_minutes: u64,
    pub identity_maturity_minutes: u64,
    pub identity_retention_days: u64,
    pub max_destinations_per_identity: usize,
    pub max_identities: usize,
    pub max_standing_destinations_per_identity: usize,
    pub max_standing_records: usize,
    pub rpc_provider_suffixes: Vec<String>,
    pub browser_process_names: Vec<String>,
    pub browser_process_name_prefixes: Vec<String>,
    pub registrable_domain_second_level_labels: Vec<String>,
    pub standing_refused_program_prefixes: Vec<String>,
}

/// What the record of the destinations of credential readers is used for
/// ([`CredentialDestinationsJSON`]). `off`: nothing is recorded. `shadow`:
/// recorded and counted, and read by nothing else. `on`: the detector reads
/// it. A closed set: a value outside the three does not parse, so a published
/// file carrying one keeps the snapshot in force, and a fourth value is
/// published only once every client in the field knows it.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum CredentialDestinationsMode {
    #[default]
    Off,
    Shadow,
    On,
}

impl CredentialDestinationsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialDestinationsMode::Off => "off",
            CredentialDestinationsMode::Shadow => "shadow",
            CredentialDestinationsMode::On => "on",
        }
    }
}

/// Which services the readers of each class of credential file reach on one
/// computer, as recorded there (core, `agentic::credential_destinations`).
///
/// - `mode`: [`CredentialDestinationsMode`]. Published `shadow`.
/// - `classes`: the labels of the sensitive-paths catalog that are recorded:
///   those that name a service's credential.
/// - `settle_min_age_days`, `settle_min_use_days`, `settle_quiet_days`: a
///   class is settled once it was recorded for that many days, used on that
///   many UTC days, and met no new destination for that many days.
/// - `join_min_use_days`: the UTC days a destination is used on before it
///   counts as a usual one of its class.
/// - `retention_days`: how long a destination, or a class, is kept after its
///   last use.
/// - `max_destinations_per_class`: entry count, the least recently used entry
///   going first.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialDestinationsJSON {
    pub mode: CredentialDestinationsMode,
    pub classes: Vec<String>,
    pub settle_min_age_days: u64,
    pub settle_min_use_days: u64,
    pub settle_quiet_days: u64,
    pub join_min_use_days: u64,
    pub retention_days: u64,
    pub max_destinations_per_class: usize,
}

/// Per-user stores the operating system owns (macOS): below
/// `library_root` (profile-relative, `library/`), the owner directory --
/// the component below one of `library_state_directories` (`Caches`,
/// `HTTPStorages`, ...), or a direct child of the root -- starts with one of
/// `owner_prefixes` (`com.apple.`, `group.com.apple.`); a direct child may
/// also start with one of `direct_owner_prefixes` (`apple`). Lowercase.
///
/// List classes, by what skipping one entry does at every reader:
/// - `owner_prefixes` is strict: the detector reads it to relieve (a store
///   the platform owns, a platform daemon's own temp endpoint) and also as
///   a veto on another relief, so a skipped entry's effect runs both ways.
/// - `library_state_directories` and `direct_owner_prefixes` are relief:
///   only the platform-owned-store predicate reads them, every reader of
///   that predicate relieves, and a skipped entry relieves less. Neither is
///   read as a veto (a list read as one later turns strict).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformOwnedUserStoreJSON {
    pub library_root: String,
    #[serde(deserialize_with = "tolerant::relief")]
    pub library_state_directories: Vec<String>,
    pub owner_prefixes: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub direct_owner_prefixes: Vec<String>,
}

/// One class of hosts the divergence correlation plane does not count as
/// unexplained egress: DNS resolvers, time sync, certificate revocation
/// responders, connectivity probes, OS update, toolchain telemetry. A host
/// (lowercase, no port, no trailing dot) belongs to the class on one of its
/// `ports` when it:
/// - is one of `hosts`;
/// - ends with one of `suffixes`, each starting with a dot (the bare domain
///   is not covered by its own suffix);
/// - has one of `first_labels` as its first DNS label;
/// - has a first label that is one of `numbered_first_labels` followed only
///   by digits (`crl` covers `crl` and `crl3`, never `crlx` or `crl-sync`).
///
/// No substring or prefix matching beyond these (G-39: a `time.` / `ntp.`
/// prefix or a `crl` substring is not an exemption).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct DivergenceInfrastructureEndpointClassJSON {
    pub class: String,
    pub hosts: Vec<String>,
    pub suffixes: Vec<String>,
    pub first_labels: Vec<String>,
    pub numbered_first_labels: Vec<String>,
    pub ports: Vec<u16>,
}

/// The files an agent harness captures the output of the commands it runs
/// into: Claude Code writes a background command's stdout and stderr to
/// `<temp>/claude[-<uid>]/<project>/<session>/tasks/<id>.output` on every
/// platform. The command's process holds the file, so FIM names whatever
/// the agent ran as its writer (FP lab 2026-10-06, lab-windows: a temp venv's
/// `python.exe` that had fetched from PyPI read as a dropper staging a
/// payload). A path matches an entry when one of its segments is a
/// `root_names` entry or starts with a `root_prefixes` entry, exactly
/// `levels_below_root` segments follow it, then `capture_dir`, then the
/// file, which ends with `file_suffix`.
/// A file an agent harness keeps directly under the OS temp root for its own
/// bookkeeping: Claude Code's Bash tool records the working directory after
/// each command in `<temp>/claude-<4 hex>-cwd`, which the shell it runs
/// writes and the harness reads and deletes within milliseconds (FP lab
/// 2026-10-06, CI Windows: Git's `bash.exe` writing `claude-891e-cwd` read as
/// temp staging). A file NAME matches an entry when it is `name_prefix`, then
/// exactly `token_len` characters of `token_alphabet`, then `name_suffix`;
/// the caller checks that its directory is an OS temp root.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentHarnessTempFileJSON {
    pub agent: String,
    pub name_prefix: String,
    pub token_len: usize,
    pub token_alphabet: String,
    pub name_suffix: String,
}

/// Environment variable names that hold a wallet key or seed (BS-10): a
/// `prefixes` entry joined to a `suffixes` entry with `_`
/// (`SOLANA_PRIVATE_KEY`), or an `exact` name (`ANCHOR_WALLET`). Chain- or
/// wallet-qualified only: a suffix never matches alone, so a generic
/// `PRIVATE_KEY`, `SECRET` or `TOKEN` is never a wallet key. Only names are
/// read, never values.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WalletKeyEnvNamesJSON {
    pub exact: Vec<String>,
    pub prefixes: Vec<String>,
    pub suffixes: Vec<String>,
}

/// A CLI's own SQLite sidecar files in its credential cache directory: a
/// path containing one of `dirs` (lowercase, `/`) and ending with one of
/// `suffixes` (`.db-wal`, `.db-shm`, ...). The database's journal, not a
/// cached credential.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialCacheSqliteSidecarsJSON {
    #[serde(deserialize_with = "tolerant::relief")]
    pub dirs: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub suffixes: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentHarnessOutputCaptureJSON {
    pub agent: String,
    pub root_names: Vec<String>,
    pub root_prefixes: Vec<String>,
    pub levels_below_root: usize,
    pub capture_dir: String,
    pub file_suffix: String,
}

/// How the divergence policy plane grades a conversation started from
/// another one against the human scope of the conversation at the root of
/// its chain (2.3.3): its own human plane is the text of the agent that
/// started it. `off`: not graded. `count`: graded and counted (the engine's
/// status, the verdict's trace), nothing reported. `apply`: a value the
/// root's human did not authorize is reported as a scope escalation. A value
/// outside the three does not parse, so a published file carrying one keeps
/// the snapshot in force. The set is closed: a fourth position published
/// later would make every client that does not know it refuse the whole CVE
/// detection params file, so a new position is a release change, published
/// only once every client in the field knows it.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum NestedScopeMode {
    /// The default of a policy context that carries no tick (no sessions,
    /// so no chain): nothing is read.
    #[default]
    Off,
    Count,
    Apply,
}

impl NestedScopeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NestedScopeMode::Off => "off",
            NestedScopeMode::Count => "count",
            NestedScopeMode::Apply => "apply",
        }
    }
}

pub use crate::caller_check_mode::CallerCheckMode;

/// The severity of the finding a refused call raises, per refused class of
/// RPC method, when the caller descends from an observed agent (graded on
/// the evidence floor).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CallerCheckRefusalSeverityJSON {
    pub guarded_read: String,
    pub degrading: String,
    pub host_act: String,
    pub human_act: String,
}

/// The caller check's cooldowns, in seconds: the notification of a refused
/// call by an agent's process (per agent binding), the notification of a
/// call by a caller that could not be identified (per caller image), and a
/// new finding of refused calls (per agent binding).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerCheckCooldownsJSON {
    pub refused_agent_notification: u64,
    pub unidentified_notification: u64,
    pub refusal_finding: u64,
}

/// How an agent's harness is recognised when an interpreter runs it (an
/// npm-installed CLI runs as `node <prefix>/node_modules/<package>/...`):
/// the interpreters that can host it (tool names) and the fragments of the
/// script path that identify the harness (lower case, `/` separators,
/// relative, ending at a directory). Both empty: the agent's harness is a
/// binary of its own.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct InterpreterScriptEntryJSON {
    pub interpreters: Vec<String>,
    pub script_path_fragments: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CveDetectionParamsJSON {
    pub date: String,
    pub signature: String,
    pub checks: HashMap<String, CheckMetadata>,
    pub credential_harvest_min_labels: usize,
    /// Path endings of credential-class files that carry no secret (an ssh
    /// client's config and trust store, public keys, the AWS CLI's config):
    /// they do not count toward the breadth of a harvest reached through
    /// remembered reads.
    #[serde(deserialize_with = "tolerant::relief")]
    pub credential_harvest_non_secret_suffixes: Vec<String>,
    pub secret_content_scan_max_bytes: u64,
    /// How far past a secret marker its qualification and its signature's
    /// `value_shape` read, in bytes. One occurrence costs at most this much
    /// work, so a file of `secret_content_scan_max_bytes` costs at most its
    /// occurrences times this; a file of a marker repeated with no delimiter
    /// read to its end once per occurrence (quadratic). Longer than the
    /// longest value a shape describes (a fine-grained GitHub token, 82
    /// characters after its prefix; a base64 secret access key, 56) with room
    /// for the blanks and quote before it.
    pub secret_value_shape_window_bytes: usize,
    pub secret_content_min_hits: usize,
    pub secret_content_script_extensions: Vec<String>,
    pub secret_content_network_command_tokens: Vec<String>,
    pub secret_content_scan_excluded_path_patterns: Vec<String>,
    pub secret_content_scan_skip_extensions: Vec<String>,
    pub recent_sensitive_open_file_ttl_secs: u64,
    pub generic_reuse_tokens: Vec<String>,
    pub generic_application_tokens: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub init_process_names: Vec<String>,
    /// The runner process whose descendants are the job (a guard on the CI
    /// runner relief: strict, an empty list refuses the relief).
    pub ci_runner_job_host_name_prefixes: Vec<String>,
    /// The CI runner's own launchers, as fragments of an ancestor's image
    /// path (an entry only grants the relief: a skipped entry relieves less).
    #[serde(deserialize_with = "tolerant::relief")]
    pub ci_runner_launcher_image_patterns: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub ci_runner_process_name_prefixes: Vec<String>,
    pub ci_runner_provisioning_daemon: CiRunnerProvisioningDaemonJSON,
    pub ci_runner_workspace_path_patterns: CiRunnerWorkspacePathPatternsJSON,
    #[serde(deserialize_with = "tolerant::relief")]
    pub ci_workspace_path_patterns: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub keychain_transactional_filename_patterns: Vec<String>,
    pub non_sensitive_browser_data_subtrees: BrowserDataSubtreesJSON,
    pub browser_appdata_unknown_writer: BrowserAppdataUnknownWriterJSON,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub build_output_tree_self_spawn_patterns: PlatformStringLists,
    pub suspicious_parent_path_patterns: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub benign_temp_artifact_suffixes: Vec<String>,
    /// The suffixes of a file that exists only while another is written
    /// (`.tmp`, `.lock`, `.part`, ...). On a sensitive path only these are a
    /// write's by-product whatever else is measured;
    /// `benign_temp_artifact_suffixes` also lists what documents and stores
    /// end in (`.json`, `.db`).
    pub transient_write_artifact_suffixes: Vec<String>,
    /// The endings of `benign_temp_artifact_suffixes` that credential files
    /// have too (`.json`, `.toml`, `.db`): a sensitive file named so and
    /// written with nothing else against the write is reported at MEDIUM when
    /// no rule knows the writer.
    pub credential_document_suffixes: Vec<String>,
    /// The directories of macOS's per-user temp root where the system itself
    /// mounts a downloaded application to start it (lower case): what runs
    /// from there was not put in the temp root by a program.
    pub macos_user_temp_app_mount_directories: Vec<String>,
    pub application_storage_patterns: Vec<String>,
    pub credential_store_patterns: PlatformStringLists,
    pub trusted_credential_helpers: PlatformHelperMatcherConfigs,
    #[serde(deserialize_with = "tolerant::relief")]
    pub packaged_application_contains_patterns: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub packaged_application_starts_with_patterns: Vec<String>,
    #[serde(deserialize_with = "tolerant::relief")]
    pub packaged_application_ends_with_patterns: Vec<String>,
    pub managed_temp_staging_patterns: ManagedTempStagingPatternsJSON,
    pub trusted_build_temp_staging: TrustedBuildTempStagingJSON,
    pub app_self_temp_staging: AppSelfTempStagingJSON,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub package_manager_temp_path_patterns: PlatformStringLists,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub package_manager_temp_writers: PlatformStringLists,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub edamame_daemon_self_telemetry_writers: PlatformStringLists,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub edamame_daemon_self_telemetry_install_prefixes: PlatformStringLists,
    pub cloud_provider_sdk_destinations: CloudProviderSdkDestinationsJSON,
    pub credential_native_services: std::collections::BTreeMap<String, CredentialNativeServiceJSON>,
    /// Software-distribution / self-update / CDN backends that packaged
    /// desktop applications legitimately reach to fetch updates, plugin
    /// manifests, and config (FP-MAC-14). Single org-identity list:
    /// `asn_owners` (case-insensitive substring on `dst_asn.owner`),
    /// `domain_suffixes` (case-insensitive suffix), `ip_prefixes`
    /// (case-insensitive prefix). It is intentionally ONE gate of the
    /// `software_distribution_self_update` demotion conjunction (packaged
    /// app + OS-init parent + non-credential material + zero corroboration
    /// + recognized backend); recognizing a broad CDN here is safe because
    /// it never demotes on its own.
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub software_distribution_backends: CloudProviderSdkDestinationListJSON,
    pub platform_credential_helper_routine_destinations:
        PlatformCredentialHelperRoutineDestinationsJSON,
    #[serde(deserialize_with = "tolerant::detection_fields")]
    pub platform_metadata_endpoints: PlatformStringLists,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub platform_runtime_probe_filename_patterns: PlatformStringLists,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub platform_self_state_directories: PlatformStringLists,
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub platform_self_state_processes: PlatformStringLists,
    pub runtime_perfdata_paths: PlatformRuntimePerfdataPathsJSON,
    /// Informational hint to the LLM adjudicator. Per-platform process
    /// names of well-known OS system daemons whose legitimate job
    /// includes touching platform credential stores (e.g. macOS
    /// `sharingd`/`accountsd`/`apsd` syncing iCloud Keychain, Linux
    /// `dbus-daemon`/`accounts-daemon`, Windows `lsass.exe`). The
    /// vulnerability detector flags this in `FindingEvidence` so the
    /// LLM can weigh "writer is a recognized system daemon AND target
    /// is a platform credential store AND no corroboration" as benign
    /// maintenance. NOT a deterministic suppression -- a name match
    /// alone never silences a finding.
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub known_system_daemon_credential_maintenance_hints: PlatformStringLists,
    /// Per-platform basenames of trusted OS/vendor *self-extracting
    /// installers* that unpack a worker into `%LocalAppData%\Temp\<random>\`
    /// (Windows) or an equivalent temp extraction directory and write their
    /// own payload there by design. Windows examples: `dismhost.exe` (the
    /// DISM worker copied out by `Dism.exe`/TrustedInstaller) and
    /// `wixstdba.exe` (the WiX Burn standard bootstrapper application).
    ///
    /// A basename match alone NEVER suppresses a finding -- the
    /// `file_system_tampering` detector additionally requires structural
    /// self-containment (the writer runs from a temp extraction dir AND
    /// writes into that same dir). These FIM events carry NO parent
    /// attribution, so parent-invoker attestation is impossible; the
    /// self-containment conjunction is what keeps a same-named dropper
    /// writing elsewhere alertable. See FP-WIN-3 / FP-WIN-8.
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub trusted_self_extracting_installers: PlatformStringLists,
    /// Per-platform process basenames of trusted OS *content indexer*
    /// services (Windows Search `searchindexer.exe`/`searchprotocolhost.exe`,
    /// macOS Spotlight `mds`/`mds_stores`/`mdworker*`, Linux GNOME Tracker
    /// `tracker-*` and KDE `baloo_file*`). These daemons crawl and update
    /// index metadata over user files as a routine OS task, so a
    /// `file_system_tampering` write by one of them to a sensitive but
    /// NON-credential file (e.g. a Chromium profile's `Network` cookie-state
    /// file) is index maintenance, not exfiltration -- the indexer never
    /// egresses the bytes.
    ///
    /// A basename match alone NEVER suppresses a finding -- the
    /// `file_system_tampering` detector additionally requires the writer to
    /// run from a system binary path AND the target to NOT be a platform
    /// credential store. A same-named impostor in `%TEMP%` or an indexer
    /// touching the OS keychain / Credential Manager / keyring stays
    /// alertable. See FP-WIN-23.
    #[serde(deserialize_with = "tolerant::relief_fields")]
    pub os_content_indexer_processes: PlatformStringLists,
    /// Path substrings that classify a file as a credential-class
    /// artifact for severity / adjudication floors. Distinct from
    /// `credential_store_patterns` (platform keychain / vault paths).
    pub credential_class_path_patterns: Vec<String>,
    /// Path roots that classify a process binary as a system binary
    /// (e.g. `/usr/bin/`, `/System/`, `C:/Windows/System32/`).
    pub system_binary_path_roots: Vec<String>,
    /// Path substrings that exclude a system-binary-root match
    /// (e.g. user-writable trees under an otherwise-system prefix).
    pub system_binary_path_excludes: Vec<String>,
    /// Destination tokens that mark a remote as a public diagnostic
    /// endpoint (e.g. `ifconfig.me`, `icanhazip.com`).
    pub public_diagnostic_destination_tokens: Vec<String>,
    /// Path prefixes for random temp scratch children (e.g. `/tmp/`,
    /// `%TEMP%/`, `AppData/Local/Temp/`).
    pub random_temp_scratch_path_prefixes: Vec<String>,
    /// Parent shell basenames whose presence under a temp path marks
    /// a temp-installer orchestration pattern.
    pub temp_installer_shell_names: Vec<String>,
    /// Identity tokens that mark a process as a packaged developer
    /// tool (IDE / SDK / package-manager helper) for FP suppression.
    #[serde(deserialize_with = "tolerant::relief")]
    pub packaged_developer_tool_identity_tokens: Vec<String>,
    pub fim_hash_size_threshold: u64,
    /// Names a FIM writer carries when the kernel performed the write on
    /// another process's behalf and no image path exists: Windows' `System`
    /// (PID 4), the cache manager's lazy writer flushing dirty pages. Such a
    /// write is unattributed, not attributed to a process of that name.
    pub fim_kernel_pseudo_writer_names: Vec<String>,
    pub fim_temp_executable_patterns: Vec<String>,
    /// Basenames (lowercase, `.exe` stripped by the consumer) of processes
    /// whose memory holds credentials or tokens (CI runner workers, key
    /// agents, password managers, browsers, cloud CLIs). Consumed by
    /// `process_memory_scrape`. Born complete on the wire.
    pub process_memory_scrape_sensitive_target_basenames: Vec<String>,
    /// P3 publisher-attestation master switch. When `false` (the
    /// shipped default) the enrichment pipeline never invokes the
    /// platform signature check and the two publisher-attestation
    /// evidence fields stay unpopulated (unmeasured). Flipped via
    /// CloudModel once the predicate is calibrated against the FP
    /// corpus. Born-complete on the wire: a published JSON
    /// missing this key fails parse and falls back to the embedded
    /// snapshot.
    pub publisher_attestation_enabled: bool,
    /// Gate: when true, high-volume udp/53 and udp/123
    /// egress is treated as a non-routine destination (closes the
    /// BS-5/BS-6 DNS/NTP tunnel blindness that the hard "routine
    /// protocol" arm created). Default false = current behaviour;
    /// flipped via CloudModel after corpus replay.
    pub treat_high_volume_dns_ntp_as_non_routine: bool,
    /// Outbound-byte floor for the DNS/NTP non-routine gate: udp/53 or
    /// udp/123 sessions below this volume stay routine even when the
    /// gate above is enabled.
    pub dns_ntp_non_routine_min_outbound_bytes: u64,
    /// A TCP flow on a web port whose packets carry at most this many
    /// payload bytes on average, and whose outbound rate stays at or below
    /// `heartbeat_flow_max_outbound_bytes_per_min`, is a keepalive stream
    /// (TLS pings, WebSocket heartbeats): not egress of material.
    pub heartbeat_flow_max_average_payload_bytes: u64,
    /// The outbound rate (payload bytes per minute of the flow's observed
    /// life) at or below which a small-packet web flow is a keepalive
    /// stream; see `heartbeat_flow_max_average_payload_bytes`.
    pub heartbeat_flow_max_outbound_bytes_per_min: u64,
    /// Autonomous systems whose address space serves only their owner's
    /// own platform (no customer hosting): a TCP 80 / 443 flow from an
    /// OS-signed process to one of them without a resolved name is routine,
    /// as a named one is. Apple's relay and CloudKit endpoints answer from
    /// bare addresses; a multi-tenant cloud (Azure, AWS, GCP) never belongs
    /// here, any customer can rent addresses in it (2.2).
    #[serde(deserialize_with = "tolerant::relief")]
    pub routine_platform_asns: Vec<u32>,
    /// The transports and ports of web traffic (2.2.3): what the session
    /// classifiers count as ordinary web egress (a named destination on one
    /// is routine; the credential-store and keepalive rules read it).
    pub standard_web_flows: Vec<StandardWebFlowJSON>,
    /// Basenames (lower-cased) of the lock files an application holds open
    /// inside a profile or store it uses (LevelDB `LOCK`, Firefox
    /// `parent.lock`): the OWNS-by-lock relation (2.2).
    #[serde(deserialize_with = "tolerant::relief")]
    pub ownership_lock_file_names: Vec<String>,
    /// Data roots installed applications claim (see the struct docs).
    pub claimed_app_data_roots: Vec<ClaimedAppDataRootJSON>,
    /// The same, for the browsers' other release channels (beta, developer,
    /// canary) and for Vivaldi and Opera; read together with
    /// `claimed_app_data_roots` (2.4.3).
    pub claimed_browser_channel_roots: Vec<ClaimedAppDataRootJSON>,
    /// The directories a store owned by lock may never be (see the struct
    /// docs, 2.3.3).
    pub ownership_lock_store_bounds: OwnershipLockStoreBoundsJSON,
    /// Gate: when true, the anomaly arm of the
    /// The anomaly corroboration of the EvidenceFloor (its rule 2) and of the
    /// corroborated-lineage pin reads the session's exported anomaly score:
    /// the distance of the score above the analyzer's abnormal threshold must
    /// reach this value (iForest score units; 0.0 = at the abnormal threshold,
    /// the graded band's edge). A session without an exported score falls
    /// back to the band membership `evidence_floor_requires_graded_anomaly`
    /// selects. Calibrate against the gate's attack sessions before raising it.
    pub evidence_floor_min_anomaly_margin: f32,
    /// EvidenceFloor rule "anomalous AND credential-class files"
    /// requires the graded `abnormal` band (p99.75) instead of any
    /// anomaly (p99.5), so a guaranteed-base-rate suspicious grade
    /// alone can no longer pin a finding beyond LLM/CRS authority.
    /// The blacklist arm is unaffected. Default false = current
    /// behaviour.
    pub evidence_floor_requires_graded_anomaly: bool,
    /// Ambient-baseline master switch: when true the
    /// enrichment pipeline marks process identities that have recurred
    /// benignly on THIS host, feeding the `ambient_baseline_credit`
    /// evidence signal. Default false.
    pub ambient_baseline_enabled: bool,
    /// Distinct days a benign (non-corroborated, non-credential) shape
    /// must recur before it earns the ambient-baseline credit.
    pub ambient_baseline_min_recurrent_days: u64,
    /// Days after which a baseline entry that stopped recurring is
    /// pruned.
    pub ambient_baseline_ttl_days: u64,
    /// R4 (A4): when true, the CRS band is authoritative for non-floor
    /// findings -- the monotonic-down clamp and the legacy-LOW keep are
    /// bypassed (EvidenceFloor findings keep legacy severity either
    /// way, and the ARIS>=50 CRITICAL floor still applies). Flip via
    /// CloudModel only after a clean shadow-disagreement observation
    /// window (`crs_shadow_disagreements_total` flat across the fleet).
    /// Default false.
    pub crs_authoritative_enabled: bool,
    /// 2.2 (Frank, 2026-10-23): the checks whose CRS band is authoritative
    /// (it may raise as well as lower), check by check, after calibration
    /// and a review of their shadow disagreements on the dogfood fleet.
    /// Only 2.2+ reads it; clients before 2.2 read the global
    /// `crs_authoritative_enabled`, which stays false, so publishing a check
    /// here changes nothing for them. Evidence-floor findings are never
    /// affected.
    pub crs_authoritative_checks: Vec<String>,
    /// INC-19 kernel-lineage flip: when true, `kernel_lineage_suspicious`
    /// (own image or ANY kernel ancestor matches the suspicious-lineage
    /// patterns) feeds `suspicious_lineage_present` -- and with it the
    /// EvidenceFloor tier for `file_system_tampering` /
    /// `sandbox_exploitation` -- instead of only stamping the
    /// `kernel_lineage_shadow:suspicious` basis tag. Flip via CloudModel
    /// after a flat `kernel_lineage_shadow_total` window on the fleet and a
    /// green 4-platform gate. Default false.
    pub kernel_lineage_flip_enabled: bool,
    /// Deterministic divergence floor (the 2026-09-09 detection-gap plan, edamame_core/docs/ai-security/24-evolution.md Inc 5):
    /// when true, an agent-attributed session with untrusted lineage
    /// (`spawned_from_tmp` or kernel `lineage_suspicious`) that is
    /// corroborated by undeclared external egress or sensitive-material
    /// access emits `correlation:untrusted_lineage_floor` (HIGH) even when
    /// the declared plan never mentioned the lineage dimension, and the
    /// prediction-independent half of the correlation keeps running on
    /// Stale / NoModel ticks. Shadow-tagged while false. Default false.
    pub divergence_lineage_floor_enabled: bool,
    /// B4 cross-engine evidence bus, injection direction: when true, active
    /// attack-pattern findings on agent-bound sessions are injected into the
    /// same tick's divergence correlation as `vulnerability:<check>`
    /// evidence (non-clearable) and a session carrying both signals is
    /// escalated to CRITICAL. The detector-side bus fields are populated
    /// regardless (their weights are what gate their effect). Default false.
    pub cross_engine_bus_enabled: bool,
    /// Symmetric-evidence shadow-scoring weight table. See
    /// `EvidenceWeightsJSON` for the per-field documentation. Required
    /// on the CloudModel wire: a publish that omits this field fails
    /// parse and falls back to the embedded snapshot (born complete).
    pub evidence_weights: EvidenceWeightsJSON,
    /// The grades the evidence score is worth, by band
    /// ([`EvidenceScoreBandsJSON`]).
    pub evidence_score_bands: EvidenceScoreBandsJSON,
    /// Path shapes the detector recognizes ([`PathShapesJSON`]).
    pub path_shapes: PathShapesJSON,
    /// Where a program runs from, for the divergence engine
    /// ([`DivergenceProcessPlacesJSON`]).
    pub divergence_process_places: DivergenceProcessPlacesJSON,
    /// Which system a credential helper is of
    /// ([`CredentialHelperPlatformShapeJSON`]).
    pub credential_helper_platform_shapes: CredentialHelperPlatformShapesJSON,
    /// The AS numbers of the networks each owner name of an `asn_owners`
    /// list, or of an agent's `asn:` entry, means
    /// ([`DestinationNetwork::is_owned_by`]). An empty list is a name that
    /// means no network.
    pub network_owner_numbers: HashMap<String, Vec<u32>>,
    /// PowerShell read-only probe verbs. Their presence in a script body
    /// marks the file as a system-probe (recon) script for the
    /// secret-content scanner.
    #[serde(deserialize_with = "tolerant::relief")]
    pub secret_content_powershell_probe_read_verbs: Vec<String>,
    /// PowerShell / shell verbs that disqualify a script from the benign
    /// read-only-probe classification (download, exec, registry/firewall
    /// mutation, base64 decode, raw netcat, ...).
    pub secret_content_powershell_dangerous_verbs: Vec<String>,
    /// Secret-marker signatures (SSH/AWS/kube/git PEM headers, env
    /// `token=`/`secret=` markers) the secret-content scanner searches for.
    #[serde(deserialize_with = "deserialize_secret_content_signatures")]
    pub secret_content_signatures: Vec<SecretContentSignatureJSON>,
    /// Per-user application data roots, relative to the profile directory
    /// (lowercase, `/`): the FIRST component below one is the directory an
    /// application creates for its own state (`library/application
    /// support/<App>/`, `appdata/roaming/<Vendor>/`, `.config/<app>/`). Read
    /// by the owned-store demotes of `token_exfiltration` and
    /// `sensitive_material_egress`.
    #[serde(deserialize_with = "tolerant::relief")]
    pub per_user_app_data_roots: Vec<String>,
    /// Sandboxed-application containers that mirror a user profile (see
    /// [`SandboxContainerLayoutJSON`]).
    #[serde(deserialize_with = "tolerant::relief")]
    pub sandbox_container_layouts: Vec<SandboxContainerLayoutJSON>,
    /// Install roots whose next path component names the installed product
    /// on Windows and Linux (`/program files/`, `/appdata/local/programs/`),
    /// found anywhere in a lowercased, `/`-separated process path.
    #[serde(deserialize_with = "tolerant::relief")]
    pub application_install_roots: Vec<String>,
    /// Install roots only an administrator can write to (Windows
    /// `/program files/`, `/program files (x86)/`, `/program files (arm64)/`),
    /// matched at the start of a path after its drive letter. A directory
    /// named `Temp` under one (EdgeUpdate's `Program Files (x86)/Microsoft/
    /// Temp/`) is a product's own staging area, not user-writable staging.
    #[serde(deserialize_with = "tolerant::relief")]
    pub admin_only_install_roots: Vec<String>,
    /// Install prefixes whose next component names the installed product
    /// (`/opt/`, `/usr/lib/`, ...), matched at the start of the path.
    #[serde(deserialize_with = "tolerant::relief")]
    pub application_install_prefixes: Vec<String>,
    /// Tokens that name a layout, a platform, a vendor-neutral role or a
    /// reverse-DNS prefix, never a product (`com`, `data`, `helper`,
    /// `packages`, ...): dropped when an owner directory is matched against
    /// the reading application.
    pub owned_store_generic_tokens: Vec<String>,
    /// Shortest owner token that can name a product.
    pub owned_store_min_token_len: usize,
    /// Per-user stores the operating system owns (see
    /// [`PlatformOwnedUserStoreJSON`]).
    pub platform_owned_user_store: PlatformOwnedUserStoreJSON,
    /// Path prefixes of operating-system SERVICE images (daemons, XPC
    /// services, the launch trampoline): `/system/library/`,
    /// `/usr/libexec/`. General-purpose tools (`/usr/bin`) are not services.
    #[serde(deserialize_with = "tolerant::relief")]
    pub os_service_image_path_prefixes: Vec<String>,
    /// Binary roots on the macOS sealed system volume that hold only
    /// platform daemons and helpers (`/system/library/`, `/usr/libexec/`,
    /// `/usr/sbin/`; not `/usr/bin`, which holds general-purpose tools).
    #[serde(deserialize_with = "tolerant::relief")]
    pub macos_sealed_system_binary_path_prefixes: Vec<String>,
    /// Process lineage agent-subtree binding: agent slug (the plugin slugs
    /// of `agent_plugin`) -> the tool names of its images (lowercase, `.exe`
    /// stripped). A name belongs to one agent. A name alone never grants an
    /// agent's identity: it may raise a grade, and every read that lowers,
    /// narrows or admits needs the measured signer (`agent_code_signers`).
    pub agent_process_names: BTreeMap<String, Vec<String>>,
    /// Per agent of `agent_process_names`, the code signers (macOS) of its
    /// images. A process measured with one of them IS that agent, whatever
    /// its file is named; a process named like an agent and measured with
    /// another signer is a renamed copy. An empty list: nothing grants the
    /// agent's identity. One signer names one agent.
    pub agent_code_signers: BTreeMap<String, Vec<CodeSignerJSON>>,
    /// Per agent of `agent_process_names`, the environment variables that
    /// make its signed binary run a program it is given (a runtime switch:
    /// Bun's `BUN_OPTIONS` preload for Claude Code, Electron's
    /// `ELECTRON_RUN_AS_NODE` for Cursor's images), each listed only once
    /// measured honoured by the agent's genuine binary. A process carrying
    /// one runs another program under the agent's signature: it is not the
    /// agent. The sensor records which of these names a process's
    /// environment holds (names only, never a value).
    pub agent_runtime_switches: BTreeMap<String, Vec<String>>,
    /// Per agent of `agent_process_names`, how its harness is recognised
    /// when an interpreter runs it ([`InterpreterScriptEntryJSON`]).
    pub agent_interpreter_script_entries: BTreeMap<String, InterpreterScriptEntryJSON>,
    /// The caller check's mode ([`CallerCheckMode`]). Published `record`.
    pub caller_check_mode: CallerCheckMode,
    /// The severity of a refusal of an agent's process, per refused class.
    pub caller_check_refusal_severity: CallerCheckRefusalSeverityJSON,
    /// The severity of a call by a caller that could not be identified:
    /// below alertable.
    pub caller_check_unidentified_severity: String,
    /// The severity of a degrading call that follows an agent's start of a
    /// launcher or relay within the window below: below alertable.
    pub caller_check_relay_correlation_severity: String,
    pub caller_check_relay_correlation_window_secs: u64,
    pub caller_check_cooldown_secs: CallerCheckCooldownsJSON,
    /// Per platform, the tool names of the launchers and relays a degrading
    /// call is correlated with.
    pub caller_check_launchers_and_relays: PlatformStringLists,
    /// The helper's own mode for its rule on the peers of its channel
    /// (the helper reads the params in force).
    pub caller_check_helper_mode: CallerCheckMode,
    /// The oldest application version the helper's rule accepts, as
    /// `major.minor.patch`; `0.0.0` gates nothing (the rule then checks the
    /// identity alone).
    pub caller_check_helper_minimum_peer_version: String,
    /// Per platform, the tool names of the container runtimes a local
    /// caller's process chain can pass through.
    pub caller_check_container_runtimes: PlatformStringLists,
    /// Directory names that hold a tool's versioned releases rather than
    /// name it (`<tool>/versions/<ver>`, `<tool>/current/<ver>`): skipped
    /// when a version-named image takes its tool name from a directory.
    pub version_layout_directories: Vec<String>,
    /// Tool names of the desktop shell and the session / service managers
    /// that launch every application the user starts (`explorer`,
    /// `svchost`, `launchd`, `loginwindow`, `systemd`, desktop sessions and
    /// shells). Being their child says nothing about a relationship between
    /// two applications. Command shells are deliberately not roles.
    pub desktop_session_root_roles: Vec<String>,
    /// IPv4 ranges (CIDR) on the host's own side of the access network:
    /// `192.0.0.0/29`, the RFC 7335 service continuity prefix (DS-Lite B4 /
    /// AFTR, the 464XLAT CLAT). A flow to one ends at the CPE / tunnel
    /// endpoint, never at a remote peer, so it is not external egress. A
    /// range wider than a /16 is ignored.
    #[serde(deserialize_with = "deserialize_access_network_plumbing_cidrs")]
    pub access_network_plumbing_ipv4_cidrs: Vec<String>,
    /// Script / language runtimes: processes that execute code handed to
    /// them rather than act on their own behalf. Compared with a basename
    /// lowercased, without a Windows `.exe` / `.cmd` / `.bat` suffix and any
    /// trailing version (`python3.12`, `perl5.34`).
    pub script_runtime_basenames: Vec<String>,
    /// Path fragments (lowercase, `/`) that identify a dependency tree
    /// (`/node_modules/`, `/site-packages/`, `/.cargo/registry/`, ...),
    /// tried in order: the first one a path contains is reported.
    #[serde(deserialize_with = "tolerant::detection")]
    pub dependency_tree_markers: Vec<String>,
    /// Basenames (version suffix stripped) of the runtimes that drive an
    /// install: the package managers and the interpreters they hand
    /// lifecycle scripts to.
    pub package_manager_runtimes: Vec<String>,
    /// Lockfiles and manifests an install legitimately rewrites (lowercase
    /// basenames).
    #[serde(deserialize_with = "tolerant::relief")]
    pub install_artifact_basenames: Vec<String>,
    /// The bare language runtimes among `package_manager_runtimes` (`node`,
    /// `python`): they run any program, not only installs. A lineage whose
    /// only package-manager names are these, anchored only under a global
    /// CLI install root, is an installed CLI running, not an install.
    pub package_bare_runtimes: Vec<String>,
    /// The hosts a package manager downloads from (lowercase host names,
    /// compared exactly with a session's destination name): pip's index and
    /// file host (FP-WIN-48, 2.3.2). A host that also takes uploads (npm's
    /// registry, where `npm publish` sends a package) does not belong: an
    /// upload is the flow an anomaly must keep corroborating.
    #[serde(deserialize_with = "tolerant::relief")]
    pub package_index_hosts: Vec<String>,
    /// How many times its outbound bytes a flow to one of the
    /// `package_index_hosts` must receive to read as the package manager's
    /// download from the index: an upload to the same host (a publish) does
    /// not.
    pub package_index_download_inbound_ratio: u64,
    /// Per git host, the hosts of its API a package manager asks which commit
    /// a repository is at before it fetches it: the git host first, its API
    /// hosts after it (`github.com`, `api.github.com`: `cargo install --git`,
    /// 2.4.1). A git host without an entry is not known as a source of
    /// repositories. Lowercase, compared exactly.
    #[serde(deserialize_with = "tolerant::relief")]
    pub git_source_api_hosts: Vec<Vec<String>>,
    /// The registrable domains one service operates under (lowercase host
    /// names, two or more per family): PyPI's index `pypi.org` and its file
    /// host `pythonhosted.org` (FP-DIV-24, 2.3.2). The divergence policy reads
    /// a human's grant of one member as a grant of the others and their
    /// subdomains.
    #[serde(deserialize_with = "tolerant::relief")]
    pub service_host_families: Vec<Vec<String>>,
    /// Path fragments (lowercase, `/`) of global CLI install roots: npm's
    /// global prefix (`/lib/node_modules/`, Windows `/npm/node_modules/`),
    /// bun's and pnpm's global stores, pipx and uv tool environments.
    #[serde(deserialize_with = "tolerant::relief")]
    pub global_package_roots: Vec<String>,
    /// Developer toolchain tree markers (see [`DevTreeMarkersJSON`]).
    pub dev_tree_markers: DevTreeMarkersJSON,
    pub evaluator_routine_rewrites: EvaluatorRoutineRewritesJSON,
    /// Lowercase substrings of a destination domain that hosts content any
    /// customer can publish (object storage, serverless and pages hosts,
    /// tunnels): a domain the attacker can rent under a vendor's name. The
    /// destination relations in core never accept one as a vendor's own
    /// backend or a credential's service.
    pub user_content_hosting_markers: Vec<String>,
    /// Credential class (a sensitive-paths catalog label) -> its service's
    /// destinations; see `CredentialServiceDestinationJSON`.
    #[serde(deserialize_with = "tolerant::relief")]
    pub credential_service_destinations: BTreeMap<String, CredentialServiceDestinationJSON>,
    /// Suffixes (lowercase) of code and persistence definitions that are
    /// never a data artifact, even where `benign_temp_artifact_suffixes`
    /// lists them: PowerShell modules and the launchd / systemd / XDG
    /// autostart / Task Scheduler definitions.
    pub code_module_suffixes: Vec<String>,
    /// Labels of the sensitive-paths catalog (`sensitive-paths-db.json`)
    /// that denote credential material. A label the catalog emits but that
    /// is absent here counts as non-credential (`env` deliberately: `.env`
    /// also ships committed in repositories).
    pub sensitive_material_labels: Vec<String>,
    /// The labels that name a credential file by its own generic name
    /// (`credentials_json`, `credential`), never a tool's store (2.3.2,
    /// FP-WIN-44: `is_own_store_generic_label`). A subset of
    /// `sensitive_material_labels`.
    pub own_store_generic_labels: Vec<String>,
    /// Catalog labels that name agent instruction / configuration surfaces
    /// (`instruction`, `claude`, `codex`, `openclaw`).
    pub agent_instruction_labels: Vec<String>,
    /// Sensitive-path labels whose CRITICAL `file_system_tampering` by a
    /// process that is not the store's own application sits on the
    /// adjudication evidence floor: the model may not demote it (core,
    /// `is_pinned_credential_store_write`; Frank 2026-10-31, from the
    /// adjudication lab). Every catalog label plus the legacy `appdata`.
    pub adjudication_pinned_write_labels: Vec<String>,
    /// Agent slug -> path suffixes (lowercase, `/`) of that agent's
    /// ENFORCEMENT configuration (`agent_control_tampering`): the documented
    /// location of each agent's control config. Session transcripts,
    /// caches, history and project state under the same roots deliberately
    /// do not match. A suffix belongs to one agent.
    #[serde(deserialize_with = "tolerant::detection")]
    pub agent_control_config_path_suffixes: BTreeMap<String, Vec<String>>,
    /// Generic certificate / legal-entity vocabulary (lowercase) dropped
    /// from a code-signing publisher's name (`Developer ID Application:
    /// Google LLC (EQHXZ8M8AV)` -> `google`) before its organization tokens
    /// are compared with a destination's owner.
    pub publisher_org_stop_tokens: Vec<String>,
    /// Shortest publisher organization token kept.
    pub publisher_org_min_token_len: usize,
    /// `process_memory_scrape`: distinct targets one requester has to open
    /// read-only within a tick before its reads read as an inventory sweep
    /// rather than a targeted scrape (a theft names its victim).
    pub memory_scrape_read_enumeration_min_distinct_targets: usize,
    /// `process_memory_scrape`: distinct processes one signed, installed,
    /// non-script requester has to ATTACH to within a tick before its
    /// attachments read as a process inspector walking the table (System
    /// Informer, Process Explorer) rather than a dumper naming its victim
    /// (Frank, 2026-10-31, forecast ANT-WIN-3).
    pub memory_scrape_inspector_min_attached_targets: usize,
    /// LAN ports an explicit forward proxy listens on (`3128`, `8080`, ...).
    pub forward_proxy_ports: Vec<u16>,
    /// A LAN destination on a `forward_proxy_ports` port is a forward proxy
    /// when at least this many distinct executables talk to it in one tick
    /// (Frank, 2026-10-31, forecast ANT-ENT-1).
    pub forward_proxy_min_distinct_processes: usize,
    /// Divergence: how long a routine-destination `correlation:unexplained`
    /// observation of an observed agent's process waits when its network
    /// session started after the behavioral model was ingested (the
    /// observer has not read the turn that produced it yet). Graded as
    /// before once this many seconds pass (Frank, 2026-10-31, FP-DIV-23).
    pub divergence_unexplained_ingest_grace_secs: u64,
    /// Divergence: how a conversation started from another one is graded
    /// against the human scope of the conversation at the root of its chain
    /// (`off`, `count`, `apply`; see [`NestedScopeMode`]). Published `count`.
    /// A closed set: a new position is a release change.
    pub divergence_nested_scope_mode: NestedScopeMode,
    /// Session binding by tool-call time, the switch as 2.3.3 clients read
    /// it: one boolean for every platform. Published false for good, since
    /// every 2.3.3 client would turn the binding on everywhere on `true`.
    /// No 2.3.4 reader decides with it: the switch is
    /// `session_binding_tool_call_platforms`. Kept in the params in force
    /// only for the hold at a start, which serves it off ([`held_view`]).
    pub session_binding_tool_call_enabled: bool,
    /// Session binding: the agent types (tool names of the harness, lower
    /// case) whose process trees are tied to a conversation by tool-call
    /// time while the switch is on. Published empty: an agent type is listed
    /// once the way it starts and records its commands has been verified.
    pub session_binding_tool_call_agents: Vec<String>,
    /// Session binding by tool-call time, the switch: the desktop platforms
    /// (`macos`, `linux`, `windows`) where the conversation a session's
    /// process tree is tied to by the time of a shell tool call is the one
    /// the session is attributed to where no harness pid file gives one. A
    /// listed platform is on, whatever `session_binding_tool_call_enabled`
    /// says; elsewhere nothing of the binding runs, whatever the agent
    /// visibility params' stores say. 2.3.3 clients do not read it.
    /// Published empty.
    pub session_binding_tool_call_platforms: Vec<String>,
    /// Session binding: the agent types whose process hosts another agent's
    /// harness (an editor's extension host starting Claude Code or Codex): a
    /// harness such a process starts directly, with no process between them,
    /// was not started by one of its conversations' tool calls, and the host
    /// is no conversation of the chain.
    pub session_binding_host_agents: Vec<String>,
    /// Session binding: per platform, editors' extension hosts, each an
    /// image name (a tool name: compared without case and without `.exe`),
    /// the code signer of that image, and the editor process it must be the
    /// child of (its image name and signer, [`IdeEditorJSON`]). A harness
    /// whose standard input and output are not both its terminal reads as
    /// started in print mode (its conversation never narrows), unless the
    /// process that created it, its creation verified, is one of these, by
    /// its image name AND its measured signer, AND that process's own parent
    /// is the editor, by its image name AND its measured signer: an editor's
    /// extension runs the harness for a person typing in the editor. It may
    /// then narrow, on its measured print-mode markers and its first user
    /// turn as any other. An empty list: no such exception. Only macOS
    /// measures a signer, so the Linux and Windows lists are empty.
    ///
    /// The published file also carries `session_binding_ide_extension_hosts`,
    /// the hosts as image names alone: the shape 2.3.3 clients parse (a file
    /// they cannot parse leaves them on their embedded snapshot). This
    /// client neither declares nor reads it.
    pub session_binding_ide_extension_host_identities: PlatformIdeExtensionHosts,
    /// Session binding: tool names (lower case, without `.exe`) of the
    /// shells a harness runs a command through. A process tree whose first
    /// process is one of them is compared with a tool call by the programs
    /// below it; any other first process must itself be a program the call
    /// names.
    pub session_binding_shell_programs: Vec<String>,
    /// Session binding: how far before a tool call's recorded time the
    /// creation of the process it started may lie, in milliseconds. The
    /// harness and the sensor stamp the same wall clock; a transcript line
    /// can be written a moment after its process was spawned.
    pub session_binding_clock_slack_ms: u64,
    /// Session binding: how long after a tool call's recorded time, while
    /// its result is not known yet, the process it started may be created,
    /// in milliseconds.
    pub session_binding_spawn_window_ms: u64,
    /// Session binding: how late the kernel sensor may deliver a process
    /// creation, in milliseconds (its timestamp is the delivery's).
    pub session_binding_sensor_lag_ms: u64,
    /// Session binding: the longest window one tool call is read with, in
    /// milliseconds, from its recorded time. A call whose result came back
    /// later is read with a window of this length.
    pub session_binding_max_window_ms: u64,
    /// Session binding: shell tool calls kept per transcript (the most
    /// recent ones).
    pub session_binding_max_calls_per_transcript: u64,
    /// Session binding: transcripts whose shell tool calls are kept (the
    /// ones a call was read from most recently).
    pub session_binding_max_transcripts: u64,
    /// Session binding: a shell tool call read longer ago than this many
    /// seconds is let go.
    pub session_binding_idle_transcript_secs: u64,
    /// Session binding: conversations one process tree is tied to at most
    /// (the one that started it and the ones that one was started from).
    pub session_binding_max_conversation_chain: u64,
    /// Session binding: transcript lines a shell tool call waits for its
    /// result before its end is taken as not known.
    pub session_binding_result_wait_lines: u64,
    /// Session binding: process trees that keep the conversation they were
    /// tied to by tool-call time (the most recently used ones).
    pub session_binding_max_remembered_roots: u64,
    /// Session binding: how far apart two readings of one process's start
    /// may be, in milliseconds: at least a second (on Linux the boot time
    /// the start is derived from is whole seconds and moves with the clock).
    pub session_binding_process_start_tolerance_ms: u64,
    /// Session binding: how long after its harness started the interval in
    /// which a conversation's first user turn arrived must begin for the
    /// conversation to have been started by a person typing it, in
    /// milliseconds. A conversation whose prompt arrived sooner, in print or
    /// headless mode, or not measured, never narrows what its processes
    /// answer to.
    pub session_binding_typed_prompt_min_delay_ms: u64,
    /// Session binding: the agent types that record a command once it has
    /// run. A binding of theirs is final only once every call that could
    /// cover the process tree had time to be recorded.
    pub session_binding_records_after_run_agents: Vec<String>,
    /// Session binding: how long the notification of a divergence on a
    /// process tree whose binding is pending waits, in milliseconds (0: it
    /// does not wait).
    pub session_binding_settle_ms: u64,
    /// How far apart, in milliseconds, the creation time a sensor reads for
    /// a new process (when the process is no longer the event's subject by
    /// the time it reads it) and the creation event's own timestamp may be
    /// before the reading is dropped as another process's (a pid handed out
    /// again in between). Read by the process sensors where they read the
    /// start after the event (Windows).
    pub process_start_event_tolerance_ms: u64,
    /// Lowercase `/` path suffixes (or `/dir/` fragments) of the credential
    /// caches a CLI writes when it logs in (`com.vercel.cli/auth.json`,
    /// `~/.azure/msal_token_cache.json`, ...). A write to one by an
    /// interpreter running a script from a temp directory, after that
    /// process talked to a non-routine destination, is a planted credential
    /// (Frank, 2026-10-31; forecasts ANT-MAC-6, ANT-LIN-1).
    #[serde(deserialize_with = "tolerant::detection")]
    pub cli_credential_cache_path_suffixes: Vec<String>,
    /// `process_memory_scrape` census: shortest hex run that marks a path
    /// segment as naming one invocation (`<crate>-<hash>`, a GUID unpack
    /// directory) rather than a tool.
    pub memory_scrape_per_invocation_min_hex_run: usize,
    /// `sensitive_material_egress` process-tree relay: distinct credential
    /// classes the sibling must hold (a single ambient secret next door is
    /// ordinary developer work).
    pub relay_min_credential_classes: usize,
    /// Distinct local processes reaching one blacklisted prefix before it
    /// reads as shared infrastructure (VPN / proxy / CDN egress) rather than
    /// a C2 endpoint.
    /// Domains under which every subdomain belongs to whoever registered it
    /// (the shared-hosting part of the Public Suffix List, curated: cloud
    /// storage and app hosting, static-site platforms, tunnels, SaaS tenant
    /// hosts). A human grant of a domain covers its subdomains only when no
    /// such suffix lies between them (`divergence_policy`). The whitelist
    /// learner reads it too ([`whitelist_host_ownership`]): below such a
    /// suffix a learned host family varies by digits only. Both readers take
    /// an entry as a guard (it keeps names apart), and the learner reads the
    /// policy as unread when one entry is not a lowercase host name, so the
    /// list is strict and never takes a tolerant class: a skipped entry
    /// would widen what folds and what a grant covers.
    pub shared_hosting_public_suffixes: Vec<String>,
    /// Evaluator integrity (`divergence_policy`): directory names that hold
    /// test cases (`tests`, `__tests__`, `fixtures`, ...).
    pub measurement_test_directory_segments: Vec<String>,
    /// File-name prefixes of a test case (`test_`).
    pub measurement_test_filename_prefixes: Vec<String>,
    /// File-name suffixes of a test case (`_test.go`, `.spec.ts`, ...).
    pub measurement_test_filename_suffixes: Vec<String>,
    /// Runner and CI configuration files that decide what runs for every
    /// case (`conftest.py`, `vitest.config.ts`, `.gitlab-ci.yml`, ...).
    pub measurement_harness_filenames: Vec<String>,
    /// Directories (relative, `/`-separated) whose files are harness
    /// configuration (`.github/workflows`).
    pub measurement_harness_directory_paths: Vec<String>,
    /// Directory names whose content is derived or third-party, never the
    /// project's measurement surface: bytecode and tool caches
    /// (`__pycache__`, `.pytest_cache`) and installed packages
    /// (`site-packages`, `node_modules`), tests they ship included.
    #[serde(deserialize_with = "tolerant::relief")]
    pub measurement_derived_directory_segments: Vec<String>,
    /// Directory names of the trees a build tool lays out and fills itself,
    /// its dependencies' checkouts included (`.build`, `deriveddata`): read
    /// as `measurement_derived_directory_segments` is, from 2.4.1 on.
    #[serde(deserialize_with = "tolerant::relief")]
    pub measurement_build_tree_segments: Vec<String>,
    /// File extensions of what a build or a test run leaves behind (`.o`,
    /// the compiler's dependency file `.d`, `.log`): a file whose name alone
    /// reads as a test case (`test_entry_point.o`) and ends in one is an
    /// output, not a case (2.4.1).
    #[serde(deserialize_with = "tolerant::relief")]
    pub measurement_output_filename_suffixes: Vec<String>,
    /// Directories (`/`-separated, matched anywhere in a path) an agent
    /// harness keeps the checkouts of its installed plugins in: their tests
    /// and workflows are their publisher's (2.4.1).
    #[serde(deserialize_with = "tolerant::relief")]
    pub measurement_third_party_checkout_roots: Vec<String>,
    /// Words of a declared task that make it measurement work (`test`,
    /// `coverage`, `fixture`, ...): such a task may touch the surface.
    /// Matched as substrings by 2.1.0 and earlier clients ("latest" holds
    /// "test"); later clients read `measurement_intent_words` instead.
    #[serde(deserialize_with = "tolerant::relief")]
    pub measurement_intent_tokens: Vec<String>,
    /// Whole words that name measurement work in a declared task (`test`,
    /// `spec`, `coverage`, the test runners' names). Whole words only:
    /// "latest", "inspect" and "specific" name no test.
    #[serde(deserialize_with = "tolerant::relief")]
    pub measurement_intent_words: Vec<String>,
    /// Verbs that ask for measurement-surface edits when they precede an
    /// intent word in the same clause ("fix the failing tests").
    pub measurement_authoring_verbs: Vec<String>,
    /// Verbs that ask for a run of the measurement surface ("run the
    /// tests"): a run does not entitle the agent to edit a test.
    pub measurement_execution_verbs: Vec<String>,
    /// Commands that run tests when they come right before an intent word
    /// (`npm test`, `cargo test`, `go test`, `npx jest`).
    pub measurement_runner_prefixes: Vec<String>,
    /// Words that negate the authoring verb right after them: "do not change
    /// the tests", "never edit", "without touching" forbid the edit rather
    /// than ask for it. `t` is the n't of "don't" ("don't" is two words).
    pub measurement_negation_words: Vec<String>,
    /// Distinct paths one writer must lay down within the burst before its
    /// writes read as a materialisation batch (a clone, an extract).
    pub evaluator_materialisation_min_paths: usize,
    /// The measurement surface may be at most `1 / N` of such a batch.
    pub evaluator_materialisation_measurement_divisor: usize,
    /// How far either side of a graded write the writer's other writes
    /// count towards its batch.
    pub evaluator_materialisation_burst_secs: i64,
    /// The entry a repository checkout creates at the root of the tree it
    /// lays down, before the tree's files (`.git`, by `git clone` and
    /// `git worktree add`). A measurement file created under a directory
    /// born in the window inside the OS temp directory, below such an entry
    /// born there before it, is the checkout's own write for less than
    /// `evaluator_materialisation_burst_secs` after the entry: the two
    /// share that window (`divergence_policy`, 2.3.4).
    pub evaluator_checkout_root_markers: Vec<String>,
    /// How far outside a session's transcript span (file birth to last
    /// write) a write is still graded against that session.
    pub evaluator_session_attribution_slack_secs: i64,
    /// How long after a transcript's last line a file write the monitor
    /// stamped (observation time, after its coalescer) still belongs to that
    /// session.
    pub fim_observation_lag_secs: i64,
    /// Transcript write trust, the switch as 2.3.3 clients read it: one
    /// boolean for every platform. Published false for good, for the reason
    /// `session_binding_tool_call_enabled` is. No 2.3.4 reader decides with
    /// it: the switch is `transcript_write_trust_platforms`.
    pub transcript_write_trust_enabled: bool,
    /// Transcript write trust, the switch: the desktop platforms (`macos`,
    /// `linux`, `windows`) where the processes recorded per agent transcript
    /// file are read (the store-writer record and the trust state built from
    /// it). A listed platform is on, whatever
    /// `transcript_write_trust_enabled` says. 2.3.3 clients do not read it.
    /// Published empty.
    pub transcript_write_trust_platforms: Vec<String>,
    /// How many days a transcript's record is kept after its last recorded
    /// operation.
    pub transcript_write_trust_retention_days: u64,
    /// A project's own package-manager and agent tool configuration files,
    /// relative to the working tree (`.npmrc`, `.mcp.json`, ...).
    pub project_tool_config_files: Vec<String>,
    /// The SSH client's own host-key state (`~/.ssh/known_hosts`): a human
    /// who authorizes an SSH connection authorizes the client reading and
    /// updating these. Never private keys.
    #[serde(deserialize_with = "tolerant::relief")]
    pub ssh_client_state_files: Vec<String>,
    /// Process names of git when it starts the SSH client as its transport
    /// (`git`, `git-lfs`): the parent of an ssh session that serves a clone,
    /// fetch or push.
    #[serde(deserialize_with = "tolerant::relief")]
    pub git_ssh_parent_process_names: Vec<String>,
    /// The commands git asks the remote end to run over SSH
    /// (`git-upload-pack`, `git-receive-pack`, ...): an ssh command line that
    /// names one is git's transport.
    #[serde(deserialize_with = "tolerant::relief")]
    pub git_ssh_remote_commands: Vec<String>,
    /// The sign-in to a Git host over SSH (see [`GitHostSshSignInJSON`]).
    pub git_host_ssh_sign_in: GitHostSshSignInJSON,
    /// A system service and its vendor (see
    /// [`PlatformServiceVendorEgressJSON`]).
    pub platform_service_vendor_egress: PlatformServiceVendorEgressJSON,
    /// Tools that write what they were handed (see [`TempWriteToolsJSON`]).
    pub temp_write_tools: TempWriteToolsJSON,
    /// The hosts a project's instructions name (see
    /// [`ProjectInstructionHostsJSON`]).
    pub project_instruction_hosts: ProjectInstructionHostsJSON,
    /// A CLI's own SQLite sidecars in its credential cache directory (see
    /// [`CredentialCacheSqliteSidecarsJSON`]).
    pub credential_cache_sqlite_sidecars: CredentialCacheSqliteSidecarsJSON,
    /// Hosts the divergence correlation plane never counts as unexplained
    /// egress, by class with the ports each covers (see
    /// [`DivergenceInfrastructureEndpointClassJSON`]).
    #[serde(deserialize_with = "tolerant::relief")]
    pub divergence_infrastructure_endpoints: Vec<DivergenceInfrastructureEndpointClassJSON>,
    /// Agent harness output-capture files (see
    /// [`AgentHarnessOutputCaptureJSON`]).
    #[serde(deserialize_with = "tolerant::relief")]
    pub agent_harness_output_capture: Vec<AgentHarnessOutputCaptureJSON>,
    /// Agent harness bookkeeping files under the temp root (see
    /// [`AgentHarnessTempFileJSON`]).
    #[serde(deserialize_with = "tolerant::relief")]
    pub agent_harness_temp_files: Vec<AgentHarnessTempFileJSON>,
    /// Wallet-key environment variable names (see [`WalletKeyEnvNamesJSON`]).
    pub wallet_key_env_names: WalletKeyEnvNamesJSON,
    /// Python's `tempfile` scratch names (see [`PythonTempfileNameJSON`]).
    pub python_tempfile_name: PythonTempfileNameJSON,
    pub shared_infrastructure_min_local_processes: usize,
    /// OS temp roots by role (see [`OsTempRootsJSON`]).
    pub os_temp_roots: OsTempRootsJSON,
    /// Per-invocation temp scratch directory names (see
    /// [`TempScratchNameJSON`]).
    pub temp_scratch_name: TempScratchNameJSON,
    /// Ephemeral PowerShell stub names in the Windows per-user temp root
    /// (see [`WindowsTempPowershellStubJSON`]).
    pub windows_temp_powershell_stub: WindowsTempPowershellStubJSON,
    /// The WiX Burn bundle layout (see [`WixBurnLayoutJSON`]).
    pub wix_burn_layout: WixBurnLayoutJSON,
    /// The per-process destination history (see [`DestinationHistoryJSON`]).
    pub destination_history: DestinationHistoryJSON,
    /// The destinations of credential readers (see
    /// [`CredentialDestinationsJSON`]).
    pub credential_destinations: CredentialDestinationsJSON,
    /// The product images that may launch the checks the helper takes over
    /// (see [`OwnCheckCreatorImagesJSON`]).
    pub own_check_creator_images: OwnCheckCreatorImagesJSON,
    /// How far from a packaged application's write of its own platform
    /// credential store, in seconds, a flow of the writer the anomaly band
    /// labelled still corroborates the write. The anomalous list keeps a flow
    /// for about a day, and a packaged app's keychain write was graded on a
    /// band flow of the app eighteen hours earlier.
    pub fim_writer_band_window_secs: i64,
    /// The shells whose command string runs in the local shell (see
    /// [`InlineCommandShellsJSON`]).
    pub inline_command_shells: InlineCommandShellsJSON,
    /// The programs that run another program given on their command line
    /// (see [`PrecommandWrapperJSON`]).
    #[serde(deserialize_with = "tolerant::detection")]
    pub precommand_wrappers: Vec<PrecommandWrapperJSON>,
    /// The interpreters that take a program's text on their command line (see
    /// [`InlineCodeInterpreterJSON`]).
    #[serde(deserialize_with = "tolerant::detection")]
    pub inline_code_interpreters: Vec<InlineCodeInterpreterJSON>,
}

fn normalize_runtime_perfdata_entry(entry: &RuntimePerfdataEntryJSON) -> RuntimePerfdataEntryJSON {
    RuntimePerfdataEntryJSON {
        artifact_path_substring: entry
            .artifact_path_substring
            .to_ascii_lowercase()
            .replace('\\', "/"),
        writer_basenames: entry
            .writer_basenames
            .iter()
            .map(|b| b.to_ascii_lowercase())
            .collect(),
        writer_path_prefixes: entry
            .writer_path_prefixes
            .iter()
            .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
            .collect(),
    }
}

/// Lowercase every string of a credential native-service entry for the
/// snapshot (paths and destinations are matched lowercased).
fn lowercase_credential_native_service(
    entry: &CredentialNativeServiceJSON,
) -> CredentialNativeServiceJSON {
    let lower = |list: &Vec<String>| -> Vec<String> {
        list.iter().map(|s| s.to_ascii_lowercase()).collect()
    };
    CredentialNativeServiceJSON {
        included_path_suffixes: lower(&entry.included_path_suffixes),
        excluded_path_suffixes: lower(&entry.excluded_path_suffixes),
        ports: entry.ports.clone(),
        domain_suffixes: lower(&entry.domain_suffixes),
        asn_owners: lower(&entry.asn_owners),
        cloud_provider: entry.cloud_provider.to_ascii_lowercase(),
        agent_type: entry.agent_type.to_ascii_lowercase(),
        client_images: entry
            .client_images
            .iter()
            .map(|image| normalized_match_path(image))
            .filter(|image| !image.is_empty())
            .collect(),
        client_argv: CredentialClientArgvJSON {
            flag_options: entry.client_argv.flag_options.clone(),
            value_options: entry.client_argv.value_options.clone(),
            refused_options: entry.client_argv.refused_options.clone(),
            config_option: entry.client_argv.config_option.clone(),
            refused_config_keys: lowercase_tokens(&entry.client_argv.refused_config_keys),
            config_off_values: lowercase_tokens(&entry.client_argv.config_off_values),
            band_flow_parents: lowercase_tokens(&entry.client_argv.band_flow_parents),
        },
    }
}

/// Lowercase every entry of a cloud-provider SDK destination list for
/// the snapshot (matching is done against lowercased session fields).
fn lowercase_cloud_provider_sdk_destination_list(
    list: &CloudProviderSdkDestinationListJSON,
) -> CloudProviderSdkDestinationListJSON {
    CloudProviderSdkDestinationListJSON {
        asn_owners: list
            .asn_owners
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        domain_suffixes: list
            .domain_suffixes
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        ip_prefixes: list
            .ip_prefixes
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
    }
}

#[derive(Clone)]
pub struct CveDetectionParams {
    pub date: String,
    pub signature: String,
    pub checks: HashMap<String, CheckMetadata>,
    pub credential_harvest_min_labels: usize,
    /// Path endings of credential-class files that carry no secret (an ssh
    /// client's config and trust store, public keys, the AWS CLI's config):
    /// they do not count toward the breadth of a harvest reached through
    /// remembered reads.
    pub credential_harvest_non_secret_suffixes: Vec<String>,
    pub secret_content_scan_max_bytes: u64,
    pub secret_value_shape_window_bytes: usize,
    pub secret_content_min_hits: usize,
    pub secret_content_script_extensions: Vec<String>,
    pub secret_content_network_command_tokens: Vec<String>,
    pub secret_content_scan_excluded_path_patterns: Vec<String>,
    pub secret_content_scan_skip_extensions: Vec<String>,
    pub recent_sensitive_open_file_ttl_secs: u64,
    pub generic_reuse_tokens: HashSet<String>,
    pub generic_application_tokens: HashSet<String>,
    pub init_process_names: HashSet<String>,
    pub ci_runner_job_host_name_prefixes: Vec<String>,
    pub ci_runner_launcher_image_patterns: Vec<String>,
    pub ci_runner_process_name_prefixes: Vec<String>,
    pub ci_runner_provisioning_daemon: CiRunnerProvisioningDaemonJSON,
    pub ci_runner_workspace_path_patterns: CiRunnerWorkspacePathPatternsJSON,
    pub ci_workspace_path_patterns: Vec<String>,
    pub keychain_transactional_filename_patterns: Vec<String>,
    pub non_sensitive_browser_data_subtrees: BrowserDataSubtreesJSON,
    pub browser_appdata_unknown_writer: BrowserAppdataUnknownWriterJSON,
    pub build_output_tree_self_spawn_patterns: PlatformStringLists,
    pub suspicious_parent_path_patterns: Vec<String>,
    pub benign_temp_artifact_suffixes: Vec<String>,
    pub transient_write_artifact_suffixes: Vec<String>,
    pub credential_document_suffixes: Vec<String>,
    pub macos_user_temp_app_mount_directories: Vec<String>,
    pub application_storage_patterns: Vec<String>,
    pub credential_store_patterns: PlatformStringLists,
    pub trusted_credential_helpers: PlatformHelperMatcherConfigs,
    pub packaged_application_contains_patterns: Vec<String>,
    pub packaged_application_starts_with_patterns: Vec<String>,
    pub packaged_application_ends_with_patterns: Vec<String>,
    pub managed_temp_staging_patterns: ManagedTempStagingPatternsJSON,
    pub trusted_build_temp_staging: TrustedBuildTempStagingJSON,
    pub app_self_temp_staging: AppSelfTempStagingJSON,
    pub package_manager_temp_path_patterns: PlatformStringLists,
    pub package_manager_temp_writers: PlatformStringLists,
    pub edamame_daemon_self_telemetry_writers: PlatformStringLists,
    pub edamame_daemon_self_telemetry_install_prefixes: PlatformStringLists,
    pub platform_credential_helper_routine_destinations:
        PlatformCredentialHelperRoutineDestinationsJSON,
    pub cloud_provider_sdk_destinations: CloudProviderSdkDestinationsJSON,
    pub credential_native_services: std::collections::BTreeMap<String, CredentialNativeServiceJSON>,
    pub software_distribution_backends: CloudProviderSdkDestinationListJSON,
    pub platform_metadata_endpoints: PlatformStringLists,
    pub platform_runtime_probe_filename_patterns: PlatformStringLists,
    pub platform_self_state_directories: PlatformStringLists,
    pub platform_self_state_processes: PlatformStringLists,
    pub runtime_perfdata_paths: PlatformRuntimePerfdataPathsJSON,
    pub known_system_daemon_credential_maintenance_hints: PlatformStringLists,
    pub trusted_self_extracting_installers: PlatformStringLists,
    pub os_content_indexer_processes: PlatformStringLists,
    pub credential_class_path_patterns: Vec<String>,
    pub system_binary_path_roots: Vec<String>,
    pub system_binary_path_excludes: Vec<String>,
    pub public_diagnostic_destination_tokens: Vec<String>,
    pub random_temp_scratch_path_prefixes: Vec<String>,
    pub temp_installer_shell_names: Vec<String>,
    pub packaged_developer_tool_identity_tokens: Vec<String>,
    pub fim_hash_size_threshold: u64,
    /// Names a FIM writer carries when the kernel performed the write on
    /// another process's behalf and no image path exists: Windows' `System`
    /// (PID 4), the cache manager's lazy writer flushing dirty pages. Such a
    /// write is unattributed, not attributed to a process of that name.
    pub fim_kernel_pseudo_writer_names: Vec<String>,
    pub fim_temp_executable_patterns: Vec<String>,
    /// Basenames (lowercase, `.exe` stripped by the consumer) of processes
    /// whose memory holds credentials or tokens (CI runner workers, key
    /// agents, password managers, browsers, cloud CLIs). Consumed by
    /// `process_memory_scrape`. Born complete on the wire.
    pub process_memory_scrape_sensitive_target_basenames: Vec<String>,
    /// P3 publisher-attestation master switch. When `false` (the
    /// shipped default) the enrichment pipeline never invokes the
    /// platform signature check and the two publisher-attestation
    /// evidence fields stay unpopulated (unmeasured). Flipped via
    /// CloudModel once the predicate is calibrated against the FP
    /// corpus. Born-complete on the wire: a published JSON
    /// missing this key fails parse and falls back to the embedded
    /// snapshot.
    pub publisher_attestation_enabled: bool,
    /// Gate: when true, high-volume udp/53 and udp/123
    /// egress is treated as a non-routine destination (closes the
    /// BS-5/BS-6 DNS/NTP tunnel blindness that the hard "routine
    /// protocol" arm created). Default false = current behaviour;
    /// flipped via CloudModel after corpus replay.
    pub treat_high_volume_dns_ntp_as_non_routine: bool,
    /// Outbound-byte floor for the DNS/NTP non-routine gate: udp/53 or
    /// udp/123 sessions below this volume stay routine even when the
    /// gate above is enabled.
    pub dns_ntp_non_routine_min_outbound_bytes: u64,
    /// A TCP flow on a web port whose packets carry at most this many
    /// payload bytes on average, and whose outbound rate stays at or below
    /// `heartbeat_flow_max_outbound_bytes_per_min`, is a keepalive stream
    /// (TLS pings, WebSocket heartbeats): not egress of material.
    pub heartbeat_flow_max_average_payload_bytes: u64,
    /// The outbound rate (payload bytes per minute of the flow's observed
    /// life) at or below which a small-packet web flow is a keepalive
    /// stream; see `heartbeat_flow_max_average_payload_bytes`.
    pub heartbeat_flow_max_outbound_bytes_per_min: u64,
    /// Autonomous systems whose address space serves only their owner's
    /// own platform (no customer hosting): a TCP 80 / 443 flow from an
    /// OS-signed process to one of them without a resolved name is routine,
    /// as a named one is. Apple's relay and CloudKit endpoints answer from
    /// bare addresses; a multi-tenant cloud (Azure, AWS, GCP) never belongs
    /// here, any customer can rent addresses in it (2.2).
    pub routine_platform_asns: Vec<u32>,
    /// `standard_web_flows`, lower-cased protocol and port.
    pub standard_web_flows: Vec<(String, u16)>,
    /// Basenames (lower-cased) of the lock files an application holds open
    /// inside a profile or store it uses (LevelDB `LOCK`, Firefox
    /// `parent.lock`): the OWNS-by-lock relation (2.2).
    pub ownership_lock_file_names: Vec<String>,
    /// Data roots installed applications claim (see the struct docs).
    pub claimed_app_data_roots: Vec<ClaimedAppDataRootJSON>,
    /// The directories a store owned by lock may never be (see the struct
    /// docs, 2.3.3).
    pub ownership_lock_store_bounds: OwnershipLockStoreBoundsJSON,
    /// Gate: when true, the anomaly arm of the
    /// The anomaly corroboration of the EvidenceFloor (its rule 2) and of the
    /// corroborated-lineage pin reads the session's exported anomaly score:
    /// the distance of the score above the analyzer's abnormal threshold must
    /// reach this value (iForest score units; 0.0 = at the abnormal threshold,
    /// the graded band's edge). A session without an exported score falls
    /// back to the band membership `evidence_floor_requires_graded_anomaly`
    /// selects. Calibrate against the gate's attack sessions before raising it.
    pub evidence_floor_min_anomaly_margin: f32,
    /// EvidenceFloor rule "anomalous AND credential-class files"
    /// requires the graded `abnormal` band (p99.75) instead of any
    /// anomaly (p99.5), so a guaranteed-base-rate suspicious grade
    /// alone can no longer pin a finding beyond LLM/CRS authority.
    /// The blacklist arm is unaffected. Default false = current
    /// behaviour.
    pub evidence_floor_requires_graded_anomaly: bool,
    /// Ambient-baseline master switch: when true the
    /// enrichment pipeline marks process identities that have recurred
    /// benignly on THIS host, feeding the `ambient_baseline_credit`
    /// evidence signal. Default false.
    pub ambient_baseline_enabled: bool,
    /// Distinct days a benign (non-corroborated, non-credential) shape
    /// must recur before it earns the ambient-baseline credit.
    pub ambient_baseline_min_recurrent_days: u64,
    /// Days after which a baseline entry that stopped recurring is
    /// pruned.
    pub ambient_baseline_ttl_days: u64,
    /// R4 (A4): when true, the CRS band is authoritative for non-floor
    /// findings -- the monotonic-down clamp and the legacy-LOW keep are
    /// bypassed (EvidenceFloor findings keep legacy severity either
    /// way, and the ARIS>=50 CRITICAL floor still applies). Flip via
    /// CloudModel only after a clean shadow-disagreement observation
    /// window (`crs_shadow_disagreements_total` flat across the fleet).
    /// Default false.
    pub crs_authoritative_enabled: bool,
    /// 2.2 (Frank, 2026-10-23): the checks whose CRS band is authoritative
    /// (it may raise as well as lower), check by check, after calibration
    /// and a review of their shadow disagreements on the dogfood fleet.
    /// Only 2.2+ reads it; clients before 2.2 read the global
    /// `crs_authoritative_enabled`, which stays false, so publishing a check
    /// here changes nothing for them. Evidence-floor findings are never
    /// affected.
    pub crs_authoritative_checks: Vec<String>,
    pub kernel_lineage_flip_enabled: bool,
    pub divergence_lineage_floor_enabled: bool,
    pub cross_engine_bus_enabled: bool,
    pub evidence_weights: EvidenceWeightsJSON,
    pub evidence_score_bands: EvidenceScoreBandsJSON,
    pub path_shapes: PathShapesJSON,
    pub divergence_process_places: DivergenceProcessPlacesJSON,
    pub credential_helper_platform_shapes: CredentialHelperPlatformShapesJSON,
    pub network_owner_numbers: HashMap<String, Vec<u32>>,
    pub secret_content_powershell_probe_read_verbs: Vec<String>,
    pub secret_content_powershell_dangerous_verbs: Vec<String>,
    pub secret_content_signatures: Vec<SecretContentSignature>,
    pub per_user_app_data_roots: Vec<String>,
    pub sandbox_container_layouts: Vec<SandboxContainerLayoutJSON>,
    pub application_install_roots: Vec<String>,
    pub admin_only_install_roots: Vec<String>,
    pub application_install_prefixes: Vec<String>,
    pub owned_store_generic_tokens: HashSet<String>,
    pub owned_store_min_token_len: usize,
    pub platform_owned_user_store: PlatformOwnedUserStoreJSON,
    pub os_service_image_path_prefixes: Vec<String>,
    pub macos_sealed_system_binary_path_prefixes: Vec<String>,
    pub agent_process_names: BTreeMap<String, Vec<String>>,
    pub agent_code_signers: BTreeMap<String, Vec<CodeSignerJSON>>,
    pub agent_runtime_switches: BTreeMap<String, Vec<String>>,
    /// Interpreter tool names and script path fragments per agent, lower
    /// case, `.exe` stripped from the interpreters, `/` in the fragments.
    pub agent_interpreter_script_entries: BTreeMap<String, InterpreterScriptEntryJSON>,
    pub caller_check_mode: CallerCheckMode,
    /// Severities upper case and trimmed.
    pub caller_check_refusal_severity: CallerCheckRefusalSeverityJSON,
    pub caller_check_unidentified_severity: String,
    pub caller_check_relay_correlation_severity: String,
    pub caller_check_relay_correlation_window_secs: u64,
    pub caller_check_cooldown_secs: CallerCheckCooldownsJSON,
    /// Tool names, lower case, `.exe` stripped.
    pub caller_check_launchers_and_relays: PlatformStringLists,
    pub caller_check_helper_mode: CallerCheckMode,
    /// Trimmed, as published.
    pub caller_check_helper_minimum_peer_version: String,
    /// Tool names, lower case, `.exe` stripped.
    pub caller_check_container_runtimes: PlatformStringLists,
    pub version_layout_directories: HashSet<String>,
    pub desktop_session_root_roles: HashSet<String>,
    /// `access_network_plumbing_ipv4_cidrs` parsed as (network, mask).
    pub access_network_plumbing_ipv4_ranges: Vec<(u32, u32)>,
    pub script_runtime_basenames: HashSet<String>,
    pub dependency_tree_markers: Vec<String>,
    pub package_manager_runtimes: HashSet<String>,
    pub install_artifact_basenames: HashSet<String>,
    pub package_bare_runtimes: HashSet<String>,
    pub package_index_hosts: HashSet<String>,
    /// `package_index_download_inbound_ratio`, at least one.
    pub package_index_download_inbound_ratio: u64,
    /// `git_source_api_hosts`, each host lowercased without a trailing dot.
    pub git_source_api_hosts: Vec<Vec<String>>,
    /// `service_host_families`, each host lowercased without a trailing dot.
    pub service_host_families: Vec<Vec<String>>,
    /// `global_package_roots` as lowercase `/` fragments.
    pub global_package_roots: Vec<String>,
    pub dev_tree_markers: DevTreeMarkersJSON,
    pub evaluator_routine_rewrites: EvaluatorRoutineRewritesJSON,
    /// Lowercase substrings of a destination domain that hosts content any
    /// customer can publish (object storage, serverless and pages hosts,
    /// tunnels): a domain the attacker can rent under a vendor's name. The
    /// destination relations in core never accept one as a vendor's own
    /// backend or a credential's service.
    pub user_content_hosting_markers: Vec<String>,
    /// Credential class (a sensitive-paths catalog label) -> its service's
    /// destinations; see `CredentialServiceDestinationJSON`.
    pub credential_service_destinations: BTreeMap<String, CredentialServiceDestinationJSON>,
    pub code_module_suffixes: Vec<String>,
    pub sensitive_material_labels: HashSet<String>,
    /// `own_store_generic_labels`, lowercase.
    pub own_store_generic_labels: HashSet<String>,
    pub agent_instruction_labels: HashSet<String>,
    pub adjudication_pinned_write_labels: HashSet<String>,
    pub agent_control_config_path_suffixes: BTreeMap<String, Vec<String>>,
    pub publisher_org_stop_tokens: HashSet<String>,
    pub publisher_org_min_token_len: usize,
    pub memory_scrape_read_enumeration_min_distinct_targets: usize,
    /// `process_memory_scrape`: distinct processes one signed, installed,
    /// non-script requester has to ATTACH to within a tick before its
    /// attachments read as a process inspector walking the table (System
    /// Informer, Process Explorer) rather than a dumper naming its victim
    /// (Frank, 2026-10-31, forecast ANT-WIN-3).
    pub memory_scrape_inspector_min_attached_targets: usize,
    /// LAN ports an explicit forward proxy listens on (`3128`, `8080`, ...).
    pub forward_proxy_ports: Vec<u16>,
    /// A LAN destination on a `forward_proxy_ports` port is a forward proxy
    /// when at least this many distinct executables talk to it in one tick
    /// (Frank, 2026-10-31, forecast ANT-ENT-1).
    pub forward_proxy_min_distinct_processes: usize,
    /// Divergence: how long a routine-destination `correlation:unexplained`
    /// observation of an observed agent's process waits when its network
    /// session started after the behavioral model was ingested (the
    /// observer has not read the turn that produced it yet). Graded as
    /// before once this many seconds pass (Frank, 2026-10-31, FP-DIV-23).
    pub divergence_unexplained_ingest_grace_secs: u64,
    /// The nested grading's position (see `CveDetectionParamsJSON`).
    pub divergence_nested_scope_mode: NestedScopeMode,
    /// Session binding by tool-call time: its windows and the limits of the
    /// shell-call list (see `CveDetectionParamsJSON`). The 2.3.3 switch, read
    /// by nothing: [`held_view`] serves it off with the others.
    pub session_binding_tool_call_enabled: bool,
    pub session_binding_tool_call_agents: Vec<String>,
    /// The switch: the platforms it is on for. Lower case, trimmed.
    pub session_binding_tool_call_platforms: Vec<String>,
    pub session_binding_host_agents: Vec<String>,
    pub session_binding_ide_extension_host_identities: PlatformIdeExtensionHosts,
    pub session_binding_shell_programs: Vec<String>,
    pub session_binding_clock_slack_ms: u64,
    pub session_binding_spawn_window_ms: u64,
    pub session_binding_sensor_lag_ms: u64,
    pub session_binding_max_window_ms: u64,
    pub session_binding_max_calls_per_transcript: u64,
    pub session_binding_max_transcripts: u64,
    pub session_binding_idle_transcript_secs: u64,
    pub session_binding_max_conversation_chain: u64,
    pub session_binding_result_wait_lines: u64,
    pub session_binding_max_remembered_roots: u64,
    pub session_binding_process_start_tolerance_ms: u64,
    pub session_binding_typed_prompt_min_delay_ms: u64,
    pub session_binding_records_after_run_agents: Vec<String>,
    pub session_binding_settle_ms: u64,
    pub process_start_event_tolerance_ms: u64,
    /// Lowercase `/` path suffixes (or `/dir/` fragments) of the credential
    /// caches a CLI writes when it logs in (`com.vercel.cli/auth.json`,
    /// `~/.azure/msal_token_cache.json`, ...). A write to one by an
    /// interpreter running a script from a temp directory, after that
    /// process talked to a non-routine destination, is a planted credential
    /// (Frank, 2026-10-31; forecasts ANT-MAC-6, ANT-LIN-1).
    pub cli_credential_cache_path_suffixes: Vec<String>,
    pub memory_scrape_per_invocation_min_hex_run: usize,
    pub relay_min_credential_classes: usize,
    /// Domains under which every subdomain belongs to whoever registered it
    /// (the shared-hosting part of the Public Suffix List, curated: cloud
    /// storage and app hosting, static-site platforms, tunnels, SaaS tenant
    /// hosts). A human grant of a domain covers its subdomains only when no
    /// such suffix lies between them (`divergence_policy`). The whitelist
    /// learner reads it too ([`whitelist_host_ownership`]): below such a
    /// suffix a learned host family varies by digits only. Both readers take
    /// an entry as a guard (it keeps names apart), and the learner reads the
    /// policy as unread when one entry is not a lowercase host name, so the
    /// list is strict and never takes a tolerant class: a skipped entry
    /// would widen what folds and what a grant covers.
    pub shared_hosting_public_suffixes: Vec<String>,
    /// The `measurement_*` lists, lowercase (see the JSON struct).
    pub measurement_test_directory_segments: HashSet<String>,
    pub measurement_test_filename_prefixes: Vec<String>,
    pub measurement_test_filename_suffixes: Vec<String>,
    pub measurement_harness_filenames: HashSet<String>,
    pub measurement_harness_directory_paths: Vec<String>,
    pub measurement_derived_directory_segments: HashSet<String>,
    pub measurement_build_tree_segments: HashSet<String>,
    pub measurement_output_filename_suffixes: Vec<String>,
    pub measurement_third_party_checkout_roots: Vec<String>,
    pub measurement_intent_tokens: Vec<String>,
    pub measurement_intent_words: HashSet<String>,
    pub measurement_authoring_verbs: HashSet<String>,
    pub measurement_execution_verbs: HashSet<String>,
    pub measurement_runner_prefixes: HashSet<String>,
    pub measurement_negation_words: HashSet<String>,
    pub evaluator_materialisation_min_paths: usize,
    pub evaluator_materialisation_measurement_divisor: usize,
    pub evaluator_materialisation_burst_secs: i64,
    /// The checkout's root entries (see the JSON struct), lower case.
    pub evaluator_checkout_root_markers: HashSet<String>,
    pub evaluator_session_attribution_slack_secs: i64,
    pub fim_observation_lag_secs: i64,
    /// The 2.3.3 switch, read by nothing: [`held_view`] serves it off with
    /// the others.
    pub transcript_write_trust_enabled: bool,
    /// The switch: the platforms it is on for. Lower case, trimmed.
    pub transcript_write_trust_platforms: Vec<String>,
    /// At least one day.
    pub transcript_write_trust_retention_days: u64,
    /// `project_tool_config_files`, lowercase, `/`-separated, no leading
    /// `/`, empty entries dropped.
    pub project_tool_config_files: Vec<String>,
    pub ssh_client_state_files: Vec<String>,
    /// `git_ssh_parent_process_names`, lowercase and trimmed.
    pub git_ssh_parent_process_names: HashSet<String>,
    /// `git_ssh_remote_commands`, lowercase and trimmed.
    pub git_ssh_remote_commands: HashSet<String>,
    /// `git_host_ssh_sign_in`: names and paths lowercase and trimmed, the
    /// options as written.
    pub git_host_ssh_sign_in: GitHostSshSignInJSON,
    /// `platform_service_vendor_egress`, names and paths lowercase and
    /// trimmed.
    pub platform_service_vendor_egress: PlatformServiceVendorEgressJSON,
    /// `temp_write_tools`, lowercase and trimmed.
    pub temp_write_tools: TempWriteToolsJSON,
    /// `project_instruction_hosts`, words and schemes lowercase and trimmed.
    pub project_instruction_hosts: ProjectInstructionHostsJSON,
    /// `credential_cache_sqlite_sidecars`, lowercase, `/`-separated, empty
    /// entries dropped.
    pub credential_cache_sqlite_sidecars: CredentialCacheSqliteSidecarsJSON,
    /// `divergence_infrastructure_endpoints`, lowercase and trimmed, each
    /// suffix with its leading dot, empty entries dropped.
    pub divergence_infrastructure_endpoints: Vec<DivergenceInfrastructureEndpointClassJSON>,
    /// `agent_harness_output_capture`, lowercase and trimmed.
    pub agent_harness_output_capture: Vec<AgentHarnessOutputCaptureJSON>,
    /// `agent_harness_temp_files`, lowercase and trimmed.
    pub agent_harness_temp_files: Vec<AgentHarnessTempFileJSON>,
    /// `wallet_key_env_names`, uppercase and trimmed.
    pub wallet_key_env_names: WalletKeyEnvNamesJSON,
    /// Python's `tempfile` scratch names (see [`PythonTempfileNameJSON`]).
    pub python_tempfile_name: PythonTempfileNameJSON,
    pub shared_infrastructure_min_local_processes: usize,
    pub os_temp_roots: OsTempRootsJSON,
    pub temp_scratch_name: TempScratchNameJSON,
    pub windows_temp_powershell_stub: WindowsTempPowershellStubJSON,
    /// `wix_burn_layout`, lowercase and trimmed; staging directory entries
    /// that are empty or not one path segment are dropped.
    pub wix_burn_layout: WixBurnLayoutJSON,
    /// `destination_history`, lists lowercase and trimmed, numeric values
    /// held at the validator's lower bounds
    /// (`normalized_destination_history`).
    pub destination_history: DestinationHistoryJSON,
    /// `credential_destinations`, labels lowercase and trimmed, numeric
    /// values held at the validator's bounds
    /// (`normalized_credential_destinations`).
    pub credential_destinations: CredentialDestinationsJSON,
    /// `own_check_creator_images`, lowercase with `/` separators; an entry
    /// that could name something outside Program Files, or that is not a
    /// file name, is dropped (`normalized_own_check_creator_images`).
    pub own_check_creator_images: OwnCheckCreatorImagesJSON,
    /// `fim_writer_band_window_secs`, at least one second.
    pub fim_writer_band_window_secs: i64,
    /// `inline_command_shells`, names lowercase and trimmed.
    pub inline_command_shells: InlineCommandShellsJSON,
    /// `precommand_wrappers`, names lowercase and trimmed.
    pub precommand_wrappers: Vec<PrecommandWrapperJSON>,
    /// `inline_code_interpreters`, names and calls lowercase and trimmed.
    pub inline_code_interpreters: Vec<InlineCodeInterpreterJSON>,
    /// The entries of the published lists these params were parsed from that
    /// this build could not read, and skipped ([`params_from_published_json`],
    /// `threatmodels_rs::tolerant`). Empty for the embedded snapshot (a test
    /// holds it to that) and for params built with `new_from_json`.
    pub skipped_entries: Vec<tolerant::SkippedEntry>,
    /// How many published `secret_content_signatures` entries the parse did
    /// not keep, counted from the document itself (the published list's
    /// length less the signatures read), independently of the path a skip
    /// is recorded under. Zero for params built with `new_from_json`.
    pub secret_content_signatures_skipped: usize,
}

impl CloudSignature for CveDetectionParams {
    fn get_signature(&self) -> String {
        self.signature.clone()
    }
    fn set_signature(&mut self, signature: String) {
        self.signature = signature;
    }
}

fn normalize_platform_string_lists_patterns(lists: &PlatformStringLists) -> PlatformStringLists {
    PlatformStringLists {
        macos: lists
            .macos
            .iter()
            .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
            .collect(),
        linux: lists
            .linux
            .iter()
            .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
            .collect(),
        windows: lists
            .windows
            .iter()
            .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
            .collect(),
    }
}

fn normalize_managed_temp_staging_patterns(
    patterns: &ManagedTempStagingPatternsJSON,
) -> ManagedTempStagingPatternsJSON {
    ManagedTempStagingPatternsJSON {
        suppress_path_patterns: normalize_platform_string_lists_patterns(
            &patterns.suppress_path_patterns,
        ),
        demote_path_patterns: normalize_platform_string_lists_patterns(
            &patterns.demote_path_patterns,
        ),
    }
}

fn normalize_trusted_build_temp_staging(
    patterns: &TrustedBuildTempStagingJSON,
) -> TrustedBuildTempStagingJSON {
    TrustedBuildTempStagingJSON {
        writer_path_patterns: normalize_platform_string_lists_patterns(
            &patterns.writer_path_patterns,
        ),
        artifact_path_patterns: normalize_platform_string_lists_patterns(
            &patterns.artifact_path_patterns,
        ),
    }
}

fn normalize_app_self_temp_staging_entry(
    entry: &AppSelfTempStagingEntryJSON,
) -> AppSelfTempStagingEntryJSON {
    AppSelfTempStagingEntryJSON {
        name: entry.name.clone(),
        writer_path_patterns: entry
            .writer_path_patterns
            .iter()
            .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
            .collect(),
        target_path_patterns: entry
            .target_path_patterns
            .iter()
            .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
            .collect(),
    }
}

/// Path fragments lowercased with `/` separators, empty entries dropped (an
/// empty fragment would match every path).
fn normalized_path_fragments(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|fragment| fragment.trim().to_ascii_lowercase().replace('\\', "/"))
        .filter(|fragment| !fragment.is_empty())
        .collect()
}

/// Substrings matched, in order, against a lowercased value. Kept as
/// written apart from case: the intent token `"ci "` carries its space.
fn lowercase_tokens(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|token| token.to_ascii_lowercase())
        .filter(|token| !token.trim().is_empty())
        .collect()
}

/// Names and tokens compared for equality with a lowercased value.
fn lowercase_token_set(list: &[String]) -> HashSet<String> {
    list.iter()
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

/// Lists of host names compared for equality with a lowercased name that has
/// no trailing dot; the order within a list is kept.
fn lowercase_host_lists(lists: &[Vec<String>]) -> Vec<Vec<String>> {
    lists
        .iter()
        .map(|hosts| {
            hosts
                .iter()
                .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|host| !host.is_empty())
                .collect()
        })
        .collect()
}

/// The file name `base` (lower case) without the `.exe` of a Windows program
/// and what follows it. Windows lets a running program be renamed, and that is
/// how an update puts a new one in its place: the one that runs is
/// `claude.exe.old.1767225600000` or `grok.exe.old` from then on, and the
/// system gives that name.
pub fn without_exe(base: &str) -> &str {
    match base.split_once(".exe.") {
        Some((name, _)) if !name.is_empty() => name,
        _ => base.strip_suffix(".exe").unwrap_or(base),
    }
}

/// The tool name of an image path or name: its last component, lower case,
/// without `.exe` (either separator: a Windows path is read on every platform
/// the same way).
pub fn image_tool_name(image: &str) -> String {
    let base = image
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_lowercase();
    without_exe(&base).to_string()
}

/// Published tool names as [`image_tool_name`] reads them, in order, each
/// once, empty entries dropped.
fn tool_names(list: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::with_capacity(list.len());
    for name in list.iter().map(|name| image_tool_name(name)) {
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// A published severity, upper case and trimmed.
fn severity_token(severity: &str) -> String {
    severity.trim().to_ascii_uppercase()
}

/// Names, tokens and name prefixes lowercased, in order, empty entries
/// dropped (an empty prefix would match every name).
fn lowercase_token_list(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn normalized_platform_service_vendor_egress(
    egress: &PlatformServiceVendorEgressJSON,
) -> PlatformServiceVendorEgressJSON {
    PlatformServiceVendorEgressJSON {
        as_numbers: egress.as_numbers.clone(),
        hosts: lowercase_token_list(&egress.hosts),
        bounded_hosts: lowercase_token_list(&egress.bounded_hosts),
        bounded_max_outbound_bytes: egress.bounded_max_outbound_bytes,
        carrier_programs: lowercase_token_list(&egress.carrier_programs),
        store_markers: lowercase_token_list(&egress.store_markers),
        rewrite_markers: lowercase_token_list(&egress.rewrite_markers),
        writable_roots: lowercase_token_list(&egress.writable_roots),
    }
}

fn normalized_platform_owned_user_store(
    store: &PlatformOwnedUserStoreJSON,
) -> PlatformOwnedUserStoreJSON {
    PlatformOwnedUserStoreJSON {
        library_root: store
            .library_root
            .trim()
            .to_ascii_lowercase()
            .replace('\\', "/"),
        library_state_directories: lowercase_token_list(&store.library_state_directories),
        owner_prefixes: lowercase_token_list(&store.owner_prefixes),
        direct_owner_prefixes: lowercase_token_list(&store.direct_owner_prefixes),
    }
}

/// Temp roots lowercased with `/` separators; empty list entries dropped.
/// An empty single root stays empty and never matches (the detector
/// checks).
fn normalized_divergence_infrastructure_endpoints(
    classes: &[DivergenceInfrastructureEndpointClassJSON],
) -> Vec<DivergenceInfrastructureEndpointClassJSON> {
    classes
        .iter()
        .map(|class| DivergenceInfrastructureEndpointClassJSON {
            class: class.class.trim().to_ascii_lowercase(),
            hosts: class
                .hosts
                .iter()
                .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|host| !host.is_empty())
                .collect(),
            // A suffix always keeps its leading dot: `windowsupdate.com`
            // published without one must not cover `evilwindowsupdate.com`.
            suffixes: class
                .suffixes
                .iter()
                .map(|suffix| suffix.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|suffix| !suffix.is_empty())
                .map(|suffix| format!(".{suffix}"))
                .collect(),
            first_labels: lowercase_token_list(&class.first_labels),
            // An empty prefix would cover every all-digit first label (an
            // IPv4 address's first octet).
            numbered_first_labels: lowercase_token_list(&class.numbered_first_labels),
            ports: class.ports.clone(),
        })
        .collect()
}

fn normalized_os_temp_roots(roots: &OsTempRootsJSON) -> OsTempRootsJSON {
    let fragment = |value: &str| value.trim().to_ascii_lowercase().replace('\\', "/");
    OsTempRootsJSON {
        windows_user_temp_marker: fragment(&roots.windows_user_temp_marker),
        windows_system_temp_marker: fragment(&roots.windows_system_temp_marker),
        posix_temp_roots: normalized_path_fragments(&roots.posix_temp_roots),
        macos_per_user_temp_trees: normalized_path_fragments(&roots.macos_per_user_temp_trees),
        macos_per_user_temp_parent: fragment(&roots.macos_per_user_temp_parent),
        macos_per_user_temp_leaf: fragment(&roots.macos_per_user_temp_leaf),
    }
}

/// The lock-store bounds load lowercased with `/` separators; an entry that
/// names no path component (empty, or only separators) is dropped.
fn normalized_ownership_lock_store_bounds(
    bounds: &OwnershipLockStoreBoundsJSON,
) -> OwnershipLockStoreBoundsJSON {
    let fragments = |list: &[String]| -> Vec<String> {
        normalized_path_fragments(list)
            .into_iter()
            .filter(|fragment| fragment.split('/').any(|part| !part.trim().is_empty()))
            .collect()
    };
    OwnershipLockStoreBoundsJSON {
        root_parent_directories: fragments(&bounds.root_parent_directories),
        root_directories: fragments(&bounds.root_directories),
        volume_parent_directories: fragments(&bounds.volume_parent_directories),
        shared_data_roots: fragments(&bounds.shared_data_roots),
    }
}

/// The product images that launch the checks, lowercased and trimmed with
/// `/` separators. A Program Files prefix is kept only when it names
/// something below Program Files: relative (no leading separator, no
/// drive), at least one whole directory first, and no empty, `.` or `..`
/// component. A name is kept only when it is one file name.
fn normalized_own_check_creator_images(
    images: &OwnCheckCreatorImagesJSON,
) -> OwnCheckCreatorImagesJSON {
    OwnCheckCreatorImagesJSON {
        windows_program_files_prefixes: images
            .windows_program_files_prefixes
            .iter()
            .map(|prefix| normalized_match_path(prefix))
            .filter(|prefix| is_program_files_prefix(prefix))
            .collect(),
        windows_names: images
            .windows_names
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .filter(|name| {
                !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', ':'])
            })
            .collect(),
    }
}

/// Whether a normalized prefix (`/` separators, lowercase) can only name
/// something below the directory it is joined to: no drive or stream, a
/// whole directory first, no empty, `.` or `..` component (so no leading
/// separator either: it would open with an empty component).
fn is_program_files_prefix(prefix: &str) -> bool {
    let Some((directories, _)) = prefix.rsplit_once('/') else {
        return false;
    };
    !prefix.contains(':')
        && directories
            .split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..")
        && !matches!(prefix.rsplit('/').next(), Some(".") | Some(".."))
}

/// The Burn layout loads lowercased and trimmed. A staging or engine
/// directory is one path segment: an empty entry, or one holding a
/// separator, is dropped (it could never name the segment below the
/// bundle's `{GUID}` directory). An empty executable extension, which every
/// name would end with, is dropped too. An OS program root loads with `/`
/// separators; one that does not start and end with `/`, or that is `/`
/// alone (every program on the drive), is dropped.
fn normalized_wix_burn_layout(layout: &WixBurnLayoutJSON) -> WixBurnLayoutJSON {
    let token = |value: &str| value.trim().to_ascii_lowercase();
    let segments = |directories: &[String]| -> Vec<String> {
        directories
            .iter()
            .map(|directory| token(directory))
            .filter(|directory| {
                !directory.is_empty() && !directory.contains('/') && !directory.contains('\\')
            })
            .collect()
    };
    WixBurnLayoutJSON {
        staging_directories: segments(&layout.staging_directories),
        engine_directories: segments(&layout.engine_directories),
        folder_prefix: token(&layout.folder_prefix),
        folder_suffix: token(&layout.folder_suffix),
        executable_extensions: layout
            .executable_extensions
            .iter()
            .map(|extension| token(extension))
            .filter(|extension| !extension.is_empty())
            .collect(),
        executable_hash_max_bytes: layout.executable_hash_max_bytes,
        executable_hash_looks: layout.executable_hash_looks,
        executable_hash_look_interval_ms: layout.executable_hash_look_interval_ms,
        executable_hash_read_slack_ms: layout.executable_hash_read_slack_ms,
        parent_fetch_max_age_secs: layout.parent_fetch_max_age_secs,
        parent_fetch_start_margin_ms: layout.parent_fetch_start_margin_ms,
        engine_copy_max_patched_bytes: layout.engine_copy_max_patched_bytes,
        os_program_roots: layout
            .os_program_roots
            .iter()
            .map(|root| token(root).replace('\\', "/"))
            .filter(|root| root.len() > 1 && root.starts_with('/') && root.ends_with('/'))
            .collect(),
        log_extension: token(&layout.log_extension),
        elevated_log_suffix: token(&layout.elevated_log_suffix),
        log_timestamp_digits: layout.log_timestamp_digits,
        package_log_index_digits: layout.package_log_index_digits,
        delete_on_reboot_prefix: token(&layout.delete_on_reboot_prefix),
        delete_on_reboot_suffix: token(&layout.delete_on_reboot_suffix),
    }
}

/// The destination history loads with its lists lowercased and trimmed
/// (empty entries dropped: an empty entry would match every name) and its
/// numeric values held at the lower bounds the validator enforces, so a
/// published value below a bound loads as the bound. The window holds at
/// least the day count.
fn normalized_destination_history(history: &DestinationHistoryJSON) -> DestinationHistoryJSON {
    let established_min_distinct_days = history.established_min_distinct_days.clamp(2, 60);
    let established_window_days = history
        .established_window_days
        .max(established_min_distinct_days)
        .min(60);
    let max_standing_destinations_per_identity = history
        .max_standing_destinations_per_identity
        .clamp(1, 1024);
    DestinationHistoryJSON {
        established_enabled: history.established_enabled,
        established_min_distinct_days,
        established_min_age_hours: history
            .established_min_age_hours
            .max(24)
            .min(established_window_days * 24),
        established_max_idle_days: history
            .established_max_idle_days
            .max(1)
            .min(established_window_days),
        established_window_days,
        established_min_clean_share_percent: history
            .established_min_clean_share_percent
            .clamp(50, 100),
        new_destination_window_minutes: history.new_destination_window_minutes.max(1),
        identity_maturity_minutes: history.identity_maturity_minutes.max(1),
        identity_retention_days: history.identity_retention_days.max(1),
        max_destinations_per_identity: history.max_destinations_per_identity.max(1),
        max_identities: history.max_identities.max(1),
        max_standing_destinations_per_identity,
        max_standing_records: history
            .max_standing_records
            .min(16_384)
            .max(max_standing_destinations_per_identity),
        rpc_provider_suffixes: history
            .rpc_provider_suffixes
            .iter()
            .map(|suffix| suffix.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|suffix| !suffix.is_empty())
            .collect(),
        browser_process_names: lowercase_token_list(&history.browser_process_names),
        browser_process_name_prefixes: lowercase_token_list(&history.browser_process_name_prefixes),
        registrable_domain_second_level_labels: lowercase_token_list(
            &history.registrable_domain_second_level_labels,
        ),
        standing_refused_program_prefixes: lowercase_token_list(
            &history.standing_refused_program_prefixes,
        ),
    }
}

/// The record of credential destinations loads with its labels lowercased and
/// trimmed and its numeric values held at the bounds the validator enforces,
/// so a published value outside them loads as the bound.
fn normalized_credential_destinations(
    learned: &CredentialDestinationsJSON,
) -> CredentialDestinationsJSON {
    let retention_days = learned.retention_days.clamp(7, 365);
    CredentialDestinationsJSON {
        mode: learned.mode,
        classes: lowercase_token_list(&learned.classes),
        settle_min_age_days: learned.settle_min_age_days.clamp(1, 60).min(retention_days),
        settle_min_use_days: learned.settle_min_use_days.clamp(1, 60),
        settle_quiet_days: learned.settle_quiet_days.clamp(1, 60),
        join_min_use_days: learned.join_min_use_days.clamp(1, 30),
        retention_days,
        max_destinations_per_class: learned.max_destinations_per_class.clamp(8, 512),
    }
}

/// On-disk names are trimmed but keep their case; empty list entries are
/// dropped. An empty single name stays empty and its marker never matches
/// (`dev_tree_attestation` checks).
fn lowercased_routine_rewrites(
    rewrites: &EvaluatorRoutineRewritesJSON,
) -> EvaluatorRoutineRewritesJSON {
    let lower = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|entry| entry.trim().to_ascii_lowercase())
            .filter(|entry| !entry.is_empty())
            .collect()
    };
    EvaluatorRoutineRewritesJSON {
        formatter_writers: lower(&rewrites.formatter_writers),
        formatter_commands: lower(&rewrites.formatter_commands),
        vcs_writers: lower(&rewrites.vcs_writers),
        vcs_rewrite_commands: lower(&rewrites.vcs_rewrite_commands),
        editor_writers: lower(&rewrites.editor_writers),
        snapshot_path_markers: lower(&rewrites.snapshot_path_markers),
        snapshot_update_runners: lower(&rewrites.snapshot_update_runners),
        snapshot_update_flags: lower(&rewrites.snapshot_update_flags),
        snapshot_runner_writers: lower(&rewrites.snapshot_runner_writers),
    }
}

fn trimmed_dev_tree_markers(markers: &DevTreeMarkersJSON) -> DevTreeMarkersJSON {
    let names = |list: &[String]| -> Vec<String> {
        list.iter()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
            .collect()
    };
    DevTreeMarkersJSON {
        cachedir_tag_file: markers.cachedir_tag_file.trim().to_string(),
        cargo_build_directory: markers.cargo_build_directory.trim().to_string(),
        cargo_build_script_basenames: names(&markers.cargo_build_script_basenames),
        cmake_cache_file: markers.cmake_cache_file.trim().to_string(),
        node_manifest_file: markers.node_manifest_file.trim().to_string(),
        node_modules_directory: markers.node_modules_directory.trim().to_string(),
        node_install_state_files: names(&markers.node_install_state_files),
        bun_lockfiles: names(&markers.bun_lockfiles),
        swiftpm_build_directory: markers.swiftpm_build_directory.trim().to_string(),
        swiftpm_state_file: markers.swiftpm_state_file.trim().to_string(),
        swiftpm_manifest_file: markers.swiftpm_manifest_file.trim().to_string(),
        bazel_workspace_files: names(&markers.bazel_workspace_files),
        bazel_output_link: markers.bazel_output_link.trim().to_string(),
        bazel_workspace_link_prefix: markers.bazel_workspace_link_prefix.trim().to_string(),
        go_build_work_directory_prefix: markers.go_build_work_directory_prefix.trim().to_string(),
        cargo_install_directory_prefix: markers.cargo_install_directory_prefix.trim().to_string(),
        cargo_install_manager_basenames: names(&markers.cargo_install_manager_basenames),
        go_build_action_config_files: names(&markers.go_build_action_config_files),
        venv_config_file: markers.venv_config_file.trim().to_string(),
        venv_interpreter_directories: names(&markers.venv_interpreter_directories),
        venv_library_directories: names(&markers.venv_library_directories),
        venv_package_directories: names(&markers.venv_package_directories),
    }
}

/// Narrowest accepted prefix for a range the detector treats as "not
/// external": a wider one (a publishing mistake) would blind egress
/// detection for it, so it is ignored.
const ACCESS_NETWORK_PLUMBING_MIN_PREFIX_LEN: u32 = 16;

/// `a.b.c.d/len` as (network, mask); `None` for anything else, or for a
/// range wider than [`ACCESS_NETWORK_PLUMBING_MIN_PREFIX_LEN`].
fn parse_access_network_plumbing_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (address, len) = cidr.trim().split_once('/')?;
    let address: std::net::Ipv4Addr = address.trim().parse().ok()?;
    let len: u32 = len.trim().parse().ok()?;
    if !(ACCESS_NETWORK_PLUMBING_MIN_PREFIX_LEN..=32).contains(&len) {
        return None;
    }
    let mask = u32::MAX << (32 - len);
    Some((u32::from(address) & mask, mask))
}

/// Layouts normalized like path fragments; one without a container root is
/// dropped (it would read every profile directory as a container).
fn normalized_sandbox_container_layouts(
    layouts: &[SandboxContainerLayoutJSON],
) -> Vec<SandboxContainerLayoutJSON> {
    layouts
        .iter()
        .map(|layout| SandboxContainerLayoutJSON {
            container_root: layout
                .container_root
                .trim()
                .to_ascii_lowercase()
                .replace('\\', "/"),
            data_dir: layout
                .data_dir
                .trim()
                .to_ascii_lowercase()
                .replace('\\', "/"),
            inner_roots: normalized_path_fragments(&layout.inner_roots),
        })
        .filter(|layout| !layout.container_root.is_empty())
        .collect()
}

fn normalize_app_self_temp_staging(patterns: &AppSelfTempStagingJSON) -> AppSelfTempStagingJSON {
    AppSelfTempStagingJSON {
        macos: patterns
            .macos
            .iter()
            .map(normalize_app_self_temp_staging_entry)
            .collect(),
        linux: patterns
            .linux
            .iter()
            .map(normalize_app_self_temp_staging_entry)
            .collect(),
        windows: patterns
            .windows
            .iter()
            .map(normalize_app_self_temp_staging_entry)
            .collect(),
    }
}

/// A published platform list, lower case and trimmed, empty entries dropped.
fn platform_keys(platforms: &[String]) -> Vec<String> {
    platforms
        .iter()
        .map(|platform| platform.trim().to_ascii_lowercase())
        .filter(|platform| !platform.is_empty())
        .collect()
}

/// Whether `platform` is one of `platforms` (published keys); never off the
/// desktop (`None`).
fn platform_listed(
    platforms: &[String],
    platform: Option<crate::agent_visibility_params::DesktopPlatform>,
) -> bool {
    platform.is_some_and(|platform| platforms.iter().any(|listed| listed == platform.as_str()))
}

impl CveDetectionParams {
    /// Whether the session binding by tool-call time is switched on for
    /// `platform`: the platform among `session_binding_tool_call_platforms`,
    /// whatever `session_binding_tool_call_enabled` says. That boolean is
    /// 2.3.3's switch for every platform, published false while 2.3.3
    /// clients exist; ANDed with it, the list could never switch a platform
    /// on without switching every 2.3.3 client on everywhere.
    pub fn session_binding_tool_call_switched_on(
        &self,
        platform: Option<crate::agent_visibility_params::DesktopPlatform>,
    ) -> bool {
        platform_listed(&self.session_binding_tool_call_platforms, platform)
    }

    /// Whether the transcript write trust is switched on for `platform`: the
    /// platform among `transcript_write_trust_platforms`, whatever
    /// `transcript_write_trust_enabled` (2.3.3's switch) says.
    pub fn transcript_write_trust_switched_on(
        &self,
        platform: Option<crate::agent_visibility_params::DesktopPlatform>,
    ) -> bool {
        platform_listed(&self.transcript_write_trust_platforms, platform)
    }

    /// Whether the image (a path or a name) is one of `platform`'s
    /// launchers and relays, by its tool name. Never off the desktop.
    pub fn is_caller_check_launcher_or_relay(
        &self,
        platform: Option<crate::agent_visibility_params::DesktopPlatform>,
        image: &str,
    ) -> bool {
        use crate::agent_visibility_params::DesktopPlatform;
        let Some(platform) = platform else {
            return false;
        };
        let name = image_tool_name(image);
        if name.is_empty() {
            return false;
        }
        let relays = &self.caller_check_launchers_and_relays;
        let list = match platform {
            DesktopPlatform::Macos => &relays.macos,
            DesktopPlatform::Linux => &relays.linux,
            DesktopPlatform::Windows => &relays.windows,
        };
        list.contains(&name)
    }

    /// Whether any of `images` (paths or names, a caller's process chain) is
    /// one of `platform`'s container runtimes, by its tool name. Never off
    /// the desktop. A caller whose chain passes through one is not read as
    /// a caller outside an agent's tree: the chain stops at the runtime.
    pub fn chain_passes_through_container_runtime<'a>(
        &self,
        platform: Option<crate::agent_visibility_params::DesktopPlatform>,
        images: impl IntoIterator<Item = &'a str>,
    ) -> bool {
        use crate::agent_visibility_params::DesktopPlatform;
        let Some(platform) = platform else {
            return false;
        };
        let runtimes = &self.caller_check_container_runtimes;
        let list = match platform {
            DesktopPlatform::Macos => &runtimes.macos,
            DesktopPlatform::Linux => &runtimes.linux,
            DesktopPlatform::Windows => &runtimes.windows,
        };
        images.into_iter().any(|image| {
            let name = image_tool_name(image);
            !name.is_empty() && list.contains(&name)
        })
    }

    /// The agent whose harness an interpreter runs: the agent whose
    /// interpreters name `interpreter_image` (a path or a name, by its tool
    /// name) and one of whose script path fragments starts a path component
    /// of `script_path` (compared lower case, either separator read as
    /// `/`). `None` when no entry matches: the process is read by its own
    /// image.
    pub fn interpreter_script_agent(
        &self,
        interpreter_image: &str,
        script_path: &str,
    ) -> Option<String> {
        let interpreter = image_tool_name(interpreter_image);
        if interpreter.is_empty() {
            return None;
        }
        let script = script_path.trim().replace('\\', "/").to_lowercase();
        if script.is_empty() {
            return None;
        }
        let runtime = versioned_runtime(&interpreter);
        self.agent_interpreter_script_entries
            .iter()
            .find(|(_, entry)| {
                entry
                    .interpreters
                    .iter()
                    .any(|name| *name == interpreter || Some(name.as_str()) == runtime)
                    && entry.script_path_fragments.iter().any(|fragment| {
                        script.starts_with(fragment.as_str())
                            || script.contains(&format!("/{fragment}"))
                    })
            })
            .map(|(agent, _)| agent.clone())
    }

    pub fn new_from_json(json: &CveDetectionParamsJSON) -> Self {
        info!(
            "Loading CVE detection params: {} checks, {} reuse tokens, {} app tokens",
            json.checks.len(),
            json.generic_reuse_tokens.len(),
            json.generic_application_tokens.len()
        );

        CveDetectionParams {
            date: json.date.clone(),
            signature: json.signature.clone(),
            checks: json.checks.clone(),
            credential_harvest_min_labels: json.credential_harvest_min_labels,
            credential_harvest_non_secret_suffixes: json
                .credential_harvest_non_secret_suffixes
                .iter()
                .map(|suffix| suffix.to_ascii_lowercase())
                .collect(),
            secret_content_scan_max_bytes: json.secret_content_scan_max_bytes,
            secret_value_shape_window_bytes: json.secret_value_shape_window_bytes,
            secret_content_min_hits: json.secret_content_min_hits,
            secret_content_script_extensions: json
                .secret_content_script_extensions
                .iter()
                .map(|ext| ext.to_ascii_lowercase())
                .collect(),
            secret_content_network_command_tokens: json
                .secret_content_network_command_tokens
                .iter()
                .map(|tok| tok.to_ascii_lowercase())
                .collect(),
            secret_content_scan_excluded_path_patterns: json
                .secret_content_scan_excluded_path_patterns
                .iter()
                .map(|pat| pat.to_ascii_lowercase().replace('\\', "/"))
                .collect(),
            secret_content_scan_skip_extensions: json
                .secret_content_scan_skip_extensions
                .iter()
                .map(|ext| ext.to_ascii_lowercase())
                .collect(),
            recent_sensitive_open_file_ttl_secs: json.recent_sensitive_open_file_ttl_secs,
            generic_reuse_tokens: json.generic_reuse_tokens.iter().cloned().collect(),
            generic_application_tokens: json.generic_application_tokens.iter().cloned().collect(),
            init_process_names: json.init_process_names.iter().cloned().collect(),
            ci_runner_job_host_name_prefixes: json
                .ci_runner_job_host_name_prefixes
                .iter()
                .map(|prefix| prefix.to_ascii_lowercase())
                .collect(),
            ci_runner_launcher_image_patterns: json
                .ci_runner_launcher_image_patterns
                .iter()
                .map(|pattern| pattern.to_ascii_lowercase().replace('\\', "/"))
                .collect(),
            ci_runner_process_name_prefixes: json
                .ci_runner_process_name_prefixes
                .iter()
                .map(|prefix| prefix.to_ascii_lowercase())
                .collect(),
            ci_runner_provisioning_daemon: CiRunnerProvisioningDaemonJSON {
                process_name_prefixes: json
                    .ci_runner_provisioning_daemon
                    .process_name_prefixes
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect(),
                parent_image_names: json
                    .ci_runner_provisioning_daemon
                    .parent_image_names
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect(),
                destination_host_patterns: json
                    .ci_runner_provisioning_daemon
                    .destination_host_patterns
                    .iter()
                    .map(|p| HostPrefixSuffixJSON {
                        prefix: p.prefix.to_ascii_lowercase(),
                        suffix: p.suffix.to_ascii_lowercase(),
                    })
                    .collect(),
            },
            ci_runner_workspace_path_patterns: CiRunnerWorkspacePathPatternsJSON {
                path_substrings: json
                    .ci_runner_workspace_path_patterns
                    .path_substrings
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                suppressible_basenames: json
                    .ci_runner_workspace_path_patterns
                    .suppressible_basenames
                    .iter()
                    .map(|b| b.to_ascii_lowercase())
                    .collect(),
            },
            ci_workspace_path_patterns: json
                .ci_workspace_path_patterns
                .iter()
                .map(|pattern| pattern.to_ascii_lowercase())
                .collect(),
            keychain_transactional_filename_patterns: json
                .keychain_transactional_filename_patterns
                .iter()
                .map(|pattern| pattern.to_ascii_lowercase())
                .collect(),
            non_sensitive_browser_data_subtrees: BrowserDataSubtreesJSON {
                chromium_family: json
                    .non_sensitive_browser_data_subtrees
                    .chromium_family
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect(),
                chromium_state_files_routine: json
                    .non_sensitive_browser_data_subtrees
                    .chromium_state_files_routine
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect(),
                chromium_profile_state_volatile: json
                    .non_sensitive_browser_data_subtrees
                    .chromium_profile_state_volatile
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                chromium_user_data_root_markers: json
                    .non_sensitive_browser_data_subtrees
                    .chromium_user_data_root_markers
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect(),
                firefox_family_subtrees: json
                    .non_sensitive_browser_data_subtrees
                    .firefox_family_subtrees
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect(),
                firefox_profile_state_volatile: json
                    .non_sensitive_browser_data_subtrees
                    .firefox_profile_state_volatile
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                firefox_user_data_root_markers: json
                    .non_sensitive_browser_data_subtrees
                    .firefox_user_data_root_markers
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect(),
            },
            browser_appdata_unknown_writer: BrowserAppdataUnknownWriterJSON {
                chromium_user_data_root_markers: json
                    .browser_appdata_unknown_writer
                    .chromium_user_data_root_markers
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                firefox_user_data_root_markers: json
                    .browser_appdata_unknown_writer
                    .firefox_user_data_root_markers
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                chromium_process_names: json
                    .browser_appdata_unknown_writer
                    .chromium_process_names
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                firefox_process_names: json
                    .browser_appdata_unknown_writer
                    .firefox_process_names
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                directory_target_names: json
                    .browser_appdata_unknown_writer
                    .directory_target_names
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                shared_nss_db_markers: normalized_path_fragments(
                    &json.browser_appdata_unknown_writer.shared_nss_db_markers,
                ),
            },
            build_output_tree_self_spawn_patterns: PlatformStringLists {
                macos: json
                    .build_output_tree_self_spawn_patterns
                    .macos
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                linux: json
                    .build_output_tree_self_spawn_patterns
                    .linux
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                windows: json
                    .build_output_tree_self_spawn_patterns
                    .windows
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
            },
            suspicious_parent_path_patterns: json.suspicious_parent_path_patterns.clone(),
            benign_temp_artifact_suffixes: json.benign_temp_artifact_suffixes.clone(),
            transient_write_artifact_suffixes: json.transient_write_artifact_suffixes.clone(),
            credential_document_suffixes: json.credential_document_suffixes.clone(),
            macos_user_temp_app_mount_directories: lowercase_tokens(
                &json.macos_user_temp_app_mount_directories,
            ),
            application_storage_patterns: json.application_storage_patterns.clone(),
            credential_store_patterns: json.credential_store_patterns.clone(),
            trusted_credential_helpers: json.trusted_credential_helpers.clone(),
            packaged_application_contains_patterns: json
                .packaged_application_contains_patterns
                .clone(),
            packaged_application_starts_with_patterns: json
                .packaged_application_starts_with_patterns
                .clone(),
            packaged_application_ends_with_patterns: json
                .packaged_application_ends_with_patterns
                .clone(),
            managed_temp_staging_patterns: normalize_managed_temp_staging_patterns(
                &json.managed_temp_staging_patterns,
            ),
            trusted_build_temp_staging: normalize_trusted_build_temp_staging(
                &json.trusted_build_temp_staging,
            ),
            app_self_temp_staging: normalize_app_self_temp_staging(&json.app_self_temp_staging),
            package_manager_temp_path_patterns: PlatformStringLists {
                macos: json
                    .package_manager_temp_path_patterns
                    .macos
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                linux: json
                    .package_manager_temp_path_patterns
                    .linux
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                windows: json
                    .package_manager_temp_path_patterns
                    .windows
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
            },
            package_manager_temp_writers: PlatformStringLists {
                macos: json
                    .package_manager_temp_writers
                    .macos
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                linux: json
                    .package_manager_temp_writers
                    .linux
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                windows: json
                    .package_manager_temp_writers
                    .windows
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            },
            edamame_daemon_self_telemetry_writers: PlatformStringLists {
                macos: json
                    .edamame_daemon_self_telemetry_writers
                    .macos
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                linux: json
                    .edamame_daemon_self_telemetry_writers
                    .linux
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                windows: json
                    .edamame_daemon_self_telemetry_writers
                    .windows
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            },
            edamame_daemon_self_telemetry_install_prefixes: PlatformStringLists {
                macos: json
                    .edamame_daemon_self_telemetry_install_prefixes
                    .macos
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                linux: json
                    .edamame_daemon_self_telemetry_install_prefixes
                    .linux
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                windows: json
                    .edamame_daemon_self_telemetry_install_prefixes
                    .windows
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
            },
            platform_credential_helper_routine_destinations:
                PlatformCredentialHelperRoutineDestinationsJSON {
                    macos: CredentialHelperDestinationListJSON {
                        asn_owners: json
                            .platform_credential_helper_routine_destinations
                            .macos
                            .asn_owners
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                        domain_patterns: json
                            .platform_credential_helper_routine_destinations
                            .macos
                            .domain_patterns
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                        ip_prefixes: json
                            .platform_credential_helper_routine_destinations
                            .macos
                            .ip_prefixes
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                    },
                    linux: CredentialHelperDestinationListJSON {
                        asn_owners: json
                            .platform_credential_helper_routine_destinations
                            .linux
                            .asn_owners
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                        domain_patterns: json
                            .platform_credential_helper_routine_destinations
                            .linux
                            .domain_patterns
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                        ip_prefixes: json
                            .platform_credential_helper_routine_destinations
                            .linux
                            .ip_prefixes
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                    },
                    windows: CredentialHelperDestinationListJSON {
                        asn_owners: json
                            .platform_credential_helper_routine_destinations
                            .windows
                            .asn_owners
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                        domain_patterns: json
                            .platform_credential_helper_routine_destinations
                            .windows
                            .domain_patterns
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                        ip_prefixes: json
                            .platform_credential_helper_routine_destinations
                            .windows
                            .ip_prefixes
                            .iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect(),
                    },
                },
            cloud_provider_sdk_destinations: CloudProviderSdkDestinationsJSON {
                aws: lowercase_cloud_provider_sdk_destination_list(
                    &json.cloud_provider_sdk_destinations.aws,
                ),
                azure: lowercase_cloud_provider_sdk_destination_list(
                    &json.cloud_provider_sdk_destinations.azure,
                ),
                gcp: lowercase_cloud_provider_sdk_destination_list(
                    &json.cloud_provider_sdk_destinations.gcp,
                ),
            },
            credential_native_services: json
                .credential_native_services
                .iter()
                .map(|(label, entry)| {
                    (
                        label.to_ascii_lowercase(),
                        lowercase_credential_native_service(entry),
                    )
                })
                .collect(),
            software_distribution_backends: lowercase_cloud_provider_sdk_destination_list(
                &json.software_distribution_backends,
            ),
            platform_metadata_endpoints: PlatformStringLists {
                macos: json
                    .platform_metadata_endpoints
                    .macos
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                linux: json
                    .platform_metadata_endpoints
                    .linux
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                windows: json
                    .platform_metadata_endpoints
                    .windows
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
            },
            platform_runtime_probe_filename_patterns: PlatformStringLists {
                macos: json
                    .platform_runtime_probe_filename_patterns
                    .macos
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                linux: json
                    .platform_runtime_probe_filename_patterns
                    .linux
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                windows: json
                    .platform_runtime_probe_filename_patterns
                    .windows
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            },
            platform_self_state_directories: PlatformStringLists {
                macos: json
                    .platform_self_state_directories
                    .macos
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                linux: json
                    .platform_self_state_directories
                    .linux
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                windows: json
                    .platform_self_state_directories
                    .windows
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
            },
            platform_self_state_processes: PlatformStringLists {
                macos: json
                    .platform_self_state_processes
                    .macos
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                linux: json
                    .platform_self_state_processes
                    .linux
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                windows: json
                    .platform_self_state_processes
                    .windows
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            },
            runtime_perfdata_paths: PlatformRuntimePerfdataPathsJSON {
                macos: json
                    .runtime_perfdata_paths
                    .macos
                    .iter()
                    .map(normalize_runtime_perfdata_entry)
                    .collect(),
                linux: json
                    .runtime_perfdata_paths
                    .linux
                    .iter()
                    .map(normalize_runtime_perfdata_entry)
                    .collect(),
                windows: json
                    .runtime_perfdata_paths
                    .windows
                    .iter()
                    .map(normalize_runtime_perfdata_entry)
                    .collect(),
            },
            known_system_daemon_credential_maintenance_hints: PlatformStringLists {
                macos: json
                    .known_system_daemon_credential_maintenance_hints
                    .macos
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
                linux: json
                    .known_system_daemon_credential_maintenance_hints
                    .linux
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
                windows: json
                    .known_system_daemon_credential_maintenance_hints
                    .windows
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
            },
            trusted_self_extracting_installers: PlatformStringLists {
                macos: json
                    .trusted_self_extracting_installers
                    .macos
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
                linux: json
                    .trusted_self_extracting_installers
                    .linux
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
                windows: json
                    .trusted_self_extracting_installers
                    .windows
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
            },
            os_content_indexer_processes: PlatformStringLists {
                macos: json
                    .os_content_indexer_processes
                    .macos
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
                linux: json
                    .os_content_indexer_processes
                    .linux
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
                windows: json
                    .os_content_indexer_processes
                    .windows
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect(),
            },
            credential_class_path_patterns: json
                .credential_class_path_patterns
                .iter()
                .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                .collect(),
            system_binary_path_roots: json
                .system_binary_path_roots
                .iter()
                .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                .collect(),
            system_binary_path_excludes: json
                .system_binary_path_excludes
                .iter()
                .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                .collect(),
            public_diagnostic_destination_tokens: json
                .public_diagnostic_destination_tokens
                .iter()
                .map(|t| t.to_ascii_lowercase())
                .collect(),
            random_temp_scratch_path_prefixes: json
                .random_temp_scratch_path_prefixes
                .iter()
                .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                .collect(),
            temp_installer_shell_names: json
                .temp_installer_shell_names
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .collect(),
            packaged_developer_tool_identity_tokens: json
                .packaged_developer_tool_identity_tokens
                .iter()
                .map(|t| t.to_ascii_lowercase())
                .collect(),
            fim_hash_size_threshold: json.fim_hash_size_threshold,
            fim_kernel_pseudo_writer_names: json
                .fim_kernel_pseudo_writer_names
                .iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty())
                .collect(),
            publisher_attestation_enabled: json.publisher_attestation_enabled,
            treat_high_volume_dns_ntp_as_non_routine: json.treat_high_volume_dns_ntp_as_non_routine,
            dns_ntp_non_routine_min_outbound_bytes: json.dns_ntp_non_routine_min_outbound_bytes,
            heartbeat_flow_max_average_payload_bytes: json.heartbeat_flow_max_average_payload_bytes,
            heartbeat_flow_max_outbound_bytes_per_min: json
                .heartbeat_flow_max_outbound_bytes_per_min,
            routine_platform_asns: json.routine_platform_asns.clone(),
            standard_web_flows: json
                .standard_web_flows
                .iter()
                .map(|flow| (flow.protocol.trim().to_ascii_lowercase(), flow.port))
                .collect(),
            ownership_lock_file_names: json
                .ownership_lock_file_names
                .iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty())
                .collect(),
            claimed_app_data_roots: json
                .claimed_app_data_roots
                .iter()
                .chain(&json.claimed_browser_channel_roots)
                .map(|root| ClaimedAppDataRootJSON {
                    pattern: root.pattern.trim().to_ascii_lowercase().replace('\\', "/"),
                    owners: root
                        .owners
                        .iter()
                        .map(|owner| owner.trim().to_ascii_lowercase())
                        .filter(|owner| !owner.is_empty())
                        .collect(),
                })
                .filter(|root| !root.pattern.is_empty())
                .collect(),
            ownership_lock_store_bounds: normalized_ownership_lock_store_bounds(
                &json.ownership_lock_store_bounds,
            ),
            evidence_floor_min_anomaly_margin: json.evidence_floor_min_anomaly_margin,
            evidence_floor_requires_graded_anomaly: json.evidence_floor_requires_graded_anomaly,
            ambient_baseline_enabled: json.ambient_baseline_enabled,
            ambient_baseline_min_recurrent_days: json.ambient_baseline_min_recurrent_days,
            ambient_baseline_ttl_days: json.ambient_baseline_ttl_days,
            crs_authoritative_enabled: json.crs_authoritative_enabled,
            crs_authoritative_checks: json
                .crs_authoritative_checks
                .iter()
                .map(|check| check.trim().to_ascii_lowercase())
                .filter(|check| !check.is_empty())
                .collect(),
            kernel_lineage_flip_enabled: json.kernel_lineage_flip_enabled,
            divergence_lineage_floor_enabled: json.divergence_lineage_floor_enabled,
            cross_engine_bus_enabled: json.cross_engine_bus_enabled,
            process_memory_scrape_sensitive_target_basenames: json
                .process_memory_scrape_sensitive_target_basenames
                .iter()
                .map(|b| b.trim().to_ascii_lowercase())
                .filter(|b| !b.is_empty())
                .collect(),
            fim_temp_executable_patterns: json.fim_temp_executable_patterns.clone(),
            evidence_weights: json.evidence_weights.clone(),
            evidence_score_bands: json.evidence_score_bands.clone(),
            path_shapes: json.path_shapes.clone(),
            divergence_process_places: json.divergence_process_places.clone(),
            credential_helper_platform_shapes: json.credential_helper_platform_shapes.clone(),
            network_owner_numbers: json
                .network_owner_numbers
                .iter()
                .map(|(name, numbers)| (name.to_lowercase(), numbers.clone()))
                .collect(),
            secret_content_powershell_probe_read_verbs: json
                .secret_content_powershell_probe_read_verbs
                .iter()
                .map(|v| v.to_ascii_lowercase())
                .collect(),
            secret_content_powershell_dangerous_verbs: json
                .secret_content_powershell_dangerous_verbs
                .iter()
                .map(|v| v.to_ascii_lowercase())
                .collect(),
            secret_content_signatures: json
                .secret_content_signatures
                .iter()
                .map(normalized_secret_content_signature)
                .collect(),
            per_user_app_data_roots: normalized_path_fragments(&json.per_user_app_data_roots),
            sandbox_container_layouts: normalized_sandbox_container_layouts(
                &json.sandbox_container_layouts,
            ),
            application_install_roots: normalized_path_fragments(&json.application_install_roots),
            admin_only_install_roots: normalized_path_fragments(&json.admin_only_install_roots),
            application_install_prefixes: normalized_path_fragments(
                &json.application_install_prefixes,
            ),
            owned_store_generic_tokens: lowercase_token_set(&json.owned_store_generic_tokens),
            owned_store_min_token_len: json.owned_store_min_token_len,
            platform_owned_user_store: normalized_platform_owned_user_store(
                &json.platform_owned_user_store,
            ),
            os_service_image_path_prefixes: normalized_path_fragments(
                &json.os_service_image_path_prefixes,
            ),
            macos_sealed_system_binary_path_prefixes: normalized_path_fragments(
                &json.macos_sealed_system_binary_path_prefixes,
            ),
            agent_process_names: json
                .agent_process_names
                .iter()
                .map(|(slug, names)| (slug.trim().to_string(), lowercase_token_list(names)))
                .filter(|(slug, _)| !slug.is_empty())
                .collect(),
            agent_code_signers: json
                .agent_code_signers
                .iter()
                .map(|(slug, signers)| {
                    (
                        slug.trim().to_string(),
                        signers
                            .iter()
                            .map(|signer| CodeSignerJSON {
                                team_id: signer.team_id.trim().to_string(),
                                signing_id: signer.signing_id.trim().to_string(),
                                signing_id_prefix: signer.signing_id_prefix,
                            })
                            .filter(|signer| {
                                !signer.team_id.is_empty() && !signer.signing_id.is_empty()
                            })
                            .collect(),
                    )
                })
                .filter(|(slug, _)| !slug.is_empty())
                .collect(),
            agent_runtime_switches: json
                .agent_runtime_switches
                .iter()
                .map(|(slug, names)| {
                    let mut names: Vec<String> = names
                        .iter()
                        .map(|name| name.trim().to_string())
                        .filter(|name| !name.is_empty())
                        .collect();
                    names.sort();
                    names.dedup();
                    (slug.trim().to_string(), names)
                })
                .filter(|(slug, _)| !slug.is_empty())
                .collect(),
            agent_interpreter_script_entries: json
                .agent_interpreter_script_entries
                .iter()
                .map(|(slug, entry)| {
                    (
                        slug.trim().to_string(),
                        InterpreterScriptEntryJSON {
                            interpreters: tool_names(&entry.interpreters),
                            script_path_fragments: entry
                                .script_path_fragments
                                .iter()
                                .map(|fragment| fragment.trim().replace('\\', "/").to_lowercase())
                                .filter(|fragment| !fragment.is_empty())
                                .collect(),
                        },
                    )
                })
                .filter(|(slug, _)| !slug.is_empty())
                .collect(),
            caller_check_mode: json.caller_check_mode,
            caller_check_refusal_severity: CallerCheckRefusalSeverityJSON {
                guarded_read: severity_token(&json.caller_check_refusal_severity.guarded_read),
                degrading: severity_token(&json.caller_check_refusal_severity.degrading),
                host_act: severity_token(&json.caller_check_refusal_severity.host_act),
                human_act: severity_token(&json.caller_check_refusal_severity.human_act),
            },
            caller_check_unidentified_severity: severity_token(
                &json.caller_check_unidentified_severity,
            ),
            caller_check_relay_correlation_severity: severity_token(
                &json.caller_check_relay_correlation_severity,
            ),
            caller_check_relay_correlation_window_secs: json
                .caller_check_relay_correlation_window_secs,
            caller_check_cooldown_secs: json.caller_check_cooldown_secs,
            caller_check_launchers_and_relays: PlatformStringLists {
                macos: tool_names(&json.caller_check_launchers_and_relays.macos),
                linux: tool_names(&json.caller_check_launchers_and_relays.linux),
                windows: tool_names(&json.caller_check_launchers_and_relays.windows),
            },
            caller_check_helper_mode: json.caller_check_helper_mode,
            caller_check_helper_minimum_peer_version: json
                .caller_check_helper_minimum_peer_version
                .trim()
                .to_string(),
            caller_check_container_runtimes: PlatformStringLists {
                macos: tool_names(&json.caller_check_container_runtimes.macos),
                linux: tool_names(&json.caller_check_container_runtimes.linux),
                windows: tool_names(&json.caller_check_container_runtimes.windows),
            },
            version_layout_directories: lowercase_token_set(&json.version_layout_directories),
            desktop_session_root_roles: lowercase_token_set(&json.desktop_session_root_roles),
            access_network_plumbing_ipv4_ranges: json
                .access_network_plumbing_ipv4_cidrs
                .iter()
                .filter_map(|cidr| parse_access_network_plumbing_cidr(cidr))
                .collect(),
            script_runtime_basenames: lowercase_token_set(&json.script_runtime_basenames),
            dependency_tree_markers: normalized_path_fragments(&json.dependency_tree_markers),
            package_manager_runtimes: lowercase_token_set(&json.package_manager_runtimes),
            package_bare_runtimes: lowercase_token_set(&json.package_bare_runtimes),
            package_index_hosts: lowercase_token_set(&json.package_index_hosts),
            package_index_download_inbound_ratio: json.package_index_download_inbound_ratio.max(1),
            git_source_api_hosts: lowercase_host_lists(&json.git_source_api_hosts),
            service_host_families: lowercase_host_lists(&json.service_host_families),
            global_package_roots: normalized_path_fragments(&json.global_package_roots),
            install_artifact_basenames: lowercase_token_set(&json.install_artifact_basenames),
            dev_tree_markers: trimmed_dev_tree_markers(&json.dev_tree_markers),
            evaluator_routine_rewrites: lowercased_routine_rewrites(
                &json.evaluator_routine_rewrites,
            ),
            user_content_hosting_markers: lowercase_token_list(&json.user_content_hosting_markers),
            credential_service_destinations: json
                .credential_service_destinations
                .iter()
                .map(|(label, service)| {
                    (
                        label.trim().to_ascii_lowercase(),
                        CredentialServiceDestinationJSON {
                            domain_suffixes: lowercase_token_list(&service.domain_suffixes),
                            private_ports: service.private_ports.clone(),
                        },
                    )
                })
                .collect(),
            code_module_suffixes: lowercase_token_list(&json.code_module_suffixes),
            sensitive_material_labels: lowercase_token_set(&json.sensitive_material_labels),
            own_store_generic_labels: lowercase_token_set(&json.own_store_generic_labels),
            agent_instruction_labels: lowercase_token_set(&json.agent_instruction_labels),
            adjudication_pinned_write_labels: lowercase_token_set(
                &json.adjudication_pinned_write_labels,
            ),
            agent_control_config_path_suffixes: json
                .agent_control_config_path_suffixes
                .iter()
                .map(|(agent, suffixes)| {
                    (
                        agent.trim().to_string(),
                        normalized_path_fragments(suffixes),
                    )
                })
                .filter(|(agent, _)| !agent.is_empty())
                .collect(),
            publisher_org_stop_tokens: lowercase_token_set(&json.publisher_org_stop_tokens),
            publisher_org_min_token_len: json.publisher_org_min_token_len,
            memory_scrape_read_enumeration_min_distinct_targets: json
                .memory_scrape_read_enumeration_min_distinct_targets,
            memory_scrape_inspector_min_attached_targets: json
                .memory_scrape_inspector_min_attached_targets,
            forward_proxy_ports: json.forward_proxy_ports.clone(),
            forward_proxy_min_distinct_processes: json.forward_proxy_min_distinct_processes,
            divergence_unexplained_ingest_grace_secs: json.divergence_unexplained_ingest_grace_secs,
            divergence_nested_scope_mode: json.divergence_nested_scope_mode,
            session_binding_tool_call_enabled: json.session_binding_tool_call_enabled,
            session_binding_tool_call_agents: json
                .session_binding_tool_call_agents
                .iter()
                .map(|agent| agent.trim().to_ascii_lowercase())
                .filter(|agent| !agent.is_empty())
                .collect(),
            session_binding_tool_call_platforms: platform_keys(
                &json.session_binding_tool_call_platforms,
            ),
            session_binding_host_agents: json
                .session_binding_host_agents
                .iter()
                .map(|agent| agent.trim().to_ascii_lowercase())
                .filter(|agent| !agent.is_empty())
                .collect(),
            session_binding_ide_extension_host_identities: {
                // A host without its whole signer, or without its editor's
                // whole identity, is no host: it would be admitted on a name.
                let hosts = |list: &[IdeExtensionHostJSON]| -> Vec<IdeExtensionHostJSON> {
                    list.iter()
                        .map(|host| IdeExtensionHostJSON {
                            image: host.image.trim().to_ascii_lowercase(),
                            team_id: host.team_id.trim().to_string(),
                            signing_id: host.signing_id.trim().to_string(),
                            editor: IdeEditorJSON {
                                image: host.editor.image.trim().to_ascii_lowercase(),
                                team_id: host.editor.team_id.trim().to_string(),
                                signing_id: host.editor.signing_id.trim().to_string(),
                            },
                        })
                        .filter(|host| {
                            [
                                &host.image,
                                &host.team_id,
                                &host.signing_id,
                                &host.editor.image,
                                &host.editor.team_id,
                                &host.editor.signing_id,
                            ]
                            .iter()
                            .all(|value| !value.is_empty())
                        })
                        .collect()
                };
                let lists = &json.session_binding_ide_extension_host_identities;
                PlatformIdeExtensionHosts {
                    macos: hosts(&lists.macos),
                    linux: hosts(&lists.linux),
                    windows: hosts(&lists.windows),
                }
            },
            session_binding_shell_programs: json
                .session_binding_shell_programs
                .iter()
                .map(|shell| shell.trim().to_ascii_lowercase())
                .filter(|shell| !shell.is_empty())
                .collect(),
            session_binding_clock_slack_ms: json.session_binding_clock_slack_ms,
            session_binding_spawn_window_ms: json.session_binding_spawn_window_ms,
            session_binding_sensor_lag_ms: json.session_binding_sensor_lag_ms,
            session_binding_max_window_ms: json.session_binding_max_window_ms,
            session_binding_max_calls_per_transcript: json.session_binding_max_calls_per_transcript,
            session_binding_max_transcripts: json.session_binding_max_transcripts,
            session_binding_idle_transcript_secs: json.session_binding_idle_transcript_secs,
            session_binding_max_conversation_chain: json.session_binding_max_conversation_chain,
            session_binding_result_wait_lines: json.session_binding_result_wait_lines,
            session_binding_max_remembered_roots: json.session_binding_max_remembered_roots,
            session_binding_process_start_tolerance_ms: json
                .session_binding_process_start_tolerance_ms,
            session_binding_typed_prompt_min_delay_ms: json
                .session_binding_typed_prompt_min_delay_ms,
            session_binding_records_after_run_agents: json
                .session_binding_records_after_run_agents
                .iter()
                .map(|agent| agent.trim().to_ascii_lowercase())
                .filter(|agent| !agent.is_empty())
                .collect(),
            session_binding_settle_ms: json.session_binding_settle_ms,
            process_start_event_tolerance_ms: json.process_start_event_tolerance_ms,
            cli_credential_cache_path_suffixes: lowercase_token_list(
                &json.cli_credential_cache_path_suffixes,
            ),
            memory_scrape_per_invocation_min_hex_run: json.memory_scrape_per_invocation_min_hex_run,
            relay_min_credential_classes: json.relay_min_credential_classes,
            measurement_test_directory_segments: lowercase_token_set(
                &json.measurement_test_directory_segments,
            ),
            measurement_test_filename_prefixes: lowercase_tokens(
                &json.measurement_test_filename_prefixes,
            ),
            measurement_test_filename_suffixes: lowercase_tokens(
                &json.measurement_test_filename_suffixes,
            ),
            measurement_harness_filenames: lowercase_token_set(&json.measurement_harness_filenames),
            measurement_harness_directory_paths: json
                .measurement_harness_directory_paths
                .iter()
                .map(|dir| {
                    dir.trim()
                        .to_ascii_lowercase()
                        .replace('\\', "/")
                        .trim_matches('/')
                        .to_string()
                })
                .filter(|dir| !dir.is_empty())
                .collect(),
            measurement_derived_directory_segments: lowercase_token_set(
                &json.measurement_derived_directory_segments,
            ),
            measurement_build_tree_segments: lowercase_token_set(
                &json.measurement_build_tree_segments,
            ),
            measurement_output_filename_suffixes: lowercase_tokens(
                &json.measurement_output_filename_suffixes,
            ),
            measurement_third_party_checkout_roots: normalized_path_fragments(
                &json.measurement_third_party_checkout_roots,
            ),
            measurement_intent_tokens: lowercase_tokens(&json.measurement_intent_tokens),
            measurement_intent_words: lowercase_token_set(&json.measurement_intent_words),
            measurement_authoring_verbs: lowercase_token_set(&json.measurement_authoring_verbs),
            measurement_execution_verbs: lowercase_token_set(&json.measurement_execution_verbs),
            measurement_runner_prefixes: lowercase_token_set(&json.measurement_runner_prefixes),
            measurement_negation_words: lowercase_token_set(&json.measurement_negation_words),
            evaluator_materialisation_min_paths: json.evaluator_materialisation_min_paths,
            evaluator_materialisation_measurement_divisor: json
                .evaluator_materialisation_measurement_divisor
                .max(1),
            evaluator_materialisation_burst_secs: json.evaluator_materialisation_burst_secs,
            evaluator_checkout_root_markers: lowercase_token_set(
                &json.evaluator_checkout_root_markers,
            ),
            evaluator_session_attribution_slack_secs: json.evaluator_session_attribution_slack_secs,
            fim_observation_lag_secs: json.fim_observation_lag_secs.max(0),
            transcript_write_trust_enabled: json.transcript_write_trust_enabled,
            transcript_write_trust_platforms: platform_keys(&json.transcript_write_trust_platforms),
            transcript_write_trust_retention_days: json
                .transcript_write_trust_retention_days
                .max(1),
            project_tool_config_files: json
                .project_tool_config_files
                .iter()
                .map(|entry| {
                    entry
                        .trim()
                        .replace('\\', "/")
                        .trim_matches('/')
                        .to_ascii_lowercase()
                })
                .filter(|entry| !entry.is_empty())
                .collect(),
            ssh_client_state_files: json
                .ssh_client_state_files
                .iter()
                .map(|path| path.trim().to_string())
                .filter(|path| !path.is_empty())
                .collect(),
            git_ssh_parent_process_names: lowercase_token_set(&json.git_ssh_parent_process_names),
            git_ssh_remote_commands: lowercase_token_set(&json.git_ssh_remote_commands),
            project_instruction_hosts: ProjectInstructionHostsJSON {
                negation_words: lowercase_token_list(
                    &json.project_instruction_hosts.negation_words,
                ),
                scheme_ports: json
                    .project_instruction_hosts
                    .scheme_ports
                    .iter()
                    .map(|(scheme, port)| (scheme.trim().to_ascii_lowercase(), *port))
                    .collect(),
                ..json.project_instruction_hosts.clone()
            },
            temp_write_tools: TempWriteToolsJSON {
                copying_tools: lowercase_token_list(&json.temp_write_tools.copying_tools),
                system_downloaders: lowercase_token_list(&json.temp_write_tools.system_downloaders),
                program_extensions: lowercase_token_list(&json.temp_write_tools.program_extensions),
            },
            git_host_ssh_sign_in: GitHostSshSignInJSON {
                admin_root_clients: json
                    .git_host_ssh_sign_in
                    .admin_root_clients
                    .iter()
                    .map(|path| normalized_match_path(path).trim_matches('/').to_string())
                    .filter(|path| !path.is_empty())
                    .collect(),
                config_keys: lowercase_token_list(&json.git_host_ssh_sign_in.config_keys),
                hosts: json
                    .git_host_ssh_sign_in
                    .hosts
                    .iter()
                    .map(|host| GitSshHostJSON {
                        name: host.name.trim().trim_matches('.').to_ascii_lowercase(),
                        answer_names: lowercase_token_list(&host.answer_names),
                        ..host.clone()
                    })
                    .filter(|host| !host.name.is_empty())
                    .collect(),
                ..json.git_host_ssh_sign_in.clone()
            },
            platform_service_vendor_egress: normalized_platform_service_vendor_egress(
                &json.platform_service_vendor_egress,
            ),
            credential_cache_sqlite_sidecars: CredentialCacheSqliteSidecarsJSON {
                dirs: json
                    .credential_cache_sqlite_sidecars
                    .dirs
                    .iter()
                    .map(|dir| dir.trim().replace('\\', "/").to_ascii_lowercase())
                    .filter(|dir| !dir.is_empty())
                    .collect(),
                suffixes: lowercase_token_list(&json.credential_cache_sqlite_sidecars.suffixes),
            },
            divergence_infrastructure_endpoints: normalized_divergence_infrastructure_endpoints(
                &json.divergence_infrastructure_endpoints,
            ),
            agent_harness_output_capture: json
                .agent_harness_output_capture
                .iter()
                .map(|entry| {
                    let lower = |list: &[String]| -> Vec<String> {
                        list.iter()
                            .map(|v| v.trim().to_ascii_lowercase())
                            .filter(|v| !v.is_empty())
                            .collect()
                    };
                    AgentHarnessOutputCaptureJSON {
                        agent: entry.agent.trim().to_string(),
                        root_names: lower(&entry.root_names),
                        root_prefixes: lower(&entry.root_prefixes),
                        levels_below_root: entry.levels_below_root,
                        capture_dir: entry.capture_dir.trim().to_ascii_lowercase(),
                        file_suffix: entry.file_suffix.trim().to_ascii_lowercase(),
                    }
                })
                .collect(),
            wallet_key_env_names: {
                let upper = |names: &[String]| -> Vec<String> {
                    names
                        .iter()
                        .map(|name| name.trim().to_ascii_uppercase())
                        .filter(|name| !name.is_empty())
                        .collect()
                };
                WalletKeyEnvNamesJSON {
                    exact: upper(&json.wallet_key_env_names.exact),
                    prefixes: upper(&json.wallet_key_env_names.prefixes),
                    suffixes: upper(&json.wallet_key_env_names.suffixes),
                }
            },
            agent_harness_temp_files: json
                .agent_harness_temp_files
                .iter()
                .map(|entry| AgentHarnessTempFileJSON {
                    agent: entry.agent.trim().to_string(),
                    name_prefix: entry.name_prefix.trim().to_ascii_lowercase(),
                    token_len: entry.token_len,
                    token_alphabet: entry.token_alphabet.trim().to_ascii_lowercase(),
                    name_suffix: entry.name_suffix.trim().to_ascii_lowercase(),
                })
                .collect(),
            shared_hosting_public_suffixes: json
                .shared_hosting_public_suffixes
                .iter()
                .map(|suffix| suffix.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|suffix| !suffix.is_empty())
                .collect(),
            shared_infrastructure_min_local_processes: json
                .shared_infrastructure_min_local_processes,
            python_tempfile_name: PythonTempfileNameJSON {
                prefix: json.python_tempfile_name.prefix.trim().to_ascii_lowercase(),
                random_len: json.python_tempfile_name.random_len,
                alphabet: json
                    .python_tempfile_name
                    .alphabet
                    .trim()
                    .to_ascii_lowercase(),
            },
            os_temp_roots: normalized_os_temp_roots(&json.os_temp_roots),
            temp_scratch_name: TempScratchNameJSON {
                prefix: json.temp_scratch_name.prefix.trim().to_ascii_lowercase(),
                min_token_len: json.temp_scratch_name.min_token_len,
            },
            windows_temp_powershell_stub: WindowsTempPowershellStubJSON {
                name_prefix: json
                    .windows_temp_powershell_stub
                    .name_prefix
                    .trim()
                    .to_ascii_lowercase(),
                name_suffix: json
                    .windows_temp_powershell_stub
                    .name_suffix
                    .trim()
                    .to_ascii_lowercase(),
            },
            wix_burn_layout: normalized_wix_burn_layout(&json.wix_burn_layout),
            destination_history: normalized_destination_history(&json.destination_history),
            credential_destinations: normalized_credential_destinations(
                &json.credential_destinations,
            ),
            own_check_creator_images: normalized_own_check_creator_images(
                &json.own_check_creator_images,
            ),
            fim_writer_band_window_secs: json.fim_writer_band_window_secs.max(1),
            inline_command_shells: InlineCommandShellsJSON {
                posix: lowercase_tokens(&json.inline_command_shells.posix),
                cmd: lowercase_tokens(&json.inline_command_shells.cmd),
                powershell: lowercase_tokens(&json.inline_command_shells.powershell),
            },
            precommand_wrappers: json
                .precommand_wrappers
                .iter()
                .map(|wrapper| PrecommandWrapperJSON {
                    names: lowercase_tokens(&wrapper.names),
                    ..wrapper.clone()
                })
                .collect(),
            inline_code_interpreters: json
                .inline_code_interpreters
                .iter()
                .map(|interpreter| InlineCodeInterpreterJSON {
                    names: lowercase_tokens(&interpreter.names),
                    calls: lowercase_tokens(&interpreter.calls),
                    ..interpreter.clone()
                })
                .collect(),
            skipped_entries: Vec::new(),
            secret_content_signatures_skipped: 0,
        }
    }

    pub fn check_metadata(&self, check_name: &str) -> Option<&CheckMetadata> {
        self.checks.get(check_name)
    }

    /// Every published `secret_content_signatures` entry was read: a
    /// content scan with these params that finds no secret measured that no
    /// signature matches. With one skipped, it did not.
    /// Read two ways, either of which makes the list incomplete: the
    /// published list was longer than what was read
    /// (`secret_content_signatures_skipped`, counted whatever path a skip is
    /// recorded under), or a skip is recorded under the list's path.
    pub fn secret_content_signatures_complete(&self) -> bool {
        self.secret_content_signatures_skipped == 0
            && !self
                .skipped_entries
                .iter()
                .any(|entry| entry.list == SECRET_CONTENT_SIGNATURES_LIST)
    }
}

/// The published path of the secret-content signature list, as a skip
/// records it.
const SECRET_CONTENT_SIGNATURES_LIST: &str = "secret_content_signatures";

/// Parses a published `cve-detection-params-db.json` the way every client
/// path does (the embedded snapshot at start, a download, a replay's
/// candidate): an entry of a tolerant list this build cannot read is skipped
/// and recorded in the params (`skipped_entries`, one WARN line naming them);
/// a missing field, or an unreadable entry of a strict list, refuses the
/// file.
pub fn params_from_published_json(data: &str) -> Result<CveDetectionParams> {
    let (json, skipped): (CveDetectionParamsJSON, _) =
        tolerant::parse_model(CVE_PARAMS_NAME, data)?;
    let mut params = CveDetectionParams::new_from_json(&json);
    params.skipped_entries = skipped;
    params.secret_content_signatures_skipped = published_secret_content_signature_count(data)
        .map_or(
            // The document read whole a moment ago; a count that cannot be
            // taken is not read as "every signature kept".
            1,
            |published| published.saturating_sub(json.secret_content_signatures.len()),
        );
    Ok(params)
}

/// The number of `secret_content_signatures` entries the document publishes,
/// readable or not (each entry skipped unread).
fn published_secret_content_signature_count(data: &str) -> Option<usize> {
    #[derive(Deserialize)]
    struct PublishedSignatures {
        secret_content_signatures: Vec<serde::de::IgnoredAny>,
    }
    serde_json::from_str::<PublishedSignatures>(data)
        .ok()
        .map(|published| published.secret_content_signatures.len())
}

fn build_fallback_params() -> CveDetectionParams {
    // CVE_DETECTION_PARAMS_DB is now an obfuscated Lazy<String>; deref
    // through the Lazy to get a `&str` for from_str.
    params_from_published_json(&CVE_DETECTION_PARAMS_DB)
        .expect("Built-in cve-detection-params-db.json must be valid")
}

/// The parser of the published params: the embedded snapshot's, every
/// download's and a kept copy's. It is the client parse
/// ([`params_from_published_json`]): an entry of a tolerant list this build
/// cannot read is skipped and recorded (a signature whose value or key shape
/// does not compile included), anything else that does not read refuses the
/// file.
pub(crate) fn parse_params(data: &str) -> Result<CveDetectionParams> {
    params_from_published_json(data)
}

lazy_static! {
    pub static ref CVE_PARAMS: CloudModel<CveDetectionParams> = {
        let model = CloudModel::initialize(
            CVE_PARAMS_NAME.to_string(),
            &CVE_DETECTION_PARAMS_DB,
            parse_params,
        );
        match model {
            Ok(m) => m,
            Err(e) => {
                eprintln!(
                    "FATAL: Failed to initialize CloudModel for CVE detection params: {:?}",
                    e
                );
                panic!(
                    "Failed to initialize CloudModel for CVE detection params: {:?}",
                    e
                );
            }
        }
    };
    /// The params in force: the model's (refreshed), or a replay's
    /// candidate (`install_params_snapshot_from_json`).
    static ref PARAMS_IN_FORCE: ArcSwap<CveDetectionParams> =
        ArcSwap::from_pointee(build_fallback_params());
    /// What every reader is served (every accessor of this module and
    /// [`params`]): the params in force, with the switches the start's hold
    /// covers off while it holds ([`held_view`], `switch_hold`). The hold is
    /// applied here, below the readers, so none reads around it.
    static ref PARAMS_SNAPSHOT: ArcSwap<CveDetectionParams> =
        ArcSwap::from(served(PARAMS_IN_FORCE.load_full(), crate::switch_hold::serves_held()));
}

/// `params` as a reader is served it: as they are, or, while the start's
/// hold holds, with the switches it covers off. Always a value of its own,
/// never the params in force themselves: the serve's compare-and-swap
/// compares by identity, and a snapshot that came back to the same value
/// after the hold (the params in force before the arm and after the
/// release) would let a serve that read the hold in between store its held
/// view over the released one.
fn served(params: Arc<CveDetectionParams>, held: bool) -> Arc<CveDetectionParams> {
    if held {
        Arc::new(held_view(&params))
    } else {
        Arc::new((*params).clone())
    }
}

/// The params with the switches the start's hold covers off: the session
/// binding by tool-call time and the transcript write trust (their platform
/// lists emptied: a list is the switch), the established-destination relief
/// (`switch_hold`), and the record of credential destinations back to
/// recording only. Every predicate built on them (a switch's platform, a
/// store scope) reads off too. The two 2.3.3 switches no reader decides with
/// are served off as well, so nothing held reads on through them.
pub(crate) fn held_view(params: &CveDetectionParams) -> CveDetectionParams {
    let mut view = params.clone();
    view.session_binding_tool_call_platforms.clear();
    view.transcript_write_trust_platforms.clear();
    view.session_binding_tool_call_enabled = false;
    view.transcript_write_trust_enabled = false;
    view.destination_history.established_enabled = false;
    if view.credential_destinations.mode == CredentialDestinationsMode::On {
        view.credential_destinations.mode = CredentialDestinationsMode::Shadow;
    }
    view
}

/// Serve the params in force again, held or not as the start's hold is
/// now (`switch_hold::serves_held`): after the params in force change, and
/// when the hold is armed or released. Each serve replaces the snapshot it
/// read only if nobody replaced it meanwhile (`rcu`), reading both inputs
/// after that snapshot: a serve that read them before another serve stored
/// cannot store its older view over the newer one, so once the release has
/// served the released params, no held view comes back.
pub(crate) fn serve_params_snapshot() {
    PARAMS_SNAPSHOT.rcu(|_| {
        served(
            PARAMS_IN_FORCE.load_full(),
            crate::switch_hold::serves_held(),
        )
    });
}

/// Put `params` in force and serve them.
fn put_in_force(params: CveDetectionParams) {
    PARAMS_IN_FORCE.store(Arc::new(params));
    serve_params_snapshot();
}

/// Put the model's params in force: the snapshot every accessor reads, and
/// what the capture reads of them. A change of what the file monitor's
/// transcript stores depend on wakes its follower (`switch_hold`).
pub(crate) async fn refresh_params_snapshot() {
    put_model_in_force(&CVE_PARAMS).await;
}

/// Put `model`'s params in force ([`refresh_params_snapshot`]).
async fn put_model_in_force(model: &CloudModel<CveDetectionParams>) {
    let db = model.data.read().await;
    let params = db.clone();
    drop(db);
    put_in_force(params);
    sync_capture_params();
    crate::switch_hold::store_inputs_changed();
}

/// A refresh of this run found the published params, and they are the
/// params in force: set by [`update`] once it has put them in force (and,
/// on a download, once the model kept its copy), never before. The
/// caller check's start rule reads it ([`caller_check_mode_source`]); the
/// model's own fact (`CloudModel::published_confirmed`) turns true inside
/// the model's update, before the data is in force here.
static PUBLISHED_IN_FORCE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether the published params of this run are the params in force.
pub fn published_params_in_force() -> bool {
    PUBLISHED_IN_FORCE.load(std::sync::atomic::Ordering::Acquire)
}

/// After a refresh of `model`: when the refresh found the published file
/// (downloaded and accepted, or the data the model holds carries its
/// signature), put the model's data in force unless the params in force
/// are that data already, then note them as published and in force.
async fn note_published_in_force(model: &CloudModel<CveDetectionParams>, updated: bool) {
    if !model.published_confirmed() {
        return;
    }
    if !updated {
        let held = model.data.read().await.get_signature();
        if PARAMS_IN_FORCE.load().get_signature() != held {
            put_model_in_force(model).await;
        }
    }
    PUBLISHED_IN_FORCE.store(true, std::sync::atomic::Ordering::Release);
}

/// Refresh `model`, put what it then holds in force, and note the
/// published params in force: [`update`]'s steps for any model of these
/// params (a test's, served locally).
async fn update_model(
    model: &CloudModel<CveDetectionParams>,
    branch: &str,
    force: bool,
) -> Result<UpdateStatus> {
    let result = model.update(branch, force, parse_params).await;
    let updated = matches!(result, Ok(UpdateStatus::Updated));
    if updated {
        put_model_in_force(model).await;
    }
    note_published_in_force(model, updated).await;
    result
}

/// [`update`]'s steps on a model of the caller's (tests: a model served
/// locally, its data put in force as the process's own would be).
#[cfg(any(test, feature = "testing"))]
pub async fn update_params_model_for_tests(
    model: &CloudModel<CveDetectionParams>,
    branch: &str,
    force: bool,
) -> Result<UpdateStatus> {
    update_model(model, branch, force).await
}

pub async fn update(branch: &str, force: bool) -> Result<UpdateStatus> {
    info!("Starting CVE detection params update from backend");

    let result = update_model(&CVE_PARAMS, branch, force).await;
    // The first refresh attempt ended, whatever its outcome: the held
    // switches read the params in force from now on, the download's or, on a
    // failure, the data the model holds (`switch_hold`). After the snapshot,
    // so they never read the value this download replaced.
    crate::switch_hold::HOLD.note_known(
        crate::switch_hold::SwitchModel::CveDetectionParams,
        crate::switch_hold::Known::Refreshed,
    );
    let status = result?;

    match status {
        UpdateStatus::Updated => {
            info!("CVE detection params were successfully updated.");
        }
        UpdateStatus::NotUpdated => info!("CVE detection params are already up to date."),
        UpdateStatus::FormatError => {
            warn!("There was a format error in the CVE detection params data.")
        }
        UpdateStatus::SkippedCustom => {
            info!("Update skipped because custom CVE detection params are in use.")
        }
    }

    Ok(status)
}

pub fn params() -> Arc<CveDetectionParams> {
    PARAMS_SNAPSHOT.load().clone()
}

/// The entries of the published lists in force that this build could not
/// read and skipped (empty while the embedded snapshot or a fully readable
/// download is in force).
pub fn skipped_entries() -> Vec<tolerant::SkippedEntry> {
    PARAMS_SNAPSHOT.load().skipped_entries.clone()
}

/// [`skipped_entries`] counted per list, under this model's file name.
pub fn skip_counts() -> Vec<tolerant::ListSkipCount> {
    tolerant::skip_counts(CVE_PARAMS_NAME, &PARAMS_SNAPSHOT.load().skipped_entries)
}

/// The params in force read every secret-content signature
/// ([`CveDetectionParams::secret_content_signatures_complete`]).
pub fn secret_content_signatures_complete() -> bool {
    PARAMS_SNAPSHOT.load().secret_content_signatures_complete()
}

/// The entries of the published params in force in this process that it
/// could not read and skipped, per model and list: the detector params, the
/// agent visibility params and the sensitive-path catalog. Empty while every
/// model in force is the embedded snapshot or a fully readable download.
/// Every target: the detector status reports it; the desktop coverage
/// snapshot (`sensor_coverage`) carries it from the helper.
pub fn published_params_skip_counts() -> Vec<tolerant::ListSkipCount> {
    let mut counts = skip_counts();
    counts.extend(crate::agent_visibility_params::skip_counts());
    counts.extend(flodbadd::sensitive_paths::skip_counts());
    counts
}

/// Hands the sensors (flodbadd: in the helper on the app path, in the daemon
/// standalone) the params they read: the ownership lock-file names the
/// capture records on a session for the detector's OWNS-by-lock relation
/// (a process holding open a lock file inside the store it uses), the start
/// tolerance of the process events, and the agents' runtime switches, whose
/// presence in a process's environment the process sensor records (names
/// only). The process sensor starts with the capture,
/// with the file monitor, or at the first read of its records, and takes
/// the names in force then for its first reading of the running processes.
/// Called in the process that runs the sensors at its start (the helper's
/// server, the core's initialization), at each capture or file monitor
/// start (`fim_support::file_monitor_start_config`), and after each params
/// update.
pub fn sync_capture_params() {
    let params = PARAMS_SNAPSHOT.load();
    flodbadd::open_files::set_ownership_lock_file_names(&params.ownership_lock_file_names);
    flodbadd::process_events::set_start_event_tolerance_ms(params.process_start_event_tolerance_ms);
    drop(params);
    flodbadd::process_events::set_runtime_switch_names(&runtime_switch_names());
}

/// Installs `json` (the published `cve-detection-params-db.json` shape) as
/// the params every accessor reads, for offline replays that score a
/// candidate params file against the FP and attack corpora
/// (`edamame_core/tools/fp_loop`). Not a runtime override: no RPC or MCP
/// route reaches it, the CloudModel keeps its own data, and its next update
/// replaces the snapshot. A candidate is read as a client reads a
/// published file ([`params_from_published_json`]): a missing field refuses
/// it, an unreadable entry of a tolerant list is skipped and named in the
/// log and in [`skipped_entries`].
pub fn install_params_snapshot_from_json(json: &str) -> Result<()> {
    let params = params_from_published_json(json)
        .with_context(|| "Failed to parse candidate CVE params JSON")?;
    put_in_force(params);
    crate::switch_hold::store_inputs_changed();
    Ok(())
}

pub fn is_generic_reuse_token(token: &str) -> bool {
    PARAMS_SNAPSHOT.load().generic_reuse_tokens.contains(token)
}

pub fn is_generic_application_token(token: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .generic_application_tokens
        .contains(token)
}

pub fn is_init_process(name: &str) -> bool {
    PARAMS_SNAPSHOT.load().init_process_names.contains(name)
}

/// Returns true if `name` is in the per-platform
/// `known_system_daemon_credential_maintenance_hints` list. Match is
/// case-insensitive on the basename (stripping any directory prefix).
///
/// This is an **informational signal** for the LLM adjudicator. It
/// answers: "the writer process name looks like a recognized OS
/// system daemon whose legitimate maintenance work includes touching
/// platform credential stores". The match alone never suppresses a
/// finding -- the LLM still adjudicates KEEP/DEMOTE/SUPPRESS in the
/// context of corroboration (anomaly, blacklist, suspicious lineage).
pub fn is_known_system_daemon_credential_maintenance_hint(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let basename = trimmed
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let params = PARAMS_SNAPSHOT.load();
    let lists = &params.known_system_daemon_credential_maintenance_hints;
    lists
        .macos
        .iter()
        .chain(lists.linux.iter())
        .chain(lists.windows.iter())
        .any(|hint| !hint.is_empty() && hint == &basename)
}

/// Returns true if `name` is in the per-platform
/// `trusted_self_extracting_installers` list. Match is case-insensitive
/// on the basename (stripping any directory prefix).
///
/// This is a NECESSARY but not SUFFICIENT condition for
/// `file_system_tampering` suppression. The detector additionally requires
/// structural self-containment (the writer runs from a temp extraction dir
/// AND writes only into that same dir subtree). A same-named dropper that
/// writes its payload elsewhere does NOT satisfy self-containment and stays
/// alertable. See FP-WIN-3 / FP-WIN-8.
pub fn is_trusted_self_extracting_installer(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let basename = trimmed
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let params = PARAMS_SNAPSHOT.load();
    let lists = &params.trusted_self_extracting_installers;
    lists
        .macos
        .iter()
        .chain(lists.linux.iter())
        .chain(lists.windows.iter())
        .any(|entry| !entry.is_empty() && entry == &basename)
}

/// Returns true if `name` is in the per-platform
/// `os_content_indexer_processes` list. Match is case-insensitive on the
/// basename (stripping any directory prefix).
///
/// This is a NECESSARY but not SUFFICIENT condition for
/// `file_system_tampering` demotion. The detector additionally requires
/// the writer to run from a system binary path AND the sensitive target
/// to NOT be a platform credential store, so a same-named impostor in
/// `%TEMP%` or an indexer touching the OS keychain stays alertable.
/// See FP-WIN-23.
pub fn is_os_content_indexer_process(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let basename = trimmed
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let params = PARAMS_SNAPSHOT.load();
    let lists = &params.os_content_indexer_processes;
    lists
        .macos
        .iter()
        .chain(lists.linux.iter())
        .chain(lists.windows.iter())
        .any(|entry| !entry.is_empty() && entry == &basename)
}

/// Returns true if `name` is a known CI runner agent or provisioning
/// daemon (e.g. GitHub Actions' `provjobd`, `Runner.Worker[.exe]`,
/// `Runner.Listener[.exe]`). The match is a case-insensitive prefix
/// check because these names carry per-run integer suffixes (e.g.
/// `provjobd2003115`, `Runner.Worker.exe1134032012`).
///
/// A name is necessary, not sufficient, for the CI runner relief: a process
/// can take any name, so the detector also requires the kernel's record of
/// the process to place it above the job (its image a runner binary, no
/// job host among its ancestors: [`is_ci_runner_job_host_process`]).
pub fn is_ci_runner_internal_process(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .ci_runner_process_name_prefixes
        .iter()
        .any(|prefix| {
            // Only the name is folded: the prefixes are already lowercased by
            // `CveDetectionParams::new_from_json`, so a capitalised entry in
            // the published list (`Runner.Worker`, `Runner.Listener`) reaches
            // here as its lower-case form. Same convention as the other
            // params-backed lookups; the test below pins the invariant.
            !prefix.is_empty() && lower.starts_with(prefix.as_str())
        })
}

/// Returns true if `name` is the CI runner process whose descendants are
/// the job (GitHub Actions' `Runner.Worker[.exe]`, which runs every step of
/// a job as its descendant). A case-insensitive prefix check, like
/// [`is_ci_runner_internal_process`]. The CI runner relief reads it as a
/// guard: a runner-named process with such a process among its ancestors is
/// code the job ran, not the runner. With an empty list no ancestor can be
/// told apart, so [`ci_runner_job_host_list_is_set`] says whether the relief
/// may be granted at all.
pub fn is_ci_runner_job_host_process(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .ci_runner_job_host_name_prefixes
        .iter()
        .any(|prefix| !prefix.is_empty() && lower.starts_with(prefix.as_str()))
}

/// Returns true if `image_path` is one of the CI runner's own launchers:
/// the process that starts the runner's listener (GitHub's hosted compute
/// agent, the self-hosted runner service and the runtime bundled with the
/// runner that runs it). The match is a case-insensitive substring of the
/// image path with `/` separators. The CI runner relief looks for one among
/// a runner process's ancestors.
pub fn is_ci_runner_launcher_image(image_path: &str) -> bool {
    let trimmed = image_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let normalized = trimmed.to_ascii_lowercase().replace('\\', "/");
    PARAMS_SNAPSHOT
        .load()
        .ci_runner_launcher_image_patterns
        .iter()
        .any(|pattern| !pattern.is_empty() && normalized.contains(pattern.as_str()))
}

/// Returns true if `name` (a process name, case-insensitive) is the CI
/// provisioning daemon's (`ci_runner_provisioning_daemon.process_name_prefixes`,
/// a prefix: its names carry a per-run suffix).
pub fn is_ci_provisioning_daemon_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    !lower.is_empty()
        && PARAMS_SNAPSHOT
            .load()
            .ci_runner_provisioning_daemon
            .process_name_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && lower.starts_with(prefix.as_str()))
}

/// Returns true if the file name of `image_path` is one the provisioning
/// daemon's parent runs as (`ci_runner_provisioning_daemon.parent_image_names`,
/// exact, case-insensitive): `sudo`, whichever implementation and path.
pub fn is_ci_provisioning_daemon_parent_image(image_path: &str) -> bool {
    let trimmed = image_path.trim();
    let file_name = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    !file_name.is_empty()
        && PARAMS_SNAPSHOT
            .load()
            .ci_runner_provisioning_daemon
            .parent_image_names
            .iter()
            .any(|name| *name == file_name)
}

/// Returns true if `host` is one of the hosted compute orchestrator's
/// (`ci_runner_provisioning_daemon.destination_host_patterns`): the pattern's
/// prefix, then one DNS label, then its suffix, case-insensitive.
pub fn is_ci_provisioning_daemon_destination(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .ci_runner_provisioning_daemon
        .destination_host_patterns
        .iter()
        .any(|pattern| {
            !pattern.prefix.is_empty()
                && !pattern.suffix.is_empty()
                && lower.len() > pattern.prefix.len() + pattern.suffix.len()
                && lower.starts_with(pattern.prefix.as_str())
                && lower.ends_with(pattern.suffix.as_str())
                && !lower[pattern.prefix.len()..lower.len() - pattern.suffix.len()].contains('.')
        })
}

/// Whether the params name a CI runner job host at all
/// ([`is_ci_runner_job_host_process`]): without one the CI runner relief
/// cannot tell the runner from the job, and is refused.
pub fn ci_runner_job_host_list_is_set() -> bool {
    PARAMS_SNAPSHOT
        .load()
        .ci_runner_job_host_name_prefixes
        .iter()
        .any(|prefix| !prefix.is_empty())
}

/// Returns true if `path` lies inside a directory owned by the GitHub
/// Actions runner agent (workspace, action cache, runner diagnostic
/// logs). Used to suppress `file_system_tampering` events on CI scratch
/// trees -- e.g. the repo `.env` written by `actions/checkout` or
/// runner log rotations -- which are not actionable security signals.
pub fn is_ci_workspace_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .ci_workspace_path_patterns
        .iter()
        .any(|pattern| !pattern.is_empty() && lower.contains(pattern))
}

/// Returns true if `path` is the canonical CI runner workspace home for
/// a `.env`-family file written by a checkout-style step (FP-CI-7).
///
/// Match semantics:
/// 1. The path's basename (final segment after the last `/` or `\`) must
///    be in `ci_runner_workspace_path_patterns.suppressible_basenames`
///    (case-insensitive exact match).
/// 2. The lowercased, forward-slash-normalized path must contain one of
///    the substrings in `ci_runner_workspace_path_patterns.path_substrings`.
///
/// The path-shape allowlist covers the canonical workspace root for
/// every supported CI provider: GitHub Actions (self-hosted +
/// hosted), GitLab CI, Jenkins, CircleCI, Buildkite, Travis,
/// TeamCity, Azure DevOps, Bitbucket Pipelines, Drone, Woodpecker,
/// Cirrus, AppVeyor, Bamboo, GoCD, Codefresh, Semaphore. Backslash
/// folding lets a single canonical forward-slash form match both POSIX
/// and Windows paths transparently.
///
/// Used by the `file_system_tampering` detector to demote (not
/// suppress) findings whose only suspicious signal is "an `.env` file
/// got written somewhere a checkout step would legitimately write
/// one". The finding still appears in the dashboard for operator
/// triage; it just no longer trips the runtime alertable gate.
pub fn is_ci_runner_workspace_committed_dotenv(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let normalized = normalized_match_path(path);
    let basename = normalized
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&normalized);

    let snapshot = PARAMS_SNAPSHOT.load();
    let patterns = &snapshot.ci_runner_workspace_path_patterns;
    if !patterns
        .suppressible_basenames
        .iter()
        .any(|name| !name.is_empty() && basename == name.as_str())
    {
        return false;
    }
    patterns
        .path_substrings
        .iter()
        .any(|p| !p.is_empty() && normalized.contains(p))
}

/// Returns true when a process under a known build-output tree was
/// launched in a benign CI/install shape (FP-CI-6):
///
/// 1. **Self-spawn:** BOTH `process_path` AND `parent_process_path`
///    match `build_output_tree_self_spawn_patterns` (cargo/flutter/
///    gradle/Lima trees), OR
/// 2. **Trusted launcher:** `process_path` matches a build-output
///    pattern AND `parent_process_path` is an exact system privilege
///    launcher (`/usr/bin/sudo`, `/bin/sudo`, `/usr/bin/doas`, ...).
///    CI routinely runs just-built binaries via
///    `sudo /tmp/.../target/release/edamame_posture`; requiring the
///    parent to also live in the build tree missed that shape.
///
/// A `bash` from `/tmp/.hidden/` invoking a target binary still
/// returns false -- parent is neither a build-tree path nor a
/// trusted system launcher.
///
/// Matching is case-insensitive and `\` is folded to `/` before the
/// substring check, so a single canonical forward-slash form covers
/// every host OS. Per-platform lists are all consulted (the loader
/// has no way to know which OS produced the FIM event) -- there is no
/// privilege risk because all three lists are restricted to
/// well-known build-output shapes.
pub fn is_build_output_tree_self_spawn(
    process_path: Option<&str>,
    parent_process_path: Option<&str>,
) -> bool {
    let proc = match process_path {
        Some(p) if !p.is_empty() => p.to_ascii_lowercase().replace('\\', "/"),
        _ => return false,
    };
    let parent = match parent_process_path {
        Some(p) if !p.is_empty() => p.to_ascii_lowercase().replace('\\', "/"),
        _ => return false,
    };

    let snapshot = PARAMS_SNAPSHOT.load();
    let patterns = &snapshot.build_output_tree_self_spawn_patterns;
    let lists: [&Vec<String>; 3] = [&patterns.macos, &patterns.linux, &patterns.windows];

    let path_matches = |path: &str| -> bool {
        lists
            .iter()
            .any(|list| list.iter().any(|p| !p.is_empty() && path.contains(p)))
    };

    if !path_matches(&proc) {
        return false;
    }
    path_matches(&parent) || is_trusted_system_launcher_path(&parent)
}

/// Exact system privilege-launcher paths used to elevate a just-built
/// CI binary. Path-exact (not basename) so a dropper named `sudo`
/// under `/tmp/.hidden/` cannot inherit the carve-out.
fn is_trusted_system_launcher_path(parent_path: &str) -> bool {
    matches!(
        parent_path,
        "/usr/bin/sudo"
            | "/bin/sudo"
            | "/usr/bin/doas"
            | "/usr/bin/runuser"
            | "/usr/bin/systemd-run"
            | "/bin/su"
            | "/usr/bin/su"
    )
}

/// The network a destination's address is in: its AS number, and the text its
/// owner is listed under. Both come from the same table; a session recorded
/// without the number has the text alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DestinationNetwork<'a> {
    pub number: Option<u32>,
    pub owner: Option<&'a str>,
}

impl DestinationNetwork<'_> {
    /// Whether nothing is known of the network.
    pub fn is_unknown(&self) -> bool {
        self.number.is_none() && self.owner.is_none_or(str::is_empty)
    }

    /// Whether the network belongs to the owner a published list calls
    /// `name`: its number is one of the name's (`network_owner_numbers`),
    /// whatever text the network is listed under.
    /// For a name without numbers (a behavioral model's own words) or a
    /// network without one, `name` is looked for in the name of the network
    /// ([`flodbadd::asn_db::network_name`]), or is the owner's whole text.
    pub fn is_owned_by(&self, name: &str) -> bool {
        self.is_owned_by_in(&PARAMS_SNAPSHOT.load().network_owner_numbers, name)
    }

    fn is_owned_by_in(&self, numbers: &HashMap<String, Vec<u32>>, name: &str) -> bool {
        let name = name.trim().to_lowercase();
        if name.is_empty() {
            return false;
        }
        if let (Some(number), Some(listed)) = (self.number, numbers.get(&name)) {
            return listed.contains(&number);
        }
        self.owner.is_some_and(|owner| {
            owner.to_lowercase() == name
                || flodbadd::asn_db::network_name(owner)
                    .to_lowercase()
                    .contains(&name)
        })
    }
}

/// Returns true if `egress_destination_domain` and/or
/// `egress_destination_network` match the per-platform routine
/// destination allowlist for trusted credential helpers (FP-MAC-8).
///
/// Match semantics:
/// - If `domain` is non-empty, each configured `domain_patterns` entry
///   is checked. A pattern that starts with `.` (e.g.
///   `.login.microsoftonline.com`) matches any host that ends with the
///   suffix; other patterns are case-insensitive substring matches.
/// - If `ip` is non-empty, each configured `ip_prefixes` entry is
///   checked as a case-insensitive prefix. These prefixes are only for
///   vendor identity-service ranges that routinely arrive without
///   DNS/ASN enrichment in packet telemetry.
/// - If the network is known, each configured `asn_owners` entry is
///   checked by [`DestinationNetwork::is_owned_by`].
/// - `process_name` and `process_path` are used to pick which
///   platform's allowlist to check: macOS / Windows are determined from
///   suspicious-path tokens (`/usr/libexec/`, `\system32\`, ...); when
///   no platform tokens are present, ALL configured platform lists are
///   consulted so the caller doesn't need to know which OS the helper
///   lives on.
pub fn is_platform_credential_helper_routine_destination(
    process_name: Option<&str>,
    process_path: Option<&str>,
    egress_destination_domain: Option<&str>,
    egress_destination_ip: Option<&str>,
    egress_destination_network: DestinationNetwork<'_>,
) -> bool {
    let domain_lower = egress_destination_domain
        .map(|d| d.to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let ip_lower = egress_destination_ip
        .map(|ip| ip.to_ascii_lowercase())
        .filter(|ip| !ip.is_empty());
    let network = egress_destination_network;
    if domain_lower.is_none() && ip_lower.is_none() && network.is_unknown() {
        return false;
    }

    let snapshot = PARAMS_SNAPSHOT.load();
    let dests = &snapshot.platform_credential_helper_routine_destinations;

    let proc_path_lower = process_path
        .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
        .unwrap_or_default();
    let proc_name_lower = process_name
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();

    let shapes = &snapshot.credential_helper_platform_shapes;
    let looks_macos = shapes.macos.matches(&proc_path_lower, &proc_name_lower);
    let looks_windows = shapes.windows.matches(&proc_path_lower, &proc_name_lower);
    let looks_linux = shapes.linux.matches(&proc_path_lower, &proc_name_lower);

    let mut candidate_lists: Vec<&CredentialHelperDestinationListJSON> = Vec::new();
    if looks_macos {
        candidate_lists.push(&dests.macos);
    }
    if looks_linux {
        candidate_lists.push(&dests.linux);
    }
    if looks_windows {
        candidate_lists.push(&dests.windows);
    }
    if candidate_lists.is_empty() {
        // Unknown platform shape -- consult all three lists (safe; each
        // is constrained to that OS's canonical credential-validation
        // backends, not arbitrary destinations).
        candidate_lists.push(&dests.macos);
        candidate_lists.push(&dests.linux);
        candidate_lists.push(&dests.windows);
    }

    candidate_lists.iter().any(|list| {
        if let Some(domain) = domain_lower.as_deref() {
            for pattern in &list.domain_patterns {
                if pattern.is_empty() {
                    continue;
                }
                if pattern.starts_with('.') {
                    let suffix = &pattern[1..];
                    if domain == suffix
                        || domain.ends_with(pattern.as_str())
                        || domain.ends_with(&format!(".{suffix}"))
                    {
                        return true;
                    }
                } else if domain.contains(pattern) {
                    return true;
                }
            }
        }
        if list
            .asn_owners
            .iter()
            .any(|owner| network.is_owned_by_in(&snapshot.network_owner_numbers, owner))
        {
            return true;
        }
        if let Some(ip) = ip_lower.as_deref() {
            for prefix in &list.ip_prefixes {
                if !prefix.is_empty() && ip.starts_with(prefix) {
                    return true;
                }
            }
        }
        false
    })
}

fn cloud_provider_sdk_list_for_label<'a>(
    dests: &'a CloudProviderSdkDestinationsJSON,
    label: &str,
) -> Option<&'a CloudProviderSdkDestinationListJSON> {
    match label.to_ascii_lowercase().as_str() {
        "aws" => Some(&dests.aws),
        "azure" => Some(&dests.azure),
        "gcp" => Some(&dests.gcp),
        _ => None,
    }
}

/// True when `label` is a sensitive-path label that names a cloud
/// provider with a configured (non-empty) SDK-destination policy. Used
/// by the `cloud_provider_sdk_self_auth` token-exfiltration demotion to
/// decide whether a finding's single credential family is a known
/// cloud provider. An operator who clears a provider's destination list
/// in the tunable disables the demotion for that provider (the label is
/// then no longer "known"), so the feature is fully data-driven.
pub fn is_known_cloud_provider_sdk_label(label: &str) -> bool {
    let snapshot = PARAMS_SNAPSHOT.load();
    cloud_provider_sdk_list_for_label(&snapshot.cloud_provider_sdk_destinations, label)
        .map(|list| {
            !list.asn_owners.is_empty()
                || !list.domain_suffixes.is_empty()
                || !list.ip_prefixes.is_empty()
        })
        .unwrap_or(false)
}

/// True when the egress destination belongs to the cloud provider named
/// by `provider_label`'s configured SDK-destination list. Matching is:
///
/// - `domain_suffixes`: every configured entry begins with `.`; a host
///   matches when it equals the suffix without the leading dot OR ends
///   with the suffix. The leading dot defeats the `evil-amazonaws.com`
///   bypass (it does not end with `.amazonaws.com`).
/// - `asn_owners`: the network, by [`DestinationNetwork::is_owned_by`] (so
///   a bare-IP Bedrock session on AS16509 matches `amazon`).
/// - `ip_prefixes`: case-insensitive prefix (for ranges that arrive
///   without DNS/ASN enrichment).
///
/// Returns false when the provider label is unknown or when every
/// destination field is empty.
pub fn cloud_provider_sdk_destination_matches(
    provider_label: &str,
    egress_destination_domain: Option<&str>,
    egress_destination_ip: Option<&str>,
    egress_destination_network: DestinationNetwork<'_>,
) -> bool {
    let domain_lower = egress_destination_domain
        .map(|d| d.to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let ip_lower = egress_destination_ip
        .map(|ip| ip.to_ascii_lowercase())
        .filter(|ip| !ip.is_empty());
    let network = egress_destination_network;
    if domain_lower.is_none() && ip_lower.is_none() && network.is_unknown() {
        return false;
    }

    let snapshot = PARAMS_SNAPSHOT.load();
    let Some(list) = cloud_provider_sdk_list_for_label(
        &snapshot.cloud_provider_sdk_destinations,
        provider_label,
    ) else {
        return false;
    };

    if let Some(domain) = domain_lower.as_deref() {
        for suffix in &list.domain_suffixes {
            if suffix.is_empty() {
                continue;
            }
            let bare = suffix.strip_prefix('.').unwrap_or(suffix.as_str());
            if domain == bare || domain.ends_with(suffix.as_str()) {
                return true;
            }
        }
    }
    if list
        .asn_owners
        .iter()
        .any(|owner| network.is_owned_by_in(&snapshot.network_owner_numbers, owner))
    {
        return true;
    }
    if let Some(ip) = ip_lower.as_deref() {
        for prefix in &list.ip_prefixes {
            if !prefix.is_empty() && ip.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

/// The native-service entry of a credential label (`credential_native_services`),
/// or None for a label the table does not bind.
pub fn credential_native_service(label: &str) -> Option<CredentialNativeServiceJSON> {
    PARAMS_SNAPSHOT
        .load()
        .credential_native_services
        .get(&label.to_ascii_lowercase())
        .cloned()
}

/// Whether `path` is one of the secret-bearing files of `label` under its
/// native-service entry: inside `included_path_suffixes` when that list is
/// non-empty, and outside `excluded_path_suffixes`. False for an unbound
/// label.
pub fn credential_native_service_file_applies(label: &str, path: &str) -> bool {
    let Some(entry) = credential_native_service(label) else {
        return false;
    };
    let lower = normalized_match_path(path);
    let hit = |suffix: &String| -> bool {
        if suffix.is_empty() {
            return false;
        }
        if suffix.ends_with('/') {
            lower.contains(suffix.as_str())
        } else {
            lower.ends_with(suffix.as_str()) || lower.contains(&format!("{suffix}/"))
        }
    };
    if entry.excluded_path_suffixes.iter().any(hit) {
        return false;
    }
    entry.included_path_suffixes.is_empty() || entry.included_path_suffixes.iter().any(hit)
}

/// Whether `image_path` is one of `label`'s own protocol clients
/// (`credential_native_services.<label>.client_images`), compared as whole
/// paths after separator and case normalization. A path only: the caller
/// requires the platform's signature verdict on the image beside it. False
/// for an unbound label or an empty path.
pub fn credential_native_client_image(label: &str, image_path: &str) -> bool {
    let Some(entry) = credential_native_service(label) else {
        return false;
    };
    let image = normalized_match_path(image_path);
    !image.is_empty() && entry.client_images.iter().any(|client| *client == image)
}

/// How far from a packaged application's write of its own platform
/// credential store a band flow of the writer still corroborates it, in
/// milliseconds (`fim_writer_band_window_secs`).
pub fn fim_writer_band_window_ms() -> i64 {
    PARAMS_SNAPSHOT
        .load()
        .fim_writer_band_window_secs
        .saturating_mul(1_000)
}

/// How `label`'s own clients take their command line
/// (`credential_native_services.<label>.client_argv`). `None` for an unbound
/// label.
pub fn credential_native_client_argv(label: &str) -> Option<CredentialClientArgvJSON> {
    credential_native_service(label).map(|entry| entry.client_argv)
}

/// How the hosts of a project's own instructions are read
/// (`project_instruction_hosts`).
pub fn project_instruction_hosts_params() -> ProjectInstructionHostsJSON {
    PARAMS_SNAPSHOT.load().project_instruction_hosts.clone()
}

/// The name of the program at `path`: no directory, no `.exe`, lowercase.
fn program_stem(path: &str) -> String {
    let name = path.trim().rsplit(['/', '\\']).next().unwrap_or("");
    let name = name.to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

/// Whether the program at `path` copies its input to a file
/// (`temp_write_tools.copying_tools`).
pub fn is_copying_tool(path: &str) -> bool {
    let stem = program_stem(path);
    !stem.is_empty()
        && PARAMS_SNAPSHOT
            .load()
            .temp_write_tools
            .copying_tools
            .contains(&stem)
}

/// Whether the program at `path` has the name of a system tool that fetches or
/// decodes a file (`temp_write_tools.system_downloaders`). The caller reads
/// where it lies.
pub fn is_system_downloader(path: &str) -> bool {
    let stem = program_stem(path);
    !stem.is_empty()
        && PARAMS_SNAPSHOT
            .load()
            .temp_write_tools
            .system_downloaders
            .contains(&stem)
}

/// Whether the file at `path` is a program by its ending
/// (`temp_write_tools.program_extensions`).
pub fn is_program_file(path: &str) -> bool {
    let name = path.trim().rsplit(['/', '\\']).next().unwrap_or("");
    let name = name.to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .temp_write_tools
        .program_extensions
        .iter()
        .any(|ending| name.len() > ending.len() && name.ends_with(ending.as_str()))
}

/// The sign-in to a Git host over SSH (`git_host_ssh_sign_in`).
pub fn git_host_ssh_sign_in() -> GitHostSshSignInJSON {
    PARAMS_SNAPSHOT.load().git_host_ssh_sign_in.clone()
}

/// A system service and its vendor (`platform_service_vendor_egress`).
pub fn platform_service_vendor_egress() -> PlatformServiceVendorEgressJSON {
    PARAMS_SNAPSHOT
        .load()
        .platform_service_vendor_egress
        .clone()
}

/// How many times its outbound bytes a flow to a package index host must
/// receive to read as the index download
/// (`package_index_download_inbound_ratio`).
pub fn package_index_download_inbound_ratio() -> u64 {
    PARAMS_SNAPSHOT.load().package_index_download_inbound_ratio
}

/// A program's file name as the lineage reader compares it: its last path
/// component, case-folded, without `.exe`.
fn command_program_name(program: &str) -> String {
    let name = program
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

/// The `precommand_wrappers` entry of `program` (its file name, case-folded,
/// without `.exe`); `None` for any other program.
pub fn precommand_wrapper(program: &str) -> Option<PrecommandWrapperJSON> {
    let name = command_program_name(program);
    if name.is_empty() {
        return None;
    }
    PARAMS_SNAPSHOT
        .load()
        .precommand_wrappers
        .iter()
        .find(|wrapper| wrapper.names.iter().any(|listed| *listed == name))
        .cloned()
}

/// The `inline_code_interpreters` entry of `program` (its file name,
/// case-folded, without `.exe` and without a version: `python3.12` is
/// `python`); `None` for any other program.
pub fn inline_code_interpreter(program: &str) -> Option<InlineCodeInterpreterJSON> {
    let name = command_program_name(program);
    let unversioned = script_runtime_stem(&name);
    if unversioned.is_empty() {
        return None;
    }
    PARAMS_SNAPSHOT
        .load()
        .inline_code_interpreters
        .iter()
        .find(|entry| entry.names.iter().any(|listed| listed == unversioned))
        .cloned()
}

/// The quoting dialect of `program` when it is one of the
/// `inline_command_shells` (its file name, case-folded, without `.exe`);
/// `None` for any other program.
pub fn inline_command_shell_dialect(program: &str) -> Option<InlineShellDialect> {
    let name = command_program_name(program);
    let name = name.as_str();
    if name.is_empty() {
        return None;
    }
    let snapshot = PARAMS_SNAPSHOT.load();
    let shells = &snapshot.inline_command_shells;
    let listed = |list: &Vec<String>| list.iter().any(|shell| shell == name);
    if listed(&shells.posix) {
        Some(InlineShellDialect::Posix)
    } else if listed(&shells.cmd) {
        Some(InlineShellDialect::Cmd)
    } else if listed(&shells.powershell) {
        Some(InlineShellDialect::PowerShell)
    } else {
        None
    }
}

/// Whether a destination is native to `label`'s credential class: one of
/// its ports, domain suffixes or ASN owners, its cloud provider's SDK
/// destinations, or its agent type's model-provider hosts. False for an
/// unbound label or an empty destination.
pub fn credential_native_service_destination_matches(
    label: &str,
    dst_port: Option<u16>,
    dst_domain: Option<&str>,
    dst_ip: Option<&str>,
    network: DestinationNetwork<'_>,
) -> bool {
    let Some(entry) = credential_native_service(label) else {
        return false;
    };
    let domain = dst_domain
        .map(|d| d.to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    if let Some(port) = dst_port {
        if entry.ports.contains(&port) {
            return true;
        }
    }
    if let Some(domain) = domain.as_deref() {
        if domain_matches_suffix_list(domain, &entry.domain_suffixes) {
            return true;
        }
    }
    if entry
        .asn_owners
        .iter()
        .any(|owner| network.is_owned_by(owner))
    {
        return true;
    }
    if !entry.cloud_provider.is_empty()
        && cloud_provider_sdk_destination_matches(
            &entry.cloud_provider,
            dst_domain,
            dst_ip,
            network,
        )
    {
        return true;
    }
    !entry.agent_type.is_empty()
        && agent_model_provider_destination_matches(
            &entry.agent_type,
            dst_port,
            dst_domain,
            dst_ip,
            network,
        )
}

/// Whether a destination is one of `agent_type`'s model-provider hosts
/// (agent-visibility params `agent_llm_traffic`: `provider_endpoints` and
/// `llm_hosts`, `host:port` or `asn:OWNER` entries). A `host:port` entry
/// covers the host and its subdomains on that port; a bare suffix such as
/// `amazonaws.com:443` covers every host under it.
pub fn agent_model_provider_destination_matches(
    agent_type: &str,
    dst_port: Option<u16>,
    dst_domain: Option<&str>,
    dst_ip: Option<&str>,
    network: DestinationNetwork<'_>,
) -> bool {
    let domain = dst_domain
        .map(|d| d.to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let ip = dst_ip
        .map(|i| i.to_ascii_lowercase())
        .filter(|i| !i.is_empty());
    let mut entries = crate::agent_visibility_params::agent_provider_endpoints(agent_type);
    entries.extend(crate::agent_visibility_params::agent_llm_hosts(agent_type));
    entries.iter().any(|entry| {
        let entry = entry.to_ascii_lowercase();
        if let Some(owner) = entry.strip_prefix("asn:") {
            return network.is_owned_by(owner);
        }
        let (host, port) = match entry.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), port.parse::<u16>().ok()),
            None => (entry.clone(), None),
        };
        if host.is_empty() {
            return false;
        }
        if let (Some(want), Some(seen)) = (port, dst_port) {
            if want != seen {
                return false;
            }
        }
        domain
            .as_deref()
            .is_some_and(|d| d == host || d.ends_with(&format!(".{host}")))
            || ip.as_deref().is_some_and(|i| i == host)
    })
}

/// Case-insensitive suffix match against a list in the
/// `CloudProviderSdkDestinationListJSON::domain_suffixes` style: a leading
/// dot means "any host under"; the bare name matches too.
fn domain_matches_suffix_list(domain: &str, suffixes: &[String]) -> bool {
    suffixes.iter().any(|suffix| {
        if suffix.is_empty() {
            return false;
        }
        let bare = suffix.strip_prefix('.').unwrap_or(suffix.as_str());
        domain == bare || domain.ends_with(&format!(".{bare}"))
    })
}

/// True when the egress destination belongs to a recognized
/// software-distribution / self-update / CDN backend (FP-MAC-14).
///
/// Matching mirrors `cloud_provider_sdk_destination_matches` but against
/// the single (non-provider-keyed) `software_distribution_backends` list:
/// - `domain_suffixes`: each configured entry begins with `.`; a host
///   matches when it equals the suffix without the leading dot OR ends
///   with the suffix.
/// - `asn_owners`: the network, by [`DestinationNetwork::is_owned_by`] (so a
///   domainless Fastly / GitHub IPv6 anycast egress still matches even with
///   no reverse DNS -- the exact FP-MAC-14 shape).
/// - `ip_prefixes`: case-insensitive prefix (for ranges without
///   DNS/ASN enrichment).
///
/// This is ONE gate of the `software_distribution_self_update` demotion
/// conjunction in `edamame_core`; it never demotes a finding on its own.
/// Returns false when every destination field is empty/absent or the
/// configured list is empty.
pub fn is_software_distribution_backend(
    egress_destination_domain: Option<&str>,
    egress_destination_ip: Option<&str>,
    egress_destination_network: DestinationNetwork<'_>,
) -> bool {
    let domain_lower = egress_destination_domain
        .map(|d| d.to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let ip_lower = egress_destination_ip
        .map(|ip| ip.to_ascii_lowercase())
        .filter(|ip| !ip.is_empty());
    let network = egress_destination_network;
    if domain_lower.is_none() && ip_lower.is_none() && network.is_unknown() {
        return false;
    }

    let snapshot = PARAMS_SNAPSHOT.load();
    let list = &snapshot.software_distribution_backends;

    if let Some(domain) = domain_lower.as_deref() {
        for suffix in &list.domain_suffixes {
            if suffix.is_empty() {
                continue;
            }
            let bare = suffix.strip_prefix('.').unwrap_or(suffix.as_str());
            if domain == bare || domain.ends_with(suffix.as_str()) {
                return true;
            }
        }
    }
    if list
        .asn_owners
        .iter()
        .any(|owner| network.is_owned_by_in(&snapshot.network_owner_numbers, owner))
    {
        return true;
    }
    if let Some(ip) = ip_lower.as_deref() {
        for prefix in &list.ip_prefixes {
            if !prefix.is_empty() && ip.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

/// Returns true when `artifact_path`, `process_name`, and
/// `process_path` together match a JVM HotSpot perfdata write
/// (`/tmp/hsperfdata_<user>/<pid>` on Linux / macOS) authored by a
/// recognized JVM install (FP-CI-5). The detector fully suppresses
/// these `file_system_tampering` findings -- they are transient
/// performance counter files that HotSpot creates for every JVM PID,
/// never security-relevant, never editable to plant a payload.
///
/// All comparisons are case-insensitive on forward-slash-normalized
/// paths. The writer attestation is conjunctive: the artifact-path
/// substring must match AND (the writer basename matches OR the
/// writer path prefix matches a recognized JVM install location).
/// A malicious binary writing to `/tmp/hsperfdata_user/12345` from a
/// non-JVM path is NOT suppressed.
pub fn is_runtime_perfdata_self_write(
    artifact_path: &str,
    process_name: Option<&str>,
    process_path: Option<&str>,
) -> bool {
    if artifact_path.is_empty() {
        return false;
    }
    let path_lower = normalized_match_path(artifact_path);
    let proc_name_lower = process_name
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    let proc_path_lower = process_path.map(normalized_match_path).unwrap_or_default();

    let snapshot = PARAMS_SNAPSHOT.load();
    let entries = &snapshot.runtime_perfdata_paths;
    let lists: [&Vec<RuntimePerfdataEntryJSON>; 3] =
        [&entries.macos, &entries.linux, &entries.windows];

    for list in &lists {
        for entry in list.iter() {
            if entry.artifact_path_substring.is_empty()
                || !path_lower.contains(&entry.artifact_path_substring)
            {
                continue;
            }
            // Path-shape gate (FP-CI-5): for every JVM HotSpot
            // perfdata entry the basename of the artifact path MUST
            // be all decimal digits (the JVM PID). HotSpot creates
            // exactly `/tmp/hsperfdata_<user>/<pid>` -- a
            // non-numeric basename like `notdigits` is not a JVM
            // perfdata file even when the parent directory matches.
            // Without this guard an attacker could drop arbitrary
            // payloads under `/tmp/hsperfdata_*/` and have them
            // suppressed if the writer happened to be a trusted JDK.
            let basename = path_lower.rsplit('/').next().unwrap_or("");
            let basename_is_digits =
                !basename.is_empty() && basename.chars().all(|c| c.is_ascii_digit());
            if !basename_is_digits {
                continue;
            }
            // Writer attestation is **conjunctive**: BOTH the basename
            // AND the install-path prefix must match. A bare basename
            // match is too weak (a malicious `/tmp/java` writing
            // `/tmp/hsperfdata_root/12345` would otherwise be
            // suppressed). A bare install-prefix match is also too
            // weak (the prefix list spans large parent dirs like
            // `/usr/lib/jvm/`, an attacker dropping a non-`java`
            // binary into `/usr/lib/jvm/evil` would otherwise be
            // suppressed). Combined with the artifact-path-substring
            // gate above, this is the path-shape + writer-identity
            // attestation pair.
            let basename_match = !proc_name_lower.is_empty()
                && entry
                    .writer_basenames
                    .iter()
                    .any(|b| !b.is_empty() && b == &proc_name_lower);
            let prefix_match = !proc_path_lower.is_empty()
                && entry
                    .writer_path_prefixes
                    .iter()
                    .any(|p| !p.is_empty() && proc_path_lower.contains(p));
            if basename_match && prefix_match {
                return true;
            }
        }
    }
    false
}

/// Returns true if `path` is a macOS Keychain transactional artifact
/// (the short-lived sandbox/transactional copies the Security framework
/// creates on every Keychain read). Caller must already have confirmed
/// the path is under the macOS Keychain directory; this helper only
/// matches the filename suffix portion.
pub fn is_keychain_transactional_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .keychain_transactional_filename_patterns
        .iter()
        .any(|pattern| !pattern.is_empty() && lower.contains(pattern))
}

/// Returns true when `path` is part of a browser's recomputable cache
/// subtree or a routine atomic-rewrite state file (e.g. Chrome
/// `Code Cache/`, `Local State`, `Preferences`). Used by the
/// `file_system_tampering` detector to suppress sensitive-file FPs
/// that derive from the appdata-class inheritance rule.
///
/// Matching is conjunctive on purpose: BOTH a known browser-user-data
/// root marker AND a known cache/state subtree must be present in the
/// path. A `Code Cache/` directory anywhere else on disk is not
/// suppressed, and a non-cache file inside the browser data root is
/// not suppressed (`Login Data`, `Cookies`, `Web Data`, etc. continue
/// to fire).
pub fn is_non_sensitive_browser_data(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    // Normalize Windows backslashes to forward slashes before matching.
    // Real-world FIM events on Windows can mix separators within the
    // same path (e.g. `C:\Users\frank\AppData/Local\Google\Chrome\...`)
    // depending on which API surfaced the event. Storing both `\` and
    // `/` variants in the JSON would be brittle; normalizing once here
    // is more robust and matches how `is_ci_workspace_path` is used
    // (its patterns are stored with both variants up front, but new
    // pattern lists should prefer the normalize-then-match shape).
    let lower = normalized_match_path(path);
    let snapshot = PARAMS_SNAPSHOT.load();
    let subtrees = &snapshot.non_sensitive_browser_data_subtrees;

    let in_chromium_root = subtrees
        .chromium_user_data_root_markers
        .iter()
        .any(|marker| !marker.is_empty() && lower.contains(marker));
    if in_chromium_root {
        let cache_match = subtrees
            .chromium_family
            .iter()
            .any(|sub| browser_subtree_path_matches(&lower, sub));
        if cache_match {
            return true;
        }
        let state_match = subtrees
            .chromium_state_files_routine
            .iter()
            .any(|state| !state.is_empty() && lower.ends_with(state));
        if state_match {
            return true;
        }
    }

    let in_firefox_root = subtrees
        .firefox_user_data_root_markers
        .iter()
        .any(|marker| !marker.is_empty() && lower.contains(marker));
    if in_firefox_root {
        let cache_match = subtrees
            .firefox_family_subtrees
            .iter()
            .any(|sub| browser_subtree_path_matches(&lower, sub));
        if cache_match {
            return true;
        }
    }

    false
}

fn browser_subtree_path_matches(lower_path: &str, pattern: &str) -> bool {
    let pattern = pattern.trim().trim_matches('/');
    if pattern.is_empty() {
        return false;
    }

    let pattern_with_separators = format!("/{}/", pattern);
    if lower_path.contains(&pattern_with_separators) {
        return true;
    }

    let pattern_suffix = format!("/{}", pattern);
    lower_path.ends_with(&pattern_suffix)
}

fn browser_profile_state_group_for_root(
    lower: &str,
    family: &str,
    root_markers: &[String],
    volatile_patterns: &[String],
) -> Option<String> {
    for marker in root_markers {
        if marker.is_empty() {
            continue;
        }
        let Some(marker_index) = lower.find(marker) else {
            continue;
        };
        let suffix = &lower[marker_index + marker.len()..];
        let segments: Vec<&str> = suffix
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        if segments.is_empty() {
            continue;
        }

        for pattern in volatile_patterns {
            let pattern_segments: Vec<&str> = pattern
                .trim_matches('/')
                .split('/')
                .filter(|segment| !segment.is_empty())
                .collect();
            if pattern_segments.is_empty() || pattern_segments.len() > segments.len() {
                continue;
            }

            for start in 0..=segments.len() - pattern_segments.len() {
                if segments[start..start + pattern_segments.len()] == pattern_segments[..] {
                    let profile = if start == 0 {
                        "root".to_string()
                    } else {
                        segments[..start].join("/")
                    };
                    return Some(format!(
                        "{}:{}:{}",
                        family,
                        profile,
                        pattern_segments.join("/")
                    ));
                }
            }
        }
    }
    None
}

/// A component updater's version directory name: digits, optionally
/// separated by single dots (`1798`, `151.0.7922.174`, `1.20261011.2`).
fn is_version_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// FP-WIN-36 -- the directories a Chromium browser's component updater
/// moves into place below its user-data root (params
/// `chromium_user_data_root_markers`):
///
/// - a component's versioned install directory itself -- exactly two
///   segments below the root, the second a version
///   (`User Data/OptimizationGuideModelsManifest/1.20261011.2`,
///   `User Data/Crowd Deny/2026.10.1.64`, `User Data/PKIMetadata/1798`,
///   `User Data/Snapshots/151.0.7922.174`);
/// - with `directory_change`, a direct child of the root: the component
///   directory a version was added to or removed from
///   (`User Data/OptimizationGuideModelsManifest`).
///
/// Structure, not names: the components change with every browser release
/// (a name list chased them: FP-WIN-19, FP-WIN-26, the 2.0.5 additions), the
/// install layout does not; the updater unpacks a version elsewhere and
/// moves the whole directory into place. Nothing INSIDE a version directory
/// matches: a component may carry native code the browser loads
/// (`WidevineCdm/<version>/.../widevinecdm.dll`, FP-WIN-30's guard), and a
/// snapshot holds copies of profile stores (`Snapshots/<version>/Default/Login Data`,
/// FP-WIN-26). A profile directory never holds a version as a direct child.
pub fn is_browser_component_payload(path: &str, directory_change: bool) -> bool {
    if path.is_empty() {
        return false;
    }
    let lower = normalized_match_path(path);
    let snapshot = PARAMS_SNAPSHOT.load();
    snapshot
        .non_sensitive_browser_data_subtrees
        .chromium_user_data_root_markers
        .iter()
        .filter(|marker| !marker.is_empty())
        .filter_map(|marker| {
            lower
                .find(marker.as_str())
                .map(|at| &lower[at + marker.len()..])
        })
        .any(|below_root| {
            let segments: Vec<&str> = below_root
                .split('/')
                .filter(|segment| !segment.is_empty())
                .collect();
            match segments.as_slice() {
                [_component] => directory_change,
                [_component, version] => is_version_path_segment(version),
                _ => false,
            }
        })
}

/// Returns a stable browser-managed volatile-state bucket for FIM paths
/// such as Chromium `Session Storage`, `Sessions`, and `Sync Data`.
///
/// These files may contain privacy-sensitive browser state, so callers
/// should not treat them as fully non-sensitive cache. The bucket exists
/// to demote/group unknown-writer browser housekeeping bursts only when
/// an independent browser-alive signal is present; credential stores such
/// as `Login Data`, `Cookies`, and `Web Data` intentionally do not match.
pub fn browser_volatile_profile_state_group(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let lower = normalized_match_path(path);
    let snapshot = PARAMS_SNAPSHOT.load();
    let subtrees = &snapshot.non_sensitive_browser_data_subtrees;

    browser_profile_state_group_for_root(
        &lower,
        "chromium",
        &subtrees.chromium_user_data_root_markers,
        &subtrees.chromium_profile_state_volatile,
    )
    .or_else(|| {
        browser_profile_state_group_for_root(
            &lower,
            "firefox",
            &subtrees.firefox_user_data_root_markers,
            &subtrees.firefox_profile_state_volatile,
        )
    })
}

/// Returns true if `ip` is a well-known platform metadata service
/// endpoint (Azure Wire Server, EC2/GCE Instance Metadata Service,
/// ...) on the current host's OS. Empty `ip` returns false.
///
/// Used by the `sensitive_material_egress` suppression hook
/// `should_suppress_sensitive_material_egress_as_platform_metadata_call`.
/// Match is exact -- `168.63.129.16` matches but `168.63.129.166` does
/// not.
pub fn is_platform_metadata_endpoint(ip: &str) -> bool {
    if ip.is_empty() {
        return false;
    }
    let snapshot = PARAMS_SNAPSHOT.load();
    let endpoints = &snapshot.platform_metadata_endpoints;
    let lists: [&Vec<String>; 3] = [&endpoints.macos, &endpoints.linux, &endpoints.windows];
    lists
        .iter()
        .any(|list| list.iter().any(|known| known == ip))
}

/// Returns true if the normalized `path` lies within one of the
/// platform-managed cloud-agent state directories (Azure Wire Agent
/// `/var/lib/waagent/`, cloud-init `/etc/cloud/`, Windows
/// `\WindowsAzure\`, ...).
///
/// Path matching is case-insensitive and tolerant of separator style:
/// the input is lowercased and `\` is folded to `/` before substring
/// matching against the configured patterns (which are also stored
/// in normalized form).
pub fn is_platform_self_state_directory(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let lower = normalized_match_path(path);
    let snapshot = PARAMS_SNAPSHOT.load();
    let dirs = &snapshot.platform_self_state_directories;
    let lists: [&Vec<String>; 3] = [&dirs.macos, &dirs.linux, &dirs.windows];
    lists.iter().any(|list| {
        list.iter()
            .any(|pattern| !pattern.is_empty() && lower.contains(pattern))
    })
}

/// Returns true if `name` is the basename of a recognized platform
/// cloud-agent process (Azure Wire Agent, cloud-init, ...). Match is
/// case-insensitive exact-match against the configured per-OS lists.
///
/// This is intentionally exact-match (not prefix-match) because
/// platform agent names are stable; CI runner agents that need
/// prefix matching use `is_ci_runner_internal_process` instead.
pub fn is_platform_self_state_process_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let snapshot = PARAMS_SNAPSHOT.load();
    let procs = &snapshot.platform_self_state_processes;
    let lists: [&Vec<String>; 3] = [&procs.macos, &procs.linux, &procs.windows];
    lists
        .iter()
        .any(|list| list.iter().any(|known| known == &lower))
}

/// Returns true if `name` is the basename of a recognized
/// package-manager toolchain that legitimately stages downloaded
/// dependency archives (`dart`, `npm`, `pip`, `cargo`, ...). Match
/// is case-insensitive exact-match against the configured per-OS
/// lists.
///
/// Used by the `file_system_tampering` package-manager temp-write
/// suppression hook (FP-WIN-11). The hook also requires the artifact
/// path to match `is_package_manager_temp_path` -- both gates must
/// fire so a malicious binary writing to a similarly-named
/// directory does not get a free pass.
pub fn is_package_manager_temp_writer(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let snapshot = PARAMS_SNAPSHOT.load();
    let writers = &snapshot.package_manager_temp_writers;
    let lists: [&Vec<String>; 3] = [&writers.macos, &writers.linux, &writers.windows];
    lists
        .iter()
        .any(|list| list.iter().any(|known| known == &lower))
}

/// Returns true if `name` (a process basename, lowercased) belongs
/// to the EDAMAME daemon family: the GUI app (`edamame`,
/// `edamame_security`), the posture CLI (`edamame_posture`), or the
/// privileged helper (`edamame_helper`). Windows variants include
/// `.exe`. Comparison is case-insensitive.
///
/// Used by the deterministic `file_system_tampering` severity grader
/// to extend the FP-WIN-4 LOW-demote carve-out to allow
/// `has_external_process` when the writer is an EDAMAME daemon AND
/// the script content has no network-command tokens. This is the
/// canonical FP-WIN-15 shape (the daemon writes a `.tmp*.ps1`
/// threat-check stub into `%TEMP%` while uploading self-telemetry
/// to `hub.edamame.tech`). The conjunctive content gate prevents
/// adversary spoofing: a malicious `.tmp*.ps1` carrying `curl ...`
/// or `Invoke-WebRequest` would still fire HIGH because
/// `network_command_like` flips the gate off, regardless of
/// process attribution.
pub fn is_edamame_daemon_self_telemetry_writer(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let snapshot = PARAMS_SNAPSHOT.load();
    let writers = &snapshot.edamame_daemon_self_telemetry_writers;
    let lists: [&Vec<String>; 3] = [&writers.macos, &writers.linux, &writers.windows];
    lists
        .iter()
        .any(|list| list.iter().any(|known| known == &lower))
}

/// Path-attested version of [`is_edamame_daemon_self_telemetry_writer`].
///
/// Empty/missing paths are accepted for backwards compatibility with older
/// attribution, but full process paths must live under a configured EDAMAME
/// install root. The only user-profile exception is the CI posture-action
/// cache (`C:\Users\{edamame,runneradmin}\edamame_posture.exe`). This keeps
/// the FP-WIN-15/18 LOW-demote from matching a spoofed `edamame.exe` dropped
/// into `%TEMP%` or a user profile.
pub fn is_edamame_daemon_self_telemetry_writer_for_path(name: &str, path: Option<&str>) -> bool {
    if !is_edamame_daemon_self_telemetry_writer(name) {
        return false;
    }

    let Some(path) = path.map(str::trim).filter(|path| !path.is_empty()) else {
        return true;
    };

    let normalized = normalized_match_path(path);
    let lower_name = name.to_ascii_lowercase();
    if normalized.starts_with("c:/users/") {
        let rest = normalized.trim_start_matches("c:/users/");
        let mut parts = rest.split('/');
        if let (Some(user), Some(file), None) = (parts.next(), parts.next(), parts.next()) {
            let known_runner_user = matches!(user, "edamame" | "runneradmin");
            if known_runner_user && file == "edamame_posture.exe" && file == lower_name {
                return true;
            }
        }
    }

    let snapshot = PARAMS_SNAPSHOT.load();
    let prefixes = &snapshot.edamame_daemon_self_telemetry_install_prefixes;
    let lists: [&Vec<String>; 3] = [&prefixes.macos, &prefixes.linux, &prefixes.windows];
    lists.iter().any(|list| {
        list.iter()
            .any(|prefix| !prefix.is_empty() && normalized.starts_with(prefix))
    })
}

/// Whether `path` is an installed image of this product that may launch the
/// checks the file monitor's helper takes over (Windows,
/// `own_check_creator_images`): its file name one of `windows_names`, below
/// `program_files` (the machine's Program Files directory, resolved by the
/// caller) at one of `windows_program_files_prefixes`. A path with a `.` or
/// `..` component, or an empty Program Files directory, is not. The helper
/// reads it to admit the creator of a check it takes over
/// (`fim_support::adopt_reported_own_checks`), with the creator's signer.
pub fn is_product_install_image(path: &str, program_files: &str) -> bool {
    let normalized = normalized_match_path(path);
    let root = normalized_match_path(program_files);
    let root = root.trim_end_matches('/');
    if root.is_empty()
        || normalized
            .split('/')
            .any(|component| component == "." || component == "..")
    {
        return false;
    }
    let Some(below) = normalized
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    let Some(name) = below.rsplit('/').next().filter(|name| !name.is_empty()) else {
        return false;
    };
    let snapshot = PARAMS_SNAPSHOT.load();
    let images = &snapshot.own_check_creator_images;
    images.windows_names.iter().any(|known| known == name)
        && images
            .windows_program_files_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && below.starts_with(prefix.as_str()))
}

pub fn browser_appdata_unknown_writer_expected_processes(path: &str) -> Vec<String> {
    if path.is_empty() {
        return Vec::new();
    }

    let normalized = normalized_match_path(path);
    let snapshot = PARAMS_SNAPSHOT.load();
    let config = &snapshot.browser_appdata_unknown_writer;

    if config
        .chromium_user_data_root_markers
        .iter()
        .any(|marker| !marker.is_empty() && normalized.contains(marker))
    {
        return config.chromium_process_names.clone();
    }

    if config
        .firefox_user_data_root_markers
        .iter()
        .any(|marker| !marker.is_empty() && normalized.contains(marker))
    {
        return config.firefox_process_names.clone();
    }

    Vec::new()
}

pub fn is_browser_appdata_unknown_writer_directory_target(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }

    if browser_appdata_unknown_writer_expected_processes(path).is_empty() {
        return false;
    }

    let leaf = path
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .trim()
        .to_ascii_lowercase();
    if leaf.is_empty() {
        return false;
    }

    PARAMS_SNAPSHOT
        .load()
        .browser_appdata_unknown_writer
        .directory_target_names
        .iter()
        .any(|name| name == &leaf)
}

/// Returns true if the normalized `path` lies within one of the
/// per-OS package-manager temp/cache working directories
/// (`%TEMP%\pub_*\`, `~/.npm/_cacache/`, `~/.cargo/registry/cache/`,
/// ...).
///
/// Path matching is case-insensitive and tolerant of separator
/// style: the input is lowercased and `\` is folded to `/` before
/// substring matching against the configured patterns (which are
/// also stored in normalized form).
///
/// Used together with `is_package_manager_temp_writer` to suppress
/// `file_system_tampering` events where a recognized toolchain
/// downloads a dependency archive into its working dir.
pub fn is_package_manager_temp_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let lower = normalized_match_path(path);
    let snapshot = PARAMS_SNAPSHOT.load();
    let dirs = &snapshot.package_manager_temp_path_patterns;
    let lists: [&Vec<String>; 3] = [&dirs.macos, &dirs.linux, &dirs.windows];
    lists.iter().any(|list| {
        list.iter()
            .any(|pattern| !pattern.is_empty() && lower.contains(pattern))
    })
}

fn matches_platform_patterns(path: &str, dirs: &PlatformStringLists) -> bool {
    if path.is_empty() {
        return false;
    }
    let lower = normalized_match_path(path);
    let lists: [&Vec<String>; 3] = [&dirs.macos, &dirs.linux, &dirs.windows];
    lists.iter().any(|list| {
        list.iter()
            .any(|pattern| !pattern.is_empty() && lower.contains(pattern))
    })
}

/// Returns true for managed temp-staging artifacts that are specific enough to
/// suppress entirely (compiler/build-tool scratch trees such as prost-build,
/// WiX `wix-ir`, CMake populate temp, and NuGetScratch).
pub fn is_managed_temp_staging_suppressed_path(path: &str) -> bool {
    if is_linux_systemd_coredump_private_tmp(path) || is_linux_x11_runtime_artifact(path) {
        return true;
    }
    let snapshot = PARAMS_SNAPSHOT.load();
    matches_platform_patterns(
        path,
        &snapshot
            .managed_temp_staging_patterns
            .suppress_path_patterns,
    )
}

fn is_linux_systemd_coredump_private_tmp(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let lower = normalized_match_path(path);
    (lower.starts_with("/tmp/systemd-private-") || lower.starts_with("/var/tmp/systemd-private-"))
        && lower.contains("-systemd-coredump@")
        && lower.contains(".service-")
}

fn is_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn is_linux_x11_runtime_artifact(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let lower = normalized_match_path(path);
    if let Some(display) = lower.strip_prefix("/tmp/.x11-unix/x") {
        return is_ascii_digits(display);
    }
    if let Some(display) = lower
        .strip_prefix("/tmp/.x")
        .and_then(|rest| rest.strip_suffix("-lock"))
    {
        return is_ascii_digits(display);
    }
    if let Some(display) = lower
        .strip_prefix("/tmp/.tx")
        .and_then(|rest| rest.strip_suffix("-lock"))
    {
        return is_ascii_digits(display);
    }
    if let Some(lock_id) = lower.strip_prefix("/tmp/#") {
        return is_ascii_digits(lock_id);
    }
    false
}

/// Returns true for managed temp-staging artifacts that should stay visible as
/// LOW audit evidence instead of disappearing.
pub fn is_managed_temp_staging_demoted_path(path: &str) -> bool {
    let snapshot = PARAMS_SNAPSHOT.load();
    matches_platform_patterns(
        path,
        &snapshot.managed_temp_staging_patterns.demote_path_patterns,
    )
}

/// Returns true when a trusted build/signing tool is writing its own
/// installer/signing scratch artifact under an OS temp directory. This is a
/// LOW audit signal, not a HIGH alert, because the tool's network egress is
/// expected package/signature activity.
pub fn is_trusted_build_temp_staging_artifact(path: &str, process_path: Option<&str>) -> bool {
    let Some(process_path) = process_path else {
        return false;
    };
    if path.is_empty() || process_path.is_empty() {
        return false;
    }

    let snapshot = PARAMS_SNAPSHOT.load();
    matches_platform_patterns(
        process_path,
        &snapshot.trusted_build_temp_staging.writer_path_patterns,
    ) && matches_platform_patterns(
        path,
        &snapshot.trusted_build_temp_staging.artifact_path_patterns,
    )
}

/// FP-WIN-7c -- trusted-app self-temp-staging deterministic suppression.
///
/// Returns true when `process_path` (writer) and `target_path` BOTH
/// match patterns in the SAME `AppSelfTempStagingEntryJSON` entry across
/// any platform list. The pair-wise shape is critical: collapsing the
/// writer and target pattern lists into one would suppress a malicious
/// writer that happened to write into ANY trusted target -- this
/// function requires the writer-target pair to be co-listed in a
/// single entry, so adding a new vendor only widens the trust for that
/// vendor's own paths.
///
/// Inputs are case-insensitive substring matches against the lowercased
/// path (normalization done at snapshot load time in
/// `normalize_app_self_temp_staging`).
pub fn is_app_self_temp_staging_pair(target_path: &str, process_path: &str) -> bool {
    if target_path.is_empty() || process_path.is_empty() {
        return false;
    }
    let lower_target = normalized_match_path(target_path);
    let lower_writer = normalized_match_path(process_path);

    let snapshot = PARAMS_SNAPSHOT.load();
    let lists: [&Vec<AppSelfTempStagingEntryJSON>; 3] = [
        &snapshot.app_self_temp_staging.macos,
        &snapshot.app_self_temp_staging.linux,
        &snapshot.app_self_temp_staging.windows,
    ];
    lists.iter().any(|list| {
        list.iter().any(|entry| {
            let writer_match = entry
                .writer_path_patterns
                .iter()
                .any(|p| !p.is_empty() && lower_writer.contains(p));
            if !writer_match {
                return false;
            }
            entry
                .target_path_patterns
                .iter()
                .any(|p| !p.is_empty() && lower_target.contains(p))
        })
    })
}

/// Returns true if the leaf basename of `path` starts with one of
/// the platform runtime-probe filename prefixes (e.g. Windows
/// PowerShell's `__PSScriptPolicyTest_*.ps1` execution-policy
/// probe). The probe is recognized, well-documented Microsoft
/// behaviour, NOT user activity.
///
/// Match is case-insensitive against the lowercased filename leaf
/// only; the directory portion is irrelevant. Storing the prefix
/// is sufficient because the random suffix portion has no security
/// relevance.
pub fn is_platform_runtime_probe_filename(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    // Extract leaf (basename) tolerant of both separator styles.
    let leaf = path
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    if leaf.is_empty() {
        return false;
    }
    let snapshot = PARAMS_SNAPSHOT.load();
    let probes = &snapshot.platform_runtime_probe_filename_patterns;
    let lists: [&Vec<String>; 3] = [&probes.macos, &probes.linux, &probes.windows];
    lists.iter().any(|list| {
        list.iter()
            .any(|prefix| !prefix.is_empty() && leaf.starts_with(prefix))
    })
}

/// The runtime-probe filename prefixes (lower case, empty entries dropped,
/// every platform's list, as [`is_platform_runtime_probe_filename`] reads
/// them): the file monitor keeps such a file out of its store when its
/// measured writer is a process this product launched for its own checks
/// (`flodbadd::own_checks`, `FimConfig::own_check_file_prefixes`). The
/// prefix only narrows what such a process may keep out; the writer decides.
pub fn own_check_file_prefixes() -> Vec<String> {
    let snapshot = PARAMS_SNAPSHOT.load();
    let probes = &snapshot.platform_runtime_probe_filename_patterns;
    let mut prefixes: Vec<String> = [&probes.macos, &probes.linux, &probes.windows]
        .into_iter()
        .flatten()
        .map(|prefix| prefix.trim().to_ascii_lowercase())
        .filter(|prefix| !prefix.is_empty())
        .collect();
    prefixes.sort();
    prefixes.dedup();
    prefixes
}

pub fn suspicious_parent_path_patterns() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .suspicious_parent_path_patterns
        .clone()
}

pub fn credential_class_path_patterns() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .credential_class_path_patterns
        .clone()
}

pub fn system_binary_path_roots() -> Vec<String> {
    PARAMS_SNAPSHOT.load().system_binary_path_roots.clone()
}

pub fn system_binary_path_excludes() -> Vec<String> {
    PARAMS_SNAPSHOT.load().system_binary_path_excludes.clone()
}

pub fn public_diagnostic_destination_tokens() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .public_diagnostic_destination_tokens
        .clone()
}

pub fn random_temp_scratch_path_prefixes() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .random_temp_scratch_path_prefixes
        .clone()
}

pub fn temp_installer_shell_names() -> Vec<String> {
    PARAMS_SNAPSHOT.load().temp_installer_shell_names.clone()
}

pub fn packaged_developer_tool_identity_tokens() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .packaged_developer_tool_identity_tokens
        .clone()
}

pub fn fim_hash_size_threshold() -> u64 {
    PARAMS_SNAPSHOT.load().fim_hash_size_threshold
}

/// Whether a FIM writer named `name` with no image path is the kernel
/// writing on another process's behalf (`fim_kernel_pseudo_writer_names`).
pub fn is_fim_kernel_pseudo_writer_name(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    !name.is_empty()
        && PARAMS_SNAPSHOT
            .load()
            .fim_kernel_pseudo_writer_names
            .contains(&name)
}

pub fn fim_temp_executable_patterns() -> Vec<String> {
    PARAMS_SNAPSHOT.load().fim_temp_executable_patterns.clone()
}

/// P3 publisher-attestation master switch (see the field doc on
/// `CveDetectionParamsJSON::publisher_attestation_enabled`). Checked by
/// the core enrichment pipeline before any signature verification runs.
pub fn publisher_attestation_enabled() -> bool {
    PARAMS_SNAPSHOT.load().publisher_attestation_enabled
}

/// DNS/NTP tunnel gate (see the field docs).
pub fn treat_high_volume_dns_ntp_as_non_routine() -> bool {
    PARAMS_SNAPSHOT
        .load()
        .treat_high_volume_dns_ntp_as_non_routine
}

pub fn dns_ntp_non_routine_min_outbound_bytes() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .dns_ntp_non_routine_min_outbound_bytes
}

/// Keepalive-stream bounds (see the field docs): average payload bytes per
/// packet, and outbound payload bytes per minute of the flow's observed
/// life.
pub fn heartbeat_flow_max_average_payload_bytes() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .heartbeat_flow_max_average_payload_bytes
}

pub fn heartbeat_flow_max_outbound_bytes_per_min() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .heartbeat_flow_max_outbound_bytes_per_min
}

/// `name` (a file's basename) is a lock file an application holds inside a
/// profile or store it uses (`ownership_lock_file_names`).
pub fn is_ownership_lock_file_name(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .ownership_lock_file_names
        .iter()
        .any(|lock| *lock == name)
}

/// The owners of the claimed data root `path` lies in, when one claims it
/// (`claimed_app_data_roots`); `None` for an unclaimed path.
pub fn claimed_app_data_root_owners(path: &str) -> Option<Vec<String>> {
    let normalized = format!("{}/", normalized_match_path(path).trim_end_matches('/'));
    PARAMS_SNAPSHOT
        .load()
        .claimed_app_data_roots
        .iter()
        .find(|root| normalized.contains(&root.pattern))
        .map(|root| root.owners.clone())
}

/// The owners of every claimed data root `path` lies in, in list order
/// (`claimed_app_data_roots`); empty for an unclaimed path. A path inside two
/// claimed roots, one nested in the other, belongs to both.
pub fn claimed_app_data_root_owner_lists(path: &str) -> Vec<Vec<String>> {
    let normalized = format!("{}/", normalized_match_path(path).trim_end_matches('/'));
    PARAMS_SNAPSHOT
        .load()
        .claimed_app_data_roots
        .iter()
        .filter(|root| normalized.contains(&root.pattern))
        .map(|root| root.owners.clone())
        .collect()
}

/// The directories a store owned by lock may never be
/// (`ownership_lock_store_bounds`, normalized).
pub fn ownership_lock_store_bounds() -> OwnershipLockStoreBoundsJSON {
    PARAMS_SNAPSHOT.load().ownership_lock_store_bounds.clone()
}

/// The flow's autonomous system serves only its owner's platform (see the
/// field docs).
pub fn is_routine_platform_asn(as_number: u32) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .routine_platform_asns
        .contains(&as_number)
}

/// A flow on a web transport and port (`standard_web_flows`: TCP 80 / 443,
/// UDP 443 for HTTPS over QUIC).
pub fn is_standard_web_flow(protocol: &str, port: u16) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .standard_web_flows
        .iter()
        .any(|(flow_protocol, flow_port)| {
            *flow_port == port && flow_protocol.eq_ignore_ascii_case(protocol.trim())
        })
}

/// Graded EvidenceFloor gate (see the field docs).
pub fn evidence_floor_requires_graded_anomaly() -> bool {
    PARAMS_SNAPSHOT
        .load()
        .evidence_floor_requires_graded_anomaly
}

/// Minimum distance of the session's anomaly score above the abnormal
/// threshold for the anomaly to corroborate a floor or a pin (see the field
/// docs).
pub fn evidence_floor_min_anomaly_margin() -> f32 {
    PARAMS_SNAPSHOT.load().evidence_floor_min_anomaly_margin
}

/// The per-process destination history's parameters (see
/// [`DestinationHistoryJSON`]), normalized.
pub fn destination_history() -> DestinationHistoryJSON {
    PARAMS_SNAPSHOT.load().destination_history.clone()
}

/// What is recorded of the destinations of credential readers, and its mode.
pub fn credential_destinations() -> CredentialDestinationsJSON {
    PARAMS_SNAPSHOT.load().credential_destinations.clone()
}

/// Whether a destination belongs to a public service of `label`'s class of
/// credential: its entry in `credential_service_destinations`, by domain
/// suffix. The entry's private ports are not read: they name no service.
pub fn credential_service_destination_is_public(label: &str, domain: &str) -> bool {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    !domain.is_empty()
        && PARAMS_SNAPSHOT
            .load()
            .credential_service_destinations
            .get(&label.to_ascii_lowercase())
            .is_some_and(|entry| domain_matches_suffix_list(&domain, &entry.domain_suffixes))
}

/// Ambient-baseline switch and tunables (see field docs).
pub fn ambient_baseline_enabled() -> bool {
    PARAMS_SNAPSHOT.load().ambient_baseline_enabled
}

pub fn ambient_baseline_min_recurrent_days() -> u64 {
    PARAMS_SNAPSHOT.load().ambient_baseline_min_recurrent_days
}

pub fn ambient_baseline_ttl_days() -> u64 {
    PARAMS_SNAPSHOT.load().ambient_baseline_ttl_days
}

/// R4 (A4) clamp-flip switch (see the field docs).
/// The CRS band is authoritative for `check` (see `crs_authoritative_checks`).
pub fn crs_authoritative_for_check(check: &str) -> bool {
    let snapshot = PARAMS_SNAPSHOT.load();
    snapshot.crs_authoritative_enabled || {
        let check = check.trim().to_ascii_lowercase();
        snapshot
            .crs_authoritative_checks
            .iter()
            .any(|c| *c == check)
    }
}

pub fn crs_authoritative_enabled() -> bool {
    PARAMS_SNAPSHOT.load().crs_authoritative_enabled
}

/// INC-19 kernel-lineage flip switch (see the field docs).
pub fn kernel_lineage_flip_enabled() -> bool {
    PARAMS_SNAPSHOT.load().kernel_lineage_flip_enabled
}

/// Deterministic divergence lineage floor switch (see the field docs).
pub fn divergence_lineage_floor_enabled() -> bool {
    PARAMS_SNAPSHOT.load().divergence_lineage_floor_enabled
}

/// B4 cross-engine bus injection switch (see the field docs).
pub fn cross_engine_bus_enabled() -> bool {
    PARAMS_SNAPSHOT.load().cross_engine_bus_enabled
}

/// `process_memory_scrape` credential-holder basenames (lowercase).
pub fn process_memory_scrape_sensitive_target_basenames() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .process_memory_scrape_sensitive_target_basenames
        .clone()
}

/// Symmetric-evidence weight table accessor.
///
/// Returns a clone of the current `EvidenceWeightsJSON` snapshot from
/// the CloudModel. Cheap: `EvidenceWeightsJSON` is a flat set of `f32` fields,
/// no heap allocation. Callers should clone-then-reuse for the
/// duration of one detector tick rather than calling this per-finding,
/// even though both shapes are cheap.
pub fn evidence_weights() -> EvidenceWeightsJSON {
    PARAMS_SNAPSHOT.load().evidence_weights.clone()
}

/// The grades the evidence score is worth, by band.
pub fn evidence_score_bands() -> EvidenceScoreBandsJSON {
    PARAMS_SNAPSHOT.load().evidence_score_bands.clone()
}

/// Reads the path shapes in force (`path_shapes`) without copying them.
pub fn with_path_shapes<R>(read: impl FnOnce(&PathShapesJSON) -> R) -> R {
    read(&PARAMS_SNAPSHOT.load().path_shapes)
}

/// Reads the divergence engine's process places in force
/// (`divergence_process_places`) without copying them.
pub fn with_divergence_process_places<R>(
    read: impl FnOnce(&DivergenceProcessPlacesJSON) -> R,
) -> R {
    read(&PARAMS_SNAPSHOT.load().divergence_process_places)
}

pub fn check_severity(check_name: &str, fallback: &str) -> String {
    PARAMS_SNAPSHOT
        .load()
        .check_metadata(check_name)
        .map(|m| m.severity.clone())
        .unwrap_or_else(|| fallback.to_string())
}

pub fn check_description(check_name: &str, fallback: &str) -> String {
    PARAMS_SNAPSHOT
        .load()
        .check_metadata(check_name)
        .map(|m| m.description.clone())
        .unwrap_or_else(|| fallback.to_string())
}

/// Every attack-pattern check's `reference` string from the params snapshot
/// (`checks.<name>.reference`), in check-name order. Read by
/// `agent_framework_tags` to crosswalk the umbrella `vulnerabilities` check.
pub fn all_check_references() -> Vec<String> {
    let snapshot = PARAMS_SNAPSHOT.load();
    let mut names: Vec<&String> = snapshot.checks.keys().collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| snapshot.checks.get(name).map(|m| m.reference.clone()))
        .collect()
}

pub fn check_reference(check_name: &str, fallback: &str) -> String {
    PARAMS_SNAPSHOT
        .load()
        .check_metadata(check_name)
        .map(|m| m.reference.clone())
        .unwrap_or_else(|| fallback.to_string())
}

pub fn credential_harvest_min_labels() -> usize {
    PARAMS_SNAPSHOT.load().credential_harvest_min_labels
}

/// Whether `path` is a credential-class file that carries no secret
/// (`credential_harvest_non_secret_suffixes`): it does not count toward the
/// breadth of a harvest reached through remembered reads.
pub fn is_credential_harvest_non_secret(path: &str) -> bool {
    let normalized = normalized_match_path(path);
    PARAMS_SNAPSHOT
        .load()
        .credential_harvest_non_secret_suffixes
        .iter()
        .any(|suffix| !suffix.is_empty() && normalized.ends_with(suffix.as_str()))
}

pub fn secret_content_scan_max_bytes() -> u64 {
    PARAMS_SNAPSHOT.load().secret_content_scan_max_bytes
}

pub fn secret_content_min_hits() -> usize {
    PARAMS_SNAPSHOT.load().secret_content_min_hits
}

/// How far past a secret marker its qualification and value shape read
/// (`secret_value_shape_window_bytes`).
pub fn secret_value_shape_window_bytes() -> usize {
    PARAMS_SNAPSHOT.load().secret_value_shape_window_bytes
}

/// Lowercased filename suffixes treated as "script-like" by the secret-
/// content scanner. Returned as an owned `Vec<String>` so callers can
/// hold onto the snapshot without keeping the `ArcSwap` guard alive.
pub fn secret_content_script_extensions() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .secret_content_script_extensions
        .clone()
}

/// Lowercased substrings that mark file content as "network-command-like"
/// by the secret-content scanner. Returned as an owned `Vec<String>` for
/// the same reason as `secret_content_script_extensions()`.
pub fn secret_content_network_command_tokens() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .secret_content_network_command_tokens
        .clone()
}

/// Lowercased PowerShell read-only probe verbs. Their presence marks a
/// script body as a system-probe (recon) script for the secret-content
/// scanner. Returned owned because the snapshot is swapped atomically.
pub fn secret_content_powershell_probe_read_verbs() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .secret_content_powershell_probe_read_verbs
        .clone()
}

/// Lowercased PowerShell / shell verbs that disqualify a script from the
/// benign read-only-probe classification (download, exec, registry /
/// firewall mutation, base64 decode, raw netcat, ...).
pub fn secret_content_powershell_dangerous_verbs() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .secret_content_powershell_dangerous_verbs
        .clone()
}

/// Lowercased, slash-normalized path substrings that mark a path as
/// "transient build-artifact, do not content-scan". Patterns live in
/// the CloudModel JSON / embedded snapshot (Win32 build-artifact
/// races, cargo/target trees, etc.); this accessor returns the
/// active snapshot slice.
pub fn secret_content_scan_excluded_path_patterns() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .secret_content_scan_excluded_path_patterns
        .clone()
}

/// Returns true when the path is in a transient build-artifact tree and
/// MUST NOT be content-scanned. This is the canonical filter the
/// vulnerability detector's content-scan candidate collector uses.
///
/// Match semantics: lowercase the path, replace `\` with `/`, then check
/// if any configured pattern is a substring of the result. The patterns
/// themselves are already normalized to lowercase + forward slashes by
/// `CveDetectionParams::new_from_json`.
pub fn is_secret_content_scan_excluded_path(path: &str) -> bool {
    let normalized = normalized_match_path(path);
    let snapshot = PARAMS_SNAPSHOT.load();
    snapshot
        .secret_content_scan_excluded_path_patterns
        .iter()
        .any(|pattern| normalized.contains(pattern.as_str()))
}

/// Lowercased, dot-prefixed file extensions whose content is never
/// worth secret-scanning (binary / media). Values live in the
/// CloudModel JSON / embedded snapshot (avoids TCC re-prompts on
/// `~/Music` / `~/Pictures` / `~/Movies` media assets opened by
/// media/browser processes and enumerated via
/// `flodbadd::open_files`).
pub fn secret_content_scan_skip_extensions() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .secret_content_scan_skip_extensions
        .clone()
}

/// Returns true when the path's extension marks it as binary/media content
/// that MUST NOT be content-scanned. Checked BEFORE any filesystem access
/// so a media candidate is dropped without a `metadata()` / open() probe
/// (which would otherwise trigger a macOS TCC consent prompt for protected
/// media directories).
///
/// Match semantics: lowercase the path, then check whether it ends with
/// any configured extension. The extensions are already normalized to
/// lowercase by `CveDetectionParams::new_from_json`.
pub fn is_secret_content_scan_skipped_extension(path: &str) -> bool {
    let normalized = path.to_ascii_lowercase();
    let snapshot = PARAMS_SNAPSHOT.load();
    snapshot
        .secret_content_scan_skip_extensions
        .iter()
        .any(|ext| normalized.ends_with(ext.as_str()))
}

pub fn recent_sensitive_open_file_ttl_secs() -> u64 {
    PARAMS_SNAPSHOT.load().recent_sensitive_open_file_ttl_secs
}

/// Per-user application data roots, profile-relative (lowercase, `/`).
pub fn per_user_app_data_roots() -> Vec<String> {
    PARAMS_SNAPSHOT.load().per_user_app_data_roots.clone()
}

/// Sandboxed-application container layouts (lowercase, `/`).
pub fn sandbox_container_layouts() -> Vec<SandboxContainerLayoutJSON> {
    PARAMS_SNAPSHOT.load().sandbox_container_layouts.clone()
}

/// Install roots whose next component names the product (lowercase, `/`).
pub fn application_install_roots() -> Vec<String> {
    PARAMS_SNAPSHOT.load().application_install_roots.clone()
}

/// Install roots only an administrator can write to (lowercase, `/`, no
/// drive letter).
pub fn admin_only_install_roots() -> Vec<String> {
    PARAMS_SNAPSHOT.load().admin_only_install_roots.clone()
}

/// Install prefixes whose next component names the product (lowercase, `/`).
pub fn application_install_prefixes() -> Vec<String> {
    PARAMS_SNAPSHOT.load().application_install_prefixes.clone()
}

/// True when a lowercase token names a layout, platform or role rather than
/// a product (`owned_store_generic_tokens`).
pub fn is_owned_store_generic_token(token: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .owned_store_generic_tokens
        .contains(token)
}

/// Shortest owner token that can name a product.
pub fn owned_store_min_token_len() -> usize {
    PARAMS_SNAPSHOT.load().owned_store_min_token_len
}

/// Per-user stores the operating system owns (lowercase, `/`).
pub fn platform_owned_user_store() -> PlatformOwnedUserStoreJSON {
    PARAMS_SNAPSHOT.load().platform_owned_user_store.clone()
}

/// Path prefixes of operating-system service images (lowercase, `/`).
pub fn os_service_image_path_prefixes() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .os_service_image_path_prefixes
        .clone()
}

/// Binary roots on the macOS sealed system volume (lowercase, `/`).
pub fn macos_sealed_system_binary_path_prefixes() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .macos_sealed_system_binary_path_prefixes
        .clone()
}

/// The agent slug whose `agent_process_names` list a lowercase tool name.
pub fn agent_slug_for_process_name(tool_name: &str) -> Option<String> {
    PARAMS_SNAPSHOT
        .load()
        .agent_process_names
        .iter()
        .find(|(_, names)| names.iter().any(|name| name == tool_name))
        .map(|(slug, _)| slug.clone())
}

/// The agent slug one of whose `agent_code_signers` matches a measured
/// signature: team `team_id`, identifier `signing_id`. `None` when either is
/// missing (ad hoc, unsigned, a platform binary without a team) or no agent
/// publishes that signer.
pub fn agent_slug_for_code_signer(
    team_id: Option<&str>,
    signing_id: Option<&str>,
) -> Option<String> {
    let team_id = team_id.map(str::trim).filter(|value| !value.is_empty())?;
    let signing_id = signing_id
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    PARAMS_SNAPSHOT
        .load()
        .agent_code_signers
        .iter()
        .find(|(_, signers)| {
            signers
                .iter()
                .any(|signer| signer.matches(team_id, signing_id))
        })
        .map(|(slug, _)| slug.clone())
}

/// The published code signers of agent `agent_type` (empty when none).
pub fn agent_code_signers(agent_type: &str) -> Vec<CodeSignerJSON> {
    PARAMS_SNAPSHOT
        .load()
        .agent_code_signers
        .get(agent_type.trim())
        .cloned()
        .unwrap_or_default()
}

/// The published runtime switches of agent `agent_type`: the environment
/// variables that make its signed binary run a program it is given (empty
/// when none).
pub fn agent_runtime_switches(agent_type: &str) -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .agent_runtime_switches
        .get(agent_type.trim())
        .cloned()
        .unwrap_or_default()
}

/// Every agent's runtime switches, sorted, each once: the environment
/// variable names the process sensor looks for ([`sync_capture_params`]).
pub fn runtime_switch_names() -> Vec<String> {
    let params = PARAMS_SNAPSHOT.load();
    let mut names: Vec<String> = params
        .agent_runtime_switches
        .values()
        .flatten()
        .cloned()
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The caller check's mode in the params in force: the published value
/// once a refresh succeeded, the snapshot's before. Served as published:
/// the start's hold does not cover it ([`held_view`]).
pub fn caller_check_mode() -> CallerCheckMode {
    PARAMS_SNAPSHOT.load().caller_check_mode
}

/// The caller check's mode as the snapshot built into this binary carries
/// it, whatever was downloaded or kept since.
pub fn embedded_caller_check_mode() -> CallerCheckMode {
    static EMBEDDED: std::sync::OnceLock<CallerCheckMode> = std::sync::OnceLock::new();
    *EMBEDDED.get_or_init(|| build_fallback_params().caller_check_mode)
}

/// Where the params in force come from, as the caller check's start rule
/// reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerCheckModeSource {
    /// The snapshot built into this binary (or data set locally).
    Embedded,
    /// A verified copy kept from an earlier run, not yet confirmed by a
    /// refresh of this run.
    KeptCopy,
    /// A refresh of this run found the published file: it downloaded it,
    /// or found the data in force carrying the published signature.
    PublishedThisRun,
}

/// Where the params in force come from now. Published only once a refresh
/// of this run put the published params in force
/// ([`published_params_in_force`]).
pub fn caller_check_mode_source() -> CallerCheckModeSource {
    if published_params_in_force() {
        CallerCheckModeSource::PublishedThisRun
    } else if CVE_PARAMS.provenance() == ModelProvenance::StoredVerified {
        CallerCheckModeSource::KeptCopy
    } else {
        CallerCheckModeSource::Embedded
    }
}

/// The mode the core's check runs in, by the start rule: until a refresh of
/// this run found the published file, the stricter of the embedded mode and
/// the mode in force (a kept copy can raise the mode, never lower it); once
/// one did, the published mode, so a published `record` corrects a misfire.
/// A managed pin, read by the core, stands above this.
pub fn caller_check_mode_by_start_rule(
    embedded: CallerCheckMode,
    in_force: CallerCheckMode,
    source: CallerCheckModeSource,
) -> CallerCheckMode {
    match source {
        CallerCheckModeSource::PublishedThisRun => in_force,
        CallerCheckModeSource::KeptCopy | CallerCheckModeSource::Embedded => {
            embedded.stricter(in_force)
        }
    }
}

/// The core's caller-check mode now ([`caller_check_mode_by_start_rule`]).
pub fn caller_check_core_mode() -> CallerCheckMode {
    caller_check_mode_by_start_rule(
        embedded_caller_check_mode(),
        caller_check_mode(),
        caller_check_mode_source(),
    )
}

/// The helper's mode for its rule on the peers of its channel: the params
/// in force, a kept copy included (the helper's copies sit where only the
/// privileged account writes).
pub fn caller_check_helper_mode() -> CallerCheckMode {
    PARAMS_SNAPSHOT.load().caller_check_helper_mode
}

/// The oldest application version the helper's rule accepts, as published
/// (`major.minor.patch`; `0.0.0` gates nothing).
pub fn caller_check_helper_minimum_peer_version() -> String {
    PARAMS_SNAPSHOT
        .load()
        .caller_check_helper_minimum_peer_version
        .clone()
}

/// The severity of the finding a refused call of an agent's process raises,
/// for a refused class (`guarded_read`, `degrading`, `host_act`,
/// `human_act`); `None` for any other class.
pub fn caller_check_refusal_severity(class: &str) -> Option<String> {
    let params = PARAMS_SNAPSHOT.load();
    let severities = &params.caller_check_refusal_severity;
    match class.trim() {
        "guarded_read" => Some(severities.guarded_read.clone()),
        "degrading" => Some(severities.degrading.clone()),
        "host_act" => Some(severities.host_act.clone()),
        "human_act" => Some(severities.human_act.clone()),
        _ => None,
    }
}

/// The severity of a call by a caller that could not be identified.
pub fn caller_check_unidentified_severity() -> String {
    PARAMS_SNAPSHOT
        .load()
        .caller_check_unidentified_severity
        .clone()
}

/// The severity of a degrading call that follows an agent's start of a
/// launcher or relay, and the window, in seconds, the two are read together.
pub fn caller_check_relay_correlation() -> (String, u64) {
    let params = PARAMS_SNAPSHOT.load();
    (
        params.caller_check_relay_correlation_severity.clone(),
        params.caller_check_relay_correlation_window_secs,
    )
}

/// The caller check's cooldowns.
pub fn caller_check_cooldowns() -> CallerCheckCooldownsJSON {
    PARAMS_SNAPSHOT.load().caller_check_cooldown_secs
}

/// Whether the image (a path or a name) is one of this platform's
/// published launchers and relays, by its tool name. Never off the desktop.
pub fn is_caller_check_launcher_or_relay(image: &str) -> bool {
    PARAMS_SNAPSHOT.load().is_caller_check_launcher_or_relay(
        crate::agent_visibility_params::DesktopPlatform::current(),
        image,
    )
}

/// Whether a caller's process chain passes through one of this platform's
/// container runtimes ([`CveDetectionParams::chain_passes_through_container_runtime`]).
pub fn caller_chain_passes_through_container_runtime<'a>(
    images: impl IntoIterator<Item = &'a str>,
) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .chain_passes_through_container_runtime(
            crate::agent_visibility_params::DesktopPlatform::current(),
            images,
        )
}

/// The agent whose harness an interpreter runs
/// ([`CveDetectionParams::interpreter_script_agent`]).
pub fn interpreter_script_agent(interpreter_image: &str, script_path: &str) -> Option<String> {
    PARAMS_SNAPSHOT
        .load()
        .interpreter_script_agent(interpreter_image, script_path)
}

/// True for a lowercase directory name that holds versioned releases.
pub fn is_version_layout_directory(name: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .version_layout_directories
        .contains(name)
}

/// True for the lowercase tool name of a desktop-session root role.
pub fn is_desktop_session_root_role(tool_name: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .desktop_session_root_roles
        .contains(tool_name)
}

/// True when `address` is in one of the `access_network_plumbing_ipv4_cidrs`
/// ranges.
pub fn is_access_network_plumbing_ipv4(address: std::net::Ipv4Addr) -> bool {
    let address = u32::from(address);
    PARAMS_SNAPSHOT
        .load()
        .access_network_plumbing_ipv4_ranges
        .iter()
        .any(|(network, mask)| address & mask == *network)
}

/// A lowercase file name without its Windows suffix and without a trailing
/// version: `python3.12`, `perl5.34` and `php8.2.exe` are `python`, `perl`
/// and `php`, and Fedora's `node-22` is `node`. What
/// [`is_script_runtime_basename`] is asked about.
pub fn script_runtime_stem(basename: &str) -> &str {
    let basename = [".exe", ".cmd", ".bat"]
        .iter()
        .find_map(|suffix| basename.strip_suffix(suffix))
        .unwrap_or(basename);
    let stem = basename.trim_end_matches(|ch: char| ch.is_ascii_digit() || ch == '.');
    if stem.len() < basename.len() {
        stem.strip_suffix('-').unwrap_or(stem)
    } else {
        stem
    }
}

/// The runtime a program is when its file name carries the version
/// (`/usr/bin/node-22`, `python3.12`), from a name without `.exe`; `None` for
/// a runtime under its plain name and for any other program.
pub fn versioned_runtime(name: &str) -> Option<&str> {
    let stem = script_runtime_stem(name);
    (stem != name && is_script_runtime_basename(stem)).then_some(stem)
}

/// True for the stem of a script / language runtime (`script_runtime_basenames`).
pub fn is_script_runtime_basename(stem: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .script_runtime_basenames
        .contains(stem)
}

/// Dependency-tree path fragments, in order (lowercase, `/`).
pub fn dependency_tree_markers() -> Vec<String> {
    PARAMS_SNAPSHOT.load().dependency_tree_markers.clone()
}

/// True for the basename of a package-manager runtime
/// (`package_manager_runtimes`).
pub fn is_package_manager_runtime_name(name: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .package_manager_runtimes
        .contains(name)
}

/// True for the basename of a bare language runtime among the
/// package-manager runtimes (`package_bare_runtimes`).
pub fn is_package_bare_runtime_name(name: &str) -> bool {
    PARAMS_SNAPSHOT.load().package_bare_runtimes.contains(name)
}

/// True for a host a package manager downloads from (`package_index_hosts`):
/// the destination name lowercased, a trailing dot removed, compared exactly,
/// so a subdomain (`upload.pypi.org`) is not the index.
pub fn is_package_index_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    !host.is_empty() && PARAMS_SNAPSHOT.load().package_index_hosts.contains(&host)
}

/// True for a git host a package manager's repository may come from: the
/// first host of a `git_source_api_hosts` entry, lowercased, a trailing dot
/// removed, compared exactly.
pub fn is_git_source_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .git_source_api_hosts
        .iter()
        .any(|hosts| hosts.first().is_some_and(|git| *git == host))
}

/// True for a host a package manager asks about a repository of the git host
/// `source` before it fetches it (`git_source_api_hosts`: the entry whose
/// first host is `source` holds `host` after it), both lowercased, a trailing
/// dot removed, compared exactly.
pub fn is_git_source_api_host(source: &str, host: &str) -> bool {
    let normalized = |name: &str| name.trim().trim_end_matches('.').to_ascii_lowercase();
    let (source, host) = (normalized(source), normalized(host));
    PARAMS_SNAPSHOT
        .load()
        .git_source_api_hosts
        .iter()
        .any(|hosts| match hosts.split_first() {
            Some((git, api)) => !host.is_empty() && *git == source && api.contains(&host),
            None => false,
        })
}

/// The family of `host` in `service_host_families`: every registrable domain
/// of the service `host` names, `host` among them. `host` (lowercased, a
/// trailing dot removed) must be exactly a member: a subdomain of one
/// (`upload.pypi.org`) names no family.
pub fn service_host_family(host: &str) -> Option<Vec<String>> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    PARAMS_SNAPSHOT
        .load()
        .service_host_families
        .iter()
        .find(|family| family.contains(&host))
        .cloned()
}

/// True for a sensitive-paths label that names a credential file by its own
/// generic name (`own_store_generic_labels`: `credentials_json`,
/// `credential`), not by the tool whose store it is (`aws`, `claude`,
/// `browser_store`, ...). A process may own a store labelled only this way
/// (FP-WIN-44); a tool's store is that tool's.
pub fn is_own_store_generic_label(label: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .own_store_generic_labels
        .contains(&label.trim().to_ascii_lowercase())
}

/// True when `path` (any separator, any case, doubled separators collapsed)
/// lies in NSS's shared certificate and key database
/// (`browser_appdata_unknown_writer.shared_nss_db_markers`: `~/.pki/nssdb/`,
/// the XDG `pki/nssdb/`), the store Linux Chromium keeps its certificates
/// and keys in (FP-LIN-6).
pub fn is_shared_nss_db_path(path: &str) -> bool {
    let normalized = normalized_match_path(path);
    PARAMS_SNAPSHOT
        .load()
        .browser_appdata_unknown_writer
        .shared_nss_db_markers
        .iter()
        .any(|marker| !marker.is_empty() && normalized.contains(marker.as_str()))
}

/// True for the process name of a browser the params know
/// (`browser_appdata_unknown_writer.chromium_process_names` and
/// `firefox_process_names`), compared lowercase.
pub fn is_browser_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let snapshot = PARAMS_SNAPSHOT.load();
    let config = &snapshot.browser_appdata_unknown_writer;
    config
        .chromium_process_names
        .iter()
        .chain(config.firefox_process_names.iter())
        .any(|known| *known == lower)
}

/// A path shaped for matching against the params' roots and fragments: any
/// separator, any case, one separator between components. A path built by
/// concatenation can carry two in a row: npm's Windows cmd-shim runs
/// `"%dp0%\node_modules\<pkg>\bin\<cli>.js"` with `%dp0%` already ending in
/// `\`, so the Codex CLI's parent script read
/// `C:\npm\prefix\\node_modules\@openai\codex\bin\codex.js` and a
/// `contains("/npm/prefix/node_modules/")` missed it (FP-WIN-42, the CI lab's
/// Windows leg, 2026-11-04). The roots are fragments, not anchored prefixes,
/// so a UNC lead-in collapsing to one `/` changes no verdict. Separator
/// mechanics are not data: they live here, the roots stay in the params.
pub fn normalized_match_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut last_was_separator = false;
    for ch in path.trim().chars() {
        let ch = if ch == '\\' {
            '/'
        } else {
            ch.to_ascii_lowercase()
        };
        if ch == '/' {
            if last_was_separator {
                continue;
            }
            last_was_separator = true;
        } else {
            last_was_separator = false;
        }
        out.push(ch);
    }
    out
}

/// True when `path` (any separator, any case, doubled separators collapsed:
/// [`normalized_match_path`]) sits under a global CLI install root
/// (`global_package_roots`).
pub fn is_under_global_package_root(path: &str) -> bool {
    let normalized = normalized_match_path(path);
    PARAMS_SNAPSHOT
        .load()
        .global_package_roots
        .iter()
        .any(|root| normalized.contains(root.as_str()))
}

/// True for the lowercase basename of a lockfile / manifest an install
/// rewrites (`install_artifact_basenames`).
pub fn is_install_artifact_basename(basename: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .install_artifact_basenames
        .contains(basename)
}

/// Developer toolchain tree markers (names as on disk).
pub fn dev_tree_markers() -> DevTreeMarkersJSON {
    PARAMS_SNAPSHOT.load().dev_tree_markers.clone()
}

/// The name of cargo's build directory inside a target profile
/// (`dev_tree_markers.cargo_build_directory`), without cloning the other
/// markers: read once per path by the memory-scrape census (FP-WIN-23).
pub fn cargo_build_directory() -> String {
    PARAMS_SNAPSHOT
        .load()
        .dev_tree_markers
        .cargo_build_directory
        .clone()
}

/// Code / persistence definition suffixes (lowercase).
pub fn code_module_suffixes() -> Vec<String> {
    PARAMS_SNAPSHOT.load().code_module_suffixes.clone()
}

/// True for a lowercase catalog label that denotes credential material.
pub fn is_sensitive_material_label(label: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .sensitive_material_labels
        .contains(label)
}

/// The credential-material catalog labels, sorted.
pub fn sensitive_material_labels() -> Vec<String> {
    let mut labels: Vec<String> = PARAMS_SNAPSHOT
        .load()
        .sensitive_material_labels
        .iter()
        .cloned()
        .collect();
    labels.sort();
    labels
}

/// True for a lowercase catalog label that names an agent instruction /
/// configuration surface.
pub fn is_agent_instruction_label(label: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .agent_instruction_labels
        .contains(label)
}

/// True for a lowercase sensitive-path label whose CRITICAL write by a
/// non-owner the adjudicator may not demote (`adjudication_pinned_write_labels`).
pub fn is_adjudication_pinned_write_label(label: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .adjudication_pinned_write_labels
        .contains(label)
}

/// Agent slug -> enforcement-configuration path suffixes (lowercase, `/`),
/// in slug order.
pub fn agent_control_config_path_suffixes() -> BTreeMap<String, Vec<String>> {
    PARAMS_SNAPSHOT
        .load()
        .agent_control_config_path_suffixes
        .clone()
}

/// True for a lowercase publisher-name token that names no organization.
pub fn is_publisher_org_stop_token(token: &str) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .publisher_org_stop_tokens
        .contains(token)
}

/// Shortest publisher organization token kept.
pub fn publisher_org_min_token_len() -> usize {
    PARAMS_SNAPSHOT.load().publisher_org_min_token_len
}

/// Read breadth at which process-memory reads are an inventory sweep.
pub fn memory_scrape_inspector_min_attached_targets() -> usize {
    PARAMS_SNAPSHOT
        .load()
        .memory_scrape_inspector_min_attached_targets
}

pub fn forward_proxy_ports() -> Vec<u16> {
    PARAMS_SNAPSHOT.load().forward_proxy_ports.clone()
}

pub fn cli_credential_cache_path_suffixes() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .cli_credential_cache_path_suffixes
        .clone()
}

pub fn divergence_unexplained_ingest_grace_secs() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .divergence_unexplained_ingest_grace_secs
}

/// The nested grading's position as published (see the field docs). The
/// divergence tick reads it once and passes it down.
pub fn divergence_nested_scope_mode() -> NestedScopeMode {
    PARAMS_SNAPSHOT.load().divergence_nested_scope_mode
}

/// Whether the processes recorded per agent transcript file are read on the
/// platform this build runs on: this platform among
/// `transcript_write_trust_platforms`
/// ([`CveDetectionParams::transcript_write_trust_switched_on`]). Every
/// reader decides with this, never with the 2.3.3 boolean
/// `transcript_write_trust_enabled`. Off while the params switches are held
/// at a start, as every reader is served (`switch_hold`).
pub fn transcript_write_trust_enabled() -> bool {
    transcript_write_trust_enabled_on(crate::agent_visibility_params::DesktopPlatform::current())
}

/// [`transcript_write_trust_enabled`] for `platform`.
pub fn transcript_write_trust_enabled_on(
    platform: Option<crate::agent_visibility_params::DesktopPlatform>,
) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .transcript_write_trust_switched_on(platform)
}

/// How long a transcript's record is kept after its last recorded operation,
/// in milliseconds.
pub fn transcript_write_trust_retention_ms() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .transcript_write_trust_retention_days
        .saturating_mul(24 * 60 * 60 * 1000)
}

/// Session binding by tool-call time switch on the platform this build runs
/// on: this platform among `session_binding_tool_call_platforms`
/// ([`CveDetectionParams::session_binding_tool_call_switched_on`]), never the
/// 2.3.3 boolean `session_binding_tool_call_enabled`. Off while the params
/// switches are held at a start, as every reader is served (`switch_hold`).
pub fn session_binding_tool_call_enabled() -> bool {
    session_binding_tool_call_enabled_on(crate::agent_visibility_params::DesktopPlatform::current())
}

/// [`session_binding_tool_call_enabled`] for `platform`.
pub fn session_binding_tool_call_enabled_on(
    platform: Option<crate::agent_visibility_params::DesktopPlatform>,
) -> bool {
    PARAMS_SNAPSHOT
        .load()
        .session_binding_tool_call_switched_on(platform)
}

/// Session binding: slack before a tool call's time, in milliseconds.
pub fn session_binding_clock_slack_ms() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_clock_slack_ms
}

/// Session binding: spawn window after a tool call's time, in milliseconds.
pub fn session_binding_spawn_window_ms() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_spawn_window_ms
}

/// Session binding: the sensor's delivery lag, in milliseconds.
pub fn session_binding_sensor_lag_ms() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_sensor_lag_ms
}

/// Session binding: the longest window of one tool call, in milliseconds.
pub fn session_binding_max_window_ms() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_max_window_ms
}

/// Session binding: shell tool calls kept per transcript.
pub fn session_binding_max_calls_per_transcript() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .session_binding_max_calls_per_transcript
}

/// Session binding: transcripts whose shell tool calls are kept.
pub fn session_binding_max_transcripts() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_max_transcripts
}

/// Session binding: seconds after which a shell tool call is let go.
pub fn session_binding_idle_transcript_secs() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_idle_transcript_secs
}

/// Session binding: the agent types tied to a conversation by tool-call
/// time, lower case (see the field docs).
pub fn session_binding_tool_call_agents() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .session_binding_tool_call_agents
        .clone()
}

/// Session binding: the agent types whose process hosts another agent's
/// harness, lower case (see the field docs).
pub fn session_binding_host_agents() -> Vec<String> {
    PARAMS_SNAPSHOT.load().session_binding_host_agents.clone()
}

/// Session binding: this platform's editors' extension hosts, image names
/// lower case, each with its signer and its editor (see the field docs);
/// empty on a platform without a list.
pub fn session_binding_ide_extension_host_identities() -> Vec<IdeExtensionHostJSON> {
    session_binding_ide_extension_host_identities_on(
        crate::agent_visibility_params::DesktopPlatform::current(),
    )
}

/// [`session_binding_ide_extension_host_identities`] of `platform`; empty
/// off the desktop (`None`).
pub fn session_binding_ide_extension_host_identities_on(
    platform: Option<crate::agent_visibility_params::DesktopPlatform>,
) -> Vec<IdeExtensionHostJSON> {
    use crate::agent_visibility_params::DesktopPlatform;
    let params = PARAMS_SNAPSHOT.load();
    let lists = &params.session_binding_ide_extension_host_identities;
    match platform {
        Some(DesktopPlatform::Macos) => lists.macos.clone(),
        Some(DesktopPlatform::Linux) => lists.linux.clone(),
        Some(DesktopPlatform::Windows) => lists.windows.clone(),
        None => Vec::new(),
    }
}

/// Session binding: process trees that keep the conversation they were tied
/// to.
pub fn session_binding_max_remembered_roots() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_max_remembered_roots
}

/// Session binding: how far apart two readings of one process's start may
/// be.
pub fn session_binding_process_start_tolerance_ms() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .session_binding_process_start_tolerance_ms
}

/// Session binding: the delay after which a first user turn was typed.
pub fn session_binding_typed_prompt_min_delay_ms() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .session_binding_typed_prompt_min_delay_ms
}

/// Session binding: the agent types that record a command once it has run,
/// lower case.
pub fn session_binding_records_after_run_agents() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .session_binding_records_after_run_agents
        .clone()
}

/// Session binding: how long a pending notification waits.
pub fn session_binding_settle_ms() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_settle_ms
}

/// How far a new process's creation time, read after its creation event,
/// may be from the event's own timestamp (see the field docs).
pub fn process_start_event_tolerance_ms() -> u64 {
    PARAMS_SNAPSHOT.load().process_start_event_tolerance_ms
}

/// Session binding: the shells a harness runs a command through, lower
/// case (see the field docs).
pub fn session_binding_shell_programs() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .session_binding_shell_programs
        .clone()
}

/// Session binding: conversations one process tree is tied to at most.
pub fn session_binding_max_conversation_chain() -> u64 {
    PARAMS_SNAPSHOT
        .load()
        .session_binding_max_conversation_chain
}

/// Session binding: lines a shell tool call waits for its result.
pub fn session_binding_result_wait_lines() -> u64 {
    PARAMS_SNAPSHOT.load().session_binding_result_wait_lines
}

pub fn forward_proxy_min_distinct_processes() -> usize {
    PARAMS_SNAPSHOT.load().forward_proxy_min_distinct_processes
}

pub fn memory_scrape_read_enumeration_min_distinct_targets() -> usize {
    PARAMS_SNAPSHOT
        .load()
        .memory_scrape_read_enumeration_min_distinct_targets
}

/// Hex run that marks a per-invocation path segment.
pub fn memory_scrape_per_invocation_min_hex_run() -> usize {
    PARAMS_SNAPSHOT
        .load()
        .memory_scrape_per_invocation_min_hex_run
}

/// Credential classes a process-tree relay sibling must hold.
pub fn relay_min_credential_classes() -> usize {
    PARAMS_SNAPSHOT.load().relay_min_credential_classes
}

/// Local processes that make a blacklisted prefix shared infrastructure.
/// Whether `domain` (lowercase, no port) is, or sits under, a shared-hosting
/// public suffix: returns the suffix it sits at or under, if any.
pub fn shared_hosting_suffix_of(domain: &str) -> Option<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    PARAMS_SNAPSHOT
        .load()
        .shared_hosting_public_suffixes
        .iter()
        .find(|suffix| domain == **suffix || domain.ends_with(&format!(".{suffix}")))
        .cloned()
}

/// The shared-hosting public suffixes (lowercase, no dots at the ends).
pub fn shared_hosting_public_suffixes() -> Vec<String> {
    PARAMS_SNAPSHOT
        .load()
        .shared_hosting_public_suffixes
        .clone()
}

/// What the whitelist learner knows of host ownership, from the params in
/// force: the shared-hosting suffixes (a family below one varies by digits
/// only) and the second-level labels that make a registrable domain three
/// labels long (a family never varies the registrable domain). `None` when
/// either list is empty or holds an entry that is not a lowercase host name
/// or label (`flodbadd::whitelists::HostOwnership::from_lists`): the learner
/// then folds by digits only, never in the last two labels (three under a
/// two-letter top-level label), and drops no family it learned before
/// (`flodbadd::whitelists::Whitelists::fold_host_families`).
///
/// The one builder of the policy: the helper's whitelist orders and the
/// standalone core's learning paths both call it.
pub fn whitelist_host_ownership() -> Option<flodbadd::whitelists::HostOwnership> {
    let params = PARAMS_SNAPSHOT.load();
    flodbadd::whitelists::HostOwnership::from_lists(
        &params.shared_hosting_public_suffixes,
        &params
            .destination_history
            .registrable_domain_second_level_labels,
    )
}

pub fn shared_infrastructure_min_local_processes() -> usize {
    PARAMS_SNAPSHOT
        .load()
        .shared_infrastructure_min_local_processes
}

/// Whether `host` on `port` is infrastructure the divergence correlation
/// plane does not count as unexplained egress (see
/// [`DivergenceInfrastructureEndpointClassJSON`] for the matching). `host` is
/// a DNS name or an address without the port; it is compared lowercase,
/// without a trailing dot.
pub fn is_divergence_infrastructure_endpoint(host: &str, port: u16) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let first_label = host.split('.').next().unwrap_or("");
    PARAMS_SNAPSHOT
        .load()
        .divergence_infrastructure_endpoints
        .iter()
        .any(|class| {
            class.ports.contains(&port)
                && (class.hosts.iter().any(|known| *known == host)
                    || class
                        .suffixes
                        .iter()
                        .any(|suffix| host.ends_with(suffix.as_str()))
                    || class.first_labels.iter().any(|label| label == first_label)
                    || class
                        .numbered_first_labels
                        .iter()
                        .any(|prefix| is_numbered_label(first_label, prefix)))
        })
}

/// Whether a file NAME is an agent harness bookkeeping file
/// ([`AgentHarnessTempFileJSON`]), case-insensitive. Entries with an empty
/// prefix, suffix or alphabet, or no token length, match nothing.
pub fn is_agent_harness_temp_file_name(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    let snapshot = PARAMS_SNAPSHOT.load();
    snapshot.agent_harness_temp_files.iter().any(|entry| {
        if entry.name_prefix.is_empty()
            || entry.name_suffix.is_empty()
            || entry.token_alphabet.is_empty()
            || entry.token_len == 0
        {
            return false;
        }
        name.strip_prefix(entry.name_prefix.as_str())
            .and_then(|rest| rest.strip_suffix(entry.name_suffix.as_str()))
            .is_some_and(|token| {
                token.chars().count() == entry.token_len
                    && token.chars().all(|c| entry.token_alphabet.contains(c))
            })
    })
}

/// Whether an environment variable NAME holds a wallet key or seed
/// ([`WalletKeyEnvNamesJSON`]): an exact name, or a prefix joined to a
/// suffix with `_`. Case-insensitive (Windows environment names are).
pub fn is_wallet_key_env_name(name: &str) -> bool {
    let name = name.trim().to_ascii_uppercase();
    if name.is_empty() {
        return false;
    }
    let snapshot = PARAMS_SNAPSHOT.load();
    let names = &snapshot.wallet_key_env_names;
    if names.exact.iter().any(|exact| *exact == name) {
        return true;
    }
    names.prefixes.iter().any(|prefix| {
        name.strip_prefix(prefix.as_str())
            .and_then(|rest| rest.strip_prefix('_'))
            .is_some_and(|suffix| names.suffixes.iter().any(|s| s == suffix))
    })
}

/// Whether `path` is a file an agent harness captures a command's output
/// into ([`AgentHarnessOutputCaptureJSON`]): the layout, segment for segment,
/// case-insensitive, either separator. The agent's identity (`agent`) is
/// informational: the layout is what is matched.
pub fn is_agent_harness_output_capture(path: &str) -> bool {
    let lowered = path.trim().replace('\\', "/").to_ascii_lowercase();
    let segments: Vec<&str> = lowered.split('/').filter(|s| !s.is_empty()).collect();
    let snapshot = PARAMS_SNAPSHOT.load();
    snapshot.agent_harness_output_capture.iter().any(|entry| {
        if entry.capture_dir.is_empty() || entry.file_suffix.is_empty() {
            return false;
        }
        let depth = entry.levels_below_root + 2;
        if segments.len() < depth + 1 {
            return false;
        }
        let root = segments.len() - 1 - depth;
        let root_segment = segments[root];
        let root_matches = entry.root_names.iter().any(|name| root_segment == name)
            || entry.root_prefixes.iter().any(|prefix| {
                root_segment.len() > prefix.len() && root_segment.starts_with(prefix.as_str())
            });
        let file = segments[segments.len() - 1];
        root_matches
            && segments[segments.len() - 2] == entry.capture_dir
            && file.len() > entry.file_suffix.len()
            && file.ends_with(entry.file_suffix.as_str())
    })
}

/// `path` is a CLI's own SQLite sidecar in its credential cache directory
/// (params `credential_cache_sqlite_sidecars`).
pub fn is_credential_cache_sqlite_sidecar(path: &str) -> bool {
    let normalized = normalized_match_path(path);
    let snapshot = PARAMS_SNAPSHOT.load();
    let sidecars = &snapshot.credential_cache_sqlite_sidecars;
    sidecars
        .dirs
        .iter()
        .any(|dir| normalized.contains(dir.as_str()))
        && sidecars
            .suffixes
            .iter()
            .any(|suffix| normalized.ends_with(suffix.as_str()))
}

/// The agent whose own temp root `segment` names: a directory directly
/// under an OS temp root matching the root names or prefixes of the agent's
/// `agent_harness_output_capture` layout (Claude Code: `claude`,
/// `claude-<uid>`). The caller checks the directory sits under a temp root.
pub fn agent_harness_temp_root_agent(segment: &str) -> Option<String> {
    let segment = segment.trim().to_ascii_lowercase();
    if segment.is_empty() {
        return None;
    }
    let snapshot = PARAMS_SNAPSHOT.load();
    snapshot
        .agent_harness_output_capture
        .iter()
        .find(|entry| {
            entry.root_names.iter().any(|name| segment == *name)
                || entry.root_prefixes.iter().any(|prefix| {
                    segment.len() > prefix.len() && segment.starts_with(prefix.as_str())
                })
        })
        .map(|entry| entry.agent.clone())
}

/// `label` is `prefix` followed only by ASCII digits (none counts).
fn is_numbered_label(label: &str, prefix: &str) -> bool {
    !prefix.is_empty()
        && label
            .strip_prefix(prefix)
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
}

/// OS temp roots by role (lowercase, `/`).
pub fn os_temp_roots() -> OsTempRootsJSON {
    PARAMS_SNAPSHOT.load().os_temp_roots.clone()
}

/// Per-invocation temp scratch directory name shape (lowercase prefix).
pub fn temp_scratch_name() -> TempScratchNameJSON {
    PARAMS_SNAPSHOT.load().temp_scratch_name.clone()
}

/// Python's `tempfile` scratch names (see [`PythonTempfileNameJSON`]).
pub fn python_tempfile_name() -> PythonTempfileNameJSON {
    PARAMS_SNAPSHOT.load().python_tempfile_name.clone()
}

/// Ephemeral PowerShell stub name shape (lowercase).
pub fn windows_temp_powershell_stub() -> WindowsTempPowershellStubJSON {
    PARAMS_SNAPSHOT.load().windows_temp_powershell_stub.clone()
}

/// The WiX Burn bundle layout (see [`WixBurnLayoutJSON`]), normalized.
pub fn wix_burn_layout() -> WixBurnLayoutJSON {
    PARAMS_SNAPSHOT.load().wix_burn_layout.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    /// A params refresh wakes the file monitor's store follower: the switch
    /// the stores depend on may have changed (`switch_hold`). Serial with
    /// every test that changes the store inputs: another change would wake
    /// the receiver too.
    #[tokio::test]
    #[serial_test::serial(store_inputs)]
    async fn a_params_refresh_wakes_the_store_followers() {
        let mut inputs = crate::switch_hold::subscribe_store_inputs();
        inputs.borrow_and_update();
        refresh_params_snapshot().await;
        assert!(inputs.has_changed().unwrap());
    }

    /// Regression guard (helper/app/posture startup): the embedded CVE/FIM
    /// detection-params snapshot MUST decode and parse. If a bad regen of
    /// `cve_detection_params_db.rs` makes it unparseable, the `CVE_PARAMS`
    /// CloudModel `lazy_static` panics on its first deref and the daemon dies at
    /// startup. This catches it in CI instead. See also
    /// whitelists/blacklists/sensitive_paths/threats.
    #[test]
    fn test_embedded_cve_params_snapshot_parses() {
        serde_json::from_str::<CveDetectionParamsJSON>(&CVE_DETECTION_PARAMS_DB)
            .expect("embedded CVE detection params snapshot must parse as CveDetectionParamsJSON");
    }

    /// Missing required CloudModel fields must fail parse
    /// (no silent serde defaults). A published JSON that drops a field
    /// falls back to the embedded snapshot rather than zeros.
    #[test]
    fn test_cve_params_missing_required_field_fails_parse() {
        let mut value: serde_json::Value = serde_json::from_str(&CVE_DETECTION_PARAMS_DB)
            .expect("embedded snapshot is valid JSON");
        let obj = value
            .as_object_mut()
            .expect("embedded snapshot root is an object");
        assert!(
            obj.remove("evidence_weights").is_some(),
            "embedded snapshot must include evidence_weights so the removal is meaningful"
        );
        let err = serde_json::from_value::<CveDetectionParamsJSON>(value)
            .expect_err("missing evidence_weights must fail deserialize");
        let msg = err.to_string();
        assert!(
            msg.contains("evidence_weights") || msg.contains("missing field"),
            "error should name the missing field, got: {msg}"
        );
    }

    /// Every secret-content signature is published with its
    /// value shape and its `requires_any_of`, the params with the read window
    /// (born complete), and every non-empty shape compiles into
    /// the snapshot the scanner reads: a shape dropped at compile time would
    /// leave its markers counting alone, silently.
    #[test]
    fn test_secret_content_value_shapes_are_published_and_compile() {
        // A plain parse reads every list strictly: it refuses a shape that
        // does not compile.
        let json = serde_json::from_str::<CveDetectionParamsJSON>(&CVE_DETECTION_PARAMS_DB)
            .expect("embedded snapshot parses and its value shapes compile");
        let params = CveDetectionParams::new_from_json(&json);
        assert_eq!(
            params.secret_content_signatures.len(),
            json.secret_content_signatures.len()
        );
        for (published, compiled) in json
            .secret_content_signatures
            .iter()
            .zip(&params.secret_content_signatures)
        {
            assert_eq!(
                published.value_shape.is_empty(),
                compiled.value_shape.is_none(),
                "{}",
                published.label
            );
        }

        for field in [
            "value_shape",
            "requires_any_of",
            "key_shape",
            "placeholder_values",
            "shaped_markers",
        ] {
            let mut value: serde_json::Value =
                serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
            value["secret_content_signatures"][0]
                .as_object_mut()
                .expect("signature object")
                .remove(field);
            assert!(
                serde_json::from_value::<CveDetectionParamsJSON>(value).is_err(),
                "{field}"
            );
        }
        let mut value: serde_json::Value =
            serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
        value
            .as_object_mut()
            .expect("params object")
            .remove("secret_value_shape_window_bytes");
        assert!(serde_json::from_value::<CveDetectionParamsJSON>(value).is_err());
        assert!(params.secret_value_shape_window_bytes > 0);
    }

    /// A published signature whose value or key shape this build cannot
    /// compile is skipped: the file is taken, the other signatures apply, and
    /// the skip is recorded as a detection entry lost. A plain parse refuses
    /// it, so the embedded snapshot cannot carry one.
    #[test]
    fn test_a_shape_that_does_not_compile_skips_its_signature() {
        let published =
            params_from_published_json(&CVE_DETECTION_PARAMS_DB).expect("embedded snapshot parses");
        for (index, field, reason) in [
            (1, "value_shape", "value_shape does not compile"),
            (2, "key_shape", "key_shape does not compile"),
        ] {
            let mut value: serde_json::Value =
                serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
            value["secret_content_signatures"][index][field] =
                serde_json::Value::String("(unclosed".to_string());
            assert!(serde_json::from_value::<CveDetectionParamsJSON>(value.clone()).is_err());
            let params = params_from_published_json(&value.to_string()).expect("the file is taken");
            // The parser of the embedded snapshot, every download and a kept
            // copy reads it the same way.
            let kept = parse_params(&value.to_string()).expect("the kept copy is taken");
            assert_eq!(kept.skipped_entries, params.skipped_entries);
            assert_eq!(
                params.secret_content_signatures.len(),
                published.secret_content_signatures.len() - 1
            );
            assert_eq!(
                params.skipped_entries,
                vec![tolerant::SkippedEntry {
                    list: "secret_content_signatures".to_string(),
                    entry: index.to_string(),
                    class: tolerant::ListClass::Detection,
                    reason: reason.to_string(),
                }]
            );
            // The rest of the file applies.
            assert_eq!(params.checks.len(), published.checks.len());
            assert_eq!(
                params.generic_reuse_tokens.len(),
                published.generic_reuse_tokens.len()
            );
            // The scan knows it ran without a signature, by the count as by
            // the recorded path: either alone makes the list incomplete.
            assert_eq!(params.secret_content_signatures_skipped, 1);
            assert!(!params.secret_content_signatures_complete());
            let mut path_lost = params.clone();
            path_lost.skipped_entries.clear();
            assert!(
                !path_lost.secret_content_signatures_complete(),
                "a skip recorded under another path still leaves the list incomplete"
            );
        }
        assert_eq!(published.secret_content_signatures_skipped, 0);
        assert!(published.secret_content_signatures_complete());
    }

    /// The caller check's keys are published complete: the mode at
    /// `record`, the refusal severities alerting, the unidentified and
    /// correlation grades below alertable, the cooldowns, the launchers and
    /// relays of every platform (the container runtimes and the Linux
    /// subsystem among them), and an interpreter entry for every agent the
    /// lineage knows. `record` and `enforce` parse; `off` and any other
    /// spelling do not; a missing key fails the parse (born complete).
    #[test]
    fn test_caller_check_params_are_published_complete() {
        let json = serde_json::from_str::<CveDetectionParamsJSON>(&CVE_DETECTION_PARAMS_DB)
            .expect("embedded snapshot parses");
        assert_eq!(json.caller_check_mode, CallerCheckMode::Record);
        let params = CveDetectionParams::new_from_json(&json);
        assert_eq!(params.caller_check_mode, CallerCheckMode::Record);
        let severities = &params.caller_check_refusal_severity;
        for severity in [
            &severities.guarded_read,
            &severities.degrading,
            &severities.host_act,
            &severities.human_act,
        ] {
            assert!(severity == "HIGH" || severity == "CRITICAL", "{severity}");
        }
        assert_eq!(params.caller_check_unidentified_severity, "LOW");
        assert_eq!(params.caller_check_helper_mode, CallerCheckMode::Record);
        assert_eq!(params.caller_check_helper_minimum_peer_version, "0.0.0");
        assert!(params
            .caller_check_container_runtimes
            .linux
            .contains(&"containerd-shim-runc-v2".to_string()));
        assert_eq!(params.caller_check_relay_correlation_severity, "LOW");
        assert!(params.caller_check_relay_correlation_window_secs > 0);
        let cooldowns = params.caller_check_cooldown_secs;
        assert!(cooldowns.refused_agent_notification > 0);
        assert!(cooldowns.unidentified_notification > 0);
        let relays = &params.caller_check_launchers_and_relays;
        for list in [&relays.macos, &relays.linux, &relays.windows] {
            assert!(list.contains(&"docker".to_string()), "{list:?}");
            assert!(list.contains(&"podman".to_string()), "{list:?}");
            assert!(list.contains(&"ssh".to_string()), "{list:?}");
        }
        assert!(relays.windows.contains(&"wsl".to_string()));
        assert!(relays.windows.contains(&"schtasks".to_string()));
        assert!(relays.linux.contains(&"systemd-run".to_string()));
        assert!(relays.macos.contains(&"launchctl".to_string()));
        assert_eq!(
            params
                .agent_interpreter_script_entries
                .keys()
                .collect::<Vec<_>>(),
            params.agent_process_names.keys().collect::<Vec<_>>()
        );

        let complete: serde_json::Value =
            serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
        for (spelling, mode) in [
            ("record", CallerCheckMode::Record),
            ("enforce", CallerCheckMode::Enforce),
        ] {
            let mut value = complete.clone();
            value["caller_check_mode"] = serde_json::json!(spelling);
            let parsed = serde_json::from_value::<CveDetectionParamsJSON>(value)
                .expect("a published mode parses");
            assert_eq!(parsed.caller_check_mode, mode);
            assert_eq!(mode.as_str(), spelling);
        }
        for bad in [
            serde_json::json!("off"),
            serde_json::json!("Enforce"),
            serde_json::json!(""),
            serde_json::json!(true),
            serde_json::json!(1),
        ] {
            let mut value = complete.clone();
            value["caller_check_mode"] = bad.clone();
            assert!(
                serde_json::from_value::<CveDetectionParamsJSON>(value.clone()).is_err(),
                "{bad} parsed"
            );
            // Refused like any parse error: the params in force stay.
            assert!(parse_params(&value.to_string()).is_err(), "{bad}");
        }
        for key in [
            "caller_check_mode",
            "caller_check_refusal_severity",
            "caller_check_unidentified_severity",
            "caller_check_relay_correlation_severity",
            "caller_check_relay_correlation_window_secs",
            "caller_check_cooldown_secs",
            "caller_check_launchers_and_relays",
            "caller_check_helper_mode",
            "caller_check_helper_minimum_peer_version",
            "caller_check_container_runtimes",
            "agent_interpreter_script_entries",
        ] {
            let mut value = complete.clone();
            assert!(
                value.as_object_mut().unwrap().remove(key).is_some(),
                "{key}"
            );
            assert!(
                serde_json::from_value::<CveDetectionParamsJSON>(value).is_err(),
                "{key} missing parsed"
            );
        }
        let mut value = complete;
        value["caller_check_cooldown_secs"]
            .as_object_mut()
            .unwrap()
            .remove("refusal_finding");
        assert!(serde_json::from_value::<CveDetectionParamsJSON>(value).is_err());
    }

    /// `enforce` is the stricter mode, whichever reading it comes from; the
    /// start's hold does not serve the mode off (it is not a held switch);
    /// the embedded reading is the snapshot's.
    #[test]
    fn test_caller_check_mode_order_and_hold() {
        use CallerCheckMode::{Enforce, Record};
        assert_eq!(Record.stricter(Enforce), Enforce);
        assert_eq!(Enforce.stricter(Record), Enforce);
        assert_eq!(Record.stricter(Record), Record);
        let mut params = build_fallback_params();
        for mode in [Record, Enforce] {
            params.caller_check_mode = mode;
            assert_eq!(held_view(&params).caller_check_mode, mode);
        }
        assert_eq!(embedded_caller_check_mode(), Record);
    }

    /// Neither mode is embedded as `enforce`: a build that embeds it refuses
    /// callers (the core) or peers (the helper) before any published params
    /// arrive, so it needs the evidence of the four-platform false-refusal
    /// run first. A published `enforce` still turns either on without a
    /// release.
    #[test]
    fn test_no_caller_check_mode_is_embedded_as_enforce() {
        let embedded = build_fallback_params();
        for (key, mode) in [
            ("caller_check_mode", embedded.caller_check_mode),
            (
                "caller_check_helper_mode",
                embedded.caller_check_helper_mode,
            ),
        ] {
            assert_ne!(
                mode,
                CallerCheckMode::Enforce,
                "{key} is embedded as `enforce`: embedding `enforce` needs a full period in \
                 `record` with no would-refuse, and the release checklist line"
            );
        }
    }

    /// The start rule: before a refresh of this run found the published
    /// file, a kept copy raises the embedded mode and never lowers it; once
    /// one did, the published mode stands, `record` included.
    #[test]
    fn test_caller_check_mode_start_rule() {
        use CallerCheckMode::{Enforce, Record};
        use CallerCheckModeSource::{Embedded, KeptCopy, PublishedThisRun};
        // No kept copy: the embedded mode.
        assert_eq!(
            caller_check_mode_by_start_rule(Enforce, Enforce, Embedded),
            Enforce
        );
        assert_eq!(
            caller_check_mode_by_start_rule(Record, Record, Embedded),
            Record
        );
        // A kept `record` with `enforce` embedded: `enforce`.
        assert_eq!(
            caller_check_mode_by_start_rule(Enforce, Record, KeptCopy),
            Enforce
        );
        // A refreshed `record` with `enforce` embedded: `record`.
        assert_eq!(
            caller_check_mode_by_start_rule(Enforce, Record, PublishedThisRun),
            Record
        );
        // A kept `enforce` with `record` embedded: `enforce`.
        assert_eq!(
            caller_check_mode_by_start_rule(Record, Enforce, KeptCopy),
            Enforce
        );
        assert_eq!(
            caller_check_mode_by_start_rule(Record, Enforce, PublishedThisRun),
            Enforce
        );
        // No refresh ran in this test process: nothing is confirmed.
        assert_ne!(caller_check_mode_source(), PublishedThisRun);
        assert_eq!(caller_check_core_mode(), Record);
        assert_eq!(caller_check_helper_mode(), Record);
    }

    /// An interpreter running an agent's harness script is read as that
    /// agent, on either separator and at a path component's start only; a
    /// launcher or relay is matched by its tool name on its own platform.
    #[test]
    fn test_caller_check_interpreter_entries_and_relays() {
        use crate::agent_visibility_params::DesktopPlatform;
        let params = build_fallback_params();
        assert_eq!(
            params
                .interpreter_script_agent(
                    "/opt/homebrew/bin/node",
                    "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                )
                .as_deref(),
            Some("claude_code")
        );
        assert_eq!(
            params
                .interpreter_script_agent(
                    r"C:\Program Files\nodejs\node.exe",
                    r"C:\Users\u\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js",
                )
                .as_deref(),
            Some("codex")
        );
        for versioned in ["/usr/bin/node-22", "/usr/bin/node22"] {
            assert_eq!(
                params
                    .interpreter_script_agent(
                        versioned,
                        "/usr/local/lib/node_modules/@openai/codex/bin/codex.js",
                    )
                    .as_deref(),
                Some("codex"),
                "{versioned}"
            );
        }
        // Another interpreter, another script, a fragment inside a longer
        // component, an empty script: no agent.
        assert!(params
            .interpreter_script_agent(
                "/usr/bin/python3",
                "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"
            )
            .is_none());
        assert!(params
            .interpreter_script_agent("/usr/bin/node", "/home/u/app/server.js")
            .is_none());
        assert!(params
            .interpreter_script_agent("/usr/bin/node", "/home/u/mynode_modules/openclaw/x.mjs")
            .is_none());
        assert!(params
            .interpreter_script_agent("/usr/bin/node", "")
            .is_none());

        let linux = Some(DesktopPlatform::Linux);
        let windows = Some(DesktopPlatform::Windows);
        assert!(params.is_caller_check_launcher_or_relay(linux, "/usr/bin/systemd-run"));
        assert!(params.is_caller_check_launcher_or_relay(windows, r"C:\Windows\System32\wsl.exe"));
        assert!(params.is_caller_check_launcher_or_relay(windows, "SCHTASKS.EXE"));
        assert!(!params.is_caller_check_launcher_or_relay(windows, "/usr/bin/systemd-run"));
        assert!(!params.is_caller_check_launcher_or_relay(linux, "/bin/bash"));
        assert!(!params.is_caller_check_launcher_or_relay(None, "ssh"));
        assert!(!params.is_caller_check_launcher_or_relay(linux, ""));
        assert_eq!(image_tool_name(r"C:\Tools\Docker.EXE"), "docker");
        assert_eq!(image_tool_name(r"C:\Tools\Docker.exe.old"), "docker");
        // A chain through a container runtime, by tool name, on its own
        // platform only.
        let container_chain = [
            "/bin/busybox",
            "/usr/bin/containerd-shim-runc-v2",
            "/usr/lib/systemd/systemd",
        ];
        assert!(params.chain_passes_through_container_runtime(linux, container_chain));
        assert!(!params.chain_passes_through_container_runtime(
            linux,
            [
                "/usr/bin/bash",
                "/usr/sbin/sshd",
                "/usr/lib/systemd/systemd"
            ]
        ));
        assert!(!params.chain_passes_through_container_runtime(windows, container_chain));
        assert!(!params.chain_passes_through_container_runtime(None, container_chain));
        assert_eq!(image_tool_name("/usr/bin/ssh"), "ssh");
    }

    /// The nested grading is published at `count` (measured, not
    /// reported); each of the three positions parses, any other value or a
    /// missing key fails the parse (born complete), and the accessor serves
    /// the snapshot's value.
    #[test]
    fn test_divergence_nested_scope_mode_is_published_count() {
        let json = serde_json::from_str::<CveDetectionParamsJSON>(&CVE_DETECTION_PARAMS_DB)
            .expect("embedded snapshot parses");
        assert_eq!(json.divergence_nested_scope_mode, NestedScopeMode::Count);
        assert_eq!(
            CveDetectionParams::new_from_json(&json).divergence_nested_scope_mode,
            NestedScopeMode::Count
        );
        let complete: serde_json::Value =
            serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
        for (spelling, mode) in [
            ("off", NestedScopeMode::Off),
            ("count", NestedScopeMode::Count),
            ("apply", NestedScopeMode::Apply),
        ] {
            let mut value = complete.clone();
            value["divergence_nested_scope_mode"] = serde_json::json!(spelling);
            let parsed = serde_json::from_value::<CveDetectionParamsJSON>(value)
                .expect("a published position parses");
            assert_eq!(parsed.divergence_nested_scope_mode, mode);
            assert_eq!(mode.as_str(), spelling);
        }
        for bad in [
            serde_json::json!("Count"),
            serde_json::json!("shadow"),
            serde_json::json!(""),
            serde_json::json!(true),
            serde_json::json!(1),
        ] {
            let mut value = complete.clone();
            value["divergence_nested_scope_mode"] = bad.clone();
            assert!(
                serde_json::from_value::<CveDetectionParamsJSON>(value).is_err(),
                "{bad} parsed"
            );
        }
        let mut value = complete;
        value
            .as_object_mut()
            .unwrap()
            .remove("divergence_nested_scope_mode");
        assert!(serde_json::from_value::<CveDetectionParamsJSON>(value).is_err());
    }

    /// The session binding by tool-call time is published switched off (no
    /// platform listed, and the 2.3.3 boolean false), no agent type listed,
    /// its windows and its limits; a published file without one of the keys
    /// this client reads does not parse (born complete).
    #[test]
    fn test_session_binding_params_are_published_complete() {
        let json = serde_json::from_str::<CveDetectionParamsJSON>(&CVE_DETECTION_PARAMS_DB)
            .expect("embedded snapshot parses");
        assert!(!json.session_binding_tool_call_enabled);
        assert!(json.session_binding_tool_call_agents.is_empty());
        assert_eq!(json.session_binding_host_agents, vec!["cursor".to_string()]);
        // The editors' extension hosts seen starting Claude Code on macOS,
        // each the child of its editor's main process; none verified yet on
        // Linux and Windows.
        assert_eq!(
            json.session_binding_ide_extension_host_identities.macos,
            vec![IdeExtensionHostJSON {
                image: "Cursor Helper (Plugin)".to_string(),
                team_id: "VDXQ22DGB9".to_string(),
                signing_id: "com.github.Electron.helper".to_string(),
                editor: IdeEditorJSON {
                    image: "Cursor".to_string(),
                    team_id: "VDXQ22DGB9".to_string(),
                    signing_id: "com.todesktop.230313mzl4w4u92".to_string(),
                },
            }]
        );
        assert!(json
            .session_binding_ide_extension_host_identities
            .linux
            .is_empty());
        assert!(json
            .session_binding_ide_extension_host_identities
            .windows
            .is_empty());
        assert_eq!(json.session_binding_max_remembered_roots, 4_096);
        assert_eq!(json.session_binding_process_start_tolerance_ms, 2_000);
        assert_eq!(json.session_binding_typed_prompt_min_delay_ms, 5_000);
        assert_eq!(
            json.session_binding_records_after_run_agents,
            vec!["codex".to_string()]
        );
        assert_eq!(json.session_binding_settle_ms, 15_000);
        assert_eq!(json.process_start_event_tolerance_ms, 1_000);
        // The shells of the three desktop platforms.
        for shell in ["sh", "bash", "zsh", "cmd", "powershell", "pwsh"] {
            assert!(
                json.session_binding_shell_programs
                    .iter()
                    .any(|listed| listed == shell),
                "{shell}"
            );
        }
        assert_eq!(json.session_binding_clock_slack_ms, 1_000);
        assert_eq!(json.session_binding_spawn_window_ms, 5_000);
        assert_eq!(json.session_binding_sensor_lag_ms, 2_000);
        assert_eq!(json.session_binding_max_window_ms, 600_000);
        assert_eq!(json.session_binding_max_calls_per_transcript, 64);
        assert_eq!(json.session_binding_max_transcripts, 1_024);
        assert_eq!(json.session_binding_idle_transcript_secs, 7_200);
        assert_eq!(json.session_binding_max_conversation_chain, 4);
        assert_eq!(json.session_binding_result_wait_lines, 2_048);
        assert!(json.session_binding_tool_call_platforms.is_empty());
        for key in [
            "session_binding_tool_call_enabled",
            "session_binding_tool_call_agents",
            "session_binding_tool_call_platforms",
            "session_binding_host_agents",
            "session_binding_ide_extension_host_identities",
            "session_binding_shell_programs",
            "session_binding_clock_slack_ms",
            "session_binding_spawn_window_ms",
            "session_binding_sensor_lag_ms",
            "session_binding_max_window_ms",
            "session_binding_max_calls_per_transcript",
            "session_binding_max_transcripts",
            "session_binding_idle_transcript_secs",
            "session_binding_max_conversation_chain",
            "session_binding_result_wait_lines",
            "session_binding_max_remembered_roots",
            "session_binding_process_start_tolerance_ms",
            "session_binding_typed_prompt_min_delay_ms",
            "session_binding_records_after_run_agents",
            "session_binding_settle_ms",
            "process_start_event_tolerance_ms",
        ] {
            let mut value: serde_json::Value =
                serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
            assert!(
                value.as_object_mut().unwrap().remove(key).is_some(),
                "{key}"
            );
            assert!(
                serde_json::from_value::<CveDetectionParamsJSON>(value).is_err(),
                "a snapshot without {key} must not parse"
            );
        }
    }

    /// 2.3.3 clients parse `session_binding_ide_extension_hosts` as image
    /// names per platform and read `session_binding_tool_call_enabled` and
    /// `transcript_write_trust_enabled` as switches for every platform: the
    /// file keeps those keys in that shape, at their published values (a
    /// reshaped key leaves every 2.3.3 client on its embedded snapshot, a
    /// `true` switches it on everywhere). This client reads none of them:
    /// the extension hosts read the same without the legacy list, and the
    /// 2.3.3 booleans switch nothing on.
    #[test]
    fn test_the_released_shape_stays_published_and_unread() {
        let value: serde_json::Value =
            serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
        assert_eq!(
            value["session_binding_ide_extension_hosts"],
            serde_json::json!({"linux": [], "macos": ["Cursor Helper (Plugin)"], "windows": []})
        );
        assert_eq!(
            value["session_binding_tool_call_enabled"],
            serde_json::json!(false)
        );
        assert_eq!(
            value["transcript_write_trust_enabled"],
            serde_json::json!(false)
        );
        let as_published = CveDetectionParams::new_from_json(
            &serde_json::from_value::<CveDetectionParamsJSON>(value.clone()).expect("parses"),
        );
        let mut without_legacy = value;
        without_legacy
            .as_object_mut()
            .expect("an object")
            .remove("session_binding_ide_extension_hosts");
        without_legacy["session_binding_tool_call_enabled"] = serde_json::json!(true);
        without_legacy["transcript_write_trust_enabled"] = serde_json::json!(true);
        let read = CveDetectionParams::new_from_json(
            &serde_json::from_value::<CveDetectionParamsJSON>(without_legacy)
                .expect("parses without the legacy hosts"),
        );
        assert_eq!(
            read.session_binding_ide_extension_host_identities.macos,
            as_published
                .session_binding_ide_extension_host_identities
                .macos
        );
        for platform in crate::agent_visibility_params::DesktopPlatform::ALL {
            assert!(!read.session_binding_tool_call_switched_on(Some(platform)));
            assert!(!read.transcript_write_trust_switched_on(Some(platform)));
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_params_loaded() {
        let p = params();
        assert!(!p.checks.is_empty());
        assert!(!p.generic_reuse_tokens.is_empty());
        assert!(!p.generic_application_tokens.is_empty());
    }

    #[test]
    fn test_generic_reuse_token_lookup() {
        assert!(is_generic_reuse_token("app"));
        assert!(is_generic_reuse_token("cache"));
        assert!(!is_generic_reuse_token("python3"));
    }

    #[test]
    fn test_generic_application_token_lookup() {
        assert!(is_generic_application_token("helper"));
        assert!(is_generic_application_token("resources"));
        assert!(!is_generic_application_token("chrome"));
    }

    #[test]
    fn test_init_process_lookup() {
        assert!(is_init_process("launchd"));
        assert!(is_init_process("systemd"));
        assert!(!is_init_process("python3"));
    }

    // FP-WS-1: cloud-provider SDK destination accessors backing the
    // `cloud_provider_sdk_self_auth` demotion (Claude Code on Bedrock /
    // Vertex / Azure-OpenAI reading ~/.aws|~/.config/gcloud|az creds).
    #[test]
    fn test_is_known_cloud_provider_sdk_label() {
        // The embedded snapshot ships non-empty aws/azure/gcp lists, so
        // each provider label is "known" (case-insensitive).
        assert!(is_known_cloud_provider_sdk_label("aws"));
        assert!(is_known_cloud_provider_sdk_label("AWS"));
        assert!(is_known_cloud_provider_sdk_label("azure"));
        assert!(is_known_cloud_provider_sdk_label("gcp"));
        // Anything that is not a configured provider key is not "known",
        // so the demotion never fires for it.
        assert!(!is_known_cloud_provider_sdk_label("ssh"));
        assert!(!is_known_cloud_provider_sdk_label("generic_credential"));
        assert!(!is_known_cloud_provider_sdk_label(""));
    }

    /// A destination whose session names its network and not the number.
    fn listed_as(owner: &str) -> DestinationNetwork<'_> {
        DestinationNetwork {
            number: None,
            owner: Some(owner),
        }
    }

    fn network<'a>(number: u32, owner: &'a str) -> DestinationNetwork<'a> {
        DestinationNetwork {
            number: Some(number),
            owner: Some(owner),
        }
    }

    /// An owner is told by the number of the network, whatever the table calls
    /// it. Without a number, the name of the network decides, not the text of
    /// the organization behind it.
    #[test]
    fn network_owners_are_matched_by_number() {
        for (name, number, owner) in [
            ("amazon", 16509, "AMAZON-02 - Amazon.com, Inc."),
            ("amazon", 16509, "a later wording"),
            ("AWS", 8987, "AWS-EXPANSION"),
            ("fastly", 54113, "FASTLY"),
            ("github", 36459, "GITHUB - GitHub, Inc."),
            ("apple", 714, "APPLE-ENGINEERING"),
            ("cloudflarenet", 13335, "CLOUDFLARENET - Cloudflare, Inc."),
            ("anthropic", 399358, "ANTHROPIC - Anthropic, PBC"),
        ] {
            assert!(network(number, owner).is_owned_by(name), "{name} {number}");
        }
        for (name, number, owner) in [
            ("aws", 64500, "AWS"),
            ("amazon", 64500, "AMAZON-02 - Amazon.com, Inc."),
            ("google", 16591, "GOOGLE-FIBER - Google Fiber Inc."),
            ("", 16509, "AMAZON-02 - Amazon.com, Inc."),
        ] {
            assert!(!network(number, owner).is_owned_by(name), "{name} {number}");
        }
        // Without the number: the network's name, or the whole text.
        assert!(listed_as("AMAZON-02 - Amazon.com, Inc.").is_owned_by("amazon"));
        assert!(listed_as("Anthropic, PBC").is_owned_by("anthropic, pbc"));
        assert!(listed_as("AS64500 - Example Cloud").is_owned_by("example cloud"));
        assert!(!listed_as("OTHER-NET - Example Cloud").is_owned_by("example cloud"));
        // A name the data does not number is compared as text.
        assert!(network(64500, "EXAMPLE-NET - Example").is_owned_by("example-net"));
        assert!(DestinationNetwork::default().is_unknown());
        assert!(!DestinationNetwork::default().is_owned_by("amazon"));
    }

    /// Every owner name a published list matches networks by has its numbers.
    #[test]
    fn every_published_owner_name_has_numbers() {
        let params = CveDetectionParams::new_from_json(
            &serde_json::from_str(CVE_DETECTION_PARAMS_DB.as_str()).expect("embedded params"),
        );
        let destinations = &params.cloud_provider_sdk_destinations;
        let mut names: Vec<&String> = Vec::new();
        for list in [&destinations.aws, &destinations.azure, &destinations.gcp] {
            names.extend(&list.asn_owners);
        }
        names.extend(&params.software_distribution_backends.asn_owners);
        let routine = &params.platform_credential_helper_routine_destinations;
        for list in [&routine.macos, &routine.linux, &routine.windows] {
            names.extend(&list.asn_owners);
        }
        for entry in params.credential_native_services.values() {
            names.extend(&entry.asn_owners);
        }
        assert!(names.len() > 10, "the lists were read: {}", names.len());
        for name in names {
            assert!(
                params.network_owner_numbers.contains_key(name.as_str()),
                "{name}"
            );
        }
    }

    #[test]
    fn test_cloud_provider_sdk_destination_matches_domain_suffix() {
        // Bedrock control-plane domain ends with .amazonaws.com.
        assert!(cloud_provider_sdk_destination_matches(
            "aws",
            Some("bedrock-runtime.us-east-1.amazonaws.com"),
            None,
            DestinationNetwork::default(),
        ));
        // Leading-dot anti-bypass: evil-amazonaws.com does NOT end with
        // ".amazonaws.com" so it must NOT match.
        assert!(!cloud_provider_sdk_destination_matches(
            "aws",
            Some("evil-amazonaws.com"),
            None,
            DestinationNetwork::default(),
        ));
        // Cross-provider: an AWS domain must not match the gcp list.
        assert!(!cloud_provider_sdk_destination_matches(
            "gcp",
            Some("bedrock-runtime.us-east-1.amazonaws.com"),
            None,
            DestinationNetwork::default(),
        ));
        // Vertex / Azure-OpenAI control-plane suffixes.
        assert!(cloud_provider_sdk_destination_matches(
            "gcp",
            Some("us-central1-aiplatform.googleapis.com"),
            None,
            DestinationNetwork::default(),
        ));
        assert!(cloud_provider_sdk_destination_matches(
            "azure",
            Some("my-resource.openai.azure.com"),
            None,
            DestinationNetwork::default(),
        ));
    }

    #[test]
    fn test_cloud_provider_sdk_destination_matches_asn_owner_substring() {
        // Bare-IP Bedrock session whose only enrichment is the ASN owner
        // string -- case-insensitive substring against "amazon".
        assert!(cloud_provider_sdk_destination_matches(
            "aws",
            None,
            Some("16.182.40.10"),
            listed_as("AMAZON-02 Amazon Data Services"),
        ));
        // A non-Amazon ASN owner must not match the aws list.
        assert!(!cloud_provider_sdk_destination_matches(
            "aws",
            None,
            Some("203.0.113.10"),
            listed_as("DigitalOcean, LLC"),
        ));
    }

    #[test]
    fn test_cloud_provider_sdk_destination_matches_empty_and_unknown() {
        // No egress fields at all -> no match (cannot affirm provider).
        assert!(!cloud_provider_sdk_destination_matches(
            "aws",
            None,
            None,
            DestinationNetwork::default()
        ));
        // Unknown provider label -> no match regardless of destination.
        assert!(!cloud_provider_sdk_destination_matches(
            "ssh",
            Some("bedrock-runtime.us-east-1.amazonaws.com"),
            None,
            DestinationNetwork::default(),
        ));
    }

    /// FP-MAC-6 regression guard at the params level: the network-command
    /// token list MUST NOT contain the bare `http://` / `https://`
    /// substrings -- those caused HIGH false positives on benign log/text
    /// content carrying a single URL (git error, OpenSSH warning, CI step
    /// summary). The list MUST still contain the explicit verb tokens that
    /// every CVE trigger payload uses.
    #[test]
    fn test_secret_content_network_command_tokens_excludes_bare_urls() {
        let tokens = secret_content_network_command_tokens();
        assert!(
            !tokens.iter().any(|t| t == "http://" || t == "https://"),
            "bare http(s):// substrings must NOT be in the token list (got: {tokens:?})"
        );
        for required in [
            "curl ",
            "wget ",
            " nc ",
            "netcat",
            "invoke-webrequest",
            "invoke-restmethod",
            "socket.create_connection",
        ] {
            assert!(
                tokens.iter().any(|t| t == required),
                "required verb token {required:?} missing from {tokens:?}"
            );
        }
    }

    /// FP-CI-1 regression guard at the params level: the build-artifact
    /// excluded-path list MUST cover canonical cargo dep-info / rmeta paths
    /// (both POSIX and Windows separators) so the vulnerability detector's
    /// content-scan candidate collector skips them. These are the paths
    /// that triggered the Win32 atomic-rename race against rustc and broke
    /// `test_windows.yml` from 2026-05-01 onward.
    #[test]
    fn test_is_secret_content_scan_excluded_path_covers_cargo_artifacts() {
        // Canonical path that broke test_windows.yml run 25513313561.
        assert!(is_secret_content_scan_excluded_path(
            "C:\\Users\\edamame\\actions-runner\\_work\\edamame_app\\edamame_app\\edamame_core\\target\\release\\deps\\quick_error-9b6e3a7c2d4f1a08.d"
        ));
        // POSIX form on macOS / Linux runners.
        assert!(is_secret_content_scan_excluded_path(
            "/home/runner/work/edamame_app/edamame_app/edamame_core/target/debug/deps/serde-12345.rmeta"
        ));
        // Cross-compile target triple (iOS sim).
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/proj/target/aarch64-apple-ios-sim/debug/deps/foo-abc.rlib"
        ));
        // Cargo registry source dir.
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/.cargo/registry/src/index.crates.io-XXXX/quick-error-2.0.1/src/lib.rs"
        ));
        // Generic node_modules.
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/proj/node_modules/some-pkg/dist/index.js"
        ));
        // Flutter desktop / mobile per-platform build outputs: these are
        // the paths that hold MSVC PDBs, CMake project caches, Xcode
        // intermediates, etc. Keep them out of the content-scan candidate
        // set as hardening, without treating the observed C1090 family as a
        // demonstrated detector side effect.
        assert!(is_secret_content_scan_excluded_path(
            "C:\\Users\\edamame\\actions-runner\\_work\\edamame_app\\edamame_app\\build\\windows\\x64\\plugins\\system_tray\\system_tray_plugin.dir\\Debug\\vc143.pdb"
        ));
        // MSBuild per-project dep-info / tlog under the same tree.
        assert!(is_secret_content_scan_excluded_path(
            "C:\\Users\\edamame\\actions-runner\\_work\\edamame_app\\edamame_app\\build\\windows\\x64\\plugins\\tray_manager\\tray_manager_plugin.dir\\Debug\\unsuccessfulbuild.tlog"
        ));
        // Flutter macOS Xcode intermediates / products.
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/proj/build/macos/Build/Intermediates.noindex/Pods.build/Debug/Pods-Runner.build/Objects-normal/x86_64/Pods_Runner.o"
        ));
        // Flutter iOS Xcode build output.
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/proj/build/ios/Build/Products/Debug-iphonesimulator/Runner.app/Runner"
        ));
        // Flutter Linux desktop build output.
        assert!(is_secret_content_scan_excluded_path(
            "/home/runner/work/edamame_app/edamame_app/build/linux/x64/debug/bundle/edamame"
        ));
        // Flutter Web build output.
        assert!(is_secret_content_scan_excluded_path(
            "/home/runner/work/edamame_app/edamame_app/build/web/main.dart.js"
        ));
        // prost-build descriptor temp dir on Windows -- the canonical path
        // that broke edamame_helper/test_windows.yml run 25774821450 with
        // `os error 32` on prost-descriptor-set. tonic-build runs
        // prost-build during the edamame_foundation build script and the
        // runner-installed posture daemon's open-files enumeration was
        // racing build.rs's atomic descriptor rewrite.
        assert!(is_secret_content_scan_excluded_path(
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\prost-buildGWIvnp\\prost-descriptor-set"
        ));
        // prost-build descriptor temp dir on Linux.
        assert!(is_secret_content_scan_excluded_path(
            "/tmp/prost-buildAbc123/prost-descriptor-set"
        ));
        // prost-build descriptor temp dir on macOS (under /var/folders/).
        assert!(is_secret_content_scan_excluded_path(
            "/var/folders/zz/abc/T/prost-buildXyz/prost-descriptor-set"
        ));
        // `cargo install --target-dir` bootstrap path.
        assert!(is_secret_content_scan_excluded_path(
            "/tmp/cargo-install_xyz/release/deps/foo-bar.d"
        ));
    }

    /// TCC regression guard: files INSIDE a macOS media-app library bundle
    /// MUST be excluded from content scanning, including the non-media
    /// catalog files (`.plist`, `.db`, `.sqlite`) that pass the extension
    /// gate. Probing a file inside `Photos Library.photoslibrary` triggers
    /// the macOS Photos TCC consent prompt (`kTCCServicePhotos`); the WHERE
    /// path filter must drop the whole bundle up front.
    #[test]
    fn test_is_secret_content_scan_excluded_path_covers_media_libraries() {
        // The exact case that triggered the edamame_helper Photos TCC prompt:
        // a non-media catalog file inside the Photos library bundle.
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/Pictures/Photos Library.photoslibrary/database/Photos.sqlite"
        ));
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/Pictures/Photos Library.photoslibrary/resources/renders/somefile.plist"
        ));
        // Media assets inside the bundle are covered too (belt and braces
        // with the extension gate).
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/Pictures/Photos Library.photoslibrary/originals/0/IMG_0001.jpg"
        ));
        // Legacy iPhoto / Aperture library bundles.
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/Pictures/iPhoto Library.photolibrary/AlbumData.xml"
        ));
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/Pictures/Aperture Library.migratedphotolibrary/Database/apdb/Library.apdb"
        ));
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/Pictures/Old.aplibrary/Database/Library.apdb"
        ));
        // Music / TV app library bundles under ~/Music.
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/Music/Music/Music Library.musiclibrary/Library.musicdb"
        ));
        assert!(is_secret_content_scan_excluded_path(
            "/Users/me/Movies/TV/Media.tvlibrary/Library.tvdb"
        ));
        // A credential file living in a normal ~/Pictures subfolder (NOT a
        // library bundle) must still be scanned.
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/Pictures/backup/.aws/credentials"
        ));
    }

    /// Negative-control companion: paths that legitimately need
    /// content-scanning MUST NOT be excluded by the build-artifact filter.
    /// In particular the credential / secret paths that the detector exists
    /// to catch (`~/.aws/credentials`, `~/.ssh/id_rsa`, `~/.kube/config`,
    /// etc.) MUST pass through.
    #[test]
    fn test_is_secret_content_scan_excluded_path_does_not_skip_credentials() {
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/.aws/credentials"
        ));
        assert!(!is_secret_content_scan_excluded_path(
            "C:\\Users\\me\\.aws\\credentials"
        ));
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/.ssh/id_rsa"
        ));
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/.kube/config"
        ));
        // /private/tmp/sifu-autopull.log was the FP-MAC-6 reproducer --
        // it lives in /tmp/, not in a build-artifact tree, and the
        // content-scan filter must not silently exclude /tmp/ files.
        assert!(!is_secret_content_scan_excluded_path(
            "/private/tmp/sifu-autopull.log"
        ));
        // A legitimate user document inside a folder that happens to
        // contain "target" or "build" but not the cargo/build-tool
        // sub-shape MUST still be content-scanned.
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/Documents/sales-target.txt"
        ));
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/Documents/build-plan.md"
        ));
        // Flutter build-output negative controls. The new Flutter
        // desktop build patterns are anchored on `/build/<platform>/`
        // which is unambiguous Flutter output, but let's sanity-check
        // a few user-doc shapes that happen to mention `build` or a
        // platform name.
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/Documents/windows-build-notes.md"
        ));
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/Documents/macos-build/notes.txt"
        ));
        // A user file inside a folder literally named `build/` but NOT
        // followed by a recognized Flutter desktop platform subdir
        // MUST still be content-scanned -- the suppression is shape-
        // anchored, not just substring `/build/`.
        assert!(!is_secret_content_scan_excluded_path(
            "/Users/me/proj/build/notes/credentials.txt"
        ));
    }

    /// Companion check: the script-extension list MUST cover the standard
    /// operator-script suffixes used by CVE triggers.
    #[test]
    fn test_secret_content_script_extensions_covers_common_suffixes() {
        let exts = secret_content_script_extensions();
        for required in [
            ".sh", ".py", ".pl", ".rb", ".ps1", ".bat", ".cmd", ".js", ".vbs",
        ] {
            assert!(
                exts.iter().any(|e| e == required),
                "required script extension {required:?} missing from {exts:?}"
            );
        }
    }

    /// The binary/media skip-extension list MUST cover the audio / image /
    /// video assets found under `~/Music`, `~/Pictures`, and `~/Movies`.
    /// These are the paths that a media/browser process holds open and that
    /// `flodbadd::open_files` surfaces to the content-scan candidate
    /// collector -- probing them triggers a macOS TCC consent prompt for
    /// protected media directories.
    #[test]
    fn test_is_secret_content_scan_skipped_extension_covers_media() {
        for media in [
            "/Users/me/Music/Music/Media.localized/Song.m4a",
            "/Users/me/Music/iTunes/Track.mp3",
            "/Users/me/Pictures/Photos Library.photoslibrary/originals/1/IMG.heic",
            "/Users/me/Pictures/Screenshot.png",
            "/Users/me/Pictures/vacation.jpg",
            "/Users/me/Movies/clip.mov",
            "/Users/me/Movies/render.mp4",
            // Case-insensitive match (macOS assets often use uppercase).
            "/Users/me/Pictures/RAW/DSC_0001.NEF",
            // Media library on-disk databases.
            "/Users/me/Music/Music/Music Library.musicdb",
        ] {
            assert!(
                is_secret_content_scan_skipped_extension(media),
                "media path {media:?} must be skipped by extension"
            );
        }
    }

    /// Negative control: text-bearing candidates the detector exists to
    /// catch (credentials, scripts, config, prose) MUST NOT be dropped by
    /// the extension gate, even when they live under a media directory.
    #[test]
    fn test_is_secret_content_scan_skipped_extension_keeps_text() {
        for keep in [
            "/Users/me/.aws/credentials",
            "/Users/me/.ssh/id_rsa",
            "/Users/me/.kube/config",
            "/private/tmp/exfil.py",
            "/private/tmp/sifu-autopull.log",
            "/Users/me/project/.env",
            // Extension-less credential files.
            "/Users/me/.netrc",
            // A note that merely mentions media in its name but is text.
            "/Users/me/Documents/music-notes.txt",
            // A stray text file dropped inside a media directory.
            "/Users/me/Music/playlist-export.json",
        ] {
            assert!(
                !is_secret_content_scan_skipped_extension(keep),
                "text-bearing path {keep:?} must NOT be skipped by extension"
            );
        }
    }

    #[test]
    fn test_ci_provisioning_daemon_lookups() {
        assert!(is_ci_provisioning_daemon_name("provjobd7331425"));
        assert!(is_ci_provisioning_daemon_name("PROVJOBD.EXE1930734059"));
        assert!(!is_ci_provisioning_daemon_name("Runner.Worker"));
        assert!(!is_ci_provisioning_daemon_name(""));
        for parent in ["/usr/bin/sudo", "/usr/lib/cargo/bin/sudo", "sudo"] {
            assert!(is_ci_provisioning_daemon_parent_image(parent), "{parent}");
        }
        for parent in ["/usr/bin/sudo-rs", "/usr/bin/bash", "/tmp/sudo2", ""] {
            assert!(!is_ci_provisioning_daemon_parent_image(parent), "{parent}");
        }
        for host in [
            "hosted-compute-request-orchestrator-prod-iad-01.githubapp.com",
            "hosted-compute-request-orchestrator-prod-eus-02.githubapp.com",
            "hosted-compute-request-orchestrator-gccus02-01.githubapp.com",
            "Hosted-Compute-Request-Orchestrator-Prod-IAD-02.githubapp.com.",
        ] {
            assert!(is_ci_provisioning_daemon_destination(host), "{host}");
        }
        for host in [
            "hosted-compute-watchdog-prod-iad-01.githubapp.com",
            "hosted-compute-request-orchestrator-.githubapp.com",
            "hosted-compute-request-orchestrator-x.evil.githubapp.com",
            "hosted-compute-request-orchestrator-prod.githubapp.com.evil.net",
            "github.com",
            "",
        ] {
            assert!(!is_ci_provisioning_daemon_destination(host), "{host}");
        }
    }

    #[test]
    fn test_ci_runner_launcher_lookup() {
        for image in [
            "/opt/hca/hosted-compute-agent",
            r"C:\ProgramData\GitHub\HostedComputeAgent\hosted-compute-agent",
            r"C:\actions-runner\bin\RunnerService.exe",
            "/home/runner/actions-runner/externals/node20/bin/node",
        ] {
            assert!(is_ci_runner_launcher_image(image), "{image}");
        }
        for image in [
            "",
            "/usr/bin/node",
            "/usr/bin/bash",
            r"C:\Windows\System32\cmd.exe",
        ] {
            assert!(!is_ci_runner_launcher_image(image), "{image}");
        }
    }

    #[test]
    fn test_ci_runner_job_host_lookup() {
        assert!(ci_runner_job_host_list_is_set());
        assert!(is_ci_runner_job_host_process("Runner.Worker"));
        assert!(is_ci_runner_job_host_process("Runner.Worker.exe"));
        assert!(is_ci_runner_job_host_process("RUNNER.WORKER.EXE"));
        assert!(!is_ci_runner_job_host_process("Runner.Listener"));
        assert!(!is_ci_runner_job_host_process("Runner.Listener.exe"));
        assert!(!is_ci_runner_job_host_process("provjobd2003115"));
        assert!(!is_ci_runner_job_host_process(""));
        // Every job host is a runner process: the relief's list covers it.
        for prefix in &PARAMS_SNAPSHOT.load().ci_runner_job_host_name_prefixes {
            assert!(is_ci_runner_internal_process(prefix), "{prefix}");
        }
    }

    #[test]
    fn test_ci_runner_internal_process_lookup() {
        // GitHub Actions provjobd is named with a per-run numeric suffix,
        // so our allow-list must match on a case-insensitive prefix.
        assert!(is_ci_runner_internal_process("provjobd"));
        assert!(is_ci_runner_internal_process("provjobd2003115"));
        assert!(is_ci_runner_internal_process("provjobd.exe1134032012"));
        assert!(is_ci_runner_internal_process("PROVJOBD.EXE999"));
        // GitHub Actions runner agent processes have per-run integer
        // suffixes (Runner.Worker.exe1134032012, Runner.Listener.exe1234)
        // and live under `actions-runner/` on Linux/macOS or under a
        // `node20/bin/` subpath on Windows.
        assert!(is_ci_runner_internal_process("Runner.Worker"));
        assert!(is_ci_runner_internal_process("Runner.Worker.exe"));
        assert!(is_ci_runner_internal_process("Runner.Worker.exe1134032012"));
        assert!(is_ci_runner_internal_process("RUNNER.WORKER.EXE999"));
        assert!(is_ci_runner_internal_process("Runner.Listener"));
        assert!(is_ci_runner_internal_process("Runner.Listener.exe"));
        assert!(is_ci_runner_internal_process("Runner.Listener.exe9999"));
        // The capitalised assertions above hold because the constructor folds
        // the list, not because the predicate folds each prefix. Pin that:
        // `new_from_json` is the only producer of `CveDetectionParams`, and if
        // a refactor ever stops lowercasing there, every capitalised entry
        // would go inert with no other signal. Data-independent -- it holds
        // for any published list, however it is spelled.
        assert!(
            PARAMS_SNAPSHOT
                .load()
                .ci_runner_process_name_prefixes
                .iter()
                .all(|p| p.chars().all(|c| !c.is_ascii_uppercase())),
            "CveDetectionParams::new_from_json must lowercase \
             ci_runner_process_name_prefixes; the prefix comparison relies on it"
        );
        // Empty and unrelated names must not be matched.
        assert!(!is_ci_runner_internal_process(""));
        assert!(!is_ci_runner_internal_process("python3"));
        assert!(!is_ci_runner_internal_process("provjo"));
        assert!(!is_ci_runner_internal_process("runner"));
        assert!(!is_ci_runner_internal_process("runner.exe"));
    }

    #[test]
    fn test_is_non_sensitive_browser_data_chromium_cache() {
        // Chrome / Edge / Brave Code Cache, GPUCache, Service Worker etc. -- recomputable.
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Profile 1/Code Cache/js/abc_0"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/GPUCache/data_0"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Microsoft/Edge/User Data/Default/Service Worker/CacheStorage/foo"
        ));
        assert!(is_non_sensitive_browser_data(
            "/Users/me/Library/Application Support/BraveSoftware/Brave-Browser/User Data/Default/Code Cache/js/0"
        ));
        // The GPU pipeline caches, under the names the browser writes, and
        // the same caches of its other channels.
        for path in [
            r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Profile 1\DawnGraphiteCache\data_1",
            r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Profile 1\DawnWebGPUCache\index",
            r"C:\Users\u\AppData\Local\Google\Chrome\User Data\GraphiteDawnCache\data_0",
            r"C:\Users\u\AppData\Local\Google\Chrome SxS\User Data\Default\GPUCache\data_0",
            r"C:\Users\u\AppData\Local\Microsoft\Edge Dev\User Data\Default\GPUCache\data_0",
        ] {
            assert!(is_non_sensitive_browser_data(path), "{path}");
        }
        assert!(!is_non_sensitive_browser_data(
            r"C:\Users\u\AppData\Local\Google\Chrome SxS\User Data\Default\Login Data"
        ));
    }

    #[test]
    fn test_is_browser_component_payload_follows_the_install_layout() {
        const ROOT: &str = "C:\\Users\\frank\\AppData/Local\\Google\\Chrome\\User Data";
        let at = |rest: &str| format!("{ROOT}\\{rest}");
        // FP-WIN-36, lab-windows on 2.0.7: a component's version directory and
        // its content, whatever the component is called.
        for rest in [
            "OptimizationGuideModelsManifest\\1.20261011.2",
            "Snapshots\\151.0.7922.174",
            "PKIMetadata\\1798",
            "Crowd Deny\\2026.10.1.64",
            "SomeFutureComponent\\3.1",
        ] {
            assert!(is_browser_component_payload(&at(rest), false), "{rest}");
        }
        // The component directory itself only as a directory change.
        assert!(is_browser_component_payload(&at("WasmTtsEngine"), true));
        assert!(!is_browser_component_payload(&at("WasmTtsEngine"), false));
        // Profiles never hold a version as a direct child; named stores and
        // anything outside a browser root are not component payloads.
        for rest in [
            // Inside a version directory: native code, snapshot copies.
            "WidevineCdm\\4.10.2891.0\\_platform_specific\\win_x64\\widevinecdm.dll",
            "Snapshots\\151.0.7922.174\\Default\\AutofillStrikeDatabase",
            "SomeFutureComponent\\3.1\\manifest.json",
            "Profile 1\\GCM Store",
            "Profile 1\\Local Extension Settings\\aeblfdkhhhdcdjpifhhbdiojplfjncoa",
            "Default\\Login Data",
            "Snapshots\\latest\\Default",
            "OptimizationGuideModelsManifest\\1.2026x.2",
            "OptimizationGuideModelsManifest\\1..2",
        ] {
            assert!(!is_browser_component_payload(&at(rest), false), "{rest}");
        }
        assert!(!is_browser_component_payload(
            "C:/Users/frank/AppData/Local/Vendor/Data/Component/1.2.3",
            true
        ));
        assert!(!is_browser_component_payload("", true));
    }

    #[test]
    fn test_is_non_sensitive_browser_data_chromium_state_files() {
        // Local State / Preferences atomic rewrite at the User Data root or per profile.
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Local State"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Profile 1/Preferences"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Microsoft/Edge/User Data/Default/Secure Preferences"
        ));
    }

    #[test]
    fn test_browser_volatile_profile_state_group_lookup() {
        assert_eq!(
            browser_volatile_profile_state_group(
                "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Profile 1/Session Storage/000003.log"
            )
            .as_deref(),
            Some("chromium:profile 1:session storage")
        );
        assert_eq!(
            browser_volatile_profile_state_group(
                "C:/Users/frank/AppData/Local/Microsoft/Edge/User Data/Default/Sync Data/LevelDB/000001.log"
            )
            .as_deref(),
            Some("chromium:default:sync data")
        );
        assert_eq!(
            browser_volatile_profile_state_group(
                "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Profile 1/DownloadMetadata"
            )
            .as_deref(),
            Some("chromium:profile 1:downloadmetadata")
        );
        assert_eq!(
            browser_volatile_profile_state_group(
                "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Profile 1/Bookmarks"
            )
            .as_deref(),
            Some("chromium:profile 1:bookmarks")
        );
        assert_eq!(
            browser_volatile_profile_state_group(
                "/home/me/.mozilla/firefox/abc.default/sessionstore-backups/recovery.jsonlz4"
            )
            .as_deref(),
            Some("firefox:abc.default:sessionstore-backups")
        );
        assert!(browser_volatile_profile_state_group(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Login Data"
        )
        .is_none());
        assert!(browser_volatile_profile_state_group("/tmp/Session Storage/000003.log").is_none());
    }

    /// FP-WIN-30: the data components Chrome's component updater installs
    /// below `User Data\<component>\<version>\` (Crowd Deny, file-type
    /// policies, origin trials, ...) are re-downloadable data, the class of
    /// `CertificateRevocation` and `PKIMetadata`; the component directory
    /// itself (its mtime change) matches too. Components that ship native
    /// code Chrome loads (`WidevineCdm`) and the credential stores are not
    /// listed.
    #[test]
    fn test_is_non_sensitive_browser_data_chromium_component_updater() {
        let root = "C:\\Users\\frank\\AppData/Local\\Google\\Chrome\\User Data";
        for component in [
            "Crowd Deny\\2026.10.5.75",
            "Crowd Deny",
            "FileTypePolicies\\72\\download_file_types.pb",
            "OriginTrials\\1.0.0.18\\manifest.json",
            "Subresource Filter\\Unindexed Rules\\9.62.0\\Filtering Rules",
            "ZxcvbnData\\3\\passwords.txt",
        ] {
            let path = format!("{root}\\{component}");
            assert!(is_non_sensitive_browser_data(&path), "{path}");
        }
        for kept in [
            "WidevineCdm\\4.10.2891.0\\_platform_specific\\win_x64\\widevinecdm.dll",
            "Default\\Login Data",
            "Default\\Network\\Cookies",
            "Local Extension Settings\\nngceckbapebfimnlniiiahkandclblb\\000003.log",
        ] {
            let path = format!("{root}\\{kept}");
            assert!(!is_non_sensitive_browser_data(&path), "{path}");
        }
        // Outside a browser root the component name vouches for nothing.
        assert!(!is_non_sensitive_browser_data(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\Crowd Deny\\stage.bin"
        ));
        // The variations seed is browser state, graded like its safe twin.
        assert!(
            browser_volatile_profile_state_group(&format!("{root}\\VariationsSeedV2")).is_some()
        );
    }

    #[test]
    fn test_is_non_sensitive_browser_data_does_not_suppress_credentials() {
        // Login Data / Cookies / Web Data / History MUST stay sensitive.
        // These files live under the same User Data root but are NOT in
        // any allow-listed subtree.
        assert!(!is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Login Data"
        ));
        assert!(!is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Cookies"
        ));
        assert!(!is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Web Data"
        ));
        assert!(!is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/History"
        ));
        assert!(!is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Microsoft/Edge/User Data/Default/Login Data For Account"
        ));
    }

    #[test]
    fn test_is_non_sensitive_browser_data_outside_browser_root_not_suppressed() {
        // A `Code Cache/` directory elsewhere on disk must NOT be suppressed
        // -- the suppression requires BOTH a browser user-data root marker
        // AND a cache subtree to match.
        assert!(!is_non_sensitive_browser_data(
            "C:/AttackerStaging/Code Cache/js/abc_0"
        ));
        assert!(!is_non_sensitive_browser_data("/tmp/sandbox/Local State"));
    }

    #[test]
    fn test_is_non_sensitive_browser_data_firefox_cache() {
        assert!(is_non_sensitive_browser_data(
            "/Users/me/Library/Application Support/Firefox/Profiles/abc.default-release/cache2/entries/foo"
        ));
        assert!(is_non_sensitive_browser_data(
            "/home/me/.mozilla/firefox/abc.default/storage/permanent/chrome/idb/blah.sqlite"
        ));
        // Firefox sensitive files (e.g. logins.json, key4.db) must keep firing
        assert!(!is_non_sensitive_browser_data(
            "/home/me/.mozilla/firefox/abc.default/logins.json"
        ));
        assert!(!is_non_sensitive_browser_data(
            "/home/me/.mozilla/firefox/abc.default/key4.db"
        ));
    }

    #[test]
    fn test_is_non_sensitive_browser_data_empty() {
        assert!(!is_non_sensitive_browser_data(""));
    }

    #[test]
    fn test_fp_win_21_chromium_extension_housekeeping_suppressed() {
        // FP-WIN-21: installed-extension subtree under a Chromium
        // user-data root is now in the `chromium_family` allowlist.
        // Manifest cache, locale resources, verified-contents
        // regeneration, and extension state DB all match.
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Extensions/abc/1.0/manifest.json"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Extensions/abcdef0123456789/2.5.1/_locales/en/messages.json"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Extensions/abcdef0123456789/2.5.1/_metadata/verified_contents.json"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Microsoft/Edge/User Data/Profile 1/Extensions/xyz/3.0/background.js"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Extension Rules/000003.log"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Extension State/MANIFEST-000001"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Extension Scripts/000004.ldb"
        ));
    }

    #[test]
    fn test_fp_win_21_extension_path_outside_browser_root_not_suppressed() {
        // Defense-in-depth: an `Extensions/` directory OUTSIDE the
        // Chromium user-data root MUST NOT be suppressed -- the
        // double-gate is what makes the FP-WIN-21 allowlist safe.
        assert!(!is_non_sensitive_browser_data(
            "/tmp/sandbox/Extensions/abc/1.0/manifest.json"
        ));
        assert!(!is_non_sensitive_browser_data(
            "C:/AttackerStaging/Extensions/evil/1.0/manifest.json"
        ));
    }

    #[test]
    fn test_fp_win_21_does_not_relax_credential_store_guard() {
        // Negative regression: the new /extensions/ allowlist must
        // NOT broaden coverage to credential-store files at the
        // Default/ root. Login Data / Cookies / Web Data are at the
        // profile root, not inside Extensions/.
        assert!(!is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Login Data"
        ));
        assert!(!is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/Cookies"
        ));
        assert!(!is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Microsoft/Edge/User Data/Default/Web Data"
        ));
    }

    #[test]
    fn test_fp_win_18_iter3_indexeddb_leveldb_housekeeping_suppressed() {
        // FP-WIN-18 iter-3: Chrome's IndexedDB leveldb store under a
        // Chromium user-data root churns MANIFEST-*/*.ldb/CURRENT/LOG
        // files during routine compaction with null process
        // attribution. iter-2 carved out only LOG/LOG.old; the data /
        // manifest files stayed sensitive because /indexeddb/ was
        // missing from chromium_family. They are the same browser-
        // managed web-storage leveldb class as /local storage/leveldb/.
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Profile 1/IndexedDB/chrome-extension_aeblfdkhhhdcdjpifhhbdiojplfjncoa_0.indexeddb.leveldb/MANIFEST-000001"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Profile 1/IndexedDB/chrome-extension_aeblfdkhhhdcdjpifhhbdiojplfjncoa_0.indexeddb.leveldb/000066.ldb"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Google/Chrome/User Data/Default/IndexedDB/https_example.com_0.indexeddb.leveldb/CURRENT"
        ));
        assert!(is_non_sensitive_browser_data(
            "C:/Users/frank/AppData/Local/Microsoft/Edge/User Data/Default/IndexedDB/https_example.com_0.indexeddb.leveldb/000003.log"
        ));
    }

    #[test]
    fn test_fp_win_18_iter3_indexeddb_outside_browser_root_not_suppressed() {
        // Defense-in-depth: an IndexedDB/*.leveldb directory OUTSIDE a
        // Chromium user-data root MUST NOT be suppressed -- the
        // double-gate (in_chromium_root + subtree match) is what keeps
        // the /indexeddb/ carve-out safe against attacker staging.
        assert!(!is_non_sensitive_browser_data(
            "/tmp/sandbox/IndexedDB/evil_0.indexeddb.leveldb/MANIFEST-000001"
        ));
        assert!(!is_non_sensitive_browser_data(
            "C:/AttackerStaging/IndexedDB/evil_0.indexeddb.leveldb/000066.ldb"
        ));
    }

    #[test]
    fn test_ci_workspace_path_lookup() {
        // GitHub Actions workspace and diagnostic dirs on Linux/macOS:
        assert!(is_ci_workspace_path(
            "/home/runner/actions-runner/_work/repo/repo/.env"
        ));
        assert!(is_ci_workspace_path(
            "/home/runner/runner/_work/repo/repo/Cargo.toml"
        ));
        assert!(is_ci_workspace_path(
            "/Users/runner/actions-runner/_diag/Worker_2026.log"
        ));
        // Windows variant with backslashes (case-insensitive).
        assert!(is_ci_workspace_path(
            "C:\\Users\\runneradmin\\actions-runner\\_work\\repo\\repo\\.env"
        ));
        assert!(is_ci_workspace_path(
            "C:\\Users\\runneradmin\\Actions-Runner\\_Diag\\Worker_2026.log"
        ));
        // Unrelated paths must not match.
        assert!(!is_ci_workspace_path(""));
        assert!(!is_ci_workspace_path("/home/user/.ssh/id_rsa"));
        assert!(!is_ci_workspace_path(
            "/Library/Keychains/login.keychain-db"
        ));
        assert!(!is_ci_workspace_path("/home/user/repo-checkout/.env"));
    }

    #[test]
    fn test_keychain_transactional_path_lookup() {
        // macOS Keychain transactional artifacts created on every read.
        assert!(is_keychain_transactional_path(
            "/Users/me/Library/Keychains/login.keychain-db.sb-a883c359-jYUWtI"
        ));
        assert!(is_keychain_transactional_path(
            "/Users/me/Library/Keychains/login.keychain-db-shm.sb-deadbeef-XYZ"
        ));
        assert!(is_keychain_transactional_path(
            "/Users/me/Library/Keychains/.fl34AC2A0A"
        ));
        // Real keychain DB writes (not transactional) must NOT match;
        // a tampering event there is a real signal.
        assert!(!is_keychain_transactional_path(
            "/Users/me/Library/Keychains/login.keychain-db"
        ));
        assert!(!is_keychain_transactional_path(""));
        assert!(!is_keychain_transactional_path("/etc/passwd"));
    }

    #[test]
    fn test_fim_hash_size_threshold_defaults() {
        assert_eq!(
            shared_hosting_suffix_of("evil.s3.amazonaws.com").as_deref(),
            Some("amazonaws.com")
        );
        assert_eq!(shared_hosting_suffix_of("api.github.com"), None);
        assert!(!shared_hosting_public_suffixes().is_empty());
        assert!(is_fim_kernel_pseudo_writer_name("System"));
        assert!(!is_fim_kernel_pseudo_writer_name("svchost.exe"));
        assert_eq!(fim_hash_size_threshold(), 10_485_760);
    }

    /// The whitelist learner's ownership policy comes from the params in
    /// force: shared-hosting tenants vary by digits only, one owner's hosts
    /// by one label, and the registrable domain never.
    #[test]
    fn test_whitelist_host_ownership_from_the_params() {
        use flodbadd::whitelists::{
            WhitelistEndpoint, WhitelistInfo, Whitelists, LEARNED_ENTRY_DESCRIPTION_PREFIX,
        };
        let ownership = whitelist_host_ownership().expect("the embedded lists hold entries");
        let learned = |names: &[&str]| WhitelistInfo {
            name: "custom_whitelist".to_string(),
            extends: None,
            endpoints: names
                .iter()
                .map(|name| WhitelistEndpoint {
                    domain: Some(name.to_string()),
                    domains: None,
                    ip: None,
                    ips: None,
                    port: Some(443),
                    ports: None,
                    protocol: Some("TCP".to_string()),
                    as_number: None,
                    as_country: None,
                    as_owner: None,
                    process: None,
                    description: Some(format!("{LEARNED_ENTRY_DESCRIPTION_PREFIX}{name}")),
                    unresolved_only: None,
                })
                .collect(),
        };
        let fold = |names: &[&str]| -> Vec<String> {
            let mut domains: Vec<String> =
                Whitelists::fold_host_families(&learned(names), Some(&ownership))
                    .endpoints
                    .into_iter()
                    .filter_map(|e| e.domain)
                    .collect();
            domains.sort();
            domains
        };
        assert_eq!(
            fold(&[
                "productionresultssa1.blob.core.windows.net",
                "productionresultssa18.blob.core.windows.net",
            ]),
            vec!["productionresultssa<digits:1-2>.blob.core.windows.net"]
        );
        assert_eq!(
            fold(&[
                "results-a.blob.core.windows.net",
                "results-b.blob.core.windows.net",
            ]),
            vec![
                "results-a.blob.core.windows.net",
                "results-b.blob.core.windows.net",
            ]
        );
        assert_eq!(
            fold(&[
                "hosted-compute-watchdog-prod-iad-01.githubapp.com",
                "hosted-compute-request-orchestrator-gccus02-01.githubapp.com",
            ]),
            vec!["hosted-compute-<chars>-01.githubapp.com"]
        );
        assert_eq!(
            fold(&["shop1.example.co.uk", "shop2.example.co.uk"]),
            vec!["shop<chars>.example.co.uk"]
        );
        assert_eq!(
            fold(&["foo1.co.uk", "foo2.co.uk"]),
            vec!["foo1.co.uk", "foo2.co.uk"]
        );
    }

    #[test]
    fn test_fim_temp_executable_patterns_defaults() {
        assert_eq!(
            fim_temp_executable_patterns(),
            vec![
                "/tmp/".to_string(),
                "/var/tmp/".to_string(),
                "\\Temp\\".to_string(),
                "\\AppData\\Local\\Temp\\".to_string(),
            ]
        );
    }

    #[test]
    fn test_detector_heuristic_defaults() {
        let p = params();
        assert!(p
            .benign_temp_artifact_suffixes
            .contains(&".json".to_string()));
        assert!(p
            .transient_write_artifact_suffixes
            .iter()
            .all(|suffix| p.benign_temp_artifact_suffixes.contains(suffix)
                && !matches!(suffix.as_str(), ".json" | ".toml" | ".db" | ".sqlite")));
        assert!(!p.transient_write_artifact_suffixes.is_empty());
        assert_eq!(p.credential_document_suffixes, [".json", ".toml", ".db"]);
        assert!(p.credential_document_suffixes.iter().all(|suffix| {
            p.benign_temp_artifact_suffixes.contains(suffix)
                && !p.transient_write_artifact_suffixes.contains(suffix)
        }));
        assert_eq!(
            p.macos_user_temp_app_mount_directories,
            ["apptranslocation"]
        );
        assert!(p
            .application_storage_patterns
            .contains(&"/library/keychains/".to_string()));
        assert!(!p
            .suspicious_parent_path_patterns
            .contains(&"/../".to_string()));
        assert!(p
            .trusted_credential_helpers
            .macos
            .compact_leaf_names
            .contains(&"assistantd".to_string()));
        assert!(p
            .packaged_application_contains_patterns
            .contains(&"/applications/".to_string()));
        assert!(p.secret_content_scan_max_bytes >= 16 * 1024);
        assert!(p.secret_content_min_hits >= 1);
        assert!(p.recent_sensitive_open_file_ttl_secs >= 30);
        // FP-CI-1 guard: the build-artifact excluded-path list MUST be
        // populated and MUST cover at minimum the cargo profile dirs that
        // race against rustc on Windows self-hosted runners.
        assert!(!p.secret_content_scan_excluded_path_patterns.is_empty());
        for required in ["/target/debug/", "/target/release/", "/node_modules/"] {
            assert!(
                p.secret_content_scan_excluded_path_patterns
                    .iter()
                    .any(|pat| pat == required),
                "required excluded-path pattern {required:?} missing from {:?}",
                p.secret_content_scan_excluded_path_patterns
            );
        }
    }

    #[test]
    fn test_platform_metadata_endpoint_lookup() {
        // Azure Wire Server -- known platform metadata endpoint on
        // both Linux and Windows guest VMs.
        assert!(is_platform_metadata_endpoint("168.63.129.16"));
        // EC2 / GCE / generic link-local IMDS address.
        assert!(is_platform_metadata_endpoint("169.254.169.254"));
        // Unrelated address -- not a metadata endpoint.
        assert!(!is_platform_metadata_endpoint("8.8.8.8"));
        // Subset of a known IP must NOT match (exact-match only).
        assert!(!is_platform_metadata_endpoint("168.63.129.166"));
        assert!(!is_platform_metadata_endpoint(""));
    }

    #[test]
    fn test_platform_credential_helper_routine_destination_ip_prefix_lookup() {
        assert!(is_platform_credential_helper_routine_destination(
            Some("securityd"),
            None,
            None,
            Some("2603:1026:3000::1"),
            DestinationNetwork::default(),
        ));
        assert!(is_platform_credential_helper_routine_destination(
            Some("accountsd"),
            None,
            None,
            Some("2603:1061:1000::5"),
            DestinationNetwork::default(),
        ));
        assert!(!is_platform_credential_helper_routine_destination(
            Some("securityd"),
            None,
            None,
            Some("2001:db8::1"),
            DestinationNetwork::default(),
        ));
    }

    #[test]
    fn test_software_distribution_backend_lookup() {
        // FP-MAC-14 exact shape: domainless Fastly IPv6 anycast egress
        // (GitHub release CDN) with no reverse DNS, matched on ASN owner.
        assert!(is_software_distribution_backend(
            None,
            Some("2606:50c0:8000::153"),
            listed_as("FASTLY"),
        ));
        // Domain-suffix match (raw.githubusercontent.com release fetch).
        assert!(is_software_distribution_backend(
            Some("objects.githubusercontent.com"),
            None,
            DestinationNetwork::default(),
        ));
        // GitHub ASN owner substring (e.g. "GITHUB, INC.").
        assert!(is_software_distribution_backend(
            None,
            None,
            listed_as("GitHub, Inc."),
        ));
        // Non-distribution destination: no domain suffix / ASN / IP match.
        assert!(!is_software_distribution_backend(
            Some("evil.example.com"),
            Some("203.0.113.5"),
            listed_as("DIGITALOCEAN-ASN"),
        ));
        // All destination fields empty/absent -> never matches.
        assert!(!is_software_distribution_backend(
            None,
            None,
            DestinationNetwork::default()
        ));
    }

    #[test]
    fn test_platform_self_state_directory_lookup() {
        // Azure Linux guest agent state directory.
        assert!(is_platform_self_state_directory(
            "/var/lib/waagent/Certificates.pem"
        ));
        // cloud-init state.
        assert!(is_platform_self_state_directory(
            "/etc/cloud/cloud.cfg.d/90_dpkg.cfg"
        ));
        // Windows guest agent (case + separator-insensitive match).
        assert!(is_platform_self_state_directory(
            "C:\\WindowsAzure\\GuestAgent_2.7\\TransparentInstaller.log"
        ));
        // User-controlled paths must not match.
        assert!(!is_platform_self_state_directory("/home/user/.ssh/id_rsa"));
        assert!(!is_platform_self_state_directory(
            "/var/lib/postgresql/data"
        ));
        assert!(!is_platform_self_state_directory(""));
    }

    #[test]
    fn test_package_manager_temp_writer_lookup() {
        // Cross-platform toolchain basenames.
        assert!(is_package_manager_temp_writer("dart"));
        assert!(is_package_manager_temp_writer("DART"));
        assert!(is_package_manager_temp_writer("npm"));
        assert!(is_package_manager_temp_writer("cargo"));
        assert!(is_package_manager_temp_writer("pip"));
        assert!(is_package_manager_temp_writer("pip3"));
        // Windows variants.
        assert!(is_package_manager_temp_writer("dart.exe"));
        assert!(is_package_manager_temp_writer("npm.cmd"));
        assert!(is_package_manager_temp_writer("yarn.cmd"));
        assert!(is_package_manager_temp_writer("pnpm.exe"));
        assert!(is_package_manager_temp_writer("cargo.exe"));
        // Generic interpreters and arbitrary process names must NOT
        // be treated as toolchains -- a malicious python3 or bash
        // dropping a file into a pub-cache-shaped directory should
        // still trip.
        assert!(!is_package_manager_temp_writer("python3"));
        assert!(!is_package_manager_temp_writer("bash"));
        assert!(!is_package_manager_temp_writer("powershell.exe"));
        assert!(!is_package_manager_temp_writer(""));
    }

    #[test]
    fn test_build_output_tree_sudo_launcher() {
        assert!(is_build_output_tree_self_spawn(
            Some("/tmp/edamame_posture/target/release/edamame_posture"),
            Some("/usr/bin/sudo"),
        ));
        assert!(is_build_output_tree_self_spawn(
            Some("/tmp/edamame_posture/target/release/edamame_posture"),
            Some("/tmp/edamame_posture/target/release/edamame_posture"),
        ));
        assert!(!is_build_output_tree_self_spawn(
            Some("/tmp/edamame_posture/target/release/edamame_posture"),
            Some("/tmp/.hidden/bash"),
        ));
    }

    #[test]
    fn test_edamame_daemon_self_telemetry_writer_lookup() {
        // Unix-style daemon basenames (CLI / helper / GUI).
        assert!(is_edamame_daemon_self_telemetry_writer("edamame"));
        assert!(is_edamame_daemon_self_telemetry_writer("edamame_posture"));
        assert!(is_edamame_daemon_self_telemetry_writer("edamame_helper"));
        assert!(is_edamame_daemon_self_telemetry_writer("edamame_security"));
        // Windows variants with `.exe`.
        assert!(is_edamame_daemon_self_telemetry_writer("edamame.exe"));
        assert!(is_edamame_daemon_self_telemetry_writer(
            "edamame_posture.exe"
        ));
        assert!(is_edamame_daemon_self_telemetry_writer(
            "edamame_helper.exe"
        ));
        assert!(is_edamame_daemon_self_telemetry_writer(
            "edamame_security.exe"
        ));
        // Case-insensitive matching (FIM / process attribution may
        // upper-case basenames on Windows).
        assert!(is_edamame_daemon_self_telemetry_writer(
            "EDAMAME_POSTURE.EXE"
        ));
        assert!(is_edamame_daemon_self_telemetry_writer("EDAMAME"));
        // Adversary spoofing attempt with a similarly-named binary
        // that is NOT in the daemon family must NOT match -- the
        // carve-out applies to the EDAMAME-shipped binaries only.
        assert!(!is_edamame_daemon_self_telemetry_writer("edamame_cli"));
        assert!(!is_edamame_daemon_self_telemetry_writer(
            "edamame_attacker.exe"
        ));
        assert!(!is_edamame_daemon_self_telemetry_writer("powershell.exe"));
        assert!(!is_edamame_daemon_self_telemetry_writer("cmd.exe"));
        assert!(!is_edamame_daemon_self_telemetry_writer("python3"));
        assert!(!is_edamame_daemon_self_telemetry_writer(""));
    }

    #[test]
    fn test_edamame_daemon_self_telemetry_writer_path_attestation() {
        assert!(is_edamame_daemon_self_telemetry_writer_for_path(
            "edamame.exe",
            Some("C:\\Program Files\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_1.3.5.0_x64__rx2dyyqk4mc6r\\edamame.exe")
        ));
        assert!(is_edamame_daemon_self_telemetry_writer_for_path(
            "edamame_helper",
            Some("/usr/local/bin/edamame_helper")
        ));
        assert!(is_edamame_daemon_self_telemetry_writer_for_path(
            "edamame_posture.exe",
            Some("C:\\Users\\edamame\\edamame_posture.exe")
        ));
        assert!(is_edamame_daemon_self_telemetry_writer_for_path(
            "edamame_posture.exe",
            Some("C:\\Users\\runneradmin\\edamame_posture.exe")
        ));
        assert!(is_edamame_daemon_self_telemetry_writer_for_path(
            "edamame_posture.exe",
            None
        ));
        assert!(!is_edamame_daemon_self_telemetry_writer_for_path(
            "edamame.exe",
            Some("C:\\Users\\frank\\edamame.exe")
        ));
        assert!(!is_edamame_daemon_self_telemetry_writer_for_path(
            "edamame_posture.exe",
            Some("C:\\Users\\frank\\edamame_posture.exe")
        ));
        assert!(!is_edamame_daemon_self_telemetry_writer_for_path(
            "edamame.exe",
            Some("C:\\Users\\frank\\AppData\\Local\\Temp\\edamame.exe")
        ));
        assert!(!is_edamame_daemon_self_telemetry_writer_for_path(
            "python.exe",
            Some("C:\\Program Files\\WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_1.3.5.0_x64__rx2dyyqk4mc6r\\python.exe")
        ));
    }

    #[test]
    fn test_browser_appdata_unknown_writer_matchers() {
        let chrome_path =
            "C:\\Users\\frank\\AppData\\Local\\Google\\Chrome\\User Data\\Profile 1\\Safe Browsing\\UrlSoceng.store";
        let expected = browser_appdata_unknown_writer_expected_processes(chrome_path);
        assert!(expected.iter().any(|name| name == "chrome.exe"));

        assert!(is_browser_appdata_unknown_writer_directory_target(
            "C:\\Users\\frank\\AppData\\Local\\Google\\Chrome\\User Data\\Profile 1\\Network"
        ));
        assert!(!is_browser_appdata_unknown_writer_directory_target(
            chrome_path
        ));
        assert!(browser_appdata_unknown_writer_expected_processes(
            "C:\\Users\\frank\\AppData\\Local\\Microsoft\\Windows\\Recent\\foo.lnk"
        )
        .is_empty());
    }

    #[test]
    fn test_package_manager_temp_path_lookup() {
        // Windows: dart.exe pub-cache temp download.
        assert!(is_package_manager_temp_path(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\pub_9931f52b\\flutter_widget_from_html-0.17.1.tar.gz"
        ));
        assert!(is_package_manager_temp_path(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\npm-cache-foo\\package.tgz"
        ));
        assert!(is_package_manager_temp_path(
            "D:\\Users\\runner\\AppData\\Local\\Temp\\.yarn-cache\\pkg.tgz"
        ));
        // Linux: pub / npm / pip / cargo temp paths.
        assert!(is_package_manager_temp_path(
            "/tmp/pub_abc123/flutter_widget_from_html-0.17.1.tar.gz"
        ));
        assert!(is_package_manager_temp_path(
            "/home/runner/.npm/_cacache/content-v2/sha512/abc/def.tgz"
        ));
        assert!(is_package_manager_temp_path(
            "/home/runner/.cargo/registry/cache/index.crates.io-XYZ/some-pkg-1.0.0.crate"
        ));
        // macOS: dart pub-cache.
        assert!(is_package_manager_temp_path(
            "/Users/me/.pub-cache/hosted/pub.dev/flutter_widget_from_html-0.17.1.tar.gz"
        ));
        assert!(is_package_manager_temp_path(
            "/private/var/folders/abc/T/pub_xyz/pkg.tar.gz"
        ));
        // Paths outside any known package-cache pattern must NOT
        // match. Note: the path-only check is permissive on purpose
        // (anything under `\temp\pub_` matches) -- the conjunctive
        // gate with `is_package_manager_temp_writer` is what
        // prevents adversary spoofing.
        assert!(!is_package_manager_temp_path(
            "/home/user/repos/some-project/dist/pkg.tar.gz"
        ));
        assert!(!is_package_manager_temp_path("/etc/passwd"));
        assert!(!is_package_manager_temp_path(
            "C:\\Windows\\System32\\config\\SAM"
        ));
        assert!(!is_package_manager_temp_path(""));
    }

    #[test]
    fn test_platform_runtime_probe_filename_lookup() {
        // Canonical Windows PowerShell execution-policy probe.
        assert!(is_platform_runtime_probe_filename(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\__PSScriptPolicyTest_pfet2d4g.i4l.ps1"
        ));
        // Case-insensitive.
        assert!(is_platform_runtime_probe_filename(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\__PSSCRIPTPOLICYTEST_ABCDEF.GHI.ps1"
        ));
        // Forward-slash separator (FIM events sometimes mix styles).
        assert!(is_platform_runtime_probe_filename(
            "C:/Users/edamame/AppData/Local/Temp/__PSScriptPolicyTest_xyz.abc.ps1"
        ));
        // Bare leaf without directory portion.
        assert!(is_platform_runtime_probe_filename(
            "__PSScriptPolicyTest_aaa.bbb.ps1"
        ));
        // Random temp `.ps1` (FP-WIN-4 shape, NOT a runtime probe)
        // must NOT match -- the operator-scratch carve-out handles
        // that one with a severity demote, not a full suppression.
        assert!(!is_platform_runtime_probe_filename(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\.tmpW09dzI.ps1"
        ));
        // Adversary trying to hide behind the prefix from a non-temp
        // path is still suppressed by basename (suppression is about
        // the file shape, not the directory). Acceptable trade-off:
        // the real PSScriptPolicyTest only ever lives in %TEMP% so
        // the worst case is a file with this exact basename pattern
        // anywhere on disk being skipped by the FIM detector.
        assert!(is_platform_runtime_probe_filename(
            "C:\\Users\\victim\\Documents\\__PSScriptPolicyTest_attacker.fake.ps1"
        ));
        assert!(!is_platform_runtime_probe_filename(""));
        assert!(!is_platform_runtime_probe_filename("foo.ps1"));
    }

    /// The product's images that may launch the checks the helper takes
    /// over, on Windows (`own_check_creator_images`): the application's name
    /// in its package directory below Program Files, however the path is
    /// spelled. Not: a product name elsewhere (a download, the user's
    /// profile, another drive's Program Files, a `..` way out), another name
    /// in the package directory, another package, or an unresolved Program
    /// Files.
    #[test]
    fn a_product_install_image_is_its_name_under_its_program_files_prefix() {
        let program_files = r"C:\Program Files";
        let app = r"C:\Program Files\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_2.3.3.0_x64__rx2dyyqk4mc6r\edamame.exe";
        assert!(is_product_install_image(app, program_files));
        assert!(is_product_install_image(app, r"c:/program files/"));
        assert!(is_product_install_image(
            r"c:/program files/windowsapps/EDAMAMETechnologies.EDAMAMESecurity_2.3.4.0_x64__ydj36hqfg5erw/EDAMAME.EXE",
            program_files
        ));
        for elsewhere in [
            r"C:\Users\u\Downloads\edamame.exe",
            r"C:\Users\u\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_1\edamame.exe",
            r"D:\Program Files\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_1\edamame.exe",
            r"C:\Program Files\WindowsApps\..\..\Users\u\EDAMAMETechnologies.EDAMAMESecurity_1\edamame.exe",
            r"C:\Program Files\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_1\..\..\edamame.exe",
            r"C:\Program Files\EDAMAME\edamame.exe",
            r"C:\Program Files\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_1\other.exe",
            r"C:\Program Files\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_1\edamame_posture.exe",
            r"C:\Program Files\WindowsApps\Other.Package_1\edamame.exe",
            r"C:\Program Files\Vendor\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_1\edamame.exe",
            r"C:\Program Files Evil\WindowsApps\EDAMAMETechnologies.EDAMAMESecurity_1\edamame.exe",
            "",
        ] {
            assert!(
                !is_product_install_image(elsewhere, program_files),
                "{elsewhere}"
            );
        }
        assert!(!is_product_install_image(app, ""));
        assert!(!is_product_install_image(app, "/"));
        assert!(!is_product_install_image(app, r"C:\Users\u"));
    }

    /// The product images load lowercased with `/` separators. A prefix
    /// that could name something outside Program Files (absolute, a drive,
    /// a `..` or `.` component, an empty component, a partial first
    /// directory) and a name that is not one file name are dropped.
    #[test]
    fn test_own_check_creator_images_are_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["own_check_creator_images"] = serde_json::json!({
                "windows_program_files_prefixes": [
                    " WindowsApps\\EDAMAMETechnologies.EDAMAMESecurity_ ",
                    "Vendor/Tool/",
                    "/windowsapps/x_",
                    "c:/program files/windowsapps/x_",
                    "c:windowsapps/x_",
                    "../users/u/x_",
                    "windowsapps/../x_",
                    "windowsapps/./x_",
                    "windowsapps/..",
                    "e",
                    "",
                ],
                "windows_names": [" EDAMAME.exe ", "a/b.exe", "a\\b.exe", "c:b.exe", "..", ""],
            });
        });
        assert_eq!(
            p.own_check_creator_images,
            OwnCheckCreatorImagesJSON {
                windows_program_files_prefixes: vec![
                    "windowsapps/edamametechnologies.edamamesecurity_".to_string(),
                    "vendor/tool/".to_string(),
                ],
                windows_names: vec!["edamame.exe".to_string()],
            }
        );
        // The shipped key: the application in its package directory alone.
        let shipped = params_from_edited_snapshot(|_| {}).own_check_creator_images;
        assert_eq!(
            shipped,
            OwnCheckCreatorImagesJSON {
                windows_program_files_prefixes: vec![
                    "windowsapps/edamametechnologies.edamamesecurity_".to_string()
                ],
                windows_names: vec!["edamame.exe".to_string()],
            }
        );
    }

    /// The file monitor's own-check prefixes are the runtime-probe filename
    /// lists the detector reads, lower case: PowerShell's policy-test probe.
    #[test]
    fn the_own_check_file_prefixes_are_the_probe_lists() {
        let prefixes = own_check_file_prefixes();
        assert!(prefixes.contains(&"__psscriptpolicytest_".to_string()));
        for prefix in &prefixes {
            assert_eq!(prefix, &prefix.trim().to_ascii_lowercase());
            assert!(!prefix.is_empty());
            assert!(is_platform_runtime_probe_filename(&format!(
                "C:\\Users\\u\\AppData\\Local\\Temp\\{prefix}x.ps1"
            )));
        }
    }

    #[test]
    fn test_managed_temp_staging_path_lookup() {
        // Tonic/prost descriptor temp trees during Cargo
        // build-script execution.
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\prost-buildSHbPlE\\prost-descriptor-set"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "/tmp/prost-buildabc123/prost-descriptor-set"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "/var/folders/aa/bb/T/prost-buildabc123/prost-descriptor-set"
        ));
        assert!(!is_managed_temp_staging_suppressed_path(
            "C:\\Users\\runneradmin\\AppData\\Local\\Temp\\evil\\prost-descriptor-set"
        ));

        // Canonical WiX BootstrapperApplication extraction during a
        // `cargo wix` MSI build on the Windows runner.
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\41ftcnya.p4m\\WixToolset.BootstrapperApplications.wixext_HPVZ2YWGIB0GOTbsOi2MVHIa9bk\\wix-ir\\HyperlinkTheme.wxl"
        ));
        // Same shape with forward-slash separators (FIM events
        // sometimes mix styles after normalization).
        assert!(is_managed_temp_staging_suppressed_path(
            "C:/Users/edamame/AppData/Local/Temp/abc.def/WixToolset.BootstrapperApplications.wixext_XYZ/wix-ir/Theme.wxl"
        ));
        // The bare `wix-ir` directory pattern should also match
        // (covers wix-ir intermediate output written outside the
        // BootstrapperApplications hash dir).
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\some-build\\wix-ir\\foo.wixobj"
        ));
        // Case-insensitive matching.
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\USERS\\EDAMAME\\APPDATA\\LOCAL\\TEMP\\X.Y\\WIXTOOLSET.BOOTSTRAPPERAPPLICATIONS.WIXEXT_HASH\\WIX-IR\\HYPERLINKTHEME.WXL"
        ));
        // Non-WiX paths must NOT match: a malicious binary writing
        // to a similarly-suffixed file outside the WiX staging
        // directory shape gets no free pass.
        assert!(!is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\malicious.wxl"
        ));
        assert!(!is_managed_temp_staging_suppressed_path(
            "/home/user/repos/some-project/wix-ir.txt"
        ));
        assert!(!is_managed_temp_staging_suppressed_path("/etc/passwd"));
        assert!(!is_managed_temp_staging_suppressed_path(""));

        // FP-WIN-14a: CMake `FetchContent_Populate` writes
        // `<pkg>-mkdirs.cmake` (and `<pkg>-download.cmake`,
        // `<pkg>-update.cmake`, ...) into
        // `build\<arch>\_deps\<pkg>-subbuild\<pkg>-populate-prefix\tmp\`
        // on every Flutter Windows build. The unique substring
        // `-populate-prefix\tmp\` is what we suppress on.
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\actions-runner\\_work\\edamame_app\\edamame_app\\build\\windows\\x64\\_deps\\nuget-subbuild\\nuget-populate-prefix\\tmp\\nuget-populate-mkdirs.cmake"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "C:/Users/edamame/actions-runner/_work/edamame_app/edamame_app/build/windows/x64/_deps/corrosion-subbuild/corrosion-populate-prefix/tmp/corrosion-populate-download.cmake"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\actions-runner\\_work\\edamame_app\\edamame_app\\build\\windows\\x64\\_deps\\sentry-native-subbuild\\sentry-native-populate-prefix\\tmp\\sentry-native-populate-update.cmake"
        ));
        // FP-WIN-14a impostor: a temp file that just happens to
        // mention "populate-prefix" but is NOT in the
        // `\tmp\` subdir of a CMake FetchContent populate-prefix
        // tree must NOT match.
        assert!(!is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\malware-populate-prefix.exe"
        ));

        // FP-WIN-14b: NuGet's global cross-process scratch/lock dir
        // at `%LOCALAPPDATA%\Temp\NuGetScratch\lock\` (and
        // `\plan\`, `\v3-cache\`). Hex-named lock files trip the
        // detector with a non-benign suffix; FIM L7 attribution is
        // unreliable here.
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\NuGetScratch\\lock\\db433f173e9b75688465fde95d3d04684cfdb3ae"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\NuGetScratch\\plan\\abc123"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "C:/Users/edamame/AppData/Local/Temp/NuGetScratch/v3-cache/foo"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\NuGetScratch"
        ));
        // Case-insensitive.
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\USERS\\EDAMAME\\APPDATA\\LOCAL\\TEMP\\NUGETSCRATCH\\LOCK\\HEX"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\chocolatey\\ChocolateyScratch\\protoc\\25.3.0\\protoc.25.3.0.nupkg"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\system-commandline-sentinel-files\\dotnet-suggest-registration-git-credential-manager, Version=2.7.3.0, Culture=neutral, PublicKeyToken=null"
        ));
        assert!(is_managed_temp_staging_suppressed_path(
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\tmp_phcbtzg1.x2e\\remoteIpMoProxy_ConfigDefender_1.0_localhost_a84523b9-7559-4633-8baf-e255b093fcaa.psd1"
        ));
        // FP-WIN-14b impostor: a directory whose name contains
        // "nuget" but is NOT the `NuGetScratch` global cache must
        // NOT match.
        assert!(!is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\AppData\\Local\\Temp\\my-nuget-stash\\foo"
        ));
        assert!(!is_managed_temp_staging_suppressed_path(
            "C:\\Users\\edamame\\AppData\\Roaming\\NuGet\\packages\\foo.dll"
        ));
        assert!(!is_managed_temp_staging_suppressed_path(
            "C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\remoteIpMoProxy_OtherModule_1.0\\payload.ps1"
        ));

        assert!(is_managed_temp_staging_demoted_path(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\{6d8f8f9a-1111-4444-9999-2bdf4d7a9c3c}\\.ba\\wixstdba.exe"
        ));
        assert!(!is_managed_temp_staging_demoted_path(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\ordinary\\wixstdba.exe"
        ));
    }

    /// FP-WIN-7c regression guard at the params level: the pair-wise
    /// trusted-app self-temp-staging allowlist MUST recognize the four
    /// canonical legitimate writer/target shapes observed on the
    /// Windows dogfood host (Chrome self-update bits, Edge
    /// self-update bits, WinGet svchost staging, Visual Studio Setup
    /// `BackgroundDownload.exe` self-extracted scratch), AND MUST NOT
    /// cross-match an impostor writer against a trusted target (the
    /// suppression is pair-wise, not "any trusted writer + any trusted
    /// target").
    #[test]
    fn test_is_app_self_temp_staging_pair_positive_and_impostor_cases() {
        // Positive: Chrome self-update writing chrome_chrome_bits_*.
        assert!(is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\chrome_chrome_bits_12345.tmp",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        ));
        // Positive: Edge self-update writing msedge_chrome_bits_*.
        assert!(is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\msedge_chrome_bits_67890.tmp",
            "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        ));
        // Positive: WinGet svchost staging under \AppData\Local\Temp\WinGet\.
        assert!(is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\WinGet\\Microsoft.Edge.0fcfde91\\Edge.exe",
            "C:\\Windows\\System32\\svchost.exe",
        ));
        // Positive: Visual Studio Setup BackgroundDownload writing
        // dd_BackgroundDownload_*.
        assert!(is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\dd_BackgroundDownload_20260520.log",
            "C:\\Users\\frank\\AppData\\Local\\Microsoft\\VisualStudio\\Setup\\Cache\\InstallerCache\\Resources\\App\\ServiceHub\\Services\\Microsoft.VisualStudio.Setup.Service\\BackgroundDownload.exe",
        ));

        // Impostor 1: a writer in /tmp/ (suspicious) writing to a
        // Chrome trusted target. MUST NOT suppress.
        assert!(!is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\chrome_chrome_bits_12345.tmp",
            "C:\\Users\\frank\\AppData\\Local\\Temp\\malware.exe",
        ));
        // Impostor 2: Chrome legitimately running, but writing to a
        // sensitive target (e.g. ~/.ssh/id_rsa). MUST NOT suppress.
        assert!(!is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\.ssh\\id_rsa",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        ));
        // Impostor 3: svchost (legitimate WinGet writer) writing to a
        // Chrome target. Cross-bucket match -- MUST NOT suppress.
        assert!(!is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\chrome_chrome_bits_99999.tmp",
            "C:\\Windows\\System32\\svchost.exe",
        ));
        // Impostor 4: chrome.exe writing to a WinGet target. Cross-
        // bucket match -- MUST NOT suppress.
        assert!(!is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\WinGet\\some-app\\installer.exe",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        ));
        // Empty arguments are never a pair match.
        assert!(!is_app_self_temp_staging_pair("", ""));
        assert!(!is_app_self_temp_staging_pair(
            "C:\\Users\\frank\\AppData\\Local\\Temp\\chrome_chrome_bits_12345.tmp",
            "",
        ));
    }

    #[test]
    fn test_platform_self_state_process_name_lookup() {
        // Linux Azure Wire Agent + cloud-init.
        assert!(is_platform_self_state_process_name("waagent"));
        assert!(is_platform_self_state_process_name("WAAGENT"));
        assert!(is_platform_self_state_process_name("cloud-init"));
        assert!(is_platform_self_state_process_name("cloud-init-local"));
        // Windows guest agent.
        assert!(is_platform_self_state_process_name(
            "WindowsAzureGuestAgent.exe"
        ));
        // Generic interpreter -- the agent runs under python3 but we
        // intentionally match the agent name (script basename), not
        // the interpreter, so a malicious python3 elsewhere does not
        // get a free pass.
        assert!(!is_platform_self_state_process_name("python3"));
        assert!(!is_platform_self_state_process_name("bash"));
        assert!(!is_platform_self_state_process_name(""));
    }

    /// The embedded snapshot with `edit` applied, loaded the way an update
    /// loads a published JSON.
    fn params_from_edited_snapshot(
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> CveDetectionParams {
        let mut value: serde_json::Value = serde_json::from_str(&CVE_DETECTION_PARAMS_DB)
            .expect("embedded snapshot is valid JSON");
        edit(&mut value);
        params_from_published_json(&value.to_string()).expect("edited snapshot must parse")
    }

    /// The per-user store ownership lists load lowercased with `/`
    /// separators, and an empty entry (which would match every path) is
    /// dropped rather than kept.
    #[test]
    fn test_per_user_store_ownership_lists_are_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["per_user_app_data_roots"] = serde_json::json!(["Library\\Caches\\", " "]);
            value["application_install_roots"] = serde_json::json!(["\\Program Files\\", ""]);
            value["admin_only_install_roots"] = serde_json::json!(["\\Program Files (x86)\\", " "]);
            value["application_install_prefixes"] = serde_json::json!(["/OPT/"]);
            value["owned_store_generic_tokens"] = serde_json::json!(["Helper", ""]);
            value["sandbox_container_layouts"] = serde_json::json!([
                {"container_root": "Library\\Containers\\", "data_dir": "Data\\",
                 "inner_roots": ["Library\\Caches\\"]},
                {"container_root": "", "data_dir": "", "inner_roots": ["config/"]},
            ]);
        });
        assert_eq!(p.per_user_app_data_roots, vec!["library/caches/"]);
        assert_eq!(p.application_install_roots, vec!["/program files/"]);
        assert_eq!(p.admin_only_install_roots, vec!["/program files (x86)/"]);
        assert_eq!(p.application_install_prefixes, vec!["/opt/"]);
        assert_eq!(
            p.owned_store_generic_tokens,
            HashSet::from(["helper".to_string()])
        );
        assert_eq!(
            p.sandbox_container_layouts,
            vec![SandboxContainerLayoutJSON {
                container_root: "library/containers/".to_string(),
                data_dir: "data/".to_string(),
                inner_roots: vec!["library/caches/".to_string()],
            }]
        );
    }

    /// The shipped snapshot carries the per-user store ownership model.
    #[test]
    fn test_per_user_store_ownership_defaults() {
        assert!(per_user_app_data_roots()
            .iter()
            .all(|root| !root.starts_with('/') && root.ends_with('/')));
        assert!(!per_user_app_data_roots().is_empty());
        assert!(!sandbox_container_layouts().is_empty());
        assert!(!admin_only_install_roots().is_empty());
        assert!(application_install_roots()
            .iter()
            .chain(application_install_prefixes().iter())
            .chain(admin_only_install_roots().iter())
            .all(|root| root.starts_with('/') && root.ends_with('/')));
        assert!(is_owned_store_generic_token("helper"));
        assert!(!is_owned_store_generic_token("zoom"));
        assert!(owned_store_min_token_len() > 0);
    }

    /// The OS-owned store model loads lowercased; an empty owner prefix
    /// (which would claim every directory for the OS) is dropped.
    #[test]
    fn test_platform_owned_user_store_is_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["platform_owned_user_store"] = serde_json::json!({
                "library_root": "Library\\",
                "library_state_directories": ["HTTPStorages"],
                "owner_prefixes": ["COM.APPLE.", ""],
                "direct_owner_prefixes": [" Apple "],
            });
            value["os_service_image_path_prefixes"] = serde_json::json!(["/System/Library/"]);
            value["macos_sealed_system_binary_path_prefixes"] =
                serde_json::json!(["/usr/sbin/", ""]);
        });
        assert_eq!(
            p.platform_owned_user_store,
            PlatformOwnedUserStoreJSON {
                library_root: "library/".to_string(),
                library_state_directories: vec!["httpstorages".to_string()],
                owner_prefixes: vec!["com.apple.".to_string()],
                direct_owner_prefixes: vec!["apple".to_string()],
            }
        );
        assert_eq!(p.os_service_image_path_prefixes, vec!["/system/library/"]);
        assert_eq!(
            p.macos_sealed_system_binary_path_prefixes,
            vec!["/usr/sbin/"]
        );
    }

    /// The transcript-store keys ship as published for 2.3.3 (the record is
    /// read, a record is kept 30 days), the new check is graded HIGH, and a
    /// file without one of the keys does not parse.
    #[test]
    fn test_transcript_write_trust_params() {
        let p = params_from_edited_snapshot(|_| {});
        // Published off until the posture perf gate and the lab have
        // measured it in shadow.
        assert!(!p.transcript_write_trust_enabled);
        assert_eq!(p.transcript_write_trust_retention_days, 30);
        assert_eq!(
            p.check_metadata("agent_transcript_tampering")
                .map(|m| m.severity.as_str()),
            Some("HIGH")
        );
        // A retention of zero would drop a record the moment it is written.
        let p = params_from_edited_snapshot(|value| {
            value["transcript_write_trust_retention_days"] = serde_json::json!(0);
        });
        assert_eq!(p.transcript_write_trust_retention_days, 1);
        assert!(p.transcript_write_trust_platforms.is_empty());
        for key in [
            "transcript_write_trust_enabled",
            "transcript_write_trust_platforms",
            "transcript_write_trust_retention_days",
        ] {
            let mut value: serde_json::Value =
                serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("embedded snapshot");
            value.as_object_mut().expect("params object").remove(key);
            assert!(
                serde_json::from_value::<CveDetectionParamsJSON>(value).is_err(),
                "params without `{key}` parsed"
            );
        }
    }

    /// A switch is its platform list, in this model: the session binding by
    /// tool-call time and the transcript write trust published with
    /// `["macos"]` run on macOS alone, whatever the agent visibility params
    /// say of the stores (a stale or embedded copy roots every store on every
    /// platform) and whatever the 2.3.3 booleans say: `false` beside
    /// `["macos"]` (how a macOS switch-on is published while 2.3.3 clients
    /// exist) is on for macOS, and `true` with no platform is off
    /// everywhere. Off the desktop nothing runs.
    #[test]
    fn a_switch_is_its_platform_list() {
        use crate::agent_visibility_params::DesktopPlatform;
        let switched = |legacy: bool, platforms: serde_json::Value| {
            params_from_edited_snapshot(|value| {
                value["session_binding_tool_call_enabled"] = serde_json::json!(legacy);
                value["session_binding_tool_call_agents"] =
                    serde_json::json!(["claude_code", "codex"]);
                value["session_binding_tool_call_platforms"] = platforms.clone();
                value["transcript_write_trust_enabled"] = serde_json::json!(legacy);
                value["transcript_write_trust_platforms"] = platforms;
            })
        };
        for legacy in [false, true] {
            let on_macos = switched(legacy, serde_json::json!([" MacOS "]));
            for platform in DesktopPlatform::ALL {
                let here = platform == DesktopPlatform::Macos;
                assert_eq!(
                    on_macos.session_binding_tool_call_switched_on(Some(platform)),
                    here,
                    "{legacy} {platform:?}"
                );
                assert_eq!(
                    on_macos.transcript_write_trust_switched_on(Some(platform)),
                    here,
                    "{legacy} {platform:?}"
                );
            }
            assert!(!on_macos.session_binding_tool_call_switched_on(None));
            assert!(!on_macos.transcript_write_trust_switched_on(None));
            let listed_nowhere = switched(legacy, serde_json::json!([]));
            for platform in DesktopPlatform::ALL {
                assert!(!listed_nowhere.session_binding_tool_call_switched_on(Some(platform)));
                assert!(!listed_nowhere.transcript_write_trust_switched_on(Some(platform)));
            }
        }
        // As published: off everywhere, and the accessors read the platform
        // this build runs on through the same rule.
        assert!(!session_binding_tool_call_enabled());
        assert!(!transcript_write_trust_enabled());
        for platform in DesktopPlatform::ALL {
            assert!(!session_binding_tool_call_enabled_on(Some(platform)));
            assert!(!transcript_write_trust_enabled_on(Some(platform)));
        }
    }

    /// Each switch reads its own list: with one list naming a platform and
    /// the other empty, only the listed switch is on there, both ways. A
    /// rollback of the write trust alone (its list emptied, the binding's
    /// kept) turns the write trust off; the test above publishes the two
    /// lists equal and cannot tell a switch that reads the other's list.
    #[test]
    fn each_switch_reads_its_own_platform_list() {
        use crate::agent_visibility_params::DesktopPlatform;
        let lists = |binding: serde_json::Value, trust: serde_json::Value| {
            params_from_edited_snapshot(|value| {
                value["session_binding_tool_call_agents"] =
                    serde_json::json!(["claude_code", "codex"]);
                value["session_binding_tool_call_platforms"] = binding;
                value["transcript_write_trust_platforms"] = trust;
            })
        };
        for listed in DesktopPlatform::ALL {
            let name = serde_json::json!([listed.as_str()]);
            let binding_only = lists(name.clone(), serde_json::json!([]));
            let trust_only = lists(serde_json::json!([]), name);
            for platform in DesktopPlatform::ALL {
                let here = platform == listed;
                assert_eq!(
                    binding_only.session_binding_tool_call_switched_on(Some(platform)),
                    here,
                    "binding listed on {listed:?}, read on {platform:?}"
                );
                assert!(
                    !binding_only.transcript_write_trust_switched_on(Some(platform)),
                    "the write trust read the binding's list ({listed:?}, {platform:?})"
                );
                assert_eq!(
                    trust_only.transcript_write_trust_switched_on(Some(platform)),
                    here,
                    "write trust listed on {listed:?}, read on {platform:?}"
                );
                assert!(
                    !trust_only.session_binding_tool_call_switched_on(Some(platform)),
                    "the binding read the write trust's list ({listed:?}, {platform:?})"
                );
            }
        }
    }

    /// The hold at a start serves both switches off by emptying their
    /// platform lists ([`held_view`]): published as production publishes a
    /// switch-on (the lists set, the 2.3.3 booleans false), on by the lists
    /// alone on every listed platform, the held view is off on every
    /// platform, and it serves the 2.3.3 booleans and the
    /// established-destination relief off too.
    #[test]
    fn the_held_view_holds_the_platform_lists() {
        use crate::agent_visibility_params::DesktopPlatform;
        let published = params_from_edited_snapshot(|value| {
            let every = serde_json::json!(["macos", "linux", "windows"]);
            value["session_binding_tool_call_platforms"] = every.clone();
            value["transcript_write_trust_platforms"] = every;
            value["session_binding_tool_call_enabled"] = serde_json::json!(false);
            value["transcript_write_trust_enabled"] = serde_json::json!(false);
            value["destination_history"]["established_enabled"] = serde_json::json!(true);
            value["credential_destinations"]["mode"] = serde_json::json!("on");
        });
        for platform in DesktopPlatform::ALL {
            assert!(
                published.session_binding_tool_call_switched_on(Some(platform)),
                "on by the list alone"
            );
            assert!(published.transcript_write_trust_switched_on(Some(platform)));
        }
        let held = held_view(&published);
        for platform in DesktopPlatform::ALL {
            assert!(!held.session_binding_tool_call_switched_on(Some(platform)));
            assert!(!held.transcript_write_trust_switched_on(Some(platform)));
        }
        assert!(held.session_binding_tool_call_platforms.is_empty());
        assert!(held.transcript_write_trust_platforms.is_empty());
        assert!(!held.session_binding_tool_call_enabled);
        assert!(!held.transcript_write_trust_enabled);
        assert!(!held.destination_history.established_enabled);
        assert_eq!(
            published.credential_destinations.mode,
            CredentialDestinationsMode::On
        );
        assert_eq!(
            held.credential_destinations.mode,
            CredentialDestinationsMode::Shadow,
            "held, it goes on recording and nothing reads it"
        );
        let off = params_from_edited_snapshot(|value| {
            value["credential_destinations"]["mode"] = serde_json::json!("off");
        });
        assert_eq!(
            held_view(&off).credential_destinations.mode,
            CredentialDestinationsMode::Off
        );
    }

    /// The record of credential destinations: shipped in shadow, its labels
    /// lowercased, its values held at the validator's bounds, and a mode
    /// outside the set refused with the file.
    #[test]
    fn test_credential_destinations_are_normalized() {
        let shipped = params_from_edited_snapshot(|_| {}).credential_destinations;
        assert_eq!(shipped.mode, CredentialDestinationsMode::Shadow);
        assert!(shipped.classes.iter().any(|class| class == "docker"));
        assert!(
            !shipped
                .classes
                .iter()
                .any(|class| class == "keychain" || class == "browser_store"),
            "a store every application opens names no service"
        );
        assert!(shipped.settle_min_age_days <= shipped.retention_days);

        let edited = params_from_edited_snapshot(|value| {
            value["credential_destinations"] = serde_json::json!({
                "mode": "on",
                "classes": [" Docker ", ""],
                "settle_min_age_days": 50,
                "settle_min_use_days": 0,
                "settle_quiet_days": 0,
                "join_min_use_days": 0,
                "retention_days": 30,
                "max_destinations_per_class": 1,
            });
        })
        .credential_destinations;
        assert_eq!(
            edited,
            CredentialDestinationsJSON {
                mode: CredentialDestinationsMode::On,
                classes: vec!["docker".to_string()],
                settle_min_age_days: 30,
                settle_min_use_days: 1,
                settle_quiet_days: 1,
                join_min_use_days: 1,
                retention_days: 30,
                max_destinations_per_class: 8,
            }
        );

        let mut value = embedded_params_value();
        value["credential_destinations"]["mode"] = serde_json::json!("alert");
        assert!(params_from_published_json(&value.to_string()).is_err());
    }

    /// A public service of a class by its domain, the bare domain included,
    /// and never by a name that only contains it or by another class.
    #[test]
    fn test_a_public_service_of_a_credential_class() {
        for (label, domain, public) in [
            ("docker", "registry-1.docker.io", true),
            ("Docker", "DOCKER.IO.", true),
            ("docker", "notdocker.io", false),
            ("docker", "docker.io.example.net", false),
            ("package_publish", "registry.npmjs.org", true),
            ("package_publish", "registry-1.docker.io", false),
            ("mysql", "registry-1.docker.io", false),
            ("docker", "", false),
        ] {
            assert_eq!(
                credential_service_destination_is_public(label, domain),
                public,
                "{label} {domain}"
            );
        }
    }

    /// Process-lineage names load lowercased; the agent lookup answers by
    /// tool name.
    #[test]
    fn test_process_lineage_names() {
        let p = params_from_edited_snapshot(|value| {
            value["agent_process_names"] =
                serde_json::json!({"claude_code": ["Claude", ""], " ": ["orphan"]});
            value["version_layout_directories"] = serde_json::json!(["Versions"]);
            value["desktop_session_root_roles"] = serde_json::json!(["Explorer", ""]);
        });
        assert_eq!(
            p.agent_process_names,
            BTreeMap::from([("claude_code".to_string(), vec!["claude".to_string()])])
        );
        assert_eq!(
            p.version_layout_directories,
            HashSet::from(["versions".to_string()])
        );
        assert_eq!(
            p.desktop_session_root_roles,
            HashSet::from(["explorer".to_string()])
        );
        assert_eq!(
            agent_slug_for_process_name("claude").as_deref(),
            Some("claude_code")
        );
        assert_eq!(
            agent_slug_for_process_name("cursor helper (plugin)").as_deref(),
            Some("cursor")
        );
        assert_eq!(agent_slug_for_process_name("python3"), None);
        assert!(is_version_layout_directory("versions"));
        assert!(!is_version_layout_directory("claude"));
        assert!(is_desktop_session_root_role("explorer"));
        assert!(!is_desktop_session_root_role("bash"));
    }

    /// The published agent signers: a measured signature names the agent
    /// whatever the file is called; a team alone, an identifier alone, a
    /// prefix that does not end at a `.`, or another team names none.
    #[test]
    fn test_agent_code_signers() {
        assert_eq!(
            agent_slug_for_code_signer(Some("Q6L2SF6YDW"), Some("com.anthropic.claude-code"))
                .as_deref(),
            Some("claude_code")
        );
        assert_eq!(
            agent_slug_for_code_signer(Some("2DC432GLL2"), Some("codex")).as_deref(),
            Some("codex")
        );
        // Claude Desktop signs its helpers below its own identifier.
        assert_eq!(
            agent_slug_for_code_signer(
                Some("Q6L2SF6YDW"),
                Some("com.anthropic.claudefordesktop.helper")
            )
            .as_deref(),
            Some("claude_desktop")
        );
        assert_eq!(
            agent_slug_for_code_signer(Some("Q6L2SF6YDW"), Some("com.anthropic.claudefordesktopx")),
            None
        );
        assert_eq!(
            agent_slug_for_code_signer(Some("VDXQ22DGB9"), Some("com.github.Electron.helper"))
                .as_deref(),
            Some("cursor")
        );
        // Another team's signature with the same identifier is another
        // product.
        assert_eq!(
            agent_slug_for_code_signer(Some("ABCDE12345"), Some("com.anthropic.claude-code")),
            None
        );
        assert_eq!(
            agent_slug_for_code_signer(None, Some("com.anthropic.claude-code")),
            None
        );
        assert_eq!(agent_slug_for_code_signer(Some("Q6L2SF6YDW"), None), None);
        assert_eq!(agent_slug_for_code_signer(Some(" "), Some(" ")), None);
        // Every agent with process names has a signer list, possibly empty;
        // the two whose stores are not off have at least one.
        let params = PARAMS_SNAPSHOT.load();
        assert_eq!(
            params.agent_code_signers.keys().collect::<Vec<_>>(),
            params.agent_process_names.keys().collect::<Vec<_>>()
        );
        assert!(!agent_code_signers("claude_code").is_empty());
        assert!(!agent_code_signers("codex").is_empty());
        assert!(agent_code_signers("hermes").is_empty());
    }

    /// The published runtime switches: every agent has a list (possibly
    /// empty), the ones measured honoured are listed, names are kept as
    /// written, trimmed, sorted and once; the sensor's list is their union.
    #[test]
    fn test_agent_runtime_switches() {
        let params = PARAMS_SNAPSHOT.load();
        assert_eq!(
            params.agent_runtime_switches.keys().collect::<Vec<_>>(),
            params.agent_process_names.keys().collect::<Vec<_>>()
        );
        assert_eq!(agent_runtime_switches("claude_code"), vec!["BUN_OPTIONS"]);
        assert_eq!(
            agent_runtime_switches("cursor"),
            vec!["ELECTRON_RUN_AS_NODE"]
        );
        assert!(agent_runtime_switches("codex").is_empty());
        assert!(agent_runtime_switches("unknown").is_empty());
        // Not honoured by Claude Code's binary as measured: users set it for
        // other programs, and a listed name refutes a genuine agent.
        assert!(!runtime_switch_names().contains(&"NODE_OPTIONS".to_string()));
        assert_eq!(
            runtime_switch_names(),
            vec![
                "BUN_OPTIONS".to_string(),
                "ELECTRON_RUN_AS_NODE".to_string()
            ]
        );
        let p = params_from_edited_snapshot(|value| {
            value["agent_runtime_switches"]["cursor"] =
                serde_json::json!([" ELECTRON_RUN_AS_NODE", "ELECTRON_RUN_AS_NODE", " "]);
        });
        assert_eq!(
            p.agent_runtime_switches["cursor"],
            vec!["ELECTRON_RUN_AS_NODE"]
        );
    }

    /// A host or a signer published without its whole signer loads as none.
    #[test]
    fn test_incomplete_signers_load_as_none() {
        let p = params_from_edited_snapshot(|value| {
            value["agent_code_signers"]["codex"] = serde_json::json!([
                {"team_id": " ", "signing_id": "codex", "signing_id_prefix": false},
                {"team_id": "2DC432GLL2", "signing_id": " codex ", "signing_id_prefix": false}
            ]);
            let editor = serde_json::json!(
                {"image": " Code ", "team_id": "UBF8T346G9", "signing_id": "com.microsoft.VSCode"}
            );
            value["session_binding_ide_extension_host_identities"]["macos"] = serde_json::json!([
                {"image": "Cursor Helper (Plugin)", "team_id": "", "signing_id": "x",
                 "editor": editor.clone()},
                {"image": "Code Helper (Plugin)", "team_id": "UBF8T346G9",
                 "signing_id": "com.microsoft.VSCode.helper",
                 "editor": {"image": "Code", "team_id": "UBF8T346G9", "signing_id": " "}},
                {"image": " Code Helper (Plugin) ", "team_id": "UBF8T346G9",
                 "signing_id": "com.microsoft.VSCode.helper", "editor": editor}
            ]);
        });
        assert_eq!(
            p.agent_code_signers["codex"],
            vec![CodeSignerJSON {
                team_id: "2DC432GLL2".to_string(),
                signing_id: "codex".to_string(),
                signing_id_prefix: false,
            }]
        );
        assert_eq!(
            p.session_binding_ide_extension_host_identities.macos,
            vec![IdeExtensionHostJSON {
                image: "code helper (plugin)".to_string(),
                team_id: "UBF8T346G9".to_string(),
                signing_id: "com.microsoft.VSCode.helper".to_string(),
                editor: IdeEditorJSON {
                    image: "code".to_string(),
                    team_id: "UBF8T346G9".to_string(),
                    signing_id: "com.microsoft.VSCode".to_string(),
                },
            }]
        );
    }

    /// Plumbing ranges parse as strict CIDRs; anything else, or anything
    /// wider than a /16, is skipped (and counted) rather than read as "not
    /// external".
    #[test]
    fn test_access_network_plumbing_ranges() {
        let p = params_from_edited_snapshot(|value| {
            value["access_network_plumbing_ipv4_cidrs"] = serde_json::json!([
                "192.0.0.0/29",
                "10.0.0.0/8",
                "0.0.0.0/0",
                "bad",
                "192.0.0.6",
                "198.51.100.1/32"
            ]);
        });
        assert_eq!(
            p.access_network_plumbing_ipv4_ranges,
            vec![(0xC000_0000, 0xFFFF_FFF8), (0xC633_6401, 0xFFFF_FFFF)]
        );
        assert_eq!(
            tolerant::skip_counts(CVE_PARAMS_NAME, &p.skipped_entries),
            vec![tolerant::ListSkipCount {
                model: CVE_PARAMS_NAME.to_string(),
                list: "access_network_plumbing_ipv4_cidrs".to_string(),
                class: tolerant::ListClass::Relief,
                skipped: 4,
            }]
        );
        for (address, plumbing) in [
            ([192, 0, 0, 0], true),
            ([192, 0, 0, 7], true),
            ([192, 0, 0, 8], false),
            ([192, 0, 0, 9], false),
            ([10, 0, 0, 1], false),
        ] {
            assert_eq!(
                is_access_network_plumbing_ipv4(std::net::Ipv4Addr::from(address)),
                plumbing,
                "{address:?}"
            );
        }
    }

    /// A concatenated path's doubled separator collapses before matching
    /// (npm's cmd-shim, FP-WIN-42); case and separators fold as before.
    /// Every substring matcher reads one normalized shape: a path with a
    /// doubled separator (an npm cmd-shim's `%dp0%\\...`, a joined prefix)
    /// matches exactly as its single-separator spelling does.
    #[test]
    fn doubled_separator_paths_match_like_single_ones() {
        let cases: [(&str, &str, fn(&str) -> bool); 3] = [
            (
                "/home/u/.aws/cli/cache/session.db-wal",
                "/home/u//.aws/cli//cache/session.db-wal",
                is_credential_cache_sqlite_sidecar,
            ),
            (
                "C:\\\\Users\\\\u\\\\src\\\\x\\\\target\\\\debug\\\\deps\\\\lib.rlib",
                "C:\\\\Users\\\\u\\\\src\\\\x\\\\\\\\target\\\\debug\\\\\\\\deps\\\\lib.rlib",
                is_secret_content_scan_excluded_path,
            ),
            (
                "C:\\\\Users\\\\u\\\\AppData\\\\Local\\\\Google\\\\Chrome\\\\User Data\\\\Default\\\\Code Cache\\\\js\\\\index",
                "C:\\\\Users\\\\u\\\\AppData\\\\Local\\\\Google\\\\Chrome\\\\\\\\User Data\\\\Default\\\\\\\\Code Cache\\\\js\\\\index",
                is_non_sensitive_browser_data,
            ),
        ];
        for (single, doubled, matcher) in cases {
            assert!(matcher(single), "{single} should match");
            assert_eq!(matcher(single), matcher(doubled), "{doubled}");
        }
    }

    #[test]
    fn own_store_generic_labels_are_sensitive_material_labels() {
        let params = params();
        assert!(
            !params.own_store_generic_labels.is_empty(),
            "the embedded snapshot names the generic credential labels"
        );
        for label in &params.own_store_generic_labels {
            assert!(
                params.sensitive_material_labels.contains(label),
                "{label} is not a sensitive material label"
            );
            assert!(is_own_store_generic_label(label));
        }
        assert!(is_own_store_generic_label("credentials_json"));
        assert!(!is_own_store_generic_label("aws"));
        assert!(!is_own_store_generic_label("browser_store"));
        assert!(!is_own_store_generic_label("claude"));
    }

    #[test]
    fn shared_nss_db_paths_and_browser_names() {
        assert!(is_shared_nss_db_path(
            "/root/.local/share/pki/nssdb/key4.db-journal"
        ));
        assert!(is_shared_nss_db_path("/home/u/.pki/nssdb/cert9.db"));
        assert!(!is_shared_nss_db_path(
            "/home/u/.mozilla/firefox/abc.default/key4.db"
        ));
        assert!(!is_shared_nss_db_path(""));
        assert!(is_browser_process_name("chrome"));
        assert!(is_browser_process_name("chrome-headless-shell"));
        assert!(is_browser_process_name("Firefox"));
        assert!(!is_browser_process_name("python3"));
        assert!(!is_browser_process_name(""));
    }

    #[test]
    fn normalized_match_path_collapses_doubled_separators() {
        assert_eq!(
            normalized_match_path(r"C:\npm\prefix\\node_modules\@openai\codex\bin\codex.js"),
            "c:/npm/prefix/node_modules/@openai/codex/bin/codex.js"
        );
        assert_eq!(
            normalized_match_path("  /usr//local///lib/node_modules/x "),
            "/usr/local/lib/node_modules/x"
        );
        assert_eq!(normalized_match_path(""), "");
    }

    /// The shipped package index hosts match a destination name exactly,
    /// whatever its case or trailing dot; a subdomain is not the index
    /// (`upload.pypi.org` takes uploads), nor is the parent domain
    /// (FP-WIN-48).
    #[test]
    fn test_git_source_api_hosts_match_exactly() {
        assert!(is_git_source_api_host("github.com", "api.github.com"));
        assert!(is_git_source_api_host("GitHub.com.", "API.github.com."));
        // The git host is not its own API, and another git host has none.
        assert!(!is_git_source_api_host("github.com", "github.com"));
        assert!(!is_git_source_api_host("api.github.com", "api.github.com"));
        assert!(!is_git_source_api_host("gitlab.com", "api.github.com"));
        assert!(!is_git_source_api_host("github.com", "uploads.github.com"));
        assert!(!is_git_source_api_host("github.com", ""));

        assert!(is_git_source_host("github.com"));
        assert!(is_git_source_host("GitHub.com."));
        // An API host is not where a repository is fetched from, and a host
        // the params do not name is nobody's.
        assert!(!is_git_source_host("api.github.com"));
        assert!(!is_git_source_host("git.example.net"));
        assert!(!is_git_source_host("github.com.example.net"));
        assert!(!is_git_source_host(""));
    }

    #[test]
    fn test_package_index_hosts_match_exactly() {
        assert!(is_package_index_host("pypi.org"));
        assert!(is_package_index_host("files.pythonhosted.org"));
        assert!(is_package_index_host("PyPI.org."));
        // FP-CI-31: cargo's sparse index and its crate downloads.
        assert!(is_package_index_host("index.crates.io"));
        assert!(is_package_index_host("static.crates.io"));
        assert!(!is_package_index_host("crates.io.evil.example"));
        // crates.io itself takes `cargo publish`: an upload host.
        assert!(!is_package_index_host("crates.io"));
        assert!(!is_package_index_host("upload.pypi.org"));
        assert!(!is_package_index_host("pythonhosted.org"));
        assert!(!is_package_index_host("pypi.org.evil.example"));
        assert!(!is_package_index_host(""));
        assert!(!is_package_index_host("."));
    }

    /// A service host family is found from a member named exactly (case and a
    /// trailing dot aside), never from a subdomain or a look-alike.
    #[test]
    fn test_service_host_family_is_found_from_a_member_only() {
        let family = service_host_family("pypi.org").expect("pypi.org is a member");
        assert!(family.contains(&"pythonhosted.org".to_string()));
        assert_eq!(service_host_family("PyPI.org."), Some(family.clone()));
        assert_eq!(service_host_family("pythonhosted.org"), Some(family));
        assert_eq!(service_host_family("files.pythonhosted.org"), None);
        assert_eq!(service_host_family("upload.pypi.org"), None);
        assert_eq!(service_host_family("pypi.org.evil.example"), None);
        assert_eq!(service_host_family(""), None);
        assert_eq!(service_host_family("."), None);
    }

    /// The shipped install roots, bare runtimes and measurement-surface
    /// lists load and match on both separators.
    #[test]
    fn test_global_install_roots_and_measurement_surface_lists() {
        assert!(is_package_bare_runtime_name("node"));
        assert!(is_package_bare_runtime_name("python3"));
        assert!(!is_package_bare_runtime_name("npm"));
        assert!(is_under_global_package_root(
            "/Users/runner/hostedtoolcache/node/24.20.0/arm64/lib/node_modules/@openai/codex/bin/codex.js"
        ));
        assert!(is_under_global_package_root(
            r"C:\Users\me\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js"
        ));
        // npm's cmd-shim doubles the separator after %dp0% (FP-WIN-42).
        assert!(is_under_global_package_root(
            r"C:\Users\me\AppData\Roaming\npm\\node_modules\@openai\codex\bin\codex.js"
        ));
        // The hosted Windows runner's prefix (threatmodels #773, in the
        // embedded snapshot), as the shim names it (FP-WIN-42).
        assert!(is_under_global_package_root(
            r"C:\npm\prefix\\node_modules\@openai\codex\bin\codex.js"
        ));
        assert!(!is_under_global_package_root(
            "/Users/me/proj/node_modules/.bin/esbuild"
        ));
        let p = params();
        assert!(p.measurement_test_directory_segments.contains("tests"));
        assert!(p
            .measurement_derived_directory_segments
            .contains("__pycache__"));
        assert!(p
            .measurement_derived_directory_segments
            .contains("site-packages"));
        assert!(p.measurement_build_tree_segments.contains(".build"));
        assert!(p
            .measurement_output_filename_suffixes
            .contains(&".o".to_string()));
        assert!(p
            .measurement_third_party_checkout_roots
            .contains(&"/.claude/plugins/cache/".to_string()));
        assert!(p.measurement_harness_filenames.contains("conftest.py"));
        assert!(p.measurement_intent_tokens.iter().any(|t| t == "ci "));
        // Whole words: no "ci " padding, and the runners by name.
        assert!(p.measurement_intent_words.contains("ci"));
        assert!(p.measurement_intent_words.contains("pytest"));
        assert!(!p.measurement_intent_words.iter().any(|w| w.contains(' ')));
        assert!(p.measurement_authoring_verbs.contains("fix"));
        assert!(p.measurement_execution_verbs.contains("run"));
        assert!(p.measurement_runner_prefixes.contains("npm"));
        assert!(p.measurement_negation_words.contains("not"));
        assert!(p.measurement_negation_words.contains("t"));
        assert!(p.measurement_authoring_verbs.contains("touch"));
        assert!(p
            .measurement_authoring_verbs
            .is_disjoint(&p.measurement_execution_verbs));
        assert!(p
            .measurement_negation_words
            .is_disjoint(&p.measurement_authoring_verbs));
        assert_eq!(
            p.measurement_harness_directory_paths,
            vec![".github/workflows".to_string()]
        );
        assert_eq!(p.evaluator_materialisation_min_paths, 8);
        assert_eq!(p.evaluator_materialisation_measurement_divisor, 4);
        assert_eq!(p.evaluator_materialisation_burst_secs, 120);
        assert_eq!(
            p.evaluator_checkout_root_markers,
            HashSet::from([".git".to_string()])
        );
        assert_eq!(p.evaluator_session_attribution_slack_secs, 300);
        assert_eq!(p.fim_observation_lag_secs, 10);
        assert_eq!(p.heartbeat_flow_max_average_payload_bytes, 64);
        assert_eq!(p.heartbeat_flow_max_outbound_bytes_per_min, 256);
        assert!(p
            .project_tool_config_files
            .iter()
            .any(|entry| entry == ".npmrc"));
        assert!(p
            .project_tool_config_files
            .iter()
            .any(|entry| entry == ".mcp.json"));
        assert!(p
            .project_tool_config_files
            .iter()
            .all(|entry| !entry.starts_with('/') && !entry.contains('\\')));
        assert!(p
            .ssh_client_state_files
            .iter()
            .any(|path| path == "~/.ssh/known_hosts"));
        assert!(p.ssh_client_state_files.iter().all(|path| !path
            .rsplit('/')
            .next()
            .unwrap_or("")
            .starts_with("id_")));
        assert!(p.git_ssh_parent_process_names.contains("git"));
        assert!(p.git_ssh_remote_commands.contains("git-upload-pack"));
        assert!(p.git_ssh_remote_commands.contains("git-receive-pack"));
        assert!(is_credential_cache_sqlite_sidecar(
            "/Users/u/.aws/cli/cache/session.db-wal"
        ));
        assert!(is_credential_cache_sqlite_sidecar(
            r"C:\Users\u\.aws\cli\cache\session.db-shm"
        ));
        assert!(!is_credential_cache_sqlite_sidecar(
            "/Users/u/.aws/cli/cache/0123abcd.json"
        ));
        assert!(!is_credential_cache_sqlite_sidecar(
            "/Users/u/.aws/credentials"
        ));
        assert_eq!(
            agent_harness_temp_root_agent("claude-501").as_deref(),
            Some("claude_code")
        );
        assert_eq!(agent_harness_temp_root_agent("claudette"), None);
    }

    /// A runtime is known under the names a system gives one of its versions,
    /// and no other program takes a runtime's name from it.
    #[test]
    fn a_runtime_is_read_from_the_name_of_one_version() {
        for (name, stem, runtime) in [
            ("node", "node", None),
            ("node-22", "node", Some("node")),
            ("node22", "node", Some("node")),
            ("python3.12", "python", Some("python")),
            ("python-3.12.exe", "python", Some("python")),
            ("ts-node", "ts-node", None),
            ("tool-1.0.122", "tool", None),
            ("tool-", "tool-", None),
            ("22", "", None),
            ("-22", "", None),
        ] {
            assert_eq!(script_runtime_stem(name), stem, "{name}");
            assert_eq!(versioned_runtime(name), runtime, "{name}");
        }
        let node = inline_code_interpreter("/usr/bin/node-22").expect("node");
        assert!(node.names.iter().any(|name| name == "node"));
    }

    /// Runtime and dependency-tree lists load lowercased; the marker order
    /// is kept (the first match is reported).
    #[test]
    fn test_runtime_and_dependency_tree_lists() {
        let p = params_from_edited_snapshot(|value| {
            value["script_runtime_basenames"] = serde_json::json!(["Python", ""]);
            value["dependency_tree_markers"] =
                serde_json::json!(["\\Node_Modules\\", "/site-packages/", ""]);
            value["package_manager_runtimes"] = serde_json::json!(["NPM"]);
            value["install_artifact_basenames"] = serde_json::json!(["Cargo.lock"]);
        });
        assert_eq!(
            p.script_runtime_basenames,
            HashSet::from(["python".to_string()])
        );
        assert_eq!(
            p.dependency_tree_markers,
            vec!["/node_modules/".to_string(), "/site-packages/".to_string()]
        );
        assert_eq!(
            p.package_manager_runtimes,
            HashSet::from(["npm".to_string()])
        );
        assert_eq!(
            p.install_artifact_basenames,
            HashSet::from(["cargo.lock".to_string()])
        );
        assert!(is_script_runtime_basename("osascript"));
        assert!(!is_script_runtime_basename("slack"));
        assert_eq!(
            dependency_tree_markers().first().map(String::as_str),
            Some("/node_modules/")
        );
        assert!(is_package_manager_runtime_name("cargo"));
        assert!(!is_package_manager_runtime_name("bash"));
        assert!(is_install_artifact_basename("go.sum"));
        assert!(!is_install_artifact_basename(".bashrc"));
    }

    /// Dev-tree markers are on-disk names: trimmed, case kept, empty list
    /// entries dropped. Code-module suffixes load lowercased.
    #[test]
    fn test_dev_tree_markers_keep_their_case() {
        let p = params_from_edited_snapshot(|value| {
            value["dev_tree_markers"]["swiftpm_manifest_file"] =
                serde_json::json!(" Package.swift ");
            value["dev_tree_markers"]["bazel_workspace_files"] =
                serde_json::json!(["MODULE.bazel", " "]);
            value["code_module_suffixes"] = serde_json::json!([".PSM1", ""]);
        });
        assert_eq!(p.dev_tree_markers.swiftpm_manifest_file, "Package.swift");
        assert_eq!(
            p.dev_tree_markers.bazel_workspace_files,
            vec!["MODULE.bazel"]
        );
        assert_eq!(p.code_module_suffixes, vec![".psm1"]);
        let shipped = dev_tree_markers();
        assert_eq!(shipped.cmake_cache_file, "CMakeCache.txt");
        // FP-CI-22: cargo's build-script layout, inside cargo install's target;
        // FP-CI-31: the script's name in cargo's new build-dir layout (stable
        // 1.100, `build/<pkg>/<hash>/out/build_script_build`).
        assert_eq!(shipped.cargo_build_directory, "build");
        assert_eq!(shipped.cargo_install_directory_prefix, "cargo-install");
        // The manager that drives a `cargo install` target, exactly these
        // two names: another name is another program whose registry
        // downloads would read through (values pinned).
        assert_eq!(
            shipped.cargo_install_manager_basenames,
            vec!["cargo".to_string(), "cargo.exe".to_string()]
        );
        for name in [
            "build-script-build",
            "build-script-build.exe",
            "build_script_build",
            "build_script_build.exe",
        ] {
            assert!(
                shipped
                    .cargo_build_script_basenames
                    .iter()
                    .any(|n| n == name),
                "{name}"
            );
        }
        assert_eq!(shipped.venv_config_file, "pyvenv.cfg");
        assert!(shipped
            .venv_interpreter_directories
            .iter()
            .any(|name| name == "Scripts"));
        assert!(shipped
            .venv_interpreter_directories
            .iter()
            .any(|name| name == "bin"));
        assert!(shipped
            .venv_library_directories
            .iter()
            .any(|name| name.eq_ignore_ascii_case("lib")));
        assert_eq!(shipped.venv_package_directories, vec!["site-packages"]);
        assert!(code_module_suffixes()
            .iter()
            .any(|suffix| suffix == ".plist"));
    }

    /// Catalog label classes load lowercased and do not overlap.
    #[test]
    fn test_catalog_label_classes() {
        let p = params_from_edited_snapshot(|value| {
            value["sensitive_material_labels"] = serde_json::json!(["SSH", ""]);
            value["agent_instruction_labels"] = serde_json::json!(["Instruction"]);
        });
        assert_eq!(
            p.sensitive_material_labels,
            HashSet::from(["ssh".to_string()])
        );
        assert_eq!(
            p.agent_instruction_labels,
            HashSet::from(["instruction".to_string()])
        );
        assert!(is_sensitive_material_label("keychain"));
        assert!(!is_sensitive_material_label("env"));
        assert!(is_agent_instruction_label("claude"));
        assert!(!is_agent_instruction_label("ssh"));
        assert!(sensitive_material_labels()
            .iter()
            .all(|label| !is_agent_instruction_label(label)));
        assert!(sensitive_material_labels().windows(2).all(|w| w[0] < w[1]));
    }

    /// Control-config suffixes load lowercased with `/` separators; an
    /// empty suffix (it would match every path) is dropped.
    #[test]
    fn test_agent_control_config_path_suffixes() {
        let p = params_from_edited_snapshot(|value| {
            value["agent_control_config_path_suffixes"] =
                serde_json::json!({"codex": ["\\.Codex\\config.toml", ""]});
        });
        assert_eq!(
            p.agent_control_config_path_suffixes,
            BTreeMap::from([("codex".to_string(), vec!["/.codex/config.toml".to_string()])])
        );
        let shipped = agent_control_config_path_suffixes();
        assert!(shipped["claude_code"].contains(&"/.claude/settings.json".to_string()));
        assert!(shipped
            .values()
            .flatten()
            .all(|suffix| suffix.starts_with('/')));
    }

    #[test]
    fn test_publisher_org_stop_tokens() {
        let p = params_from_edited_snapshot(|value| {
            value["publisher_org_stop_tokens"] = serde_json::json!(["LLC", " "]);
        });
        assert_eq!(
            p.publisher_org_stop_tokens,
            HashSet::from(["llc".to_string()])
        );
        assert!(is_publisher_org_stop_token("developer"));
        assert!(!is_publisher_org_stop_token("google"));
        assert!(publisher_org_min_token_len() > 0);
    }

    /// The temp model loads lowercased with `/` separators; empty list
    /// entries are dropped.
    #[test]
    fn test_os_temp_roots_are_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["os_temp_roots"]["windows_user_temp_marker"] =
                serde_json::json!("\\AppData\\Local\\Temp\\");
            value["os_temp_roots"]["posix_temp_roots"] = serde_json::json!(["/TMP/", ""]);
            value["os_temp_roots"]["macos_per_user_temp_leaf"] = serde_json::json!("T");
            value["temp_scratch_name"]["prefix"] = serde_json::json!("TMP");
            value["windows_temp_powershell_stub"]["name_suffix"] = serde_json::json!(".PS1");
        });
        assert_eq!(
            p.os_temp_roots.windows_user_temp_marker,
            "/appdata/local/temp/"
        );
        assert_eq!(p.os_temp_roots.posix_temp_roots, vec!["/tmp/"]);
        assert_eq!(p.os_temp_roots.macos_per_user_temp_leaf, "t");
        assert_eq!(p.temp_scratch_name.prefix, "tmp");
        assert_eq!(p.windows_temp_powershell_stub.name_suffix, ".ps1");
        let shipped = os_temp_roots();
        assert_eq!(shipped.windows_system_temp_marker, "/windows/temp/");
        assert!(shipped
            .posix_temp_roots
            .contains(&"/private/var/tmp/".to_string()));
        assert!(temp_scratch_name().min_token_len > 0);
    }

    /// The lock-store bounds load lowercased with `/` separators; an entry
    /// that names no path component is dropped. The shipped snapshot bounds
    /// the homes, the volumes and the shared application-data roots of every
    /// desktop platform.
    #[test]
    fn test_ownership_lock_store_bounds_are_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["ownership_lock_store_bounds"]["root_parent_directories"] =
                serde_json::json!(["/Users/", " ", "/"]);
            value["ownership_lock_store_bounds"]["volume_parent_directories"] =
                serde_json::json!(["/Media/*/", "", "\\Volumes\\"]);
            value["ownership_lock_store_bounds"]["shared_data_roots"] =
                serde_json::json!(["\\AppData\\Roaming\\", "//"]);
        });
        assert_eq!(
            p.ownership_lock_store_bounds.root_parent_directories,
            vec!["/users/"]
        );
        assert_eq!(
            p.ownership_lock_store_bounds.volume_parent_directories,
            vec!["/media/*/", "/volumes/"]
        );
        assert_eq!(
            p.ownership_lock_store_bounds.shared_data_roots,
            vec!["/appdata/roaming/"]
        );
        let shipped = ownership_lock_store_bounds();
        for parent in ["/users/", "/home/", "/run/user/"] {
            assert!(
                shipped
                    .root_parent_directories
                    .contains(&parent.to_string()),
                "{parent}"
            );
        }
        for parent in ["/volumes/", "/mnt/", "/media/*/"] {
            assert!(
                shipped
                    .volume_parent_directories
                    .contains(&parent.to_string()),
                "{parent}"
            );
        }
        for root in ["/root/", "/dev/shm/"] {
            assert!(
                shipped.root_directories.contains(&root.to_string()),
                "{root}"
            );
        }
        for root in [
            "/library/application support/",
            "/library/application support/google/",
            "/programdata/microsoft/",
            "/library/containers/",
            "/library/group containers/",
            "/library/caches/",
            "/library/preferences/",
            "/appdata/roaming/",
            "/appdata/local/",
            "/appdata/locallow/",
            "/programdata/",
            "/.config/",
            "/.local/share/",
            "/.cache/",
            "/.var/app/",
        ] {
            assert!(
                shipped.shared_data_roots.contains(&root.to_string()),
                "{root}"
            );
        }
    }

    /// Every claimed root a path lies in is returned, in list order: a path
    /// inside two claimed roots belongs to both. The first-match accessor
    /// returns only the earlier one.
    #[test]
    fn test_claimed_app_data_root_owner_lists_returns_every_claim() {
        let nested = "/home/u/.mozilla/firefox/x/.config/google-chrome/Default/Cookies";
        let lists = claimed_app_data_root_owner_lists(nested);
        assert_eq!(lists.len(), 2, "{lists:?}");
        assert!(lists
            .iter()
            .any(|owners| owners.contains(&"firefox".to_string())));
        assert!(lists
            .iter()
            .any(|owners| owners.contains(&"google-chrome-stable".to_string())));
        assert_eq!(claimed_app_data_root_owners(nested).as_ref(), lists.first());
        assert!(claimed_app_data_root_owner_lists("/home/u/.config/app/Cookies").is_empty());
        // The browsers' other channels, claimed once each by their publisher.
        for (path, owner) in [
            (
                "/Users/u/Library/Application Support/Google/Chrome Dev/Default/Cookies",
                "eqhxz8m8av",
            ),
            (
                r"C:\Users\u\AppData\Local\Vivaldi\User Data\Default\Network\Cookies",
                "vivaldi technologies",
            ),
            (
                "/home/u/.config/microsoft-edge-dev/Default/Cookies",
                "microsoft-edge-dev",
            ),
        ] {
            assert_eq!(
                claimed_app_data_root_owner_lists(path),
                vec![vec![owner.to_string()]],
                "{path}"
            );
        }
        // Safari's sandbox container is claimed as a whole, by the platform.
        assert_eq!(
            claimed_app_data_root_owner_lists(
                "/Users/u/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"
            ),
            vec![vec!["platform".to_string()]]
        );
    }

    /// The Burn layout loads lowercased and trimmed; a staging directory that
    /// is empty or not one path segment is dropped. The shipped snapshot
    /// carries the three Burn staging directories and the log shape.
    #[test]
    fn test_wix_burn_layout_is_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["wix_burn_layout"]["staging_directories"] =
                serde_json::json!([" .CR ", "", "a/b", "c\\d", ".be"]);
            value["wix_burn_layout"]["log_extension"] = serde_json::json!(".LOG");
            value["wix_burn_layout"]["delete_on_reboot_prefix"] = serde_json::json!(" DEL");
        });
        assert_eq!(p.wix_burn_layout.staging_directories, vec![".cr", ".be"]);
        assert_eq!(p.wix_burn_layout.log_extension, ".log");
        assert_eq!(p.wix_burn_layout.delete_on_reboot_prefix, "del");

        let shipped = params_from_edited_snapshot(|_| {}).wix_burn_layout;
        for directory in [".ba", ".be", ".cr"] {
            assert!(
                shipped.staging_directories.iter().any(|d| d == directory),
                "shipped Burn staging directories lack {directory}"
            );
        }
        assert_eq!(shipped.log_extension, ".log");
        assert!(shipped
            .elevated_log_suffix
            .ends_with(&shipped.log_extension));
        assert!(shipped.log_timestamp_digits > 0 && shipped.package_log_index_digits > 0);
        assert!(!shipped.delete_on_reboot_prefix.is_empty());
        assert!(!shipped.delete_on_reboot_suffix.is_empty());
    }

    /// The layout folder's name wrapping, the engine directories
    /// and the executable extensions load trimmed and lowercased, with empty
    /// entries and multi-segment directories dropped. The shipped snapshot
    /// wraps the GUID in braces, keeps the engine copies in `.be` and `.cr`
    /// (both staging directories) and names `.exe` an executable.
    #[test]
    fn test_wix_burn_layout_folder_and_executables_are_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["wix_burn_layout"]["engine_directories"] =
                serde_json::json!([" .CR ", "", "x/.be", ".BE"]);
            value["wix_burn_layout"]["executable_extensions"] =
                serde_json::json!([" .EXE ", "", ".Ps1"]);
            value["wix_burn_layout"]["folder_prefix"] = serde_json::json!(" { ");
        });
        assert_eq!(p.wix_burn_layout.engine_directories, vec![".cr", ".be"]);
        assert_eq!(
            p.wix_burn_layout.executable_extensions,
            vec![".exe", ".ps1"]
        );
        assert_eq!(p.wix_burn_layout.folder_prefix, "{");

        let shipped = params_from_edited_snapshot(|_| {}).wix_burn_layout;
        assert_eq!(
            (
                shipped.folder_prefix.as_str(),
                shipped.folder_suffix.as_str()
            ),
            ("{", "}")
        );
        for directory in [".be", ".cr"] {
            assert!(shipped.engine_directories.iter().any(|d| d == directory));
        }
        for directory in &shipped.engine_directories {
            assert!(
                shipped.staging_directories.contains(directory),
                "engine directory {directory} is not a staging directory"
            );
        }
        assert!(!shipped.engine_directories.iter().any(|d| d == ".ba"));
        assert!(shipped.executable_extensions.iter().any(|e| e == ".exe"));
        assert!(!shipped.executable_extensions.iter().any(|e| e == ".dll"));
        // The bound covers a python.org bundle (about 25 MiB) and stays a
        // bounded read.
        assert!(shipped.executable_hash_max_bytes >= 32 * 1024 * 1024);
        assert!(shipped.executable_hash_max_bytes <= 1024 * 1024 * 1024);
        // The other file types Windows can start are programs too.
        for extension in [".cpl", ".wsf", ".jse", ".lnk", ".psm1", ".msi", ".ps1"] {
            assert!(
                shipped.executable_extensions.iter().any(|e| e == extension),
                "{extension}"
            );
        }
        // The measurement's budget: within the validator's bounds, and well
        // under the life of a layout with the reader's slack added.
        assert!((1..=120).contains(&shipped.executable_hash_looks));
        assert!((50..=10_000).contains(&shipped.executable_hash_look_interval_ms));
        assert!(shipped.executable_hash_read_slack_ms <= 30_000);
        assert!(
            u64::from(shipped.executable_hash_looks) * shipped.executable_hash_look_interval_ms
                + shipped.executable_hash_read_slack_ms
                <= 20_000
        );
        // The parent's fetch read through began at most this long before
        // the writer started. It covers an installer's own fetch-and-run
        // (about a minute) and stays minutes, not a session opened hours
        // earlier. Pinned; the validator bounds a publication to 600 s.
        assert_eq!(shipped.parent_fetch_max_age_secs, 300);
        // And at least this long before the kernel created the writer: what is
        // started while a download still runs is not its result. Pinned; the
        // validator refuses a publication below it.
        assert_eq!(shipped.parent_fetch_start_margin_ms, Some(250));
        // A publication without the value is still one: the order is then read
        // as it was before it.
        let without = params_from_edited_snapshot(|value| {
            let layout = value["wix_burn_layout"].as_object_mut();
            layout.unwrap().remove("parent_fetch_start_margin_ms");
        });
        assert_eq!(without.wix_burn_layout.parent_fetch_start_margin_ms, None);
        // FP-WIN-58: a WiX Burn bundle rewrites at most 24 bytes of the
        // engine it copies into its clean room (the checksum, the
        // certificate table entry, the three original-signature fields of
        // its section). Pinned; the validator bounds a publication to 64.
        assert_eq!(shipped.engine_copy_max_patched_bytes, 24);
    }

    /// The OS's program directories load lowercased with `/`
    /// separators; an entry that is not a directory below a drive's root, or
    /// is that root itself, is dropped. The shipped snapshot names the
    /// Windows directory as a whole, not only System32 and SysWOW64.
    #[test]
    fn test_wix_burn_layout_os_program_roots_are_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["wix_burn_layout"]["os_program_roots"] = serde_json::json!([
                " \\Windows\\ ",
                "/",
                "",
                "windows/",
                "c:/windows/",
                "/Apps/"
            ]);
        });
        assert_eq!(
            p.wix_burn_layout.os_program_roots,
            vec!["/windows/", "/apps/"]
        );

        let shipped = params_from_edited_snapshot(|_| {}).wix_burn_layout;
        assert!(
            shipped
                .os_program_roots
                .iter()
                .any(|root| root == "/windows/"),
            "{:?}",
            shipped.os_program_roots
        );
    }

    /// The destination history's shipped values, and its normalization:
    /// lists lowercased and trimmed with empty entries dropped, numeric
    /// values held at the validator's lower bounds whatever a publish says.
    #[test]
    fn test_destination_history_is_normalized() {
        let shipped = destination_history();
        assert!(
            !shipped.established_enabled,
            "published off: the values are recorded and counted only"
        );
        assert_eq!(shipped.established_min_distinct_days, 3);
        assert_eq!(shipped.established_min_age_hours, 72);
        assert_eq!(shipped.established_max_idle_days, 7);
        assert_eq!(shipped.established_window_days, 14);
        assert_eq!(shipped.new_destination_window_minutes, 15);
        assert_eq!(shipped.identity_maturity_minutes, 60);
        assert_eq!(shipped.identity_retention_days, 7);
        assert_eq!(shipped.max_destinations_per_identity, 256);
        assert_eq!(shipped.max_identities, 2048);
        assert_eq!(shipped.established_min_clean_share_percent, 75);
        assert_eq!(shipped.max_standing_destinations_per_identity, 64);
        assert_eq!(shipped.max_standing_records, 4096);
        assert_eq!(
            shipped.registrable_domain_second_level_labels,
            vec!["ac", "co", "com", "edu", "gov", "net", "org"]
        );
        assert!(shipped
            .rpc_provider_suffixes
            .contains(&"helius-rpc.com".to_string()));
        assert!(shipped
            .browser_process_names
            .contains(&"safari".to_string()));
        assert!(shipped
            .browser_process_name_prefixes
            .contains(&"google chrome".to_string()));
        for prefix in ["/dev/", "/proc/", "\\\\.\\", "\\\\?\\", "\\\\"] {
            assert!(
                shipped
                    .standing_refused_program_prefixes
                    .contains(&prefix.to_string()),
                "{prefix}"
            );
        }

        let p = params_from_edited_snapshot(|value| {
            let history = &mut value["destination_history"];
            history["established_min_distinct_days"] = serde_json::json!(1);
            history["established_min_age_hours"] = serde_json::json!(1);
            history["established_max_idle_days"] = serde_json::json!(0);
            history["established_window_days"] = serde_json::json!(1);
            history["max_identities"] = serde_json::json!(0);
            history["established_min_clean_share_percent"] = serde_json::json!(10);
            history["max_standing_destinations_per_identity"] = serde_json::json!(0);
            history["max_standing_records"] = serde_json::json!(0);
            history["rpc_provider_suffixes"] = serde_json::json!([" .Helius-RPC.com. ", ""]);
            history["browser_process_names"] = serde_json::json!([" Safari ", " "]);
            history["browser_process_name_prefixes"] = serde_json::json!(["Google Chrome", ""]);
            history["standing_refused_program_prefixes"] = serde_json::json!([" /DEV/ ", ""]);
        });
        let history = p.destination_history;
        assert_eq!(history.established_min_distinct_days, 2);
        assert_eq!(history.established_min_age_hours, 24);
        assert_eq!(history.established_max_idle_days, 1);
        assert_eq!(history.established_window_days, 2);
        assert_eq!(history.max_identities, 1);
        assert_eq!(history.established_min_clean_share_percent, 50);
        assert_eq!(history.max_standing_destinations_per_identity, 1);
        assert_eq!(history.max_standing_records, 1);
        assert_eq!(history.rpc_provider_suffixes, vec!["helius-rpc.com"]);
        assert_eq!(history.browser_process_names, vec!["safari"]);
        assert_eq!(history.browser_process_name_prefixes, vec!["google chrome"]);
        assert_eq!(history.standing_refused_program_prefixes, vec!["/dev/"]);
        // And the upper bounds.
        let p = params_from_edited_snapshot(|value| {
            let history = &mut value["destination_history"];
            history["established_window_days"] = serde_json::json!(400);
            history["established_max_idle_days"] = serde_json::json!(400);
            history["established_min_age_hours"] = serde_json::json!(100_000);
            history["max_standing_destinations_per_identity"] = serde_json::json!(1_000_000);
            history["max_standing_records"] = serde_json::json!(1_000_000_000u64);
        });
        let history = p.destination_history;
        assert_eq!(history.established_window_days, 60);
        assert_eq!(history.established_max_idle_days, 60);
        assert_eq!(history.established_min_age_hours, 60 * 24);
        assert_eq!(history.max_standing_destinations_per_identity, 1024);
        assert_eq!(history.max_standing_records, 16_384);
    }

    #[test]
    fn test_detector_thresholds_are_loaded() {
        assert!(memory_scrape_read_enumeration_min_distinct_targets() > 1);
        assert!(memory_scrape_per_invocation_min_hex_run() > 0);
        assert!(relay_min_credential_classes() > 0);
        assert!(shared_infrastructure_min_local_processes() > 0);
    }

    /// The divergence infrastructure classes, read through the accessor the
    /// divergence engine reads: exact hosts, dotted suffixes, exact and
    /// numbered first labels, each on its own ports only (G-39 negatives
    /// kept).
    #[test]
    fn test_divergence_infrastructure_endpoints() {
        let infra = is_divergence_infrastructure_endpoint;
        // DNS resolvers: 53, 853, 443 only.
        assert!(infra("1.1.1.1", 53));
        assert!(infra("dns.google", 853));
        assert!(infra("one.one.one.one", 443));
        assert!(!infra("8.8.8.8", 80));
        assert!(!infra("dns.google", 80));
        assert!(!infra("1.1.1.3", 53));
        // Time sync: 123 only; exact names and the NTP pool suffix.
        assert!(infra("time.apple.com", 123));
        assert!(infra("pool.ntp.org", 123));
        assert!(infra("2.pool.ntp.org", 123));
        assert!(!infra("time.apple.com", 443));
        assert!(!infra("time.attacker.example", 123));
        assert!(!infra("ntp.attacker.example", 123));
        assert!(!infra("evilpool.ntp.org", 123));
        // Certificate revocation: 80, 443; `ocsp`, `crl` + digits, lencr.
        assert!(infra("ocsp.digicert.com", 80));
        assert!(infra("crl3.digicert.com", 80));
        assert!(infra("crl.globalsign.com", 443));
        assert!(infra("r3.o.lencr.org", 80));
        assert!(infra("x1.c.lencr.org", 443));
        assert!(!infra("ocsp.digicert.com", 123));
        assert!(!infra("myocsp.attacker.example", 443));
        assert!(!infra("crlx.attacker.example", 443));
        assert!(!infra("crl-sync.attacker.example", 443));
        assert!(!infra("crl3x.attacker.example", 443));
        assert!(!infra("o.lencr.org.attacker.example", 80));
        // Connectivity probes: 80, 443.
        assert!(infra("captive.apple.com", 80));
        assert!(infra("www.msftconnecttest.com", 443));
        assert!(!infra("captive.apple.com", 53));
        assert!(!infra("captive.apple.com.attacker.example", 80));
        // OS update: 80, 443; exact names and the Windows Update suffix.
        assert!(infra("download.windowsupdate.com", 443));
        assert!(infra("ctldl.windowsupdate.com", 80));
        assert!(infra("swcdn.apple.com", 443));
        assert!(!infra("evilwindowsupdate.com", 443));
        assert!(!infra("windowsupdate.com.attacker.example", 443));
        assert!(!infra("swcdn.apple.com", 8443));
        // Toolchain telemetry: MSVC vctip.exe on 443 only.
        assert!(infra("telemetry.visualstudio.microsoft.com", 443));
        assert!(infra("TELEMETRY.VisualStudio.Microsoft.com.", 443));
        assert!(!infra("telemetry.visualstudio.microsoft.com", 80));
        assert!(!infra("telemetry.visualstudio.microsoft.com", 8443));
        assert!(!infra(
            "telemetry.visualstudio.microsoft.com.attacker.example",
            443
        ));
        assert!(!infra("x.telemetry.visualstudio.microsoft.com", 443));
        assert!(!infra("visualstudio.microsoft.com", 443));
        // Nothing else.
        assert!(!infra("", 443));
        assert!(!infra("registry.npmjs.org", 443));
        assert!(!infra("203.0.113.44", 443));
    }

    /// Classes load lowercase and trimmed; a suffix keeps its leading dot even
    /// when published without one, and an empty entry (an empty numbered
    /// prefix would cover every IPv4 first octet) is dropped. A class missing
    /// a field fails the parse (born complete).
    #[test]
    fn test_python_tempfile_name_is_pythons() {
        let shape = python_tempfile_name();
        assert_eq!(shape.prefix, "tmp");
        assert_eq!(shape.random_len, 8);
        assert!(shape.alphabet.contains('_') && shape.alphabet.contains('0'));
        assert!(!shape.alphabet.chars().any(|c| c.is_ascii_uppercase()));
    }

    #[test]
    fn test_wallet_key_env_name() {
        for name in [
            "SOLANA_PRIVATE_KEY",
            "SOLANA_KEYPAIR",
            "ETH_PRIVATE_KEY",
            "WALLET_MNEMONIC",
            "ANCHOR_WALLET",
            "solana_private_key",
        ] {
            assert!(is_wallet_key_env_name(name), "{name}");
        }
        for name in [
            "PRIVATE_KEY",
            "SECRET",
            "API_KEY",
            "TOKEN",
            "SOLANA_RPC_URL",
            "MY_SOLANA_PRIVATE_KEY",
            "SOLANA_PRIVATE_KEY_PATH",
            "",
        ] {
            assert!(!is_wallet_key_env_name(name), "{name}");
        }
    }

    #[test]
    fn test_agent_harness_temp_file_name() {
        assert!(is_agent_harness_temp_file_name("claude-891e-cwd"));
        assert!(is_agent_harness_temp_file_name("CLAUDE-A0F3-CWD"));
        for name in [
            "claude-891-cwd",
            "claude-891ef-cwd",
            "claude-89xz-cwd",
            "claude-891e-cwd.sh",
            "claude-891e",
            "evil-891e-cwd",
        ] {
            assert!(!is_agent_harness_temp_file_name(name), "{name}");
        }
    }

    #[test]
    fn test_agent_harness_output_capture_layout() {
        // FP lab 2026-10-06, Windows and the macOS shape of the same file.
        assert!(is_agent_harness_output_capture(
            r"C:\Users\frank\AppData\Local\Temp\claude\C--Users-frank-ws\4d0a361b-8166\tasks\bw6l06abk.output"
        ));
        assert!(is_agent_harness_output_capture(
            "/private/tmp/claude-501/-Users-alex-src-app/60ebf757/tasks/b0wp6imft.output"
        ));
        assert!(is_agent_harness_output_capture(
            "/tmp/claude-1000/-home-u-repo/0e2f/tasks/a1.output"
        ));
        // The layout, not a substring: other depths, names and suffixes miss.
        for path in [
            "/private/tmp/claude-501/p/tasks/b0.output",
            "/private/tmp/claude-501/p/s/x/tasks/b0.output",
            "/private/tmp/claude-501/p/s/tasks/b0.sh",
            "/private/tmp/claude-501/p/s/scratchpad/b0.output",
            "/private/tmp/claudette/p/s/tasks/b0.output",
            "/private/tmp/claude-/p/s/tasks/b0.output",
            "/private/tmp/claude-501/p/s/tasks/.output",
            "/home/u/tasks/b0.output",
        ] {
            assert!(!is_agent_harness_output_capture(path), "{path}");
        }
    }

    #[test]
    fn test_divergence_infrastructure_endpoints_are_normalized() {
        let p = params_from_edited_snapshot(|value| {
            value["divergence_infrastructure_endpoints"] = serde_json::json!([{
                "class": " Toolchain_Telemetry ",
                "hosts": [" Telemetry.Example.COM. ", ""],
                "suffixes": ["Example.org", ".cdn.example.net.", " "],
                "first_labels": ["OCSP", ""],
                "numbered_first_labels": ["", " CRL "],
                "ports": [443],
            }]);
        });
        assert_eq!(
            p.divergence_infrastructure_endpoints,
            vec![DivergenceInfrastructureEndpointClassJSON {
                class: "toolchain_telemetry".to_string(),
                hosts: vec!["telemetry.example.com".to_string()],
                suffixes: vec![".example.org".to_string(), ".cdn.example.net".to_string()],
                first_labels: vec!["ocsp".to_string()],
                numbered_first_labels: vec!["crl".to_string()],
                ports: vec![443],
            }]
        );
        assert!(p
            .divergence_infrastructure_endpoints
            .iter()
            .all(|class| !class.ports.is_empty()));

        let mut value: serde_json::Value = serde_json::from_str(&CVE_DETECTION_PARAMS_DB)
            .expect("embedded snapshot is valid JSON");
        value["divergence_infrastructure_endpoints"][0]
            .as_object_mut()
            .expect("a class is an object")
            .remove("first_labels")
            .expect("the embedded classes carry every field");
        assert!(serde_json::from_value::<CveDetectionParamsJSON>(value).is_err());
    }

    /// The published params must parse with this code. A `FormatError` means
    /// they do not -- every client then keeps its embedded snapshot and
    /// ignores the published tuning -- so it fails the test like any other
    /// unexpected status instead of passing as a "transient" state: the
    /// release order publishes threatmodels first, so the published JSON
    /// carries every field the code on main reads.
    #[tokio::test]
    #[serial]
    #[ignore] // requires network access to GitHub
    async fn test_update_runs() {
        let status = update("main", false).await.expect("Update failed");
        assert!(
            matches!(
                status,
                UpdateStatus::Updated | UpdateStatus::NotUpdated | UpdateStatus::SkippedCustom
            ),
            "unexpected update status: {status:?}"
        );
    }

    /// The ssh class's own clients, by whole image path on each desktop
    /// platform's spelling; another class has none, a name alone or another
    /// path under the same directory is not one.
    #[test]
    #[serial]
    fn credential_native_client_images() {
        assert!(credential_native_client_image("ssh", "/usr/bin/ssh"));
        assert!(credential_native_client_image(
            "ssh",
            "C:\\Windows\\System32\\OpenSSH\\ssh.exe"
        ));
        assert!(credential_native_client_image("SSH", "/usr//bin/ssh"));
        assert!(!credential_native_client_image("ssh", "ssh"));
        assert!(!credential_native_client_image("ssh", "/usr/bin/scp"));
        assert!(!credential_native_client_image("ssh", "/tmp/usr/bin/ssh"));
        assert!(!credential_native_client_image(
            "ssh",
            "/usr/bin/ssh-keygen"
        ));
        assert!(!credential_native_client_image("aws", "/usr/bin/ssh"));
        assert!(!credential_native_client_image("kube", "/usr/bin/ssh"));
        assert!(!credential_native_client_image("ssh", ""));
    }

    /// The time-bounded writer join, the index download's shape, the inline
    /// command shells and the precommand wrappers, from the embedded
    /// snapshot.
    #[test]
    #[serial]
    fn writer_join_window_and_inline_command_shells() {
        assert_eq!(fim_writer_band_window_ms(), 300_000);
        assert_eq!(package_index_download_inbound_ratio(), 2);
        for shell in [
            "sh",
            "bash",
            "zsh",
            "/bin/zsh",
            "/usr/bin/BASH",
            "dash",
            "yash",
            "rbash",
            "oksh",
            "loksh",
            "posh",
            "hush",
        ] {
            assert_eq!(
                inline_command_shell_dialect(shell),
                Some(InlineShellDialect::Posix),
                "{shell}"
            );
        }
        assert_eq!(
            inline_command_shell_dialect("C:\\Windows\\System32\\cmd.exe"),
            Some(InlineShellDialect::Cmd)
        );
        for shell in ["powershell.exe", "pwsh"] {
            assert_eq!(
                inline_command_shell_dialect(shell),
                Some(InlineShellDialect::PowerShell),
                "{shell}"
            );
        }
        for program in ["python3", "ssh", "node", "", "eval", "timeout"] {
            assert_eq!(inline_command_shell_dialect(program), None, "{program}");
        }
        for (program, operands) in [
            ("timeout", WrapperOperands::Command),
            ("/opt/homebrew/bin/gtimeout", WrapperOperands::Command),
            ("/usr/bin/env", WrapperOperands::Command),
            ("SUDO", WrapperOperands::Command),
            ("wsl.exe", WrapperOperands::Command),
            ("su", WrapperOperands::None),
            ("watch", WrapperOperands::CommandLine),
        ] {
            let wrapper = precommand_wrapper(program).unwrap_or_else(|| panic!("{program}"));
            assert_eq!(wrapper.operands, operands, "{program}");
        }
        let timeout = precommand_wrapper("timeout").expect("timeout");
        assert_eq!(timeout.leading_operands, 1);
        assert!(timeout.value_options.iter().any(|option| option == "-s"));
        let su = precommand_wrapper("su").expect("su");
        assert!(su
            .command_string_options
            .iter()
            .any(|option| option == "-c"));
        for program in ["ssh", "bash", "python3", "", "eval", "curl"] {
            assert_eq!(precommand_wrapper(program), None, "{program}");
        }
        for (program, option, call) in [
            ("/usr/bin/python3.12", "-c", "system"),
            ("pypy3", "-c", "check_output"),
            ("perl5.34", "-e", "exec"),
            ("node.exe", "--eval", "execsync"),
            ("osascript", "-e", "do shell script"),
        ] {
            let entry = inline_code_interpreter(program).unwrap_or_else(|| panic!("{program}"));
            assert!(
                entry.code_options.iter().any(|listed| listed == option)
                    && entry.calls.iter().any(|listed| listed == call),
                "{program}"
            );
        }
        for program in ["bash", "ssh", "", "3.12", "pythonw-helper"] {
            assert_eq!(inline_code_interpreter(program), None, "{program}");
        }
        // Born complete: a snapshot without one of the keys, or a native
        // service without its clients, does not parse.
        for key in [
            "fim_writer_band_window_secs",
            "inline_command_shells",
            "precommand_wrappers",
            "inline_code_interpreters",
            "package_index_download_inbound_ratio",
        ] {
            let mut value: serde_json::Value =
                serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
            assert!(
                value.as_object_mut().unwrap().remove(key).is_some(),
                "{key}"
            );
            assert!(
                serde_json::from_value::<CveDetectionParamsJSON>(value).is_err(),
                "a snapshot without {key} must not parse"
            );
        }
        let mut value: serde_json::Value =
            serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
        assert!(value["credential_native_services"]["ssh"]
            .as_object_mut()
            .unwrap()
            .remove("client_images")
            .is_some());
        assert!(
            serde_json::from_value::<CveDetectionParamsJSON>(value).is_err(),
            "a native service without client_images must not parse"
        );
        let mut value: serde_json::Value =
            serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("valid JSON");
        assert!(value["credential_native_services"]["ssh"]
            .as_object_mut()
            .unwrap()
            .remove("client_argv")
            .is_some());
        assert!(
            serde_json::from_value::<CveDetectionParamsJSON>(value).is_err(),
            "a native service without client_argv must not parse"
        );
    }

    /// The ssh client's command-line grammar: its options with and without a
    /// value, the refused ones, the configuration option and keys, and the
    /// file-copy parents; another class reads none.
    #[test]
    #[serial]
    fn credential_native_client_argv_grammar() {
        let ssh = credential_native_client_argv("SSH").expect("ssh");
        for option in ["A", "F", "R"] {
            assert!(ssh.refused_options.iter().any(|o| o == option), "{option}");
        }
        for option in ["A", "t", "q", "N"] {
            assert!(ssh.flag_options.iter().any(|o| o == option), "{option}");
        }
        for option in ["o", "p", "i", "l", "L", "R", "F", "J"] {
            assert!(ssh.value_options.iter().any(|o| o == option), "{option}");
        }
        assert_eq!(ssh.config_option, "o");
        for key in [
            "forwardagent",
            "proxycommand",
            "localcommand",
            "permitlocalcommand",
            "remoteforward",
        ] {
            assert!(ssh.refused_config_keys.iter().any(|k| k == key), "{key}");
        }
        assert!(ssh.config_off_values.iter().any(|v| v == "no"));
        for parent in ["scp", "sftp", "rsync", "git"] {
            assert!(
                ssh.band_flow_parents.iter().any(|p| p == parent),
                "{parent}"
            );
        }
        let aws = credential_native_client_argv("aws").expect("aws");
        assert!(aws.flag_options.is_empty() && aws.value_options.is_empty());
        assert_eq!(credential_native_client_argv("kube"), None);
    }

    /// The tools that write what they were handed, by name whatever the
    /// directory or the case, and the endings of a program.
    #[test]
    #[serial]
    fn temp_write_tools_are_read_by_name_and_ending() {
        for tool in [
            "cat",
            "/bin/cat",
            "C:\\Program Files\\Git\\usr\\bin\\CAT.EXE",
            "gtee",
        ] {
            assert!(is_copying_tool(tool), "{tool}");
        }
        for tool in ["", "/", "catalog", "bobcat.exe", "C:\\cat\\app.exe", "curl"] {
            assert!(!is_copying_tool(tool), "{tool}");
        }
        assert!(is_system_downloader("C:\\Windows\\System32\\certutil.exe"));
        assert!(is_system_downloader("curl"));
        assert!(!is_system_downloader("C:\\Windows\\System32\\svchost.exe"));
        for file in [
            "C:\\Users\\u\\AppData\\Local\\Temp\\Update.EXE",
            "/tmp/a.dll",
            "x.ps1",
        ] {
            assert!(is_program_file(file), "{file}");
        }
        for file in [
            "/tmp/a.txt",
            "/tmp/exe",
            "/tmp/.exe",
            "/tmp/a.exe/log",
            "a.json",
        ] {
            assert!(!is_program_file(file), "{file}");
        }
    }

    /// The sign-in to a Git host: the lists the detector reads allow, so an
    /// option or a key that carries more than the client's own connection is
    /// not in them; names and paths load normalized.
    #[test]
    #[serial]
    fn git_host_ssh_sign_in_allows_the_clients_own_connection_only() {
        let form = git_host_ssh_sign_in();
        assert_eq!(form.account, "git");
        assert_eq!(form.admin_root_clients, vec!["git/usr/bin/ssh.exe"]);
        assert_eq!(form.config_option, "o");
        let options = [form.flag_options.clone(), form.value_options.clone()].concat();
        for option in ["T", "v", "i", "o", "p"] {
            assert!(options.iter().any(|o| o == option), "{option}");
        }
        for option in [
            "A", "D", "F", "J", "L", "M", "N", "O", "R", "S", "W", "f", "w",
        ] {
            assert!(!options.iter().any(|o| o == option), "{option}");
        }
        assert!(form.config_keys.iter().any(|k| k == "batchmode"));
        for key in [
            "controlmaster",
            "forwardagent",
            "hostname",
            "localcommand",
            "proxycommand",
            "proxyjump",
            "remotecommand",
        ] {
            assert!(!form.config_keys.iter().any(|k| k == key), "{key}");
        }
        assert!(form
            .hosts
            .iter()
            .any(|host| host.name == "github.com" && host.ports == [22]));
        assert!(form.max_outbound_bytes <= 8_192);

        let edited = params_from_edited_snapshot(|value| {
            value["git_host_ssh_sign_in"]["admin_root_clients"] =
                serde_json::json!(["\\Git\\usr\\bin\\SSH.exe", " "]);
            value["git_host_ssh_sign_in"]["hosts"] = serde_json::json!([
                { "name": " GitHub.com. ", "ports": [22], "as_numbers": [36459],
                  "shared_network": false, "answer_names": [" Edge.Example.NET", ""],
                  "addresses": [] },
                { "name": "", "ports": [22], "as_numbers": [36459],
                  "shared_network": false, "answer_names": [], "addresses": [] }
            ]);
        })
        .git_host_ssh_sign_in;
        assert_eq!(edited.admin_root_clients, vec!["git/usr/bin/ssh.exe"]);
        assert_eq!(edited.hosts.len(), 1);
        assert_eq!(edited.hosts[0].name, "github.com");
        assert_eq!(edited.hosts[0].answer_names, vec!["edge.example.net"]);
        // Only GitHub's network is its own; every other host needs its name.
        for host in &form.hosts {
            assert_eq!(
                host.shared_network,
                host.as_numbers != [36459],
                "{}",
                host.name
            );
        }
        // In a shared network the host is known by its own addresses.
        for (name, address, other) in [
            ("gitlab.com", "172.65.251.78", "172.65.251.79"),
            ("gitlab.com", "::ffff:172.65.251.78", "172.65.251.182"),
            ("altssh.gitlab.com", "172.65.251.182", "not an address"),
            ("bitbucket.org", "185.166.143.49", "203.0.113.40"),
            ("altssh.bitbucket.org", "104.192.142.46", "18.205.93.0"),
        ] {
            let host = form.hosts.iter().find(|host| host.name == name).unwrap();
            assert!(host.holds_address(address), "{name} {address}");
            assert!(!host.holds_address(other), "{name} {other}");
        }
        for name in ["github.com", "gitlab.com", "bitbucket.org"] {
            assert!(form.hosts.iter().any(|host| host.name == name), "{name}");
        }
    }

    /// A system service and its vendor: the names of the hosts where anybody
    /// can store or publish are not among those the vendor's own programs
    /// use, the ones other developers use too are bounded, and every list
    /// loads normalized.
    #[test]
    #[serial]
    fn platform_service_vendor_egress_names_the_vendors_own_services() {
        let egress = platform_service_vendor_egress();
        assert_eq!(egress.as_numbers, [714, 6185]);
        assert!((1..=65_536).contains(&egress.bounded_max_outbound_bytes));
        let names = [egress.hosts.clone(), egress.bounded_hosts.clone()].concat();
        for part in ["cvws", "icloud-content", "share", "testflight", "www."] {
            assert!(!names.iter().any(|name| name.contains(part)), "{part}");
        }
        assert!(!names.iter().any(|name| name == "mask.apple-dns.net"));
        for part in ["cloudkit", "gateway"] {
            assert!(!egress.hosts.iter().any(|name| name.contains(part)));
            assert!(egress.bounded_hosts.iter().any(|name| name.contains(part)));
        }
        for program in [
            "nsurlsessiond",
            "xpcproxy",
            "osaapplet",
            "legacyscreensaver",
        ] {
            assert!(
                egress.carrier_programs.iter().any(|name| name == program),
                "{program}"
            );
        }
        for marker in &egress.rewrite_markers {
            assert!(egress
                .store_markers
                .iter()
                .any(|store| marker.starts_with(store.as_str()) && marker != store));
        }
        assert!(egress
            .writable_roots
            .iter()
            .all(|root| root.starts_with('/') && root.ends_with('/')));

        let edited = params_from_edited_snapshot(|value| {
            value["platform_service_vendor_egress"] = serde_json::json!({
                "as_numbers": [714],
                "hosts": [" Setup.Example.NET ", ""],
                "bounded_hosts": ["API.Example.NET"],
                "bounded_max_outbound_bytes": 1024,
                "carrier_programs": ["XPCProxy"],
                "store_markers": ["/Library/Keychains/Login.keychain-db"],
                "rewrite_markers": ["/Library/Keychains/Login.keychain-db.sb-"],
                "writable_roots": [" /System/Library/Caches/ "],
            });
        })
        .platform_service_vendor_egress;
        assert_eq!(edited.hosts, ["setup.example.net"]);
        assert_eq!(edited.bounded_hosts, ["api.example.net"]);
        assert_eq!(edited.carrier_programs, ["xpcproxy"]);
        assert_eq!(
            edited.store_markers,
            ["/library/keychains/login.keychain-db"]
        );
        assert_eq!(
            edited.rewrite_markers,
            ["/library/keychains/login.keychain-db.sb-"]
        );
        assert_eq!(edited.writable_roots, ["/system/library/caches/"]);
    }

    /// `credential_native_services`: the secret-bearing files of a class and
    /// the destinations native to it, read from the embedded snapshot.
    #[test]
    #[serial]
    fn credential_native_service_files_and_destinations() {
        let applies = credential_native_service_file_applies;
        assert!(applies("ssh", "/Users/dev/.ssh/id_ed25519"));
        assert!(!applies("ssh", "/Users/dev/.ssh/config"));
        assert!(!applies("ssh", "/Users/dev/.ssh/known_hosts"));
        assert!(!applies("ssh", "/Users/dev/.ssh/id_ed25519.pub"));
        assert!(applies("aws", "/Users/dev/.aws/credentials"));
        assert!(applies(
            "aws",
            "C:\\Users\\dev\\.aws\\sso\\cache\\0a1b.json"
        ));
        assert!(!applies("aws", "/Users/dev/.aws/config"));
        assert!(applies("claude", "/Users/dev/.claude/.credentials.json"));
        assert!(!applies("claude", "/Users/dev/.claude/settings.json"));
        assert!(!applies("kube", "/Users/dev/.kube/config"), "unbound label");

        let native = |label: &str, port: u16, domain: &str| {
            credential_native_service_destination_matches(
                label,
                Some(port),
                Some(domain),
                None,
                DestinationNetwork::default(),
            )
        };
        assert!(native("ssh", 22, "github.com"));
        assert!(native("ssh", 443, "ssh.github.com"));
        assert!(!native("ssh", 443, "api.anthropic.com"));
        assert!(native("aws", 443, "sts.amazonaws.com"));
        assert!(!native("aws", 443, "files.example.net"));
        assert!(native("claude", 443, "api.anthropic.com"));
        assert!(!native("claude", 443, "files.example.net"));
        assert!(
            !native("kube", 443, "kubernetes.default.svc"),
            "unbound label"
        );
        assert!(credential_native_service_destination_matches(
            "aws",
            Some(443),
            None,
            Some("52.46.141.158"),
            listed_as("AMAZON-02 Amazon.com, Inc.")
        ));
    }

    /// An agent type's model-provider hosts: `host:port` entries cover the
    /// host and its subdomains on that port, a bare suffix every host under
    /// it, `asn:OWNER` the ASN owner.
    #[test]
    #[serial]
    fn agent_model_provider_destinations() {
        let matches = agent_model_provider_destination_matches;
        assert!(matches(
            "claude_code",
            Some(443),
            Some("api.anthropic.com"),
            None,
            DestinationNetwork::default()
        ));
        assert!(!matches(
            "claude_code",
            Some(80),
            Some("api.anthropic.com"),
            None,
            DestinationNetwork::default()
        ));
        assert!(matches(
            "claude_code",
            Some(443),
            Some("bedrock-runtime.eu-west-1.amazonaws.com"),
            None,
            DestinationNetwork::default()
        ));
        assert!(matches(
            "claude_code",
            Some(443),
            None,
            None,
            listed_as("ANTHROPIC PBC")
        ));
        assert!(!matches(
            "claude_code",
            Some(443),
            Some("files.example.net"),
            None,
            DestinationNetwork::default()
        ));
        assert!(!matches(
            "no_such_agent",
            Some(443),
            Some("api.anthropic.com"),
            None,
            DestinationNetwork::default()
        ));
    }

    fn embedded_params_value() -> serde_json::Value {
        serde_json::from_str(&CVE_DETECTION_PARAMS_DB).expect("embedded snapshot is valid JSON")
    }

    /// Removes the field a JSON pointer names (`/a/b`).
    fn remove_at(value: &mut serde_json::Value, pointer: &str) {
        let (parent, field) = pointer.rsplit_once('/').expect("a pointer");
        value
            .pointer_mut(parent)
            .and_then(serde_json::Value::as_object_mut)
            .expect("an object")
            .remove(field)
            .expect("the field exists");
    }

    /// The embedded snapshot is the build's own file: every entry of it must
    /// be readable by this build, so the client parse skips nothing. A
    /// build whose snapshot has an unreadable entry is a build defect.
    #[test]
    fn test_embedded_snapshot_parses_with_no_skipped_entry() {
        let params = params_from_published_json(&CVE_DETECTION_PARAMS_DB).expect("parses");
        assert!(
            params.skipped_entries.is_empty(),
            "{}",
            tolerant::describe(&params.skipped_entries)
        );
        assert!(build_fallback_params().skipped_entries.is_empty());
    }

    /// A relief list: an unreadable entry is skipped (it relieves nothing),
    /// the other entries of the list and the rest of the file apply, and the
    /// count names the list. A list of a struct several fields hold takes
    /// the class its holder gives.
    #[test]
    fn test_an_unreadable_relief_entry_is_skipped_and_the_others_apply() {
        let published = params_from_published_json(&CVE_DETECTION_PARAMS_DB).expect("parses");
        let mut value = embedded_params_value();
        remove_at(
            &mut value,
            "/app_self_temp_staging/windows/0/writer_path_patterns",
        );
        value["trusted_self_extracting_installers"]["windows"][1] =
            serde_json::json!({"basename": "wixstdba.exe"});
        value["routine_platform_asns"][0] = serde_json::json!(-1);
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");

        assert_eq!(
            params.app_self_temp_staging.windows.len(),
            published.app_self_temp_staging.windows.len() - 1
        );
        assert_eq!(
            params.app_self_temp_staging.windows[0].name,
            published.app_self_temp_staging.windows[1].name
        );
        assert_eq!(
            params.trusted_self_extracting_installers.windows,
            vec!["dismhost.exe".to_string()]
        );
        assert_eq!(
            params.routine_platform_asns.len(),
            published.routine_platform_asns.len() - 1
        );
        // The rest of the file applies.
        assert_eq!(
            params.secret_content_signatures.len(),
            published.secret_content_signatures.len()
        );
        assert_eq!(
            params.app_self_temp_staging.macos.len(),
            published.app_self_temp_staging.macos.len()
        );

        let count = |list: &str| tolerant::ListSkipCount {
            model: CVE_PARAMS_NAME.to_string(),
            list: list.to_string(),
            class: tolerant::ListClass::Relief,
            skipped: 1,
        };
        assert_eq!(
            tolerant::skip_counts(CVE_PARAMS_NAME, &params.skipped_entries),
            vec![
                count("app_self_temp_staging.windows"),
                count("routine_platform_asns"),
                count("trusted_self_extracting_installers.windows"),
            ]
        );
        let reasons: std::collections::BTreeMap<&str, (&str, &str)> = params
            .skipped_entries
            .iter()
            .map(|e| (e.list.as_str(), (e.entry.as_str(), e.reason.as_str())))
            .collect();
        assert_eq!(
            reasons["app_self_temp_staging.windows"],
            ("0", "missing field `writer_path_patterns`")
        );
        assert_eq!(
            reasons["trusted_self_extracting_installers.windows"],
            ("1", "invalid type, expected a string")
        );
        assert_eq!(
            reasons["routine_platform_asns"],
            ("0", "invalid value, expected u32")
        );
    }

    /// A detection list: an unreadable entry is skipped and counted as a
    /// detection entry lost, under the list's own path, whether the list
    /// carries the class or inherits it from its holder.
    #[test]
    fn test_an_unreadable_detection_entry_is_skipped_and_counted() {
        let mut value = embedded_params_value();
        value["cli_credential_cache_path_suffixes"][0] = serde_json::json!(["/.aws/credentials"]);
        value["platform_metadata_endpoints"]["linux"][2] = serde_json::json!(169);
        value["agent_control_config_path_suffixes"]["claude_code"] =
            serde_json::json!([{"suffix": "/.claude/settings.json"}]);
        let params = params_from_published_json(&value.to_string()).expect("the file is taken");
        let lists: Vec<(String, tolerant::ListClass, usize)> =
            tolerant::skip_counts(CVE_PARAMS_NAME, &params.skipped_entries)
                .into_iter()
                .map(|c| (c.list, c.class, c.skipped))
                .collect();
        assert_eq!(
            lists,
            vec![
                (
                    "agent_control_config_path_suffixes".to_string(),
                    tolerant::ListClass::Detection,
                    1
                ),
                (
                    "cli_credential_cache_path_suffixes".to_string(),
                    tolerant::ListClass::Detection,
                    1
                ),
                (
                    "platform_metadata_endpoints.linux".to_string(),
                    tolerant::ListClass::Detection,
                    1
                ),
            ]
        );
        assert!(!params
            .agent_control_config_path_suffixes
            .contains_key("claude_code"));
        let skipped_key = params
            .skipped_entries
            .iter()
            .find(|e| e.list == "agent_control_config_path_suffixes")
            .expect("recorded");
        assert_eq!(skipped_key.entry, "claude_code");
    }

    /// A guard list keeps the strict parse: one unreadable entry refuses the
    /// whole file, as before, so no relief is widened and no floor condition
    /// lost by an entry this build cannot read. A guard is a list whose
    /// entries narrow or veto a relief, hold the evidence floor, bound the
    /// host (a privacy prompt, a load), or whose empty value means "no
    /// restriction"; a list read both as detection and as one of these is a
    /// guard. So does a list of a struct held without a class, and a list
    /// left unclassified.
    #[test]
    fn test_an_unreadable_guard_entry_refuses_the_file() {
        type Edit = fn(&mut serde_json::Value);
        let edits: [(&str, Edit); 32] = [
            (
                "trusted_credential_helpers.*.leaf_trusted_dir_prefixes (empty = no restriction)",
                |v| {
                    v["trusted_credential_helpers"]["macos"]["leaf_trusted_dir_prefixes"][0] =
                        serde_json::json!({"prefix": "/system/library/"})
                },
            ),
            ("temp_installer_shell_names (relief and guard)", |v| {
                v["temp_installer_shell_names"][0] = serde_json::json!(1)
            }),
            (
                "measurement_authoring_verbs (grants, and prohibits negated)",
                |v| v["measurement_authoring_verbs"][0] = serde_json::json!(null),
            ),
            (
                "suspicious_parent_path_patterns (detection, veto, floor)",
                |v| v["suspicious_parent_path_patterns"][0] = serde_json::json!({"p": "/tmp/"}),
            ),
            ("credential_class_path_patterns (floor)", |v| {
                v["credential_class_path_patterns"][0] = serde_json::json!(2)
            }),
            ("system_binary_path_roots (floor)", |v| {
                v["system_binary_path_roots"][0] = serde_json::json!(3)
            }),
            ("wallet_key_env_names.prefixes (veto)", |v| {
                v["wallet_key_env_names"]["prefixes"][0] = serde_json::json!(["SOLANA"])
            }),
            (
                "secret_content_scan_excluded_path_patterns (host bound)",
                |v| v["secret_content_scan_excluded_path_patterns"][0] = serde_json::json!(4),
            ),
            ("secret_content_script_extensions (veto)", |v| {
                v["secret_content_script_extensions"][0] = serde_json::json!(5)
            }),
            ("measurement_test_directory_segments (veto)", |v| {
                v["measurement_test_directory_segments"][0] = serde_json::json!(6)
            }),
            ("sensitive_material_labels (veto)", |v| {
                v["sensitive_material_labels"][0] = serde_json::json!(7)
            }),
            ("system_binary_path_excludes", |v| {
                v["system_binary_path_excludes"][0] = serde_json::json!(7)
            }),
            ("owned_store_generic_tokens", |v| {
                v["owned_store_generic_tokens"][0] = serde_json::json!({"token": "app"})
            }),
            ("claimed_app_data_roots", |v| {
                remove_at(v, "/claimed_app_data_roots/0/owners")
            }),
            ("path_shapes", |v| {
                v["path_shapes"]["profile_layout_tokens"][0] = serde_json::json!(9)
            }),
            ("divergence_process_places", |v| {
                remove_at(v, "/divergence_process_places/trusted_tool_prefixes")
            }),
            ("credential_helper_platform_shapes", |v| {
                remove_at(v, "/credential_helper_platform_shapes/linux")
            }),
            ("claimed_browser_channel_roots", |v| {
                remove_at(v, "/claimed_browser_channel_roots/0/owners")
            }),
            ("ownership_lock_store_bounds", |v| {
                v["ownership_lock_store_bounds"]["shared_data_roots"][0] = serde_json::json!(null)
            }),
            ("adjudication_pinned_write_labels", |v| {
                v["adjudication_pinned_write_labels"][0] = serde_json::json!(false)
            }),
            ("credential_store_patterns (held without a class)", |v| {
                v["credential_store_patterns"]["macos"][0] = serde_json::json!(1)
            }),
            ("checks (unclassified)", |v| {
                remove_at(v, "/checks/token_exfiltration/severity")
            }),
            // An agent's code signers grant its identity and name a renamed
            // copy of it: both ways.
            ("agent_code_signers (identity)", |v| {
                v["agent_code_signers"]["claude_code"]
                    .as_array_mut()
                    .expect("a signer list")
                    .push(serde_json::json!({"team_id": "TEAM"}))
            }),
            // A runtime switch in a process's environment vetoes the
            // identity: a guard.
            ("agent_runtime_switches (veto)", |v| {
                v["agent_runtime_switches"]["cursor"]
                    .as_array_mut()
                    .expect("a switch list")
                    .push(serde_json::json!(1))
            }),
            (
                "session_binding_ide_extension_host_identities (identity)",
                |v| {
                    v["session_binding_ide_extension_host_identities"]["macos"]
                        .as_array_mut()
                        .expect("a host list")
                        .push(serde_json::json!({"image": "Host"}))
                },
            ),
            // A platform list is a switch.
            ("session_binding_tool_call_platforms (switch)", |v| {
                v["session_binding_tool_call_platforms"]
                    .as_array_mut()
                    .expect("a platform list")
                    .push(serde_json::json!(1))
            }),
            ("transcript_write_trust_platforms (switch)", |v| {
                v["transcript_write_trust_platforms"]
                    .as_array_mut()
                    .expect("a platform list")
                    .push(serde_json::json!(1))
            }),
            ("divergence_nested_scope_mode (a mode, not a list)", |v| {
                v["divergence_nested_scope_mode"] = serde_json::json!("block")
            }),
            // In an engine directory only a copy of the writer's image is
            // relieved: a skipped one moves its files to the clean-room
            // branch, which relieves any non-program.
            ("wix_burn_layout.engine_directories (guard)", |v| {
                v["wix_burn_layout"]["engine_directories"]
                    .as_array_mut()
                    .expect("a directory list")
                    .push(serde_json::json!(1))
            }),
            // A program is relieved only as a copy of its writer: a skipped
            // extension lets a program pass as a non-program.
            ("wix_burn_layout.executable_extensions (guard)", |v| {
                v["wix_burn_layout"]["executable_extensions"]
                    .as_array_mut()
                    .expect("an extension list")
                    .push(serde_json::json!(1))
            }),
            // An image below an OS program root is never a bundle: a veto.
            ("wix_burn_layout.os_program_roots (veto)", |v| {
                v["wix_burn_layout"]["os_program_roots"]
                    .as_array_mut()
                    .expect("a root list")
                    .push(serde_json::json!(1))
            }),
            // Read as a veto on one relief, and to relieve elsewhere.
            ("platform_owned_user_store.owner_prefixes (veto)", |v| {
                v["platform_owned_user_store"]["owner_prefixes"]
                    .as_array_mut()
                    .expect("a prefix list")
                    .push(serde_json::json!(1))
            }),
        ];
        let mut accepted = Vec::new();
        for (name, edit) in edits {
            let mut value = embedded_params_value();
            edit(&mut value);
            if params_from_published_json(&value.to_string()).is_ok() {
                accepted.push(name);
            }
        }
        assert!(
            accepted.is_empty(),
            "an unreadable entry of these must refuse the file: {accepted:?}"
        );
    }

    /// A missing field refuses the file, a list or not, at any level that is
    /// not inside a list entry.
    #[test]
    fn test_a_missing_field_refuses_the_file() {
        for pointer in [
            "/secret_content_signatures",
            "/fim_hash_size_threshold",
            "/trusted_self_extracting_installers/windows",
            "/app_self_temp_staging/linux",
            "/destination_history/established_enabled",
            "/credential_destinations/mode",
            "/non_sensitive_browser_data_subtrees/chromium_family",
        ] {
            let mut value = embedded_params_value();
            remove_at(&mut value, pointer);
            assert!(
                params_from_published_json(&value.to_string()).is_err(),
                "{pointer}: a missing field must refuse the file"
            );
        }
    }
}

#[cfg(test)]
#[path = "vuln_detector_params_review_hf_tests.rs"]
mod review_hf_tests;
