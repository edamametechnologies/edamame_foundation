//! Managed (MDM) configuration of the EDAMAME Security app (2.0.2).
//!
//! An organization configures the app through two channels:
//!
//! | OS | Non-secret keys | Secrets (Hub PIN, LLM / Portal API key) |
//! |---|---|---|
//! | macOS | Forced managed preferences of [`MACOS_PREFERENCE_DOMAIN`] (configuration profile, device or user scope) | [`MACOS_SECRETS_PATH`], `root:wheel 0600`, read by the helper |
//! | Windows | `HKLM\`[`WINDOWS_POLICY_KEY`] (GPO / ADMX / Intune) | `%ProgramData%\EDAMAME\Managed\secrets.json`, SYSTEM + Administrators, read by the helper |
//! | Linux, iOS, Android | none (Linux: `/etc/edamame_posture.conf`) | none |
//!
//! Secrets never go into the profile or the policy key: managed preferences
//! and `HKLM\SOFTWARE\Policies` are readable by every local user. The helper
//! runs as root / SYSTEM and hands the file's content to the core over the
//! authenticated helper channel (`get_managed_secrets` utility order); a
//! standalone core (posture, run privileged) reads the file itself. Both paths
//! call [`read_managed_secrets`], the single source of truth.
//!
//! This module only reads and validates. What the values do (enrol with the
//! Hub, configure the model, turn protection on, locks) is
//! `edamame_core::core_manager_managed`.
//!
//! Only forced values count on macOS: a user can write any key into their own
//! preferences of the same domain with `defaults write`, and such a value is
//! not a policy. `CFPreferencesAppValueIsForced` tells the two apart. The
//! files macOS keeps the forced values in are read beside it
//! (`managed_preferences`), so that a policy that arrives or goes while the
//! program runs is seen without a restart.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Preference domain of the macOS app (its bundle identifier, see
/// `edamame_app/macos/Runner/Configs/AppInfo.xcconfig`).
pub const MACOS_PREFERENCE_DOMAIN: &str = "com.edamametechnologies.edamame";

/// Policy key under `HKEY_LOCAL_MACHINE` on Windows.
pub const WINDOWS_POLICY_KEY: &str = r"SOFTWARE\Policies\EDAMAME\EDAMAME Security";

/// Secrets file on macOS.
pub const MACOS_SECRETS_PATH: &str = "/Library/Application Support/EDAMAME/Managed/secrets.json";

/// Secrets file on Windows, relative to `%ProgramData%`.
pub const WINDOWS_SECRETS_RELATIVE_PATH: &str = r"EDAMAME\Managed\secrets.json";

/// Upper bound on the secrets file (it holds three short strings).
const MAX_SECRETS_FILE_BYTES: u64 = 64 * 1024;

/// Upper bound on one secret or policy string.
const MAX_VALUE_CHARS: usize = 4096;

// Policy key names (plist keys and registry value names).
pub const KEY_ORGANIZATION_NAME: &str = "OrganizationName";
pub const KEY_HUB_EMAIL: &str = "HubEmail";
pub const KEY_HUB_EMAIL_SOURCE: &str = "HubEmailSource";
pub const KEY_LOCK_HUB_ENROLLMENT: &str = "LockHubEnrollment";
pub const KEY_LLM_PROVIDER: &str = "LLMProvider";
pub const KEY_LLM_MODEL: &str = "LLMModel";
pub const KEY_LLM_BASE_URL: &str = "LLMBaseURL";
pub const KEY_LOCK_LLM: &str = "LockLLM";
pub const KEY_PROTECTION_ENABLED: &str = "ProtectionEnabled";
pub const KEY_ASSISTANT_LEVEL: &str = "AssistantLevel";
/// The agent kill switch's policy trigger (`off`, `warn` or `enforce`,
/// 2.4.1): whether an AI agent that breaks the organization's AI policy is
/// stopped. Under `LockProtection`, with the protection switch.
pub const KEY_AGENT_KILL_SWITCH_POLICY: &str = "AgentKillSwitchPolicy";
/// The agent kill switch's attack trigger (`off`, `warn` or `enforce`,
/// 2.4.1): whether an AI agent with a confirmed critical attack pattern is
/// stopped. Under `LockProtection`, with the protection switch.
pub const KEY_AGENT_KILL_SWITCH_ATTACKS: &str = "AgentKillSwitchAttacks";
pub const KEY_LOCK_PROTECTION: &str = "LockProtection";
pub const KEY_NETWORK_MONITORING_CONSENT: &str = "NetworkMonitoringConsent";
pub const KEY_SHARE_AI_FAILURE_DETAILS: &str = "ShareAIFailureDetails";
/// Which parts of the AI details are shared (2.4.3): a comma-separated list
/// among `agents`, `mcp_servers`, `programs`, `folders`, `secrets` and
/// `findings`. Beside `ShareAIFailureDetails`, which says whether they are
/// shared at all; enforced while set, with no lock key.
pub const KEY_SHARE_AI_DETAIL_CATEGORIES: &str = "ShareAIDetailCategories";
pub const KEY_CAPTURE_ENABLED: &str = "CaptureEnabled";
pub const KEY_FILE_MONITOR_ENABLED: &str = "FileMonitorEnabled";
/// LAN auto-scan (2.0.5): also a Hub-managed element (`lan_auto_scan`).
pub const KEY_LAN_AUTO_SCAN: &str = "LanAutoScan";
/// Who is asked for the names of the network addresses seen in sessions
/// (`public`, `system` or `none`, 2.4.3): three public DNS services, the
/// computer's own resolvers, or nobody. Under `LockMonitoring`, with capture.
pub const KEY_NAME_LOOKUP: &str = "NameLookup";
pub const KEY_LOCK_MONITORING: &str = "LockMonitoring";
pub const KEY_HIDE_AI_SETTINGS: &str = "HideAISettings";
/// The local RPC caller check's mode (`record` or `enforce`): above the
/// params' mode and its start rule.
pub const KEY_CALLER_CHECK_MODE: &str = "CallerCheckMode";
/// The update channel of the downloaded desktop app (`stable` or `beta`,
/// 2.4.0). Enforced whenever the policy sets it, with no lock key: the
/// channel an organization names is the one its devices follow, so the
/// user cannot move a device off it.
pub const KEY_UPDATE_CHANNEL: &str = "UpdateChannel";

/// Every key the app reads, in documentation order.
pub const MANAGED_POLICY_KEYS: &[&str] = &[
    KEY_ORGANIZATION_NAME,
    KEY_HUB_EMAIL,
    KEY_HUB_EMAIL_SOURCE,
    KEY_LOCK_HUB_ENROLLMENT,
    KEY_LLM_PROVIDER,
    KEY_LLM_MODEL,
    KEY_LLM_BASE_URL,
    KEY_LOCK_LLM,
    KEY_PROTECTION_ENABLED,
    KEY_ASSISTANT_LEVEL,
    KEY_AGENT_KILL_SWITCH_POLICY,
    KEY_AGENT_KILL_SWITCH_ATTACKS,
    KEY_LOCK_PROTECTION,
    KEY_NETWORK_MONITORING_CONSENT,
    KEY_SHARE_AI_FAILURE_DETAILS,
    KEY_SHARE_AI_DETAIL_CATEGORIES,
    KEY_CAPTURE_ENABLED,
    KEY_FILE_MONITOR_ENABLED,
    KEY_LAN_AUTO_SCAN,
    KEY_NAME_LOOKUP,
    KEY_LOCK_MONITORING,
    KEY_HIDE_AI_SETTINGS,
    KEY_CALLER_CHECK_MODE,
    KEY_UPDATE_CHANNEL,
];

/// A raw policy value as the OS store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedValue {
    Bool(bool),
    Int(i64),
    Str(String),
}

/// Where the Hub account e-mail comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubEmailSource {
    /// `HubEmail` (an MDM variable the MDM already substituted).
    Policy,
    /// The signed-in Windows user's user principal name.
    Upn,
}

/// The model connection the organization chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedLlmProvider {
    /// EDAMAME Portal (core provider id `internal`).
    Portal,
    Claude,
    OpenAI,
    Ollama,
    /// Mistral AI; its API is fixed, so `LLMBaseURL` does not apply.
    Mistral,
    None,
}

impl ManagedLlmProvider {
    /// The provider id `LLMConfig::provider` uses.
    pub fn core_provider_id(self) -> &'static str {
        match self {
            Self::Portal => "internal",
            Self::Claude => "claude",
            Self::OpenAI => "openai",
            Self::Ollama => "ollama",
            Self::Mistral => "mistral",
            Self::None => "none",
        }
    }

    /// The policy spelling.
    pub fn policy_name(self) -> &'static str {
        match self {
            Self::Portal => "portal",
            Self::Claude => "claude",
            Self::OpenAI => "openai",
            Self::Ollama => "ollama",
            Self::Mistral => "mistral",
            Self::None => "none",
        }
    }
}

/// The Assistant's level (`ConfirmationLevel` in core).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedAssistantLevel {
    Review,
    Auto,
}

impl ManagedAssistantLevel {
    pub fn policy_name(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Auto => "auto",
        }
    }
}

/// One trigger of the agent kill switch, as the organization sets it
/// (`AgentKillSwitchPolicy`, `AgentKillSwitchAttacks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedKillSwitchMode {
    /// Nothing is stopped and nothing is announced.
    Off,
    /// What would be stopped is announced; nothing is stopped.
    Warn,
    /// The agent is stopped.
    Enforce,
    /// The agent is stopped and its launch programs are made non-runnable
    /// for as long as the block lasts. The policy trigger only
    /// (`AgentKillSwitchPolicy`): an attack stop ends with the run, so the
    /// attack trigger does not take it.
    Quarantine,
}

impl ManagedKillSwitchMode {
    /// The policy spelling, which is the mode's name on every wire.
    pub fn policy_name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Enforce => "enforce",
            Self::Quarantine => "quarantine",
        }
    }

    /// The mode a policy value names, in any case and with outer spaces;
    /// `None` for anything else.
    pub fn from_policy_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "enforce" => Some(Self::Enforce),
            "quarantine" => Some(Self::Quarantine),
            _ => None,
        }
    }
}

/// Who the organization has asked for the names of network addresses
/// (`NameLookup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedNameLookup {
    /// Google, Cloudflare and Quad9: the product's default.
    Public,
    /// The computer's own resolvers.
    System,
    /// Nobody.
    None,
}

impl ManagedNameLookup {
    /// The policy spelling, which is the setting's name on every wire.
    pub fn policy_name(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::System => "system",
            Self::None => "none",
        }
    }
}

/// The update channel the organization sets (`UpdateChannel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedUpdateChannel {
    Stable,
    Beta,
    /// A value that is neither (or not a string). It is listed in the
    /// policy's `errors`, and core holds the device on stable and reports
    /// the key as a policy conflict: a typo must never move a fleet to
    /// beta, and the organization meant to manage the channel.
    Unrecognized,
}

impl ManagedUpdateChannel {
    /// The policy spelling (`unrecognized` is never a policy value).
    pub fn policy_name(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Unrecognized => "unrecognized",
        }
    }
}

/// The validated policy. A key that is absent or invalid is `None` / `false`
/// and invalid ones are listed in `errors` (never with a secret: the policy
/// carries none). A lock only covers the values the policy sets: a lock with
/// nothing to lock is ignored and reported.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ManagedPolicy {
    pub organization_name: Option<String>,
    pub hub_email: Option<String>,
    pub hub_email_source: Option<HubEmailSource>,
    pub lock_hub_enrollment: bool,
    pub llm_provider: Option<ManagedLlmProvider>,
    pub llm_model: Option<String>,
    pub llm_base_url: Option<String>,
    pub lock_llm: bool,
    pub protection_enabled: Option<bool>,
    pub assistant_level: Option<ManagedAssistantLevel>,
    /// The agent kill switch's policy trigger. A value that is none of the
    /// three modes is an error and sets nothing: a typo never stops an
    /// agent, and never switches a trigger off either.
    pub agent_kill_switch_policy: Option<ManagedKillSwitchMode>,
    /// The agent kill switch's attack trigger, read as the policy trigger.
    pub agent_kill_switch_attacks: Option<ManagedKillSwitchMode>,
    /// `LockProtection`: the user cannot change the protection switch, the
    /// Assistant level or the agent kill switch, whichever the policy sets.
    pub lock_protection: bool,
    pub network_monitoring_consent: Option<bool>,
    pub share_ai_failure_details: Option<bool>,
    /// The parts of the AI details that may be shared, sorted, each once.
    /// `None`: the policy does not say. A list with a value that is not one
    /// of the categories keeps the others, and one that names none of them
    /// shares nothing: a typo never shares more than the list says.
    pub share_ai_detail_categories: Option<Vec<String>>,
    pub capture_enabled: Option<bool>,
    pub file_monitor_enabled: Option<bool>,
    pub lan_auto_scan: Option<bool>,
    /// Who is asked for the names of network addresses. A value that is none
    /// of the three is an error and sets nothing.
    pub name_lookup: Option<ManagedNameLookup>,
    /// `LockMonitoring`: the user cannot change capture, the file monitor,
    /// LAN auto-scan or the name lookup, whichever the policy sets.
    pub lock_monitoring: bool,
    pub hide_ai_settings: bool,
    /// The local RPC caller check's mode, pinned.
    pub caller_check_pin: Option<crate::caller_check_mode::CallerCheckMode>,
    /// The update channel, enforced while set. Unlike the other keys, an
    /// invalid value is kept (as `Unrecognized`) rather than dropped: it
    /// still manages the channel, on stable.
    pub update_channel: Option<ManagedUpdateChannel>,
    /// The OS store holds something that could not be read, and nothing was
    /// known of it before (macOS, `managed_preferences`). Not "no policy":
    /// what was applied is not to be taken back. The reason is in `errors`.
    pub could_not_tell: bool,
    /// Keys the store held (valid or not), in [`MANAGED_POLICY_KEYS`] order.
    pub present_keys: Vec<String>,
    /// One line per rejected value or ignored lock.
    pub errors: Vec<String>,
}

impl ManagedPolicy {
    /// Whether the organization set anything at all.
    pub fn is_managed(&self) -> bool {
        !self.present_keys.is_empty()
    }

    /// The Hub account is set by policy (an e-mail or the UPN source).
    pub fn manages_hub(&self) -> bool {
        self.hub_email.is_some() || self.hub_email_source == Some(HubEmailSource::Upn)
    }

    /// The protection switch, the Assistant level or a trigger of the agent
    /// kill switch is set by policy: what `LockProtection` covers.
    pub fn manages_protection(&self) -> bool {
        self.protection_enabled.is_some()
            || self.assistant_level.is_some()
            || self.manages_kill_switch()
    }

    /// A trigger of the agent kill switch is set by policy.
    pub fn manages_kill_switch(&self) -> bool {
        self.agent_kill_switch_policy.is_some() || self.agent_kill_switch_attacks.is_some()
    }

    /// Capture, the file monitor, LAN auto-scan or the name lookup is set by
    /// policy.
    pub fn manages_monitoring(&self) -> bool {
        self.capture_enabled.is_some()
            || self.file_monitor_enabled.is_some()
            || self.lan_auto_scan.is_some()
            || self.name_lookup.is_some()
    }

    /// Validate raw values into a policy. The single parser for every OS
    /// reader (and for tests): readers only turn the OS store into
    /// [`ManagedValue`]s.
    pub fn from_values(values: &BTreeMap<String, ManagedValue>) -> Self {
        let mut policy = ManagedPolicy::default();
        for key in MANAGED_POLICY_KEYS {
            if values.contains_key(*key) {
                policy.present_keys.push(key.to_string());
            }
        }
        let mut errors = Vec::new();

        policy.organization_name = string_value(values, KEY_ORGANIZATION_NAME, &mut errors);

        policy.hub_email_source = match string_value(values, KEY_HUB_EMAIL_SOURCE, &mut errors)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            None => None,
            Some("policy") => Some(HubEmailSource::Policy),
            Some("upn") => Some(HubEmailSource::Upn),
            Some(other) => {
                errors.push(format!(
                    "{}: '{}' is not one of policy, upn",
                    KEY_HUB_EMAIL_SOURCE, other
                ));
                None
            }
        };
        policy.hub_email = match string_value(values, KEY_HUB_EMAIL, &mut errors) {
            Some(email) => match validate_email(&email) {
                Ok(()) => Some(email),
                Err(reason) => {
                    errors.push(format!("{}: {}", KEY_HUB_EMAIL, reason));
                    None
                }
            },
            None => None,
        };
        if policy.hub_email_source == Some(HubEmailSource::Upn) && policy.hub_email.is_some() {
            errors.push(format!(
                "{}: ignored, {} is upn",
                KEY_HUB_EMAIL, KEY_HUB_EMAIL_SOURCE
            ));
            policy.hub_email = None;
        }
        policy.lock_hub_enrollment =
            bool_value(values, KEY_LOCK_HUB_ENROLLMENT, &mut errors).unwrap_or(false);
        if policy.lock_hub_enrollment && !policy.manages_hub() {
            errors.push(format!(
                "{}: ignored, the policy sets no Hub account ({} or {} = upn)",
                KEY_LOCK_HUB_ENROLLMENT, KEY_HUB_EMAIL, KEY_HUB_EMAIL_SOURCE
            ));
            policy.lock_hub_enrollment = false;
        }

        policy.llm_provider = match string_value(values, KEY_LLM_PROVIDER, &mut errors)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            None => None,
            Some("portal") | Some("internal") | Some("edamame") => Some(ManagedLlmProvider::Portal),
            Some("claude") | Some("anthropic") => Some(ManagedLlmProvider::Claude),
            Some("openai") => Some(ManagedLlmProvider::OpenAI),
            Some("ollama") => Some(ManagedLlmProvider::Ollama),
            Some("mistral") => Some(ManagedLlmProvider::Mistral),
            Some("none") => Some(ManagedLlmProvider::None),
            Some(other) => {
                errors.push(format!(
                    "{}: '{}' is not one of portal, claude, openai, ollama, mistral, none",
                    KEY_LLM_PROVIDER, other
                ));
                None
            }
        };
        policy.llm_model = string_value(values, KEY_LLM_MODEL, &mut errors);
        policy.llm_base_url = match string_value(values, KEY_LLM_BASE_URL, &mut errors) {
            Some(url) if url.starts_with("https://") || url.starts_with("http://") => Some(url),
            Some(_) => {
                errors.push(format!(
                    "{}: must start with https:// or http://",
                    KEY_LLM_BASE_URL
                ));
                None
            }
            None => None,
        };
        if policy.llm_provider.is_none()
            && (policy.llm_model.is_some() || policy.llm_base_url.is_some())
        {
            errors.push(format!(
                "{} / {}: ignored without {}",
                KEY_LLM_MODEL, KEY_LLM_BASE_URL, KEY_LLM_PROVIDER
            ));
            policy.llm_model = None;
            policy.llm_base_url = None;
        }
        if policy.llm_provider == Some(ManagedLlmProvider::Portal) && policy.llm_model.is_some() {
            // The Portal chooses its model.
            errors.push(format!("{}: ignored for the EDAMAME Portal", KEY_LLM_MODEL));
            policy.llm_model = None;
        }
        if policy.llm_provider == Some(ManagedLlmProvider::Mistral) && policy.llm_base_url.is_some()
        {
            // The key goes to Mistral's own API only.
            errors.push(format!("{}: ignored for Mistral", KEY_LLM_BASE_URL));
            policy.llm_base_url = None;
        }
        policy.lock_llm = bool_value(values, KEY_LOCK_LLM, &mut errors).unwrap_or(false);
        if policy.lock_llm && policy.llm_provider.is_none() {
            errors.push(format!(
                "{}: ignored, the policy sets no {}",
                KEY_LOCK_LLM, KEY_LLM_PROVIDER
            ));
            policy.lock_llm = false;
        }

        policy.protection_enabled = bool_value(values, KEY_PROTECTION_ENABLED, &mut errors);
        policy.assistant_level = match string_value(values, KEY_ASSISTANT_LEVEL, &mut errors)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            None => None,
            Some("review") => Some(ManagedAssistantLevel::Review),
            Some("auto") => Some(ManagedAssistantLevel::Auto),
            Some(other) => {
                errors.push(format!(
                    "{}: '{}' is not one of review, auto",
                    KEY_ASSISTANT_LEVEL, other
                ));
                None
            }
        };
        // `quarantine` is a value of the policy trigger only: a quarantine
        // lasts until a policy says the device complies or the agent is
        // allowed again, and an attack stop has no such end.
        let mut kill_switch_mode = |key: &str| {
            let name = string_value(values, key, &mut errors)?;
            let takes_quarantine = key == KEY_AGENT_KILL_SWITCH_POLICY;
            let mode = ManagedKillSwitchMode::from_policy_name(&name)
                .filter(|mode| takes_quarantine || *mode != ManagedKillSwitchMode::Quarantine);
            if mode.is_none() {
                errors.push(format!(
                    "{}: '{}' is not one of {}",
                    key,
                    name.to_ascii_lowercase(),
                    if takes_quarantine {
                        "off, warn, enforce, quarantine"
                    } else {
                        "off, warn, enforce"
                    }
                ));
            }
            mode
        };
        policy.agent_kill_switch_policy = kill_switch_mode(KEY_AGENT_KILL_SWITCH_POLICY);
        policy.agent_kill_switch_attacks = kill_switch_mode(KEY_AGENT_KILL_SWITCH_ATTACKS);
        policy.lock_protection =
            bool_value(values, KEY_LOCK_PROTECTION, &mut errors).unwrap_or(false);
        if policy.lock_protection && !policy.manages_protection() {
            errors.push(format!(
                "{}: ignored, the policy sets none of {}, {}, {} or {}",
                KEY_LOCK_PROTECTION,
                KEY_PROTECTION_ENABLED,
                KEY_ASSISTANT_LEVEL,
                KEY_AGENT_KILL_SWITCH_POLICY,
                KEY_AGENT_KILL_SWITCH_ATTACKS
            ));
            policy.lock_protection = false;
        }

        policy.network_monitoring_consent =
            bool_value(values, KEY_NETWORK_MONITORING_CONSENT, &mut errors);
        policy.share_ai_failure_details =
            bool_value(values, KEY_SHARE_AI_FAILURE_DETAILS, &mut errors);
        policy.share_ai_detail_categories = match values.get(KEY_SHARE_AI_DETAIL_CATEGORIES) {
            None => None,
            // Blank is "not set", as for every string key.
            Some(ManagedValue::Str(s)) if s.trim().is_empty() => None,
            Some(_) => {
                let list = string_value(values, KEY_SHARE_AI_DETAIL_CATEGORIES, &mut errors)
                    // Not a string, too long or not printable: reported.
                    .unwrap_or_default();
                let (known, unknown) =
                    edamame_backend::ai_folder_backend::ai_categories_from(list.split(','));
                for other in unknown {
                    errors.push(format!(
                        "{}: '{}' is not one of {}",
                        KEY_SHARE_AI_DETAIL_CATEGORIES,
                        other,
                        edamame_backend::ai_folder_backend::AI_CATEGORIES.join(", ")
                    ));
                }
                Some(known)
            }
        };

        policy.capture_enabled = bool_value(values, KEY_CAPTURE_ENABLED, &mut errors);
        policy.file_monitor_enabled = bool_value(values, KEY_FILE_MONITOR_ENABLED, &mut errors);
        policy.lan_auto_scan = bool_value(values, KEY_LAN_AUTO_SCAN, &mut errors);
        policy.name_lookup = match string_value(values, KEY_NAME_LOOKUP, &mut errors)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            None => None,
            Some("public") => Some(ManagedNameLookup::Public),
            Some("system") => Some(ManagedNameLookup::System),
            Some("none") => Some(ManagedNameLookup::None),
            Some(other) => {
                errors.push(format!(
                    "{}: '{}' is not one of public, system, none",
                    KEY_NAME_LOOKUP, other
                ));
                None
            }
        };
        policy.lock_monitoring =
            bool_value(values, KEY_LOCK_MONITORING, &mut errors).unwrap_or(false);
        if policy.lock_monitoring && !policy.manages_monitoring() {
            errors.push(format!(
                "{}: ignored, the policy sets none of {}, {}, {} or {}",
                KEY_LOCK_MONITORING,
                KEY_CAPTURE_ENABLED,
                KEY_FILE_MONITOR_ENABLED,
                KEY_LAN_AUTO_SCAN,
                KEY_NAME_LOOKUP
            ));
            policy.lock_monitoring = false;
        }

        policy.hide_ai_settings =
            bool_value(values, KEY_HIDE_AI_SETTINGS, &mut errors).unwrap_or(false);

        policy.caller_check_pin = match string_value(values, KEY_CALLER_CHECK_MODE, &mut errors)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            None => None,
            Some("record") => Some(crate::caller_check_mode::CallerCheckMode::Record),
            Some("enforce") => Some(crate::caller_check_mode::CallerCheckMode::Enforce),
            Some(other) => {
                errors.push(format!(
                    "{}: '{}' is not one of record, enforce",
                    KEY_CALLER_CHECK_MODE, other
                ));
                None
            }
        };

        policy.update_channel = match values.get(KEY_UPDATE_CHANNEL) {
            None => None,
            // Blank is "not set", as for every string key.
            Some(ManagedValue::Str(s)) if s.trim().is_empty() => None,
            Some(_) => match string_value(values, KEY_UPDATE_CHANNEL, &mut errors)
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                Some("stable") => Some(ManagedUpdateChannel::Stable),
                Some("beta") => Some(ManagedUpdateChannel::Beta),
                Some(other) => {
                    errors.push(format!(
                        "{}: '{}' is not one of stable, beta",
                        KEY_UPDATE_CHANNEL, other
                    ));
                    Some(ManagedUpdateChannel::Unrecognized)
                }
                // Not a string, too long or not printable: `string_value`
                // reported it.
                None => Some(ManagedUpdateChannel::Unrecognized),
            },
        };

        policy.errors = errors;
        policy
    }
}

/// A string value, trimmed; empty is "not set". A non-string is an error.
fn string_value(
    values: &BTreeMap<String, ManagedValue>,
    key: &str,
    errors: &mut Vec<String>,
) -> Option<String> {
    match values.get(key)? {
        ManagedValue::Str(s) => {
            let s = s.trim();
            if s.is_empty() {
                None
            } else if s.chars().count() > MAX_VALUE_CHARS || s.chars().any(char::is_control) {
                errors.push(format!("{}: value too long or not printable", key));
                None
            } else {
                Some(s.to_string())
            }
        }
        _ => {
            errors.push(format!("{}: expected a string", key));
            None
        }
    }
}

/// A boolean: a plist `<true/>` / `<false/>`, a registry `REG_DWORD` 0 / 1, or
/// the strings `true` / `false` / `1` / `0` (Intune custom OMA-URI and ADMX
/// ingestion deliver strings).
fn bool_value(
    values: &BTreeMap<String, ManagedValue>,
    key: &str,
    errors: &mut Vec<String>,
) -> Option<bool> {
    match values.get(key)? {
        ManagedValue::Bool(b) => Some(*b),
        ManagedValue::Int(0) => Some(false),
        ManagedValue::Int(1) => Some(true),
        ManagedValue::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => {
                errors.push(format!("{}: expected a boolean", key));
                None
            }
        },
        ManagedValue::Int(_) => {
            errors.push(format!("{}: expected a boolean (0 or 1)", key));
            None
        }
    }
}

/// `user@domain`, with the MDM variable already substituted.
pub fn validate_email(email: &str) -> std::result::Result<(), String> {
    if email.contains('$') || email.contains("{{") || email.contains('%') {
        return Err("contains an MDM variable the MDM did not substitute".to_string());
    }
    let mut parts = email.split('@');
    let (Some(user), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("expected user@domain".to_string());
    };
    if user.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || email.chars().any(char::is_whitespace)
    {
        return Err("expected user@domain".to_string());
    }
    Ok(())
}

/// Split a validated `user@domain` into the Hub's (user, domain) pair.
pub fn split_email(email: &str) -> Option<(String, String)> {
    validate_email(email).ok()?;
    let (user, domain) = email.split_once('@')?;
    Some((user.to_string(), domain.to_ascii_lowercase()))
}

/// Where the policy came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedPolicySource {
    /// macOS configuration profile (forced managed preferences).
    ConfigurationProfile,
    /// Windows `HKLM\SOFTWARE\Policies`.
    GroupPolicy,
    /// This OS has no managed-configuration channel for the app.
    Unsupported,
}

impl ManagedPolicySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfigurationProfile => "configuration_profile",
            Self::GroupPolicy => "group_policy",
            Self::Unsupported => "unsupported",
        }
    }
}

/// The OS policy store of this platform, read now. On macOS the process
/// remembers what the managed preferences files said last, for the read that
/// cannot tell.
pub fn read_managed_policy() -> (ManagedPolicySource, ManagedPolicy) {
    #[cfg(target_os = "macos")]
    {
        static PREFERENCES: once_cell::sync::Lazy<crate::managed_preferences::ManagedPreferences> =
            once_cell::sync::Lazy::new(|| {
                crate::managed_preferences::ManagedPreferences::new(MACOS_PREFERENCE_DOMAIN)
            });
        let answer = PREFERENCES.read();
        let mut policy = ManagedPolicy::from_values(&answer.values);
        policy.errors.extend(answer.problems);
        policy.could_not_tell = answer.could_not_tell;
        (ManagedPolicySource::ConfigurationProfile, policy)
    }
    #[cfg(target_os = "windows")]
    {
        (
            ManagedPolicySource::GroupPolicy,
            ManagedPolicy::from_values(&windows_policy::read_policy_values(WINDOWS_POLICY_KEY)),
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        (ManagedPolicySource::Unsupported, ManagedPolicy::default())
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod macos {
    use super::*;
    use core_foundation::base::TCFType;
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::CFNumber;
    use core_foundation::propertylist::CFPropertyList;
    use core_foundation::string::CFString;
    use core_foundation_sys::base::kCFAllocatorDefault;
    use core_foundation_sys::preferences::{
        CFPreferencesAppSynchronize, CFPreferencesAppValueIsForced, CFPreferencesCopyAppValue,
    };
    use core_foundation_sys::propertylist::{
        kCFPropertyListImmutable, CFPropertyListCreateWithData,
    };

    /// The forced (profile-delivered) values of `domain`. A value the user
    /// wrote into their own preferences is not forced and is skipped.
    pub(crate) fn read_forced_values(domain: &str) -> BTreeMap<String, ManagedValue> {
        let domain = CFString::new(domain);
        let mut values = BTreeMap::new();
        // Preferences are kept after the first read, and a change made
        // outside this process is taken up here only. Its answer says whether
        // pending writes were stored, which is nothing to a reader.
        // SAFETY: the argument is a valid CFString for the call.
        unsafe { CFPreferencesAppSynchronize(domain.as_concrete_TypeRef()) };
        for key in MANAGED_POLICY_KEYS {
            let cf_key = CFString::new(key);
            // SAFETY: both arguments are valid CFStrings for the duration of
            // the calls; CopyAppValue returns a +1 reference (or NULL) that
            // `wrap_under_create_rule` takes ownership of.
            let value = unsafe {
                if CFPreferencesAppValueIsForced(
                    cf_key.as_concrete_TypeRef(),
                    domain.as_concrete_TypeRef(),
                ) == 0
                {
                    continue;
                }
                let raw = CFPreferencesCopyAppValue(
                    cf_key.as_concrete_TypeRef(),
                    domain.as_concrete_TypeRef(),
                );
                if raw.is_null() {
                    continue;
                }
                CFPropertyList::wrap_under_create_rule(raw)
            };
            values.insert(key.to_string(), managed_value(&value));
        }
        values
    }

    fn managed_value(value: &CFPropertyList) -> ManagedValue {
        if let Some(s) = value.downcast::<CFString>() {
            ManagedValue::Str(s.to_string())
        } else if let Some(b) = value.downcast::<CFBoolean>() {
            ManagedValue::Bool(b.into())
        } else if let Some(n) = value.downcast::<CFNumber>() {
            match n.to_i64() {
                Some(i) => ManagedValue::Int(i),
                None => ManagedValue::Str(String::new()),
            }
        } else {
            // Arrays, dictionaries, data, dates: no key takes one. An
            // empty string is "not set" for string keys and an error for
            // boolean ones, which is what the admin needs to see.
            ManagedValue::Int(i64::MIN)
        }
    }

    /// The policy keys of a managed preferences file (a property list, binary
    /// or XML). Other keys of the domain are left out.
    pub(crate) fn parse_preferences_file(
        bytes: &[u8],
    ) -> std::result::Result<BTreeMap<String, ManagedValue>, String> {
        let not_understood = || "it is not a property list with keys".to_string();
        let data = CFData::from_buffer(bytes);
        // SAFETY: `data` is valid for the call; no format and no error is
        // asked for (both may be NULL); the result is a +1 reference or NULL,
        // and `wrap_under_create_rule` takes ownership of the former.
        let list = unsafe {
            let raw = CFPropertyListCreateWithData(
                kCFAllocatorDefault,
                data.as_concrete_TypeRef(),
                kCFPropertyListImmutable,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if raw.is_null() {
                return Err(not_understood());
            }
            CFPropertyList::wrap_under_create_rule(raw)
        };
        let keys = list
            .downcast_into::<CFDictionary>()
            .ok_or_else(not_understood)?;
        let mut values = BTreeMap::new();
        for key in MANAGED_POLICY_KEYS {
            let name = CFString::new(key);
            let name_ref = name.as_concrete_TypeRef() as *const std::ffi::c_void;
            if let Some(value) = keys.find(name_ref) {
                // SAFETY: a value of a property list dictionary is a property
                // list object, not NULL and alive while `keys` is; the get
                // rule retains it.
                let value = unsafe { CFPropertyList::wrap_under_get_rule(*value) };
                values.insert(key.to_string(), managed_value(&value));
            }
        }
        Ok(values)
    }
}

#[cfg(target_os = "windows")]
mod windows_policy {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ,
        REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_ANY, RRF_SUBKEY_WOW6464KEY,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// One value of `HKLM\<subkey>`, or `None` when the key or the value is
    /// absent.
    fn read_value(subkey: &[u16], name: &str) -> Option<ManagedValue> {
        let name = wide(name);
        let flags = RRF_RT_ANY | RRF_SUBKEY_WOW6464KEY | RRF_NOEXPAND;
        let mut kind = REG_VALUE_TYPE::default();
        let mut size: u32 = 0;
        // SAFETY: the strings are NUL-terminated and outlive the calls; the
        // first call only reports type and size, the second writes at most
        // `size` bytes into a buffer of that size.
        unsafe {
            let status = RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(name.as_ptr()),
                flags,
                Some(&mut kind),
                None,
                Some(&mut size),
            );
            if status != ERROR_SUCCESS || size == 0 {
                return None;
            }
            let mut buffer = vec![0u8; size as usize];
            let status = RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(name.as_ptr()),
                flags,
                Some(&mut kind),
                Some(buffer.as_mut_ptr() as *mut std::ffi::c_void),
                Some(&mut size),
            );
            if status != ERROR_SUCCESS {
                return None;
            }
            buffer.truncate(size as usize);
            if kind == REG_DWORD && buffer.len() >= 4 {
                let v = u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
                Some(ManagedValue::Int(v as i64))
            } else if kind == REG_QWORD && buffer.len() >= 8 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&buffer[..8]);
                Some(ManagedValue::Int(i64::from_le_bytes(b)))
            } else if kind == REG_SZ || kind == REG_EXPAND_SZ {
                let units: Vec<u16> = buffer
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|u| *u != 0)
                    .collect();
                Some(ManagedValue::Str(String::from_utf16_lossy(&units)))
            } else {
                // REG_BINARY, REG_MULTI_SZ: no key takes one (see macOS).
                Some(ManagedValue::Int(i64::MIN))
            }
        }
    }

    pub(super) fn read_policy_values(subkey: &str) -> BTreeMap<String, ManagedValue> {
        let subkey = wide(subkey);
        let mut values = BTreeMap::new();
        for key in MANAGED_POLICY_KEYS {
            if let Some(value) = read_value(&subkey, key) {
                values.insert(key.to_string(), value);
            }
        }
        values
    }
}

/// The signed-in Windows user's user principal name (`HubEmailSource=upn`).
/// Runs as the user (the app's core); under SYSTEM (a service) there is no
/// UPN and this fails.
#[cfg(target_os = "windows")]
pub fn current_user_upn() -> Result<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = std::process::Command::new("whoami")
        .arg("/upn")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| anyhow!("whoami /upn: {}", e))?;
    if !output.status.success() {
        return Err(anyhow!(
            "whoami /upn failed (the account has no user principal name)"
        ));
    }
    let upn = String::from_utf8_lossy(&output.stdout).trim().to_string();
    validate_email(&upn).map_err(|reason| anyhow!("UPN '{}': {}", upn, reason))?;
    Ok(upn)
}

/// No UPN outside Windows.
#[cfg(not(target_os = "windows"))]
pub fn current_user_upn() -> Result<String> {
    Err(anyhow!("HubEmailSource=upn is only available on Windows"))
}

// ---------------------------------------------------------------------------
// Secrets file
// ---------------------------------------------------------------------------

/// The secrets file (`secrets.json`). Admin-authored input, not persisted app
/// state: every field is optional in the file (an `Option` is), and an
/// unknown field is an error so a typo does not silently drop a secret.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedSecrets {
    pub hub_pin: Option<String>,
    pub hub_enrollment_token: Option<String>,
    pub llm_api_key: Option<String>,
}

impl std::fmt::Debug for ManagedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mask = |v: &Option<String>| if v.is_some() { "<set>" } else { "<unset>" };
        f.debug_struct("ManagedSecrets")
            .field("hub_pin", &mask(&self.hub_pin))
            .field("hub_enrollment_token", &mask(&self.hub_enrollment_token))
            .field("llm_api_key", &mask(&self.llm_api_key))
            .finish()
    }
}

impl ManagedSecrets {
    pub fn is_empty(&self) -> bool {
        self.hub_pin.is_none() && self.hub_enrollment_token.is_none() && self.llm_api_key.is_none()
    }
}

/// What an error on the secrets file says: the field for an unknown or a
/// duplicate one, the line and the column for a value of the wrong type.
fn secrets_error_text(error: &serde_json::Error) -> String {
    let message = error.to_string();
    let names_a_field = ["unknown field", "duplicate field"]
        .iter()
        .any(|start| message.starts_with(start));
    if !error.is_data() || names_a_field {
        return message;
    }
    format!(
        "a value of the wrong type (each one is a text, in quotes) at line {} column {}",
        error.line(),
        error.column()
    )
}

/// Parse and validate the secrets file content. Blank values are "not set".
pub fn parse_managed_secrets(content: &str) -> Result<ManagedSecrets> {
    let mut secrets: ManagedSecrets = serde_json::from_str(content)
        .map_err(|e| anyhow!("not a valid secrets file: {}", secrets_error_text(&e)))?;
    for (name, slot) in [
        ("hub_pin", &mut secrets.hub_pin),
        ("hub_enrollment_token", &mut secrets.hub_enrollment_token),
        ("llm_api_key", &mut secrets.llm_api_key),
    ] {
        if let Some(value) = slot.take() {
            let value = value.trim().to_string();
            if value.is_empty() {
                continue;
            }
            if value.chars().count() > MAX_VALUE_CHARS
                || value.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(anyhow!("{}: too long or contains whitespace", name));
            }
            *slot = Some(value);
        }
    }
    Ok(secrets)
}

/// Outcome of reading the secrets file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedSecretsStatus {
    /// Read and valid.
    Loaded,
    /// No file: the organization delivers no secrets.
    Absent,
    /// Not valid JSON / unknown field / bad value.
    Invalid,
    /// Readable by others than root (macOS), or not the Administrators' own
    /// (Windows): refused, not used.
    InsecurePermissions,
    /// Exists but could not be read.
    Unreadable,
    /// This OS has no secrets file.
    Unsupported,
    /// The reader could not be reached (helper down, Store build without the
    /// helper). Never "no secrets".
    Unavailable,
}

impl ManagedSecretsStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Absent => "absent",
            Self::Invalid => "invalid",
            Self::InsecurePermissions => "insecure_permissions",
            Self::Unreadable => "unreadable",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What [`read_managed_secrets`] returns, and what the helper sends back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedSecretsRead {
    pub status: ManagedSecretsStatus,
    /// Why, for the non-loaded statuses; for a loaded file, what its
    /// administrator should change, or nothing. Never a secret.
    pub detail: String,
    pub secrets: Option<ManagedSecrets>,
}

impl ManagedSecretsRead {
    pub fn without_secrets(status: ManagedSecretsStatus, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
            secrets: None,
        }
    }
}

/// The secrets file of this OS, or `None` where there is none.
pub fn managed_secrets_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        Some(PathBuf::from(MACOS_SECRETS_PATH))
    }
    #[cfg(target_os = "windows")]
    {
        let program_data =
            std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        Some(PathBuf::from(program_data).join(WINDOWS_SECRETS_RELATIVE_PATH))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Whether a file with this owner / mode may hold secrets: a regular file
/// owned by root, not readable or writable by group or others.
pub fn secrets_file_permissions_ok(owner_uid: u32, mode: u32, require_root_owner: bool) -> bool {
    (!require_root_owner || owner_uid == 0) && mode & 0o077 == 0
}

/// The text of a secrets file that is the Administrators' own, read from the
/// handle the check was made on. The folders looked at are the two of
/// [`WINDOWS_SECRETS_RELATIVE_PATH`]. A refusal names what was refused and
/// the commands that repair it. With the text, whether other accounts can
/// read the file too.
#[cfg(windows)]
fn read_the_administrators_file(path: &Path) -> std::io::Result<(String, bool)> {
    use crate::machine_scope::{
        open_admin_only_file, others_can_read, repair_commands, require_machine_folders,
    };
    use std::io::Read;

    let refused = |e: std::io::Error, path: &Path, directory: bool| {
        // An answer of Windows itself (this process may not read it) is not
        // one of the check, and stays as it is.
        if e.kind() != std::io::ErrorKind::PermissionDenied || e.get_ref().is_none() {
            return e;
        }
        std::io::Error::new(
            e.kind(),
            format!(
                "{e}. Look at what it holds, then run, as an administrator: {}",
                repair_commands(path, directory)
            ),
        )
    };
    let folders: Vec<&Path> = path.ancestors().skip(1).take(3).collect();
    if let [_, _, base] = folders[..] {
        for folder in folders[..2].iter().rev() {
            require_machine_folders(base, folder).map_err(|e| refused(e, folder, true))?;
        }
    }
    let file = open_admin_only_file(path).map_err(|e| refused(e, path, false))?;
    let others = others_can_read(&file, path)?;
    let mut text = String::new();
    file.take(MAX_SECRETS_FILE_BYTES)
        .read_to_string(&mut text)?;
    Ok((text, others))
}

/// Read the secrets file of this OS. The single function both the helper
/// (`utility_get_managed_secrets`) and a standalone core call.
pub fn read_managed_secrets() -> ManagedSecretsRead {
    match managed_secrets_path() {
        Some(path) => read_managed_secrets_at(&path, true),
        None => ManagedSecretsRead::without_secrets(
            ManagedSecretsStatus::Unsupported,
            "no managed secrets file on this OS",
        ),
    }
}

/// [`read_managed_secrets`] for an explicit path. `require_root_owner` is
/// false only in tests (a test cannot create a root-owned file). On Windows
/// it asks for a file that SYSTEM or the Administrators own and nobody else
/// can change, in folders they own, none of them a link
/// ([`crate::machine_scope`]). A file that other accounts can read is used
/// there, and `detail` says so with the commands that change it.
pub fn read_managed_secrets_at(path: &Path, require_root_owner: bool) -> ManagedSecretsRead {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ManagedSecretsRead::without_secrets(ManagedSecretsStatus::Absent, "")
        }
        Err(e) => {
            return ManagedSecretsRead::without_secrets(
                ManagedSecretsStatus::Unreadable,
                format!("{}: {}", path.display(), e.kind()),
            )
        }
    };
    if !metadata.is_file() {
        return ManagedSecretsRead::without_secrets(
            ManagedSecretsStatus::InsecurePermissions,
            format!("{} is not a regular file", path.display()),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !secrets_file_permissions_ok(metadata.uid(), metadata.mode(), require_root_owner) {
            return ManagedSecretsRead::without_secrets(
                ManagedSecretsStatus::InsecurePermissions,
                format!(
                    "{} must be owned by root with mode 0600 (found uid {}, mode {:o})",
                    path.display(),
                    metadata.uid(),
                    metadata.mode() & 0o777
                ),
            );
        }
    }
    if metadata.len() > MAX_SECRETS_FILE_BYTES {
        return ManagedSecretsRead::without_secrets(
            ManagedSecretsStatus::Invalid,
            format!(
                "{} is larger than {} bytes",
                path.display(),
                MAX_SECRETS_FILE_BYTES
            ),
        );
    }
    #[cfg(windows)]
    let read = if require_root_owner {
        read_the_administrators_file(path)
    } else {
        std::fs::read_to_string(path).map(|text| (text, false))
    };
    // Elsewhere the mode was refused above.
    #[cfg(not(windows))]
    let read = std::fs::read_to_string(path).map(|text| (text, false));
    let (content, others_can_read) = match read {
        Ok(read) => read,
        #[cfg(windows)]
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && e.get_ref().is_some() => {
            return ManagedSecretsRead::without_secrets(
                ManagedSecretsStatus::InsecurePermissions,
                e.to_string(),
            )
        }
        Err(e) => {
            return ManagedSecretsRead::without_secrets(
                ManagedSecretsStatus::Unreadable,
                format!("{}: {}", path.display(), e.kind()),
            )
        }
    };
    match parse_managed_secrets(&content) {
        Ok(secrets) => ManagedSecretsRead {
            status: ManagedSecretsStatus::Loaded,
            detail: if others_can_read {
                format!(
                    "accounts other than SYSTEM and the Administrators can read {}, and \
                     the secrets in it. Run, as an administrator: {}",
                    path.display(),
                    crate::machine_scope::repair_commands(path, false)
                )
            } else {
                String::new()
            },
            secrets: Some(secrets),
        },
        Err(e) => ManagedSecretsRead::without_secrets(ManagedSecretsStatus::Invalid, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(pairs: &[(&str, ManagedValue)]) -> BTreeMap<String, ManagedValue> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    fn s(v: &str) -> ManagedValue {
        ManagedValue::Str(v.to_string())
    }

    #[test]
    fn empty_store_is_unmanaged() {
        let policy = ManagedPolicy::from_values(&BTreeMap::new());
        assert!(!policy.is_managed());
        assert_eq!(policy, ManagedPolicy::default());
    }

    #[test]
    fn full_macos_profile_parses() {
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_ORGANIZATION_NAME, s("Example Corp")),
            (KEY_HUB_EMAIL, s("Alice@Example.com")),
            (KEY_LOCK_HUB_ENROLLMENT, ManagedValue::Bool(true)),
            (KEY_LLM_PROVIDER, s("portal")),
            (KEY_LLM_MODEL, s("")),
            (KEY_LLM_BASE_URL, s("")),
            (KEY_LOCK_LLM, ManagedValue::Bool(true)),
            (KEY_PROTECTION_ENABLED, ManagedValue::Bool(true)),
            (KEY_ASSISTANT_LEVEL, s("Review")),
            (KEY_LOCK_PROTECTION, ManagedValue::Bool(true)),
            (KEY_NETWORK_MONITORING_CONSENT, ManagedValue::Bool(true)),
        ]));
        assert!(policy.errors.is_empty(), "{:?}", policy.errors);
        assert_eq!(policy.organization_name.as_deref(), Some("Example Corp"));
        assert_eq!(policy.hub_email.as_deref(), Some("Alice@Example.com"));
        assert!(policy.lock_hub_enrollment);
        assert_eq!(policy.llm_provider, Some(ManagedLlmProvider::Portal));
        assert_eq!(policy.llm_model, None, "blank strings are unset");
        assert!(policy.lock_llm);
        assert_eq!(policy.protection_enabled, Some(true));
        assert_eq!(policy.assistant_level, Some(ManagedAssistantLevel::Review));
        assert!(policy.lock_protection);
        assert_eq!(policy.network_monitoring_consent, Some(true));
        assert_eq!(policy.present_keys.len(), 11);
    }

    /// The caller check's pin: `record` or `enforce`, in any case; anything
    /// else is an error and pins nothing.
    #[test]
    fn the_caller_check_pin_takes_record_or_enforce() {
        use crate::caller_check_mode::CallerCheckMode;
        for (text, expected) in [
            ("record", CallerCheckMode::Record),
            ("Enforce", CallerCheckMode::Enforce),
            (" enforce ", CallerCheckMode::Enforce),
        ] {
            let policy = ManagedPolicy::from_values(&values(&[(KEY_CALLER_CHECK_MODE, s(text))]));
            assert!(policy.errors.is_empty(), "{:?}", policy.errors);
            assert_eq!(policy.caller_check_pin, Some(expected), "{text}");
            assert!(policy.is_managed());
        }
        for wrong in [s("off"), ManagedValue::Bool(true)] {
            let policy = ManagedPolicy::from_values(&values(&[(KEY_CALLER_CHECK_MODE, wrong)]));
            assert_eq!(policy.caller_check_pin, None);
            assert_eq!(policy.errors.len(), 1, "{:?}", policy.errors);
        }
        assert!(MANAGED_POLICY_KEYS.contains(&KEY_CALLER_CHECK_MODE));
        assert_eq!(ManagedPolicy::default().caller_check_pin, None);
    }

    /// The categories of the AI details: a list in any order and case. What is
    /// not a category is an error and never widens the list, down to a list
    /// that names none: nothing is shared.
    #[test]
    fn the_shared_categories_are_a_list_a_typo_never_widens() {
        let read = |value: ManagedValue| {
            ManagedPolicy::from_values(&values(&[(KEY_SHARE_AI_DETAIL_CATEGORIES, value)]))
        };
        let some = |names: &[&str]| Some(names.iter().map(|n| n.to_string()).collect::<Vec<_>>());

        let policy = read(s(" Folders, agents,mcp_servers ,agents"));
        assert!(policy.errors.is_empty(), "{:?}", policy.errors);
        assert_eq!(
            policy.share_ai_detail_categories,
            some(&["agents", "folders", "mcp_servers"])
        );
        assert!(policy.is_managed());
        assert_eq!(policy.share_ai_failure_details, None, "a key of its own");

        let policy = read(s("agents,folder"));
        assert_eq!(policy.share_ai_detail_categories, some(&["agents"]));
        assert_eq!(policy.errors.len(), 1, "{:?}", policy.errors);
        assert!(policy.errors[0].contains("'folder'"), "{:?}", policy.errors);

        for nothing_known in [
            s("all"),
            ManagedValue::Bool(true),
            ManagedValue::Int(i64::MIN),
        ] {
            let policy = read(nothing_known.clone());
            assert_eq!(
                policy.share_ai_detail_categories,
                some(&[]),
                "{nothing_known:?}"
            );
            assert_eq!(policy.errors.len(), 1, "{:?}", policy.errors);
        }

        let policy = read(s("  "));
        assert!(policy.errors.is_empty() && policy.share_ai_detail_categories.is_none());
        assert_eq!(ManagedPolicy::default().share_ai_detail_categories, None);
    }

    /// The agent kill switch: each trigger takes `off`, `warn` or `enforce`,
    /// in any case. Anything else is an error and sets nothing, so a typo
    /// neither stops an agent nor switches a trigger off.
    #[test]
    fn the_kill_switch_triggers_take_off_warn_or_enforce() {
        for key in [KEY_AGENT_KILL_SWITCH_POLICY, KEY_AGENT_KILL_SWITCH_ATTACKS] {
            for (text, expected) in [
                ("off", ManagedKillSwitchMode::Off),
                ("Warn", ManagedKillSwitchMode::Warn),
                (" ENFORCE ", ManagedKillSwitchMode::Enforce),
            ] {
                let policy = ManagedPolicy::from_values(&values(&[(key, s(text))]));
                assert!(policy.errors.is_empty(), "{:?}", policy.errors);
                let (set, other) = if key == KEY_AGENT_KILL_SWITCH_POLICY {
                    (
                        policy.agent_kill_switch_policy,
                        policy.agent_kill_switch_attacks,
                    )
                } else {
                    (
                        policy.agent_kill_switch_attacks,
                        policy.agent_kill_switch_policy,
                    )
                };
                assert_eq!(set, Some(expected), "{key} {text}");
                assert_eq!(other, None, "{key}: the other trigger is not set");
                assert_eq!(expected.policy_name(), text.trim().to_ascii_lowercase());
                assert!(policy.is_managed() && policy.manages_kill_switch());
                assert_eq!(policy.present_keys, vec![key.to_string()]);
            }
            for wrong in [
                s("on"),
                s("enforced"),
                s("true"),
                ManagedValue::Bool(true),
                ManagedValue::Int(1),
            ] {
                let policy = ManagedPolicy::from_values(&values(&[(key, wrong.clone())]));
                assert_eq!(policy.agent_kill_switch_policy, None, "{wrong:?}");
                assert_eq!(policy.agent_kill_switch_attacks, None, "{wrong:?}");
                assert!(!policy.manages_kill_switch());
                assert_eq!(policy.errors.len(), 1, "{:?}", policy.errors);
                assert!(policy.errors[0].starts_with(key), "{:?}", policy.errors);
            }
            // Blank is "not set", as for every string key.
            let policy = ManagedPolicy::from_values(&values(&[(key, s(" "))]));
            assert!(policy.errors.is_empty() && !policy.manages_kill_switch());
            assert!(MANAGED_POLICY_KEYS.contains(&key));
        }
        assert_eq!(ManagedPolicy::default().agent_kill_switch_policy, None);
        assert_eq!(ManagedPolicy::default().agent_kill_switch_attacks, None);
    }

    /// `quarantine` is a position of the policy trigger only. For the
    /// attack trigger it is an error that sets nothing: an attack stop ends
    /// with the run, and nothing would ever lift a quarantine it started.
    #[test]
    fn quarantine_is_a_value_of_the_policy_trigger_only() {
        for text in ["quarantine", " Quarantine ", "QUARANTINE"] {
            let policy =
                ManagedPolicy::from_values(&values(&[(KEY_AGENT_KILL_SWITCH_POLICY, s(text))]));
            assert!(policy.errors.is_empty(), "{:?}", policy.errors);
            assert_eq!(
                policy.agent_kill_switch_policy,
                Some(ManagedKillSwitchMode::Quarantine)
            );
            assert_eq!(policy.agent_kill_switch_attacks, None);
            assert!(policy.manages_kill_switch() && policy.manages_protection());

            let policy =
                ManagedPolicy::from_values(&values(&[(KEY_AGENT_KILL_SWITCH_ATTACKS, s(text))]));
            assert_eq!(policy.agent_kill_switch_attacks, None, "{text}");
            assert_eq!(policy.agent_kill_switch_policy, None, "{text}");
            assert!(!policy.manages_kill_switch());
            assert_eq!(
                policy.errors,
                vec![format!(
                    "{KEY_AGENT_KILL_SWITCH_ATTACKS}: 'quarantine' is not one of off, warn, enforce"
                )]
            );
        }
        // Set together: the policy trigger takes it, the attack trigger is
        // refused alone, and a lock still holds for what was set.
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_AGENT_KILL_SWITCH_POLICY, s("quarantine")),
            (KEY_AGENT_KILL_SWITCH_ATTACKS, s("quarantine")),
            (KEY_LOCK_PROTECTION, ManagedValue::Bool(true)),
        ]));
        assert_eq!(
            policy.agent_kill_switch_policy,
            Some(ManagedKillSwitchMode::Quarantine)
        );
        assert_eq!(policy.agent_kill_switch_attacks, None);
        assert_eq!(policy.errors.len(), 1, "{:?}", policy.errors);
        assert!(policy.lock_protection);

        assert_eq!(
            ManagedKillSwitchMode::Quarantine.policy_name(),
            "quarantine"
        );
        assert_eq!(
            ManagedKillSwitchMode::from_policy_name("quarantine"),
            Some(ManagedKillSwitchMode::Quarantine)
        );
        // A wrong value of the policy trigger names the four it takes.
        let policy =
            ManagedPolicy::from_values(&values(&[(KEY_AGENT_KILL_SWITCH_POLICY, s("lock"))]));
        assert_eq!(
            policy.errors,
            vec![format!(
                "{KEY_AGENT_KILL_SWITCH_POLICY}: 'lock' is not one of off, warn, enforce, quarantine"
            )]
        );
    }

    /// `LockProtection` covers the agent kill switch: it holds with a
    /// trigger alone, and not with a trigger whose value was refused.
    #[test]
    fn the_protection_lock_covers_the_kill_switch() {
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_AGENT_KILL_SWITCH_POLICY, s("enforce")),
            (KEY_LOCK_PROTECTION, ManagedValue::Bool(true)),
        ]));
        assert!(policy.errors.is_empty(), "{:?}", policy.errors);
        assert!(policy.lock_protection && policy.manages_protection());
        assert_eq!(policy.protection_enabled, None);
        assert_eq!(
            policy.agent_kill_switch_policy,
            Some(ManagedKillSwitchMode::Enforce)
        );

        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_AGENT_KILL_SWITCH_ATTACKS, s("warn")),
            (KEY_LOCK_PROTECTION, ManagedValue::Bool(false)),
        ]));
        assert!(!policy.lock_protection, "set and not locked");
        assert!(policy.errors.is_empty(), "{:?}", policy.errors);

        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_AGENT_KILL_SWITCH_POLICY, s("always")),
            (KEY_LOCK_PROTECTION, ManagedValue::Bool(true)),
        ]));
        assert!(!policy.lock_protection, "a lock with nothing to lock");
        assert_eq!(policy.errors.len(), 2, "{:?}", policy.errors);
        // The keys come in documentation order, with the protection keys.
        let lock = MANAGED_POLICY_KEYS
            .iter()
            .position(|key| *key == KEY_LOCK_PROTECTION)
            .expect("the lock");
        assert_eq!(
            &MANAGED_POLICY_KEYS[lock - 2..lock],
            &[KEY_AGENT_KILL_SWITCH_POLICY, KEY_AGENT_KILL_SWITCH_ATTACKS]
        );
    }

    /// The name lookup: `public`, `system` or `none` in any case, under the
    /// monitoring lock. Anything else is an error that sets nothing, so a
    /// lock has nothing to lock; a blank value is not set.
    #[test]
    fn the_name_lookup_takes_its_three_values_and_nothing_else() {
        for (text, expected) in [
            ("public", ManagedNameLookup::Public),
            ("System", ManagedNameLookup::System),
            (" NONE ", ManagedNameLookup::None),
        ] {
            let policy = ManagedPolicy::from_values(&values(&[
                (KEY_NAME_LOOKUP, s(text)),
                (KEY_LOCK_MONITORING, ManagedValue::Bool(true)),
            ]));
            assert!(policy.errors.is_empty(), "{:?}", policy.errors);
            assert_eq!(policy.name_lookup, Some(expected), "{text}");
            assert_eq!(
                expected.policy_name(),
                text.trim().to_ascii_lowercase(),
                "the name on every wire"
            );
            assert!(policy.lock_monitoring && policy.manages_monitoring());
        }
        for wrong in [s("off"), s("quad9"), ManagedValue::Bool(false)] {
            let policy = ManagedPolicy::from_values(&values(&[
                (KEY_NAME_LOOKUP, wrong.clone()),
                (KEY_LOCK_MONITORING, ManagedValue::Bool(true)),
            ]));
            assert_eq!(policy.name_lookup, None, "{wrong:?}");
            assert!(!policy.lock_monitoring, "a lock with nothing to lock");
            assert_eq!(policy.errors.len(), 2, "{:?}", policy.errors);
            assert!(policy.errors[0].starts_with(KEY_NAME_LOOKUP));
            assert!(policy.errors[1].contains(KEY_NAME_LOOKUP));
        }
        let blank = ManagedPolicy::from_values(&values(&[(KEY_NAME_LOOKUP, s("  "))]));
        assert_eq!(blank.name_lookup, None);
        assert!(blank.errors.is_empty());
        assert!(MANAGED_POLICY_KEYS.contains(&KEY_NAME_LOOKUP));
    }

    /// The update channel: `stable` or `beta` in any case; anything else is
    /// an error that still manages the channel (core holds it on stable),
    /// and a blank value is not set.
    #[test]
    fn the_update_channel_takes_stable_or_beta_and_keeps_anything_else_unrecognized() {
        for (text, expected) in [
            ("stable", ManagedUpdateChannel::Stable),
            ("Beta", ManagedUpdateChannel::Beta),
            (" BETA ", ManagedUpdateChannel::Beta),
        ] {
            let policy = ManagedPolicy::from_values(&values(&[(KEY_UPDATE_CHANNEL, s(text))]));
            assert!(policy.errors.is_empty(), "{:?}", policy.errors);
            assert_eq!(policy.update_channel, Some(expected), "{text}");
            assert!(policy.is_managed());
        }
        for wrong in [
            s("preview"),
            s("beta-2"),
            ManagedValue::Bool(true),
            ManagedValue::Int(1),
        ] {
            let policy =
                ManagedPolicy::from_values(&values(&[(KEY_UPDATE_CHANNEL, wrong.clone())]));
            assert_eq!(
                policy.update_channel,
                Some(ManagedUpdateChannel::Unrecognized),
                "{wrong:?}"
            );
            assert_eq!(policy.errors.len(), 1, "{:?}", policy.errors);
            assert!(policy.errors[0].starts_with(KEY_UPDATE_CHANNEL));
        }
        let blank = ManagedPolicy::from_values(&values(&[(KEY_UPDATE_CHANNEL, s("  "))]));
        assert_eq!(blank.update_channel, None);
        assert!(blank.errors.is_empty());
        assert!(MANAGED_POLICY_KEYS.contains(&KEY_UPDATE_CHANNEL));
        assert_eq!(ManagedPolicy::default().update_channel, None);
    }

    #[test]
    fn mistral_is_a_managed_provider_whose_api_is_fixed() {
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_LLM_PROVIDER, s("Mistral")),
            (KEY_LLM_MODEL, s("mistral-medium-latest")),
            (KEY_LLM_BASE_URL, s("https://elsewhere.example/v1")),
            (KEY_LOCK_LLM, ManagedValue::Bool(true)),
        ]));
        assert_eq!(policy.llm_provider, Some(ManagedLlmProvider::Mistral));
        assert_eq!(policy.llm_model.as_deref(), Some("mistral-medium-latest"));
        assert_eq!(
            policy.llm_base_url, None,
            "the key goes to Mistral's API only"
        );
        assert!(policy.lock_llm);
        assert_eq!(policy.errors.len(), 1, "{:?}", policy.errors);
        assert!(policy.errors[0].contains(KEY_LLM_BASE_URL));

        let unknown = ManagedPolicy::from_values(&values(&[(KEY_LLM_PROVIDER, s("gemini"))]));
        assert_eq!(unknown.llm_provider, None);
        assert!(
            unknown.errors[0].contains("mistral"),
            "{:?}",
            unknown.errors
        );
    }

    #[test]
    fn registry_dwords_and_intune_strings_are_booleans() {
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_PROTECTION_ENABLED, ManagedValue::Int(1)),
            (KEY_LOCK_PROTECTION, s("true")),
            (KEY_CAPTURE_ENABLED, ManagedValue::Int(0)),
            (KEY_SHARE_AI_FAILURE_DETAILS, s("0")),
        ]));
        assert!(policy.errors.is_empty(), "{:?}", policy.errors);
        assert_eq!(policy.protection_enabled, Some(true));
        assert!(policy.lock_protection);
        assert_eq!(policy.capture_enabled, Some(false));
        assert_eq!(policy.share_ai_failure_details, Some(false));
    }

    #[test]
    fn invalid_values_are_reported_and_dropped() {
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_PROTECTION_ENABLED, ManagedValue::Int(7)),
            (KEY_LLM_PROVIDER, s("gemini")),
            (KEY_ASSISTANT_LEVEL, s("yolo")),
            (KEY_ORGANIZATION_NAME, ManagedValue::Bool(true)),
            (KEY_LLM_BASE_URL, s("ftp://x")),
        ]));
        assert_eq!(policy.protection_enabled, None);
        assert_eq!(policy.llm_provider, None);
        assert_eq!(policy.assistant_level, None);
        assert_eq!(policy.organization_name, None);
        assert_eq!(policy.llm_base_url, None);
        assert_eq!(policy.errors.len(), 5, "{:?}", policy.errors);
        assert!(policy.is_managed(), "invalid keys are still present keys");
    }

    #[test]
    fn unsubstituted_mdm_variables_are_rejected() {
        for raw in ["$EMAIL", "{{mail}}", "%USERNAME%@corp.com", "alice", "a@b"] {
            let policy = ManagedPolicy::from_values(&values(&[(KEY_HUB_EMAIL, s(raw))]));
            assert_eq!(policy.hub_email, None, "{} accepted", raw);
            assert_eq!(policy.errors.len(), 1);
        }
        assert_eq!(
            split_email("Alice@Example.COM"),
            Some(("Alice".to_string(), "example.com".to_string()))
        );
    }

    #[test]
    fn locks_without_values_are_ignored() {
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_LOCK_HUB_ENROLLMENT, ManagedValue::Bool(true)),
            (KEY_LOCK_LLM, ManagedValue::Bool(true)),
            (KEY_LOCK_PROTECTION, ManagedValue::Bool(true)),
            (KEY_LOCK_MONITORING, ManagedValue::Bool(true)),
            (KEY_LLM_MODEL, s("gpt-5")),
        ]));
        assert!(!policy.lock_hub_enrollment);
        assert!(!policy.lock_llm);
        assert!(!policy.lock_protection);
        assert!(!policy.lock_monitoring);
        assert_eq!(
            policy.llm_model, None,
            "a model without a provider is ignored"
        );
        assert_eq!(policy.errors.len(), 5, "{:?}", policy.errors);
    }

    #[test]
    fn the_portal_chooses_its_model() {
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_LLM_PROVIDER, s("portal")),
            (KEY_LLM_MODEL, s("gpt-5")),
        ]));
        assert_eq!(policy.llm_model, None);
        assert_eq!(policy.errors.len(), 1);
    }

    #[test]
    fn upn_source_wins_over_a_fixed_email() {
        let policy = ManagedPolicy::from_values(&values(&[
            (KEY_HUB_EMAIL_SOURCE, s("UPN")),
            (KEY_HUB_EMAIL, s("alice@example.com")),
            (KEY_LOCK_HUB_ENROLLMENT, ManagedValue::Int(1)),
        ]));
        assert_eq!(policy.hub_email_source, Some(HubEmailSource::Upn));
        assert_eq!(policy.hub_email, None);
        assert!(policy.manages_hub());
        assert!(policy.lock_hub_enrollment);
        assert_eq!(policy.errors.len(), 1);
    }

    #[test]
    fn provider_ids_map_to_core() {
        assert_eq!(ManagedLlmProvider::Portal.core_provider_id(), "internal");
        assert_eq!(ManagedLlmProvider::Claude.core_provider_id(), "claude");
        assert_eq!(ManagedLlmProvider::Mistral.core_provider_id(), "mistral");
        assert_eq!(ManagedLlmProvider::Mistral.policy_name(), "mistral");
        assert_eq!(ManagedLlmProvider::None.core_provider_id(), "none");
    }

    #[test]
    fn secrets_parse_trim_and_reject_unknown_fields() {
        let secrets = parse_managed_secrets(
            r#"{"hub_pin": " 123456 ", "llm_api_key": "", "hub_enrollment_token": null}"#,
        )
        .unwrap();
        assert_eq!(secrets.hub_pin.as_deref(), Some("123456"));
        assert_eq!(secrets.llm_api_key, None);
        assert_eq!(secrets.hub_enrollment_token, None);
        assert!(parse_managed_secrets(r#"{"hub_pn": "1"}"#).is_err());
        assert!(parse_managed_secrets(r#"{"llm_api_key": "a b"}"#).is_err());
        assert!(parse_managed_secrets("not json").is_err());
        assert!(parse_managed_secrets("{}").unwrap().is_empty());
    }

    #[test]
    fn secrets_debug_never_prints_values() {
        let secrets =
            parse_managed_secrets(r#"{"hub_pin": "987654", "llm_api_key": "sk-live-x"}"#).unwrap();
        let read = ManagedSecretsRead {
            status: ManagedSecretsStatus::Loaded,
            detail: String::new(),
            secrets: Some(secrets),
        };
        let printed = format!("{:?}", read);
        assert!(!printed.contains("987654"), "{}", printed);
        assert!(!printed.contains("sk-live-x"), "{}", printed);
    }

    #[test]
    fn invalid_secrets_error_never_echoes_the_value() {
        let err = parse_managed_secrets(r#"{"llm_api_key": "sk live secret"}"#).unwrap_err();
        assert!(!err.to_string().contains("secret"), "{}", err);
    }

    /// The error says where the file is wrong.
    #[test]
    fn a_secrets_file_error_gives_the_line_and_the_column() {
        for text in [
            r#"{"hub_pin": 271828}"#,
            r#"{"hub_pin": ["271828"]}"#,
            r#"{"hub_pin": "1", "llm_api_key": {"key": "271828"}}"#,
            r#""271828""#,
            "271828",
            r#"{"hub_pin": "271828"#,
            r#"{"hub_pin": "271828", "hub_pin": "271828"}"#,
        ] {
            let error = parse_managed_secrets(text).expect_err(text).to_string();
            assert!(!error.contains("271828"), "{error}");
            assert!(error.contains("line 1"), "{error}");
        }
        let typo = parse_managed_secrets(r#"{"hub_pim": "271828"}"#).expect_err("a typo");
        assert!(typo.to_string().contains("hub_pim"), "{typo}");
    }

    #[test]
    fn permission_rule() {
        assert!(secrets_file_permissions_ok(0, 0o100600, true));
        assert!(secrets_file_permissions_ok(0, 0o100400, true));
        assert!(!secrets_file_permissions_ok(0, 0o100644, true));
        assert!(!secrets_file_permissions_ok(0, 0o100640, true));
        assert!(!secrets_file_permissions_ok(501, 0o100600, true));
        assert!(secrets_file_permissions_ok(501, 0o100600, false));
    }

    #[test]
    fn read_at_reports_absent_invalid_and_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secrets.json");
        assert_eq!(
            read_managed_secrets_at(&path, false).status,
            ManagedSecretsStatus::Absent
        );

        std::fs::write(&path, r#"{"hub_pin": "123456"}"#).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let read = read_managed_secrets_at(&path, false);
            assert_eq!(read.status, ManagedSecretsStatus::InsecurePermissions);
            assert!(read.secrets.is_none());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            // With root ownership required, a file owned by anyone else is
            // refused. CI containers run the tests as root, where the file IS
            // root-owned and loads.
            use std::os::unix::fs::MetadataExt;
            let expected_when_root_required = if std::fs::metadata(&path).unwrap().uid() == 0 {
                ManagedSecretsStatus::Loaded
            } else {
                ManagedSecretsStatus::InsecurePermissions
            };
            assert_eq!(
                read_managed_secrets_at(&path, true).status,
                expected_when_root_required
            );
        }
        let read = read_managed_secrets_at(&path, false);
        assert_eq!(read.status, ManagedSecretsStatus::Loaded);
        assert_eq!(read.secrets.unwrap().hub_pin.as_deref(), Some("123456"));

        std::fs::write(&path, r#"{"pin": "123456"}"#).unwrap();
        let read = read_managed_secrets_at(&path, false);
        assert_eq!(read.status, ManagedSecretsStatus::Invalid);
        assert!(!read.detail.contains("123456"), "{}", read.detail);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.json");
        std::fs::write(&target, "{}").unwrap();
        let link = dir.path().join("secrets.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            read_managed_secrets_at(&link, false).status,
            ManagedSecretsStatus::InsecurePermissions
        );
    }

    /// Where the tests run as an administrator (a hosted runner), the file
    /// an administrator put there is used, and one that another account owns,
    /// or can change, or that is reached through a folder of another account
    /// or through a link, is refused with the path and the repair.
    #[cfg(windows)]
    #[test]
    fn on_windows_only_the_administrators_file_is_used() {
        if crate::admin::windows_elevation() != Some(true) {
            println!("SKIPPED: not run as an administrator");
            return;
        }
        let icacls = |path: &Path, words: &[&str]| {
            let run = std::process::Command::new("icacls")
                .arg(path)
                .args(words)
                .output()
                .expect("icacls runs");
            assert!(run.status.success(), "{words:?}: {run:?}");
        };
        const ADMINISTRATORS: &str = "*S-1-5-32-544";
        const USERS: &str = "*S-1-5-32-545";
        // As a deployment that sets no access list of its own leaves it: the
        // Administrators' files, in folders where every account may create.
        let deployed = || {
            let machine = tempfile::tempdir().expect("a folder");
            let path = machine.path().join(WINDOWS_SECRETS_RELATIVE_PATH);
            let managed = path.parent().expect("a folder").to_path_buf();
            let product = managed.parent().expect("a folder").to_path_buf();
            std::fs::create_dir_all(&managed).expect("the folders");
            for folder in [&product, &managed] {
                icacls(folder, &["/setowner", ADMINISTRATORS]);
                icacls(folder, &["/grant", "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)"]);
            }
            std::fs::write(&path, r#"{"hub_pin": "123456"}"#).expect("the file");
            icacls(&path, &["/setowner", ADMINISTRATORS]);
            icacls(
                &path,
                &[
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-18:F",
                    "*S-1-5-32-544:F",
                    "*S-1-5-32-545:RX",
                ],
            );
            (machine, product, managed, path)
        };
        let refused = |path: &Path, named: &Path| {
            let read = read_managed_secrets_at(path, true);
            assert_eq!(read.status, ManagedSecretsStatus::InsecurePermissions);
            assert!(read.secrets.is_none());
            assert!(!read.detail.contains("123456"), "{}", read.detail);
            let repair = format!("icacls \"{}\" /setowner", named.display());
            assert!(read.detail.contains(&repair), "{}", read.detail);
        };

        // Read by every account: used, and said with the commands that
        // change it, which do.
        let (_kept, _, _, path) = deployed();
        let read = read_managed_secrets_at(&path, true);
        assert_eq!(read.status, ManagedSecretsStatus::Loaded, "{}", read.detail);
        let repair = crate::machine_scope::repair_commands(&path, false);
        assert!(read.detail.ends_with(&repair), "{}", read.detail);
        assert!(!read.detail.contains("123456"), "{}", read.detail);
        icacls(&path, &["/reset"]);
        icacls(
            &path,
            &[
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
            ],
        );
        let read = read_managed_secrets_at(&path, true);
        assert_eq!(read.status, ManagedSecretsStatus::Loaded, "{}", read.detail);
        assert_eq!(read.detail, "");

        let (_kept, _, _, path) = deployed();
        icacls(&path, &["/setowner", USERS]);
        refused(&path, &path);

        let (_kept, _, _, path) = deployed();
        icacls(&path, &["/grant", "*S-1-5-32-545:M"]);
        refused(&path, &path);

        let (_kept, _, managed, path) = deployed();
        icacls(&managed, &["/setowner", USERS]);
        refused(&path, &managed);

        let (_kept, product, _, path) = deployed();
        icacls(&product, &["/setowner", USERS]);
        refused(&path, &product);

        // A junction in the place of the folder leads to a file that would
        // pass by itself.
        let (_kept, product, managed, path) = deployed();
        let elsewhere = product.join("Elsewhere");
        std::fs::rename(&managed, &elsewhere).expect("moved");
        let link = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&managed)
            .arg(&elsewhere)
            .output()
            .expect("cmd runs");
        assert!(link.status.success(), "{link:?}");
        refused(&path, &managed);
    }

    #[test]
    fn read_secrets_round_trips_through_json() {
        // The helper serializes this struct over the utility-order channel.
        let read = ManagedSecretsRead {
            status: ManagedSecretsStatus::Loaded,
            detail: String::new(),
            secrets: Some(ManagedSecrets {
                hub_pin: Some("1".into()),
                hub_enrollment_token: None,
                llm_api_key: Some("k".into()),
            }),
        };
        let json = serde_json::to_string(&read).unwrap();
        let back: ManagedSecretsRead = serde_json::from_str(&json).unwrap();
        assert_eq!(back, read);
        assert!(json.contains("\"loaded\""));
    }

    /// The live store of this host: no profile is installed on a dev or CI
    /// machine, so the policy is empty (and reading never panics).
    #[test]
    fn live_store_reads_without_panicking() {
        let (source, policy) = read_managed_policy();
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            assert_ne!(source, ManagedPolicySource::Unsupported);
        } else {
            assert_eq!(source, ManagedPolicySource::Unsupported);
            assert!(!policy.is_managed());
        }
    }
}
