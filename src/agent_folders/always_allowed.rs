//! The folders no list has to name: an agent's own, those for temporary
//! files, and, for reads, the programs and libraries of the system. All of
//! them are published (`agent_visibility_params::agent_folders`).

use edamame_backend::ai_folder_rule::{CanonicalFolder, FolderRule, FolderSystem};

use crate::agent_visibility_params::{AgentFoldersJSON, DesktopPlatform, PlatformFoldersJSON};

/// The always-allowed folders of one agent on one system.
pub(super) struct AlwaysAllowed {
    /// For any use.
    any_use: Vec<FolderRule>,
    /// For reads only.
    reads: Vec<FolderRule>,
}

impl AlwaysAllowed {
    pub fn new(published: &AgentFoldersJSON, agent: &str, system: FolderSystem) -> Self {
        let platform = match system {
            FolderSystem::Macos => DesktopPlatform::Macos,
            FolderSystem::Linux => DesktopPlatform::Linux,
            FolderSystem::Windows => DesktopPlatform::Windows,
        };
        // One that does not read allows nothing.
        let rules = |folders: &PlatformFoldersJSON| -> Vec<FolderRule> {
            folders
                .on(platform)
                .filter_map(|typed| FolderRule::parse(typed, Some(system)).ok())
                .filter(|rule| !rule.allows_everything())
                .collect()
        };
        let mut any_use = published
            .agent_folders
            .get(agent)
            .map(rules)
            .unwrap_or_default();
        any_use.extend(rules(&published.temporary_folders));
        Self {
            any_use,
            reads: rules(&published.system_folders),
        }
    }

    /// Whether a use of `folder` that changed something in it, or did not, is
    /// always allowed.
    pub fn allows(&self, folder: &CanonicalFolder, changes: bool) -> bool {
        let any = |rules: &[FolderRule]| rules.iter().any(|rule| rule.allows(folder));
        any(&self.any_use) || (!changes && any(&self.reads))
    }
}
