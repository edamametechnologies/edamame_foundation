//! The caller check's mode, in a module of its own: the published params and
//! the managed configuration both carry it, and the second is read in the
//! builds without `monitoring` too.

use serde::{Deserialize, Serialize};

/// The mode of the check on the local RPC callers (the RPC server's check
/// of who calls a method that degrades observation or acts on the host).
/// `record`: every call of a refusable class is recorded with what is known
/// of its caller, nothing is refused and nothing is raised. `enforce`: the
/// calls the check's decision table refuses are refused and raised. There
/// is no `off`: a published `off` does not parse, so a file carrying it
/// keeps the snapshot in force. Ordered: `enforce` is the stricter, and a
/// reading that combines two readings takes the stricter
/// ([`CallerCheckMode::stricter`]). The mode is not one of the switches the
/// start's hold serves off (`vuln_detector_params::held_view`): it is served
/// as it is.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CallerCheckMode {
    Record,
    Enforce,
}

impl CallerCheckMode {
    pub fn as_str(self) -> &'static str {
        match self {
            CallerCheckMode::Record => "record",
            CallerCheckMode::Enforce => "enforce",
        }
    }

    /// The stricter of two readings of the mode.
    pub fn stricter(self, other: CallerCheckMode) -> CallerCheckMode {
        self.max(other)
    }
}
