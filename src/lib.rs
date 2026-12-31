#![recursion_limit = "256"]
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod account_session;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod admin;
pub mod advisor;
pub mod agent_a2a;
pub mod agent_atlas;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod agent_cli_insight;
pub mod agent_dataflow;
pub mod agent_drift;
pub mod agent_framework_tags;
pub mod agent_history;
pub mod agent_memory;
pub mod agent_owasp;
pub mod agent_plugin;
pub(crate) mod agent_plugin_icons;
pub mod agent_provenance;
pub mod agent_subprocess;
pub mod agent_transcripts;
pub mod agent_trust_controls;
pub mod agent_visibility;
pub mod agent_visibility_params;
pub mod agent_visibility_params_db;
pub mod agent_workspaces;
pub mod ai_governance_detail;
pub mod backend;
pub mod cloud_model_fallback;
pub mod consent_documents;
pub mod consent_documents_db;
pub mod console_user;
pub mod cve_detection_params_db;
pub mod dev_tree_attestation;
pub mod divergence_alert_text;
pub mod file_reveal;
#[cfg(all(
    any(target_os = "macos", target_os = "windows", target_os = "linux"),
    feature = "fim"
))]
pub mod fim_support;
/// INC-18: MCP tool-definition integrity (tool poisoning / rug-pull detection).
pub mod harness_efficacy;
/// Whether an agent harness was started in print mode, from its command
/// line against the published markers (standalone + helper order).
pub mod harness_launch;
pub mod health;
/// The helper's rule on the peers of its channel (the installed
/// application alone).
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod helper_peer_rule;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod helper_proto;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod helper_rx;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod helper_rx_utility;
pub mod helper_state;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod helper_tx;
/// The helper's in-flight order table and the watchdog thread that reports
/// slow orders and a stalled async runtime. Platform-neutral.
pub mod helper_watchdog;
pub mod history;
pub mod llm_client;
/// Retention of the rolling file logs (the logger's).
mod log_retention;
pub mod logger;
/// Whether a Windows path only SYSTEM and the Administrators can change
/// (read from one handle that follows no link); refuses elsewhere.
pub mod machine_scope;
/// Managed (MDM) configuration: policy readers and the secrets file (2.0.2).
pub mod managed_config;
pub mod mcp_tool_integrity;
/// Authenticity of the downloaded models (`model-signatures`, 2.0.3).
pub mod model_authenticity;
/// The last verified download of each model, kept across a restart, and
/// the start that reads it.
pub mod model_copies;
/// Raise the soft open-files limit of a long-running process (2.0.8).
pub mod open_files_limit;
pub mod order;
pub mod order_type;
pub mod owner_only_fs;
pub mod peer_ids;
/// The connections a local TLS server holds before their handshake ends:
/// a deadline and a cap (the helper and the core's RPC server).
pub mod pre_handshake;
/// Operator hard kill of a process by pid (standalone + helper order).
pub mod process_control;
pub mod process_credential_signals;
pub mod process_event_relay;
/// Open files of a batch of processes for the detector's live scan
/// (standalone + helper order).
pub mod process_open_files;
/// Test-only regression corpus for the literal prompt-injection scanner
/// (INC-20's semantic detector is parked, 2026-09-08).
#[cfg(test)]
mod prompt_injection_corpus;
pub mod published_agents;
pub mod publisher_attestation;
pub mod pwned;
pub mod redaction;
pub mod regular_file;
/// Who is on the other end of a local RPC connection (the
/// `resolve_rpc_peer` order and its shared function).
pub mod rpc_peer;
pub mod runner_cli;
pub mod runtime;
pub mod score;
pub mod secret_content_scan;
pub mod secret_store;
/// B4: the kernel-side sensors this process runs, for the core's coverage
/// record (standalone in process, on the app path through the helper).
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod sensor_coverage;
/// The store-writer record and the transcript reader, for a consumer in
/// another process (standalone + helper order).
pub mod store_writer_relay;
pub mod sudoers_grading;
pub mod supported_agents;
/// The params switches held at a start until the published params are known.
pub mod switch_hold;
pub mod threat;
pub mod threat_factory;
pub mod threat_metrics_android;
pub mod threat_metrics_ios;
pub mod threat_metrics_linux;
pub mod threat_metrics_macos;
pub mod threat_metrics_windows;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod user_home_fs;
pub mod version;
pub mod vuln_detector_params;
