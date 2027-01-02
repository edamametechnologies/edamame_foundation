#![recursion_limit = "256"]
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[cfg(feature = "monitoring")]
pub mod account_session;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod admin;
#[cfg(feature = "monitoring")]
pub mod advisor;
#[cfg(feature = "monitoring")]
pub mod agent_a2a;
#[cfg(feature = "monitoring")]
pub mod agent_atlas;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[cfg(feature = "monitoring")]
pub mod agent_cli_insight;
#[cfg(feature = "monitoring")]
pub mod agent_dataflow;
#[cfg(feature = "monitoring")]
pub mod agent_drift;
/// The folders each AI agent used, and what a list of folders allows.
#[cfg(feature = "monitoring")]
pub mod agent_folders;
#[cfg(feature = "monitoring")]
pub mod agent_framework_tags;
#[cfg(feature = "monitoring")]
pub mod agent_history;
#[cfg(feature = "monitoring")]
pub mod agent_memory;
#[cfg(feature = "monitoring")]
pub mod agent_owasp;
#[cfg(feature = "monitoring")]
pub mod agent_plugin;
#[cfg(feature = "monitoring")]
pub(crate) mod agent_plugin_icons;
#[cfg(feature = "monitoring")]
pub mod agent_provenance;
#[cfg(feature = "monitoring")]
pub mod agent_subprocess;
#[cfg(feature = "monitoring")]
pub mod agent_transcripts;
#[cfg(feature = "monitoring")]
pub mod agent_trust_controls;
#[cfg(feature = "monitoring")]
pub mod agent_visibility;
#[cfg(feature = "monitoring")]
pub mod agent_visibility_params;
#[cfg(feature = "monitoring")]
pub mod agent_visibility_params_db;
#[cfg(feature = "monitoring")]
pub mod agent_workspaces;
#[cfg(feature = "monitoring")]
pub mod ai_governance_detail;
/// The application comes back after an update that ended it: the helper on
/// macOS opens it.
#[cfg(any(target_os = "macos", test))]
#[cfg(feature = "monitoring")]
pub mod app_return;
pub mod backend;
#[cfg(all(
    feature = "monitoring",
    any(target_os = "macos", target_os = "linux", test)
))]
mod bounded_command;
/// The account behind a local RPC connection, and whether it may command the
/// service.
#[cfg(feature = "monitoring")]
pub mod caller_account;
/// The caller check's mode, as the params publish it and a policy pins it.
pub mod caller_check_mode;
pub mod ci_environment;
pub mod cloud_model_fallback;
#[cfg(feature = "monitoring")]
pub mod consent_documents;
#[cfg(feature = "monitoring")]
pub mod consent_documents_db;
#[cfg(feature = "monitoring")]
pub mod console_user;
#[cfg(feature = "monitoring")]
pub mod cve_detection_params_db;
#[cfg(feature = "monitoring")]
pub mod dev_tree_attestation;
/// A process started without a connection to EDAMAME's services.
pub mod disconnected;
#[cfg(feature = "monitoring")]
pub mod divergence_alert_text;
#[cfg(feature = "monitoring")]
pub mod file_reveal;
#[cfg(all(
    any(target_os = "macos", target_os = "windows", target_os = "linux"),
    feature = "fim"
))]
#[cfg(feature = "monitoring")]
pub mod fim_support;
/// INC-18: MCP tool-definition integrity (tool poisoning / rug-pull detection).
#[cfg(feature = "monitoring")]
pub mod harness_efficacy;
/// Whether an agent harness was started in print mode, from its command
/// line against the published markers (standalone + helper order).
#[cfg(feature = "monitoring")]
pub mod harness_launch;
pub mod health;
/// The helper's rule on the peers of its channel (the installed
/// application alone).
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[cfg(feature = "monitoring")]
pub mod helper_peer_rule;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod helper_proto;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[cfg(feature = "monitoring")]
pub mod helper_rx;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[cfg(feature = "monitoring")]
pub mod helper_rx_utility;
pub mod helper_state;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub mod helper_tx;
/// The helper's in-flight order table and the watchdog thread that reports
/// slow orders and a stalled async runtime. Platform-neutral.
#[cfg(feature = "monitoring")]
pub mod helper_watchdog;
pub mod history;
#[cfg(feature = "monitoring")]
pub mod llm_client;
/// Retention of the rolling file logs (the logger's).
mod log_retention;
pub mod logger;
/// Whether a Windows path only SYSTEM and the Administrators can change
/// (read from one handle that follows no link); refuses elsewhere.
pub mod machine_scope;
/// Managed (MDM) configuration: policy readers and the secrets file (2.0.2).
pub mod managed_config;
/// The managed preferences files of macOS beside CFPreferences: a policy
/// that arrives or goes while the program runs (the decisions are tested on
/// every platform).
#[cfg(any(target_os = "macos", test))]
mod managed_preferences;
#[cfg(feature = "monitoring")]
pub mod mcp_tool_integrity;
/// Authenticity of the downloaded models (`model-signatures`, 2.0.3).
pub mod model_authenticity;
/// The last verified download of each model, kept across a restart, and
/// the start that reads it.
#[cfg(feature = "monitoring")]
pub mod model_copies;
/// Crashes in native code on Windows, reported at the next start.
#[cfg(all(feature = "monitoring", any(target_os = "windows", test)))]
pub mod native_crash;
/// Raise the soft open-files limit of a long-running process (2.0.8).
pub mod open_files_limit;
pub mod order;
pub mod order_type;
pub mod owner_only_fs;
#[cfg(feature = "monitoring")]
pub mod peer_ids;
/// The connections a local TLS server holds before their handshake ends:
/// a deadline and a cap (the helper and the core's RPC server).
pub mod pre_handshake;
/// Operator hard kill of a process by pid (standalone + helper order).
#[cfg(feature = "monitoring")]
pub mod process_control;
#[cfg(feature = "monitoring")]
pub mod process_credential_signals;
#[cfg(feature = "monitoring")]
pub mod process_event_relay;
/// Open files of a batch of processes for the detector's live scan
/// (standalone + helper order).
#[cfg(feature = "monitoring")]
pub mod process_open_files;
#[cfg(feature = "monitoring")]
pub mod project_instructions;
/// Test-only regression corpus for the literal prompt-injection scanner
/// (INC-20's semantic detector is parked, 2026-09-08).
#[cfg(all(test, feature = "monitoring"))]
mod prompt_injection_corpus;
#[cfg(feature = "monitoring")]
pub mod published_agents;
#[cfg(feature = "monitoring")]
pub mod publisher_attestation;
#[cfg(feature = "monitoring")]
pub mod pwned;
pub mod redaction;
pub mod regular_file;
#[cfg(feature = "crash-reports")]
mod report_transport;
/// Who is on the other end of a local RPC connection (the
/// `resolve_rpc_peer` order and its shared function).
#[cfg(feature = "monitoring")]
pub mod rpc_peer;
pub mod runner_cli;
pub mod runtime;
pub mod score;
#[cfg(feature = "monitoring")]
pub mod secret_content_scan;
pub mod secret_store;
/// B4: the kernel-side sensors this process runs, for the core's coverage
/// record (standalone in process, on the app path through the helper).
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[cfg(feature = "monitoring")]
pub mod sensor_coverage;
/// The end of a Windows session, the last moment a program can save.
#[cfg(target_os = "windows")]
pub mod session_end;
/// The capture sessions the helper sends the application, with the version
/// tag of their layout.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
#[cfg(feature = "monitoring")]
pub mod session_payload;
/// The store-writer record and the transcript reader, for a consumer in
/// another process (standalone + helper order).
#[cfg(feature = "monitoring")]
pub mod store_writer_relay;
#[cfg(feature = "monitoring")]
pub mod sudoers_grading;
#[cfg(feature = "monitoring")]
pub mod supported_agents;
/// The params switches held at a start until the published params are known.
#[cfg(feature = "monitoring")]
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
#[cfg(feature = "monitoring")]
pub mod vuln_detector_params;
/// A file replaced as a whole, whatever stops its writer.
pub mod whole_file;
