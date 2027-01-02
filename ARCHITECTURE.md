# EDAMAME Foundation Architecture

Core library providing the helper protocol, threat assessment engine, and platform-specific security metrics.

## Overview

EDAMAME Foundation serves as the foundation for both the main application and its privileged helper component, enabling secure communication between them and implementing the security posture assessment engine.

## Module Structure

```
src/
├── lib.rs                         # Library entry point
│
│ # Core System
├── admin.rs                       # Platform-specific admin detection (desktop only)
├── version.rs                     # Version management
├── runtime.rs                     # Async runtime management
├── logger.rs                      # Structured logging with memory buffer
├── native_crash.rs                # Windows: crashes in native code, reported at the next start
│
│ # Helper Protocol (gRPC IPC, desktop only)
├── helper_proto.rs                # Protocol Buffer definitions
├── helper_rx.rs                   # Server-side (helper) implementation
├── helper_tx.rs                   # Client-side interface
├── helper_rx_utility.rs           # Helper utility order implementations
├── helper_state.rs                # Activation state management
├── app_return.rs                  # macOS helper: opens the application an update ended
│
│ # Threat Assessment
├── threat.rs                      # Core threat model structures
├── threat_factory.rs              # Threat model instantiation
├── threat_metrics_macos.rs        # macOS security checks
├── threat_metrics_windows.rs      # Windows security checks
├── threat_metrics_linux.rs        # Linux security checks
├── threat_metrics_ios.rs          # iOS security checks
├── threat_metrics_android.rs      # Android security checks
│
│ # Scoring & Policy
├── score.rs                       # Security score calculation
├── order.rs                       # Remediation order structures
├── order_type.rs                  # Order type definitions
├── history.rs                     # Order execution tracking
├── pwned.rs                       # Password breach detection
│
│ # Agentic / CVE / FIM Tunables
├── vuln_detector_params.rs        # CloudModel<CveDetectionParams> state and accessors
├── cve_detection_params_db.rs     # Embedded fallback JSON for CVE/FIM tunables
├── consent_documents.rs           # Operator consent markdown: GitHub first, embedded snapshot fallback
├── consent_documents_db.rs        # Generated match of consent/*.md (update-threats.sh)
├── fim_support.rs                 # Shared FIM watch-path/config helpers (desktop+fim only)
├── llm_client.rs                  # LLM provider client
│
│ # Supported agents (the EDAMAME plugins for them are closed since 2.4.0)
├── agent_plugin.rs                # Per-agent directories, registry rows, icons
├── agent_plugin_icons.rs          # Embedded agent icons (crate-internal)
├── supported_agents.rs            # The supported agents (built in; signed params add to them)
├── agent_workspaces.rs            # Which workspace a session is filed under
│                                  # (own / launched by another session /
│                                  # temporary group) and unique labels.
├── agent_folders/                 # Which folders each agent used, from its own
│   │                              # records. An act counts, a mention never does.
│   ├── mod.rs                     # The types, the second source (file changes),
│   │                              # merging, and what a list of folders allows.
│   ├── reader.rs                  # One bounded pass, from where the last ended.
│   ├── records.rs                 # What a line of each format says was done.
│   ├── stores.rs                  # Where each agent keeps its records.
│   ├── names.rs / disks.rs        # One name for a folder: links, case, short
│   │                              # names, network drives left alone.
│   └── always_allowed.rs          # The published folders of the agents.
├── agent_transcripts/             # Per-agent transcript adapters used by the
│   │                              # external observer in edamame_core. Compiles
│   │                              # on every target; mobile callers get empty
│   │                              # payloads since the agents it reads
│   │                              # run on desktop only.
│   ├── mod.rs                     # CollectOptions / CollectResult types,
│   │                              # `collect`, `collect_to_json` dispatcher,
│   │                              # `finish_session` (once-per-file post-pass:
│   │                              # economics override text, tool / denylist
│   │                              # events, parsed economics, tool errors)
│   │                              # and shared filesystem helpers.
│   │                              # `CollectOptions::include_raw_text = false`
│   │                              # ships derived data only (economics /
│   │                              # augmentation callers), keeping ~100 MB of
│   │                              # transcript text off the helper boundary.
│   ├── session_cache.rs           # Process-wide per-file session cache keyed
│   │                              # by (path, mtime, len); holds the finished
│   │                              # session, evicts oldest transcript first.
│   ├── launch.rs                  # How each session started (recorded cwd,
│   │                              # first timestamp, headless) and its tool
│   │                              # calls that launched an agent CLI, read
│   │                              # incrementally per file (subagent
│   │                              # transcripts with their session).
│   ├── parsing.rs                 # Path / URL / port / tool / command
│   │                              # extractors mirroring the Node-side
│   │                              # session_prediction_adapter.mjs.
│   ├── cursor.rs                  # ~/.cursor/projects walker.
│   ├── claude_code.rs             # ~/.claude/projects walker.
│   ├── claude_desktop.rs          # ~/.claude/projects + Cowork sessions root.
│   ├── codex.rs                   # ~/.codex/sessions rollout JSONL walker.
│   ├── hermes.rs                  # Hermes session walker.
│   └── openclaw.rs                # Best-effort host-resident OpenClaw probe.
├── peer_ids.rs                    # Peer identity management
│
│ # Cloud Integration
├── advisor.rs                     # Advisor module
├── backend.rs                     # Backend service interface
├── health.rs                      # Health metrics
└── runner_cli.rs                  # CLI command execution
```

## Helper Protocol

gRPC-based IPC between main app and privileged helper daemon:

```protobuf
message HelperRequest {
  required string ordertype = 1;     // "metricorder" or "utilityorder"
  required string subordertype = 2;  // Command name
  required string arg1 = 3;
  required string arg2 = 4;
  required string signature = 5;     // Threat model signature
  required string version = 6;
}

service EDAMAMEHelper {
  rpc Execute(HelperRequest) returns (HelperResponse);
}
```

### Order Types

**Metric Orders** (security operations):
- `capture` - Detect current threat status
- `remediate` - Apply security fix
- `rollback` - Undo security fix

**Utility Orders** (system operations):
- `helper_check` - Verify helper running
- `start_capture` / `stop_capture` - Packet capture control
- `get_sessions` - Retrieve network sessions
- `set_whitelist` / `set_blacklist` - Network filtering
- `broadcast_ping` - Network discovery
- `arp_resolve` / `mdns_resolve` - Address resolution
- `collect_agent_transcripts` - Read per-agent transcripts on the helper
  side and return a `RawReasoningSessionPayload`-shaped JSON to the core's
  external transcript observer (so the macOS-sandboxed app can ingest
  transcripts from the user's real home).
- `collect_agent_folders` - Read which folders an agent used from its records
  on the helper side: names and times, one bounded pass per order.
- `scan_secret_content` - Helper-side content scanner for sensitive paths
  surfaced by the attack pattern detector.
- `attest_dev_trees` - Helper-side dev-tree attestation (toolchain build
  trees, venvs, git index facts) for the same detector.

Both detector orders stop at a 25 s budget, below the core's 45 s bound on
the order, and report whether they did (`truncated`). The reply carrying that
flag is sent only to a caller whose `arg2` is `helper_tx::BUDGETED_REPLY_ARG`;
an empty `arg2` (cores before 2.0.3) gets the bare result array, and helpers
before 2.0.3 ignore `arg2` on these orders.

### Serialization

Session data is serialized using **bincode** (binary format) for performance:

| Call | Serialization | Notes |
|------|---------------|-------|
| `get_sessions` | bincode + base64 | ~5-10x smaller than JSON |
| `get_current_sessions` | bincode + base64 | ~5-10x smaller than JSON |
| `get_whitelist_exceptions` | bincode + base64 | |
| `get_blacklisted_sessions` | bincode + base64 | |
| Other utility calls | JSON or plain strings | Small payloads |

Base64 encoding is required because the protobuf `output` field is a string type.

bincode reads fields by position, so a session list is only readable in the
layout it was written in. The `get_sessions` and `get_whitelist_exceptions`
answers carry a version tag naming that layout (`session_payload.rs`,
`sessv1:`), checked before any field is read. The tag is sent only to a reader
that asks for it with its own tag in `arg2`: an application before 2.4.3 sends
an empty `arg2` and gets the list as before, and a helper before 2.4.3 ignores
`arg2` and answers without a tag, which is read as layout 1.

### Timeout Configuration

Long-running operations (e.g., 50k+ sessions) require extended timeouts:

| Setting | Client | Server | Purpose |
|---------|--------|--------|---------|
| HTTP/2 keep-alive interval | 30s | 30s | Detect dead connections |
| HTTP/2 keep-alive timeout | 120s | 120s | Max wait for ping response |
| Request timeout | 180s | - | Max time for RPC completion |
| Connection timeout | 120s | - | Max time to establish connection |

## Threat Model System

Hierarchical JSON schema with platform-specific implementations:

```rust
ThreatMetricJSON {
    name: String,           // "response to ping enabled"
    metrictype: String,     // "bool", "count", "percentage"
    dimension: String,      // "network", "credentials", etc.
    severity: i32,          // 1-10 weight
    tags: Vec<String>,      // ["PCI-DSS", "HIPAA"]
    implementation: ThreatMetricImplementationJSON {
        system: String,     // "macOS", "Windows", "Linux"
        class: String,      // "cli", "internal", "installer"
        elevation: String,  // "user", "admin", "system"
        target: String,     // Command to execute
    },
    remediation: ThreatMetricImplementationJSON,
    rollback: ThreatMetricImplementationJSON,
}
```

## Scoring Algorithm

```
For each threat metric:
  dimension = metric.dimension  // e.g., "network"
  severity = metric.severity

  dim[dimension].max += severity
  if metric.status == Inactive:  // Threat mitigated
    dim[dimension].current += severity

Per-dimension score = (current / max) * 100
Overall = weighted average of all dimensions
Stars = overall * 5 / 100  // 0-5 scale
```

## Threat Model Refresh Cadence

Threat models are fetched from the `threatmodels` GitHub repository at runtime
via the `CloudModel<ThreatMetrics>` mechanism. Each platform has its own JSON
file (e.g. `threatmodel-macOS.json`, `threatmodel-Windows.json`). The runtime
polls for signature changes and pulls updated models when available.

Each platform file also has a compiled-in fallback embedded at build time.
Fallback freshness varies by platform because the embedded snapshots are
updated at different points in the release cycle. When the device is offline or
the remote fetch fails, the engine uses the embedded fallback. This means
newly published threat checks may not appear until the device successfully
refreshes from the remote repository.

## Communication Flow

```
┌─────────────┐      gRPC/mTLS       ┌─────────────────┐
│  EDAMAME    │────────────────────► │  EDAMAME        │
│  App/Core   │                      │  Helper         │
│             │◄────────────────────│  (privileged)   │
└─────────────┘                      └─────────────────┘
      │                                      │
      │ ThreatMetricJSON                     │ Execute commands
      ▼                                      ▼
┌─────────────┐                      ┌─────────────────┐
│ Threat      │                      │ System          │
│ Models Repo │                      │ (root access)   │
└─────────────┘                      └─────────────────┘
```

## Dependencies

- `edamame_backend` - Backend data structures
- `threatmodels-rs` - Threat model definitions
- `flodbadd` - Network capture (optional)
- `undeadlock` - Deadlock detection
- `tonic` + `prost` - gRPC
- `tokio` - Async runtime
- `sentry` - Error tracking

## Related Documentation

- [README.md](README.md) - Library overview and ecosystem
- [proto/edamame.proto](proto/edamame.proto) - gRPC protocol definitions
