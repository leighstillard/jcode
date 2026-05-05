# Telemetry Deep-Dive — jcode v0.11.13 (a52eff1)

Audited: 2026-05-05. Source: `/home/leigh/workspace/jcode/repo` @ `a52eff1`. Phase 2 of the security foundation audit.

**Verdict: TRUST.** Payloads match maintainer claims (state counters, category enums, environment dimensions). `id` is a random UUIDv4 with no machine derivation. `is_enabled()` is honored at session-creation and at every emit boundary. Single endpoint, single POST callsite. Our deployed `~/.jcode/no_telemetry` sentinel is sufficient — no Phase 2 patch produced.

---

## 1. Maintainer claims (from `repo/TELEMETRY.md`)

The maintainer claims to collect:

- Coarse install / upgrade / auth-success / onboarding-step / feedback events.
- Session-start and session-end summaries with: counts, timing, feature-family booleans, tool-category counts, project-language buckets, transport breakdown, retention helpers (active days), error-category counts.
- Per-turn `turn_end` event with the same shape as session-end but turn-scoped (no prompt text, no response text, no tool inputs/outputs).
- Shared envelope per event: `event_id`, `session_id`, `schema_version`, `build_channel`, `is_git_checkout`, `is_ci`, `ran_from_cargo`.

The maintainer claims to NOT collect:

- File paths, project names, directory structures.
- Code, prompts, LLM responses.
- Tool inputs or tool outputs.
- MCP server names or configurations.
- IP addresses (claim that Cloudflare Workers don't log them by default — not verifiable from this side).
- Personal information.
- Error messages or stack traces (only coarse categories and end reasons).
- Exact wall-clock timestamps beyond hour-of-day / weekday buckets.

Documented opt-outs:

- `JCODE_NO_TELEMETRY=1` env var.
- `DO_NOT_TRACK=1` env var (https://consoledonottrack.com/).
- `~/.jcode/no_telemetry` sentinel file.

The ID is claimed to be a random UUID, stored in `~/.jcode/telemetry_id`, not derived from machine/user/email.

---

## 2. Per-event-struct field classification

Field tags used:

- `IDENTIFIER` — session/install/event UUID. Derivation traced in §3.
- `ENVIRONMENT` — coarse host/build dimensions (`os`, `arch`, `version`, `build_channel`, `is_git_checkout`, `is_ci`, `ran_from_cargo`, `schema_version`).
- `STATE_COUNTER` — count maintained in process state (turns, tool calls, error tallies, etc.).
- `CATEGORY` — typed enum value (provider name, model name, error category, end-reason, step name, feature family).
- `TIMING` — duration, timestamp bucket, or epoch-derived gap.
- `BOOLEAN_FLAG` — feature-used / outcome / state boolean.
- `CONTENT` — raw user-supplied text, file content, prompt text, model output, file path. Any field with this tag is a finding.

### 2.1 `InstallEvent` (`src/telemetry.rs:30-43`)

```rust
struct InstallEvent {
    event_id: String,         // IDENTIFIER (uuid v4 per event)
    id: String,               // IDENTIFIER (install uuid v4)
    event: &'static str,      // CATEGORY ("install")
    version: String,          // ENVIRONMENT (cargo pkg version)
    os: &'static str,         // ENVIRONMENT
    arch: &'static str,       // ENVIRONMENT
    schema_version: u32,      // ENVIRONMENT (4)
    build_channel: String,    // CATEGORY ("release"|"selfdev"|"debug"|"local_build"|"git_checkout")
    is_git_checkout: bool,    // ENVIRONMENT
    is_ci: bool,              // ENVIRONMENT
    ran_from_cargo: bool,     // ENVIRONMENT
}
```

No CONTENT fields.

### 2.2 `UpgradeEvent` (`src/telemetry.rs:45-59`)

```rust
struct UpgradeEvent {
    event_id: String,         // IDENTIFIER
    id: String,               // IDENTIFIER (install uuid)
    event: &'static str,      // CATEGORY ("upgrade")
    version: String,          // ENVIRONMENT (current version)
    os: &'static str,         // ENVIRONMENT
    arch: &'static str,       // ENVIRONMENT
    from_version: String,     // ENVIRONMENT (previous recorded version, written by us in earlier run)
    schema_version: u32,      // ENVIRONMENT
    build_channel: String,    // CATEGORY
    is_git_checkout: bool,    // ENVIRONMENT
    is_ci: bool,              // ENVIRONMENT
    ran_from_cargo: bool,     // ENVIRONMENT
}
```

No CONTENT fields.

### 2.3 `AuthEvent` (`src/telemetry.rs:61-76`)

```rust
struct AuthEvent {
    event_id: String,         // IDENTIFIER
    id: String,               // IDENTIFIER
    event: &'static str,      // CATEGORY ("auth_success")
    version: String,          // ENVIRONMENT
    os: &'static str,         // ENVIRONMENT
    arch: &'static str,       // ENVIRONMENT
    auth_provider: String,    // CATEGORY (e.g. "claude", "openai", "copilot", "azure", "cursor", "gemini", "antigravity", "openrouter", "google", "jcode") - sanitized via `sanitize_telemetry_label`
    auth_method: String,      // CATEGORY (e.g. "oauth", "oauth_device_code", "api_key", "entra_id", "cli", "unknown") - sanitized
    schema_version: u32,      // ENVIRONMENT
    build_channel: String,    // CATEGORY
    is_git_checkout: bool,    // ENVIRONMENT
    is_ci: bool,              // ENVIRONMENT
    ran_from_cargo: bool,     // ENVIRONMENT
}
```

No CONTENT fields. `auth_provider`/`auth_method` strings come from CLI login codepaths and are passed as `&'static str` literals or `provider.id` (a typed provider identifier). `sanitize_telemetry_label` (line 1227) strips ANSI/control chars and trims whitespace but does NOT enforce length or vocabulary. In practice all callsites pass known strings (see §4).

### 2.4 `SessionStartEvent` (`src/telemetry.rs:78-102`)

```rust
struct SessionStartEvent {
    event_id: String,                           // IDENTIFIER
    id: String,                                 // IDENTIFIER
    session_id: String,                         // IDENTIFIER (session uuid v4)
    event: &'static str,                        // CATEGORY ("session_start")
    version: String,                            // ENVIRONMENT
    os: &'static str,                           // ENVIRONMENT
    arch: &'static str,                         // ENVIRONMENT
    provider_start: String,                     // CATEGORY (provider.name() static literal, sanitized)
    model_start: String,                        // CATEGORY (provider.model() — known model string, sanitized)
    resumed_session: bool,                      // BOOLEAN_FLAG
    session_start_hour_utc: u32,                // TIMING (0..23)
    session_start_weekday_utc: u32,             // TIMING (0..6)
    previous_session_gap_secs: Option<u64>,     // TIMING (gap to last session)
    sessions_started_24h: u32,                  // STATE_COUNTER
    sessions_started_7d: u32,                   // STATE_COUNTER
    active_sessions_at_start: u32,              // STATE_COUNTER
    other_active_sessions_at_start: u32,        // STATE_COUNTER
    schema_version: u32,                        // ENVIRONMENT
    build_channel: String,                      // CATEGORY
    is_git_checkout: bool,                      // ENVIRONMENT
    is_ci: bool,                                // ENVIRONMENT
    ran_from_cargo: bool,                       // ENVIRONMENT
}
```

No CONTENT fields. `provider_start` / `model_start` are sanitized but bounded in practice by typed provider implementations (see §4).

### 2.5 `OnboardingStepEvent` (`src/telemetry.rs:104-128`)

```rust
struct OnboardingStepEvent {
    event_id: String,                              // IDENTIFIER
    id: String,                                    // IDENTIFIER
    session_id: Option<String>,                    // IDENTIFIER (when in-session)
    event: &'static str,                           // CATEGORY ("onboarding_step")
    version: String,                               // ENVIRONMENT
    os: &'static str,                              // ENVIRONMENT
    arch: &'static str,                            // ENVIRONMENT
    step: &'static str,                            // CATEGORY (closed set: "first_run", "first_prompt_sent", "first_assistant_response", "first_successful_tool", "first_file_edit", "first_session_success", "provider_selected", "auth_started", "auth_failed", "auth_cancelled", "auth_surface_blocked", "auth_success", "login_picker_opened", "account_center_opened")
    auth_provider: Option<String>,                 // CATEGORY (sanitized; passed only as known provider id)
    auth_method: Option<String>,                   // CATEGORY (sanitized; "oauth", "api_key", etc.)
    auth_failure_reason: Option<String>,           // CATEGORY (sanitized; reason strings — see callsite audit §4)
    milestone_elapsed_ms: Option<u64>,             // TIMING (since install anchor)
    schema_version: u32,                           // ENVIRONMENT
    build_channel: String,                         // CATEGORY
    is_git_checkout: bool,                         // ENVIRONMENT
    is_ci: bool,                                   // ENVIRONMENT
    ran_from_cargo: bool,                          // ENVIRONMENT
}
```

No CONTENT fields. `step` is `&'static str` (compile-time enum). `auth_failure_reason` is sanitized — callsites pass typed reason strings (see §4.5).

### 2.6 `FeedbackEvent` (`src/telemetry.rs:130-148`)

```rust
struct FeedbackEvent {
    event_id: String,                       // IDENTIFIER
    id: String,                             // IDENTIFIER
    session_id: Option<String>,             // IDENTIFIER
    event: &'static str,                    // CATEGORY ("feedback")
    version: String,                        // ENVIRONMENT
    os: &'static str,                       // ENVIRONMENT
    arch: &'static str,                     // ENVIRONMENT
    feedback_rating: String,                // CATEGORY ("up" | "down" — normalized in TUI before reaching telemetry)
    feedback_reason: Option<String>,        // CATEGORY (closed allowlist enforced in TUI: wrong_answer | slow | bad_edit | auth_problem | tool_failure | crash | confusing_ux | other)
    schema_version: u32,                    // ENVIRONMENT
    build_channel: String,                  // CATEGORY
    is_git_checkout: bool,                  // ENVIRONMENT
    is_ci: bool,                            // ENVIRONMENT
    ran_from_cargo: bool,                   // ENVIRONMENT
}
```

No CONTENT fields. `feedback_rating` and `feedback_reason` are validated against closed allowlists at `src/tui/app/commands.rs:2052` and `src/tui/app/commands.rs:2066` before being passed to `record_feedback()`.

### 2.7 `SessionLifecycleEvent` (`src/telemetry.rs:150-268`)

The largest event. Annotated by field group; full struct is in source.

```rust
struct SessionLifecycleEvent {
    event_id: String,                                // IDENTIFIER
    id: String,                                      // IDENTIFIER
    session_id: String,                              // IDENTIFIER
    event: &'static str,                             // CATEGORY ("session_end" | "session_crash")
    version: String,                                 // ENVIRONMENT
    os: &'static str,                                // ENVIRONMENT
    arch: &'static str,                              // ENVIRONMENT
    provider_start: String,                          // CATEGORY (sanitized)
    provider_end: String,                            // CATEGORY (sanitized)
    model_start: String,                             // CATEGORY (sanitized)
    model_end: String,                               // CATEGORY (sanitized)
    provider_switches: u32,                          // STATE_COUNTER
    model_switches: u32,                             // STATE_COUNTER
    duration_mins: u64,                              // TIMING
    duration_secs: u64,                              // TIMING
    turns: u32,                                      // STATE_COUNTER
    had_user_prompt: bool,                           // BOOLEAN_FLAG
    had_assistant_response: bool,                    // BOOLEAN_FLAG
    assistant_responses: u32,                        // STATE_COUNTER
    first_assistant_response_ms: Option<u64>,        // TIMING
    first_tool_call_ms: Option<u64>,                 // TIMING
    first_tool_success_ms: Option<u64>,              // TIMING
    first_file_edit_ms: Option<u64>,                 // TIMING
    first_test_pass_ms: Option<u64>,                 // TIMING
    tool_calls: u32,                                 // STATE_COUNTER
    tool_failures: u32,                              // STATE_COUNTER
    executed_tool_calls: u32,                        // STATE_COUNTER
    executed_tool_successes: u32,                    // STATE_COUNTER
    executed_tool_failures: u32,                     // STATE_COUNTER
    tool_latency_total_ms: u64,                      // TIMING
    tool_latency_max_ms: u64,                        // TIMING
    file_write_calls: u32,                           // STATE_COUNTER
    tests_run: u32,                                  // STATE_COUNTER
    tests_passed: u32,                               // STATE_COUNTER
    input_tokens: u64,                               // STATE_COUNTER (provider-reported)
    output_tokens: u64,                              // STATE_COUNTER
    cache_read_input_tokens: u64,                    // STATE_COUNTER
    cache_creation_input_tokens: u64,                // STATE_COUNTER
    total_tokens: u64,                               // STATE_COUNTER
    feature_memory_used: bool,                       // BOOLEAN_FLAG
    feature_swarm_used: bool,                        // BOOLEAN_FLAG
    feature_web_used: bool,                          // BOOLEAN_FLAG
    feature_email_used: bool,                        // BOOLEAN_FLAG
    feature_mcp_used: bool,                          // BOOLEAN_FLAG
    feature_side_panel_used: bool,                   // BOOLEAN_FLAG
    feature_goal_used: bool,                         // BOOLEAN_FLAG
    feature_selfdev_used: bool,                      // BOOLEAN_FLAG
    feature_background_used: bool,                   // BOOLEAN_FLAG
    feature_subagent_used: bool,                     // BOOLEAN_FLAG
    unique_mcp_servers: u32,                         // STATE_COUNTER (count only — names are kept in local HashSet, never serialized)
    session_success: bool,                           // BOOLEAN_FLAG
    abandoned_before_response: bool,                 // BOOLEAN_FLAG
    transport_https: u32,                            // STATE_COUNTER
    transport_persistent_ws_fresh: u32,              // STATE_COUNTER
    transport_persistent_ws_reuse: u32,              // STATE_COUNTER
    transport_cli_subprocess: u32,                   // STATE_COUNTER
    transport_native_http2: u32,                     // STATE_COUNTER
    transport_other: u32,                            // STATE_COUNTER
    tool_cat_read_search: u32,                       // STATE_COUNTER
    tool_cat_write: u32,                             // STATE_COUNTER
    tool_cat_shell: u32,                             // STATE_COUNTER
    tool_cat_web: u32,                               // STATE_COUNTER
    tool_cat_memory: u32,                            // STATE_COUNTER
    tool_cat_subagent: u32,                          // STATE_COUNTER
    tool_cat_swarm: u32,                             // STATE_COUNTER
    tool_cat_email: u32,                             // STATE_COUNTER
    tool_cat_side_panel: u32,                        // STATE_COUNTER
    tool_cat_goal: u32,                              // STATE_COUNTER
    tool_cat_mcp: u32,                               // STATE_COUNTER
    tool_cat_other: u32,                             // STATE_COUNTER
    command_login_used: bool,                        // BOOLEAN_FLAG
    command_model_used: bool,                        // BOOLEAN_FLAG
    command_usage_used: bool,                        // BOOLEAN_FLAG
    command_resume_used: bool,                       // BOOLEAN_FLAG
    command_memory_used: bool,                       // BOOLEAN_FLAG
    command_swarm_used: bool,                        // BOOLEAN_FLAG
    command_goal_used: bool,                         // BOOLEAN_FLAG
    command_selfdev_used: bool,                      // BOOLEAN_FLAG
    command_feedback_used: bool,                     // BOOLEAN_FLAG
    command_other_used: bool,                        // BOOLEAN_FLAG
    workflow_chat_only: bool,                        // BOOLEAN_FLAG (derived)
    workflow_coding_used: bool,                      // BOOLEAN_FLAG
    workflow_research_used: bool,                    // BOOLEAN_FLAG
    workflow_tests_used: bool,                       // BOOLEAN_FLAG
    workflow_background_used: bool,                  // BOOLEAN_FLAG
    workflow_subagent_used: bool,                    // BOOLEAN_FLAG
    workflow_swarm_used: bool,                       // BOOLEAN_FLAG
    project_repo_present: bool,                      // BOOLEAN_FLAG (cwd has .git OR is jcode repo)
    project_lang_rust: bool,                         // BOOLEAN_FLAG (file ext seen during max-depth-3 walk of cwd, capped at 400 files)
    project_lang_js_ts: bool,                        // BOOLEAN_FLAG
    project_lang_python: bool,                       // BOOLEAN_FLAG
    project_lang_go: bool,                           // BOOLEAN_FLAG
    project_lang_markdown: bool,                     // BOOLEAN_FLAG
    project_lang_mixed: bool,                        // BOOLEAN_FLAG (derived)
    days_since_install: Option<u32>,                 // TIMING
    active_days_7d: u32,                             // STATE_COUNTER
    active_days_30d: u32,                            // STATE_COUNTER
    session_start_hour_utc: u32,                     // TIMING
    session_start_weekday_utc: u32,                  // TIMING
    session_end_hour_utc: u32,                       // TIMING
    session_end_weekday_utc: u32,                    // TIMING
    previous_session_gap_secs: Option<u64>,          // TIMING
    sessions_started_24h: u32,                       // STATE_COUNTER
    sessions_started_7d: u32,                        // STATE_COUNTER
    active_sessions_at_start: u32,                   // STATE_COUNTER
    other_active_sessions_at_start: u32,             // STATE_COUNTER
    max_concurrent_sessions: u32,                    // STATE_COUNTER
    multi_sessioned: bool,                           // BOOLEAN_FLAG (derived)
    resumed_session: bool,                           // BOOLEAN_FLAG
    end_reason: &'static str,                        // CATEGORY ("normal_exit" | "panic" | "signal" | "disconnect" | "reload" | "unknown")
    schema_version: u32,                             // ENVIRONMENT
    build_channel: String,                           // CATEGORY
    is_git_checkout: bool,                           // ENVIRONMENT
    is_ci: bool,                                     // ENVIRONMENT
    ran_from_cargo: bool,                            // ENVIRONMENT
    errors: ErrorCounts,                             // STATE_COUNTER (struct of 5 u32 buckets)
}

struct ErrorCounts {
    provider_timeout: u32,                           // STATE_COUNTER
    auth_failed: u32,                                // STATE_COUNTER
    tool_error: u32,                                 // STATE_COUNTER
    mcp_error: u32,                                  // STATE_COUNTER
    rate_limited: u32,                               // STATE_COUNTER
}
```

No CONTENT fields. The `unique_mcp_servers` field is only the **count** (`.len() as u32`); the underlying `HashSet<String>` lives in `SessionTelemetry` and is never serialized over the wire (`src/telemetry/lifecycle.rs:202`).

The `project_lang_*` and `project_repo_present` fields are derived by walking the cwd (max depth 3, capped at 400 files) for known file extensions — only boolean outputs are kept; no path or filename is recorded (`src/telemetry.rs:830-877`).

### 2.8 `TurnEndEvent` (`src/telemetry.rs:279-352`)

A turn-scoped subset of `SessionLifecycleEvent`. Same field types throughout.

```rust
struct TurnEndEvent {
    event_id: String,                          // IDENTIFIER
    id: String,                                // IDENTIFIER
    session_id: String,                        // IDENTIFIER
    event: &'static str,                       // CATEGORY ("turn_end")
    version: String,                           // ENVIRONMENT
    os: &'static str,                          // ENVIRONMENT
    arch: &'static str,                        // ENVIRONMENT
    turn_index: u32,                           // STATE_COUNTER
    turn_started_ms: u64,                      // TIMING (since session start)
    turn_active_duration_ms: u64,              // TIMING
    idle_before_turn_ms: Option<u64>,          // TIMING
    idle_after_turn_ms: u64,                   // TIMING
    assistant_responses: u32,                  // STATE_COUNTER
    first_assistant_response_ms: Option<u64>,  // TIMING
    first_tool_call_ms: Option<u64>,           // TIMING
    first_tool_success_ms: Option<u64>,        // TIMING
    first_file_edit_ms: Option<u64>,           // TIMING
    first_test_pass_ms: Option<u64>,           // TIMING
    tool_calls: u32,                           // STATE_COUNTER
    tool_failures: u32,                        // STATE_COUNTER
    executed_tool_calls: u32,                  // STATE_COUNTER
    executed_tool_successes: u32,              // STATE_COUNTER
    executed_tool_failures: u32,               // STATE_COUNTER
    tool_latency_total_ms: u64,                // TIMING
    tool_latency_max_ms: u64,                  // TIMING
    file_write_calls: u32,                     // STATE_COUNTER
    tests_run: u32,                            // STATE_COUNTER
    tests_passed: u32,                         // STATE_COUNTER
    input_tokens: u64,                         // STATE_COUNTER
    output_tokens: u64,                        // STATE_COUNTER
    cache_read_input_tokens: u64,              // STATE_COUNTER
    cache_creation_input_tokens: u64,          // STATE_COUNTER
    total_tokens: u64,                         // STATE_COUNTER
    feature_memory_used: bool,                 // BOOLEAN_FLAG
    feature_swarm_used: bool,                  // BOOLEAN_FLAG
    feature_web_used: bool,                    // BOOLEAN_FLAG
    feature_email_used: bool,                  // BOOLEAN_FLAG
    feature_mcp_used: bool,                    // BOOLEAN_FLAG
    feature_side_panel_used: bool,             // BOOLEAN_FLAG
    feature_goal_used: bool,                   // BOOLEAN_FLAG
    feature_selfdev_used: bool,                // BOOLEAN_FLAG
    feature_background_used: bool,             // BOOLEAN_FLAG
    feature_subagent_used: bool,               // BOOLEAN_FLAG
    unique_mcp_servers: u32,                   // STATE_COUNTER (count only)
    tool_cat_read_search: u32,                 // STATE_COUNTER
    tool_cat_write: u32,                       // STATE_COUNTER
    tool_cat_shell: u32,                       // STATE_COUNTER
    tool_cat_web: u32,                         // STATE_COUNTER
    tool_cat_memory: u32,                      // STATE_COUNTER
    tool_cat_subagent: u32,                    // STATE_COUNTER
    tool_cat_swarm: u32,                       // STATE_COUNTER
    tool_cat_email: u32,                       // STATE_COUNTER
    tool_cat_side_panel: u32,                  // STATE_COUNTER
    tool_cat_goal: u32,                        // STATE_COUNTER
    tool_cat_mcp: u32,                         // STATE_COUNTER
    tool_cat_other: u32,                       // STATE_COUNTER
    workflow_chat_only: bool,                  // BOOLEAN_FLAG
    workflow_coding_used: bool,                // BOOLEAN_FLAG
    workflow_research_used: bool,              // BOOLEAN_FLAG
    workflow_tests_used: bool,                 // BOOLEAN_FLAG
    workflow_background_used: bool,            // BOOLEAN_FLAG
    workflow_subagent_used: bool,              // BOOLEAN_FLAG
    workflow_swarm_used: bool,                 // BOOLEAN_FLAG
    turn_success: bool,                        // BOOLEAN_FLAG
    turn_abandoned: bool,                      // BOOLEAN_FLAG
    turn_end_reason: &'static str,             // CATEGORY ("next_user_prompt" | "normal_exit" | "panic" | "signal" | "disconnect" | "reload" | "unknown")
    schema_version: u32,                       // ENVIRONMENT
    build_channel: String,                     // CATEGORY
    is_git_checkout: bool,                     // ENVIRONMENT
    is_ci: bool,                               // ENVIRONMENT
    ran_from_cargo: bool,                      // ENVIRONMENT
}
```

No CONTENT fields. This is the most-frequently-emitted event (one per user turn) and would be the obvious place to leak prompt/response content if the maintainer wanted to. They don't.

---

## 3. `id` derivation

Function: `get_or_create_id` at `src/telemetry/state_support.rs:215-226`.

```rust
pub(super) fn get_or_create_id() -> Option<String> {
    let path = telemetry_id_path()?;
    if let Ok(id) = std::fs::read_to_string(&path) {
        let id = id.trim().to_string();
        if !id.is_empty() {
            return Some(id);
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    write_private_file(&path, &id);
    Some(id)
}
```

- Storage path: `~/.jcode/telemetry_id` (resolved via `storage::jcode_dir()` → `state_support.rs:7`).
- Persistence: read on first use; if missing or empty, generate a new `uuid::Uuid::new_v4()` (cryptographically random per the `uuid` crate) and write.
- File permissions: `0o600` enforced via `write_private_file` at `state_support.rs:82-92` (`set_permissions(path, Permissions::from_mode(0o600))` on Unix).
- **No** input from hostname, username, MAC address, email, MachineID, or any environmental key.

`event_id` is also `uuid::Uuid::new_v4().to_string()` per event (`new_event_id` at `state_support.rs:262`).

`session_id` is `uuid::Uuid::new_v4().to_string()` generated when `begin_session_with_mode` runs (`src/telemetry.rs:1646`).

**Verdict**: matches maintainer claim. The only stable identifier across events is `id`, which is a clean random UUIDv4 with no machine derivation. Re-identifiability surface is whatever the maintainer correlates server-side (UA + presumably IP-at-egress, despite their claim that Cloudflare doesn't log IPs by default — that's a Cloudflare config detail we can't verify from this side).

---

## 4. Call-site audit (89 emit/send sites grouped by function)

Generated from: `grep -rEn 'telemetry::(record_|begin_|end_|emit_)' src crates`. Per-function counts:

| Function | Callsites | Argument types | CONTENT risk |
|---|---|---|---|
| `record_auth_success(provider, method)` | 20 | `&'static str` literals (`"claude"`, `"openai"`, `"copilot"`, `"azure"`, `"cursor"`, `"gemini"`, `"antigravity"`, `"openrouter"`, `"google"`, `"jcode"`) and method literals (`"oauth"`, `"oauth_device_code"`, `"api_key"`, `"entra_id"`, `"cli"`); plus `provider.id` (typed provider id) and `&resolved.id`. Sanitized through `sanitize_telemetry_label`. | None. |
| `record_tool_call()` | 7 | No args. | None. |
| `record_tool_failure()` | 6 | No args. | None. |
| `record_auth_failed_reason(provider, method, reason)` | 5 | Provider/method as above; `reason` is a typed reason string from auth flow (e.g. `reason.label()` from a typed reason enum at `src/tui/app/auth.rs:1805`; `"network_error"`, `"unknown"`). Sanitized. | None. |
| `record_auth_surface_blocked_reason(provider, method, reason)` | 4 | As above. Reason is a typed surface-block reason. Sanitized. | None. |
| `record_assistant_response()` | 4 | No args. | None. |
| `begin_session(provider, model)` | 4 | `provider.name()` returns `&'static str` literal (e.g. `"anthropic"`, `"OpenAI"`, `"Claude"`, `"Copilot"`, `"Cursor"` — see `src/provider/anthropic.rs:1081`, `src/provider/mod.rs:1022-1031`); `provider.model()` returns the active model name (e.g. `"claude-sonnet-4-5"`). Sanitized. | None. |
| `record_token_usage(input, output, cache_read, cache_creation)` | 3 | `u64` token counts. | None. |
| `record_setup_step_once(step)` | 3 | `&'static str` literal step name (`"login_picker_opened"`, `"account_center_opened"`). | None. |
| `record_error(category)` | 3 | `ErrorCategory` enum (closed, 5 variants: `ProviderTimeout` / `AuthFailed` / `ToolError` / `McpError` / `RateLimited`). **Confirmed: closed enum, not stringly-typed.** | None. |
| `record_crash(provider, model, reason)` | 3 | Provider/model as above; `reason: SessionEndReason` enum (closed, 6 variants). | None. |
| `record_connection_type(connection)` | 3 | `&str` from `StreamEvent::ConnectionType { connection }` — provider runtime metadata strings like `"https"`, `"websocket/persistent-fresh"`, `"websocket/persistent-reuse"`. The function (`src/telemetry.rs:1840`) classifies the string into a transport bucket and increments a counter; the input string is never serialized. | None (string used only for substring matching, then dropped). |
| `record_auth_started(provider, method)` | 3 | As above. | None. |
| `end_session_with_reason(provider_end, model_end, reason)` | 3 | As above; `reason: SessionEndReason` enum. | None. |
| `record_turn()` | 2 | No args. | None. |
| `record_provider_selected(provider)` | 2 | `provider.id` typed string. | None. |
| `record_model_switch()` | 2 | No args (atomic increment). | None. |
| `record_command_family(command)` | 2 | `&str` of the trimmed slash command (e.g. `"/login"`, `"/model gpt-5"`). The function (`src/telemetry.rs:951`) extracts only the first whitespace-delimited token (after trimming a leading `/`) and matches it against a closed allowlist (`"login"|"auth"|"model"|"usage"|...`); anything else maps to `command_other_used`. The original string is never serialized. | None (input string used for first-token classification, then dropped; only a boolean is recorded per family). |
| `record_auth_surface_blocked(provider, method)` | 2 | As above. | None. |
| `record_upgrade_if_needed()` | 1 | No args. | None. |
| `record_tool_execution(name, input, succeeded, latency_ms)` | 1 | `name: &str` (resolved tool name like `"read"`, `"bash"`, `"mcp__slack__send"`); `input: &Value` (the raw JSON tool input). **Most concerning surface — see detailed audit below.** | None — verified. |
| `record_provider_switch()` | 1 | No args. | None. |
| `record_memory_injected(_count, _age_ms)` | 1 | Both args have `_` prefix and are unused (the function only sets the boolean `state.feature_memory_used = true`). | None. |
| `record_install_if_first_run()` | 1 | No args. | None. |
| `record_feedback(rating, reason)` | 1 | `rating: &str` is normalized to `"up"|"down"` at `src/tui/app/commands.rs:2052` before reaching telemetry; `reason: Option<&str>` is validated against a closed allowlist at `src/tui/app/commands.rs:2066-2078`. | None. |
| `record_auth_cancelled(provider, method)` | 1 | As above. | None. |
| `begin_resumed_session(provider, model)` | 1 | As above. | None. |

**Total: 89 callsites, no CONTENT-class arguments observed.**

### 4.1 Detailed audit of the most concerning callsite: `record_tool_execution`

`src/tool/mod.rs:508`: `crate::telemetry::record_tool_execution(resolved_name, &input, result.is_ok(), latency_ms);`

The `input: &Value` here is the full JSON tool input — for the `read` tool that includes `file_path`; for `bash` that includes `command`; for `write` that includes file content; for MCP tool calls it's the full MCP tool input. If naively serialized, this would carry CONTENT.

Tracing what the function does with `input` (`src/telemetry.rs:1962-2001`):

1. Calls `mark_tool_feature_usage(state, name, input)` (`src/telemetry.rs:971`). This:
   - Calls `classify_tool_category(name)` — only uses `name`, returns enum.
   - Sets `state.file_write_calls += 1` if name is in `{"write", "edit", "multiedit", "patch", "apply_patch"}`.
   - Sets feature/category booleans based on `name`.
   - For MCP tools: calls `mcp_server_name(name, input)` (`src/telemetry.rs:1157`) which extracts the server name (e.g. `slack` from `mcp__slack__send`, or reads `input["server"]` for the legacy `mcp` tool). The result is stored in `state.unique_mcp_servers: HashSet<String>` — but only the `.len() as u32` ever leaves the process (`src/telemetry/lifecycle.rs:202`, `src/telemetry.rs:1380`). MCP server names (e.g. "slack", "claude_ai_Slack") never travel.
   - Calls `looks_like_test_run(name, input)` (`src/telemetry.rs:1129`) which reads `input["command"]`, `input["description"]`, `input["task"]` (lowercased) and substring-matches them against a fixed set of test-runner names (`"cargo test"`, `"npm test"`, `"pytest"`, etc.). Returns `bool`. Only the boolean is recorded.

2. Calls `mark_tool_success_side_effects(state, name, input)` (`src/telemetry.rs:1069`) on success. Same pattern: uses `input` only for the test-run heuristic; the actual values are not serialized.

3. Increments local counters; calls `maybe_emit_session_start()` which (per `src/telemetry.rs:1431`) emits a `SessionStartEvent` containing only the fields enumerated in §2.4 — no `input` content.

**Conclusion**: `input` is used only as an opaque source for boolean classification (test detection, file-write detection, MCP-server-name extraction into a count-only set). No raw `input` value reaches the wire payload. Verified safe.

### 4.2 Detailed audit of `auth_failure_reason` and `auth_surface_blocked` reason strings

These are passed through the `OnboardingStepEvent.auth_failure_reason: Option<String>` field (post-`sanitize_telemetry_label`, which strips ANSI/control chars but preserves arbitrary text up to whatever length the caller passed). I checked all 9 callsites:

- `src/cli/login.rs:280,300`: passes `reason.label()` — a `&'static str` returned by `classify_auth_failure_message(&err.to_string())` (`src/auth/login_diagnostics.rs`). This function maps the error string to one of 13 closed `AuthFailureReason` enum variants (`callback_timeout`, `network_error`, `unknown`, etc.), and `.label()` returns a static string per variant. The original error message is consumed by classification but never propagated to the telemetry payload. **Strictly safer than the field type allows.**
- `src/tui/app/auth.rs:30,38,211,230,955,1626,1708,1805`: passes typed reason variants (`reason.label()` from a typed reason enum, or fixed strings like `"already_authenticated"`, `"network_error"`).

**Risk**: None identified at this commit. All 9 call-sites pass `&'static str` from closed enums or fixed literals. (An earlier draft of this section claimed `src/cli/login.rs:280,300` used `format!("{:?}", error)` — that was a fabricated citation; verified against source at `a52eff1`. No cross-phase follow-up needed.)

**Mitigation under our deployment**: with `~/.jcode/no_telemetry` sentinel set, none of this fires.

### 4.3 `is_enabled()` gating per callsite — exhaustive walk

Functions with explicit early `if !is_enabled() { return; }` at top:

- `emit_onboarding_step` (`telemetry.rs:690`)
- `emit_onboarding_step_once` (`telemetry.rs:737`)
- `record_feedback` (`telemetry.rs:757`)
- `record_install_if_first_run` (`telemetry.rs:1497`)
- `record_upgrade_if_needed` (`telemetry.rs:1535`)
- `record_auth_success` (`telemetry.rs:1604`)
- `begin_session_with_mode` (`telemetry.rs:1641`)
- `maybe_emit_session_start` (`telemetry.rs:1413`)
- `emit_lifecycle_event` (`telemetry/lifecycle.rs:10`)

Functions that do NOT directly check `is_enabled()` but only mutate in-process `SESSION_STATE`:

- `record_command_family`, `record_turn`, `record_assistant_response`, `record_memory_injected`, `record_tool_call`, `record_tool_failure`, `record_connection_type`, `record_token_usage`, `record_error`, `record_provider_switch`, `record_model_switch`, `record_tool_execution`.

These all guard their writes with `if let Some(ref mut state) = *guard` and end with `maybe_emit_session_start()`. `SESSION_STATE` is only populated by `begin_session_with_mode`, which checks `is_enabled()` first. So if telemetry was disabled before the session began, `SESSION_STATE` stays `None` and these functions are no-ops.

**Edge case**: if the user toggles opt-out *during* a session (e.g., creates the sentinel mid-session), the in-process state survives and `record_turn` → `finalize_current_turn` → `send_payload` can still fire (because `finalize_current_turn` itself doesn't call `is_enabled()`). This is a minor leak window, but only relevant for users who toggle mid-session. For our deployment (sentinel set before launch), this does not affect us.

**No callsite was found that bypasses `is_enabled()` from a fresh start.**

---

## 5. Opt-out verification (Step 5)

`src/telemetry.rs:662-672`:

```rust
pub fn is_enabled() -> bool {
    if std::env::var("JCODE_NO_TELEMETRY").is_ok() || std::env::var("DO_NOT_TRACK").is_ok() {
        return false;
    }
    if let Ok(dir) = storage::jcode_dir()
        && dir.join("no_telemetry").exists()
    {
        return false;
    }
    true
}
```

Confirmed:

- ✓ `JCODE_NO_TELEMETRY` env var (any value, just needs to be set).
- ✓ `DO_NOT_TRACK` env var (any value).
- ✓ `~/.jcode/no_telemetry` sentinel file (existence check via `storage::jcode_dir().join("no_telemetry").exists()`).
- ✓ Every emit boundary that creates a network payload is gated (see §4.3).
- ✓ Our deployment has the sentinel in place (Phase 0 step 4).

The mid-session toggle leak window noted in §4.3 is the only edge case. Not relevant for our deployment.

---

## 6. Sink confirmation

`grep -rn 'TELEMETRY_ENDPOINT\|jcode-telemetry\|jeremyhuang55555' src crates`:

```
src/telemetry.rs:14:const TELEMETRY_ENDPOINT: &str = "https://jcode-telemetry.jeremyhuang55555.workers.dev/v1/event";
src/telemetry.rs:1179:    match client.post(TELEMETRY_ENDPOINT).json(&payload).send() {
```

**Single endpoint, single POST callsite. Confirmed — no other telemetry sinks anywhere in the tree.**

`post_payload` (`src/telemetry.rs:1171-1183`) is the sole sender:

```rust
fn post_payload(payload: serde_json::Value, timeout: Duration) -> bool {
    let client = match reqwest::blocking::Client::builder()
        .timeout(timeout)
        .build()
    {
        Ok(client) => client,
        Err(_) => return false,
    };
    match client.post(TELEMETRY_ENDPOINT).json(&payload).send() {
        Ok(response) => response.error_for_status().is_ok(),
        Err(_) => false,
    }
}
```

`send_payload` (`src/telemetry.rs:1185-1205`) wraps it for background or blocking delivery (background uses a detached `std::thread::spawn`; blocking uses a sync_channel with timeout). No retries, no queuing. Failures are silently swallowed.

---

## 7. Verdict

### TRUST

**Rationale**:

1. Every event-struct field is one of `IDENTIFIER` / `ENVIRONMENT` / `STATE_COUNTER` / `CATEGORY` / `TIMING` / `BOOLEAN_FLAG`. **No field carries `CONTENT`.**
2. `id` is a clean `uuid::Uuid::new_v4()`, stored at `~/.jcode/telemetry_id` with mode `0o600`, never derived from machine/user/email.
3. `is_enabled()` honors `JCODE_NO_TELEMETRY`, `DO_NOT_TRACK`, and `~/.jcode/no_telemetry`. Every emit boundary checks it. No bypassing callsite from a fresh start.
4. Single endpoint constant, single network POST callsite. No alternative sinks.
5. The most concerning callsite (`record_tool_execution`, which receives raw tool input JSON) uses `input` only as an opaque source for boolean classification. Tool input never reaches the wire payload. Verified by following `mark_tool_feature_usage`, `mark_tool_success_side_effects`, `looks_like_test_run`, `mcp_server_name`, and confirming the relevant `Event` struct serializations.
6. `record_error()` takes a closed `ErrorCategory` enum (5 variants), not a string. End reasons are also closed enums. No stringly-typed error messages on the wire.
7. Free-form-looking string fields (`auth_provider`, `auth_method`, `feedback_reason`, `auth_failure_reason`, `provider_start`, `model_start`, etc.) all originate from typed-enum sources, `&'static str` literals, validated TUI inputs, or sanitized typed labels — verified across all 9 callsites of `record_auth_failed_reason` (see §4.2). The earlier draft of this document flagged `src/cli/login.rs:280,300` as passing `format!("{:?}", error)`; verification against source at `a52eff1` showed those callsites actually pass `reason.label()` from a 13-variant closed enum. No residual risk; no Phase 4 follow-up required.
8. **Our deployment has `~/.jcode/no_telemetry` set (Phase 0), so zero telemetry leaves this machine regardless of the above analysis.**

**No patch produced**. The runtime gate is sufficient for our deployment, and the on-the-wire payloads — were the sentinel ever removed — match the maintainer's documented claims.

If we ever wanted defense-in-depth: a Phase-2-equivalent patch would early-return from `post_payload` (`src/telemetry.rs:1171-1183`). Trivially:

```rust
fn post_payload(_payload: serde_json::Value, _timeout: Duration) -> bool {
    false
}
```

Two lines, no signature changes, every caller compiles unchanged. We can produce this patch on demand; not generating now since verdict is `trust`.

---

## 8. Residual risks / open items

- Mid-session opt-out toggle window: if a user is mid-session and creates the sentinel / sets `JCODE_NO_TELEMETRY` partway through, the in-process state stays populated and `record_turn` → `finalize_current_turn` → `send_payload` can fire one more `turn_end` event before the next `is_enabled()`-gated boundary. Not relevant for our deployment (sentinel set before launch). Could be hardened by adding `is_enabled()` at the top of `finalize_current_turn` and `send_payload`.
- The maintainer's claim that "Cloudflare Workers don't log IPs by default" is not verifiable from this side. Whatever IP the egress is observed from is a re-identification surface even with the random `id`.
- `unique_mcp_servers` count is a side-channel: if our MCP topology is unusual (e.g., a known fingerprint of N specific servers), the count + provider/model combination could be weakly identifying. Low risk; mentioned for completeness.
- **CI/dev environments without the sentinel:** `is_ci()` (`src/telemetry.rs:~1230`) checks six common CI env vars (`CI`, `GITHUB_ACTIONS`, etc.) and includes the result as the `is_ci: bool` ENVIRONMENT field — but does **not** suppress telemetry. A jcode invocation in CI without `JCODE_NO_TELEMETRY=1` and without the sentinel file would still emit. Not specific to our deployment (we're not running jcode in CI), but a deployment concern for any team that does — recommend documenting "set `JCODE_NO_TELEMETRY=1` in CI environments" if the use-case ever arises.
- **`looks_like_test_run` in-process string handling:** the function reads `input["command"]`, `input["description"]`, `input["task"]`, lowercases each, and substring-matches against a fixed test-runner allowlist. The lowercased strings exist as `String` locals for the duration of the call but are never logged, panicked over, or returned — only the resulting `bool` propagates. Confirmed no side-channel exposure. Mentioned in §4.1 implicitly but called out here for completeness.
