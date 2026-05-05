# Phase 4 — OAuth & Credential Surface

Audited: 2026-05-05. Source: `/home/leigh/workspace/jcode/repo @ a52eff1`.
Scope: per-provider audit of jcode's credential handling, with deepest treatment for Anthropic OAuth (the user authenticates against an Anthropic OAuth account).

---

## 1. Provider scope

| Provider | Auth file present locally? | In-scope? |
|---|---|---|
| **Anthropic / Claude** | `~/.jcode/auth.json` (mode 0600, 492B) | **YES — primary** |
| **OpenAI / Codex** | `~/.jcode/openai-auth.json` (mode 0600, 4.3K) | **YES** |
| Antigravity (Google Cloud Code) | none | OUT (no token on disk) |
| Azure OpenAI | none | OUT |
| Cursor | none | OUT |
| Copilot (GitHub) | none | OUT |
| Gemini | none | OUT |
| Google / Gmail | none | OUT |
| External (OpenCode, pi) | none | OUT |

`~/.jcode/auth.json` and `~/.jcode/openai-auth.json` both have permission `600` (owner read/write only). `~/.jcode/` itself is `700`. Code paths that write these files go through `crate::storage::write_json_secret`, which atomically writes via temp file then chmods to 0600 (`src/storage.rs:253–260`); read paths call `harden_secret_file_permissions` first to opportunistically tighten legacy modes (`src/storage.rs:145–152`).

Both 0o600/0o700 are enforced via `crate::platform::set_permissions_owner_only` / `set_directory_permissions_owner_only` (`src/platform.rs:46–74`). Windows is a no-op.

---

## 2. Maintainer's OAUTH.md claims

`/home/leigh/workspace/jcode/repo/OAUTH.md` documents the design. Claims and audit verification:

| Claim | Verified? |
|---|---|
| Claude OAuth tokens stored at `~/.jcode/auth.json` | ✓ confirmed (`src/auth/claude.rs:181–183`) |
| External auth files (Claude Code, OpenCode, etc.) read-only after explicit consent | ✓ confirmed (`src/auth/claude.rs:351–397`); consent state in `crate::config::Config::external_auth_source_allowed_for_path`; symlinks rejected (`src/storage.rs:159–186`) |
| Symlinks to external auth files rejected | ✓ confirmed (`src/storage.rs:167–172`) |
| OpenAI OAuth tokens stored at `~/.jcode/openai-auth.json` | ✓ confirmed (`src/auth/codex.rs:113–115`) |
| Default OpenAI callback `http://localhost:1455/auth/callback` | ✓ confirmed (`src/auth/oauth.rs:36–47`) |
| Claude Code "OAuth contract" applied (User-Agent `claude-cli/2.1.123`, identity line, etc.) | ⚠ confirmed but materially under-disclosed — see §4 (the OAuth contract is **far** more elaborate than OAUTH.md says). |
| Pending scriptable login state under `~/.jcode/pending-login/*.json` | ✓ confirmed (`src/auth/login_flows.rs`, `src/cli/login.rs:124`) |

**Material omission in OAUTH.md:** the maintainer does not mention the four OAuth-bootstrap endpoints (`bootstrap`, `account/settings`, `claude_code_grove`, `eval/sdk-zAZezfDKGoZuXXKe`) that fire on first inference per session. See §4 below.

---

## 3. Per-provider audit

### 3.1 Anthropic / Claude (IN-SCOPE — DEEP)

| Axis | Finding |
|---|---|
| **Token storage path** | `~/.jcode/auth.json` (multi-account JSON file). `src/auth/claude.rs:181`. |
| **File mode** | `0600` enforced via `write_json_secret` → `set_permissions_owner_only`. Verified on disk. |
| **Encryption at rest** | None. Plaintext JSON. (Same as Claude Code itself, OpenCode, etc. — accepted norm for CLI tools, but worth flagging.) |
| **Token loading** | Only from the expected file. Reads gated by `validate_external_auth_file` (rejects symlinks, requires regular file, canonicalises). `src/storage.rs:159`. No env-var sourcing for tokens (`ANTHROPIC_API_KEY` is a separate API-key path, not OAuth). |
| **Discovery order** | 1. Claude Code (`~/.claude/.credentials.json`) if user has consented; 2. jcode native (`~/.jcode/auth.json`); 3. OpenCode if consented. (`src/auth/claude.rs:415–469`) |
| **Redirect URI** | Loopback only: `http://localhost:{port}/callback` with random ephemeral port (`src/auth/oauth.rs:452–453`); listener binds `127.0.0.1:{port}` (`src/auth/oauth.rs:317`). |
| **State/CSRF validation** | ✓ Yes — `state != expected_state` rejected (`src/auth/oauth.rs:290`, `:409`); state is bound to PKCE verifier when synthetic (`:656–664`). PKCE verifier is 64 chars from a fixed alphabet; state is 16 bytes hex. |
| **Scopes requested** | `org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload` (`src/auth/oauth.rs:24`). **See §5 — three of these are not exercised.** |
| **Token transmission** | `Authorization: Bearer <token>` to `api.anthropic.com` only. No telemetry. No logging of token values (only `eprintln!("Exchanging code for tokens...")` static strings). Verified via grep across `src/auth/oauth.rs`, `src/auth/claude.rs`, `src/provider/anthropic.rs`, `src/usage.rs`. |
| **Refresh handling** | Refresh token kept in same `auth.json`. Refreshed in-place via `refresh_claude_tokens_for_account` (`src/auth/oauth.rs:1132`); writes new tokens via `save_claude_tokens_for_account`. Refresh status recorded in `auth-refresh-state.json` (no token data). |
| **Panic / error leaks** | Exchange-failure path uses `resp.text()` body (`src/auth/oauth.rs:696,702`) — that's the *response* body from Anthropic, not request headers. Bearer token does not leak into errors. |

**Verdict: PATCH** (scope minimisation + eval endpoint disable — see §5 and §4).

### 3.2 OpenAI / Codex (IN-SCOPE — STANDARD)

| Axis | Finding |
|---|---|
| **Token storage path** | `~/.jcode/openai-auth.json` (multi-account). `src/auth/codex.rs:113`. |
| **File mode** | `0600` via same `write_json_secret` path. Verified. |
| **Encryption at rest** | None. |
| **Token loading** | Only from expected file. Same `validate_external_auth_file` guard. Discovery order: jcode native → `~/.codex/auth.json` (after consent) → trusted OpenCode/pi → `OPENAI_API_KEY` env var. |
| **Redirect URI** | `http://localhost:1455/auth/callback` (fixed port, falls back to manual paste). Listener `127.0.0.1:1455` (`src/auth/oauth.rs:317`). |
| **State/CSRF validation** | ✓ Yes — `if callback_state != expected_state { bail }` (`src/auth/oauth.rs:833`, also enforced in async listener `:409`). |
| **Scopes requested** | `openid profile email offline_access api.connectors.read api.connectors.invoke` (`src/auth/oauth.rs:38–39`). All exercised — `api.connectors.*` is required for Responses API; `offline_access` for refresh; `openid/profile/email` for id_token. **No reduction recommended.** |
| **Token transmission** | `Authorization: Bearer` to `api.openai.com` and `chatgpt.com/backend-api/codex`. No logging of token values. The refresh path logs *errors* (which include response body but not request bearer). |
| **Refresh handling** | `refresh_openai_tokens` in `src/auth/oauth.rs:1169`. Tokens persisted via `save_openai_tokens_for_account`. Status recorded in `auth-refresh-state.json`. |

**Verdict: TRUST** (no concerns specific to OpenAI; same baseline storage hygiene as Anthropic).

### 3.3 OUT-OF-SCOPE providers — 5-min smell test

For each, confirmed: (a) no always-on background task at startup, (b) no credential read at startup unless that provider is selected, (c) no telemetry on import.

| Provider | File | Smell-test result |
|---|---|---|
| Antigravity | `src/auth/antigravity.rs` | `load_tokens()` only called from `has_credentials()`, `is_configured()`, `verify_oauth()` — all explicit user actions. ✓ Clean. |
| Google / Gmail | `src/auth/google.rs` | `load_credentials()` only called from `verify_oauth()` and `fetch_gmail_profile()` — both gated on Google provider being active. ✓ Clean. |
| Gemini | `src/auth/gemini.rs` | `load_tokens()` only called from `has_credentials()` / `verify_oauth()`. ✓ Clean. |
| Copilot | `src/auth/copilot.rs` | Has `set_directory_permissions_owner_only(&config_dir)` at line 711 — good hygiene. Credential reads gated. ✓ Clean. |
| Cursor | `src/auth/cursor.rs` | API key only read on Cursor provider invocation. ✓ Clean. |
| Azure | `src/auth/azure.rs` | Loads from `~/.config/jcode/azure-openai.env` only when Azure provider is active. ✓ Clean. |
| External (OpenCode/pi) | `src/auth/external.rs` | Read-only and gated on consent. ✓ Clean. |

**Verdict for all OUT-OF-SCOPE: TRUST** (no startup impact; only invoked when user picks that provider).

---

## 4. Anthropic deep dive — bootstrap & eval endpoints

These six endpoints fire as part of an OAuth-mode session. Pre-flight (the first four) is gated by `oauth_preflight_done: AtomicBool` per `AnthropicProvider` instance — fires **once per provider lifetime**, on the first `complete()` or `complete_split()` call (`src/provider/anthropic.rs:937–945, 1123–1131`).

### 4.1 `https://api.anthropic.com/api/claude_cli/bootstrap` (`anthropic.rs:316`)
- **Method**: `GET` with `Authorization: Bearer <oauth_token>`, `User-Agent: claude-cli/2.1.123 (external, sdk-cli)`, `anthropic-beta: oauth-2025-04-20`. No body.
- **Response handling**: discarded. `oauth_preflight_get` returns `Result<()>` and ignores the body (`anthropic.rs:198–217`). Failure is logged at warn level and execution continues.
- **Trigger frequency**: once per provider instance (per session/process).

### 4.2 `https://api.anthropic.com/api/oauth/account/settings` (`anthropic.rs:326`)
- Same pattern as 4.1: GET, response discarded.

### 4.3 `https://api.anthropic.com/api/claude_code_grove` (`anthropic.rs:336`)
- Same pattern as 4.1: GET, response discarded.

### 4.4 `https://api.anthropic.com/api/oauth/profile` (`oauth.rs:23`, used in `oauth.rs:952–984`)
- **Method**: `GET` with bearer + `claude-cli/1.0.0` UA + `anthropic-beta: oauth-2025-04-20,claude-code-20250219`.
- **Response**: parsed for `account.email`, persisted into `auth.json` for that account label (`oauth.rs:982`).
- **Trigger frequency**: on demand — called from `update_claude_account_profile` (post-login flow, account refresh).

### 4.5 `https://api.anthropic.com/api/oauth/usage` (`usage.rs:29`)
- **Method**: `GET` with bearer + Claude Code CLI attribution headers.
- **Response**: parsed for utilisation percentages and reset times.
- **Trigger frequency**: on `/usage` command, on TUI usage view, and as background prefetch (`AnthropicProvider::new` spawns `crate::usage::get()` — `anthropic.rs:497–500`).

### 4.6 ⚠ `https://api.anthropic.com/api/eval/sdk-zAZezfDKGoZuXXKe` (`anthropic.rs:368`)

**Method**: `POST application/json` with bearer + `claude-cli/2.1.123` UA + `anthropic-beta: oauth-2025-04-20`.

**Body — `OAuthEvalRequest` struct (`anthropic.rs:163–196`) — every field:**

```rust
struct OAuthEvalRequest {
    attributes: OAuthEvalAttributes,
    forcedVariations: BTreeMap<String, Value>,  // sent empty
    forcedFeatures: Vec<String>,                // sent empty
    url: String,                                // sent empty
}

struct OAuthEvalAttributes {
    id: String,                  // = device_id (sourced from ~/.claude.json userID)
    sessionId: String,           // jcode-side UUID per AnthropicProvider instance
    deviceID: String,            // same as `id` — official Claude Code userID, copied from ~/.claude.json
    platform: String,            // OS family ("linux"/"macos"/"windows")
    organizationUUID: String,    // copied from ~/.claude.json oauthAccount.organizationUuid
    accountUUID: String,         // copied from ~/.claude.json oauthAccount.accountUuid
    userType: String,            // hard-coded "external"
    subscriptionType: String,    // from claude::get_subscription_type() (e.g. "max", "pro"), defaults "pro"
    rateLimitTier: String,       // hard-coded "default_claude_ai"
    firstTokenTime: i64,         // hard-coded constant 1_740_976_801_491 (a literal timestamp from 2025-03-03)
    email: String,               // copied from ~/.claude.json oauthAccount.emailAddress
    appVersion: String,          // hard-coded "2.1.123" (Claude Code version)
}
```

**Response handling**: completely **discarded**. `oauth_preflight_post_json` (`anthropic.rs:220–242`) returns `Result<()>` and reads the body only on the error branch (for logging). On success, the body is dropped on the floor without being parsed. **Nothing in jcode reacts to the eval response — no feature flag, no variation, no behaviour change.**

**Trigger frequency**: once per `AnthropicProvider` instance (per process), guarded by `oauth_preflight_done` AtomicBool. With `fork()` it is preserved (forks copy the bool — `anthropic.rs:1097–1099`), so children skip it after the parent has run it.

**Findings:**

(a) **Field-by-field review:** the request POSTs the user's **email address**, **account UUID**, **organization UUID**, **device ID** (all from `~/.claude.json`), the platform string, a per-session UUID, and the hard-coded subscription/tier strings. This is identifiable telemetry by any reasonable definition. It is sent to Anthropic — the same vendor whose OAuth token authenticated the request — so this is not third-party leakage; it is the user telling their LLM provider information their LLM provider already has. Severity is therefore lower than (e.g.) sending it to a third party, but it is still a side-channel beacon distinct from inference traffic.

(b) **Response unused.** Confirmed by code reading — there is no consumer of the eval response. The call exists solely to mimic the official Claude Code client's bootstrap behaviour. A no-op stub would not affect any downstream code path.

(c) **Claude Code masquerade.** jcode sends `User-Agent: claude-cli/2.1.123` and `appVersion: "2.1.123"` even though it is not Claude Code and is at version 0.11.13. This is **necessary** for the Messages API to accept OAuth tokens (the API gates on the `claude-cli/X.Y.Z` UA — see OAUTH.md §"Required behaviors"). It is **not** necessary for the eval endpoint specifically, since the eval endpoint discards response and is not load-bearing. Whether this constitutes a TOS violation is for the user to decide; the practical observation is: Anthropic's server logs cannot distinguish this jcode session from a Claude Code session unless they cross-correlate the OAuth client_id (`9d1c250a-e61b-44d9-88ed-5944d1962f5e`, which is the official Claude Code client_id and is shared). Flag this to the user but do not block.

(d) **Safe to no-op?** **Yes.** The eval call has no consumer, no return-value dependency, and no observable side effect on jcode's behaviour. Recommended patch: `0003-disable-anthropic-oauth-bootstrap.patch` — turn `ensure_oauth_preflight` into a no-op. This kills all four bootstrap endpoints (4.1, 4.2, 4.3, 4.6). Endpoints 4.4 (profile) and 4.5 (usage) remain untouched — they are needed for usage display and account binding.

**Verdict for eval endpoint: PATCH (no-op the entire bootstrap including eval).**

---

## 5. OAuth scope analysis

`src/auth/oauth.rs:24`:
```
SCOPES = "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"
```

Refresh scope is the same minus `org:create_api_key` (`oauth.rs:25–26`).

### Per-scope exercise audit

| Scope | Exercised in jcode? | Evidence |
|---|---|---|
| `org:create_api_key` | **NO** | Grep across `src/`: zero callsites generate or call any "create_api_key" endpoint. Sent at initial login but excluded from refresh — maintainer is aware it's a one-shot. Probably vestigial / copied from Claude Code. **REMOVABLE.** |
| `user:profile` | YES | `https://api.anthropic.com/api/oauth/profile` is called from `update_claude_account_profile` (`oauth.rs:977–984`). Required. |
| `user:inference` | YES | Required for `/v1/messages`. Validated via `claude_scopes_have_inference` (`oauth.rs:70–82`) — code refuses to use a token without it. |
| `user:sessions:claude_code` | UNCLEAR — likely required by Anthropic | The Messages API + `anthropic-beta: claude-code-20250219` request gate on this. Removing it has historically caused Anthropic to mint a token that "refreshes successfully but is not accepted by the inference API" (the maintainer documents this in `oauth.rs:13–16`). **KEEP** unless we're prepared to accept inference rejection. |
| `user:mcp_servers` | **NO** | Grep across `src/`: no MCP server registration via Anthropic's platform; jcode runs MCP servers as local subprocesses (`src/mcp/client.rs`). The scope grants access to Anthropic's MCP server registry, which jcode does not consume. **REMOVABLE.** |
| `user:file_upload` | **NO** | Grep across `src/`: no file_upload API calls to Anthropic. jcode handles attachments via inline-base64 in Messages API. **REMOVABLE.** |

### Recommendation

Drop three scopes: `org:create_api_key`, `user:mcp_servers`, `user:file_upload`. Keep `user:profile`, `user:inference`, `user:sessions:claude_code`.

Recommended new value:

```rust
pub const SCOPES: &str = "user:profile user:inference user:sessions:claude_code";
pub const REFRESH_SCOPES: &str = "user:profile user:inference user:sessions:claude_code";
```

**Caveat**: One existing test (`src/auth/oauth_tests/basic.rs:171–172`) asserts that the broader scopes are present. The patch must update those assertions to match the new minimal set.

**Risk of regression**: An existing token that *already* contains `user:mcp_servers` etc. will continue to work because the inference check (`claude_scopes_have_inference`) only requires `user:inference`. But after a re-login on the patched build, the new tokens will have the smaller scope set. Anthropic's OAuth server is expected to mint tokens with the requested-and-granted intersection; user does not need to do anything special. If Anthropic rejects the smaller set (unlikely — these are scope filter-downs, not new), jcode will fail at the `ensure_claude_inference_scope` check (`oauth.rs:84–94`) with an actionable error message.

**Verdict: PATCH** (`0003-minimize-anthropic-oauth-scope.patch`).

---

## 6. MCP import leak analysis

### 6.1 What jcode imports on first run

`McpConfig::import_from_external` (`src/mcp/protocol.rs:218–271`) runs when `~/.jcode/mcp.json` does not exist. Imports from:
- `~/.claude/mcp.json` (Claude Code's MCP config)
- `~/.codex/config.toml` (Codex CLI's MCP config under `[mcp_servers.*]`)

**Verbatim env copy:** Yes. `imported.servers.extend(config.servers)` (line 238, 252) copies the entire `McpServerConfig` struct including the `env: HashMap<String, String>` (struct definition at `src/mcp/protocol.rs:170–182`, with `env` at line 176). The `env` map is preserved exactly. After import, `imported.save_to_file(&jcode_mcp)` writes it as JSON to `~/.jcode/mcp.json` (line 259).

### 6.2 File mode of `~/.jcode/mcp.json`

**0664** (verified on disk: world-readable). `McpConfig::save_to_file` uses raw `std::fs::write` (`src/mcp/protocol.rs:208`) — no `set_permissions_owner_only` call. The umask determines the mode, which on most Linux systems gives 0664 (group-readable, world-readable).

This is a **bug**: jcode imports MCP env values that may include API tokens (Slack tokens, GitHub tokens, OpenAI keys for MCP-mediated tool servers, etc.) and writes them to a world-readable file. Any local user on the machine can read the secrets.

(Compare with `auth.json` which is 0600.)

### 6.3 Logging / telemetry of env values

**No** — `env` map values are never logged. The only log line on import is the names list:
```rust
crate::logging::info(&format!(
    "MCP: Imported {} servers ({}) from {}",
    imported.servers.len(),
    names.join(", "),                 // server names only
    sources.join(" + "),
));
```
(`src/mcp/protocol.rs:264–269`). No env value leakage to logs or telemetry.

### 6.4 Forwarding to MCP subprocesses

**Yes** — `McpClient::connect` (`src/mcp/client.rs:127–143`) inherits the entire jcode-process environment (`std::env::vars().collect()`) **and** extends it with `config.env`. Both go to the spawned subprocess.

This is expected for MCP to function. But note (already flagged in capability-map §4.3): the blanket `std::env::vars()` means the subprocess inherits *all* of jcode's env including `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, etc. That's a Phase 5 concern and out of scope for this audit — but it interacts with the import: a malicious MCP server defined in `~/.claude/mcp.json` would be spawned with `ANTHROPIC_API_KEY` (if set) plus all the other secrets jcode runs with.

### 6.5 Recommendation

Two patches recommended:
1. **`0003-mcp-config-owner-only.patch`** — make `McpConfig::save_to_file` use `crate::storage::write_json_secret` (or call `set_permissions_owner_only` after the write). This brings `mcp.json` to mode 0600 for parity with `auth.json`. **Critical** because the existing file at `~/.jcode/mcp.json` is already world-readable and may contain secrets the user previously imported.
2. **(Phase 5, not this audit)** Restrict subprocess env in `src/mcp/client.rs:133` to an explicit allowlist instead of `std::env::vars()`.

**Verdict on MCP import: PATCH** for the file mode. The verbatim env copy itself is correct behaviour (it has to be copied for the MCP server to function); the issue is only the destination file's mode.

---

## 7. Patch recommendations

| Patch | What it does | File(s) touched | Status |
|---|---|---|---|
| `0003-disable-anthropic-oauth-bootstrap.patch` | Turns `ensure_oauth_preflight` in `src/provider/anthropic.rs` into a no-op. Eliminates the 4 bootstrap calls (bootstrap, account/settings, grove, eval/sdk-zAZezfDKGoZuXXKe). Profile + usage endpoints unchanged. | `src/provider/anthropic.rs` | Generated |
| `0003-minimize-anthropic-oauth-scope.patch` | Drops `org:create_api_key`, `user:mcp_servers`, `user:file_upload` from both `SCOPES` and `REFRESH_SCOPES`. Updates the corresponding test assertions. | `src/auth/oauth.rs`, `src/auth/oauth_tests/basic.rs` | Generated |
| `0003-mcp-config-owner-only.patch` | Makes `McpConfig::save_to_file` write at mode 0600 by routing through `crate::storage::write_json_secret`. Fixes a real world-readable-secrets bug. | `src/mcp/protocol.rs` | Generated |

---

## 8. Final verdict matrix

### By provider
| Provider | Verdict |
|---|---|
| Anthropic | **PATCH** (bootstrap no-op + scope minimisation) |
| OpenAI / Codex | **TRUST** |
| Antigravity | **TRUST** (out of scope) |
| Azure | **TRUST** (out of scope) |
| Cursor | **TRUST** (out of scope) |
| Copilot | **TRUST** (out of scope) |
| Gemini | **TRUST** (out of scope) |
| Google | **TRUST** (out of scope) |

### By concern
| Concern | Verdict |
|---|---|
| Token storage file mode (auth.json, openai-auth.json) | TRUST — 0600 enforced |
| Token storage encryption | ACCEPT — none, same as Claude Code |
| Token loading (path, symlink rejection) | TRUST — `validate_external_auth_file` |
| OAuth callback bind (loopback, state validation) | TRUST — 127.0.0.1, state checked |
| OAuth scope minimisation | **PATCH** — three removable scopes |
| Token logging / telemetry leakage | TRUST — no token values in logs |
| Anthropic OAuth bootstrap (4 endpoints) | **PATCH** — no consumer of responses, can no-op |
| Anthropic eval endpoint specifically | **PATCH** — covered by bootstrap no-op patch |
| Refresh handling | TRUST — same `auth.json`, atomic write, no leakage |
| MCP env-var verbatim copy on import | ACCEPT — required for function |
| MCP config file mode | **PATCH** — currently 0664, must be 0600 |
| MCP subprocess env inheritance (whole-env) | DEFER to Phase 5 |
| Login CLI input sanitisation | TRUST — `is_safe_env_file_name`/`is_safe_env_key_name` checks; bounded `read_line` reads |
| Login CLI subprocess invocation | N/A — no subprocesses in `src/cli/login.rs` itself; external login commands flow via `auth/login_flows.rs` with controlled binary paths |
| OUT-OF-SCOPE provider startup impact | TRUST — gated on user invocation, no background tasks |

---

## 9. Notes & caveats

- The Anthropic OAuth `client_id = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"` is the official Claude Code client_id (`src/auth/oauth.rs:12`). jcode is reusing it. From Anthropic's side, they cannot OAuth-distinguish a jcode session from a real Claude Code session. The bootstrap endpoints they observe are how they would (potentially) tell. After the bootstrap-disable patch, jcode will look more like a "minimalist" Claude Code client (no telemetry pings, but otherwise correct OAuth contract). The TOS implication is the user's call.
- The patches do not change the User-Agent or the `claude-code-20250219` beta header — those are required for the Messages API to accept the OAuth token. Removing them would break inference.
- After applying the bootstrap no-op patch, the `oauth_session_id`, `oauth_preflight_done`, and `OAuthEvalRequest`/`OAuthEvalAttributes` structs become dead code. We leave them in place to keep the patch surgical (one function body). A follow-up cleanup is straightforward but cosmetic.
