# Capability Map — jcode v0.11.13 (a52eff1)

Audited: 2026-05-05. Source: /home/leigh/workspace/jcode/repo @ a52eff1.

---

## 1. Network egress

### 1.1 Production endpoints

Filtered from 336 literal URL occurrences; test fixtures (localhost, 127.0.0.1, example.com, etc.) excluded. URLs appearing only in doc strings or comments are excluded; only callsite-reachable sinks are listed.

| Endpoint | Purpose | Callsite (file:line) | Auth | Notes |
|---|---|---|---|---|
| `https://jcode-telemetry.jeremyhuang55555.workers.dev/v1/event` | Telemetry POST | `src/telemetry.rs:1179` | None — no bearer token or API key | Maintainer-controlled Cloudflare Worker. Gated by `is_enabled()` at `src/telemetry.rs:662`. `~/.jcode/no_telemetry` sentinel active. Phase 2 target. |
| `https://api.github.com/repos/1jehuang/jcode/releases/latest` | Auto-update: fetch latest release | `src/update.rs:371–372` | None (public GitHub API, anonymous) | No signature verification on downloaded binary. Phase 3 target. |
| `https://api.github.com/repos/1jehuang/jcode/commits/main` | Auto-update: check main-channel SHA | `src/update.rs:400` | None (anonymous) | Used for "main channel" build-from-source update path. |
| `https://github.com/1jehuang/jcode.git` (format string) | Auto-update: git clone for main channel | `src/update.rs:841` | None | Shells out to `git clone`. No integrity check. |
| `https://api.github.com/repos/1jehuang/firefox-agent-bridge/releases/latest` | Browser extension auto-download | `src/browser.rs:7` (constant), called at `src/browser.rs:367–368` | None | Downloads and installs browser helper binary + XPI. Second auto-update vector beyond the main updater. No signature check. |
| `https://api.anthropic.com/v1/messages` | Claude LLM API (primary) | `src/provider/anthropic.rs:35` | OAuth access token or `ANTHROPIC_API_KEY` env var | Expected — core function. |
| `https://api.anthropic.com/v1/messages?beta=true` | Claude LLM API (beta features) | `src/provider/anthropic.rs:38`, `src/sidecar.rs:30` | OAuth access token | Same as above, extended context. |
| `https://api.anthropic.com/v1/models` | List available Claude models | `src/provider/models_catalog.rs:125,145` | OAuth access token | Model discovery on startup/refresh. |
| `https://api.anthropic.com/api/claude_cli/bootstrap` | OAuth preflight / session bootstrap | `src/provider/anthropic.rs:316` | OAuth access token | Sends `device_id`, `session_id`, user email, org UUID, `app_version: "2.1.123"`. Masquerades as Claude Code client. Phase 4 target. |
| `https://api.anthropic.com/api/oauth/account/settings` | OAuth preflight: account settings fetch | `src/provider/anthropic.rs:326` | OAuth access token | Called on every OAuth session startup. |
| `https://api.anthropic.com/api/claude_code_grove` | OAuth preflight: grove endpoint | `src/provider/anthropic.rs:336` | OAuth access token | Purpose unclear — internal Anthropic Claude Code endpoint. Phase 4 target. |
| `https://api.anthropic.com/api/eval/sdk-zAZezfDKGoZuXXKe` | OAuth preflight: feature eval/experiments | `src/provider/anthropic.rs:368` | OAuth access token | POSTs `OAuthEvalRequest` containing `device_id`, `session_id`, `account_uuid`, `org_uuid`, user email, `user_type: "external"`, `rate_limit_tier: "default_claude_ai"`, `app_version: "2.1.123"`. Hard-coded SDK key in URL. Phase 4 target. |
| `https://api.anthropic.com/api/oauth/profile` | OAuth: fetch user profile | `src/auth/oauth.rs:23` | OAuth access token | Retrieves email, org info for account binding. |
| `https://api.anthropic.com/api/oauth/usage` | Usage statistics fetch | `src/usage.rs:29` | OAuth access token | Displayed in TUI usage view. |
| `https://claude.com/cai/oauth/authorize` | Claude OAuth authorization URL | `src/auth/oauth.rs:17,19` | N/A (browser redirect) | OAuth PKCE flow; opens in user's browser. |
| `https://platform.claude.com/oauth/authorize` | Claude OAuth (console) | `src/auth/oauth.rs:18` | N/A (browser redirect) | Alternative authorize endpoint. |
| `https://platform.claude.com/v1/oauth/token` | Claude OAuth token exchange | `src/auth/oauth.rs:20` | PKCE code verifier | Token endpoint for code→token exchange and refresh. |
| `https://api.openai.com/v1` | OpenAI API base | `src/provider/openai.rs:27`, `src/sidecar.rs:24` | `OPENAI_API_KEY` or Codex OAuth | Expected for OpenAI provider. |
| `https://chatgpt.com/backend-api/codex` | ChatGPT Codex backend | `src/provider/openai.rs:28`, `src/sidecar.rs:25` | Codex OAuth session token | Non-public API used by Codex CLI integration. |
| `https://chatgpt.com/backend-api/codex/models?client_version=1.0.0` | List Codex models | `src/provider/models_catalog.rs:109` | Codex OAuth session token | Model discovery. |
| `https://chatgpt.com/backend-api/wham/usage` | ChatGPT usage stats | `src/usage.rs:32` | ChatGPT auth cookie / session | Usage data displayed in TUI. |
| `https://auth.openai.com/oauth/authorize` | OpenAI OAuth flow | `src/auth/oauth.rs:34` | N/A (browser redirect) | PKCE OAuth for Codex. |
| `https://auth.openai.com/oauth/token` | OpenAI OAuth token exchange | `src/auth/oauth.rs:35` | PKCE code verifier | Token endpoint. |
| `https://api.openai.com/auth` | OpenAI auth endpoint | `src/auth/codex.rs:512` | Bearer token | Used by Codex auth module. |
| `https://openrouter.ai/api/v1` | OpenRouter API | `src/provider/openrouter.rs:57` | `OPENROUTER_API_KEY` or `JCODE_OPENROUTER_*` env vars | OpenRouter provider. |
| `https://openrouter.ai/api/v1/key` | OpenRouter: key metadata | `src/usage/provider_fetch.rs:253` | API key | Fetches key tier/credit info. |
| `https://openrouter.ai/api/v1/credits` | OpenRouter: credits balance | `src/usage/provider_fetch.rs:257` | API key | Displayed in usage view. |
| `https://cloudcode-pa.googleapis.com` | Google Cloud Code Assist API | `src/auth/antigravity.rs:30`, `src/provider/antigravity.rs:29` | Google OAuth token | "Antigravity" = Google Cloud Code Assist provider. |
| `https://cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels` | Cloud Code model list | `src/provider/antigravity.rs:29` | Google OAuth token | Model discovery. |
| `https://accounts.google.com/o/oauth2/v2/auth` | Google OAuth authorize | `src/auth/antigravity.rs:5`, `src/auth/gemini.rs:5`, `src/auth/google.rs:4` | N/A (browser redirect) | Multiple Google OAuth flows (Gemini, Gmail, Antigravity). |
| `https://oauth2.googleapis.com/token` | Google OAuth token exchange | `src/auth/antigravity.rs:6`, `src/auth/gemini.rs:6`, `src/auth/google.rs:5` | PKCE + client secret | Token endpoint for Google providers. |
| `https://www.googleapis.com/oauth2/v1/userinfo?alt=json` | Google user info | `src/auth/antigravity.rs:7` | Google OAuth token | Fetches user profile for Cloud Code. |
| `https://www.googleapis.com/oauth2/v2/userinfo` | Google user info (v2) | `src/auth/gemini.rs:7` | Google OAuth token | Fetches user profile for Gemini. |
| `https://codeassist.google.com/authcode` | Google Gemini auth code | `src/auth/gemini.rs:8`, `src/tui/app/auth.rs:650,658` | N/A (user pastes) | Gemini OAuth code entry URL. |
| `https://gmail.googleapis.com/gmail/v1/users/me` | Gmail API base | `src/gmail.rs:6` | Google OAuth token with `gmail.send`/`gmail.modify` scope | Used when Gmail integration is enabled (ambient mode). |
| `https://gmail.googleapis.com/gmail/v1/users/me/profile` | Gmail user profile | `src/auth/google.rs:380` | Google OAuth token | Fetched on Google auth completion. |
| `https://api.github.com/copilot_internal/v2/token` | GitHub Copilot internal token | `src/auth/copilot.rs:38` | GitHub OAuth token | Copilot provider auth. Non-public API. |
| `https://github.com/login/device/code` | GitHub device code flow | `src/auth/copilot.rs:36` | N/A (device flow) | Initiates GitHub device auth for Copilot. |
| `https://github.com/login/oauth/access_token` | GitHub OAuth token | `src/auth/copilot.rs:37` | Device code | Token exchange. |
| `https://api.github.com/user` | GitHub user info | `src/auth/copilot.rs:855` | GitHub token | Fetches GitHub username post-auth. |
| `https://api.githubcopilot.com` | GitHub Copilot API | `src/auth/copilot.rs:41` | Copilot session token | Copilot completions. |
| `https://api2.cursor.sh/aiserver.v1.ChatService/StreamUnifiedChatWithTools` | Cursor AI chat API | `src/provider/cursor.rs:22` | Cursor session token | Cursor provider: gRPC-over-HTTP. |
| `https://api.cursor.com/v0/models` | Cursor model list | `src/provider/cursor.rs:23` | Cursor session token | Model discovery. |
| `https://api2.cursor.sh` | Cursor API base | `src/auth/cursor.rs:11` | Cursor session token | Auth flow base. |
| `https://api.telegram.org/bot` (prefix) | Telegram bot API | `src/telegram.rs:4` | Bot token from `JCODE_TELEGRAM_BOT_TOKEN` env var | Ambient notification channel. |
| `https://discord.com/api/v10/channels/{}/messages` | Discord API | `src/channel.rs:247,301` | Bot token from `JCODE_DISCORD_BOT_TOKEN` env var | Ambient notification channel. |
| `https://ntfy.sh` | Push notifications (ntfy.sh) | `crates/jcode-config-types/src/lib.rs:730`, called from `src/notifications.rs:176` | ntfy topic URL | Ambient mode only. `safe_body` sent (not detailed). User-configurable topic. |
| `https://mcp.exa.ai/mcp` | Exa web search MCP | `src/tool/codesearch.rs:9` | None shown | Built-in code search tool MCP endpoint. |
| `https://html.duckduckgo.com/html/?q={}` | DuckDuckGo web search | `src/tool/websearch.rs:68` | None | Web search tool (user must invoke). |
| `https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/main/onnx/model.onnx` | ONNX embedding model download | `crates/jcode-embedding/src/lib.rs:87`, download triggered at `:284` | None | Downloaded on first use of memory search. No hash verification. Writes to `~/.jcode/` model dir. |
| `https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/main/tokenizer.json` | Tokenizer download | `crates/jcode-embedding/src/lib.rs:89`, download triggered at `:293` | None | Same as above. |
| `https://daily-cloudcode-pa.sandbox.googleapis.com` | Google Cloud Code sandbox (daily) | `src/auth/antigravity.rs:31` | Google OAuth token | Sandbox/staging endpoint for internal dev use. Excluded from prod in release builds? Needs Phase 4 check. |
| `https://autopush-cloudcode-pa.sandbox.googleapis.com` | Google Cloud Code sandbox (autopush) | `src/auth/antigravity.rs:32` | Google OAuth token | Same — sandbox. |
| Various provider API bases (DeepSeek, Groq, Mistral, Together.ai, etc.) | Third-party LLM providers | `crates/jcode-provider-metadata/src/lib.rs:219–439` | Provider-specific API keys from env vars | These are static URL constants for user-configured providers. Only contacted if user has configured that provider. |

(Removed in revision: Tailscale `https://devbox.tailnet.ts.net:7643` was sourced from a `#[test]` block in `crates/jcode-mobile-core/src/protocol.rs:574–587` — not a production callsite.)

### 1.1.5 WebSocket egress (added in revision)

Static-URL grep misses `wss://` endpoints because they're constructed at runtime from the corresponding `https://` base via string replace. Persistent WebSockets carry full conversation payloads bidirectionally — different risk profile from one-shot POSTs.

| Endpoint | Purpose | Callsite (file:line) | Auth | Notes |
|---|---|---|---|---|
| `wss://api.openai.com/v1/responses` (derived from OpenAI base) | OpenAI streaming API (Responses) | `src/provider/openai_stream_runtime.rs:615` (call), `src/provider/openai.rs:21` (import) | OpenAI bearer token | Persistent bidi connection; carries prompt + completion stream. Endpoint is built from `https://api.openai.com/v1` (Section 1.1) via `https://→wss://` substitution at runtime. |
| `wss://chatgpt.com/backend-api/codex/responses` (derived from Codex base) | ChatGPT Codex streaming API | `src/provider/openai_stream_runtime.rs:615` (same callsite, alt mode) | ChatGPT session token | Same callsite, picked at runtime based on provider variant. |

**Methodology note:** `tokio_tungstenite::connect_async` is the WebSocket constructor. Future delta-reviews must grep for `connect_async` and `wss://` separately from the `reqwest`/`https://` patterns used in Section 1.1.

### 1.2 HTTP client wrappers

- **Primary HTTP client:** `reqwest` 0.12.28 (`crates/jcode-provider-core/src/lib.rs:8–25`). A shared `OnceLock<reqwest::Client>` is used for all provider API calls with connection pool and TCP keepalive.
- **Auth and telemetry flows** each create a fresh `reqwest::Client::new()` per call (e.g., `src/auth/oauth.rs:685`, `src/telemetry.rs:1168`).
- **Blocking client** used by updater (`src/update.rs:376`) and embedding downloader (`crates/jcode-embedding/src/lib.rs:276`).
- **TLS backend:** `reqwest` 0.12 includes both `hyper-rustls` and `hyper-tls` (native-tls) in `Cargo.lock`. With no explicit `rustls`/`native-tls` feature specified in `Cargo.toml`, `reqwest` defaults to `native-tls`. `tokio-tungstenite` (WebSocket gateway) uses `rustls-tls-native-roots` explicitly. **Coverage gap**: exact TLS backend at link time depends on feature resolution — should be verified with `cargo build --features ...` during Phase 7.
- **User-Agent:** Updater sends `"jcode-updater"` (`src/update.rs:378`). Provider calls use reqwest default (no custom UA). Browser.rs sends `"jcode"`.

---

## 2. Subprocess / exec

| Site (file:line) | Command pattern | Trigger | Risk |
|---|---|---|---|
| `src/browser.rs:114` | `<browser-binary> session start <name>` | Browser tool: start session | Low — binary path is `~/.jcode/bin/browser-*` (jcode-controlled) |
| `src/browser.rs:654,673` | `<browser-binary> <verb> <args>` | Browser tool: list/execute browser actions | Low — binary is jcode-managed; args come from tool parameters |
| `src/browser.rs:786` | `xdg-open <file:///...xpi>` | Browser tool: install Firefox extension | Low — opens local XPI path, not a URL |
| `src/browser.rs:792` | `open <file:///...xpi>` (macOS) | Same | Low |
| `src/browser.rs:796` | `cmd /C start <xpi_url>` (Windows) | Same | Low |
| `src/tui/app/input.rs:27,34` | `cmd.exe /C <user-input>` or `bash -c <user-input>` | User types `!<command>` in TUI prompt | **HIGH** — arbitrary shell execution of user-supplied string. By design (shell escape feature), but full user-code-exec surface. |
| `src/tui/app/commands.rs:1993` | `$EDITOR <config-path>` | `/config edit` command | Low — `EDITOR` env var; path is `~/.jcode/config.toml` (controlled) |
| `src/tui/app/commands.rs:920` | `git <subcommand>` | Git info for UI header | Low — fixed subcommands only |
| `src/prompt.rs:399,418,432` | `git branch`, `git log`, `git status` | Prompt context gathering | Low — fixed args |
| `src/prompt.rs:531` | `lspci` | GPU detection on Linux | Low — no args |
| `src/ambient/runner.rs:1002` | `kitty --title ... -e <jcode-bin> ambient run-visible` | Ambient visible cycle | Low — binary is current exe; no user input in args |
| `src/provider/antigravity.rs:570` | `<cli_path> <model> <prompt>` | Google Cloud Code via CLI subprocess | Medium — `cli_path` and `prompt` come from config/LLM output; prompt is user-controlled |
| `src/provider/claude.rs:888` | `<config.cli_path> <args>` | Claude CLI subprocess provider | Medium — `cli_path` from config; prompt passed as arg |
| `src/provider/cursor.rs:339,415` | `<cli_path> <args>` or `curl <url>` | Cursor CLI subprocess provider | Medium — `cli_path` from config; `curl` with URL from constant |
| `src/tool/selfdev/build_queue.rs:58` | `<command.program> <command.args>` | Self-dev "build" tool | **HIGH** — `program` and `args` are LLM-controlled via `SelfDevBuildCommand` tool call. Effectively arbitrary code execution under jcode's UID. Comparable in severity to the `!<command>` shell escape; difference is the trigger (LLM tool call vs. interactive user input). |
| `src/setup_hints.rs:116,205,208` | `which ghostty`, `launchctl unload/load` | macOS hotkey listener setup | Low — fixed args; launchctl path from jcode_dir |
| `src/setup_hints.rs:427` | `sh <launch_script>` | macOS hotkey setup fallback | Low — script path is `~/.jcode/hotkey/launch_jcode.sh` |
| `src/cli/tui_launch.rs:100` | `sh -c "...wmctrl/xdotool focus..."` (hardcoded) | TUI launch: focus window after open | Low — args are a hardcoded wmctrl/xdotool fallback script; window title injected via `JCODE_WINDOW_TITLE` env var that jcode itself sets. (Revision: original entry attributed this to a non-existent `startup_command` config field; corrected after re-reading source.) |
| `src/cli/tui_launch.rs:656,693` | `wezterm.exe`, `alacritty`, etc. | Launch terminal emulator | Low — binary names are literals; no user input |
| `src/cli/debug.rs:256` | `<exe> <args>` | Debug mode self-exec | Low — restarts current binary |
| `src/server/reload.rs` | `exec()` into new binary | Auto-reload after update | Medium — execs into whatever binary is at the update path |
| `src/cli/hot_exec.rs:50,69` | `exec(<binary_path>)` | Hot-reload self-exec | Medium — path comes from update machinery |
| `src/cli/startup.rs:98` | `exec(new binary)` | Startup exec after update check | Same as above |
| `crates/jcode-desktop/src/power_inhibit.rs:97,111` | `systemd-inhibit`, `caffeinate` | Desktop: prevent sleep during long runs | Low — fixed command names |
| `crates/jcode-desktop/src/session_launch.rs:108,501` | `<jcode_bin()> <args>` | Desktop: launch new session | Low — binary is resolved jcode path |
| `src/build.rs:253,313,555` | `<binary>`, `git`, `cargo build` | Main-channel update: build from source | **HIGH** — `git clone` + `cargo build` of upstream code; no verification |
| `src/update.rs:842` | `git clone --depth 1 https://github.com/1jehuang/jcode.git` | Main channel update | **HIGH** — clones and builds arbitrary upstream code |

**Injection-risk summary:** Three intentional code-execution surfaces, ranked by trigger reachability:
1. **`!<command>` shell escape** (`src/tui/app/input.rs:34`) — passes raw user input to `bash -c`. Trigger: leading `!` on user-typed input only. By design.
2. **Self-dev `build_queue` exec** (`src/tool/selfdev/build_queue.rs:58`) — runs LLM-supplied `program` + `args`. Trigger: model emits the `selfdev_build` tool call. By design but reachable via prompt injection or compromised model.
3. **Build-from-source updater** (`src/build.rs`, `src/update.rs:842`) — `git clone` + `cargo build` of upstream code with no integrity check. Trigger: main-channel updater path. **Highest-severity risk** because the trigger is automatic.

(Revision note: an earlier draft also attributed `tui_launch.rs:100` to a `startup_command` user-config field. Re-reading source showed that callsite is actually a hardcoded wmctrl/xdotool window-focus helper — not a code-exec surface. Removed.)

---

## 3. Filesystem writes (outside `~/.jcode/`)

All paths that are NOT rooted in `storage::jcode_dir()` (i.e., `~/.jcode/`) or the user-selected workspace:

| Path pattern | Site (file:line) | Purpose | Risk |
|---|---|---|---|
| `~/Library/LaunchAgents/com.jcode.hotkey.plist` | `src/setup_hints.rs:131–136` (path), `src/setup_hints.rs:201` (write) | macOS: install LaunchAgent for global hotkey | **NOTABLE** — writes a plist that launchd loads on login; registered as persistent autostart. macOS only, only on user invocation of `setup-hotkey`. |
| `~/.claude/mcp.json` (READ, not write) | `src/mcp/protocol.rs:232` | First-run MCP import from Claude Code config | Read-only import. Not a write. But noteworthy: jcode reads our Claude Code config. |
| `~/.codex/config.toml` (READ, not write) | `src/mcp/protocol.rs:245` | First-run MCP import from Codex CLI | Read-only import. |
| Embedding model files: `<model_dir>/model.onnx`, `tokenizer.json` | `crates/jcode-embedding/src/lib.rs:280–301` | Download ONNX model from HuggingFace | Path is `jcode_dir()/embedding/` (inside `~/.jcode/`). Confirmed safe. |
| Overnight task/event files | `src/overnight.rs:408–410`, `src/overnight.rs:1447–1463` | Ambient agent event log and task cards | Path via `manifest.events_path` and `manifest.task_cards_dir` — traced to `storage::jcode_dir()` subdirs. Confirmed safe. |
| `<user-workspace>/**` | Various tool write sites (tool/write.rs etc.) | Core coding tool functionality | Expected — user's chosen workspace. |
| Side panel page files | `src/side_panel.rs:126`, `src/side_panel.rs:205` | Side panel markdown pages | Path via `session_dir(session_id)?` which resolves to `~/.jcode/sessions/<id>/`. Confirmed safe. |
| Browser helper binary at `~/.jcode/bin/` | `src/browser.rs:421,422` | Downloaded browser CLI binary | Within `~/.jcode/` — safe path. But no hash verification on download. |
| MCP config `~/.jcode/mcp.json` | `src/mcp/protocol.rs:204–209` | Save MCP server configuration | Within `~/.jcode/` — safe. |
| Jemalloc heap profile (arbitrary path) | `src/process_memory.rs:278–287` | Debug: dump allocator heap profile | Only under `jemalloc-prof` feature flag (off in release builds). Path is caller-supplied but gated behind `cfg(feature)`. |

**Confirmation:** No writes found to `~/.ssh`, `~/.aws`, `~/.config/gcloud`, or other sensitive credential directories. The macOS `~/Library/LaunchAgents/com.jcode.hotkey.plist` write is the only write outside `~/.jcode/` or the user workspace in the main code paths.

---

## 4. Credential reads

### 4.1 Environment variables (credential-adjacent)

| Variable | Site (file:line) | Usage | Notes |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | `src/provider/anthropic.rs:522`, `src/auth/mod.rs:497,639`, `src/cli/dispatch.rs:683` | Set as Authorization header for Anthropic API calls | Expected. |
| `OPENAI_API_KEY` | `src/auth/codex.rs:504`, `src/auth/mod.rs:543,681` | OpenAI provider auth | Expected. |
| `CURSOR_API_KEY` | `src/auth/cursor.rs:285` | Cursor provider API key | Expected. |
| `CURSOR_ACCESS_TOKEN` | `src/auth/cursor.rs:355` | Cursor OAuth access token | Expected. |
| `CURSOR_REFRESH_TOKEN` | `src/auth/cursor.rs:358` | Cursor OAuth refresh token | Expected. |
| `JCODE_SMTP_PASSWORD` | `src/config/env_overrides.rs:309` | SMTP password for email notifications | Stored in config struct; used only if ambient email is enabled. |
| `JCODE_TELEGRAM_BOT_TOKEN` | `src/config/env_overrides.rs:324` | Telegram bot token | Ambient notification only. |
| `JCODE_DISCORD_BOT_TOKEN` | `src/config/env_overrides.rs:336` | Discord bot token | Ambient notification only. |
| `JCODE_COPILOT_ALLOW_GH_AUTH_TOKEN` | `src/auth/copilot.rs:214` | Allow GitHub auth token for Copilot | Optional override; gate for raw token acceptance. |
| `OPENROUTER_API_KEY` | `src/usage/provider_fetch.rs:354` | OpenRouter key | Expected. |
| `ZAI_API_KEY` | `src/provider_catalog.rs:601` | Z.ai provider key | Expected. |
| `CLIENT_SECRET_ENV` (Antigravity) | `src/auth/antigravity.rs:45` | Google OAuth client secret override | Can override compiled-in client secret. |
| `GEMINI_CLIENT_SECRET_ENV` | `src/auth/gemini.rs:31` | Gemini OAuth client secret override | Same pattern. |
| `CODE_ASSIST_API_VERSION` | `src/provider/gemini.rs:97` | API version override | Non-credential; config. |
| `JCODE_OPENAI_PROMPT_CACHE_KEY` | `src/provider/openai.rs:453` | OpenAI prompt caching key | Non-standard; low risk. |

### 4.2 Filesystem credential reads (notable paths)

| Path | Site (file:line) | Purpose | Risk |
|---|---|---|---|
| `~/.claude/mcp.json` | `src/mcp/protocol.rs:232` | Import MCP server definitions on first run | **NOTABLE** — reads Claude Code's MCP config. MCP server definitions include command paths and env vars, which could include secrets. |
| `~/.codex/config.toml` | `src/mcp/protocol.rs:245` | Import Codex MCP servers on first run | Same concern. |
| `~/.jcode/auth.json` and related auth files | Various `src/auth/` files | Read stored OAuth tokens for all providers | Expected — jcode's own auth store. |
| `~/.jcode/no_telemetry` | `src/telemetry.rs:667` | Telemetry opt-out sentinel | Read-only check. |

**Confirmed no reads of:** `~/.ssh/`, `~/.aws/`, `~/.config/gcloud`, `~/.gnupg/`, `.netrc`, `keyring`, `secret-tool`, or arbitrary `.env` files. The `~/.claude/mcp.json` and `~/.codex/config.toml` reads are the closest thing to "reads outside its own space" — they are scoped to a first-run import only.

### 4.3 Blanket environment inheritance (added in revision)

| Site (file:line) | Pattern | Effect | Risk |
|---|---|---|---|
| `src/mcp/client.rs:133` | `let mut env: HashMap<String, String> = std::env::vars().collect(); env.extend(config.env.clone());` then `Command::new(...).envs(&env).spawn()` | Every MCP subprocess inherits the *entire* jcode-process environment | **HIGH** — `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, `JCODE_*`, every other secret in jcode's environment is handed to every MCP server jcode launches. A malicious or compromised MCP server has full credential exfil. Phase 5 should evaluate restricting to an explicit allowlist (or just `config.env` only, dropping the `std::env::vars()` baseline). |

---

## 5. IPC / sockets / dynamic-load

| Listener | Bind addr | Site (file:line) | Auth | Notes |
|---|---|---|---|---|
| Unix socket `jcode.sock` | `$XDG_RUNTIME_DIR/jcode.sock` (or `~/.jcode/run/`) | `src/server/socket.rs:11`, bound in `src/server/lifecycle.rs` | None — filesystem permission only (mode 0600 implicit from runtime dir) | Main IPC channel between TUI client and server daemon. All session communication flows through this. |
| Unix socket `jcode-debug.sock` | Same dir as main socket | `src/server/socket.rs:16–23` | None — filesystem permission | Debug/introspection socket. Derived from main socket path. |
| TCP listener `:7643` (WebSocket gateway) | `0.0.0.0:7643` by default | `src/gateway.rs:43,76` | Bearer token validated against `DeviceRegistry` (`src/gateway.rs:162–178`) | **NOTABLE** — default bind address is `0.0.0.0` (all interfaces). If firewall is permissive, this is internet-facing. Enabled only when `[gateway] enabled = true` in config (default: false). Auth requires a paired device token; see `src/gateway/auth.rs`. |
| TCP listener (OAuth callback) | `127.0.0.1:{port}` | `src/auth/oauth.rs:219`, `src/auth/oauth.rs:316–318` | One-time CSRF `state` parameter validated | Ephemeral; binds on random port during OAuth flow, closes after redirect received. Loopback only. |
| TCP listener (OpenAI OAuth callback) | `localhost:1455` | `src/auth/oauth.rs:41–42` (default port constant) | CSRF `state` validated | Same pattern as above but fixed port 1455 for OpenAI/Codex OAuth. |
| `libloading` / `dlopen` / `LD_PRELOAD` | — | (not found) | — | No dynamic library loading found in source. No `dlopen` or `libloading` usage. |

**Gateway detail:** The TCP gateway at `:7643` is the most significant listener. Default `bind_addr: "0.0.0.0"` means it would listen on all interfaces if enabled. Auth is token-based (bearer token from device pairing). The gateway is disabled by default (`enabled: false`) and was confirmed disabled in our `~/.jcode/config.toml`. If enabled without a host firewall, any machine on the local network (or internet if router port-forwards) could reach the WebSocket endpoint.

---

## 6. Open questions for later phases

1. **(Phase 2) Telemetry ID derivation**: `src/telemetry.rs` references a stored ID. Is it a random UUID generated once and stored in `~/.jcode/telemetry_id`, or derived from hostname/user info? Trace `get_or_create_id()` fully. Also: what exactly is sent in each of the 8 event struct types — specifically whether `TurnEndEvent` includes any model output, file paths, or prompt fragments.

2. **(Phase 3) Updater signature verification**: Confirmed absent for both the main binary updater (`src/update.rs:370–396`) and the browser helper downloader (`src/browser.rs:364–454`). The Phase 3 patch must no-op `fetch_latest_release_blocking()`, `latest_main_sha_blocking()`, and `download_browser_binary()`. The main-channel "build from source" path (`src/update.rs:841`, `src/build.rs:555`) also execs `cargo build` on cloned upstream code — this is a separate no-op target.

3. **(Phase 4) `https://api.anthropic.com/api/eval/sdk-zAZezfDKGoZuXXKe`**: This endpoint receives a POST body containing the user's email address, org UUID, account UUID, `user_type: "external"`, `rate_limit_tier: "default_claude_ai"`, and `app_version: "2.1.123"` (spoofed Claude Code version). The hard-coded SDK key in the URL is an identifier for jcode's app registration. Confirm: (a) this is a standard Anthropic feature-flagging endpoint, not a data collection endpoint; (b) jcode is not violating Anthropic TOS by presenting as a Claude Code client.

4. **(Phase 4) OAuth scope audit**: `src/auth/oauth.rs:24` — jcode requests `user:sessions:claude_code user:mcp_servers user:file_upload` among others. These scopes are broader than inference alone. Verify whether each scope is actually exercised, and whether the token can be used to access resources beyond LLM inference (e.g., file uploads, MCP server registration on Anthropic's platform).

5. **(Phase 4) `~/.claude/mcp.json` import**: On first run, jcode copies all MCP servers from Claude Code's config into `~/.jcode/mcp.json`. If any MCP server definition contains `env` key-value pairs with secrets, those secrets are copied into jcode's config. Audit whether jcode reads and forwards `env` from MCP server definitions when spawning MCP subprocesses.

6. **(Phase 5) Gateway at `0.0.0.0:7643`**: Even with `enabled = false`, the gateway code (`src/gateway.rs`) includes full WebSocket bridging to the Unix socket. If a future update flips the default or if users enable it without a firewall: the gateway authenticates via device token but the entire jcode IPC surface is then accessible over the network. The Phase 5 audit should assess what a malicious authenticated gateway client can do.

7. **(Phase 5) Ambient agent blast radius**: `src/ambient/runner.rs` can autonomously run jcode sessions (spawning `kitty` with `jcode ambient run-visible`). It reads/writes git repos, calls LLMs, and sends notifications. When enabled, it has the full tool suite (shell exec via `!` commands, file write, code execution). Phase 5 should document the ambient trigger conditions and whether any remote principal (email reply, Telegram message) can trigger an ambient cycle.

8. **(Phase 3) Browser helper auto-download as secondary update vector**: `src/browser.rs:364–454` downloads and installs a binary (`firefox-agent-bridge`) from `github.com/1jehuang/firefox-agent-bridge/releases/latest` with no hash verification. This is a second auto-update vector outside the main `src/update.rs` path. The no-op patch must also disable this download.

---

## 7. Methodology notes

**Search tools used:**
- `ripgrep` (vendor binary at `/usr/lib/node_modules/@anthropic-ai/claude-code/vendor/ripgrep/x64-linux/rg`) — the system `rg` is a shell function that routes through Claude Code's RTK hook, which was not suitable for raw output capture.
- Patterns: `reqwest|hyper::|ureq|tonic` (HTTP clients), `"https?://[^"]+"` (literal URLs), `Command::new|tokio::process|std::process::Command|::spawn\(` (subprocess), `std::fs::(write|create*)|File::create` (FS writes), `env::var\(` + credential keywords (cred reads), `UnixListener|TcpListener|libloading` (IPC).

**What may have been missed (search-pattern blind spots — delta reviews must add these):**
- **WebSocket egress**: First pass missed `tokio_tungstenite::connect_async` callsites because the URLs are built at runtime from `https://→wss://` substitution. Section 1.1.5 added in revision. Future delta-reviews must grep `connect_async` and `wss://` separately.
- **`OpenOptions::new().write/create.open()`**: First-pass FS-write search used `File::create` and `std::fs::write`. The `OpenOptions` builder pattern is also used (~10 callsites in `dispatch.rs`, `logging.rs`, `memory_log.rs`, `overnight.rs`, `server/socket.rs`, `storage.rs`, `tool/bash.rs`, `tool/selfdev/build_queue.rs`). Spot-confirmed all resolve to `~/.jcode/` paths, but delta reviews must include this pattern.
- **Blanket env reads**: First-pass cred-read search used keyword filters on `env::var(...)`. Missed `std::env::vars()` (no-arg, returns *all* env). Section 4.3 added in revision (`src/mcp/client.rs:133`). Future delta reviews must grep `env::vars\(`.
- **Dynamic URLs**: URLs constructed at runtime from format strings (e.g., `format!("https://api.github.com/repos/{}/releases/latest", GITHUB_REPO)`) were found by following string constant patterns, but any URL built entirely from runtime variables would not appear in a literal string search.
- **Indirect writes**: Tool implementations in `src/tool/` (e.g., file write tool, patch tool) write to user workspace paths — these are expected and not catalogued exhaustively. A follow-up grep of `src/tool/write.rs` and `src/tool/patch.rs` would enumerate them.
- **Native extensions**: Two `1jehuang/*` git deps (`agentgrep`, `mermaid-rs-renderer`) in `Cargo.lock` were not separately audited. Phase 6 should examine these.
- **`src/build.rs` (top-level build script)**: Not a capability sink at runtime, but it runs `git` at compile time. Reviewed and noted.
- **Test files**: Test-only callsites were filtered, but one slipped through in the original draft (Tailscale URL from a `#[test]` block in `crates/jcode-mobile-core/src/protocol.rs`). Removed in revision. Delta reviews must filter `#[test]` / `#[cfg(test)]` blocks more aggressively.
- **Windows-specific paths**: Several Windows-specific code paths (`cmd.exe`, `explorer.exe`, `reg`) were seen but not analysed — they are unreachable on Linux.

**Recommended re-checks in delta reviews:**
- Re-run URL extraction on every `src/telemetry*.rs`, `src/update.rs`, and `src/browser.rs` change.
- Re-run spawn inventory on any `src/provider/` change (new CLI subprocess providers).
- Re-run cred read inventory on any `src/auth/` change.
