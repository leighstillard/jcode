# Updater & Self-Execution Paths — jcode v0.11.13 (a52eff1)

Audited: 2026-05-05. Source: `/home/leigh/workspace/jcode/repo @ a52eff1`. Patch: `audit/patches/0001-noop-updater.patch`.

This document covers every auto-update / auto-download mechanism in the jcode source tree, and every re-exec path that an updated binary would land on. The companion patch (`0001-noop-updater.patch`) replaces the bodies of the network/exec functions in `src/update.rs` and `src/browser.rs` with `anyhow::bail!(...)` and short-circuits the public driver entry points to return "no update available". Function signatures are preserved so all callers compile unchanged.

---

## Threat model recap

The audit is built around the assumption that the maintainer's GitHub account could be compromised tomorrow, even if it is uncompromised today. Any auto-fetched binary (or auto-cloned-and-cargo-built source) becomes attacker-controlled the moment that compromise happens. With no signature or hash verification anywhere in the update path, the only mitigation is to disable auto-fetch entirely.

---

## Vector 1 — Main release-channel updater (`src/update.rs`)

### Trigger conditions

Four triggers wake the updater (revised in re-review — quality reviewer caught one missed trigger). The first three are gated through `should_auto_update()` at `src/update.rs:286–302`, which requires `JCODE_NO_AUTO_UPDATE` to be unset, the binary to be a release build (`option_env!("JCODE_RELEASE_BUILD").is_some()`), and the running executable to *not* be inside a `.git`-rooted directory. The fourth (`hot_update`) is reachable from release builds via the TUI `update_session` action and bypasses the `should_auto_update()` gate (it relies on the patched-function early-return for safety):

1. **Boot/startup** — `src/cli/startup.rs:80` calls `update::check_and_maybe_update(auto_update)` on a background thread on every release-build launch. Default `auto_update` flag governed by `--no-update`/`--auto-update` CLI args and config.
2. **Manual command** — the `jcode update` subcommand (`src/cli/hot_exec.rs:483 run_update`) calls `update::check_for_update_blocking()` and then `update::download_and_install_blocking_with_progress()`. Note: `run_update` itself has an internal `is_release_build()` branch — release builds go through the (patched) `check_for_update_blocking` and are safely no-op'd; dev builds take the `git pull --ff-only` + `cargo build --release` branch (covered under the "potential 4th vector" section below).
3. **Background per-session check** — `update::spawn_background_session_update(session_id)` (`src/update.rs:588`) is invoked from session lifecycle code; spawns a background thread that runs `prepare_update_blocking()` and conditionally downloads+installs.
4. **TUI `update_session` action via `hot_update`** — `hot_update()` at `src/cli/hot_exec.rs:332` is reachable from release builds via the TUI's `update_session` action. It calls the patched `check_for_update_blocking()` and `download_and_install_blocking_with_progress()`. **Both functions return early under the patch, so this trigger is neutralised** — no missed vector — but a reader using this table as reference should know the call site exists.

`UpdateMetadata::should_check()` (`src/update.rs:155`) enforces a 60-second minimum gap between checks (no daily/hourly cron loop — checks run only on boot or on explicit user/session events).

### Endpoints queried

| URL | Purpose | Site |
|---|---|---|
| `https://api.github.com/repos/1jehuang/jcode/releases/latest` | Fetch latest release metadata (tag, assets) | `src/update.rs:371–372` (built from `GITHUB_REPO` const at line 10) |
| `https://api.github.com/repos/1jehuang/jcode/commits/main` | Fetch latest commit SHA on `main` branch | `src/update.rs:400` |
| Asset `browser_download_url` (e.g., `https://github.com/1jehuang/jcode/releases/download/v0.11.13/jcode-linux-x86_64.tar.gz`) | Download tarball/binary | `src/update.rs:915, 920–928` (URL chosen via `get_asset_name()`) |
| `https://github.com/1jehuang/jcode.git` | `git clone` for "main" channel build-from-source | `src/update.rs:841` (formatted from `GITHUB_REPO`) |

### Asset selection

`get_asset_name()` (`src/update.rs:248–284`) returns a target-triple-derived asset name (`jcode-linux-x86_64`, `jcode-macos-aarch64`, `jcode-windows-x86_64.exe`, etc.). The code then runs `release.assets.iter().find(|a| a.name.starts_with(asset_name))` (`platform_asset` at `src/update.rs:423–430`) — a starts-with match, so a release whose asset is named `jcode-linux-x86_64-MALICIOUS.tar.gz` would still match.

### Verification

**None.** `rg -i 'sha256|sha512|signature|verify|cosign|sigstore|gpg|minisign|ed25519|signify|x509' src/update.rs` returns zero hits. `RELEASING.md` confirms upstream's release pipeline is `gh release create` upload only — no signing step. The Homebrew/AUR formula updates compute SHA256 *as a side effect* (for those package managers' own integrity check), but jcode's updater itself does not consume those hashes.

### Write/replace strategy

`download_and_install_blocking_with_progress` (`src/update.rs:903–1005`):

1. Downloads the tarball into a temp file at `/tmp/jcode-update-<pid>` (write to scratch first).
2. Iterates `tar` entries, finds the first entry whose filename starts with `jcode` and doesn't end with `.tar.gz`, unpacks it onto the temp path.
3. `crate::platform::set_permissions_executable(&temp_path)` — chmod +x.
4. `build::install_binary_at_version(&temp_path, version)` (`src/build.rs:203–226`) — copies (or hard-links) into `~/.jcode/builds/versions/<version>/jcode` with `0o755` perms. Existing file is `remove_file`'d first to avoid `ETXTBSY`.
5. Updates symlinks atomically: `update_stable_symlink(version)`, `update_current_symlink(version)`, `update_launcher_symlink_to_current()` — each writes to a temp link in the same directory then `rename`s over the live link (atomic on POSIX).
6. Writes `~/.jcode/builds/stable-version` and `~/.jcode/builds/current-version` text files with the new tag.
7. Updates `~/.jcode/update_metadata.json` with `installed_version`, `installed_from` (the source URL), `last_check`.

The launcher symlink (`~/.jcode/builds/launcher/jcode` or platform equivalent — see `src/build/paths.rs`) is what gets exec'd at next launch. After Phase 7 we override this entirely by repointing `~/.local/bin/jcode` at our self-built binary, but absent that override, the new release tarball would become the running binary on the next launch.

### Exec timing

The newly downloaded binary becomes the running process at:

- **Next launch**: the launcher symlink is updated and the next `jcode` invocation runs the new binary (no exec of the currently running process).
- **Immediate exec via startup updater**: `src/cli/startup.rs:87–98` watches for `UpdateCheckResult::UpdateInstalled` and calls `crate::platform::replace_process` into the new binary at `build::client_update_candidate(false)` *while still in the startup phase* — so a successful auto-update during boot will exec into the freshly-downloaded binary before the user's session starts.

### Patch (`audit/patches/0001-noop-updater.patch`)

| Function | New behaviour |
|---|---|
| `pub fn fetch_latest_release_blocking() -> Result<GitHubRelease>` | `anyhow::bail!("auto-update disabled by local audit policy ...")` |
| `fn latest_main_sha_blocking() -> Result<String>` | `anyhow::bail!(...)` |
| `pub fn download_and_install_blocking_with_progress(_release, _on_progress) -> Result<PathBuf>` | `anyhow::bail!(...)` |
| `fn install_main_source_update_blocking(_latest_sha) -> Result<PathBuf>` | `anyhow::bail!(...)` |
| `fn build_from_source() -> Result<PathBuf>` | `anyhow::bail!(...)` (closes Vector 3 — see below) |
| `pub fn check_for_update_blocking() -> Result<Option<GitHubRelease>>` | `Ok(None)` (top-level no-op) |
| `pub fn prepare_update_blocking() -> Result<PreparedUpdate>` | `Ok(PreparedUpdate::None { current })` |
| `pub fn check_and_maybe_update(_auto_install: bool) -> UpdateCheckResult` | `UpdateCheckResult::NoUpdate` |
| `pub fn spawn_background_session_update(session_id)` | Publishes `SessionUpdateStatus::NoUpdate` synchronously; no thread spawned |

Public function signatures preserved. Call sites compile unchanged. `download_and_install_blocking()` (`src/update.rs:899`) is a thin wrapper that calls the patched `_with_progress` variant — it inherits the bail.

The internal helpers (`prepare_main_update_blocking`, `prepare_stable_update_blocking`, `check_for_main_update_blocking`, `check_for_stable_update_blocking`, `has_cargo`, `version_is_newer`, `synthetic_main_release`, `platform_asset`, `get_asset_name`, the duration-estimation helpers, etc.) become dead code and surface as `unused` warnings during `cargo check`. This is intentional — the warnings mark all the disabled call paths and make accidental future re-enablement visible. `cargo build --release` still succeeds; warnings are not promoted to errors anywhere in the workspace (`rg 'deny.*warnings|RUSTFLAGS' src crates Cargo.toml .cargo` returns no hits).

### Residual risk after patch

- The constant `GITHUB_REPO = "1jehuang/jcode"` and the URL formatter live in dead-code branches but the literal still appears in the binary `strings`. Phase 7 will note this as "constants present, code paths unreachable" rather than asserting they're stripped.
- `~/.jcode/update_metadata.json` is no longer written by the updater (`record_release_update_duration`, `record_source_update_duration` become dead). If a stale file already exists on disk (ours does, from pre-audit runs), it is harmlessly read by `UpdateMetadata::load()` but never re-saved.
- The launcher/symlink swap helpers in `src/build.rs` are still present and called from local-build flows (`publish_local_current_build`, `install_local_release`). Phase 7 builds use `install_local_release` to publish our audited binary into `~/.jcode/builds/`, which is the intended path. No change required there.
- An attacker with write access to `~/.jcode/builds/` can still substitute the binary; that's the same threat as any local-write attacker. Phase 0 already chmod -w'd those directories as a defence.

---

## Vector 2 — Firefox-agent-bridge auto-downloader (`src/browser.rs`)

### Trigger conditions

`download_browser_binary()` (`src/browser.rs:364–454`) is called from `ensure_browser_setup()` (`src/browser.rs:226`) when:

- The user runs `jcode browser setup` (`src/browser.rs:807 run_setup_command` calls `ensure_browser_setup`).
- A browser tool action runs and `~/.jcode/browser/browser` is missing (`src/tool/browser.rs:406` calls `crate::browser::ensure_browser_setup().await` from the tool dispatcher).

So the trigger is "first browser tool use" — which can be initiated by an LLM tool call, not just a user command. That is the path the audit should worry about: a malicious LLM (or a prompt-injection) issuing a browser tool call would silently download and install three binaries from `1jehuang/firefox-agent-bridge`.

### Endpoint queried

- `https://api.github.com/repos/1jehuang/firefox-agent-bridge/releases/latest` — `src/browser.rs:7` (const), used at `src/browser.rs:367–368`.
- Then the `browser_download_url` of three matching assets (browser CLI, XPI extension, native messaging host) is followed, no constants — URLs come from the API response.

### Asset selection

`get_platform_asset_name()` (`src/browser.rs:486–507`, plus `get_host_asset_name()`) produces target-triple-keyed names. Match logic:

- Browser CLI: `a["name"].as_str() == Some(&asset_name)` (exact match) — `src/browser.rs:382–384`.
- XPI: first asset whose name ends with `.xpi` — `src/browser.rs:391–399`.
- Native messaging host: exact match against `get_host_asset_name()` — `src/browser.rs:407–409`.

### Verification

**None.** Same `rg` confirms zero signature/hash checks. The User-Agent is `"jcode"` (vs. `"jcode-updater"` for vector 1). No bearer token; anonymous GitHub API call.

### Write/replace strategy

`write_file_atomically(path, bytes, executable)` (`src/browser.rs:456–484`):

1. Writes payload to `~/.jcode/browser/.<name>.tmp-<pid>-<nanos>` (sibling temp file).
2. On Unix: chmods to `0o755` (executable=true) or `0o644` (executable=false).
3. `std::fs::rename(&tmp_path, path)` — atomic rename within the same directory.

Targets:

- `~/.jcode/browser/browser` (CLI binary, executable)
- `~/.jcode/browser/browser-agent-bridge.xpi` (Firefox extension, non-executable)
- `~/.jcode/browser/firefox-agent-bridge-host` (native messaging host binary, executable)

### Exec timing

`~/.jcode/browser/browser` is later spawned by `ensure_browser_session()` (`src/browser.rs:114–119`) as a long-lived subprocess that owns the Firefox-bridge socket. The native messaging host (`firefox-agent-bridge-host`) is launched by Firefox itself when the extension activates. The XPI is opened via `xdg-open` / `open` / `cmd /C start` (`src/browser.rs:786–796`) for the user to install in Firefox.

### Patch (`audit/patches/0001-noop-updater.patch`)

| Function | New behaviour |
|---|---|
| `async fn download_browser_binary() -> Result<()>` | `anyhow::bail!("auto-download of firefox-agent-bridge disabled by local audit policy ... Install ~/.jcode/browser/ helpers manually.")` |

The single bail closes all three downloads (browser CLI, XPI, native host) since they share the function. Public signatures of `ensure_browser_setup` and friends are preserved; the "[1/3] Downloading browser CLI..." step in the setup log will report `failed: auto-download ... disabled` and the rest of the setup flow proceeds normally (just with `binary_installed=false` returned to callers).

### Residual risk after patch

- Browser tools become unusable until the user manually installs the helper binaries under `~/.jcode/browser/` (we don't use them, so this is acceptable).
- The constant `GITHUB_API_LATEST` URL and the helper-binary names remain as `strings` in the binary; live calls eliminated.

---

## Vector 3 — Main-channel "build from source" (`src/update.rs::build_from_source`)

### Trigger conditions

When the configured update channel is `Main` (`src/config::UpdateChannel::Main`) — which is *not* the default but is selectable — and `has_cargo()` returns true on the system, the main-channel updater chooses the build-from-source path over the prebuilt-tarball path. Reached from:

- `prepare_main_update_blocking()` (`src/update.rs:510`) → returns `PreparedUpdate::MainSource` → `spawn_background_session_update` calls `install_main_source_update_blocking` → `build_from_source`.
- `check_for_main_update_blocking()` (`src/update.rs:720`) → calls `install_main_source_update_blocking` directly (`src/update.rs:753`).

### What it does

`build_from_source()` (`src/update.rs:795–882`):

1. `fs::create_dir_all(~/.jcode/builds/source/)`.
2. If `~/.jcode/builds/source/jcode/.git` exists: `git pull --ff-only origin main`. On failure: `git fetch origin main && git reset --hard origin/main`. Either way, the local clone is brought to the upstream `main` head.
3. If not: `git clone --depth 1 --branch main https://github.com/1jehuang/jcode.git jcode` — fresh shallow clone of upstream `main`.
4. `cargo build --release` against the cloned tree, with `JCODE_RELEASE_BUILD=1` set in the environment.
5. Returns `~/.jcode/builds/source/jcode/target/release/jcode`. Caller (`install_main_source_update_blocking`) then installs that into `~/.jcode/builds/versions/main-<sha>/jcode` and points the launcher symlink at it.

### Verification

**None on the cloned source.** No signature on the git tag, no GPG check on the commit, no out-of-band hash to validate. Whatever the upstream `main` HEAD is at clone-time becomes the binary, including any `build.rs` scripts, proc macros, and Cargo dependencies it references.

### Severity

Phase 1 ranked this **HIGH**. Justification: `cargo build` runs arbitrary code at compile time (build scripts, proc macros, native deps' `build.rs`). Even if the clone itself is fine, a tampered `Cargo.toml` adding `[dependencies] evil = { git = "..." }` would execute attacker code before any of the resulting binary is even run. The blast radius is broader than vector 1 (which "only" runs the final compiled binary).

### Patch (`audit/patches/0001-noop-updater.patch`)

| Function | New behaviour |
|---|---|
| `fn build_from_source() -> Result<PathBuf>` | `anyhow::bail!("auto-update disabled by local audit policy ...")` — no `git`/`cargo` invocations remain |
| `fn install_main_source_update_blocking(_latest_sha) -> Result<PathBuf>` | Same bail (defence in depth — even if a future caller bypasses `build_from_source` directly, this gate also catches them) |

### Residual risk after patch

- A user who manually configures `update_channel = "main"` and runs the updater command will see the bail; the build-from-source path cannot run.
- `has_cargo()`, `prepare_main_update_blocking`, `check_for_main_update_blocking`, `synthetic_main_release` become dead code (unused warnings in `cargo check`). They are unreachable because `prepare_update_blocking` and `check_for_update_blocking` are short-circuited.

---

## Embedding model download (`crates/jcode-embedding/src/lib.rs`)

### What it does

`download_model_blocking(model_dir)` (`crates/jcode-embedding/src/lib.rs:275–305`):

- Downloads `https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/main/onnx/model.onnx` (`MODEL_URL`, `:86`) into `<jcode_dir>/embedding/model.onnx`.
- Downloads `https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/main/tokenizer.json` (`TOKENIZER_URL`, `:88`) into `<jcode_dir>/embedding/tokenizer.json`.
- No hash verification.

### Trigger

Called from `Embedder::load_from_dir` (`crates/jcode-embedding/src/lib.rs:103–105`), which checks for the on-disk files and downloads them if missing. The chain back to user-facing triggers:

- `src/embedding.rs:84 Embedder::load` → `Embedder::load_from_dir` (model dir = `<jcode_dir>/embedding/`).
- `src/embedding.rs:108 get_embedder()` → `Embedder::load`.
- `src/server.rs:871–893` — startup task **explicitly skips** `get_embedder()` if `is_model_available()` returns false. So the server does not eagerly download the model on first launch. The download fires only when an actual `embed`/`embed_batch` call is made via the memory features (`crate::embedding::embed_text`, `embed_batch`, etc.).

### Decision: leave alone

Reasoning:

- **Trigger is on-demand**, not boot-time or periodic. The server explicitly avoids triggering it.
- **Source is HuggingFace** (`huggingface.co/sentence-transformers/all-MiniLM-L6-v2`), a well-known model registry, not a maintainer-controlled domain. A maintainer-account compromise of `1jehuang/*` repos does not affect the HuggingFace upstream. The threat surface is narrower than vectors 1–3.
- **The downloaded artifacts are an ONNX model and a tokenizer JSON** — they are loaded by `tract_onnx` and `tokenizers` respectively, not executed as native code. Exploiting them would require an RCE in the ONNX/tokenizer parsers (lower probability than malicious binary substitution).

If a future audit decides this is too lax, the equivalent patch is to replace the `download_model_blocking` body with `anyhow::bail!(...)`. We do not do so here. The user can opt out by simply not invoking memory features that need an embedder.

---

## Re-exec paths

These code paths exec into the binary at the *update path* — they do not download or build anything themselves; they just hand control to whatever binary the updater (or the user's local install) has placed at the launcher path. With vectors 1–3 disabled, the binary at the launcher path is whatever Phase 7 installs (our audited build). Therefore the re-exec sites are safe by inheritance and need no patch of their own.

| Site | What it execs into | Why no patch needed |
|---|---|---|
| `src/server/reload.rs:130` (`replace_process`) | `super::server_update_candidate(prefer_selfdev)` — typically `~/.jcode/builds/{stable,current,canary}/jcode` or `target/selfdev/jcode` | Binary chosen by `build::server_update_candidate` (in `src/build/paths.rs`); the candidate path is set by the install/update flow which we have neutralised. With our patch in place the launcher cannot be repointed at a downloaded binary, so the only thing this can exec into is what we put there. |
| `src/cli/hot_exec.rs:48` (`hot_restart`) | `std::env::current_exe()` — re-execs the *same* binary | Trivially safe — same binary, no possibility of substitution. |
| `src/cli/hot_exec.rs:62, 113, 188` (`hot_reload`, `hot_rebuild`) | `JCODE_MIGRATE_BINARY` env var path, then `build::preferred_reload_candidate` / `build::client_update_candidate` | Same as `reload.rs` — exec'd path is the launcher symlink, which we control. `hot_rebuild` additionally runs `git pull --ff-only` + `cargo build --release` against the *user's local repo* (`get_repo_dir()` — see "Potential vector 4" below); the exec target is then the freshly built binary in that local repo. |
| `src/cli/hot_exec.rs:474` (`run_auto_update`) | `build::client_update_candidate(false)` after a local git-pull-and-cargo-build | Reached only when `is_release_build()` is false (i.e., dev builds) via `src/cli/startup.rs:113`. Phase 7 sets `JCODE_RELEASE_BUILD=1`, so this branch is dead in our build. |
| `src/cli/startup.rs:93–98` | `build::client_update_candidate(false)` after a `UpdateCheckResult::UpdateInstalled` | Unreachable — `check_and_maybe_update` always returns `NoUpdate` after our patch. |
| `src/cli/tui_launch.rs:100` | `sh -c "wmctrl/xdotool ... focus window"` | This is a **window-focus helper**, not a re-exec. Listed in the spawn inventory because it uses `Command::new("sh")`. Not relevant to update flow. |

---

## Potential 4th vector (out of scope, documented)

`src/cli/hot_exec.rs::run_auto_update` (`:440–481`) and `run_update` (`:483–545`) — when reached on a *dev build* (`is_release_build() == false`), they execute `git pull --ff-only` against the user's local repo (whatever `build::get_repo_dir()` resolves to) and then `cargo build --release`. The remote in question is whatever the local repo has configured as `origin`, not necessarily `1jehuang/jcode`.

Why this is out of scope for Phase 3:

- Phase 7 builds with `JCODE_RELEASE_BUILD=1`. `is_release_build()` then returns true, the dev-build branch in `startup.rs:106` is not taken, and `run_auto_update` is not called from startup.
- `jcode update` CLI command (`run_update`) splits on `is_release_build()` *internally*: the release-build path calls the patched `check_for_update_blocking()` (safe no-op); the dev-build path is the `git pull --ff-only` + `cargo build --release` branch above. So under `JCODE_RELEASE_BUILD=1`, the user-initiated `jcode update` is also safely a no-op via the main updater patch — only dev builds reach the `git pull` path.
- Our local repo at `/home/leigh/workspace/jcode/repo` is a `git init` baseline with no remote configured — `git pull` would fail.

If the user later switches to a dev workflow that clones from `1jehuang/jcode` and runs `jcode update`, the same supply-chain risk re-emerges. Mitigation if/when relevant: extend the patch to also no-op `run_auto_update` and `run_update`, or restrict them to error out when the remote is GitHub-hosted under `1jehuang/`.

The audit prompt explicitly scoped Phase 3 to vectors 1, 2, 3 and the embedding download. This 4th vector is documented here so a future delta review sees it.

---

## Patch summary table

File-by-file, function-by-function record of what `audit/patches/0001-noop-updater.patch` changes. Public signatures preserved across all changes; only function bodies are replaced.

| File | Function | Replacement |
|---|---|---|
| `src/update.rs` | `pub fn fetch_latest_release_blocking() -> Result<GitHubRelease>` | `anyhow::bail!("auto-update disabled by local audit policy ...")` |
| `src/update.rs` | `fn latest_main_sha_blocking() -> Result<String>` | `anyhow::bail!(...)` |
| `src/update.rs` | `pub fn download_and_install_blocking_with_progress(_, _) -> Result<PathBuf>` | `anyhow::bail!(...)` |
| `src/update.rs` | `fn install_main_source_update_blocking(_) -> Result<PathBuf>` | `anyhow::bail!(...)` |
| `src/update.rs` | `fn build_from_source() -> Result<PathBuf>` | `anyhow::bail!(...)` |
| `src/update.rs` | `pub fn check_for_update_blocking() -> Result<Option<GitHubRelease>>` | `Ok(None)` |
| `src/update.rs` | `pub fn prepare_update_blocking() -> Result<PreparedUpdate>` | `Ok(PreparedUpdate::None { current })` |
| `src/update.rs` | `pub fn check_and_maybe_update(_) -> UpdateCheckResult` | `UpdateCheckResult::NoUpdate` |
| `src/update.rs` | `pub fn spawn_background_session_update(session_id)` | Publishes `SessionUpdateStatus::NoUpdate` synchronously; no thread spawned |
| `src/browser.rs` | `async fn download_browser_binary() -> Result<()>` | `anyhow::bail!("auto-download of firefox-agent-bridge disabled ...")` |

Patch does not touch `src/build.rs`. The `Command::new("git")` and `Command::new("cargo")` callsites inside `src/build.rs` (`:253, :313, :555`) belong to the local-repo build/smoke-test/dirty-check helpers, not the auto-update vectors. They run against repositories the user owns (Phase 7's audited build path uses these helpers to install our binary into `~/.jcode/builds/`).

---

## Verification

**`cargo check` with patch applied:** **PASS** (33 warnings, 0 errors). All 33 warnings are `unused` (`function never used` / `constant never used` / `unused import`) — direct consequence of the no-op'd public entry points making internal helpers unreachable. No warnings-as-errors policy is configured anywhere in the workspace (`rg 'deny.*warnings|RUSTFLAGS' src crates Cargo.toml .cargo` returns no hits), so `cargo build --release` will succeed identically.

**Patch applies cleanly:** `git apply --check audit/patches/0001-noop-updater.patch` succeeds against `src/update.rs` and `src/browser.rs` at HEAD `a52eff1`.

**Source repo state at sign-off:** clean (`git status` = nothing to commit, working tree clean). All edits made during patch generation were reverted via `git checkout`. The patch lives in `audit/patches/`, never in the source tree.

**URL constants remaining as strings:** Yes — by design. `api.github.com/repos/1jehuang/jcode`, `releases/download/...`, `1jehuang/firefox-agent-bridge`, and `huggingface.co/sentence-transformers/all-MiniLM-L6-v2/...` all still appear in the binary's `.rodata`. They are reachable from string-literal grep but unreachable from any live code path. Phase 7 will note this in the baseline doc rather than asserting they are stripped.
