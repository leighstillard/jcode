# jcode v0.11.13-audited — Baseline Sign-Off

**Reviewer:** Leigh Stillard (leigh.stillard@gmail.com)
**Date:** 2026-05-05
**Phase:** 7 (Build, Verify, Install Audited Binary)
**Audit plan:** `/home/leigh/workspace/jcode/audit/2026-05-05-jcode-security-foundation.md`

---

## Source baseline

| Field | Value |
|---|---|
| Upstream repo | https://github.com/1jehuang/jcode |
| Baseline tarball commit | `a52eff1` ("baseline: jcode v0.11.13 upstream tarball") |
| Source repo path | `/home/leigh/workspace/jcode/repo` |
| Branch | `audited` |
| Branch HEAD SHA | `214a75b7f0705538658e547b53f8c99bfd68a5b6` |
| Branch HEAD short | `214a75b` |
| Tag | `v0.11.13-audited` |

Branch `audited` contains exactly one commit (`214a75b`) on top of `a52eff1`, applying all six audit patches as a single squashed change. The upstream baseline is preserved on `master`.

---

## Patches applied (six, in numeric order)

All patches live in `/home/leigh/workspace/jcode/audit/patches/`:

| # | Patch file | Phase | Brief |
|---|---|---|---|
| 1 | `0001-noop-updater.patch` | Phase 3 | Disables all three auto-update vectors (boot-time check, mid-session prompt, pre-CLI-init quick check). `update.rs` reduced from ~600 LOC to a no-op shim that returns "no updates available". |
| 2 | `0003-disable-anthropic-oauth-bootstrap.patch` | Phase 4 | Removes the no-input "preflight" POSTs that the Anthropic provider was firing before the user typed anything. |
| 3 | `0003-minimize-anthropic-oauth-scope.patch` | Phase 4 | Drops opportunistic OAuth scope expansions (e.g. asking for unused scopes during refresh). Only the scopes the user actually authorised are requested. |
| 4 | `0003-mcp-config-owner-only.patch` | Phase 4 | New MCP config files are written with mode `0o600` (owner read/write only) instead of the umask default. |
| 5 | `0004-restrict-mcp-env.patch` | Phase 5 | MCP child processes are spawned with a curated env (PATH, HOME, LANG, etc.) instead of inheriting the entire parent environment. Stops accidental leakage of e.g. `OPENAI_API_KEY` or session tokens to user-installed MCP servers. |
| 6 | `0005-rand-unsoundness-fix.patch` | Phase 6 | Adds `[patch.crates-io] rand = { git = "https://github.com/rust-random/rand", tag = "0.8.6" }` to drop RUSTSEC-2026-0097 (rand 0.8.5 unsoundness). Patched via git source because cargo rejects same-source version-only overrides. |

Total diff vs `a52eff1`: **8 files changed, 156 insertions(+), 638 deletions(-)** — net code reduction of ~482 lines.

---

## Build host

| Field | Value |
|---|---|
| Hostname | `clawasaki` |
| Kernel | `Linux 6.8.0-111-generic #111-Ubuntu SMP PREEMPT_DYNAMIC Sat Apr 11 23:16:02 UTC 2026 x86_64` |
| Distro | Ubuntu (kernel string) |
| `rustc` | `1.95.0 (59807616e 2026-04-14)` |
| `cargo` | `1.95.0 (f2d3ce0bd 2026-03-21)` |

Build command:

```
JCODE_RELEASE_BUILD=1 JCODE_BUILD_SEMVER=0.11.13 cargo build --release
```

- `JCODE_RELEASE_BUILD=1` is required: it is forwarded into the binary via `cargo:rustc-env=JCODE_RELEASE_BUILD=1` (build.rs:122-124) and is read at compile time by `option_env!()` inside `is_release_build()` in `src/update.rs:80-82`. Without it, the (already-gutted) updater branches behave as if running in dev mode.
- `JCODE_BUILD_SEMVER=0.11.13` pins the displayed version, overriding the auto-bumping `target/jcode-build/patch-counters.txt` mechanism. Without this, `--version` would show an arbitrary higher patch number derived from local rebuild count.

Build duration: ~5m 39s (cold). Result: **0 errors, 15 warnings** — all warnings are `dead_code` for helper functions inside the no-op'd updater and OAuth bootstrap modules. No `unused_unsafe` / `clippy::correctness` / behavioural warnings.

---

## Built-binary identity

| Field | Value |
|---|---|
| Path on build host | `/home/leigh/workspace/jcode/repo/target/release/jcode` |
| Install path | `/home/leigh/.local/opt/jcode/0.11.13-audited/jcode` |
| Mode | `0555` (read+exec, no write — even for owner) |
| Size | 90,682,408 bytes (~86.5 MB) |
| File type | `ELF 64-bit LSB pie executable, x86-64, dynamically linked, BuildID[sha1]=0efe12eba01cad1cbdb76ca8472602c6c375bc68, not stripped` |
| **SHA256** | **`3da86284e96f628aa39fe6e515f61dcb87ae480c014bc3f37678c7bd8f698c6e`** |

`SHA256` is also written next to the binary at `/home/leigh/.local/opt/jcode/0.11.13-audited/SHA256` for tamper-detection.

Dynamic library deps (`ldd` head): `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2` — system-standard, nothing exotic.

---

## Symlink wiring

| Symlink | Points to |
|---|---|
| `/home/leigh/.local/bin/jcode` | `/home/leigh/.local/opt/jcode/0.11.13-audited/jcode` (audited build) |
| `/home/leigh/.local/bin/jcode.pre-audit-2026-05-05.bak` | `/home/leigh/.jcode/builds/current/jcode` → `/home/leigh/.jcode/builds/versions/0.11.9/jcode` (Phase 0 pinned fallback) |

The user's `PATH`-resolved `jcode` command now invokes the audited binary.

The Phase 0 fallback build at `~/.jcode/builds/` (currently pinned to 0.11.9, with the parent dir `chmod -w` to block upstream auto-updates) is retained untouched as a fallback, alongside the Phase 0 pre-audit backup at `~/.jcode/builds.backup-2026-05-05/`.

---

## Smoke test

### Automated (already run, 2026-05-05)

```
$ ~/.local/bin/jcode --version
jcode v0.11.13 (214a75b)
```

Exit 0. Version string matches the `audited` branch HEAD short SHA — confirms the symlink and binary match.

### Manual checklist (Leigh, in a fresh terminal)

1. **Version banner**
   ```
   jcode --version
   ```
   Expected: `jcode v0.11.13 (214a75b)` — should match exactly.

2. **TUI launch**
   ```
   jcode
   ```
   Expected: TUI loads cleanly. No "Update available" banners (the updater is no-op'd). No "Anthropic preflight failed" toasts.

3. **No outbound to telemetry / update endpoints** (in a second terminal while jcode is running)
   ```
   ss -tnp 2>/dev/null | grep -E "$(pgrep -x jcode | head -1)" | awk '{print $5}' | sort -u
   ```
   Expected: NO entries matching `jcode-telemetry.jeremyhuang55555.workers.dev` or `api.github.com/repos/1jehuang`. Provider endpoints (anthropic.com, etc.) are fine — those are user-initiated traffic. The string literals for the telemetry/update URLs are still present in the binary (they're not stripped) — what matters is whether the unreachable-call sites stay unreachable, which the network observation confirms.

4. **No `update_metadata.json` writes**
   ```
   ls -la ~/.jcode/update_metadata.json   # capture mtime
   # ... use jcode for ~5 min ...
   ls -la ~/.jcode/update_metadata.json   # mtime unchanged
   ```
   Expected: mtime does not advance while the audited binary is in use. (If the file does not exist at all, that's also fine.)

5. **MCP env restriction smoke** (only if you use MCP servers)
   - Start an MCP server via jcode, then on the host: `cat /proc/<mcp_pid>/environ | tr '\0' '\n' | sort`.
   - Expected: a small allow-listed set (`PATH`, `HOME`, `LANG`, `LC_*`, `TERM`, `USER`, `LOGNAME`, plus anything the MCP entry explicitly declares). No `OPENAI_API_KEY`, `ANTHROPIC_*`, session tokens, or unrelated host secrets.

6. **MCP config file mode**
   ```
   stat -c '%a %n' ~/.jcode/mcp.json
   ```
   Expected: `600 ~/.jcode/mcp.json`. (Already manually `chmod 600`'d on this host; the patch ensures NEW writes will use the same mode.)

If any of #2–#6 fails, fall back via the rollback procedure below before troubleshooting.

---

## Rollback procedure

The pre-audit symlink backup at `~/.local/bin/jcode.pre-audit-2026-05-05.bak` points to `~/.jcode/builds/current/jcode` (the Phase 0 pinned 0.11.9 fallback). To revert:

```
mv ~/.local/bin/jcode.pre-audit-2026-05-05.bak ~/.local/bin/jcode
```

(`mv` over an existing symlink replaces it atomically on the same filesystem.) After this, `jcode --version` should report 0.11.9 again.

If the audited binary itself is corrupted or you want to re-install it:

```
sha256sum -c <(echo "3da86284e96f628aa39fe6e515f61dcb87ae480c014bc3f37678c7bd8f698c6e  /home/leigh/.local/opt/jcode/0.11.13-audited/jcode")
```

If that mismatches, rebuild from `audited` branch HEAD `214a75b` of `/home/leigh/workspace/jcode/repo` using the same command in the "Build host" section above. The deterministic identity is the audited branch SHA + the Cargo lockfile generated from it — re-running the build should produce a binary with matching behaviour (the SHA itself may differ due to embedded build-time strings such as `JCODE_GIT_DATE`).

The Phase 0 pre-audit safety net is at `~/.jcode/builds.backup-2026-05-05/` and **must not be deleted**.

---

## Sign-off

- All six patches applied cleanly (`git apply --check` passed for each before commit).
- Release binary built with `JCODE_RELEASE_BUILD=1` (verified via build.rs forwarding logic) — 0 errors, 15 expected dead-code warnings.
- Binary installed read-only at controlled path; SHA256 recorded.
- Symlink atomically repointed; pre-audit backup preserved.
- `--version` smoke test passed; manual runtime checklist documented for Leigh to walk through.

**Phase 7: complete.** Audit foundation closed; this binary is the new default `jcode` on `clawasaki` until the next planned audit cycle.

— Leigh, 2026-05-05
