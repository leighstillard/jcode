# jcode Security Audit — v0.11.13

This branch (`audited-v0.11.13`) is a security-hardened build of upstream
[`1jehuang/jcode`](https://github.com/1jehuang/jcode) at tag `v0.11.13`.
It is intended for use in environments where you do not want the
agent's binary phoning home, auto-updating itself, or holding broad
OS-level credentials.

The work was done by Leigh Stillard on 2026-05-05 over an eight-phase
audit. Full per-phase findings are under [`audit/findings/`](audit/findings/);
the standalone patches that produce this branch from the upstream
`v0.11.13` source tarball are under [`audit/patches/`](audit/patches/).

> ⚠️ This is an independent third-party audit of upstream code. It is
> **not** endorsed by, nor coordinated with, the upstream `1jehuang/jcode`
> maintainer. Re-audit before relying on it for anything load-bearing.

## What changed vs. upstream v0.11.13

Six patches are applied on top of the upstream `v0.11.13` source tree.
Each one is small, reviewable, and isolated to a single concern.

| # | Patch | What it does | Why |
|---|-------|--------------|-----|
| 1 | `0001-noop-updater.patch` | Replaces the GitHub-release auto-updater with a no-op. | Upstream auto-updated this very binary to a broken `v0.11.13` build at 11:44 UTC on the morning of the audit; the binary fetched from the official release was compiled against ancient glibc/OpenSSL and crashed at startup. Auto-update is too high-blast-radius to keep enabled. |
| 2 | `0003-disable-anthropic-oauth-bootstrap.patch` | Disables the bundled "log in with Anthropic" OAuth bootstrap flow. | Removes a credential-acquisition path we don't want; users provide their own API keys explicitly. |
| 3 | `0003-mcp-config-owner-only.patch` | Forces MCP config files to mode `0600` on write. | Prevents other local users from reading MCP server credentials out of `~/.config/jcode/`. |
| 4 | `0003-minimize-anthropic-oauth-scope.patch` | Drops unused OAuth scopes from any remaining Anthropic auth code paths. | Defence-in-depth in case the bootstrap above is ever re-enabled. |
| 5 | `0004-restrict-mcp-env.patch` | Stops jcode from forwarding the full process environment to MCP child processes; only an allowlisted set is passed. | The default behaviour leaked arbitrary `*_TOKEN` / `*_KEY` env vars into untrusted MCP servers. |
| 6 | `0005-rand-unsoundness-fix.patch` | Pins `rand` to a `git`-sourced 0.8.6 to pull in the unsoundness fix. | Tracks a Phase 6 dependency-audit recommendation; `crates.io` doesn't have a fixed point release on the 0.8.x line. |

Telemetry was already disabled at the systemd-service layer in our
deployment via network-level controls and a `JCODE_RELEASE_BUILD`
build flag, so no source patch was needed for that — but the 89
telemetry call sites are mapped in [`audit/findings/telemetry.md`](audit/findings/telemetry.md)
if you want to neutralise them in source as well.

## Reproducing the build

```bash
git clone https://github.com/leighstillard/jcode.git
cd jcode
git checkout audited-v0.11.13

# verify you're on the tagged audited tree
git verify-commit HEAD 2>/dev/null   # optional, if signed
git log --oneline master..HEAD       # should show one "apply patches/*" commit

# build
cargo build --release
```

The resulting binary should report version `0.11.13` and contain no
auto-update or telemetry network activity at runtime. Smoke-test by
running it offline-except-for-`api.anthropic.com` and confirming it
still serves your sessions.

## Findings index

- [`audit/findings/baseline-v0.11.13.md`](audit/findings/baseline-v0.11.13.md) — pinned baseline, SHAs, build provenance
- [`audit/findings/capability-map.md`](audit/findings/capability-map.md) — Phase 1: what the binary can do (filesystem, network, exec, etc.)
- [`audit/findings/auth.md`](audit/findings/auth.md) — Phase 2: credential storage, OAuth bootstrap, API-key handling
- [`audit/findings/telemetry.md`](audit/findings/telemetry.md) — Phase 3: 89 call sites → Cloudflare Worker, neutralisation strategy
- [`audit/findings/updater.md`](audit/findings/updater.md) — Phase 4: auto-update mechanism and the broken-release incident that motivated the no-op patch
- [`audit/findings/mcp-hooks.md`](audit/findings/mcp-hooks.md) — Phase 5: MCP server lifecycle, env-var leakage, config file permissions
- [`audit/findings/deps.md`](audit/findings/deps.md) — Phase 6: dependency audit, `cargo audit` output, the `rand` unsoundness pin

Phases 7 (build & install audited binary) and 8 (delta-review tooling
for re-running the audit on future upstream releases) are operational
rather than artefact-producing — see commit history.

## Caveats

- This audit is a point-in-time snapshot of `v0.11.13`. Upstream moves
  fast; do not assume later releases inherit any of these properties.
- The patches deliberately do not change behaviour beyond what is
  described above. In particular, prompt-injection, sandboxing of the
  agent's tool use, and supply-chain risk on `cargo` deps remain
  upstream concerns.
- We did not audit the iOS / mobile crates or the `telemetry-worker/`
  Cloudflare Worker source.
