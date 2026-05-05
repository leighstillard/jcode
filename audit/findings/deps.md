# Dependency Audit — jcode v0.11.13 (a52eff1)

Audited: 2026-05-05. Source: `/home/leigh/workspace/jcode/repo` @ `a52eff1`.

**Tools installed in `~/.cargo/bin/` for this audit:**
- `cargo-audit 0.22.1`
- `cargo-deny 0.19.4`

**RustSec advisory DB snapshot:** 1067 advisories, fetched 2026-05-05 from `github.com/RustSec/advisory-db.git`.

**Lockfile scope:** 808 transitive deps. Two of those are git deps from `github.com/1jehuang/*` (the jcode maintainer's own org).

---

## Headline numbers

- **0** vulnerabilities (no `RUSTSEC-*` advisories with severity ≥ Low).
- **2** unmaintained-crate warnings (`bincode 1.3.3`, `paste 1.0.15`).
- **2** unsoundness warnings (`lru 0.12.5`, `rand 0.8.5`).
- **1** license rejection in default cargo-deny config (`webpki-roots 1.0.6` is `CDLA-Permissive-2.0` — a permissive data license, MIT-compatible).
- **0** GPL/AGPL/LGPL deps (jcode is MIT — no copyleft contamination).
- **2** `1jehuang/*` git deps. Both are maintainer-published Rust crates (agentgrep, mermaid-rs-renderer); neither is a network/exec backdoor; **both are unconditional (not feature-gated)**.

---

## 1. cargo audit results

Captured to `/tmp/jcode-cargo-audit.txt` and `/tmp/jcode-cargo-audit.json`. Summary:

| Crate | Version | Advisory | Severity | Class | Our exposure | Action |
|---|---|---|---|---|---|---|
| `bincode` | 1.3.3 | [RUSTSEC-2025-0141](https://rustsec.org/advisories/RUSTSEC-2025-0141) | Informational | Unmaintained | **Transitive** via `syntect 5.3.0 → jcode-tui-markdown` (TUI syntax highlighter loads its `.bin` syntax assets via bincode). Not in our LLM/network/auth paths. | **Accept.** v1.3.3 is feature-frozen, not vulnerable; advisory is a project-status note ("doxxing/harassment incident, team ceased development"). The 1.x line is widely held to be a complete artifact. No safe upgrade exists for syntect. Re-evaluate when syntect ships a 6.x with `bincode 2`. |
| `paste` | 1.0.15 | [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436) | Informational | Unmaintained | **Transitive, build-time + runtime macro** via `tract-linalg`, `tract-core`, `tokenizers`, `tikv-jemalloc-ctl`, `metal`, `macro_rules_attribute` → mostly via `jcode-embedding` (ONNX runtime) and the desktop-only `wgpu/metal` stack. | **Accept.** `paste` is a proc-macro crate that expands at compile time; the runtime artifact is the user's expanded code. Maintainer (dtolnay) archived the repo and recommended `pastey`. No CVE, no behavioural risk; it's a "this won't be patched if a new bug is found" warning. We can leave-or-pin `[patch.crates-io] paste = { git = "github.com/as1100k/pastey" }` later if a CVE drops. |
| `lru` | 0.12.5 | [RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002) | Informational | Unsound (Stacked Borrows violation in `IterMut`) | **Transitive, desktop-only** via `glyphon 0.5.0 → jcode-desktop`. Not pulled by the TUI binary we actually run. | **Accept for TUI binary.** Desktop crate is not in our build target. Patched in `lru >= 0.16.3`; would require glyphon to bump (likely out of our control). If we ever build jcode-desktop, override to 0.16.3 in `[patch.crates-io]`. |
| `rand` | 0.8.5 | [RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097) | Informational | Unsound (only when a custom `log` logger calls `rand::rng()` during reseed, with `log+thread_rng` features) | **Transitive, broad**: pulled via `azure_core/azure_identity`, `tungstenite`, `tract-onnx-opl`, `ratatui-image`, `phf_generator`, `oauth2`. | **Accept.** Triggering condition is exotic — requires a custom `log::Log` impl that itself calls `rand::rng()` during a reseed, AND trace-level logging or a getrandom failure. jcode does not install a custom logger that calls rand. Patched in `rand >= 0.8.6`; trivial bump. **Recommended override** (see §6) — easy win because rand is everywhere and 0.8.6 is a drop-in patch release. |

**No CVEs.** Every audit hit is informational (unmaintained / unsound), not exploitable in our configuration.

---

## 2. cargo deny results

Captured to `/tmp/jcode-cargo-deny.txt`. Run with custom config at `/tmp/jcode-deny.toml` (deny.toml is not committed in jcode repo, so default config rejects every license). Custom config allowlists standard permissive licenses (MIT, Apache-2.0, BSD-{2,3}-Clause, ISC, Unicode-3.0, Zlib, Unlicense, 0BSD, MPL-2.0, CC0-1.0, BSL-1.0, MIT-0, OFL-1.1, BlueOak-1.0.0, WTFPL).

### 2.1 Bans
- **No banned crates.** No `[bans.deny]` list configured (none warranted at this stage).
- **No wildcard version specs.**
- **44 duplicate-version warnings** (see §2.3).

### 2.2 Licenses
| Crate | Version | License | Status |
|---|---|---|---|
| `webpki-roots` | 1.0.6 | `CDLA-Permissive-2.0` | **Allowed** (after review). CDLA-Permissive-2.0 is a permissive data license used by the Mozilla CA root program; permits use+modification+distribution with no copyleft. Not a problem for an MIT distribution. |

**Zero GPL/AGPL/LGPL deps.** Confirmed by re-running with no allowlist for those — none triggered. No copyleft contamination of the MIT distribution.

### 2.3 Duplicate-version concerns
44 crates appear in 2+ versions. The interesting ones:

| Crate | Versions | Why it matters |
|---|---|---|
| `windows-sys` | 5 | Windows-only — not built on Linux. Ignore. |
| `windows-targets`, `windows_*` | 3–4 | Same. |
| `itertools` | 4 | Pure-data; benign. |
| `getrandom` | 3 | Uses native syscalls; no in-process state — benign. |
| `hashbrown` | 3 | Both major versions present (0.14, 0.15); benign. |
| `rand` | 2 (0.8.5 + 0.9.3) | One is unsound ([RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097)) — see §1. |
| `rustls` | 1 (0.23.37) — single version | OK. |
| `linux-raw-sys`, `redox_syscall`, `nom`, `roxmltree`, `darling*`, `crossterm`, `bitflags`, `core-foundation`, `openssl-probe`, `png`, `security-framework`, `syn`, `thiserror`, `unicode-*`, `winnow`, `toml_*`, `wit-bindgen`, `zune-*`, `bit-set`, `bit-vec`, `base64`, `rustix`, `heck` | 2 each | Different transitive callers locked to slightly different version ranges; cosmetic. |

Bottom line: no duplicate-version raises a security concern. Build-time bloat only.

---

## 3. `1jehuang/*` git deps smell test

Both `1jehuang/*` deps are pinned to `tag=vX.Y.Z` AND a commit SHA in `Cargo.lock` — so a tag-rewrite by the maintainer cannot silently change what we build.

### 3.1 `agentgrep` v0.1.2 (commit `63e420bb`)

- **Source URL**: `git+https://github.com/1jehuang/agentgrep.git?tag=v0.1.2`
- **Commit**: `63e420bb4e035490d28cbca3f58e26baf297048e`
- **Cargo.toml description**: "CLI-first code search and retrieval for agents"
- **License**: MIT
- **Direct deps**: `clap`, `globset`, `ignore`, `regex`, `serde`, `serde_json` (all standard, mainstream).
- **What it does**: Grouped/structured wrapper around `rg` (ripgrep) with four modes — `grep`, `find`, `outline`, `trace` — designed to give an agent one search call instead of many.
- **How jcode pulls it**: `Cargo.toml:163`, **unconditional** (no feature gate). Used as a Rust library at `src/tool/agentgrep.rs`, registered as a tool at `src/tool/mod.rs:266`.
- **Network**: None. No `reqwest`/`hyper`/`ureq`/`TcpStream` in the source.
- **Subprocess**: **Yes** — `src/search.rs:418` does `Command::new("rg")` (single call). agentgrep requires `ripgrep` to be installed in `$PATH` at runtime. This is the same shell-out behaviour you'd get if jcode invoked `rg` itself — agentgrep is a structured front-end. Low risk: fixed binary name, no shell interpolation, args built from `clap`-validated structs.
- **Filesystem**: Read-only (uses `globset`/`ignore` to walk a workspace dir).
- **README skim**: Looks like a real engineering project. Demos, docs, four search modes documented, no red flags. Repo at `https://github.com/1jehuang/agentgrep`.

**Verdict: ACCEPT.** Behaves as advertised. The maintainer-blast-radius concern is real (same author as jcode), but the code itself is small, single-purpose, and does nothing surprising. If the maintainer's GitHub account were compromised tomorrow, the *next* agentgrep release we pulled could be malicious — but our `Cargo.lock` pins the commit SHA, so we'd have to actively `cargo update` to ingest a malicious version. Phase 8's monthly delta workflow needs to compare the agentgrep commit SHA across audits.

### 3.2 `mermaid-rs-renderer` v0.2.0 (Cargo.toml says v0.2.0, tag is v0.2.1) (commit `01e8304f`)

- **Source URL**: `git+https://github.com/1jehuang/mermaid-rs-renderer.git?tag=v0.2.1`
- **Commit**: `01e8304ffc670f04dd4a047595cfb8ea9c854ae7`
- **Cargo.toml description**: "Fast Mermaid diagram renderer in pure Rust - 23 diagram types, 100-1400x faster than mermaid-cli"
- **License**: MIT
- **Direct deps**: `anyhow`, `clap` (cli feature, optional), `regex`, `serde`, `serde_json`, `json5`, `thiserror`, `once_cell`, `fontdb`, `ttf-parser`, `resvg` (png feature, optional), `usvg` (png feature, optional). All mainstream Rust crates.
- **What it does**: Pure-Rust mermaid → SVG renderer. Replaces the `mermaid-cli` JS/Puppeteer toolchain.
- **How jcode pulls it**: `crates/jcode-tui-mermaid/Cargo.toml:14`, **unconditional**. Used as a library in `crates/jcode-tui-mermaid/src/lib.rs:25` to render mermaid blocks shown in the TUI.
- **Network**: None. No HTTP clients in the source tree.
- **Subprocess**: None (the entire point is to *not* shell out to a browser/Node).
- **Filesystem**: Reads font files via `fontdb`. No writes from the library path.
- **Source size**: Notable — `cli.rs` 60.9K, `config.rs` 101.7K, `parser.rs` 223.1K, `render.rs` 225.4K. Big crate, but consistent with what a from-scratch mermaid parser+renderer needs.
- **README skim**: Benchmark-focused (100–1400x speedup over mermaid-cli), 23 diagram types. Real engineering project.

**Verdict: ACCEPT.** Pure rendering library, no network, no exec. Same blast-radius caveat as agentgrep — pinned in `Cargo.lock`, monitor in Phase 8 deltas. The version-vs-tag mismatch (`Cargo.toml` says 0.2.0, git tag is `v0.2.1`) is a packaging quirk worth a single `<@U0AL7H3HQ56>` ping if it were our code; not a security concern given we pin the commit.

### 3.3 Combined risk note

The Phase 1 threat-model claim that the two `1jehuang/*` git deps "transitively extend the maintainer's blast radius" is technically true but practically minor at this snapshot:

- Both are pinned to commit SHAs in `Cargo.lock`.
- Neither does anything that the rest of jcode doesn't already do (jcode itself shells out to `rg` indirectly via these tools, opens TCP sockets via reqwest/tokio-tungstenite, etc.).
- The bigger maintainer-account risk is **the jcode auto-updater itself** (Phase 3 target) — it pulls *any* code the maintainer publishes to `1jehuang/jcode`. That's a strictly larger attack surface than these two crates.

If we ever wanted to fully de-risk the maintainer dependency: vendor both crates into our repo (or fork to `leighstillard/agentgrep` etc.), and replace with `[patch] crates = { path = "vendored/..." }`. Out of scope for Phase 6.

---

## 4. Unmaintained deps

Per `cargo audit` (filter: `informational == "unmaintained"`):

| Crate | Last published | Reason | Path | Action |
|---|---|---|---|---|
| `bincode 1.3.3` | 2021 (frozen by maintainer) | RUSTSEC-2025-0141 — team ceased development after harassment incident; v1.3.3 considered "complete". | `syntect 5.3.0 → jcode-tui-markdown → jcode` | Accept (transitively pulled, no upgrade path). |
| `paste 1.0.15` | 2024-09 (then archived) | RUSTSEC-2024-0436 — author archived repo. Recommended replacement: `pastey` (drop-in fork). | Multiple paths via `tract-*`, `tokenizers`, `tikv-jemalloc-ctl`, `metal`, `macro_rules_attribute` | Accept (proc-macro, no behavioural risk). |

**No unmaintained crates we pulled directly.** Both transitive.

Also worth flagging (not in the RustSec advisory DB but version-shaped):

- `serde_yaml 0.9.34+deprecated` — author (dtolnay) explicitly deprecated this crate in 2024-03 in favour of "use the YAML format only when interop with non-Rust requires it". jcode uses it at `src/skill.rs:314` to parse Markdown front-matter (a plausible use). Low risk: parse-only of trusted local files.
- `prost 0.11.9` — three majors behind current (`0.13.x`). Pulled by `tract-onnx` (ONNX model loader). Single transitive use; not exposed to network input. Low risk.
- `webpki-roots 1.0.6` — Mozilla-CA root bundle. Pulled by `lettre` (email/SMTP for ambient notifications). Always slightly stale — that's the nature of a CA bundle. Refresh periodically.

---

## 5. High-risk dep classes

### 5.1 TLS implementations

jcode pulls **both** TLS stacks because it has multiple HTTP/WebSocket clients with different feature defaults:

| Crate | Version | Posture | Notes |
|---|---|---|---|
| `rustls` | 0.23.37 | Current (latest 0.23.x line as of 2025-Q4); single version present | Pure-Rust TLS. Used by `tokio-tungstenite` (WebSocket gateway) explicitly via `rustls-tls-native-roots` feature. No advisories. |
| `rustls-webpki` | 0.103.13 | Current | OK |
| `rustls-pki-types` | 1.13.2 | Current | OK |
| `rustls-native-certs` | 0.8.3 | Current | OK |
| `tokio-rustls` | 0.26.4 | Current | OK |
| `hyper-rustls` | 0.27.7 | Current | OK |
| `webpki-roots` | 1.0.6 | Current Mozilla CA bundle | OK (license noted in §2.2) |
| `ring` | 0.17.14 | Current 0.17.x | Underlying crypto for rustls. Recent CVE-free. |
| `native-tls` | 0.2.14 | Current | Platform TLS (OpenSSL on Linux). |
| `openssl` | 0.10.75 | Current 0.10.x line; uses system libssl3 | Pulled because `reqwest` defaults to `native-tls` (no rustls feature flag set in jcode's `Cargo.toml`). |
| `openssl-sys` | 0.9.111 | Current; links system OpenSSL | Phase 0 already confirmed our binary links `libssl.so.3` (Ubuntu system OpenSSL). |
| `hyper-tls` | 0.6.0 | Current | OpenSSL bridge for hyper. |
| `tokio-native-tls` | 0.3.1 | Current | OK |
| `tokio-tungstenite` | 0.24.0 | One major behind (latest is 0.26) | Functional but slightly aged. |
| `tungstenite` | 0.24.0 | Same as above; unaffected by recent CVEs (RUSTSEC-2024-0065 was fixed in 0.21.0+) | OK |

**Coverage gap noted in capability map (Phase 1, §1.2):** the exact TLS backend at link time depends on feature resolution. A `cargo build --release && readelf -d target/release/jcode | grep ssl` will confirm — Phase 7 task. Practically: since reqwest's default features include `native-tls`, the binary will dynamically link `libssl3` (already confirmed in Phase 0).

### 5.2 Crypto libs

| Crate | Version | Posture |
|---|---|---|
| `ring` | 0.17.14 | Current. Used by rustls. |
| `sha2` | 0.10.9 | Current `RustCrypto` line. |
| `md-5` | 0.10.6 | Current. (MD5 is broken for crypto signing but `md-5` itself is fine; used somewhere transitive — fingerprinting/etag.) |
| `generic-array` | (current) | OK |

No `aes-gcm`, no `chacha20poly1305`, no `ed25519`/`ecdsa` libs — jcode delegates all crypto to `ring`/system TLS. Healthy posture.

### 5.3 Deserialization libs (network-input attack surface)

| Crate | Version | Posture |
|---|---|---|
| `serde_json` | 1.0.149 | Current. Used everywhere for API responses. |
| `serde_yaml` | 0.9.34+deprecated | Deprecated by author. Used in `src/skill.rs` for skill front-matter — local files only. |
| `toml` | 0.8.2 | Current. Config parsing. |
| `bincode` | 1.3.3 | Unmaintained (see §4). Used by `syntect` to load syntax assets — bundled in the binary, not network-driven. |
| `prost` | 0.11.9 | Old (current is 0.13). Transitive via `tract-onnx`. Loads ONNX model files (downloaded from HuggingFace per Phase 1 finding); content is binary buffers fed to a tensor parser. Risk: a malicious ONNX model could exploit a tract-onnx parser bug. Mitigation: model URL is hard-coded to `huggingface.co/sentence-transformers/all-MiniLM-L6-v2` (per Phase 1 capability map §1.1) — single trusted source. |

### 5.4 Native bindings (-sys crates)

23 `-sys` crates total (Linux-relevant subset):

| Crate | Risk | Note |
|---|---|---|
| `openssl-sys 0.9.111` | Standard | System libssl3 on Linux. |
| `tikv-jemalloc-sys` | Off by default | Behind `jemalloc` feature flag (off in default build). |
| `core-foundation-sys`, `security-framework-sys`, `system-configuration-sys` | macOS-only | Not built on Linux. |
| `windows-sys`, `objc-sys`, `block-sys`, `ndk-sys`, `jni-sys`, `js-sys`, `web-sys`, `renderdoc-sys`, `wayland-sys` | Per-platform | Not all hit on Linux/x86_64. |
| `linux-raw-sys` | Standard | Used by rustix (modern syscalls). |
| `dirs-sys` | Standard | Cross-platform user dir lookup. |

Nothing surprising. No `libloading`/`dlopen` *direct* use in jcode source (capability map §5 confirmed); `libloading 0.7.4` and `0.8.9` are present transitively via the optional `wgpu/metal` desktop stack and not loaded at runtime in the TUI binary we build.

### 5.5 Proc-macros — non-major-org sources

The proc-macro deps in the tree are nearly all from major-org maintainers (dtolnay, RustCrypto, tokio-rs, Amazon, Microsoft, Mozilla). The two exceptions worth noting are jcode's own git deps (§3) — but those don't ship proc-macros.

A spot scan of `paste`, `serde_derive`, `tokio-macros`, `prost-derive`, `darling*`, `thiserror-impl`, `windows-implement`/`windows-interface`, `tracing-attributes` — all from established maintainers. No unknown-author proc-macros surfaced.

---

## 6. Recommended `[patch.crates-io]` overrides for our fork

Apply via a small addition to `~/workspace/jcode/repo/Cargo.toml` in Phase 7. Only one is genuinely valuable; the rest are nice-to-have if/when we feel like running clean.

| Override | From | To | Why | Priority |
|---|---|---|---|---|
| `rand` | `0.8.5` | `0.8.6` (or `0.8` minor that satisfies caret requirements) | Drops the `rand::rng()` unsoundness ([RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097)). Patch release; should be transparent. The advisory's exploit conditions don't apply to jcode today, but we may add a structured logger later that does call `rand::rng()`. **Pin once and forget.** | **Recommended** |
| `lru` | `0.12.5` | `0.16.3+` | Drops Stacked Borrows unsoundness ([RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002)). Only matters if we build `jcode-desktop` (we don't, today). Skip unless we add the desktop crate to our build graph. | Skip for TUI-only build |
| `bincode` | `1.3.3` | (no upgrade) | No safe upgrade. Considered: vendor `wincode` or `pastey`-style fork; not worth it since the crate is feature-frozen and the use site (`syntect` loading bundled assets) is not a network attack surface. | Accept |
| `paste` | `1.0.15` | `pastey` (drop-in fork) | Drops the unmaintained warning. Proc-macro only — no runtime behavioural change. | Optional cosmetic |
| `serde_yaml` | `0.9.34+deprecated` | (no upgrade — author deprecated all versions) | Could swap to `serde_yml` (community fork) but it'd require checking that skill.rs front-matter still parses. Low priority — parse-only of local files. | Optional |

**Recommended Phase 7 patch** — minimal, only the one that demonstrably matters today:

```toml
# audit/patches/0005-pin-rand.patch  (proposed; not part of Phase 6 deliverable)
[patch.crates-io]
rand = { version = "=0.8.6" }
```

Validate post-patch with `cargo tree -p rand` and `cargo audit` (should drop the rand unsoundness warning).

---

## 7. Bottom-line verdict

- **No CVEs.** The 4 informational warnings are all low-impact in our configuration; one (`rand`) has a trivial patch we should apply.
- **License posture is clean.** No copyleft, no exotic licenses requiring attribution-page work.
- **The two `1jehuang/*` git deps are well-behaved**: pinned by SHA in `Cargo.lock`, MIT-licensed, no network/exec backdoors. Maintainer-blast-radius concern is dwarfed by the auto-updater itself (Phase 3 target).
- **TLS posture is reasonable** — both `rustls` and `native-tls` (system OpenSSL) are pulled and current. We use system libssl3 in the linked binary.
- **Top 3 deps to pin/replace in our fork**:
  1. **`rand 0.8.5 → 0.8.6`** (one-line `[patch]`, drops one unsoundness warning).
  2. **Monitor `1jehuang/agentgrep` and `1jehuang/mermaid-rs-renderer`** in every Phase 8 delta — diff the commit SHA of each git dep on every monthly review.
  3. **`bincode 1.3.3` (no replacement available)** — track whether `syntect` ever ships a bincode-2 line; until then accept the unmaintained warning.

---

## Appendix A — Reproducing this audit

```bash
# Tools (one-time):
cargo install cargo-audit cargo-deny

# Run cargo audit:
cd ~/workspace/jcode/repo
cargo audit                                    # human format, captured to /tmp/jcode-cargo-audit.txt
cargo audit --json | jq                        # machine-readable

# Run cargo deny (custom config required because jcode has no deny.toml):
cargo deny check --config /tmp/jcode-deny.toml advisories bans licenses
# config: see "/tmp/jcode-deny.toml" — allowlists standard permissive licenses

# Scan git deps:
grep -B 1 -A 5 'github.com/1jehuang' Cargo.lock

# High-risk dep version snapshot:
awk '/^name = / {n=$3; gsub(/[",]/,"",n)} /^version = / {v=$3; gsub(/[",]/,"",v); print n, v}' Cargo.lock | \
  grep -E '^(openssl|rustls|webpki-roots|ring|hyper|reqwest|tokio|serde|tungstenite|native-tls)' | sort -u
```

## Appendix B — Files this phase produced/touched

- `~/workspace/jcode/audit/findings/deps.md` (this file)
- `/tmp/jcode-cargo-audit.txt`, `/tmp/jcode-cargo-audit.json` (raw outputs, ephemeral)
- `/tmp/jcode-cargo-deny.txt`, `/tmp/jcode-deny.toml` (raw output + config, ephemeral)
- `~/.cargo/bin/cargo-audit` (installed during this phase)
- `~/.cargo/bin/cargo-deny` (installed during this phase)
- **No changes to `~/workspace/jcode/repo/`**.
