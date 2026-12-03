# E2E Testing Infrastructure — `stat_client_go` (Dual-Edition Multi-Arch Go Client for ServerStatus-Rust)

> **Suite Root**: `/home/antigravity/e2e_tests/`
> **Entrypoint**: `python3 /home/antigravity/e2e_tests/run_e2e.py --tier <1|2|3|4|all>`
> **Self-Test**: `python3 /home/antigravity/e2e_tests/test_harness_self.py -v`
> **Requirements Baseline**: `ORIGINAL_REQUEST.md`, `PROJECT.md`, `spec_miner_survey_1/handoff.md`, upstream `zdz/ServerStatus-Rust` (`255ff339d704b943fd109c9da5d7942cdbf9e908`)

---

## Test Philosophy

1. **Strict Opaque-Box, Requirement-Driven Verification**:
   - Every test case, wire check, and server assertion is derived exclusively from user requirements (`ORIGINAL_REQUEST.md`), public architecture/CLI contracts (`PROJECT.md`), and the authoritative upstream `zdz/ServerStatus-Rust` wire protocol (`spec_miner_survey_1/handoff.md`).
   - Zero internal Go packages (`stat_client_go/internal/*` or `stat_client_go/cmd/*`) are imported, inspected, or coupled to the suite. Both General Linux Edition (`!router`) and OpenWrt/Padavan Router Edition (`router`) are tested exclusively as compiled executables over CLI, environment variables, filesystem artifacts, and live network protocols.
2. **Zero Silent-200 Blindness**:
   - Upstream `stat_server` returns HTTP `200 OK` on `POST /report` even when `HostStat` JSON deserialization fails (for example, a `"cpu_vendor_id"` spelling typo or missing nested field) or when `name`/`gid` does not exist in `config.toml`.
   - Therefore, every test targeting real `stat_server` MUST verify live ingestion across server-side observability endpoints:
     - `GET /json/stats.json` (public dashboard metrics, `tcp_count`/`udp_count`/`process_count`/`thread_count`, formatted `uptime`, `online4`/`online6`, `weight`, `alias`, `labels`)
     - `POST /api/admin/authorize` (`{"username", "password"}` → `access_token`) → `GET /api/admin/stats.json` (`Authorization: Bearer <access_token>` for strict 11-field `sys_info` & 13-field `ip_info`)
     - `GET /detail` (HTTP Basic Auth for per-mount `disks` table ingestion, since upstream `HostStat.disks` is `skip_serializing` on JSON endpoints)
   - Wire-level `disks[]`, Proto3 tag integrity (tags `1..46`, strictly forbidding tag `5`), uncompressed bodies, and exact HTTP/2 gRPC metadata (`authorization: <u|gid>@_@<pass>`) are validated directly on pure-stdlib mock HTTP and HTTP/2 gRPC receivers.
3. **Zero Silent Skips on Missing Binaries or Tools**:
   - During Tier 1–4 execution, every required deliverable binary (`GENERAL_BIN`, `ROUTER_BIN`, `*_MIPSLE_*`, `STAT_SERVER_BIN`, `DIST_DIR`, `SCRIPTS_DIR`) and verification tool (`QEMU_BIN`, `OBJDUMP_BIN`, `openssl`, `sh`) is validated via `cfg.require_binary()` / `cfg.require_tool()`.
   - If any required artifact or tool is absent or non-executable, the test **FAILS explicitly** (`MissingBinaryError` / `MissingToolError`), records `failed >= 1, skipped = 0`, and causes `run_e2e.py` to exit non-zero. Tests never silently skip or vacuously pass.
4. **Dynamic Ephemeral Ports, Isolated State & Unconditional Teardown**:
   - Every mock server, reverse/forward/SOCKS5 proxy, TCPing listener, and real `stat_server` binds dynamically to OS-assigned ephemeral ports (`:0`) or race-free `PortReservation` sockets.
   - Real `stat_server` instances ALWAYS execute inside a per-test ephemeral `cwd=tmpdir` so its automatic `./stats.json` persistence never pollutes `/home/antigravity` or leaks state across tests.
   - All subprocesses launch with `start_new_session=True` and non-blocking stdout/stderr drain threads and are torn down unconditionally in `finally:` / context managers (`SIGTERM` → `SIGKILL` process-group escalation; `chmod 0o755` before `shutil.rmtree` for `ReadOnlyDir`).
5. **100% Offline Determinism & Pure Python 3 Stdlib**:
   - Zero third-party Python dependencies (`pip` not required) — runs on stock Python 3.12 stdlib plus pre-installed Linux utilities (`/usr/bin/openssl`, `sh`, plus `qemu-mipsel` and `mipsel-linux-gnu-objdump` for MIPS tests).
   - Zero external internet dependencies: local ephemeral listeners, closed-port `ECONNREFUSED` sockets, RFC 6761 `.invalid` domains, and RFC 5737 `192.0.2.1` blackholes replace external endpoints; proxy tests dynamically bind to a locally discovered non-loopback IPv4 address (with matching SAN in ephemeral certs) so Go's loopback proxy-bypass rules never mask proxy behavior.

---

## Feature Inventory

All 9 user-facing Feature Areas (`FA1`–`FA9`) map 100% of `PROJECT.md` Features `F1`–`F23`, all 33 upstream CLI flags + 7 router/meta flags, and all 20 upstream Edge Cases (`spec_miner_survey_1/handoff.md` #1–#20) with exact 1-to-1 runnable test counts matching `run_e2e.py --tier all --list`:

| FA ID | Feature Area | Scope & User-Facing Requirements | `PROJECT.md` Mapping | Upstream Edge Cases | Tier 1 Tests | Tier 2 Tests | Tier 3 / 4 Coverage |
|---|---|---|---|---|---:|---:|---|
| **FA1** | Dual-Edition Identity & Defaults (`router` vs `general`) | `--version`/`-V`, `--help`/`-h`, `--sys-info` edition differentiation; Router defaults (`8MiB` `GOMEMLIMIT`, `GOGC=50`, flash FS `overlay`/`jffs2`/`ubifs`/`squashfs`, OpenWrt `/overlay`+`/` dedup, persistent `sys_id`, bare-CA resilience) vs General defaults | F1, F10, F14 | #2, #16 | 6 (`T1-FA1-01`..`06`) | 6 (`T2-FA1-01`..`06`) | T3-01..16, T4-01..05 |
| **FA2** | CLI Arguments & `SSR_*` Env Var Parsing / Precedence | All 33 upstream flags + 7 router/meta flags (`-k`/`--insecure`, `--ca-cert`, `--sys-id-file`, `--mem-limit`, `--include-fs`, `-V`/`--version`, `-h`/`--help`), `--k=v` & `-k v`, repeatable/comma `-i`/`-e`, `SSR_*` env vars (`SSR_MEM_LIMIT` incl.), CLI > env precedence, fast non-zero exit on invalid flags/ranges/schemes/missing TLS files | F2, F17 | — | 6 (`T1-FA2-01`..`06`) | 6 (`T2-FA2-01`..`06`) | T3-04, T3-09, T3-12, T3-15 |
| **FA3** | HTTP Protobuf (`application/octet-stream`) Wire Protocol | `POST /report`, uncompressed Proto3 wire encoding tags `1..46` strictly skipping forbidden tag `5`, Basic Auth, `ssr-auth: single\|group`, multi-report cadence, 401/415/400/500 resilience, UTF-8 CJK/emoji byte-length encoding, real `stat_server` ingestion | F3, F5 | #4, #7, #8 | 6 (`T1-FA3-01`..`06`) | 6 (`T2-FA3-01`..`06`) | T3-01..05, T4-01, T4-02, T4-04 |
| **FA4** | HTTP JSON (`application/json`) Strict Schema | `POST /report` (`--json`), all 26 mandatory `HostStat` fields + explicit optional fields (`si=false`, non-null `disks: []`, anti-`omitempty`), exact `"cpu_vender_id"` spelling, strict 11-field `SysInfo`, 13-field `IpInfo`, 6-field `DiskInfo`, escaping, 401/415/400/500 resilience, real `stat_server` ingestion | F4, F5 | #4, #5, #6, #7, #8, #18 | 6 (`T1-FA4-01`..`06`) | 6 (`T2-FA4-01`..`06`) | T3-06..10, T4-01, T4-04 |
| **FA5** | gRPC Unary Protocol (`grpc://`, `grpcs://`, `--mtls`) | `/server_status.ServerStatus/Report`, `grpc://` (h2c), `grpcs://` (`--ca-cert` & `-k`), `--mtls --tls-dir` (`ca.pem`/`client.pem`/`client.key`), metadata `authorization: <u\|gid>@_@<pass>` + `ssr-auth: single\|group`, 5-byte uncompressed LPM framing, `UNAUTHENTICATED` (code 16) resilience, delayed-server recovery, gRPC peer-IP `online4` fallback | F6, F15, F18 | #8, #10, #15 | 6 (`T1-FA5-01`..`06`) | 6 (`T2-FA5-01`..`06`) | T3-11..16, T4-03, T4-06 |
| **FA6** | Single-Host Auth, Dynamic Group Auth & Persistent `sys_id` | Single mode (`-u`/`-p`, server alias override), Group mode (`-g`/`-p`/`--alias`, auto 32-hex MD5 `sys_id` when `-u=="h1"`, custom `-u` preserved), `--sys-id-file` create/reuse/pre-seed/blank regeneration, read-only CWD (`0555`) resilience, whitespace `-g`, metadata (`-w`/`-t`/`--location`/`--disable-notify`) | F7 | #16, #17 | 6 (`T1-FA6-01`..`06`) | 6 (`T2-FA6-01`..`06`) | T3-01..16, T4-02, T4-04, T4-05 |
| **FA7** | System Metrics Accuracy & Disable Flags | `cpu` (0..100), `memory_*` & `swap_*` KiB (`si=false`), `hdd_*` MiB, `disks[]` raw bytes, `network_*`, `uptime`, `load_*`, pure `/proc` T/U/P/D (`tcp`/`udp`/`process`/`thread`), `--disable-tupd`/`--disable-ping`/`--disable-extra`, BusyBox PATH attack (Issue `#361`), `--vnstat` missing/broken fallback, `--include-fs` replace vs `+` additive, auto `os=` label | F8, F9, F10, F11, F12, F13, F14, F17 | #1, #3, #18, #19, #20 | 7 (`T1-FA7-01`..`07`) | 6 (`T2-FA7-01`..`06`) | T3-03, T3-08, T3-11, T3-14, T3-15, T4-05 |
| **FA8** | Networking, Probing & Router Enhancements | `-i` allowlist (trims `/proc/net/dev`, overrides `-e`), `-e` substring exclusion, `-o 0..3` & live IPv4/IPv6 probes, HTTP peer-IP `online4`/`online6` fallback, 3-carrier TCPing (open + `ECONNREFUSED` reachable + 30-sample window suppression + unresolvable `.invalid` resilience), HTTP & SOCKS5 `--proxy` / `--no-proxy`, HTTPS `--ca-cert`/`-k`/rejection, IPv6 `[::1]` URLs, boot-before-WAN backoff | F5, F11, F15, F16, F18 | #9, #10, #11, #12, #13, #14, #15 | 7 (`T1-FA8-01`..`07`) | 6 (`T2-FA8-01`..`06`) | T3-01, T3-02, T3-05..07, T3-10, T3-13, T3-16, T4-06, T4-07 |
| **FA9** | Multi-Arch Static ELF Deliverables & Router Scripts | 20-binary matrix (`{router,general}` × 10 arches), zero `PT_INTERP` / raw zero `PT_DYNAMIC`, ELF `(class, endian, e_machine, MIPS32 soft-float e_flags)`, MT7620 Raw zero-COP1 `objdump` disassembly audit, UPX size budget & QEMU no-FPU execution, `SHA256SUMS.txt` & distinct dual-edition digests, OpenWrt `procd` & Padavan POSIX `sh -n` / zero-CRLF scripts | F20, F21 | — | 6 (`T1-FA9-01`..`06`) | 6 (`T2-FA9-01`..`06`) | T4-01..05, T4-08 |
| **Total** | **All 9 Feature Areas** | **100% of `PROJECT.md` F1–F23** *(F19 `stat_server` exercised live; F22 parity verified across FA1–FA9 & Tier 4; F23 delivered by this suite)* | **F1–F23 (100%)** | **#1–#20 (100%)** | **56** | **54** | **16 Tier 3 + 8 Tier 4** |

---

## Test Architecture

### 1. CLI Entrypoint & Execution Flags

```bash
python3 /home/antigravity/e2e_tests/run_e2e.py \
  --tier {1,2,3,4,all} \
  [--filter <regex_or_substring>] \
  [--list] \
  [--json-report <output.json>] \
  [-v | --verbose] \
  [--fail-fast] \
  [--general-bin <path>] [--router-bin <path>] ...
```

- `--list`: Prints all matching test IDs, tiers, features, names, and exact summary breakdown without touching target binaries (exit `0`).
- Execution mode returns exit code `0` iff `failed == 0 and total > 0`, and exit code `1` on any test failure (including missing binaries/tools).

### 2. Environment Variable & CLI Parameterization

Precedence: **CLI override flag > Environment variable > `PROJECT.md` default**.

| Env Var | CLI Override Flag | Default Path / Command |
|---|---|---|
| `GENERAL_BIN` | `--general-bin` | `/home/antigravity/stat_client_go/dist/stat_client-general-linux-amd64` |
| `ROUTER_BIN` | `--router-bin` | `/home/antigravity/stat_client_go/dist/stat_client-router-linux-amd64` |
| `ROUTER_MIPSLE_BIN` | `--router-mipsle-bin` | `/home/antigravity/stat_client_go/dist/stat_client-router-linux-mipsle-softfloat` |
| `ROUTER_MIPSLE_UPX_BIN` | `--router-mipsle-upx-bin` | `/home/antigravity/stat_client_go/dist/stat_client-router-linux-mipsle-softfloat-upx` |
| `GENERAL_MIPSLE_BIN` | `--general-mipsle-bin` | `/home/antigravity/stat_client_go/dist/stat_client-general-linux-mipsle-softfloat` |
| `GENERAL_MIPSLE_UPX_BIN` | `--general-mipsle-upx-bin` | `/home/antigravity/stat_client_go/dist/stat_client-general-linux-mipsle-softfloat-upx` |
| `DIST_DIR` | `--dist-dir` | `/home/antigravity/stat_client_go/dist` |
| `SCRIPTS_DIR` | `--scripts-dir` | `/home/antigravity/stat_client_go/scripts` |
| `STAT_SERVER_BIN` | `--stat-server-bin` | `/home/antigravity/upstream_ref/bin/stat_server` |
| `QEMU_BIN` | `--qemu-bin` | `qemu-mipsel` (falls back to `qemu-mipsel-static` when default) |
| `OBJDUMP_BIN` | `--objdump-bin` | `mipsel-linux-gnu-objdump` |

### 3. Module Layout (`/home/antigravity/e2e_tests/`)

```text
/home/antigravity/e2e_tests/
├── __init__.py
├── run_e2e.py                 # Executable CLI runner, tier/filter dispatch, summary & JSON reporter
├── test_harness_self.py       # 11-class (34 tests) zero-external-binary self-test suite (unittest)
├── lib/
│   ├── __init__.py
│   ├── config.py              # Path/tool config, MissingBinaryError/MissingToolError, host /proc & IP discovery
│   ├── registry.py            # TestCase, @register_test, execution engine, JSON report writer
│   ├── proto_wire.py          # Zero-dep Proto3 wire codec, gRPC 5-byte LPM codec, strict tag 1..46 (skip 5) validator
│   ├── json_schema.py         # Strict HostStat/SysInfo(11)/IpInfo(13)/DiskInfo(6) & stat_server API validators
│   ├── tls_certs.py           # Ephemeral OpenSSL RSA-2048 PKCS#8 X.509 v3 CA/server/client/untrusted generator
│   ├── mock_servers.py        # MockHTTPReportServer (v4/v6/TLS) + require_valid_json/proto, MockHTTPSReverseProxy, MockHTTPForwardProxy, MockSOCKS5Proxy, MockTCPTarget, PortReservation
│   ├── mock_h2_grpc.py        # Pure-stdlib HTTP/2 (h2c + TLS ALPN h2 + mTLS) gRPC server w/ complete RFC 7541 HPACK decoder
│   ├── stat_server.py         # Real stat_server fixture (ephemeral ports, isolated temp CWD, JWT /api/admin & Basic /detail)
│   ├── process.py             # ManagedProcess (killpg + pipe drains), run_cli, wait_until, QEMU no-FPU (-cpu 24KEc) probe
│   ├── busybox_shim.py        # Hostile BusyBox PATH (no ss, failing ps/df logging calls.log, broken vnstat), ReadOnlyDir & TemporarySysIdGuard
│   └── elf_audit.py           # Pure-Python ELF32/64 static/arch/MIPS32 parser, OBJDUMP zero-COP1 scanner, strict POSIX sh -n & SHA256SUMS verifier
└── tiers/
    ├── __init__.py
    ├── tier1_edition_cli.py   # T1-FA1-01..06 (6) + T1-FA2-01..06 (6) = 12 tests
    ├── tier1_protocols.py     # T1-FA3-01..06 (6) + T1-FA4-01..06 (6) + T1-FA5-01..06 (6) + T1-FA6-01..06 (6) = 24 tests
    ├── tier1_metrics_net.py   # T1-FA7-01..07 (7) + T1-FA8-01..07 (7) = 14 tests
    ├── tier1_artifacts.py     # T1-FA9-01..06 (6) = 6 tests   [Tier 1 = 56 tests]
    ├── tier2_boundaries.py    # T2-FA1..T2-FA9 (6 each) = 54 tests
    ├── tier3_pairwise.py      # T3-01..T3-16 = 16 tests (100% of 57 valid 2-way pairs vs real stat_server)
    └── tier4_scenarios.py     # T4-01..T4-08 = 8 realistic multi-component workloads
```

### 4. Key Fixtures & Verification Primitives

- **Wire Validators (`proto_wire.py`, `json_schema.py`)**: Independently decode raw Proto3 wire bytes (rejecting forbidden tag `5`, unknown tags, wire-type mismatches, truncated/overlong varints, invalid UTF-8, NaN/Inf, gzip compression, and BusyBox uint32 underflow `4294967294`/`4294967295`) and strict JSON (explicit `bool != int` guard, mandatory `"cpu_vender_id"` rejecting `"cpu_vendor_id"`, all 11 `sys_info` / 13 `ip_info` / 6 `disks[i]` fields, non-null `disks: []`, `si === False`).
- **Real `stat_server` Fixture (`stat_server.py`)**: Generates isolated TOML configs (`tomllib`-verified), binds distinct ephemeral HTTP & gRPC ports, runs inside an isolated temp CWD, authenticates via `POST /api/admin/authorize` (`access_token`) for `GET /api/admin/stats.json`, and fetches HTTP Basic Auth `GET /detail` for per-mount `disks` table verification.
- **Pure-Stdlib HTTP/2 gRPC Server (`mock_h2_grpc.py`)**: Implements RFC 7540 framing (`SETTINGS`, `PING`, `WINDOW_UPDATE`, `HEADERS`/`CONTINUATION`, `DATA`, `GOAWAY`), complete RFC 7541 HPACK (61-entry static table, dynamic FIFO table, 257-symbol Appendix B Huffman binary trie), h2c & TLS ALPN `"h2"` + mTLS, and `grpc-status` injection (`0` OK vs `16` UNAUTHENTICATED).
- **BusyBox Attack, Read-Only CWD & Host State Guard (`busybox_shim.py`)**: Strips `PATH` to a temp dir containing failing `ps` & `df` stubs logging to `calls.log` and omitting `ss` (and optionally injecting malformed/failing `vnstat`), proving pure `/proc` + `statfs` collection; `ReadOnlyDir` enforces `0o555` CWD with guaranteed `0o755` teardown; `TemporarySysIdGuard` snapshots and cleans any newly created `/tmp/.server_status_sys_id` or `/etc/stat_client_sys_id` fallback files.
- **ELF32/ELF64, Zero-COP1 & QEMU Auditors (`elf_audit.py`, `process.py`)**: Pure-Python ELF parser validates static linking (`PT_LOAD`, zero `PT_INTERP`, zero `PT_DYNAMIC` on raw) and MIPS32r2 soft-float `e_flags`; line-anchored `objdump` scanner rejects vacuous `< 1000` instruction output and flags every COP1 FPU mnemonic; `audit_shell_script` rejects empty/whitespace files, NUL bytes, CR/CRLF bytes, and missing POSIX LF-delimited `#!/bin/sh` shebangs; QEMU probe parses `-cpu help` by exact token (`24KEc` → `24Kc` → `M14Kc` → `4KEc`, never matching FPU `24Kf`).
- **Harness Self-Test Suite (`test_harness_self.py`)**: 11 `unittest` classes (34 test methods) verifying read-only-friendly `py_compile`, pure-stdlib AST import audit, opaque-box boundary audit, CLI discovery, fail-on-missing-binary guarantee, Protobuf/gRPC/JSON validators, empty-body & unsupported-Content-Type rejection, 25-iteration proxy counter race-freedom, upstream-down / connection-drop `502 Bad Gateway` proxy recovery (including RFC 9110 `HEAD` & `CONNECT` `400`/`502`), 20-thread simultaneous barrier mixed `200`+`502` concurrency (`request_queue_size=128`), `PortReservation` `SO_REUSEADDR` steal protection, OpenSSL mTLS handshakes, HTTP/HTTPS/Proxy/SOCKS5/HTTP2-gRPC fixtures (including `HEADERS(END_STREAM)` + `CONTINUATION(END_HEADERS)`, malformed `FLAG_PADDED` bounds, and RFC 7540 §6.9 `WINDOW_UPDATE`), RFC 7541 Appendix C HPACK vectors, BusyBox shim & `TemporarySysIdGuard`, synthetic ELF/COP1/shell/checksum audits, `stat_server` TOML generation, and QEMU CPU probe logic — runnable with **zero** Go/Rust/QEMU/objdump binaries installed.

---

## Real-World Application Scenarios (Tier 4)

All 8 end-to-end workloads in `/home/antigravity/e2e_tests/tiers/tier4_scenarios.py` combine multiple live processes (Go clients, `qemu-mipsel`, real `stat_server`, OpenSSL PKI, reverse/forward proxies, BusyBox attack environments, and multi-arch binary audits):

| Scenario ID | Title | Components Exercised | Key End-to-End Assertions |
|---|---|---|---|
| **T4-01** | MT7620 Router Edition Raw Binary under `qemu-mipsel` (HTTP Protobuf & HTTP JSON) | `ROUTER_MIPSLE_BIN` + `qemu-mipsel` (no-FPU `-cpu 24KEc`) + real `stat_server` | Phase A (Protobuf, `weight=10017`) & Phase B (JSON, `weight=10022`): live `/json/stats.json` metrics (`online4`, `si=False`, `memory_total>0`, `hdd_total>0`, non-underflow T/U/P/D), JWT `/api/admin/stats.json` 11-field `sys_info` with `"mips"` in `os_arch`, Basic Auth `/detail` disks table (`overlay`/`ext4`). |
| **T4-02** | MT7620 Router Edition UPX Binary under `qemu-mipsel` | `ROUTER_MIPSLE_UPX_BIN` + `qemu-mipsel` + real `stat_server` | UPX size `< Raw`, static ELF with `UPX!` marker, `--version` decompression smoke check on no-FPU MIPS32r2, live dynamic group registration (`--sys-id-file` written & matched), `/json/stats.json` + JWT `/api/admin/stats.json` (`"mips"` arch). |
| **T4-03** | MT7620 Router Edition under `qemu-mipsel`: `grpc://` (h2c) & `grpcs:// --mtls` | `ROUTER_MIPSLE_BIN` + `qemu-mipsel` + OpenSSL RSA-2048 PKI + real `stat_server` (`grpc_tls=0` & `grpc_tls=2`) | Phase A (`grpc://` plaintext h2c with closed-port probes proving gRPC peer-IP `online4` fallback under QEMU); Phase B (`grpcs:// --mtls --tls-dir` dynamic group registration); both verified on `/json/stats.json` + JWT `/api/admin/stats.json`. |
| **T4-04** | General Linux Edition Multi-Node VPS Fleet (`amd64` + QEMU `mipsle`, Single & Group) | `GENERAL_BIN` + `GENERAL_MIPSLE_BIN` + `qemu-mipsel` + real `stat_server` | 4 concurrent nodes reporting to one `stat_server` (amd64 Single Proto, mipsle Single Proto, amd64 Group JSON, mipsle Group Proto): verifies single-mode server alias override, group-mode client alias, `x86_64/amd64` vs `mips` in admin `sys_info`, and descending weight sort order (`10042 > 10010 > 9930 > 9915`). |
| **T4-05** | BusyBox / OpenWrt Constrained Router Simulation | `ROUTER_BIN` + `ROUTER_MIPSLE_BIN` + `qemu-mipsel` + `BusyBoxShim` + `ReadOnlyDir` (`0555`) + real `stat_server` | Stripped `PATH` (no `ss`, failing `ps`/`df`), read-only CWD, `--mem-limit 8MiB`, `--sys-id-file`: Phase 1 restarts `ROUTER_BIN` proving identical `sys_id` and single group node (zero duplicates) + zero underflow + `GET /detail` disks; Phase 2 runs `ROUTER_MIPSLE_BIN` under QEMU in same hostile env; `calls.log` strictly empty. |
| **T4-06** | Boot-Before-WAN Delayed Server Startup & Unresolvable Ping DNS Recovery (HTTP & gRPC) | `ROUTER_BIN` + `PortReservation` + real `stat_server` | Phase A (HTTP) & Phase B (gRPC): launches client against closed reserved ports & `.invalid` `--cu`/`--ct`/`--cm` targets for `3.5s` (proving zero startup crash), releases ports & launches `stat_server`, verifies automatic backoff recovery into live `/json/stats.json` & `/api/admin/stats.json`. |
| **T4-07** | HTTPS TLS Reverse Proxy + HTTP Forward/CONNECT Proxy in Front of Real `stat_server` | `ROUTER_BIN` + OpenSSL PKI + `MockHTTPSReverseProxy` + `MockHTTPForwardProxy` + real `stat_server` (bound on non-loopback IP) | All 6 sub-checks: (a) untrusted HTTPS rejected (`forwarded_count==0`), (b) `--ca-cert` accepted, (c) `-k` accepted, (d1) `--proxy` carries plain HTTP (`total_requests` rises), (d2) `--proxy` carries HTTPS `CONNECT` tunnel (`connect_count` rises), (e) `--no-proxy <ip>` bypasses proxy (`delta==0`). |
| **T4-08** | Full 20-Binary Multi-Arch Static ELF Matrix + Zero-COP1 Audit + Router Scripts & Checksums | `DIST_DIR` (20 binaries) + `SCRIPTS_DIR` + `OBJDUMP_BIN` + `sh` | Audits all 10 architectures × both editions for exact ELF headers & static linking, UPX shrinkage, zero COP1 hard-float instructions on both Raw MT7620 binaries, `SHA256SUMS.txt` integrity covering all 20 audited binaries, and OpenWrt `procd` + Padavan POSIX `sh -n` scripts. |

---

## Coverage Thresholds

| Tier | Objective | Required Minimum | Implemented Count | Alignment Proof |
|---|---|---|---:|---|
| **Tier 1** | Core Feature Coverage (`FA1`–`FA9`) | `>= 5` tests per feature area (9 areas → `>= 45`) | **56** | `FA1`=6, `FA2`=6, `FA3`=6, `FA4`=6, `FA5`=6, `FA6`=6, `FA7`=7, `FA8`=7, `FA9`=6 (every area `>= 6`) |
| **Tier 2** | Boundary & Corner Cases (`FA1`–`FA9`) | `>= 5` tests per feature area (9 areas → `>= 45`) | **54** | Exactly `6` tests in every single area `FA1`–`FA9`, covering 100% of upstream Edge Cases #1–#20 |
| **Tier 3** | Cross-Feature Pairwise Combinations | Full 2-way covering array across Transport × Auth × Edition × Modifiers | **16** | `T3-01`..`T3-16` achieve **57 / 57 (100%)** of all spec-valid 2-way pairs against real `stat_server` |
| **Tier 4** | Real-World Application Scenarios | `>= 8` realistic multi-component workloads | **8** | `T4-01`..`T4-08` covering QEMU mipsel Raw/UPX/gRPC/mTLS, multi-node VPS fleet, BusyBox router, boot-before-WAN, proxy/TLS chain, 20-binary matrix |
| **Total E2E** | Complete Opaque-Box Suite (`run_e2e.py --tier all`) | `>= 98` + pairwise | **134** | Verified 1-to-1 by `python3 /home/antigravity/e2e_tests/run_e2e.py --tier all --list` |
| **Self-Test** | Zero-Dependency Harness Verification (`test_harness_self.py`) | 100% pass with 0 external binaries | **11 classes (34 tests)** | Verifies read-only-friendly compilation, pure-stdlib AST, opaque-box boundary, fail-on-missing-binary, codecs, empty/unsupported-CT rejection, proxy counter race-freedom, upstream-down `502` / RFC 9110 `HEAD` / `CONNECT` `400`/`502` recovery, 20-thread barrier `200`+`502` concurrency (`request_queue_size=128`), `PortReservation` steal protection, TLS/mTLS, mocks, HTTP/2 `CONTINUATION` & HPACK, BusyBox & `TemporarySysIdGuard`, ELF/COP1/shell/checksums, TOML, QEMU probe |
