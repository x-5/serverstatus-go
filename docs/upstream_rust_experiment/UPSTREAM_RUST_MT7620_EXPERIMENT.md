# 上游 `zdz/ServerStatus-Rust` 基准构建、`stat_server` 核验与 MT7620 Rust 交叉编译实证报告

> **里程碑**：Milestone M4（Verification Tooling Setup, Upstream Rust Reference Build & MT7620 Rust Cross-Compile Empirical Experiment）  
> **实验日期（UTC）**：`2026-12-02`  
> **上游仓库**：`https://github.com/zdz/ServerStatus-Rust`（`master` commit `255ff339d704b943fd109c9da5d7942cdbf9e908`，`common/proto/server_status.proto` 与 `v1.8.1` 逐字节一致）  
> **源码修改声明**：`/home/antigravity/upstream_ref/ServerStatus-Rust/` 全程 **100% 未修改**（`git status --porcelain` 与 `git status --porcelain --ignored` 均为空）；所有日志均以原始未删改形式归档于 `/home/antigravity/upstream_ref/logs/`。

---

## 1. 执行摘要（Executive Summary）

本报告记录针对用户原始需求中关于 **MediaTek MT7620（MIPS 24KEc，MIPS32r2 小端，无硬件 FPU）** 的核心验证工作：一方面安装 VM 验证工具链并构建/核验真实未修改的上游 `zdz/ServerStatus-Rust` 服务端与 x86_64 客户端基准产物，为 M5 同服对比与 M6 端到端测试奠定真实底座；另一方面严格在不修改上游源码、不伪造任何库/产物的前提下，完整实测上游 Rust `stat_client` 交叉编译到 `mipsel-unknown-linux-musl` 的可行性、耗时与技术阻塞。

| 实验/交付项 | 关键命令 / 来源 | 实测结果 | 关键数据 / 证据日志 |
|---|---|---|---|
| **VM 验证工具链** | `apt-get install --no-install-recommends qemu-user upx-ucl binutils-mipsel-linux-gnu` | **通过（exit 0）** | `qemu-mipsel 8.2.2`（确认含无 FPU `MIPS '24KEc'`）、`upx 4.2.2`、`mipsel-linux-gnu-objdump 2.42`；见 `logs/00_env_and_tools.log` |
| **上游源码克隆与 Proto 核验** | `git clone https://github.com/zdz/ServerStatus-Rust.git` | **通过（100% 匹配）** | `HEAD=255ff339d704b943fd109c9da5d7942cdbf9e908`；`server_status.proto` `2,141` B，SHA-256 `58eb213e...8be630879`，与 `v1.8.1` diff 为空；见 `logs/01_clone_and_proto_verify.log` |
| **x86_64 上游 `stat_client` 编译与 UPX** | `cargo build --release --locked --bin stat_client` + `upx --best --lzma -o ...` | **通过（exit 0）** | 编译耗时 `14m 32s`（`873s`）；Raw `9,363,512` B（`8.93 MiB`）→ UPX `2,305,988` B（`2.20 MiB`，`24.63%`）；临时 strip 对照：`7,662,776` B → UPX `2,105,344` B；见 `logs/02_build_x86_64_client.log`, `logs/04_x86_64_client_upx_and_audit.log` |
| **自编译 `master` `stat_server` 与 Issue `#347` 实测** | `cargo build --release --locked --bin stat_server`（保存为 `bin/stat_server_master`） | **编译通过，但命中上游 Issue `#347` 崩溃** | 编译耗时 `2m 43s`（`164s`，复用 `protobuf-src`），`16,827,192` B；明文 `/json/stats.json` 正常（`HTTP 200`），但 `POST /api/admin/authorize` 与 `grpc_tls = 1/2` 均触发 `CryptoProvider` panic 导致 `SIGABRT`（exit `134`）；见 `logs/03_stat_server_smoke_test.log`, `logs/03b_stat_server_master_issue347.log` |
| **官方未修改 `v1.8.1` `stat_server` 全端点核验** | `gh release download v1.8.1 -R zdz/ServerStatus-Rust -p 'server-x86_64-unknown-linux-musl.zip'`（安装为 `bin/stat_server`） | **全部 7 项能力通过（exit 0）** | `3,431,992` B（静态 musl + UPX）；实测通过 `/json/stats.json`、JSON 与实机 Protobuf `/report`、`POST /api/admin/authorize` + `/api/admin/stats.json` JWT、`grpc_tls = 0` 实机上报、`grpc_tls = 1`（TLSv1.3 ALPN `h2`）与 `grpc_tls = 2`（mTLS）；见 `logs/03c_stat_server_v181_full_verify.log` |
| **Attempt 1：Stable Rust 交叉编译 MT7620** | `rustup target list \| grep -i mips`、`rustup target add`、`cargo build --target mipsel-unknown-linux-musl` | **直接阻塞（exit 1 / 101）** | `rustup` 不提供任何 MIPS 预编译 `rust-std`（Tier 3）；`cargo build` 1 秒内报 `error[E0463]: can't find crate for std/core`；见 `logs/05_attempt1_stable_mipsel.log` |
| **Attempt 2a：Nightly `-Z build-std`（无外部 MIPS C 编译器）** | `cargo +nightly build --release --locked --bin stat_client -Z build-std=core,alloc,std,panic_abort --target mipsel-unknown-linux-musl` | **阻塞（exit 101，67s）** | `core`/`alloc`/`std`/`panic_abort` 源码编译通过，但卡在 `aws-lc-sys v0.39.1` 的 `cc-rs` 阶段：`failed to find tool "mipsel-linux-musl-gcc"`；见 `logs/07_attempt2a_nightly_no_cc.log` |
| **Attempt 2b-1：Nightly `-Z build-std` + 软浮点 `mipsel-linux-muslsf-cross` + `+crt-static`** | 完整目标限定 C/C++/Linker 环境变量 + `RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no"`（三次有界增量运行 `480s + 300s + 420s = 1200s`） | **超时中止（exit 124，累计 20m；未产出 MIPS 二进制）** | 磁盘上已产出 `179` 个 MIPS 目标 crate 目录 / `242` 个 `.rlib`（含 `core`/`alloc`/`std`/`panic_abort`/`aws-lc-sys v0.39.1`/`ring v0.17.12`/`tokio`/`reqwest`/`tonic`/`sysinfo`/`clap`/`md5`；Attempt 2b-1 日志共 `208` 条 `Compiling` 记录，含 `178` 个独立 MIPS 目标 crate），但切换 nightly 导致宿主机 `protobuf-src v2.1.1+27.1` 缓存失效，被迫重编译全套 457 个 C++ 目标文件，累计 20 分钟仍仅完成 `432/457` 且未到达最终链接；此外本地核验 `musl.cc` sysroot 缺失静态 `libunwind.a`，而 nightly `library/unwind/src/lib.rs:85-95` 在 `musl + crt-static` 下强制静态链接 `-lunwind`。**严守诚实纪律，未生成任何占位 MIPS 二进制。** 见 `logs/08_*`, `logs/09_*` |

---

## 2. 实验目标与 MT7620 硬件/架构约束回顾

用户原始需求明确指向 **MT7620**（原文笔误 `mtk7260` 对应 MediaTek MT7620 系列路由器芯片）：
1. **CPU 核心与指令集**：MIPS 24KEc，MIPS32 Release 2（`mips32r2`），小端序（`mipsel` / `mipsle`），**无硬件浮点协处理器（No Hardware FPU / COP1）**。若二进制中包含任何 MIPS COP1 硬浮点指令（如 `lwc1`/`swc1`/`add.d`/`mul.s`），在未开启内核 FPU 模拟的 OpenWrt/Padavan 路由器上会触发 `SIGILL`（非法指令）崩溃，或因内核陷阱模拟造成严重性能开销。
2. **C 运行库碎片化**：老旧 MT7620 路由器固件既包含 OpenWrt（`musl`，动态链接器 `/lib/ld-musl-mipsel-sf.so.1`），也大量存在 Padavan（`uClibc`），且通常不带 `libgcc_s.so.1`。因此真正通用的路由器客户端必须是 **100% 静态链接（无 `PT_INTERP`）且纯软浮点（`Soft float`）** 的 ELF32 二进制。
3. **Rust 目标等级限制**：自 Rust 1.72 起，所有 32 位 MIPS Linux 目标（包括 `mipsel-unknown-linux-musl`）均降级为 **Tier 3**，`rustup` 不再分发官方预编译 `rust-std`，上游 `zdz/ServerStatus-Rust` 的 CI 发布矩阵也因此完全不包含 `mipsel` / MT7620 产物。
4. **M4 实验使命**：建立可直接用于 M5/M6 的真实上游参考环境，并用可复现的一手命令、原始日志与退出码验证：在完全不篡改上游代码的前提下，尝试用 Rust 官方工具链与 Nightly `-Z build-std` 交叉编译 MT7620 客户端的真实工程成本与阻塞点。

---

## 3. VM 实验环境与验证工具链配置（`logs/00_env_and_tools.log`）

### 3.1 宿主机基线
- **内核与发行版**：`Linux devbox 6.18.65 #1-NixOS SMP PREEMPT_DYNAMIC @1795419406 x86_64 x86_64 x86_64 GNU/Linux` / `Ubuntu 24.04.5 LTS`
- **计算与存储**：`2` vCPUs，`7.8Gi` RAM（`7.1Gi` 可用），`8.0Gi` Swap（`0B` 已用），`/` (`overlay`) `98G` 总量 / `85G` 可用（`9%` 使用率）
- **预装 Rust 稳定版基线**：
  - `rustup 1.29.3 (edbc831ce 2026-11-02)`（`/opt/cargo/bin/rustup`）
  - `rustc 1.100.0 (0ef1bc386 2026-11-09)`（`/opt/cargo/bin/rustc`）
  - `cargo 1.100.0 (3acc79c0c 2026-11-05)`（`/opt/cargo/bin/cargo`）
  - `RUSTUP_HOME=/opt/rustup`、`CARGO_HOME=/opt/cargo`（均归属 `antigravity:antigravity`，直接可写，无需 `sudo` 或更改默认路径）

### 3.2 APT 验证工具安装与核验
执行命令（刻意使用 `--no-install-recommends`，不安装 `qemu-user-binfmt`，避免隐式改写 `/proc/sys/fs/binfmt_misc` 导致后续仿真测试绕过显式 `qemu-mipsel -cpu 24KEc` 检查）：

```bash
sudo apt-get update && \
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  qemu-user upx-ucl binutils-mipsel-linux-gnu
```

安装结果（`0 upgraded, 3 newly installed`，耗时 `6s`，`EXIT_CODE: 0`）：

| 软件包 | 精确版本（`dpkg-query`） | 关键可执行文件与版本输出 |
|---|---|---|
| `qemu-user` | `1:8.2.2+ds-0ubuntu1.18` | `/usr/bin/qemu-mipsel` → `qemu-mipsel version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.18)` |
| `upx-ucl` | `4.2.2-3` | `/usr/bin/upx` → `/usr/bin/upx-ucl` → `upx 4.2.2`（UCL `1.03`, zlib `1.3.0.1-motley`, LZMA SDK `4.43`） |
| `binutils-mipsel-linux-gnu` | `2.42-2ubuntu1cross5` | `/usr/bin/mipsel-linux-gnu-objdump` & `mipsel-linux-gnu-readelf` → `GNU objdump (GNU Binutils for Ubuntu) 2.42` |

### 3.3 `qemu-mipsel -cpu help` 无 FPU 模型确认
原始输出摘录自 `/home/antigravity/upstream_ref/logs/00_env_and_tools.log`（第 144–161 行，`EXIT_CODE: 1` 见第 163 行；注：QEMU 8.2.2 用户态在未提供 ELF 路径时执行 `-cpu help` 会打印全部模型后以退出码 `1` 返回）：

```text
MIPS '4Kc'
MIPS '4Km'
MIPS '4KEcR1'
MIPS 'XBurstR1'
MIPS '4KEmR1'
MIPS '4KEc'
MIPS '4KEm'
MIPS '24Kc'
MIPS '24KEc'
MIPS '24Kf'
MIPS '34Kf'
MIPS '74Kf'
MIPS 'XBurstR2'
MIPS 'M14K'
MIPS 'M14Kc'
MIPS 'P5600'
MIPS 'mips32r6-generic'
MIPS 'I7200'
```

- **MT7620 目标验证模型**：明确存在 **`MIPS '24KEc'`**（与 MediaTek MT7620 芯片物理核心 100% 一致：MIPS32r2、小端、**无硬件 FPU**；另有无 FPU 备选 `24Kc` / `4Kc` / `4KEc`）。
- **下游警示**：严禁使用 `24Kf` / `34Kf` / `74Kf`（`f` 后缀代表内置硬件 FPU），否则无法在仿真阶段拦截硬浮点 COP1 指令。

---

## 4. 上游 `zdz/ServerStatus-Rust` 源码克隆与 Proto 契约核验（`logs/01_clone_and_proto_verify.log`）

执行命令：
```bash
git clone https://github.com/zdz/ServerStatus-Rust.git /home/antigravity/upstream_ref/ServerStatus-Rust
git -C /home/antigravity/upstream_ref/ServerStatus-Rust rev-parse HEAD
git -C /home/antigravity/upstream_ref/ServerStatus-Rust log -1 --oneline --decorate
stat -c '%s %n' /home/antigravity/upstream_ref/ServerStatus-Rust/common/proto/server_status.proto
sha256sum /home/antigravity/upstream_ref/ServerStatus-Rust/common/proto/server_status.proto
git -C /home/antigravity/upstream_ref/ServerStatus-Rust diff v1.8.1..HEAD -- common/proto/server_status.proto
git -C /home/antigravity/upstream_ref/ServerStatus-Rust status --porcelain --ignored
```

核验结果：
- **HEAD Commit SHA**：`255ff339d704b943fd109c9da5d7942cdbf9e908`（`255ff33 (HEAD -> master, origin/master, origin/HEAD) feat: add internetdata.io as an ip source`），与 Stage 1 协议基准完全一致。
- **`common/proto/server_status.proto`**：精确大小 **`2141`** 字节，SHA-256 **`58eb213e9763b2ec7ed6601fd059f18e8f271a353da1d41303859388be630879`**，`git diff v1.8.1..HEAD -- common/proto/server_status.proto` 输出为空（证实 `v1.8.1` 与 `master` 线协议契约完全一致）。
- **根目录 `Cargo.toml` `[profile.release]`**：
  ```toml
  [profile.release]
  codegen-units = 1
  lto = true
  opt-level = "z"
  panic = "abort"
  ```
  （注意：上游 `Cargo.toml` 未开启 `strip`，其 GitHub Release CI 是在 `cargo build --release --locked` 后由外部步骤执行 `strip` 与 `upx --best --lzma`。）
- **仓库零污染策略**：本里程碑全部 Cargo 编译均设置 `CARGO_TARGET_DIR=/home/antigravity/upstream_ref/build_target`，全部运行时测试均在 `mktemp -d /tmp/...` 隔离目录中启动，确保 `ServerStatus-Rust/` 内连 gitignored 产物（`target/`、`stats.json`）也完全为零。

---

## 5. x86_64 上游基准产物构建、Issue `#347` 审计与官方 `v1.8.1` `stat_server` 全量核验

### 5.1 顺序 `--release --locked` 编译（`logs/02_build_x86_64_client.log`, `logs/02_build_x86_64_server.log`）

工作目录 `/home/antigravity/upstream_ref/ServerStatus-Rust`，环境变量 `CARGO_TARGET_DIR=/home/antigravity/upstream_ref/build_target CARGO_TERM_COLOR=never`：

1. **先编译 `stat_client`**（严格遵循上游 `[profile.release]`，避免 workspace 特性合并将 `server` 专有特性混入 `stat_client`）：
   ```bash
   cargo build --release --locked --bin stat_client
   ```
   - 退出码：`0`；Cargo 报告耗时 **`14m 32s`**（实测 wall-clock `873s`，`19:23:22Z` → `19:37:55Z`）。主要耗时来自 `common/build.rs:25` 无条件调用 `protobuf-src v2.1.1+27.1` 通过 CMake + `g++` 编译全部 457 个 Protobuf v27.1 + Abseil C++ 源文件，外加 `aws-lc-sys` / `ring` 与全局 fat LTO。
   - 产出：`build_target/release/stat_client`（`9,363,512` 字节）。

2. **再编译 `stat_server`**（100% 复用 `build_target/release/build/protobuf-src/6848768bfbc2ba57/` 与 `stat_client` 阶段已编译的共享依赖 crate：`stat_client` 阶段共编译 `203` 个 crate 构建单元，`stat_server` 仅增量编译 `70` 个服务端专有/特性差异构建单元，零次重建 `protobuf-src`）：
   ```bash
   cargo build --release --locked --bin stat_server
   ```
   - 退出码：`0`；Cargo 报告耗时 **`2m 43s`**（wall-clock `164s`，`19:38:34Z` → `19:41:18Z`），日志中 `protobuf-src` 重建次数为 **`0`**。
   - 产出：`build_target/release/stat_server`（`16,827,192` 字节）。

### 5.2 自编译 `master` `stat_server` 基础冒烟与上游 Issue `#347` 崩溃实证（`logs/03_*`, `logs/03b_*`）

- **明文基础冒烟（`logs/03_stat_server_smoke_test.log`）**：在临时目录 `/tmp/stat_server_smoke.QTvpYi` 使用空闲回环端口（HTTP `38865` / gRPC `41739`、`grpc_tls = 0`）通过 `-t -c` 校验后启动，`GET /json/stats.json` 返回 `HTTP/1.1 200 OK` 与 `{"updated":1796240584,"servers":[]}`，gRPC TCP 端口可连，`SIGTERM` 优雅退出。
- **跨轨道关键发现 —— 自编译 `master` `stat_server` 命中上游 Issue `#347`（`logs/03b_stat_server_master_issue347.log`）**：  
  将自编译 `master` 服务端完整保留于 `/home/antigravity/upstream_ref/bin/stat_server_master`（`16,827,192` 字节，SHA-256 `e6f9d00e7fbda4e22ec2f43911e2e442ab130dbf88bc149cbfecea8dafa7bf91`），在隔离目录 `/tmp/m4_issue347_check.uG46hT` 对其执行 JWT 管理接口与 gRPC TLS/mTLS 实测，**全部立即触发进程级 `CryptoProvider` panic 并因 `panic = "abort"` 导致 `SIGABRT`（退出码 `134`）**：

  1. **Test A — `POST /api/admin/authorize`（`{"username":"admin","password":"adminpass"}`）**：`curl` 返回 `curl: (52) Empty reply from server`，服务端以 `SERVER_EXIT_CODE=134` 崩溃，原始 stderr 摘录（`logs/03b_stat_server_master_issue347.log:27-31`）：
     ```text
     thread 'tokio-runtime-worker' (152385) panicked at /opt/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/jsonwebtoken-10.3.0/src/crypto/mod.rs:124:40:

     Could not automatically determine the process-level CryptoProvider from jsonwebtoken crate features.
     Call CryptoProvider::install_default() before this point to select a provider manually, or make sure exactly one of the 'rust_crypto' and 'aws_lc_rs' features is enabled.
     See the documentation of the CryptoProvider type for more information.
     ```
  2. **Test B — `grpc_tls = 1` 与 Test C — `grpc_tls = 2`（mTLS）**：服务端均在启动监听 gRPC TLS 瞬间以 `EXIT_CODE=134`（`SIGABRT`）崩溃，原始 stderr 摘录（`logs/03b_stat_server_master_issue347.log:74-78`, `103-107`）：
     ```text
     thread 'tokio-runtime-worker' (152505) panicked at /opt/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/rustls-0.23.36/src/crypto/mod.rs:249:14:

     Could not automatically determine the process-level CryptoProvider from Rustls crate features.
     Call CryptoProvider::install_default() before this point to select a provider manually, or make sure exactly one of the 'aws-lc-rs' and 'ring' features is enabled.
     See the documentation of the CryptoProvider type for more information.
     ```
  - **根因**：上游 `master` 升级依赖后，workspace 内 `ring` 与 `aws-lc-rs` 同时被传递依赖激活，而 `server/src/main.rs` 未调用 `CryptoProvider::install_default()`。由于严禁修改 `ServerStatus-Rust/` 源码，此二进制无法支撑 M5/M6 必需的 `/api/admin/stats.json` JWT 与 `grpcs://` / `--mtls` 端到端测试。

### 5.3 官方未修改 `v1.8.1` `stat_server` 下载与全端点实证（`logs/03c_stat_server_v181_full_verify.log`）

由于已证实 `v1.8.1` 与 `master` 的 `common/proto/server_status.proto` 逐字节完全一致（`git diff` 为空），且 `v1.8.1` 发布于依赖冲突引入之前，从上游 GitHub Release 下载官方未修改 `v1.8.1` 服务端：

```bash
gh release download v1.8.1 -R zdz/ServerStatus-Rust -p 'server-x86_64-unknown-linux-musl.zip'
```

- 压缩包：`server-x86_64-unknown-linux-musl.zip`（`3,436,125` 字节，SHA-256 `2b86e8e889bacbb60a31a7e5cd989d1ccb1db8639c9f49345ab3f0d74bdcb925`）
- 解压二进制：`stat_server`（`3,431,992` 字节，SHA-256 `67561219323a414f2c3ba9117d1d2383be48a161d724d637ef7fc8309812f128`）
- 版本：`stat_server v1.8.1 (1dd5c41, 2024-03-18 14:18:45 UTC, rustc 1.76.0, x86_64-unknown-linux-musl)`
- 属性：静态链接 x86-64 musl ELF（上游 CI 已用 UPX 压缩，`upx -t` 返回 `[OK]`，`ldd` 返回 `not a dynamic executable`）

在隔离目录 `/tmp/m4_v181_verify.GS5ELA` 中完成 **全部 7 项全量端到端实测（均通过，`EXIT_CODE: 0`）**：

| 验证项 | 测试方式与实测响应 | 结果 |
|---|---|---|
| `GET /json/stats.json` | 轮询返回 `HTTP 200`：`{"updated":1796242339,"servers":[]}` | **PASS** |
| `POST /report`（JSON） | `Content-Type: application/json`，Single Basic Auth (`h_json:p1`) → `HTTP 200`，在 `/json/stats.json` 中查得 `h_json`（`cpu: 12.5`） | **PASS** |
| `POST /report`（Protobuf 实机互通） | 使用本里程碑自编译的 `master` (`v1.8.2`) `stat_client_rust_x86_64` 向 `v1.8.1` `stat_server` 实时上报 → `/json/stats.json` 查得 `names: ["h_json","h_pb"]`, `h_pb_online4: true` | **PASS** |
| JWT 管理接口 | `POST /api/admin/authorize` 返回 `HTTP 200` 及有效 `Bearer` JWT（零 panic）；携带该 JWT 请求 `GET /api/admin/stats.json` 返回 `HTTP 200` 及完整 `{"updated":1796242340,"count":2,"names":["h_json","h_pb"]}` | **PASS** |
| `grpc_tls = 0`（gRPC 明文） | TCP 端口开放 + `v1.8.2` `stat_client_rust_x86_64 -a grpc://127.0.0.1:34977` 实时上报成功 → `/json/stats.json` 查得 `names: ["h_json","h_pb","h_grpc"]` | **PASS** |
| `grpc_tls = 1`（gRPC + TLS） | 自签名 `server.pem`/`server.key` 稳定启动无崩溃；`openssl s_client -alpn h2` 握手成功：`New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384`、`ALPN protocol: h2`、`Verify return code: 0 (ok)` | **PASS** |
| `grpc_tls = 2`（gRPC + mTLS） | 自签名 `ca.pem`/`server.pem`/`server.key` 稳定启动无崩溃；携带 `client.pem`/`client.key` 握手成功（TLSv1.3 ALPN `h2`，`Verify return code: 0 (ok)`） | **PASS** |

经全量验证通过后，已将官方未修改 `v1.8.1` 服务端安装为 `/home/antigravity/upstream_ref/bin/stat_server`，同时保留自编译 `master` 服务端于 `/home/antigravity/upstream_ref/bin/stat_server_master`，兼顾 M5/M6 全协议测试可用性与完整实验透明度。

### 5.4 x86_64 上游 `stat_client` 体积与属性核验（`logs/04_x86_64_client_upx_and_audit.log`）

UPX 压缩严格采用 `-o` 输出到新文件（`upx --best --lzma -o .../stat_client_rust_x86_64_upx .../stat_client_rust_x86_64`），并前后校验 Raw 文件 SHA-256 均为 `6fb3d0fd9a6a05b12a8b59fcc6b7a3c252b6ac458f819fab9a50d8c29b24b220`（零就地修改）。此外，为对齐上游 Release CI 的 `Strip & UPX` 步骤，额外在临时目录 `/tmp/m4_strip_check.p5OerG`（测毕立即删除）测量了 `strip` 后的对照体积：

| 产物 / 对照项 | 精确字节数 | MiB | 压缩比 | SHA-256 | ELF / 链接与 UPX 校验 |
|---|---:|---:|---:|---|---|
| **`bin/stat_client_rust_x86_64`**（verbatim `--release --locked` Raw，未 strip） | `9,363,512` | `8.93` | `100.00%` | `6fb3d0fd9a6a05b12a8b59fcc6b7a3c252b6ac458f819fab9a50d8c29b24b220` | `ELF 64-bit LSB pie`, dynamically linked (`libc.so.6`, `libm.so.6`, `libgcc_s.so.1`), `not stripped`; `upx -t` exit 2 (`NotPackedException`) |
| **`bin/stat_client_rust_x86_64_upx`**（Raw + `upx --best --lzma`） | `2,305,988` | `2.20` | `24.63%` | `1724a0d86f90a909400ea8503eaeaae31ef4e51c96918064621b1dd4685168c8` | `ELF 64-bit LSB pie`, `statically linked, no section header`; `upx -t [OK]`; `ldd`: `not a dynamic executable` (exit 1) |
| *对照（临时已删）*：Stripped Raw `stat_client` | `7,662,776` | `7.31` | `81.84%` (vs Raw) | `799fdf8fc1489bf802daa579158e4e7cc7b3a4734ce7f84f39ffbe03a4b40cc0` | `ELF 64-bit LSB pie`, dynamically linked, `stripped` |
| *对照（临时已删）*：Stripped + UPX `stat_client` | `2,105,344` | `2.01` | `27.47%` (vs Stripped) | `296edbdecd214f0d7af5f563c4fffc2a97ffd9b4d9fb8bf5fcf2313ff2c48d58` | `upx -t [OK]`, `--version` 正常输出 |
| **`bin/stat_server`**（官方 `v1.8.1` musl + UPX） | `3,431,992` | `3.27` | — | `67561219323a414f2c3ba9117d1d2383be48a161d724d637ef7fc8309812f128` | `ELF 64-bit LSB pie`, static musl + UPX (`upx -t [OK]`) |
| **`bin/stat_server_master`**（自编译 `master` 未 strip；对照 stripped = `13,779,728` B） | `16,827,192` | `16.05` | — | `e6f9d00e7fbda4e22ec2f43911e2e442ab130dbf88bc149cbfecea8dafa7bf91` | `ELF 64-bit LSB pie`, dynamically linked (`libc.so.6`, `libm.so.6`, `libgcc_s.so.1`), `not stripped` |

- **功能一致性验证**：`stat_client_rust_x86_64 --version` 与 `stat_client_rust_x86_64_upx --version` 逐字节一致（`VERSION_PARITY_OK`），均输出：
  ```text
  stat_client v1.8.2 (255ff33, 2026-12-02 19:27:11 UTC, rustc 1.100.0, x86_64-unknown-linux-gnu)
  ```
  `--help` 对比仅在第 3 行 `Usage: stat_client_rust_x86_64 [OPTIONS]` vs `Usage: stat_client_rust_x86_64_upx [OPTIONS]` 反映 `argv[0]` 文件名差异，全部 35 行 CLI 参数说明完全一致。

---

## 6. MT7620（`mipsel-unknown-linux-musl`）上游 Rust 交叉编译实证实验

### 6.1 尝试 1：官方 Stable Rust 交叉编译（`logs/05_attempt1_stable_mipsel.log`）

**执行顺序**：严格在安装 Nightly 之前执行，确保 `rustup` 处于纯 `stable-x86_64-unknown-linux-gnu` 基线状态。工作目录 `/home/antigravity/upstream_ref/ServerStatus-Rust`，`CARGO_TARGET_DIR=/home/antigravity/upstream_ref/build_target CARGO_TERM_COLOR=never`。

1. **`rustup target list | grep -i mips`** → 退出码 `1`（输出完全为空，官方稳定版 `rustup` 零个 MIPS 预编译目标）。  
   对照：`rustc --print target-list | grep -i mips` → 退出码 `0`，列出 21 个编译器内置 MIPS 目标（包含 `mipsel-unknown-linux-musl`），证明编译器认识该 Tier 3 目标，但官方不提供预编译标准库。
2. **`timeout 60 rustup target add mipsel-unknown-linux-musl`** → 退出码 `1`（耗时 `0s`），原始 stderr（`logs/05_attempt1_stable_mipsel.log:78-80`）：
   ```text
   error: toolchain 'stable-x86_64-unknown-linux-gnu' has no prebuilt artifacts available for target 'mipsel-unknown-linux-musl'
   note: this may happen to a low-tier target as per https://doc.rust-lang.org/nightly/rustc/platform-support.html
   note: you can find instructions on that page to build the target support from source
   ```
3. **`timeout 120 cargo build --release --locked --bin stat_client --target mipsel-unknown-linux-musl`** → 退出码 `101`（耗时 `1s`），原始 stderr（`logs/05_attempt1_stable_mipsel.log:126-142`）：
   ```text
      Compiling serde_core v1.0.228
      Compiling libc v0.2.180
      Compiling serde v1.0.228
   error[E0463]: can't find crate for `std`
     |
     = note: the `mipsel-unknown-linux-musl` target may not be installed
     = help: consider building the standard library from source with `cargo build -Zbuild-std`

   For more information about this error, try `rustc --explain E0463`.
   error: could not compile `serde_core` (lib) due to 1 previous error
   warning: build failed, waiting for other jobs to finish...
   error[E0463]: can't find crate for `core`
     |
     = note: the `mipsel-unknown-linux-musl` target may not be installed
     = help: consider building the standard library from source with `cargo build -Zbuild-std`

   error: could not compile `libc` (lib) due to 1 previous error
   ```

**尝试 1 结论**：官方 Stable Rust 无法直接交叉编译 `mipsel-unknown-linux-musl`，必须转向 Nightly 非稳定特性 `-Z build-std` 并自行准备外部 MIPS 软浮点 C 交叉工具链。

---

### 6.2 尝试 2 前置：安装 Rust Nightly 与 `rust-src`（`logs/06_nightly_install.log`）

执行命令（未修改默认工具链）：
```bash
timeout 240 rustup toolchain install nightly --profile minimal --component rust-src --no-self-update
rustup show active-toolchain
rustc +nightly --version
cargo +nightly --version
rustup component list --toolchain nightly --installed
```

结果（耗时 `25s`，退出码 `0`）：
- 安装版本：`rustc 1.102.0-nightly (852931e6d 2026-12-01)` / `cargo 1.102.0-nightly (39eba940b 2026-11-27)`
- 已装组件：`cargo-x86_64-unknown-linux-gnu`、`rust-src`、`rust-std-x86_64-unknown-linux-gnu`、`rustc-x86_64-unknown-linux-gnu`
- 默认工具链确认：`rustup show active-toolchain` 保持 `stable-x86_64-unknown-linux-gnu (default)`。

---

### 6.3 尝试 2a：Nightly `-Z build-std`（无外部 MIPS musl C 交叉工具链）（`logs/07_attempt2a_nightly_no_cc.log`）

执行命令（确认 `PATH` 中无任何 `mipsel-linux-musl*-gcc`，且未设置任何 `CC_*`）：
```bash
CARGO_TARGET_DIR=/home/antigravity/upstream_ref/build_target \
CARGO_TERM_COLOR=never \
CMAKE_BUILD_PARALLEL_LEVEL=2 \
timeout 360 cargo +nightly build --release --locked --bin stat_client \
  -Z build-std=core,alloc,std,panic_abort \
  --target mipsel-unknown-linux-musl
```
（注：因上游 `[profile.release]` 设置了 `panic = "abort"`，`-Z build-std` 必须包含 `panic_abort`。）

结果：**失败，退出码 `101`，耗时 `67s`**（`19:44:46Z` → `19:45:53Z`）。  
`-Z build-std` 成功从源码编译了 `compiler_builtins`、`core`、`alloc`、`unwind`、`panic_abort`、`std` 以及 60 余个纯 Rust 依赖，随后在 `aws-lc-sys v0.39.1` 构建脚本（调用 `cc-rs` 编译 C 加密库）处阻塞。原始 stderr 摘录（`logs/07_attempt2a_nightly_no_cc.log:136-142, 166-169, 500-503`）：

```text
warning: aws-lc-sys@0.39.1: Environment Variable found 'CARGO_ENCODED_RUSTFLAGS': ''
warning: aws-lc-sys@0.39.1: Emitting configuration: cargo:rustc-cfg=universal_no_u1
warning: aws-lc-sys@0.39.1: Building with: CC
warning: aws-lc-sys@0.39.1: Symbol Prefix: Some("aws_lc_0_39_1")
warning: aws-lc-sys@0.39.1: Target platform: 'mipsel-unknown-linux-musl'
warning: aws-lc-sys@0.39.1: No target-specific source found: linux-mips
warning: aws-lc-sys@0.39.1: Compiler family detection failed due to error: ToolNotFound: failed to find tool "mipsel-linux-musl-gcc": No such file or directory (os error 2)
[...]
error: failed to run custom build command for `aws-lc-sys v0.39.1`

Caused by:
  process didn't exit successfully: `/home/antigravity/upstream_ref/build_target/release/build/aws-lc-sys/ca3037884354a1c3/out/build_script_main` (exit status: 1)
[...]
  --- stderr


  error occurred in cc-rs: failed to find tool "mipsel-linux-musl-gcc": No such file or directory (os error 2)
```

**尝试 2a 结论**：上游 `stat_client` 强依赖双 C-FFI 加密库（`aws-lc-sys v0.39.1` 与 `ring v0.17.12`），仅靠 Rust Nightly `-Z build-std` 无法脱离外部 MIPS C 交叉编译工具链完成构建。

---

### 6.4 尝试 2b：Nightly `-Z build-std` + 外部软浮点 `mipsel-linux-muslsf-cross` 工具链

#### 6.4.1 外部软浮点工具链下载与 Sysroot 审计（`logs/08_attempt2b_toolchain_download.log`）
选用严格匹配 MT7620 无 FPU 架构的 `musl.cc` 软浮点交叉工具链（明确排除 Bootlin `mips32el` 硬浮点工具链）：
- **来源 URL**：`https://musl.cc/mipsel-linux-muslsf-cross.tgz`（`HTTP 200`，下载 `2s`，解压 `10s`）
- **精确体积**：`101,924,710` 字节（`97.2 MiB`）
- **SHA-512 校验**：`0d42ee6f9d9fe844875d9031bdfe05cf4cb6e80c7d669452295d1b2d5e14e98a0b59aa4b06be4ac0567dfebdf4bf007fbd62ec29d4b7bf677461e132e54345a8`（`sha512sum -c` 输出 **`OK`**）
- **SHA-256**：`a61c3bbf9fbb0be80fe2abdb4ea8b6f5afdf664b5b4104a3784a326270905216`
- **软浮点核验（`mipsel-linux-muslsf-gcc -v`）**：
  - `Target: mipsel-linux-muslsf`（`-dumpmachine` 输出 `mipsel-linux-muslsf`）
  - `Configured with: ../src_gcc/configure --enable-languages=c,c++,fortran --with-float=soft ...`
  - `gcc version 11.2.1 20211120 (GCC)`
- **Sysroot 库文件审计（`mipsel-linux-muslsf/lib/`）**：存在 `crt1.o`、`crti.o`、`crtn.o`、`rcrt1.o`、`Scrt1.o`、`libc.a`（`3,174,904` B）、`libc.so`（`1,116,568` B）、`ld-musl-mipsel-sf.so.1 -> /lib/libc.so`、`libgcc_s.so.1`（`1,714,720` B）；而 **`find /home/antigravity/upstream_ref/toolchains/mipsel-linux-muslsf-cross -name "*libunwind*"` 返回完全为空（无 `libunwind.a`）**。

#### 6.4.2 静态 MT7620 目标编译尝试 2b-1（`logs/09_attempt2b_01_static_crt.log`, `09_attempt2b_01b_static_crt_resume.log`, `09_attempt2b_01c_static_crt_final.log`）

严格仅设置**目标限定环境变量**（确认宿主机 `CC`/`CXX`/`CFLAGS` 与 `AWS_LC_SYS_NO_ASM` 均 `<unset>`，避免污染宿主机 `protobuf-src` CMake 构建，同时允许 `aws-lc-sys` 走纯 C `CcBuilder` + `universal_no_u1`）：

```bash
TOOLCHAIN_DIR="/home/antigravity/upstream_ref/toolchains/mipsel-linux-muslsf-cross"
export CARGO_TARGET_DIR="/home/antigravity/upstream_ref/build_target"
export CARGO_TERM_COLOR="never"
export CMAKE_BUILD_PARALLEL_LEVEL=2
export PATH="$TOOLCHAIN_DIR/bin:$PATH"
export CC_mipsel_unknown_linux_musl="$TOOLCHAIN_DIR/bin/mipsel-linux-muslsf-gcc"
export CXX_mipsel_unknown_linux_musl="$TOOLCHAIN_DIR/bin/mipsel-linux-muslsf-g++"
export AR_mipsel_unknown_linux_musl="$TOOLCHAIN_DIR/bin/mipsel-linux-muslsf-ar"
export RANLIB_mipsel_unknown_linux_musl="$TOOLCHAIN_DIR/bin/mipsel-linux-muslsf-ranlib"
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="$TOOLCHAIN_DIR/bin/mipsel-linux-muslsf-gcc"
export RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no"

cargo +nightly build --release --locked --bin stat_client \
  -Z build-std=core,alloc,std,panic_abort \
  --target mipsel-unknown-linux-musl
```
（注：`-C target-feature=+crt-static` 用于生成 MT7620 OpenWrt/Padavan 通用静态 ELF；`-C link-self-contained=no` 用于在 `-Z build-std` 缺乏 Rust 自带 `self-contained/` CRT 目标文件时交由 `mipsel-linux-muslsf-gcc` 提供 `crt1.o`/`crti.o`/`crtn.o`。）

**有界实测执行记录（严控时间上限，不无限挂起）**：

| 阶段 | 日志文件 | UTC 起止 | 超时上限 | 退出码 | 实际推进进度 |
|---|---|---|---:|---:|---|
| 2b-1 首轮 | `logs/09_attempt2b_01_static_crt.log` | `19:47:11Z` – `19:55:11Z` | `480s` | **`124`** | Attempt 2b-1 日志共 `208` 条 `Compiling` 记录（含 `178` 个独立 MIPS 目标 crate 与 `22` 个宿主机过程宏/构建脚本 crate），磁盘上 `build_target/mipsel-unknown-linux-musl/release/build/` 下共 `179` 个 MIPS 目标 crate 目录 / `242` 个 `.rlib`（含 `core`/`alloc`/`std`/`panic_abort`/`aws-lc-sys v0.39.1`/`ring v0.17.12`/`tokio`/`reqwest`/`tonic`/`sysinfo`/`clap`/`md5`，除依赖 `protobuf-src` 的 `stat_common` 与 `stat_client` 主二进制外前置依赖均已编译完成）；但切换至 `rustc 1.102.0-nightly` 导致宿主机 `protobuf-src v2.1.1+27.1` 构建指纹失效，CMake 从零重编宿主机 `protoc` v27.1，超时前完成 `258/457` 个 `.o` 文件 |
| 2b-1b 增量续跑 | `logs/09_attempt2b_01b_static_crt_resume.log` | `19:56:11Z` – `20:01:11Z` | `300s` | **`124`** | Cargo 100% 复用已编译 MIPS crate，CMake 增量推进 `protobuf-src` C++ `libprotoc` 编译：`258 → 348/457` 个 `.o` 文件 |
| 2b-1c 最终有界续跑 | `logs/09_attempt2b_01c_static_crt_final.log` | `20:01:54Z` – `20:08:54Z` | `420s` | **`124`** | CMake 增量推进 `protobuf-src` 至 `432/457` 个 `.o` 文件，累计耗时达 **`1,200s`（20 分钟）** 后仍未完成宿主机 `protoc` 链接与 `stat_common`/`stat_client` 最终链接，按预算硬上限终止 |

原始日志末尾摘录（`logs/09_attempt2b_01_static_crt.log:252-262` & `logs/09_attempt2b_01c_static_crt_final.log:52-56`）：

```text
   Compiling prettytable-rs v0.10.0
   Compiling clap v4.5.57
   Compiling reqwest v0.13.1
   Compiling pretty_env_logger v0.5.0
   Compiling webpki-roots v1.0.5
   Compiling sysinfo v0.38.0
   Compiling md5 v0.8.0
=== RESULT ===
EXIT_CODE: 124
DURATION_SEC: 480
TIMESTAMP_UTC_END: 2026-12-02T19:55:11Z
```

```text
   Compiling protobuf-src v2.1.1+27.1
=== RESULT ===
EXIT_CODE: 124
DURATION_SEC: 420
TIMESTAMP_UTC_END: 2026-12-02T20:08:54Z
```

#### 6.4.3 诚实结果声明与三层根因拆解

- **诚实结果**：在累计 `1,200s`（20 分钟）有界编译预算内，未产出 `/home/antigravity/upstream_ref/build_target/mipsel-unknown-linux-musl/release/stat_client`。严格遵守诚实原则：**未在 `/home/antigravity/upstream_ref/bin/` 创建任何 `stat_client_rust_mipsel*` 占位文件，未伪造 `libunwind.a`，未修改上游 `ServerStatus-Rust/` 任何源码**（因 2b-1 尚未到达最终链接阶段即因 `protobuf-src` 超时，故亦未触发仅针对 `-lunwind` 链接失败的条件探针 2b-2）。
- **三层根因分析（严格区分「本次直接观测阻塞」与「本地源码已核验的后续结构性阻塞」）**：
  1. **直接观测的构建期阻塞（Tier 3 + Nightly 生态与 `protobuf-src` 重复编译成本）**：
     - Stable Rust 直接拒绝（Attempt 1，Tier 3 无预编译 `rust-std`）；
     - 切入 Nightly `-Z build-std` 后，双 C-FFI 加密依赖（`aws-lc-sys` + `ring`）要求额外维护一套软浮点 `mipsel-linux-muslsf-cross` 交叉工具链及 6 个以上目标限定环境变量（Attempt 2a/2b）；
     - 上游 `common/build.rs:25` 无条件调用 `protobuf_src::protoc()`，导致工具链从 `stable` 切到 `nightly` 时宿主机 `protobuf-src v2.1.1+27.1` 缓存完全失效，被迫在 2 vCPU 上耗费超过 20 分钟重编 457 个 C++ 文件（在 3 轮总计 20 分钟后仍停留在 `432/457` `.o` 文件，甚至还没进入 `stat_client` 的单线程 fat LTO 链接）。
  2. **本地源码核验的下游静态链接结构性障碍（未及触发但已通过本地文件证实）**：
     - 检查本机已安装的 Nightly `rust-src` 源码 `/opt/rustup/toolchains/nightly-x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library/unwind/src/lib.rs:85-95`：
       ```rust
       #[link(
           name = "unwind",
           kind = "static",
           modifiers = "-bundle",
           cfg(target_feature = "crt-static")
       )]
       #[link(
           name = "gcc_s",
           cfg(all(not(target_feature = "crt-static"), not(target_arch = "hexagon")))
       )]
       ```
     - 即便额外等待并完成 `protobuf-src` 与 LTO 代码生成，在 `target_env = "musl"` + `+crt-static` 模式下 Rust `std` 仍会强制静态链接 `-lunwind`（即便 `[profile.release]` 已设 `panic = "abort"`），而本次下载的 `musl.cc` GCC 11.2.1 软浮点 sysroot 中已实测确认 **不存在 `libunwind.a`**（见 `logs/08_attempt2b_toolchain_download.log:89-90`）。这意味着要获得真正静态的 MT7620 Rust 二进制，还必须额外为 MIPS32r2 soft-float 自行交叉编译 LLVM `libunwind.a`（对应社区已知问题 `cross-rs/cross#1416`）；若退而放弃 `+crt-static`，则产物将动态依赖 `/lib/ld-musl-mipsel-sf.so.1` 与 `libgcc_s.so.1`，无法在 Padavan（uClibc）或精简 OpenWrt 固件上独立运行。
  3. **独立于编译之外的上游源码路由器运行时缺陷（本地源码核验）**：
     - 即使耗费极大工程代价强行产出上游 Rust `mipsel` 二进制，未修改的上游 `stat_client` 源码在 MT7620 OpenWrt/Padavan 上仍存在已知硬伤：
       - `client/src/status.rs:91-98`（Issue `#361`）：外部调用 `ss -t | wc -l`、`ps -ef | wc -l`、`ps -eLf | wc -l` 并执行无饱和减法（`- 1` / `- 2`），在 BusyBox 路由器上直接发生 `u32` 下溢（上报 `4294967295` / `4294967294`）或报错崩溃；
       - `client/src/status.rs:74-75`：直接索引 `res_dict["SReclaimable"]` 并执行无保护减法，旧内核缺失该字段时直接 panic；
       - `client/src/sys_info.rs:25-45`：`G_EXPECT_FS` 白名单未包含 `overlay`、`jffs2`、`ubifs`、`squashfs`，路由器闪存磁盘总计与使用量均上报为 `0`；
       - 体积基准参照：即便在 x86_64 动态链接 glibc 条件下，上游 `stat_client` Raw 体积已达 **`9.36 MB`**（strip 后 `7.66 MB`，UPX 后仍达 **`2.11–2.31 MB`**），而静态 musl 版本还将额外并入 C 库与 `libunwind`，对 8 MB / 16 MB SPI Flash 的 MT7620 路由器极其不友好。

---

## 7. 产物路径、文件校验与日志索引（`logs/11_final_integrity_check.log`）

### 7.1 `/home/antigravity/upstream_ref/bin/` 最终交付二进制清单

| 文件绝对路径 | 精确字节数 | SHA-256 | 版本与用途 |
|---|---:|---|---|
| `/home/antigravity/upstream_ref/bin/stat_server` | `3,431,992` | `67561219323a414f2c3ba9117d1d2383be48a161d724d637ef7fc8309812f128` | 官方未修改 `v1.8.1 (1dd5c41)` 静态 musl+UPX；已通过 HTTP/JSON/Protobuf/JWT/gRPC/TLS/mTLS 全量实测，作为 **M5/M6 主参考服务端** |
| `/home/antigravity/upstream_ref/bin/stat_server_master` | `16,827,192` | `e6f9d00e7fbda4e22ec2f43911e2e442ab130dbf88bc149cbfecea8dafa7bf91` | 本地自编译 `master` (`v1.8.2`, `255ff33`)；保留用于 Issue `#347` 复现对照 |
| `/home/antigravity/upstream_ref/bin/stat_client_rust_x86_64` | `9,363,512` | `6fb3d0fd9a6a05b12a8b59fcc6b7a3c252b6ac458f819fab9a50d8c29b24b220` | 本地自编译 `master` (`v1.8.2`, `255ff33`) 原始 `--release --locked` Raw 产物（未修改），作为 **M5 基准对比客户端** |
| `/home/antigravity/upstream_ref/bin/stat_client_rust_x86_64_upx` | `2,305,988` | `1724a0d86f90a909400ea8503eaeaae31ef4e51c96918064621b1dd4685168c8` | `upx --best --lzma` 压缩版（`24.63%`，`upx -t [OK]`），作为 **M5 UPX 体积对比基准** |

*(确认 `/home/antigravity/upstream_ref/bin/stat_client_rust_mipsel*` 不存在，无任何占位文件。)*

### 7.2 `/home/antigravity/upstream_ref/logs/` 原始日志索引

| 日志文件 | 内容摘要 |
|---|---|
| `logs/00_env_and_tools.log` | 宿主机规格、`apt-get install --no-install-recommends`、`dpkg-query`、`qemu-mipsel -cpu help`、`upx --version`、`mipsel-linux-gnu-objdump --version`、Rust 基线 |
| `logs/01_clone_and_proto_verify.log` | `git clone`、`HEAD` SHA、`server_status.proto` 字节数与 SHA-256、`git diff v1.8.1..HEAD`、`Cargo.toml`、`git status --porcelain --ignored` |
| `logs/02_build_x86_64_client.log` | `cargo build --release --locked --bin stat_client` 完整编译日志（`14m 32s`，exit 0） |
| `logs/02_build_x86_64_server.log` | `cargo build --release --locked --bin stat_server` 完整编译日志（`2m 43s`，exit 0，复用 `protobuf-src`） |
| `logs/03_stat_server_smoke_test.log` | 自编译 `master` `stat_server` 隔离目录基础明文 HTTP 200 与 gRPC 端口冒烟测试 |
| `logs/03b_stat_server_master_issue347.log` | 自编译 `master` `stat_server_master` 实测复现上游 Issue `#347`（`POST /api/admin/authorize` + `grpc_tls=1/2` 三连 `SIGABRT` exit 134） |
| `logs/03c_stat_server_v181_full_verify.log` | 官方 `v1.8.1` `stat_server` 下载、SHA-256 与全部 7 项协议/JWT/TLS/mTLS 实测通过日志 |
| `logs/04_x86_64_client_upx_and_audit.log` | `stat_client_rust_x86_64` 与 `_upx` 字节数、SHA-256 不变性、`upx -t`、`file`、`ldd`、`--version`/`--help` 一致性及临时 `strip` 对照体积 |
| `logs/05_attempt1_stable_mipsel.log` | Attempt 1（Stable Rust）：`rustup target list`、`target add`（exit 1）、`cargo build`（exit 101 `E0463`） |
| `logs/06_nightly_install.log` | `rustup toolchain install nightly --profile minimal --component rust-src --no-self-update`（exit 0，确认 `stable` 保持默认） |
| `logs/07_attempt2a_nightly_no_cc.log` | Attempt 2a（无外部 MIPS C 编译器）：exit 101，`aws-lc-sys v0.39.1` 报错缺少 `mipsel-linux-musl-gcc` |
| `logs/08_attempt2b_toolchain_download.log` | `musl.cc/mipsel-linux-muslsf-cross.tgz` 下载、SHA-512/SHA-256 核验、`gcc -v`（`--with-float=soft`）与 sysroot 缺失 `libunwind.a` 审计 |
| `logs/09_attempt2b_01_static_crt.log` | Attempt 2b-1 首轮（`timeout 480`，exit `124`；208 条 `Compiling` 记录 / 179 个 MIPS 目标 crate 目录与 242 个 `.rlib`，`protobuf-src` 258/457） |
| `logs/09_attempt2b_01b_static_crt_resume.log` | Attempt 2b-1 增量续跑（`timeout 300`，exit `124`；`protobuf-src` 348/457） |
| `logs/09_attempt2b_01c_static_crt_final.log` | Attempt 2b-1 最终有界续跑（`timeout 420`，exit `124`；`protobuf-src` 432/457，按预算上限终止） |
| `logs/11_final_integrity_check.log` | 终态审计：`git status --porcelain --ignored` 为空、`stable` 为默认工具链、零残留进程、全部二进制体积/哈希/版本/类型核验 |

### 7.3 终态完整性审计证明
摘自 `logs/11_final_integrity_check.log`（`EXIT_CODE: 0`）：
- `git -C /home/antigravity/upstream_ref/ServerStatus-Rust rev-parse HEAD` → `255ff339d704b943fd109c9da5d7942cdbf9e908`
- `git -C /home/antigravity/upstream_ref/ServerStatus-Rust status --porcelain` → **空**
- `git -C /home/antigravity/upstream_ref/ServerStatus-Rust status --porcelain --ignored` → **空**
- `rustup show active-toolchain` → `stable-x86_64-unknown-linux-gnu (default)`
- 残留进程核查 → `ZERO_STRAY_PROCESSES_VERIFIED_OK`

---

## 8. 实验总结与对 Go 重写方案（方案 B）及 M5 同服对比的支撑

本次 M4 实证实验用无可争议的一手数据验证了 Stage 1 架构选型（**方案 B：Go 双版本纯静态重写**）的必要性与工程优势：

1. **构建链路复杂度与可靠性对比**：
   - **上游 Rust → MT7620**：官方 Stable 直接不可用（Tier 3 无 `rust-std`）；Nightly `-Z build-std` 强依赖外部软浮点 musl C 交叉工具链、大量目标限定环境变量、长达 20+ 分钟的 `protobuf-src` C++ 重编（在 2 vCPU 20 分钟预算内超时退出），且静态链接还受限于 `musl + crt-static` 缺失 LLVM `libunwind.a`。
   - **Go 客户端（`stat_client_go`）→ MT7620**：`CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build` 单条标准命令数秒内即可产出 100% 静态链接、零 COP1 硬浮点、同时兼容 OpenWrt（musl）与 Padavan（uClibc）的可执行文件，且可一键扩展至 `mips`、`mips64le`、`armv5/v7`、`arm64`、`amd64`、`386`、`riscv64` 全架构矩阵。
2. **路由器运行时可用性对比**：上游 Rust 客户端依赖外部 `ss`/`ps`（Issue `#361` BusyBox 下溢）、遗漏路由器闪存文件系统（`overlay`/`jffs2`/`ubifs`/`squashfs`）且缺少针对 32/64 MB RAM 设备的低内存默认配置；而 Go 双版本客户端（Router 版 vs General 版）直接读取 `/proc` 与 `syscall.Statfs`，彻底根治上述问题。
3. **对 M5 与 M6 的直接底座支撑**：
   - 下游 M5 与 M6 可直接使用已全量验通的 `/home/antigravity/upstream_ref/bin/stat_server`（官方未修改 `v1.8.1`，支持全部 HTTP/JSON/Protobuf/JWT/gRPC/TLS/mTLS 能力）以及 `/home/antigravity/upstream_ref/bin/stat_client_rust_x86_64(_upx)`（上游 `master` `v1.8.2` 真实客户端），在同一台真实上游服务端上与 `stat_client_go`（通用版 + OpenWrt/Padavan 路由器版）开展公平、可复现的体积、内存（`VmRSS`/`VmHWM`）、协议一致性与故障韧性实测对比，并用已安装的 `qemu-mipsel -cpu 24KEc` 与 `mipsel-linux-gnu-objdump` 验证 MT7620 纯软浮点二进制零 `SIGILL` 稳定运行。
