# stat_client_go — 面向 ServerStatus-Rust 的双版本、多架构纯 Go 静态客户端（MT7620 专优）

`stat_client_go` 是为 [`zdz/ServerStatus-Rust`](https://github.com/zdz/ServerStatus-Rust) 打造的纯 Go 静态监控客户端，重点解决 **MediaTek MT7620（MIPS32r2 小端、无硬件 FPU、32–64 MB RAM、8–16 MB Flash、Linux ≥ 3.2）** 等老旧路由器无法获取上游 Rust 预编译二进制、无法运行 Python 客户端、且在 BusyBox / OpenWrt / Padavan 环境下存在诸多兼容性问题（如 Issue `#361`）的痛点，同时提供零第三方依赖的通用 Linux 服务器版本与全架构一键静态交叉编译能力。

> **预编译二进制下载**：全部 22 份双版本多架构纯静态二进制（含 MT7620 `mipsle-softfloat` Raw 与 UPX `1.83 MiB`）与 `SHA256SUMS.txt` 已上传至 [**`prebuilt-v1.8.2-go` 分支**](https://github.com/x-5/serverstatus-go/tree/prebuilt-v1.8.2-go)（亦可从 [**GitHub Releases (`v1.8.2-go`)**](https://github.com/x-5/serverstatus-go/releases/tag/v1.8.2-go) 直链下载）。完整实测对比报告见 [`docs/COMPARISON_AND_ACCEPTANCE_REPORT.md`](./docs/COMPARISON_AND_ACCEPTANCE_REPORT.md) 与 [`docs/upstream_rust_experiment/UPSTREAM_RUST_MT7620_EXPERIMENT.md`](./docs/upstream_rust_experiment/UPSTREAM_RUST_MT7620_EXPERIMENT.md)。

---

## 1. 核心特性一览

- **100% 静态链接 & 零 COP1 硬浮点指令**：`CGO_ENABLED=0` 全静态 ELF（无 `PT_INTERP` / `PT_DYNAMIC`），零 glibc / musl / uClibc 依赖；MT7620 目标以 `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` 构建，经完整 `mipsel-linux-gnu-objdump -d` 百万级指令扫描确认 **0 条 COP1 浮点指令**，并在 `qemu-mipsel -cpu 24KEc` 无 FPU 模型下实测通过。
- **双版本独立交付（`router` 路由器专用版 + `general` 通用 Linux 版）**：通过 Go build tags（`-tags router` vs 默认 `!router`）清晰分离路由器低内存/闪存/回退 CA 策略与标准服务器纯净策略。
- **全协议完整兼容**：
  - HTTP/HTTPS（`POST /report`）：原生手写零反射 Protobuf Wire 编码（`application/octet-stream`，兼容 `server_status.proto` tag 1–46、跳过保留 tag 5）+ 严格全字段 JSON（`--json`，`application/json`，零 `omitempty` 丢字段、精确保持 `cpu_vender_id` 拼写）。
  - 轻量级标准库 HTTP/2 gRPC Unary（`/server_status.ServerStatus/Report`）：基于 Go 1.24 标准库实现 `grpc://`（h2c 明文）、`grpcs://`（TLS ALPN `h2`）与 `--mtls` 双向认证，无需引入臃肿的 `google.golang.org/grpc`。
  - 完整支持单机模式（`-u`/`-p`）、动态 Group 模式（`-g`/`-p`/`--alias`）、HTTP/HTTPS/SOCKS5/SOCKS5H 代理（`--proxy`/`--no-proxy`）、三网 TCPing（惰性 DNS + 101 滑窗）、Online4/6（自动探测 + 已连服务端对端 IP 兜底）及 5 源 GeoIP 异步刷新。
- **彻底修复路由器环境顽疾**：
  - 直读 Linux `/proc` 与 `syscall.Statfs`，**零 `ss`/`ps`/`df` 子进程调用**，彻底根治上游 Rust 在 BusyBox 下的 Issue `#361`（`4294967295` / `4294967294` 计数下溢）。
  - 路由器版默认识别 `overlay`/`jffs2`/`ubifs`/`squashfs` 等 22 种文件系统，并内置 OpenWrt `/` + `/overlay` + `/rom` 两阶段去重，防止磁盘容量统计归零或翻倍。
  - 开机无 WAN / 无 DNS 时零崩溃，按 `1s → 2s → 4s → 8s → 16s → 30s` 封顶指数退避无限重试，网络或服务端就绪后自动恢复上报。

---

## 2. 双版本选型指南（`router` vs `general`）

| 对比维度 | 通用 Linux 版（`general`） | OpenWrt/Padavan 路由器版（`router`） |
|---|---|---|
| **Go Build Tags** | 默认无标签（`!router` 且 `!fallbackca`） | `-tags router`（另支持 `-tags fallbackca` 单独启用内置回退 CA） |
| **产物命名前缀** | `stat_client-general-linux-*` | `stat_client-router-linux-*` |
| **第三方依赖数量** | **`0`**（100% 纯 Go 1.24 标准库） | **`1`**（`golang.org/x/crypto/x509roots/fallback`，内嵌 144 个 Mozilla 根证书） |
| **默认 `GOMEMLIMIT`** | 未设置（跟随 Go 默认无软上限） | **`8 MiB`**（`8,388,608` B，可用 `--mem-limit` 或 `GOMEMLIMIT` 覆盖） |
| **默认 `GOGC`** | `100`（Go 运行时默认） | **`50`**（更积极回收堆内存，可用 `GOGC` 环境变量覆盖） |
| **默认识别文件系统** | **18 种**标准桌面/服务器 FS（上游 17 种 + `vfat`：`apfs, hfs, ext4, ext3, ext2, f2fs, reiserfs, jfs, btrfs, fuseblk, zfs, simfs, ntfs, fat32, vfat, exfat, xfs, fuse.rclone`） | **22 种** = 18 种标准 FS **+** 4 种路由器闪存 FS（**`overlay`, `jffs2`, `ubifs`, `squashfs`**） |
| **OpenWrt `/overlay`+`/` 去重** | `false`（常规按设备名去重） | **`true`**（两阶段去重：合并 `/` 与 `/overlay`、`/rom` 底层设备，保留外接 USB 盘独立计容） |
| **持久化 `sys_id` 默认查找顺序** | 1. `--sys-id-file`（若显式指定）<br>2. `./.server_status_sys_id`（与上游一致） | 1. `--sys-id-file`（若显式指定）<br>2. `/etc/stat_client_sys_id`<br>3. `./.server_status_sys_id`<br>4. `/tmp/.server_status_sys_id` |
| **内置回退 CA 证书** | `false`（使用系统证书库；可用 `--ca-cert` 指定自定义 CA） | **`true`**（优先系统证书库；精简路由器缺少 `/etc/ssl/certs/ca-certificates.crt` 时自动回退内嵌 144 个根证书） |
| **典型适用设备** | VPS、云服务器、物理机、NAS、Docker/多架构 Linux 节点（无缝替代上游 Rust） | MT7620 / MT7621 / MT7628 等 MIPS / ARM 老旧路由器（OpenWrt / LEDE / PandoraBox / Padavan） |

---

## 3. MT7620 选型指南：Flash 与 RAM 权衡（Raw 未压缩版 vs UPX 压缩版）

本项目为 MT7620（`linux-mipsle-softfloat`）同时交付 **Raw 未压缩静态二进制** 与 **UPX（`--best --lzma`）压缩静态二进制**。下表为本项目 M5 实测构建体积与原生 x86_64 实测内存拆解（来源：`docs/benchmark_results/scenario1_sizes.json`、`scenario2_memory.json`）：

| 制品（`dist/`） | 精确体积（Bytes） | 体积（MiB） | 压缩比 | 同版原生 amd64 实测 `VmRSS`（中位） | `RssAnon`（末次样本，不可回收匿名页） | `RssFile`（末次样本，可按需换出文件页） |
|---|---:|---:|---:|---:|---:|---:|
| `stat_client-router-linux-mipsle-softfloat`（**Raw**） | `7,405,783` | `7.06` | `100%` | `10,244 KiB`（`10.00 MiB`） | **`4,588 KiB`（`4.48 MiB`）** | `5,932 KiB`（`5.79 MiB`） |
| `stat_client-router-linux-mipsle-softfloat-upx`（**UPX**） | **`1,915,752`** | **`1.83`** | **`25.87%`** | `10,664 KiB`（`10.41 MiB`） | **`10,584 KiB`（`10.34 MiB`）** | `8 KiB`（`0.01 MiB`） |
| `stat_client-general-linux-mipsle-softfloat`（**Raw**） | `7,274,711` | `6.94` | `100%` | `8,268 KiB`（`8.07 MiB`） | **`3,048 KiB`（`2.98 MiB`）** | `5,600 KiB`（`5.47 MiB`） |
| `stat_client-general-linux-mipsle-softfloat-upx`（**UPX**） | **`1,795,376`** | **`1.71`** | **`24.68%`** | `9,048 KiB`（`8.84 MiB`） | **`9,436 KiB`（`9.21 MiB`）** | `8 KiB`（`0.01 MiB`） |

> **关键原理说明**：
> - **Raw 二进制**在磁盘/USB 上体积约 `7.06 MiB`，但 Linux 内核以只读文件映射（`RssFile`）按需加载代码页；在内存紧张时内核可直接丢弃并按需重读代码页，真正锁死的匿名内存（`RssAnon`）仅约 **3–4.5 MiB**。
> - **UPX 二进制**体积仅 **`1.83 MiB`**（`router`）/ **`1.71 MiB`**（`general`），可直接装进 16 MB Flash 的 OpenWrt `/overlay`；但启动时 UPX 壳会将整个可执行体解压进**匿名私有内存**（`RssFile` 降至 `8 KiB`，`RssAnon` 增至 **`10.34 MiB`**），无 Swap 时无法被内核回收。
> - **口径说明**：上表 `VmRSS` 为 3 次稳态采样中位数，而 `RssAnon`/`RssFile` 取自第 3 次（末次）样本（例如 `general` UPX 三次 `VmRSS` 样本为 `[8,636, 9,048, 9,444] KiB`，末次拆解为 `9,436 + 8 = 9,444 KiB`，故末次 `RssAnon` 数值略高于 3 次中位 `VmRSS`）。

### 常见 MT7620 设备硬件配置推荐矩阵

| 路由器 Flash / RAM 规格 | 推荐版本与存放位置 | 推荐启动参数 | 原因说明 |
|---|---|---|---|
| **16 MB Flash + 64/128 MB RAM**（OpenWrt `/overlay` 剩余 ≥ 2.5 MB，无 USB） | **Router UPX**（`1.83 MiB`）→ `/usr/bin/stat_client` | `--mem-limit 8MiB --sys-id-file /etc/stat_client_sys_id` | 直接装入板载闪存持久保存，64 MB 以上内存可轻松承载约 10–11 MiB 匿名解压开销。 |
| **8 MB Flash + 64/128 MB RAM**（OpenWrt `/overlay` < 2 MB 或 Padavan `/etc/storage` 空间极小） | 方案 A（有 USB/TF）：**Router Raw**（`7.06 MiB`）放 `/mnt/sda1/stat_client`<br>方案 B（无 USB，开机下载到 `/tmp`）：优先 **Router Raw**（或若下载带宽/空间极其受限且 ≥ 128 MB RAM 可用 UPX） | `--mem-limit 8MiB --sys-id-file /etc/storage/stat_client_sys_id` | **注意**：把 UPX 放进内存盘 `/tmp`（`tmpfs`）会同时占用 `1.83 MiB` tmpfs 文件 + 解压后的匿名内存；放 USB 用 Raw 内存最省。 |
| **32 MB RAM 极低内存老路由**（任意 Flash） | **强烈推荐 Router Raw**（外接 USB / extroot）或 **General Raw**（若仅用 HTTP 或自备 `--ca-cert`） | `--mem-limit 4MiB --disable-tupd --disable-extra` | 避免 UPX `5.86 MiB`（`5,996 KiB`，Router 版实测）额外不可回收匿名内存；关闭非必要采集与内置 CA 初始化可进一步压缩内存占用。 |

---

## 4. 多架构构建产物与 `Makefile` 一键构建

执行 `make build-all` 将一次性产出 **22 个 100% 静态 Linux 二进制**（9 种原生架构 × 2 版本 = 18 个 Raw 静态 ELF，外加 MT7620 `mipsle-softfloat` 与 `amd64` 的 4 个 UPX 压缩包）及完整校验清单 `dist/SHA256SUMS.txt`：

| 目标架构后缀 | `GOOS` / `GOARCH` / 附加参数 | `router` Raw / UPX（精确体积） | `general` Raw / UPX（精确体积） |
|---|---|---|---|
| `linux-mipsle-softfloat`（**MT7620 核心**） | `linux/mipsle` `GOMIPS=softfloat` | `7,405,783 B` (`7.06 MiB`)<br>UPX: **`1,915,752 B` (`1.83 MiB`)** | `7,274,711 B` (`6.94 MiB`)<br>UPX: **`1,795,376 B` (`1.71 MiB`)** |
| `linux-mips-softfloat`（大端 MIPS 路由） | `linux/mips` `GOMIPS=softfloat` | `7,405,783 B` (`7.06 MiB`) | `7,274,711 B` (`6.94 MiB`) |
| `linux-mips64le-softfloat` | `linux/mips64le` `GOMIPS64=softfloat` | `7,405,752 B` (`7.06 MiB`) | `7,143,608 B` (`6.81 MiB`) |
| `linux-armv5`（老 ARMv5 路由/NAS） | `linux/arm` `GOARM=5` | `6,619,320 B` (`6.31 MiB`) | `6,488,248 B` (`6.19 MiB`) |
| `linux-armv7`（ARMv7 路由/树莓派） | `linux/arm` `GOARM=7` | `6,619,320 B` (`6.31 MiB`) | `6,488,248 B` (`6.19 MiB`) |
| `linux-arm64`（ARM64 路由/云服务器） | `linux/arm64` | `6,422,712 B` (`6.13 MiB`) | `6,160,568 B` (`5.88 MiB`) |
| `linux-amd64`（x86_64 服务器/软路由） | `linux/amd64` | `6,754,488 B` (`6.44 MiB`)<br>UPX: `2,197,564 B` (`2.10 MiB`) | `6,570,168 B` (`6.27 MiB`)<br>UPX: `2,078,876 B` (`1.98 MiB`) |
| `linux-386`（32 位 x86 软路由） | `linux/386` | `6,545,592 B` (`6.24 MiB`) | `6,365,368 B` (`6.07 MiB`) |
| `linux-riscv64` | `linux/riscv64` | `6,488,248 B` (`6.19 MiB`) | `6,291,640 B` (`6.00 MiB`) |

### `Makefile` 目标一览

| Make 目标 | 说明 |
|---|---|
| `make build-all`（默认 `make`） | 并行安全三阶段构建：生成全部 18 个 Raw 二进制 → 压缩 4 个 UPX 副本 → 生成并校验 `dist/SHA256SUMS.txt`（本机洁净 `make -j2 build-all` 实测 `34.06s`） |
| `make build-mt7620` | 仅构建 MT7620 目标（Router + General `linux-mipsle-softfloat` Raw 与 UPX 共 4 个二进制，本机实测 `5.79s`） |
| `make build-router` | 构建全部 9 种架构的 OpenWrt/Padavan 路由器版（`-tags router`） |
| `make build-general` | 构建全部 9 种架构的通用 Linux 版（零第三方依赖） |
| `make upx` | 为 `mipsle-softfloat` 和 `amd64` 生成非破坏性 UPX（`--best --lzma`）压缩副本 |
| `make checksums` | 生成并自检 `dist/SHA256SUMS.txt` |
| `make audit-mips` | 调用 `scripts/check_mips_softfloat.sh` 全面校验 4 个 MT7620 二进制（ELF32 LSB MIPS、静态链接、Soft float ABI、反汇编 0 条 COP1、`upx -t`、`qemu-mipsel -cpu 24KEc` 实跑） |
| `make test` | 在通用版下执行 `go test -race -count=1 ./...`（8/8 包、653 项测试/子测试，语句覆盖率 94.9%） |
| `make test-router` | 在路由器版（`-tags router`）下执行 `go test -race -count=1 -tags router ./...`（8/8 包、653 项测试/子测试，语句覆盖率 94.9%） |
| `make compare` | 运行 `scripts/benchmark_compare.sh` 执行 Go 与上游 Rust 同服 6 维度实测对比并输出至 `docs/benchmark_results/` |
| `make clean` | 清理 `dist/` 目录 |

可覆盖变量：`VERSION`（默认 `1.8.2-go`；**注意切勿在 `VERSION`/`COMMIT` 中包含 `router` 或 `general`**）、`COMMIT`（非 git 目录自动静默回退 `nogit`）、`BUILD_TIME`（UTC ISO-8601）、`DIST_DIR`、`GO`、`UPX_BIN`。

### 校验与手动单条交叉编译示例

```sh
# 校验全部 22 个构建产物 SHA-256
cd dist && sha256sum -c SHA256SUMS.txt

# 单独编译 MT7620 路由器版静态二进制（零 CGO、软浮点、去符号与路径）
CGO_ENABLED=0 GOTOOLCHAIN=local GOOS=linux GOARCH=mipsle GOMIPS=softfloat \
  go build -tags router -trimpath \
  -ldflags="-s -w -X main.Version=1.8.2-go" \
  -o dist/stat_client-router-linux-mipsle-softfloat ./cmd/stat_client

# 校验 MT7620 产物静态链接、零 COP1 硬浮点指令与 QEMU 24KEc 实跑
./scripts/check_mips_softfloat.sh
```

### GitHub Actions CI 与自动发布

仓库内置两套开箱即用的 GitHub Actions 工作流：

- **CI 构建与审计**（[`.github/workflows/ci.yml`](./.github/workflows/ci.yml)）：在推送至 `main`、发起 PR 或手动触发（`workflow_dispatch`）时自动运行双版本 `go vet` / `go test -race` / `GOARCH=386` / 通用版零第三方依赖校验，随后编译全部 22 份多架构静态二进制（含 UPX 与 `SHA256SUMS.txt`）、执行 `make audit-mips`（零 COP1 硬浮点与 `qemu-mipsel -cpu 24KEc` 实跑校验），并上传为 Actions Artifacts。
- **Tag 自动发布 Release**（[`.github/workflows/release.yml`](./.github/workflows/release.yml)）：推送 `v*` 标签（如 `git tag v1.8.3-go && git push origin v1.8.3-go`）或在 Actions 页面手动运行 `Release Multi-Arch Binaries` 时，自动完成测试、全架构 22 份二进制构建、`make audit-mips` 门禁，并将全部 22 份二进制与 `SHA256SUMS.txt` 直接上传至对应 GitHub Release 附件。

---

## 5. 快速开始（常用运行示例）

```sh
# 1. 单机模式 — HTTP Protobuf（默认，带宽节省约 69–70%）
./stat_client -a http://192.168.1.10:8080/report -u router1 -p secret --interval 1

# 2. 单机模式 — HTTP 严格全字段 JSON
./stat_client -a http://192.168.1.10:8080/report --json -u router1 -p secret

# 3. 动态 Group 模式（路由器重启不产生重复节点，需指定持久化 --sys-id-file）
./stat_client -a https://status.example.com/report \
  -g home_routers -p group_secret --alias MT7620-LivingRoom \
  -t openwrt --location CN \
  --sys-id-file /etc/stat_client_sys_id --mem-limit 8MiB

# 4. HTTPS 自定义私有 CA / 跳过证书校验（-k）
./stat_client -a https://192.168.1.10:8443/report -u router1 -p secret --ca-cert /etc/ssl/my_ca.pem
./stat_client -a https://192.168.1.10:8443/report -u router1 -p secret -k

# 5. gRPC 明文（h2c）、TLS 与 mTLS 双向认证（读取 <tls-dir>/{ca.pem,client.pem,client.key}）
./stat_client -a grpc://192.168.1.10:9394 -u router1 -p secret
./stat_client -a grpcs://status.example.com:9394 -u router1 -p secret
./stat_client -a grpcs://status.example.com:9394 --mtls --tls-dir /etc/stat_client_tls -u router1 -p secret

# 6. 通过 HTTP / SOCKS5 / SOCKS5H 代理上报并配置绕过列表
./stat_client -a https://status.example.com/report -u router1 -p secret \
  --proxy socks5h://127.0.0.1:1080 --no-proxy "127.0.0.1,192.168.0.0/16,.local"

# 7. 诊断模式 & 环境变量配置
./stat_client --version
./stat_client --sys-info --sys-id-file /tmp/test_sys_id
./stat_client --ip-info --ip-source ip-api.com

SSR_ADDR="http://192.168.1.10:8080/report" SSR_USER="router1" SSR_PASS="secret" \
  SSR_MEM_LIMIT="8MiB" ./stat_client
```

---

## 6. 路由器持久化部署指南

### 6.1 OpenWrt / LEDE（`procd` 服务）

仓库提供符合 OpenWrt `rc.common` + `procd` 规范的初始化脚本 [`scripts/openwrt/stat_client.init`](./scripts/openwrt/stat_client.init)（`USE_PROCD=1`、`START=95`、`STOP=15`、崩溃自动拉起 `procd_set_param respawn`、默认 `--sys-id-file /etc/stat_client_sys_id` 与 `--mem-limit 8MiB`，同时支持直接修改脚本顶部变量或通过 `/etc/config/stat_client` UCI 配置覆盖）。

```sh
# 1. 上传二进制到路由器（16 MB Flash 推荐 UPX 版，USB/extroot 推荐 Raw 版）
scp dist/stat_client-router-linux-mipsle-softfloat-upx root@192.168.1.1:/usr/bin/stat_client
scp scripts/openwrt/stat_client.init root@192.168.1.1:/etc/init.d/stat_client

# 2. 在路由器上赋权、修改服务器参数并启用开机自启
ssh root@192.168.1.1 '
  chmod +x /usr/bin/stat_client /etc/init.d/stat_client
  vi /etc/init.d/stat_client    # 修改 ADDR / USER / PASS（或 GID / ALIAS）
  /etc/init.d/stat_client enable
  /etc/init.d/stat_client start
'

# 3. 查看运行状态与 procd 日志
logread -e stat_client
```

### 6.2 Padavan（华硕老毛子固件）

仓库提供兼容精简 BusyBox 的启动与守护脚本 [`scripts/padavan/start_stat_client.sh`](./scripts/padavan/start_stat_client.sh)（支持 `start | stop | restart | status`，优先检测 `/etc/storage/stat_client` 并自动回退 `/tmp/stat_client`，默认持久化 `--sys-id-file /etc/storage/stat_client_sys_id`、`--mem-limit 8MiB`，内置进程守护崩溃自动重启且不依赖 `nohup`/`setsid`/`pgrep`）。

```sh
# 1. 上传脚本（及可选配置 /etc/storage/stat_client.conf）到 Padavan
scp scripts/padavan/start_stat_client.sh root@192.168.123.1:/etc/storage/start_stat_client.sh
# 若 /etc/storage 空间充足（或外接 USB），存放二进制；若仅 8 MB Flash，可放 /tmp/stat_client 或开机下载
scp dist/stat_client-router-linux-mipsle-softfloat-upx root@192.168.123.1:/tmp/stat_client

# 2. 在路由器上写入配置、赋权、启动并保存 NVRAM 闪存
ssh root@192.168.123.1 '
  cat >/etc/storage/stat_client.conf <<EOF
ADDR="http://192.168.1.10:8080/report"
USER="padavan-mt7620"
PASS="your_password"
SYS_ID_FILE="/etc/storage/stat_client_sys_id"
MEM_LIMIT="8MiB"
EOF
  chmod +x /etc/storage/start_stat_client.sh /tmp/stat_client
  /etc/storage/start_stat_client.sh start
  /etc/storage/start_stat_client.sh status
  mtd_storage.sh save
'
```

在 Padavan Web 管理后台 **「自定义设置 → 脚本 → 在路由器启动后执行」** 中添加：

```sh
/etc/storage/start_stat_client.sh start
```

> **提示**：首次在 Group 模式生成 `/etc/storage/stat_client_sys_id` 后，请再执行一次 `mtd_storage.sh save`，即可保证路由器断电重启后 `sys_id` 永久不变。

---

## 7. 完整 CLI 参数与 `SSR_*` 环境变量参考（40 参数 / 34 环境变量）

配置优先级严格遵循 **`CLI 参数 > SSR_* 环境变量 > 内置默认值`**；支持 `--key value`、`--key=value`、`-k value`、`-kvalue` 与短开关合并（如 `-dnk`）；布尔环境变量支持 `true/t/yes/y/on/1` 与 `false/f/no/n/off/0`（大小写不敏感）。

退出码规范：`0` = 正常退出（`-h`/`-V`/`--sys-info`/`--ip-info` 或收到 `SIGINT`/`SIGTERM` 优雅退出）；`2` = CLI 参数解析或范围校验错误；`1` = 本地运行时初始化失败（如 `--ca-cert`/`--mtls` 证书文件缺失或 `--proxy` 格式非法）。守护模式上报失败永不崩溃，按 **`1s → 2s → 4s → 8s → 16s → 30s`** 封顶指数退避无限重试。

| # | 短选项 | 长选项 | 类型 | 默认值 | `SSR_*` 环境变量 | 来源 | 行为与校验说明 |
|---:|:---:|---|---|---|---|---|---|
| 1 | `-a` | `--addr` | `string` | `http://127.0.0.1:8080/report` | `SSR_ADDR` | 上游 | 上报地址，支持 `http://`、`https://`、`grpc://`、`grpcs://`（支持 `[IPv6]` 与合法 RFC 6874 zone，端口 `1..65535`） |
| 2 | `-u` | `--user` | `string` | `h1` | `SSR_USER` | 上游 | 单机认证用户名与主机名；Group 模式下若为空或默认 `h1` 则自动使用 32 位 MD5 `sys_id` |
| 3 | `-p` | `--pass` | `string` | `p1` | `SSR_PASS` | 上游 | 单机或 Group 认证密码 |
| 4 | `-n` | `--vnstat` | `bool` | `false` | `SSR_VNSTAT` | 上游 | 启用 `vnstat --json` 月度流量统计（兼容 v1/v2；缺失或异常时限流告警并自动回退 `/proc/net/dev`） |
| 5 | — | `--vnstat-mr` | `uint32` | `1` | `SSR_VNSTAT_MR` | 上游 | `vnstat` 月结日，校验范围 `1..28` |
| 6 | — | `--interval` | `uint64` | `1` | `SSR_INTERVAL` | 上游 | 上报间隔（秒），`>= 1` |
| 7 | — | `--disable-tupd` | `bool` | `false` | `SSR_DISABLE_TUPD` | 上游 | 关闭纯 `/proc` 的 TCP/UDP/进程/线程统计（上报 0） |
| 8 | — | `--disable-ping` | `bool` | `false` | `SSR_DISABLE_PING` | 上游 | 关闭三网后台 TCPing 协程（零 DNS/探测开销） |
| 9 | — | `--disable-extra` | `bool` | `false` | `SSR_DISABLE_EXTRA` | 上游 | 不上报 `sys_info`/`ip_info` 且不启动 GeoIP 刷新（启动仍会生成本地 `sys_id` 以保障 Group 稳定性） |
| 10 | — | `--ct` | `string` | `ct.tz.cloudcpp.com:80` | `SSR_CT_ADDR` | 上游 | 电信（`189`）TCPing 目标；后台协程惰性 DNS 解析，`ECONNREFUSED` 视为可达，101 滑窗 |
| 11 | — | `--cm` | `string` | `cm.tz.cloudcpp.com:80` | `SSR_CM_ADDR` | 上游 | 移动（`10086`）TCPing 目标（同 `--ct`） |
| 12 | — | `--cu` | `string` | `cu.tz.cloudcpp.com:80` | `SSR_CU_ADDR` | 上游 | 联通（`10010`）TCPing 目标（同 `--ct`） |
| 13 | — | `--sys-info` | `bool` | `false` | *(无)* | 上游 | 一次性打印本机系统信息与 `sys_id` 表格后退出 `0` |
| 14 | — | `--ip-info` | `bool` | `false` | *(无)* | 上游 | 一次性拉取 GeoIP 并以格式化 JSON 打印后退出（`0`/`1`，遵循 `--proxy`/`--ca-cert`/`-k`，绝不发送 mTLS 客户端证书） |
| 15 | — | `--ip-source` | `string` | `ip-api.com` | `SSR_IP_SOURCE` | 上游 | GeoIP 数据源：`ip-api.com`（`-6` 时切至 `https://ip.zdz.workers.dev`）、`ipapi.co`、`myip.la`、`internetdata.io`、`ip.sb` |
| 16 | — | `--ipv4-addr` | `string` | `ipv4.google.com:80` | `SSR_IPV4_ADDR` | 上游 | `-o 0` 时的 IPv4 连通性探测地址（1000ms 单次拨号 / 1200ms 启动总预算） |
| 17 | — | `--ipv6-addr` | `string` | `ipv6.google.com:80` | `SSR_IPV6_ADDR` | 上游 | `-o 0` 时的 IPv6 连通性探测地址（同上） |
| 18 | `-o` | `--online` | `uint8` | `0` | `SSR_ONLINE` | 上游 | 联网状态策略：`0`=自动探测+已连服务端对端 IP 族兜底（HTTP/gRPC 均生效），`1`=强制 v4，`2`=强制 v6，`3`=强制双栈（范围 `0..3`） |
| 19 | — | `--json` | `bool` | `false` | *(无)* | 上游 | HTTP/HTTPS 使用严格全字段 JSON 替代默认 Protobuf（gRPC 始终使用 Protobuf） |
| 20 | `-6` | `--ipv6` | `bool` | `false` | *(无)* | 上游 | 纯 IPv6 模式（切换 `ip-api.com` 至 IPv6 端点） |
| 21 | `-g` | `--gid` | `string` | `""` | `SSR_GID` | 上游 | 动态 Group 分组 ID（非空白时启用 `ssr-auth: group`） |
| 22 | — | `--alias` | `string` | `unknown` | `SSR_ALIAS` | 上游 | Group 模式展示别名（为空或 `unknown` 时自动回退为解析后的主机名） |
| 23 | `-w` | `--weight` | `uint64` | `0` | `SSR_WEIGHT` | 上游 | 面板排序权重加成 |
| 24 | — | `--disable-notify` | `bool` | `false` | `SSR_DISABLE_NOTIFY` | 上游 | 关闭离线告警通知（`notify = false`） |
| 25 | `-t` | `--type` | `string` | `""` | `SSR_TYPE` | 上游 | 主机虚拟化/设备类型标签（如 `openwrt`/`padavan`/`kvm`） |
| 26 | — | `--mtls` | `bool` | `false` | `SSR_MTLS` | 上游 | 启用双向 TLS（启动立即校验 `<tls-dir>/{ca.pem,client.pem,client.key}`；严格钉扎服务端信任池至 `ca.pem`（及显式 `--ca-cert`），不继承系统/Mozilla 公共根证书） |
| 27 | — | `--tls-dir` | `string` | `tls` | `SSR_TLS_DIR` | 上游 | mTLS 证书目录 |
| 28 | — | `--location` | `string` | `""` | `SSR_LOC` | 上游 | 地区/国旗代码（注意环境变量名与上游一致为 `SSR_LOC`） |
| 29 | `-d` | `--debug` | `bool` | `false` | `SSR_DEBUG` | 上游 | 输出详细调试日志到 `stderr`（取消 30s 错误限流） |
| 30 | `-i` | `--iface` | `[]string` | `[]` | `SSR_IFACE` | 上游 | 网卡精确白名单（可重复或逗号分隔；非空时完全覆盖 `-e`） |
| 31 | `-e` | `--exclude-iface` | `[]string` | `lo,docker,vnet,veth,vmbr,kube,br-` | `SSR_EXCLUDE_IFACE` | 上游 | 网卡子串黑名单（可重复或逗号分隔；传 `-e ""` 清空默认列表） |
| 32 | — | `--proxy` | `string` | `""` | `SSR_PROXY` | 上游 | 代理地址（`http://`/`https://`/`socks5://`/`socks5h://`，用于 HTTP 上报与 GeoIP） |
| 33 | — | `--no-proxy` | `string` | `""` | `SSR_NO_PROXY` | 上游 | 代理绕过规则（`*`、域名、`.domain`、CIDR、IPv4/IPv6、可选 `:port`） |
| 34 | `-k` | `--insecure` | `bool` | `false` | `SSR_INSECURE` | **Go/路由器增强** | 跳过 TLS 服务端证书校验（仍会对显式提供的 `--ca-cert`/`--mtls` 做存在性校验） |
| 35 | — | `--ca-cert` | `string` | `""` | `SSR_CA_CERT` | **Go/路由器增强** | 自定义 PEM 根证书路径（附加至系统证书池；缺系统池时独立建池） |
| 36 | — | `--sys-id-file` | `string` | *(按版本默认)* | `SSR_SYS_ID_FILE` | **Go/路由器增强** | 显式指定 `sys_id` 持久化文件路径（自动 `mkdir -p` 创建父目录） |
| 37 | — | `--mem-limit` | `string` | *(按版本默认)* | `SSR_MEM_LIMIT` | **Go/路由器增强** | Go 软内存上限（如 `8MiB`/`6M`/`4194304`，传 `0`/`off`/`unlimited` 显式关闭） |
| 38 | — | `--include-fs` | `[]string` | *(按版本默认)* | `SSR_INCLUDE_FS` | **Go/路由器增强** | 磁盘文件系统白名单：全部以 `+` 开头时**追加**至版本默认列表（如 `+ntfs3`），否则**覆盖**默认列表 |
| 39 | `-V` | `--version` | `bool` | `false` | *(无)* | 上游内置（增强） | 短路输出版本、发行版标识与默认策略（12 行结构化信息）后退出 `0` |
| 40 | `-h` | `--help` | `help` | `false` | *(无)* | 上游内置 | 打印完整帮助信息并退出 `0` |

---

## 8. 架构设计与协议兼容性说明

```text
stat_client_go/
├── cmd/stat_client/        # CLI 入口、信号优雅退出、退避重试主循环
├── internal/
│   ├── edition/            # Build tags 双版本配置（!router vs router）与回退 CA 注册
│   ├── config/             # 40 CLI 参数 + 34 SSR_* 环境变量解析与严格校验（含单一权威 URL 脱敏/校验模块 url.go）
│   ├── proto/              # 零反射 Proto3 编解码器（tags 1..46，跳过 5）与严格全字段 JSON
│   ├── collector/          # 纯 Linux /proc + syscall.Statfs 采集器（含 OpenWrt 去重与 vnstat 优雅回退）
│   ├── probe/              # Online4/6 探测 + 三网惰性 DNS TCPing（101 滑窗）
│   ├── geoip/              # 5 源 GeoIP 每小时异步刷新管理器
│   └── transport/          # HTTP/HTTPS、纯 Go SOCKS5、TLS/mTLS、Go 1.24 标准库 HTTP/2 gRPC
├── scripts/                # OpenWrt procd / Padavan 脚本、MT7620 审计脚本、上游 Rust 对比脚本
├── dist/                   # 22 个多架构静态构建产物与 SHA256SUMS.txt
└── docs/                   # 中文实测对比与验收报告及完整原始证据（benchmark_results/）
```

协议关键兼容保证：
1. `StatRequest` 单位完全遵循 `si = false`（内存/Swap 为 KiB，磁盘总计 `hdd_*` 为 MiB，`disks[]` 为字节）。
2. JSON 序列化禁止 `omitempty` 丢字段，`disks` 永远输出数组 `[]`（非 `null`），`sys_info` 精确保留上游拼写 `cpu_vender_id`。
3. 除非指定 `--disable-extra`，每次上报均附带 `sys_info`；所有 64 位原子计数器严格使用 `sync/atomic.Uint64`/`Int64` 保证 32 位 MIPS 对齐安全。
4. HTTP 与 gRPC 双端在首次上报成功后均提取已连上的服务端对端 IP 族兜底标记 `online4`/`online6`，并在初始探测全离线翻转为在线时立即补报一帧。

---

## 9. 常见问题与排障指南（Troubleshooting）

- **Q1：32–64 MB 内存路由器上运行 UPX 版内存偏高或担心 OOM 怎么办？**  
  UPX 会将解压后的二进制常驻在不可回收匿名内存中（实测 Router 版 `RssAnon` 比 Raw 高 `5.86 MiB` / `5,996 KiB`）。若路由器有 USB/TF 存储或 extroot，请直接换用 **Raw 版**（`stat_client-router-linux-mipsle-softfloat`）；同时可降低软内存上限（如 `--mem-limit 6MiB` 或 `4MiB`），极低配设备可追加 `--disable-tupd --disable-extra`。
- **Q2：为什么上游 Rust 客户端在 OpenWrt / BusyBox 上显示 `4294967295` 连接数或进程数（Issue `#361`）？**  
  上游 Rust 依赖调用外部 `/bin/sh -c "ss -t | wc -l"` 与 `ps -ef`/`ps -eLf`，而 BusyBox 默认无 `ss` 且不识别 GNU `ps -ef` 参数，导致释放模式下 `0u32 - 1 = 4294967295`、`0u32 - 2 = 4294967294` 下溢。本客户端直接读取 `/proc/net/{tcp,tcp6,udp,udp6}` 与 `/proc/<pid>/status`，零外部命令调用，彻底消除该问题。
- **Q3：精简固件没有 `/etc/ssl/certs/ca-certificates.crt`，HTTPS / `grpcs://` 会报错吗？**  
  使用 **Router 版** 即可开箱即用：当系统证书库为空或缺失时，会自动回退至内嵌的 144 个 Mozilla 根证书。若是自签名私有证书，请使用 `--ca-cert /path/to/ca.pem`；测试环境也可使用 `-k`。
- **Q4：路由器重启后动态 Group 模式出现重复节点怎么办？**  
  这是因为 `sys_id` 存放在易失内存盘（如 `/tmp`）中导致重启重新生成。OpenWrt 请确认 `--sys-id-file /etc/stat_client_sys_id`；Padavan 请使用 `--sys-id-file /etc/storage/stat_client_sys_id` 并在生成后执行 `mtd_storage.sh save`。
- **Q5：国内路由器无法访问 `ipv4.google.com:80`，会被面板误判离线吗？**  
  不会。只要客户端能连上你的 `stat_server`（无论是 HTTP 还是 gRPC），都会自动按实际连接的服务端对端 IP 族将 `online4` 或 `online6` 置为 `true`；也可直接指定 `-o 1`（强制 IPv4 在线）或自定义 `--ipv4-addr`。
- **Q6：OpenWrt 磁盘容量翻倍或漏掉某个挂载分区怎么办？**  
  Router 版已内置 OpenWrt `/`（`overlay`）+ `/overlay` + `/rom` 去重逻辑（实测主机 `overlay /` + `ext4 /overlay` 准确计为 `1×`，而无去重追加 `+overlay` 会翻倍至 `2×`）。如需增加额外文件系统，使用 `--include-fs +ntfs3` 追加，或 `--include-fs overlay,ext4` 精确覆盖。
- **Q7：路由器网卡流量重复统计（如同时计入 `eth0`、`eth0.2`、`br-lan`、`pppoe-wan`）？**  
  使用精确白名单 `-i pppoe-wan` 或 `-i eth0.2` 仅统计目标 WAN 口流量（`-i` 非空时会自动忽略 `-e`）。
- **Q8：自行编译上游 `ServerStatus-Rust` `master` 分支服务端开启 JWT 或 `grpc_tls=1/2` 时崩溃（Issue `#347`）？**  
  上游 `master`（`255ff33`）同时引入了 `ring` 与 `aws-lc-rs` 却未调用 `CryptoProvider::install_default()`，在调用 `/api/admin/authorize` 或启用 `grpc_tls=1/2` 时会触发 `SIGABRT`（`exit 134`）。建议生产服务端使用上游官方 `v1.8.1` 发布版（其 Protobuf 协议与 `master` 逐字节一致）或等待上游修复该 Issue。

---

## 10. 详尽中文实测对比与验收报告

完整的上游 Rust MT7620 交叉编译实证记录、MT7620 百万指令零 COP1 深度体检、Go 双版本 vs 真实未修改上游 Rust 客户端在真实 `stat_server` 上的 6 维度同服实测对比数据，请查阅：

- **[`docs/COMPARISON_AND_ACCEPTANCE_REPORT.md`](./docs/COMPARISON_AND_ACCEPTANCE_REPORT.md)**
- 一键复现全部对比实验：`make compare`（即 `./scripts/benchmark_compare.sh`，原始 JSON/HTML/日志证据落盘至 [`docs/benchmark_results/`](./docs/benchmark_results/)）。
