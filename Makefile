# stat_client_go — Multi-Architecture Static Build & Verification Makefile
# Editions:
#   - router  (-tags router): OpenWrt/Padavan Router Edition (MT7620 focus)
#   - general (default)     : General Linux Edition (stdlib-only)

GO          ?= go
UPX_BIN     ?= upx
unexport UPX
DIST_DIR    ?= dist
PKG         := ./cmd/stat_client
BIN_PREFIX  := stat_client

# NOTE: Never embed "router" or "general" in VERSION or COMMIT (strict edition identity).
VERSION     ?= 1.8.2-go
ifndef COMMIT
COMMIT      := $(shell git rev-parse --short HEAD 2>/dev/null || echo nogit)
endif
ifndef BUILD_TIME
BUILD_TIME  := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
endif

GO_ENV      := CGO_ENABLED=0 GOTOOLCHAIN=local
LDFLAGS     := -s -w -X main.Version=$(VERSION) -X main.Commit=$(COMMIT) -X main.BuildTime=$(BUILD_TIME)
BUILD_FLAGS := -trimpath -ldflags "$(LDFLAGS)"
ROUTER_TAGS := -tags router

SUBMAKE     := $(MAKE) --no-print-directory VERSION="$(VERSION)" COMMIT="$(COMMIT)" BUILD_TIME="$(BUILD_TIME)" DIST_DIR="$(DIST_DIR)" GO="$(GO)" UPX_BIN="$(UPX_BIN)"

# $(1)=edition (router|general)  $(2)=suffix  $(3)=goarch  $(4)=extra_env  $(5)=extra_go_flags
define build_bin
	@mkdir -p "$(DIST_DIR)"
	@echo "[BUILD] $(BIN_PREFIX)-$(1)-$(2)"
	@$(GO_ENV) GOOS=linux GOARCH=$(3) $(4) $(GO) build $(BUILD_FLAGS) $(5) -o "$(DIST_DIR)/$(BIN_PREFIX)-$(1)-$(2)" $(PKG)
	@chmod 0755 "$(DIST_DIR)/$(BIN_PREFIX)-$(1)-$(2)"
endef

# $(1)=src_basename (inside $(DIST_DIR))
define pack_upx
	@test -x "$(DIST_DIR)/$(1)" || { echo "ERROR: missing raw binary $(DIST_DIR)/$(1); build it first" >&2; exit 1; }
	@echo "[UPX]   $(1)-upx"
	@rm -f "$(DIST_DIR)/$(1)-upx.tmp"
	@$(UPX_BIN) -q --best --lzma -o "$(DIST_DIR)/$(1)-upx.tmp" "$(DIST_DIR)/$(1)"
	@chmod 0755 "$(DIST_DIR)/$(1)-upx.tmp"
	@mv -f "$(DIST_DIR)/$(1)-upx.tmp" "$(DIST_DIR)/$(1)-upx"
endef

ROUTER_ARCH_TARGETS := \
	router-linux-mipsle-softfloat \
	router-linux-mips-softfloat \
	router-linux-mips64le-softfloat \
	router-linux-armv5 \
	router-linux-armv7 \
	router-linux-arm64 \
	router-linux-amd64 \
	router-linux-386 \
	router-linux-riscv64

GENERAL_ARCH_TARGETS := \
	general-linux-mipsle-softfloat \
	general-linux-mips-softfloat \
	general-linux-mips64le-softfloat \
	general-linux-armv5 \
	general-linux-armv7 \
	general-linux-arm64 \
	general-linux-amd64 \
	general-linux-386 \
	general-linux-riscv64

UPX_TARGETS := \
	upx-router-mipsle \
	upx-general-mipsle \
	upx-router-amd64 \
	upx-general-amd64

.PHONY: all build-all build-router build-general build-mt7620 upx checksums \
	audit-mips test test-router compare clean help \
	$(ROUTER_ARCH_TARGETS) $(GENERAL_ARCH_TARGETS) $(UPX_TARGETS)

all: build-all

# Parallel-safe 3-stage pipeline: Raw (18) -> UPX (4) -> SHA256SUMS.txt (22)
build-all:
	+@$(SUBMAKE) build-router build-general
	+@$(SUBMAKE) upx
	+@$(SUBMAKE) checksums

build-router: $(ROUTER_ARCH_TARGETS)

build-general: $(GENERAL_ARCH_TARGETS)

# Fast MT7620-focused build: Router & General mipsle softfloat (Raw + UPX)
build-mt7620:
	+@$(SUBMAKE) router-linux-mipsle-softfloat general-linux-mipsle-softfloat
	+@$(SUBMAKE) upx-router-mipsle upx-general-mipsle

# --- Router Edition (-tags router) ---
router-linux-mipsle-softfloat:
	$(call build_bin,router,linux-mipsle-softfloat,mipsle,GOMIPS=softfloat,$(ROUTER_TAGS))

router-linux-mips-softfloat:
	$(call build_bin,router,linux-mips-softfloat,mips,GOMIPS=softfloat,$(ROUTER_TAGS))

router-linux-mips64le-softfloat:
	$(call build_bin,router,linux-mips64le-softfloat,mips64le,GOMIPS64=softfloat,$(ROUTER_TAGS))

router-linux-armv5:
	$(call build_bin,router,linux-armv5,arm,GOARM=5,$(ROUTER_TAGS))

router-linux-armv7:
	$(call build_bin,router,linux-armv7,arm,GOARM=7,$(ROUTER_TAGS))

router-linux-arm64:
	$(call build_bin,router,linux-arm64,arm64,,$(ROUTER_TAGS))

router-linux-amd64:
	$(call build_bin,router,linux-amd64,amd64,,$(ROUTER_TAGS))

router-linux-386:
	$(call build_bin,router,linux-386,386,,$(ROUTER_TAGS))

router-linux-riscv64:
	$(call build_bin,router,linux-riscv64,riscv64,,$(ROUTER_TAGS))

# --- General Linux Edition (default !router, stdlib-only) ---
general-linux-mipsle-softfloat:
	$(call build_bin,general,linux-mipsle-softfloat,mipsle,GOMIPS=softfloat,)

general-linux-mips-softfloat:
	$(call build_bin,general,linux-mips-softfloat,mips,GOMIPS=softfloat,)

general-linux-mips64le-softfloat:
	$(call build_bin,general,linux-mips64le-softfloat,mips64le,GOMIPS64=softfloat,)

general-linux-armv5:
	$(call build_bin,general,linux-armv5,arm,GOARM=5,)

general-linux-armv7:
	$(call build_bin,general,linux-armv7,arm,GOARM=7,)

general-linux-arm64:
	$(call build_bin,general,linux-arm64,arm64,,)

general-linux-amd64:
	$(call build_bin,general,linux-amd64,amd64,,)

general-linux-386:
	$(call build_bin,general,linux-386,386,,)

general-linux-riscv64:
	$(call build_bin,general,linux-riscv64,riscv64,,)

# --- UPX Compression (Non-destructive copies via -o) ---
upx: $(UPX_TARGETS)

upx-router-mipsle:
	$(call pack_upx,$(BIN_PREFIX)-router-linux-mipsle-softfloat)

upx-general-mipsle:
	$(call pack_upx,$(BIN_PREFIX)-general-linux-mipsle-softfloat)

upx-router-amd64:
	$(call pack_upx,$(BIN_PREFIX)-router-linux-amd64)

upx-general-amd64:
	$(call pack_upx,$(BIN_PREFIX)-general-linux-amd64)

# --- Checksums (Relative basenames inside $(DIST_DIR)) ---
checksums:
	@test -d "$(DIST_DIR)" || { echo "ERROR: $(DIST_DIR) does not exist; build binaries first" >&2; exit 1; }
	@echo "[SHA256] $(DIST_DIR)/SHA256SUMS.txt"
	@cd "$(DIST_DIR)" && set -- $(BIN_PREFIX)-* && \
		test -f "$$1" || { echo "ERROR: no $(BIN_PREFIX)-* binaries found in $(DIST_DIR)" >&2; exit 1; } && \
		LC_ALL=C sha256sum $(BIN_PREFIX)-* > SHA256SUMS.txt && \
		sha256sum -c --quiet SHA256SUMS.txt

# --- MT7620 Binary Audit (ELF/Static/Soft-Float/Zero-COP1/QEMU 24KEc) ---
audit-mips:
	@./scripts/check_mips_softfloat.sh \
		"$(DIST_DIR)/$(BIN_PREFIX)-router-linux-mipsle-softfloat" \
		"$(DIST_DIR)/$(BIN_PREFIX)-general-linux-mipsle-softfloat" \
		"$(DIST_DIR)/$(BIN_PREFIX)-router-linux-mipsle-softfloat-upx" \
		"$(DIST_DIR)/$(BIN_PREFIX)-general-linux-mipsle-softfloat-upx"

# --- Unit & Integration Tests (Both Editions with -race) ---
test:
	GOTOOLCHAIN=local $(GO) test -race -count=1 ./...

test-router:
	GOTOOLCHAIN=local $(GO) test -race -count=1 $(ROUTER_TAGS) ./...

# --- Side-by-Side Upstream Rust Comparison Harness ---
compare:
	@./scripts/benchmark_compare.sh --dist-dir "$(DIST_DIR)"

clean:
	rm -rf "$(DIST_DIR)"

help:
	@printf '%s\n' \
		'stat_client_go Makefile targets:' \
		'  all / build-all  Build all 18 raw static binaries (router+general), 4 UPX copies, and dist/SHA256SUMS.txt' \
		'  build-router     Build all 9 raw OpenWrt/Padavan Router Edition (-tags router) binaries' \
		'  build-general    Build all 9 raw General Linux Edition (stdlib-only) binaries' \
		'  build-mt7620     Build MT7620 linux-mipsle-softfloat Raw + UPX for both editions' \
		'  upx              Pack UPX (--best --lzma) copies for mipsle-softfloat and amd64 (both editions)' \
		'  checksums        Generate and verify dist/SHA256SUMS.txt' \
		'  audit-mips       Audit MT7620 binaries (ELF, static, soft-float, 0 COP1, qemu-mipsel -cpu 24KEc)' \
		'  test             Run Go test suite (-race) for General Edition' \
		'  test-router      Run Go test suite (-race) for Router Edition (-tags router)' \
		'  compare          Run reproducible Go vs upstream Rust side-by-side comparison harness' \
		'  clean            Remove dist/ artifacts' \
		'' \
		'Overridable variables: VERSION=$(VERSION) COMMIT=$(COMMIT) BUILD_TIME=$(BUILD_TIME) DIST_DIR=$(DIST_DIR)'
