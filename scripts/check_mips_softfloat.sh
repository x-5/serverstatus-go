#!/bin/sh
# Automated MT7620 (MIPS32r2 LSB, no-FPU) Static & Zero-COP1 Binary Auditor
# Usage:
#   ./scripts/check_mips_softfloat.sh [binary ...]
# Defaults to auditing all 4 MT7620 binaries under <repo_root>/dist/.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

READELF_BIN="${READELF_BIN:-mipsel-linux-gnu-readelf}"
OBJDUMP_BIN="${OBJDUMP_BIN:-mipsel-linux-gnu-objdump}"
UPX_BIN="${UPX_BIN:-upx}"
MIN_INSNS="${MIN_INSNS:-1000}"

if [ -n "${QEMU_BIN:-}" ]; then
	_qemu_candidate=$(command -v "$QEMU_BIN" 2>/dev/null || printf '%s' "$QEMU_BIN")
elif command -v qemu-mipsel >/dev/null 2>&1; then
	_qemu_candidate=$(command -v qemu-mipsel)
elif command -v qemu-mipsel-static >/dev/null 2>&1; then
	_qemu_candidate=$(command -v qemu-mipsel-static)
else
	_qemu_candidate=""
fi

WORK_DIR=""
cleanup() {
	_rc=$?
	if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
		rm -rf "$WORK_DIR"
	fi
	exit "$_rc"
}
trap cleanup EXIT INT TERM

fail() {
	printf '  [FAIL] %s\n' "$1" >&2
	return 1
}

pass() {
	printf '  [PASS] %s\n' "$1"
}

check_tool() {
	if ! command -v "$1" >/dev/null 2>&1; then
		printf 'ERROR: required tool not found in PATH: %s\n' "$1" >&2
		exit 1
	fi
}

check_tool "$READELF_BIN"
check_tool "$OBJDUMP_BIN"
check_tool awk
check_tool grep
check_tool stat

if [ -z "$_qemu_candidate" ] || [ ! -f "$_qemu_candidate" ] || [ ! -x "$_qemu_candidate" ]; then
	printf 'ERROR: qemu-mipsel (or qemu-mipsel-static) not found (QEMU_BIN=%s)\n' "${_qemu_candidate:-unset}" >&2
	exit 1
fi
case "$_qemu_candidate" in
	/*) ;;
	*/*)
		_qemu_candidate="$(CDPATH='' cd -- "$(dirname -- "$_qemu_candidate")" && pwd)/$(basename -- "$_qemu_candidate")"
		;;
esac
QEMU_BIN="$_qemu_candidate"

# Select a strict no-FPU MIPS CPU model from qemu-mipsel -cpu help (24KEc -> 24Kc -> M14Kc -> 4KEc)
QEMU_CPU_HELP=$("$QEMU_BIN" -cpu help 2>&1 || true)
CPU_MODEL=""
for _cand in 24KEc 24Kc M14Kc 4KEc; do
	if printf '%s\n' "$QEMU_CPU_HELP" | awk -v c="$_cand" '{
		for (i = 1; i <= NF; i++) {
			tok = $i
			gsub(/[^A-Za-z0-9._-]/, "", tok)
			if (tok == c) { found = 1; exit }
		}
	} END { exit (found ? 0 : 1) }'; then
		CPU_MODEL="$_cand"
		break
	fi
done

if [ -z "$CPU_MODEL" ]; then
	printf 'ERROR: could not find a no-FPU MIPS CPU model (24KEc/24Kc/M14Kc/4KEc) in %s -cpu help\n' "$QEMU_BIN" >&2
	exit 1
fi

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/check_mips.XXXXXX")
chmod 700 "$WORK_DIR"

if [ $# -eq 0 ]; then
	set -- \
		"$REPO_ROOT/dist/stat_client-router-linux-mipsle-softfloat" \
		"$REPO_ROOT/dist/stat_client-general-linux-mipsle-softfloat" \
		"$REPO_ROOT/dist/stat_client-router-linux-mipsle-softfloat-upx" \
		"$REPO_ROOT/dist/stat_client-general-linux-mipsle-softfloat-upx"
fi

printf '=== MT7620 Soft-Float Binary Audit ===\n'
printf 'Tools: readelf=%s objdump=%s qemu=%s (-cpu %s) min_insns=%s\n' \
	"$READELF_BIN" "$OBJDUMP_BIN" "$QEMU_BIN" "$CPU_MODEL" "$MIN_INSNS"

TOTAL_BINARIES=0
FAILED_BINARIES=0
IDX=0

audit_one() {
	_bin="$1"
	_idx="$2"
	_bin_failed=0

	printf '\n[%s] Auditing: %s\n' "$_idx" "$_bin"

	if [ ! -f "$_bin" ] || [ ! -x "$_bin" ]; then
		fail "File does not exist or is not executable: $_bin" || true
		return 1
	fi
	_bin="$(CDPATH='' cd -- "$(dirname -- "$_bin")" && pwd)/$(basename -- "$_bin")"

	_size=$(stat -c '%s' "$_bin")
	_size_mib=$(awk -v b="$_size" 'BEGIN { printf "%.2f", b / 1048576 }')
	_is_upx=0
	if grep -aFq "UPX!" "$_bin"; then
		_is_upx=1
	fi
	printf '  Info: size=%s bytes (%s MiB), packed_upx=%s\n' "$_size" "$_size_mib" "$_is_upx"

	# 1. ELF Header Audit
	_hdr=$("$READELF_BIN" -h "$_bin" 2>&1) || {
		fail "readelf -h failed" || true
		return 1
	}

	if printf '%s\n' "$_hdr" | grep -q 'Class:[[:space:]]*ELF32' \
		&& printf '%s\n' "$_hdr" | grep -q 'Data:[[:space:]]*.*little endian' \
		&& printf '%s\n' "$_hdr" | grep -q 'Machine:[[:space:]]*.*MIPS'; then
		pass "ELF header: ELF32 little-endian MIPS"
	else
		fail "ELF header mismatch (expected ELF32 little-endian MIPS)" || true
		_bin_failed=1
	fi

	_flags_line=$(printf '%s\n' "$_hdr" | awk '/^[[:space:]]*Flags:/ { print; exit }')
	_flags_hex=$(printf '%s\n' "$_flags_line" | awk '{ sub(/,$/, "", $2); print tolower($2) }')
	if printf '%s\n' "$_flags_hex" | awk '
		function hexval(ch) {
			return index("0123456789abcdef", ch) - 1
		}
		{
			s = $1
			sub(/^0x/, "", s)
			if (s !~ /^[0-9a-f]+$/ || length(s) > 8) exit 1
			while (length(s) < 8) s = "0" s
			n1 = substr(s, 1, 1) # EF_MIPS_ARCH (0xF0000000): 0=MIPS1, 1=MIPS2, 5=MIPS32, 7=MIPS32R2
			n2 = hexval(substr(s, 2, 1)) # 0x04000000=M16, 0x02000000=MICROMIPS
			n5 = substr(s, 5, 1) # EF_MIPS_ABI (0x0000F000): 0 or 1=O32
			n6 = hexval(substr(s, 6, 1)) # 0x00000400=NAN2008, 0x00000200=FP64
			if (n1 != "0" && n1 != "1" && n1 != "5" && n1 != "7") exit 2
			if (int(n2 / 2) % 2 != 0 || int(n2 / 4) % 2 != 0) exit 3
			if (n5 != "0" && n5 != "1") exit 4
			if (int(n6 / 2) % 2 != 0 || int(n6 / 4) % 2 != 0) exit 5
			exit 0
		}
	'; then
		pass "MIPS e_flags valid for MT7620: $_flags_line"
	else
		fail "Incompatible MIPS e_flags (rejected FP64/NAN2008/MIPS16/microMIPS/MIPS32r6/non-O32): $_flags_line" || true
		_bin_failed=1
	fi

	# 2. Static Linking Program Header Audit
	_phdrs=$("$READELF_BIN" -l "$_bin" 2>&1) || {
		fail "readelf -l failed" || true
		return 1
	}

	if printf '%s\n' "$_phdrs" | awk '$1 == "LOAD" { c++ } END { exit (c > 0 ? 0 : 1) }'; then
		pass "PT_LOAD present"
	else
		fail "PT_LOAD missing" || true
		_bin_failed=1
	fi

	if printf '%s\n' "$_phdrs" | awk '$1 == "INTERP" { f=1 } END { exit f }'; then
		pass "PT_INTERP absent (100% static)"
	else
		fail "PT_INTERP present (binary is dynamically linked)" || true
		_bin_failed=1
	fi

	if [ "$_is_upx" -eq 0 ]; then
		if printf '%s\n' "$_phdrs" | awk '$1 == "DYNAMIC" { f=1 } END { exit f }'; then
			pass "PT_DYNAMIC absent on raw binary"
		else
			fail "PT_DYNAMIC present on raw binary" || true
			_bin_failed=1
		fi

		# 3. MIPS ABI Attributes Audit (Raw only)
		_abiflags=$("$READELF_BIN" -A "$_bin" 2>&1 || true)
		if printf '%s\n' "$_abiflags" | grep -Eq '(FP ABI|Tag_GNU_MIPS_ABI_FP):[[:space:]]*Soft float' \
			&& ! printf '%s\n' "$_abiflags" | grep -Eq '(Hard float|Double-precision|Single-precision|FP64)'; then
			pass "MIPS ABI flags confirm Soft float (zero hard-float ABI)"
		else
			fail "MIPS ABI flags did not confirm pure Soft float" || true
			_bin_failed=1
		fi

		# 4. Full Disassembly Zero-COP1 & Zero-FPU-Register Audit (Raw only)
		if ! "$OBJDUMP_BIN" -f "$_bin" >/dev/null 2>&1; then
			fail "objdump -f failed on $_bin" || true
			_bin_failed=1
		else
			_rc_file="$WORK_DIR/objdump_${_idx}.rc"
			_scan_out="$WORK_DIR/objdump_${_idx}.out"
			_awk_rc=0
			{
				"$OBJDUMP_BIN" -d "$_bin"
				printf '%s\n' "$?" > "$_rc_file"
			} | awk -v min_insns="$MIN_INSNS" '
				BEGIN {
					total = 0
					violations = 0
					cop1_re = "^(([ls][wd]x?c1)|([ls]uxc1)|([ls]\\.[sd])|(d?m[ft]h?c1)|(c[ft]c1)|(bc1([ft]l?|eqz|nez))|(mov[ft])|(mov[ftnz]?\\.(s|d|ps))|((add|sub|mul|div|sqrt|abs|neg|recip|rsqrt|n?m(add|sub))\\.(s|d|ps))|((round|trunc|ceil|floor)\\.[wl]\\.[sd])|(cvt\\.([sdlw]|ps)\\.([sdlw]|ps|pu|pl))|((pll|plu|pul|puu|alnv)\\.ps)|(c\\.(f|un|eq|ueq|olt|ult|ole|ule|sf|ngle|seq|ngl|lt|nge|le|ngt)\\.(s|d|ps)))$"
					fpu_reg_re = "(^|[,(])\\$f([0-9]|[12][0-9]|3[01]|cc[0-7])($|[,)])"
				}
				/^[[:space:]]*[0-9a-fA-F]+:[[:space:]]+[0-9a-fA-F]{8}[[:space:]]+[a-zA-Z][a-zA-Z0-9._]*/ {
					total++
					m = tolower($3)
					bad = 0
					if (m ~ cop1_re) {
						bad = 1
					} else if (NF >= 4) {
						op = $4
						sub(/#.*/, "", op)
						sub(/<.*/, "", op)
						if (op ~ fpu_reg_re) {
							bad = 1
						}
					}
					if (bad) {
						violations++
						if (violations <= 20) {
							print "VIOLATION: " $0
						}
					}
				}
				END {
					printf "total_instructions=%d cop1_violations=%d\n", total, violations
					if (total < min_insns) exit 2
					if (violations > 0) exit 3
					exit 0
				}
			' > "$_scan_out" || _awk_rc=$?
			_obj_rc=$(cat "$_rc_file" 2>/dev/null || printf '1')
			_summary_line=$(tail -n 1 "$_scan_out" 2>/dev/null || printf 'no output')

			if [ "$_obj_rc" -eq 0 ] && [ "$_awk_rc" -eq 0 ]; then
				pass "Full objdump -d scan clean: $_summary_line"
			else
				cat "$_scan_out" >&2 || true
				fail "Full objdump -d COP1 audit failed (objdump_rc=$_obj_rc, awk_rc=$_awk_rc, $_summary_line)" || true
				_bin_failed=1
			fi
		fi
	else
		# UPX-specific integrity and shrinkage checks (fail-closed if UPX_BIN is missing)
		_upx_resolved=$(command -v "$UPX_BIN" 2>/dev/null || printf '%s' "$UPX_BIN")
		if [ -z "$_upx_resolved" ] || [ ! -f "$_upx_resolved" ] || [ ! -x "$_upx_resolved" ]; then
			fail "UPX tool not found or not executable ($UPX_BIN); cannot verify UPX-packed binary integrity" || true
			_bin_failed=1
		elif (unset UPX; "$_upx_resolved" -t -q "$_bin" >/dev/null 2>&1); then
			pass "UPX integrity check passed (upx -t)"
		else
			fail "UPX integrity check failed (upx -t)" || true
			_bin_failed=1
		fi

		_raw_sibling="${_bin%-upx}"
		if [ "$_raw_sibling" != "$_bin" ] && [ -f "$_raw_sibling" ]; then
			_raw_size=$(stat -c '%s' "$_raw_sibling")
			if [ "$_size" -lt "$_raw_size" ]; then
				_ratio=$(awk -v u="$_size" -v r="$_raw_size" 'BEGIN { printf "%.2f%%", (u * 100.0) / r }')
				pass "UPX shrinkage verified: ${_size} B < ${_raw_size} B (${_ratio} of raw)"
			else
				fail "UPX binary is not smaller than raw sibling (${_size} B >= ${_raw_size} B)" || true
				_bin_failed=1
			fi
		fi
	fi

	# 5. Live qemu-mipsel No-FPU Execution Audit (BOTH Raw & UPX)
	_crash_re='panic:|runtime error:|fatal error:|uncaught target signal|Illegal instruction|SIGILL|SIGFPE|SIGSEGV'

	_ver_out="$WORK_DIR/version_${_idx}.out"
	_ver_rc=0
	(cd "$WORK_DIR" && "$QEMU_BIN" -cpu "$CPU_MODEL" "$_bin" --version) > "$_ver_out" 2>&1 || _ver_rc=$?
	if [ "$_ver_rc" -eq 0 ] \
		&& ! grep -Eq "$_crash_re" "$_ver_out" \
		&& grep -Fq "linux/mipsle" "$_ver_out"; then
		_ed_ok=1
		case "$(basename "$_bin")" in
			*-router-*)
				grep -Fq "edition=router" "$_ver_out" || _ed_ok=0
				;;
			*-general-*)
				grep -Fq "edition=general" "$_ver_out" || _ed_ok=0
				;;
		esac
		if [ "$_ed_ok" -eq 1 ]; then
			_first_ver=$(head -n 1 "$_ver_out")
			pass "QEMU (-cpu $CPU_MODEL) --version OK: $_first_ver"
		else
			cat "$_ver_out" >&2 || true
			fail "QEMU --version edition mismatch for $(basename "$_bin")" || true
			_bin_failed=1
		fi
	else
		cat "$_ver_out" >&2 || true
		fail "QEMU (-cpu $CPU_MODEL) --version failed (rc=$_ver_rc)" || true
		_bin_failed=1
	fi

	_sys_out="$WORK_DIR/sysinfo_${_idx}.out"
	_sys_id_file="$WORK_DIR/sys_id_${_idx}"
	_sys_rc=0
	(cd "$WORK_DIR" && "$QEMU_BIN" -cpu "$CPU_MODEL" "$_bin" --sys-info --sys-id-file "$_sys_id_file") > "$_sys_out" 2>&1 || _sys_rc=$?
	if [ "$_sys_rc" -eq 0 ] \
		&& ! grep -Eq "$_crash_re" "$_sys_out" \
		&& grep -Eiq 'OS Arch.*mips' "$_sys_out" \
		&& grep -Eq '[0-9a-f]{32}' "$_sys_out" \
		&& [ -s "$_sys_id_file" ]; then
		_sid=$(tr -d '\r\n' < "$_sys_id_file")
		pass "QEMU (-cpu $CPU_MODEL) --sys-info OK (OS Arch=mips, sys_id=$_sid)"
	else
		cat "$_sys_out" >&2 || true
		fail "QEMU (-cpu $CPU_MODEL) --sys-info failed (rc=$_sys_rc)" || true
		_bin_failed=1
	fi

	return "$_bin_failed"
}

for _target in "$@"; do
	IDX=$((IDX + 1))
	TOTAL_BINARIES=$((TOTAL_BINARIES + 1))
	if ! audit_one "$_target" "$IDX"; then
		FAILED_BINARIES=$((FAILED_BINARIES + 1))
	fi
done

printf '\n=== Audit Summary: %s/%s binaries PASSED ===\n' "$((TOTAL_BINARIES - FAILED_BINARIES))" "$TOTAL_BINARIES"
if [ "$FAILED_BINARIES" -ne 0 ]; then
	exit 1
fi
exit 0
