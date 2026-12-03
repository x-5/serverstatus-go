"""Pure-Python ELF32/ELF64 static & MIPS32r2 parser, OBJDUMP zero-COP1 scanner, script & SHA256 auditor."""

from __future__ import annotations

import hashlib
import os
import re
import struct
from dataclasses import dataclass
from typing import Optional, Sequence

from .config import MissingBinaryError
from .process import run_cli

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

ET_EXEC = 2
ET_DYN = 3

EM_386 = 3
EM_MIPS = 8
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3

SHT_MIPS_ABIFLAGS = 0x7000002A

# MIPS e_flags constants (from /usr/include/elf.h)
EF_MIPS_ARCH = 0xF0000000
EF_MIPS_ARCH_1 = 0x00000000
EF_MIPS_ARCH_2 = 0x10000000
EF_MIPS_ARCH_32 = 0x50000000
EF_MIPS_ARCH_32R2 = 0x70000000
EF_MIPS_ARCH_64 = 0x60000000
EF_MIPS_ARCH_64R2 = 0x80000000
EF_MIPS_ARCH_32R6 = 0x90000000
EF_MIPS_ARCH_64R6 = 0xA0000000

EF_MIPS_ABI = 0x0000F000
EF_MIPS_ABI_O32 = 0x00001000

EF_MIPS_FP64 = 0x00000200
EF_MIPS_NAN2008 = 0x00000400
EF_MIPS_ARCH_ASE_M16 = 0x04000000
EF_MIPS_ARCH_ASE_MICROMIPS = 0x02000000

ALLOWED_MIPS32_ARCH_FLAGS = {
    EF_MIPS_ARCH_1,
    EF_MIPS_ARCH_2,
    EF_MIPS_ARCH_32,
    EF_MIPS_ARCH_32R2,
}

# Val_GNU_MIPS_ABI_FP_*: 0=ANY, 3=SOFT; hard-float values are 1,2,5,6,7
ALLOWED_MIPS_SOFT_FP_ABIS = {0, 3}

# Line-anchored MIPS instruction regex matching ONLY decoded objdump instruction lines
MIPS_INSN_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+([a-zA-Z][a-zA-Z0-9._]*)(?:\s+(.*))?$"
)

# Comprehensive MIPS COP1 / hardware FPU mnemonic matcher
MIPS_COP1_MNEMONIC_RE = re.compile(
    r"^(?:"
    r"(?:l|s)[wd]x?c1|"                # lwc1, swc1, ldc1, sdc1, lwxc1, swxc1, ldxc1, sdxc1
    r"(?:l|s)uxc1|"                    # luxc1, suxc1
    r"[ls]\.[sd]|"                     # l.s, l.d, s.s, s.d (objdump aliases)
    r"d?m[ft]h?c1|"                    # mfc1, mtc1, mfhc1, mthc1, dmfc1, dmtc1
    r"c[ft]c1|"                        # cfc1, ctc1
    r"bc1(?:[ft]l?|eqz|nez)|"          # bc1t, bc1f, bc1tl, bc1fl, bc1eqz, bc1nez
    r"mov[ft]|"                        # movf, movt (reads COP1 FCSR cc)
    r"mov[ftnz]?\.(?:s|d|ps)|"         # mov.s/d/ps, movf/t/n/z.s/d/ps
    r"(?:add|sub|mul|div|sqrt|abs|neg|recip|rsqrt|n?m(?:add|sub))\.(?:s|d|ps)|"
    r"(?:round|trunc|ceil|floor)\.[wl]\.[sd]|"
    r"cvt\.(?:[sdlw]|ps)\.(?:[sdlw]|ps|pu|pl)|"
    r"(?:pll|plu|pul|puu|alnv)\.ps|"
    r"c\.(?:f|un|eq|ueq|olt|ult|ole|ule|sf|ngle|seq|ngl|lt|nge|le|ngt)\.(?:s|d|ps)"
    r")$",
    re.IGNORECASE,
)


class ElfAuditError(AssertionError):
    """Raised when an ELF binary, COP1 audit, checksum, or script fails verification."""


@dataclass(frozen=True)
class ArchSpec:
    """Expected ELF properties for a deliverable target architecture."""

    suffix: str
    ei_class: int
    ei_data: int
    e_machine: int
    is_upx: bool = False
    is_mips32_softfloat: bool = False


MULTI_ARCH_SPECS: tuple[ArchSpec, ...] = (
    ArchSpec("linux-mipsle-softfloat", ELFCLASS32, ELFDATA2LSB, EM_MIPS, is_upx=False, is_mips32_softfloat=True),
    ArchSpec("linux-mipsle-softfloat-upx", ELFCLASS32, ELFDATA2LSB, EM_MIPS, is_upx=True, is_mips32_softfloat=True),
    ArchSpec("linux-mips-softfloat", ELFCLASS32, ELFDATA2MSB, EM_MIPS, is_upx=False, is_mips32_softfloat=True),
    ArchSpec("linux-mips64le-softfloat", ELFCLASS64, ELFDATA2LSB, EM_MIPS, is_upx=False, is_mips32_softfloat=False),
    ArchSpec("linux-armv5", ELFCLASS32, ELFDATA2LSB, EM_ARM),
    ArchSpec("linux-armv7", ELFCLASS32, ELFDATA2LSB, EM_ARM),
    ArchSpec("linux-arm64", ELFCLASS64, ELFDATA2LSB, EM_AARCH64),
    ArchSpec("linux-amd64", ELFCLASS64, ELFDATA2LSB, EM_X86_64),
    ArchSpec("linux-386", ELFCLASS32, ELFDATA2LSB, EM_386),
    ArchSpec("linux-riscv64", ELFCLASS64, ELFDATA2LSB, EM_RISCV),
)


@dataclass(frozen=True)
class ElfInfo:
    """Parsed ELF header, program header types, UPX marker, and optional MIPS ABI flags."""

    ei_class: int
    ei_data: int
    e_type: int
    e_machine: int
    e_flags: int
    ph_types: tuple[int, ...]
    has_upx_marker: bool
    mips_fp_abi: Optional[int]
    size_bytes: int

    @property
    def has_pt_load(self) -> bool:
        return PT_LOAD in self.ph_types

    @property
    def has_pt_interp(self) -> bool:
        return PT_INTERP in self.ph_types

    @property
    def has_pt_dynamic(self) -> bool:
        return PT_DYNAMIC in self.ph_types

    @property
    def is_pure_static(self) -> bool:
        return self.has_pt_load and not self.has_pt_interp and not self.has_pt_dynamic


def parse_elf_bytes(data: bytes) -> ElfInfo:
    """Parse ELF32/ELF64 LSB/MSB header, program headers, UPX marker, and .MIPS.abiflags."""
    if len(data) < 52:
        raise ElfAuditError(f"File too small to be ELF ({len(data)} bytes)")
    if data[:4] != ELF_MAGIC:
        raise ElfAuditError(f"Invalid ELF magic: {data[:4]!r}")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (ELFCLASS32, ELFCLASS64):
        raise ElfAuditError(f"Invalid ELF EI_CLASS: {ei_class}")
    if ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
        raise ElfAuditError(f"Invalid ELF EI_DATA: {ei_data}")

    end = "<" if ei_data == ELFDATA2LSB else ">"
    if ei_class == ELFCLASS32:
        if len(data) < 52:
            raise ElfAuditError("Truncated ELF32 header")
        (
            e_type, e_machine, _e_version, _e_entry,
            e_phoff, e_shoff, e_flags, _e_ehsize,
            e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx,
        ) = struct.unpack_from(f"{end}HHIIIIIHHHHHH", data, 16)
        min_phent = 32
        min_shent = 40
    else:
        if len(data) < 64:
            raise ElfAuditError("Truncated ELF64 header")
        (
            e_type, e_machine, _e_version, _e_entry,
            e_phoff, e_shoff, e_flags, _e_ehsize,
            e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx,
        ) = struct.unpack_from(f"{end}HHIQQQIHHHHHH", data, 16)
        min_phent = 56
        min_shent = 64

    if e_phoff == 0 or e_phnum == 0:
        raise ElfAuditError("ELF has no program headers (e_phoff/e_phnum == 0)")
    if e_phentsize < min_phent:
        raise ElfAuditError(f"Invalid e_phentsize={e_phentsize} (min {min_phent})")
    if e_phoff + e_phnum * e_phentsize > len(data):
        raise ElfAuditError("ELF program header table exceeds file bounds")

    ph_types = tuple(
        struct.unpack_from(f"{end}I", data, e_phoff + i * e_phentsize)[0]
        for i in range(e_phnum)
    )

    mips_fp_abi: Optional[int] = None
    if e_machine == EM_MIPS and e_shoff > 0 and e_shnum > 0 and e_shentsize >= min_shent:
        if e_shoff + e_shnum * e_shentsize <= len(data):
            for i in range(e_shnum):
                sh_pos = e_shoff + i * e_shentsize
                sh_type = struct.unpack_from(f"{end}I", data, sh_pos + 4)[0]
                if sh_type == SHT_MIPS_ABIFLAGS:
                    if ei_class == ELFCLASS32:
                        sh_offset, sh_size = struct.unpack_from(f"{end}II", data, sh_pos + 16)
                    else:
                        sh_offset, sh_size = struct.unpack_from(f"{end}QQ", data, sh_pos + 24)
                    if sh_size >= 24 and sh_offset + 24 <= len(data):
                        # Elf_MIPS_ABIFlags_v0: fp_abi is uint8 at offset 7
                        mips_fp_abi = data[sh_offset + 7]
                    break

    return ElfInfo(
        ei_class=ei_class,
        ei_data=ei_data,
        e_type=e_type,
        e_machine=e_machine,
        e_flags=e_flags,
        ph_types=ph_types,
        has_upx_marker=(b"UPX!" in data),
        mips_fp_abi=mips_fp_abi,
        size_bytes=len(data),
    )


def parse_elf(path: str) -> ElfInfo:
    """Read an ELF binary from disk and parse its header/segments."""
    if not os.path.isfile(path):
        raise MissingBinaryError(f"MISSING REQUIRED ELF BINARY: {path!r}")
    with open(path, "rb") as fh:
        data = fh.read()
    return parse_elf_bytes(data)


def assert_elf_matches_arch(info: ElfInfo, spec: ArchSpec, *, label: str = "") -> None:
    """Validate an ElfInfo strictly against expected architecture, static linking, and MIPS soft-float rules."""
    prefix = f"[{label}] " if label else ""
    if info.ei_class != spec.ei_class:
        raise ElfAuditError(
            f"{prefix}EI_CLASS mismatch: got {info.ei_class}, expected {spec.ei_class}"
        )
    if info.ei_data != spec.ei_data:
        raise ElfAuditError(
            f"{prefix}EI_DATA (endianness) mismatch: got {info.ei_data}, expected {spec.ei_data}"
        )
    if info.e_machine != spec.e_machine:
        raise ElfAuditError(
            f"{prefix}e_machine mismatch: got {info.e_machine}, expected {spec.e_machine}"
        )
    if not info.has_pt_load:
        raise ElfAuditError(f"{prefix}Missing PT_LOAD program header")
    if info.has_pt_interp:
        raise ElfAuditError(f"{prefix}Binary is dynamically linked (PT_INTERP present!)")

    if spec.is_upx:
        if not info.has_upx_marker:
            raise ElfAuditError(f"{prefix}Expected UPX! compression marker in UPX binary")
    else:
        if info.has_pt_dynamic:
            raise ElfAuditError(f"{prefix}Raw static binary must NOT contain PT_DYNAMIC")

    if spec.is_mips32_softfloat and not spec.is_upx:
        arch_bits = info.e_flags & EF_MIPS_ARCH
        if arch_bits not in ALLOWED_MIPS32_ARCH_FLAGS:
            raise ElfAuditError(
                f"{prefix}Incompatible MIPS e_flags arch bits 0x{arch_bits:08x} "
                f"(full e_flags=0x{info.e_flags:08x}); expected MIPS1/MIPS2/MIPS32/MIPS32R2"
            )
        if info.e_flags & EF_MIPS_FP64:
            raise ElfAuditError(f"{prefix}Forbidden EF_MIPS_FP64 set in e_flags=0x{info.e_flags:08x}")
        if info.e_flags & EF_MIPS_NAN2008:
            raise ElfAuditError(f"{prefix}Forbidden EF_MIPS_NAN2008 set in e_flags=0x{info.e_flags:08x}")
        if info.e_flags & EF_MIPS_ARCH_ASE_M16:
            raise ElfAuditError(f"{prefix}Forbidden MIPS16 ASE set in e_flags=0x{info.e_flags:08x}")
        if info.e_flags & EF_MIPS_ARCH_ASE_MICROMIPS:
            raise ElfAuditError(f"{prefix}Forbidden microMIPS ASE set in e_flags=0x{info.e_flags:08x}")
        abi_bits = info.e_flags & EF_MIPS_ABI
        if abi_bits != 0 and abi_bits != EF_MIPS_ABI_O32:
            raise ElfAuditError(
                f"{prefix}Unexpected MIPS ABI 0x{abi_bits:08x} (expected O32 0x{EF_MIPS_ABI_O32:08x})"
            )
        if info.mips_fp_abi is not None and info.mips_fp_abi not in ALLOWED_MIPS_SOFT_FP_ABIS:
            raise ElfAuditError(
                f"{prefix}.MIPS.abiflags reports hard-float fp_abi={info.mips_fp_abi} (expected soft-float 3 or ANY 0)"
            )


@dataclass(frozen=True)
class Cop1AuditResult:
    """Result of scanning MIPS disassembly for COP1 / hard-float instructions."""

    total_instructions: int
    violations: tuple[tuple[str, str, str], ...]


def scan_objdump_cop1(
    disasm_text: str,
    *,
    min_instructions: int = 1000,
) -> Cop1AuditResult:
    """Scan objdump -d output strictly on decoded instruction mnemonics for MIPS COP1 instructions."""
    total_insns = 0
    violations: list[tuple[str, str, str]] = []
    for line in disasm_text.splitlines():
        m = MIPS_INSN_LINE_RE.match(line)
        if not m:
            continue
        total_insns += 1
        addr, _opcode, mnemonic = m.group(1), m.group(2), m.group(3)
        if MIPS_COP1_MNEMONIC_RE.match(mnemonic):
            violations.append((addr, mnemonic, line.strip()))
    if total_insns < min_instructions:
        raise ElfAuditError(
            f"Disassembly yielded only {total_insns} MIPS instructions (< minimum {min_instructions}); "
            "refusing vacuous zero-COP1 pass"
        )
    return Cop1AuditResult(total_instructions=total_insns, violations=tuple(violations))


def audit_mips_zero_cop1(
    binary_path: str,
    objdump_bin: str,
    *,
    min_instructions: int = 1000,
) -> Cop1AuditResult:
    """Run objdump -d on a Raw MIPS binary and fail if any COP1 hard-float instruction exists."""
    if not os.path.isfile(binary_path):
        raise MissingBinaryError(f"MISSING REQUIRED MIPS BINARY: {binary_path!r}")
    res = run_cli([objdump_bin, "-d", binary_path], timeout=60.0)
    if res.returncode != 0:
        raise ElfAuditError(
            f"{objdump_bin} -d {binary_path} failed (rc={res.returncode}): {res.stderr[:1000]}"
        )
    audit = scan_objdump_cop1(res.stdout, min_instructions=min_instructions)
    if audit.violations:
        sample = "\n".join(f"  {addr}: {mnem} | {line}" for addr, mnem, line in audit.violations[:20])
        raise ElfAuditError(
            f"Found {len(audit.violations)} MIPS COP1 hard-float instruction(s) in {binary_path} "
            f"(out of {audit.total_instructions} total instructions):\n{sample}"
        )
    return audit


def sha256_file(path: str) -> str:
    """Compute lowercase hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_sha256sums(
    dist_dir: str,
    *,
    sums_filename: str = "SHA256SUMS.txt",
    required_files: Sequence[str] = (),
) -> dict[str, str]:
    """Verify every line of SHA256SUMS.txt inside dist_dir matches its file's actual SHA-256."""
    sums_path = os.path.join(dist_dir, sums_filename)
    if not os.path.isfile(sums_path):
        raise MissingBinaryError(f"MISSING REQUIRED CHECKSUM FILE: {sums_path!r}")

    with open(sums_path, "r", encoding="utf-8") as fh:
        raw_lines = [ln.strip() for ln in fh if ln.strip()]

    if not raw_lines:
        raise ElfAuditError(f"{sums_path} is empty")

    entries: dict[str, str] = {}
    for idx, line in enumerate(raw_lines, 1):
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if not m:
            raise ElfAuditError(f"Malformed line {idx} in {sums_path}: {line!r}")
        expected_hex = m.group(1).lower()
        rel_name = m.group(2).strip()
        if rel_name.startswith("./"):
            rel_name = rel_name[2:]
        file_path = os.path.join(dist_dir, rel_name)
        if not os.path.isfile(file_path):
            raise ElfAuditError(f"File listed in {sums_filename} does not exist: {file_path!r}")
        actual_hex = sha256_file(file_path)
        if actual_hex != expected_hex:
            raise ElfAuditError(
                f"SHA-256 mismatch for {rel_name}: expected {expected_hex}, got {actual_hex}"
            )
        entries[rel_name] = actual_hex

    for req in required_files:
        if req not in entries:
            raise ElfAuditError(f"Required artifact {req!r} missing from {sums_filename}")

    return entries


def audit_shell_script(
    script_path: str,
    *,
    sh_bin: str = "sh",
    require_posix_no_crlf: bool = True,
    required_shebang_prefix: Optional[str] = None,
    required_markers: Sequence[str] = (),
) -> str:
    """Validate router deployment shell script syntax (sh -n), UTF-8, non-empty, no CR/CRLF, and required markers."""
    if not os.path.isfile(script_path):
        raise MissingBinaryError(f"MISSING REQUIRED SCRIPT: {script_path!r}")
    with open(script_path, "rb") as fh:
        raw = fh.read()
    if b"\x00" in raw:
        raise ElfAuditError(f"Script {script_path} contains NUL (\\x00) byte(s)")
    if require_posix_no_crlf and b"\r" in raw:
        raise ElfAuditError(f"Script {script_path} contains CR/CRLF (\\r) byte(s) (breaks BusyBox ash!)")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ElfAuditError(f"Script {script_path} is not valid UTF-8: {exc}") from exc

    if not text.strip():
        raise ElfAuditError(f"Script {script_path} is empty or whitespace-only")

    first_line = text.split("\n", 1)[0]
    if require_posix_no_crlf:
        if "bash" in first_line.lower():
            raise ElfAuditError(f"Router script {script_path} uses bash shebang {first_line!r} instead of POSIX /bin/sh")
        if not (
            first_line == "#!/bin/sh"
            or first_line.startswith("#!/bin/sh ")
            or first_line.startswith("#!/bin/sh\t")
        ):
            raise ElfAuditError(
                f"Router script {script_path} missing POSIX '#!/bin/sh' shebang (got {first_line!r})"
            )
    if required_shebang_prefix and not first_line.startswith(required_shebang_prefix):
        raise ElfAuditError(
            f"Script {script_path} shebang {first_line!r} does not start with {required_shebang_prefix!r}"
        )

    res = run_cli([sh_bin, "-n", script_path], timeout=10.0)
    if res.returncode != 0:
        raise ElfAuditError(
            f"{sh_bin} -n {script_path} failed (rc={res.returncode}): {res.stderr}"
        )

    for marker in required_markers:
        if marker not in text:
            raise ElfAuditError(f"Script {script_path} missing required marker {marker!r}")

    return text
