package collector

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"stat_client_go/internal/edition"
	"stat_client_go/internal/proto"
)

// OSRelease holds parsed distro metadata from /etc/openwrt_release, /etc/os-release, or /etc/lsb-release.
type OSRelease struct {
	ID         string
	Name       string
	VersionID  string
	PrettyName string
}

// CPUInfo holds parsed CPU metadata from /proc/cpuinfo across MIPS, x86, ARM, and RISC-V.
type CPUInfo struct {
	Count    uint32
	Brand    string
	VendorID string
}

// utsString converts a NUL-terminated syscall.Utsname byte array ([65]int8 on
// amd64/386/mipsle/arm64 vs [65]uint8 on arm/riscv64/ppc64/s390x) portably.
func utsString[T ~int8 | ~uint8](buf []T) string {
	out := make([]byte, 0, len(buf))
	for _, c := range buf {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

func defaultUname() (sysname, nodename, release, machine string, err error) {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "", "", "", "", err
	}
	return utsString(uts.Sysname[:]),
		utsString(uts.Nodename[:]),
		utsString(uts.Release[:]),
		utsString(uts.Machine[:]),
		nil
}

// ParseOSRelease parses key=value release metadata from /etc/openwrt_release,
// /etc/os-release, or /etc/lsb-release, supporting both single and double quotes.
func ParseOSRelease(data []byte) OSRelease {
	var out OSRelease
	content := string(data)

	for len(content) > 0 {
		var line string
		if idx := strings.IndexByte(content, '\n'); idx >= 0 {
			line = content[:idx]
			content = content[idx+1:]
		} else {
			line = content
			content = ""
		}

		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || line[0] == '#' {
			continue
		}
		line = strings.TrimPrefix(line, "export ")

		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(unquoteReleaseValue(strings.TrimSpace(v)))
		if val == "" {
			continue
		}

		switch key {
		case "ID":
			out.ID = val
		case "NAME", "DISTRIB_ID":
			out.Name = val
		case "VERSION_ID", "DISTRIB_RELEASE":
			out.VersionID = val
		case "PRETTY_NAME", "DISTRIB_DESCRIPTION":
			out.PrettyName = val
		}
	}

	if out.ID == "" && out.Name != "" {
		if fields := strings.Fields(out.Name); len(fields) > 0 {
			out.ID = strings.ToLower(fields[0])
		}
	}
	return out
}

func unquoteReleaseValue(v string) string {
	if len(v) >= 2 {
		switch v[0] {
		case '\'':
			if closeIdx := strings.IndexByte(v[1:], '\''); closeIdx >= 0 {
				rest := strings.TrimSpace(v[1+closeIdx+1:])
				if rest == "" || strings.HasPrefix(rest, "#") {
					return v[1 : 1+closeIdx]
				}
			}
		case '"':
			var b strings.Builder
			b.Grow(len(v) - 1)
			for i := 1; i < len(v); i++ {
				if v[i] == '\\' && i+1 < len(v) {
					next := v[i+1]
					if next == '"' || next == '\\' || next == '$' || next == '`' {
						b.WriteByte(next)
						i++
						continue
					}
				}
				if v[i] == '"' {
					rest := strings.TrimSpace(v[i+1:])
					if rest == "" || strings.HasPrefix(rest, "#") {
						return b.String()
					}
					break
				}
				b.WriteByte(v[i])
			}
		}
	}
	if strings.HasPrefix(v, "#") {
		return ""
	}
	if idx := strings.Index(v, " #"); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.Index(v, "\t#"); idx >= 0 {
		v = v[:idx]
	}
	return strings.TrimSpace(v)
}

// FormatLongOSVersion formats OSRelease as "Linux (<Name> <VersionID>)" matching
// upstream sysinfo's long_os_version() and preserving server OS_LIST auto-labeling
// ("ubuntu", "debian", "centos", "arch", ..., "linux") across both servers and OpenWrt/Padavan.
func (o OSRelease) FormatLongOSVersion() string {
	switch {
	case o.Name != "" && o.VersionID != "":
		return fmt.Sprintf("Linux (%s %s)", o.Name, o.VersionID)
	case o.Name != "":
		return fmt.Sprintf("Linux (%s)", o.Name)
	case o.PrettyName != "":
		if strings.EqualFold(o.PrettyName, "linux") {
			return "Linux"
		}
		return fmt.Sprintf("Linux (%s)", o.PrettyName)
	default:
		return "Linux"
	}
}

func readOSRelease(etcRoot string) OSRelease {
	candidates := []string{
		filepath.Join(etcRoot, "openwrt_release"),
		filepath.Join(etcRoot, "os-release"),
		filepath.Join(etcRoot, "lsb-release"),
	}
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		rel := ParseOSRelease(b)
		if rel.Name != "" || rel.VersionID != "" || rel.PrettyName != "" {
			return rel
		}
	}
	return OSRelease{}
}

// ParseMIPSCPUInfo parses /proc/cpuinfo across MIPS routers (MT7620/MT7621/Ralink),
// x86_64, ARM/ARM64, and RISC-V. It splits strictly on the first ':' (preserving
// embedded colons such as "MediaTek MT7620A ver:2 eco:6") and scans lines before
// "processor : 0".
func ParseMIPSCPUInfo(data []byte) CPUInfo {
	var (
		count         uint32
		modelName     string
		armLegacyProc string
		vendorID      string
		systemType    string
		cpuModel      string
		machine       string
		armModel      string
		hardware      string
		cpuImpl       string
		cpuPart       string
		riscvUarch    string
		riscvISA      string
	)

	content := string(data)
	for len(content) > 0 {
		var line string
		if idx := strings.IndexByte(content, '\n'); idx >= 0 {
			line = content[:idx]
			content = content[idx+1:]
		} else {
			line = content
			content = ""
		}

		line = strings.TrimSuffix(line, "\r")
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if key == "" || val == "" {
			continue
		}

		switch key {
		case "processor":
			if _, err := strconv.ParseUint(val, 10, 64); err == nil {
				count = satAddU32(count, 1)
			}
		case "model name":
			if modelName == "" {
				modelName = val
			}
		case "Processor":
			if _, err := strconv.ParseUint(val, 10, 64); err != nil && armLegacyProc == "" {
				armLegacyProc = val
			}
		case "vendor_id":
			if vendorID == "" {
				vendorID = val
			}
		case "system type":
			if systemType == "" {
				systemType = val
			}
		case "cpu model":
			if cpuModel == "" {
				cpuModel = val
			}
		case "machine":
			if machine == "" {
				machine = val
			}
		case "Model":
			if armModel == "" {
				armModel = val
			}
		case "Hardware":
			if hardware == "" {
				hardware = val
			}
		case "CPU implementer":
			if cpuImpl == "" {
				cpuImpl = val
			}
		case "CPU part":
			if cpuPart == "" {
				cpuPart = val
			}
		case "uarch":
			if riscvUarch == "" {
				riscvUarch = val
			}
		case "isa":
			if riscvISA == "" {
				riscvISA = val
			}
		}
	}

	brand := resolveCPUBrand(modelName, systemType, cpuModel, machine, armModel, hardware, armLegacyProc, cpuImpl, cpuPart, riscvUarch, riscvISA)
	vendor := resolveCPUVendor(vendorID, systemType, cpuModel, cpuImpl, riscvUarch)

	return CPUInfo{
		Count:    count,
		Brand:    brand,
		VendorID: vendor,
	}
}

func resolveCPUBrand(
	modelName, systemType, cpuModel, machine,
	armModel, hardware, armLegacyProc, cpuImpl, cpuPart,
	riscvUarch, riscvISA string,
) string {
	if modelName != "" {
		return modelName
	}
	if systemType != "" && cpuModel != "" {
		return systemType + " (" + cpuModel + ")"
	}
	if systemType != "" {
		return systemType
	}
	if cpuModel != "" {
		return cpuModel
	}
	if machine != "" {
		return machine
	}
	if armModel != "" {
		return armModel
	}
	if hardware != "" {
		return hardware
	}
	if armLegacyProc != "" {
		return armLegacyProc
	}
	if partName := lookupARMPart(cpuImpl, cpuPart); partName != "" {
		return partName
	}
	if cpuPart != "" {
		return cpuPart
	}
	if riscvUarch != "" {
		return riscvUarch
	}
	return riscvISA
}

func resolveCPUVendor(vendorID, systemType, cpuModel, cpuImpl, riscvUarch string) string {
	if vendorID != "" {
		return vendorID
	}
	if systemType != "" || cpuModel != "" {
		lower := strings.ToLower(systemType)
		switch {
		case strings.Contains(lower, "mediatek"):
			return "MediaTek"
		case strings.Contains(lower, "ralink"):
			return "Ralink"
		case strings.Contains(lower, "qualcomm"), strings.Contains(lower, "atheros"):
			return "Qualcomm Atheros"
		case strings.Contains(lower, "broadcom"):
			return "Broadcom"
		case strings.Contains(lower, "realtek"):
			return "Realtek"
		case strings.Contains(lower, "lantiq"):
			return "Lantiq"
		case strings.Contains(lower, "loongson"):
			return "Loongson"
		}
		if strings.HasPrefix(strings.ToUpper(cpuModel), "MIPS") {
			return "MIPS"
		}
		if fields := strings.Fields(systemType); len(fields) > 0 {
			return fields[0]
		}
		if fields := strings.Fields(cpuModel); len(fields) > 0 {
			return fields[0]
		}
	}
	if cpuImpl != "" {
		if v := lookupARMImplementer(cpuImpl); v != "" {
			return v
		}
		return cpuImpl
	}
	if riscvUarch != "" {
		if vendor, _, ok := strings.Cut(riscvUarch, ","); ok {
			return strings.TrimSpace(vendor)
		}
	}
	return ""
}

func parseHexToken(s string) (uint64, bool) {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '&' || r == ','
	})
	if len(fields) == 0 {
		return 0, false
	}
	tok := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(fields[0], "0x"), "0X"))
	v, err := strconv.ParseUint(tok, 16, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func lookupARMImplementer(impl string) string {
	v, ok := parseHexToken(impl)
	if !ok {
		return ""
	}
	switch v {
	case 0x41:
		return "ARM"
	case 0x42:
		return "Broadcom"
	case 0x43:
		return "Cavium"
	case 0x46:
		return "FUJITSU"
	case 0x48:
		return "HiSilicon"
	case 0x4e:
		return "NVIDIA"
	case 0x51:
		return "Qualcomm"
	case 0x53:
		return "Samsung"
	case 0x56:
		return "Marvell"
	case 0x61:
		return "Apple"
	case 0x69:
		return "Intel"
	case 0xc0:
		return "Ampere"
	default:
		return ""
	}
}

func lookupARMPart(impl, part string) string {
	implVal, okImpl := parseHexToken(impl)
	partVal, okPart := parseHexToken(part)
	if !okPart {
		return ""
	}
	if okImpl && implVal != 0x41 {
		return ""
	}
	switch partVal {
	case 0xc07:
		return "Cortex-A7"
	case 0xc09:
		return "Cortex-A9"
	case 0xc0f:
		return "Cortex-A15"
	case 0xd03:
		return "Cortex-A53"
	case 0xd04:
		return "Cortex-A35"
	case 0xd05:
		return "Cortex-A55"
	case 0xd07:
		return "Cortex-A57"
	case 0xd08:
		return "Cortex-A72"
	case 0xd09:
		return "Cortex-A73"
	case 0xd0a:
		return "Cortex-A75"
	case 0xd0b:
		return "Cortex-A76"
	case 0xd0c:
		return "Neoverse-N1"
	case 0xd40:
		return "Neoverse-V1"
	case 0xd49:
		return "Neoverse-N2"
	default:
		return ""
	}
}

// CollectSysInfo gathers static system metadata and resolves or generates the
// persistent 32-character lowercase MD5 sys_id. Results are cached on the Collector
// and returned as a defensive copy so callers cannot mutate shared state.
func (c *Collector) CollectSysInfo() (*proto.SysInfo, string) {
	if c == nil {
		return &proto.SysInfo{}, ""
	}

	c.sysInfoMu.RLock()
	if c.cachedSysInfo != nil {
		cp := *c.cachedSysInfo
		id := c.cachedSysID
		c.sysInfoMu.RUnlock()
		return &cp, id
	}
	c.sysInfoMu.RUnlock()

	c.sysInfoMu.Lock()
	defer c.sysInfoMu.Unlock()

	if c.cachedSysInfo != nil {
		cp := *c.cachedSysInfo
		return &cp, c.cachedSysID
	}

	_, unameNode, unameRelease, unameMachine, unameErr := c.opts.UnameFn()

	osArch := unameMachine
	if osArch == "" {
		osArch = runtime.GOARCH
	}

	kernelVersion := unameRelease
	if kernelVersion == "" {
		if b, err := os.ReadFile(filepath.Join(c.opts.ProcRoot, "sys", "kernel", "osrelease")); err == nil {
			kernelVersion = strings.TrimSpace(string(b))
		}
	}

	hostName := ""
	if c.hasCustomUname && unameErr == nil && unameNode != "" {
		hostName = unameNode
	} else {
		if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
			hostName = strings.TrimSpace(hn)
		} else if unameNode != "" {
			hostName = unameNode
		} else if b, err := os.ReadFile(filepath.Join(c.opts.ProcRoot, "sys", "kernel", "hostname")); err == nil {
			hostName = strings.TrimSpace(string(b))
		}
	}

	osRel := readOSRelease(c.opts.EtcRoot).FormatLongOSVersion()

	var cpuInfo CPUInfo
	if b, err := os.ReadFile(filepath.Join(c.opts.ProcRoot, "cpuinfo")); err == nil {
		cpuInfo = ParseMIPSCPUInfo(b)
	}
	cpuNum := cpuInfo.Count
	if cpuNum == 0 {
		n := runtime.NumCPU()
		if n < 1 {
			n = 1
		}
		cpuNum = uint32(n)
	}

	info := &proto.SysInfo{
		Name:          c.opts.User,
		Version:       c.opts.Version,
		OSName:        "linux",
		OSArch:        osArch,
		OSFamily:      "unix",
		OSRelease:     osRel,
		KernelVersion: kernelVersion,
		CPUNum:        cpuNum,
		CPUBrand:      cpuInfo.Brand,
		CPUVenderID:   cpuInfo.VendorID,
		HostName:      hostName,
	}

	sysID := c.resolveOrCreateSysID(info)
	c.cachedSysInfo = info
	c.cachedSysID = sysID

	cp := *info
	return &cp, sysID
}

func (c *Collector) sysIDCandidates() []string {
	if explicit := strings.TrimSpace(c.opts.SysIDFile); explicit != "" {
		return []string{explicit}
	}
	if c.opts.PreferPersistentSysID {
		tmpPath := c.fallbackTmpSysID
		if tmpPath == "" {
			tmpPath = "/tmp/.server_status_sys_id"
		}
		return []string{
			filepath.Join(c.opts.EtcRoot, "stat_client_sys_id"),
			"./.server_status_sys_id",
			tmpPath,
		}
	}
	return []string{"./.server_status_sys_id"}
}

const (
	maxSysIDFileBytes = 4096
	maxSysIDLength    = 256
)

var errNonRegularSysIDFile = errors.New("sys_id path is not a regular file")

func readSysIDFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q (mode %s)", errNonRegularSysIDFile, path, fi.Mode().Type())
	}
	return io.ReadAll(io.LimitReader(f, maxSysIDFileBytes+1))
}

func parseSysIDBytes(b []byte) (string, bool) {
	if len(b) > maxSysIDFileBytes || !utf8.Valid(b) {
		return "", false
	}
	id := strings.TrimSpace(string(b))
	if id == "" || len(id) > maxSysIDLength {
		return "", false
	}
	for _, r := range id {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", false
		}
	}
	return id, true
}

func (c *Collector) resolveOrCreateSysID(info *proto.SysInfo) string {
	candidates := c.sysIDCandidates()
	for _, p := range candidates {
		b, err := readSysIDFile(p)
		if err != nil {
			if errors.Is(err, errNonRegularSysIDFile) && c.opts.WarnFn != nil {
				c.opts.WarnFn("ignoring non-regular sys_id path %q (%v)", p, err)
			}
			continue
		}
		if id, ok := parseSysIDBytes(b); ok {
			return id
		}
		if c.opts.WarnFn != nil {
			c.opts.WarnFn("ignoring invalid or corrupted sys_id file %q; regenerating", p)
		}
	}

	bootTime := readBootTime(c.opts.ProcRoot, c.opts.NowFn)
	raw := fmt.Sprintf("%s/%s/%s/%s/%s/%s/%s/%d",
		info.HostName,
		info.OSName,
		info.OSArch,
		info.OSFamily,
		info.OSRelease,
		info.KernelVersion,
		info.CPUBrand,
		bootTime,
	)
	sum := md5.Sum([]byte(raw))
	id := hex.EncodeToString(sum[:])

	explicitPath := strings.TrimSpace(c.opts.SysIDFile) != ""
	var lastErr error
	for _, p := range candidates {
		if explicitPath {
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
		}
		if err := writeSysIDFile(p, id); err == nil {
			return id
		} else {
			lastErr = err
		}
	}

	if c.opts.WarnFn != nil {
		c.opts.WarnFn("failed to persist sys_id to %v (%v); keeping in-memory sys_id", candidates, lastErr)
	}
	return id
}

func validateSysIDWriteTarget(path string) error {
	lfi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		tfi, statErr := os.Stat(path)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				return nil
			}
			return statErr
		}
		if !tfi.Mode().IsRegular() {
			return fmt.Errorf("refusing to write sys_id to non-regular symlink target %q (mode %s)", path, tfi.Mode().Type())
		}
		return nil
	}
	if !lfi.Mode().IsRegular() {
		return fmt.Errorf("refusing to write sys_id to non-regular file %q (mode %s)", path, lfi.Mode().Type())
	}
	return nil
}

func writeRegularFileFallback(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0o644)
	if err != nil {
		return err
	}
	fi, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return statErr
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("refusing to write sys_id to non-regular file %q (mode %s)", path, fi.Mode().Type())
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeSysIDFile(path, id string) error {
	if err := validateSysIDWriteTarget(path); err != nil {
		return err
	}

	dir := filepath.Dir(path)
	data := []byte(id)

	tmp, err := os.CreateTemp(dir, ".stat_client_sys_id.*")
	if err == nil {
		tmpName := tmp.Name()
		cleanup := true
		defer func() {
			if cleanup {
				_ = os.Remove(tmpName)
			}
		}()

		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		if err := os.Chmod(tmpName, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmpName, path); err != nil {
			_ = os.Remove(tmpName)
			cleanup = false
			return writeRegularFileFallback(path, data)
		}
		cleanup = false
		return nil
	}

	// Fallback for pre-existing writable regular file inside a read-only directory.
	return writeRegularFileFallback(path, data)
}

func readBootTime(procRoot string, nowFn func() time.Time) uint64 {
	if f, err := os.Open(filepath.Join(procRoot, "stat")); err == nil {
		defer f.Close()
		r := bufio.NewReader(f)
		for {
			line, readErr := r.ReadString('\n')
			if len(line) > 0 {
				trimmed := strings.TrimLeft(line, " \t")
				if strings.HasPrefix(trimmed, "btime") && (len(trimmed) == 5 || trimmed[5] == ' ' || trimmed[5] == '\t') {
					fields := strings.Fields(trimmed)
					if len(fields) >= 2 {
						if bt, parseErr := strconv.ParseUint(fields[1], 10, 64); parseErr == nil {
							return bt
						}
					}
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				break
			}
		}
	}

	if uptimeSec, err := readUptime(procRoot); err == nil && nowFn != nil {
		nowUnix := nowFn().Unix()
		if nowUnix > 0 {
			return satSub(uint64(nowUnix), uptimeSec)
		}
	}
	return 0
}

// FormatSysInfoTable formats collected system info and active edition metadata as a
// clean, nil-safe ASCII box table for CLI --sys-info output.
func FormatSysInfoTable(info *proto.SysInfo, sysID string, profile edition.Profile) string {
	var si proto.SysInfo
	if info != nil {
		si = *info
	}

	editionLabel := profile.DisplayName
	if editionLabel != "" && profile.Name != "" {
		editionLabel = fmt.Sprintf("%s (%s)", profile.DisplayName, profile.Name)
	} else if editionLabel == "" {
		editionLabel = profile.Name
	}

	type row struct {
		key string
		val string
	}
	rows := make([]row, 0, 14)
	rows = append(rows,
		row{"Edition", sanitizeCell(editionLabel)},
		row{"Sys ID", sanitizeCell(sysID)},
	)
	if si.Name != "" {
		rows = append(rows, row{"Name", sanitizeCell(si.Name)})
	}
	rows = append(rows,
		row{"Version", sanitizeCell(si.Version)},
		row{"Host Name", sanitizeCell(si.HostName)},
		row{"OS Name", sanitizeCell(si.OSName)},
		row{"OS Release", sanitizeCell(si.OSRelease)},
		row{"OS Arch", sanitizeCell(si.OSArch)},
		row{"OS Family", sanitizeCell(si.OSFamily)},
		row{"Kernel Version", sanitizeCell(si.KernelVersion)},
		row{"CPU Cores", strconv.FormatUint(uint64(si.CPUNum), 10)},
		row{"CPU Brand", sanitizeCell(si.CPUBrand)},
		row{"CPU Vendor ID", sanitizeCell(si.CPUVenderID)},
	)

	keyWidth := utf8.RuneCountInString("Field")
	valWidth := utf8.RuneCountInString("Value")
	for _, r := range rows {
		if w := utf8.RuneCountInString(r.key); w > keyWidth {
			keyWidth = w
		}
		if w := utf8.RuneCountInString(r.val); w > valWidth {
			valWidth = w
		}
	}

	sep := "+" + strings.Repeat("-", keyWidth+2) + "+" + strings.Repeat("-", valWidth+2) + "+\n"
	var b strings.Builder
	b.WriteString(sep)
	writeTableRow(&b, "Field", "Value", keyWidth, valWidth)
	b.WriteString(sep)
	for _, r := range rows {
		writeTableRow(&b, r.key, r.val, keyWidth, valWidth)
	}
	b.WriteString(sep)
	return b.String()
}

func sanitizeCell(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r):
			// Strip remaining C0/DEL/C1 control characters (e.g. NUL, BEL, ESC).
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func writeTableRow(b *strings.Builder, k, v string, keyWidth, valWidth int) {
	b.WriteString("| ")
	b.WriteString(k)
	if pad := keyWidth - utf8.RuneCountInString(k); pad > 0 {
		b.WriteString(strings.Repeat(" ", pad))
	}
	b.WriteString(" | ")
	b.WriteString(v)
	if pad := valWidth - utf8.RuneCountInString(v); pad > 0 {
		b.WriteString(strings.Repeat(" ", pad))
	}
	b.WriteString(" |\n")
}
