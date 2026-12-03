package collector

import (
	"os"
	"path/filepath"
	"strings"

	"stat_client_go/internal/proto"
)

// MountEntry represents one parsed mount entry from /proc/mounts.
type MountEntry struct {
	Device     string
	MountPoint string
	FSType     string
	Options    string
}

// ParseMounts parses Linux /proc/mounts content, skipping comments and blank lines
// and decoding kernel octal escape sequences (such as \040, \011, \134) in a single pass.
func ParseMounts(content string) []MountEntry {
	entries := make([]MountEntry, 0)
	for len(content) > 0 {
		var line string
		if idx := strings.IndexByte(content, '\n'); idx >= 0 {
			line = content[:idx]
			content = content[idx+1:]
		} else {
			line = content
			content = ""
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}

		entry := MountEntry{
			Device:     unescapeMountField(fields[0]),
			MountPoint: unescapeMountField(fields[1]),
			FSType:     unescapeMountField(fields[2]),
		}
		if len(fields) >= 4 {
			entry.Options = unescapeMountField(fields[3])
		}
		entries = append(entries, entry)
	}
	return entries
}

func isOctalDigit(b byte) bool {
	return b >= '0' && b <= '7'
}

// unescapeMountField decodes Linux kernel mangle_path octal escapes (\ooo, 0..255)
// in a single pass so literal sequences like \134040 decode to "\040" rather than " ".
func unescapeMountField(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) &&
			isOctalDigit(s[i+1]) && isOctalDigit(s[i+2]) && isOctalDigit(s[i+3]) {
			v := int(s[i+1]-'0')*64 + int(s[i+2]-'0')*8 + int(s[i+3]-'0')
			if v <= 255 {
				out = append(out, byte(v))
				i += 3
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

func isIgnoredMountPoint(mp string) bool {
	if mp == "/proc" || strings.HasPrefix(mp, "/proc/") {
		return true
	}
	if mp == "/sys" || strings.HasPrefix(mp, "/sys/") {
		return true
	}
	if (mp == "/run" || strings.HasPrefix(mp, "/run/")) &&
		mp != "/run/media" && !strings.HasPrefix(mp, "/run/media/") {
		return true
	}
	return false
}

// matchFilesystem checks fsType against the normalized allowlist using exact matching
// plus explicit safe family aliases. It intentionally avoids naive substring matching
// so "hfs" never falsely matches "squashfs", "cephfs", or "fuse.sshfs".
func matchFilesystem(fsType string, allowed []string) bool {
	fs := strings.ToLower(strings.TrimSpace(fsType))
	if fs == "" {
		return false
	}
	for _, rawPat := range allowed {
		pat := strings.ToLower(strings.TrimSpace(rawPat))
		if pat == "" {
			continue
		}
		if fs == pat {
			return true
		}
		switch pat {
		case "overlay":
			if fs == "overlayfs" {
				return true
			}
		case "overlayfs":
			if fs == "overlay" {
				return true
			}
		case "hfs":
			if fs == "hfsplus" {
				return true
			}
		case "ntfs":
			if fs == "ntfs3" || fs == "ntfs-3g" || fs == "fuse.ntfs" || fs == "fuse.ntfs-3g" {
				return true
			}
		case "ext4":
			if fs == "ext4dev" {
				return true
			}
		case "fuse.rclone":
			if strings.HasPrefix(fs, "fuse.rclone") {
				return true
			}
		}
	}
	return false
}

func isOverlayFS(fs string) bool {
	return fs == "overlay" || fs == "overlayfs"
}

func (c *Collector) collectDisks() (hddTotalMiB, hddUsedMiB uint64, disks []proto.DiskInfo) {
	disks = make([]proto.DiskInfo, 0)

	b, err := os.ReadFile(filepath.Join(c.opts.ProcRoot, "mounts"))
	if err != nil {
		return 0, 0, disks
	}

	mounts := ParseMounts(string(b))
	lastIdxByMP := make(map[string]int, len(mounts))
	for i, m := range mounts {
		// Linux's synthetic initramfs "rootfs" cannot be mounted on top of an active mountpoint.
		if strings.EqualFold(strings.TrimSpace(m.FSType), "rootfs") {
			if _, exists := lastIdxByMP[m.MountPoint]; exists {
				continue
			}
		}
		lastIdxByMP[m.MountPoint] = i
	}

	var shadowedRootDevices map[string]bool
	if c.opts.DeduplicateOpenWrt {
		for i, m := range mounts {
			if m.MountPoint == "/" && lastIdxByMP[m.MountPoint] != i && m.Device != "" &&
				!strings.EqualFold(strings.TrimSpace(m.FSType), "rootfs") {
				if shadowedRootDevices == nil {
					shadowedRootDevices = make(map[string]bool)
				}
				shadowedRootDevices[m.Device] = true
			}
		}
	}

	for i, m := range mounts {
		// In Linux VFS, syscall.Statfs(mp) always queries the last (topmost) mount
		// at mp; skip any shadowed earlier mount (even if shadowed by an unlisted FS).
		if lastIdxByMP[m.MountPoint] != i {
			continue
		}
		if isIgnoredMountPoint(m.MountPoint) {
			continue
		}
		if !matchFilesystem(m.FSType, c.opts.Filesystems) {
			continue
		}

		var st StatfsStat
		if err := c.opts.StatfsFn(m.MountPoint, &st); err != nil {
			continue
		}
		if st.Blocks == 0 || st.Bsize <= 0 {
			continue
		}

		bsize := uint64(st.Bsize)
		total := satMul(st.Blocks, bsize)
		free := satMul(st.Bavail, bsize)
		if free > total {
			free = total
		}
		used := satSub(total, free)

		disks = append(disks, proto.DiskInfo{
			Name:       m.Device,
			MountPoint: m.MountPoint,
			FileSystem: strings.ToLower(strings.TrimSpace(m.FSType)),
			Total:      total,
			Used:       used,
			Free:       free,
		})
	}

	hddTotalMiB, hddUsedMiB = calcHDDStats(disks, c.opts.DeduplicateOpenWrt, shadowedRootDevices)
	return hddTotalMiB, hddUsedMiB, disks
}

// calcHDDStats aggregates total and used disk capacity in MiB (IEC, SI=false).
// When deduplicateOpenWrt is true and "/" is mounted as overlay/overlayfs, it uses
// a two-pass algorithm to count "/" once while excluding OpenWrt's underlying /overlay
// (and its backing device bind-mounts), shadowed "/" devices, and /rom (squashfs) from
// double-counting. Systems where "/" is not overlay (e.g., Padavan squashfs or General Linux)
// use standard device-name deduplication.
func calcHDDStats(disks []proto.DiskInfo, deduplicateOpenWrt bool, shadowedRootDevices map[string]bool) (hddTotalMiB, hddUsedMiB uint64) {
	if len(disks) == 0 {
		return 0, 0
	}

	rootIdx := -1
	if deduplicateOpenWrt {
		for i, d := range disks {
			if d.MountPoint == "/" && isOverlayFS(d.FileSystem) {
				rootIdx = i
			}
		}
	}

	var totalBytes, usedBytes uint64
	seen := make(map[string]bool, len(disks)+len(shadowedRootDevices))

	if deduplicateOpenWrt && rootIdx >= 0 {
		root := disks[rootIdx]
		totalBytes = root.Total
		usedBytes = root.Used
		if root.Name != "" {
			seen[root.Name] = true
		}

		// Record backing devices of shadowed "/", /overlay, and /rom so bind-mounts
		// of those devices (e.g. extroot, overlayroot, or container storage mounts)
		// are not double-counted.
		for dev := range shadowedRootDevices {
			if dev != "" {
				seen[dev] = true
			}
		}
		for _, d := range disks {
			if d.Name == "" {
				continue
			}
			if d.MountPoint == "/" {
				seen[d.Name] = true
			}
			if d.MountPoint == "/overlay" {
				seen[d.Name] = true
			}
			if d.MountPoint == "/rom" && d.FileSystem == "squashfs" {
				seen[d.Name] = true
			}
		}

		for i, d := range disks {
			if i == rootIdx {
				continue
			}
			if d.MountPoint == "/" {
				continue
			}
			if d.MountPoint == "/overlay" {
				continue
			}
			if d.MountPoint == "/rom" && d.FileSystem == "squashfs" {
				continue
			}
			if d.Name != "" && seen[d.Name] {
				continue
			}
			if d.Name != "" {
				seen[d.Name] = true
			}
			totalBytes = satAdd(totalBytes, d.Total)
			usedBytes = satAdd(usedBytes, d.Used)
		}
	} else {
		for _, d := range disks {
			if d.Name != "" && seen[d.Name] {
				continue
			}
			if d.Name != "" {
				seen[d.Name] = true
			}
			totalBytes = satAdd(totalBytes, d.Total)
			usedBytes = satAdd(usedBytes, d.Used)
		}
	}

	return totalBytes / (1 << 20), usedBytes / (1 << 20)
}
