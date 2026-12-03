package collector

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"stat_client_go/internal/edition"
	"stat_client_go/internal/proto"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// ============================================================================
// 1. CPU Collector Tests
// ============================================================================

func TestParseCPUStat(t *testing.T) {
	t.Parallel()

	t.Run("4_columns", func(t *testing.T) {
		got, err := ParseCPUStat("cpu  100 20 30 400\n")
		if err != nil {
			t.Fatalf("ParseCPUStat: %v", err)
		}
		want := CPUStat{User: 100, Nice: 20, System: 30, Idle: 400}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("8_columns", func(t *testing.T) {
		got, err := ParseCPUStat("cpu  10 20 30 40 50 60 70 80\ncpu0 1 2 3 4\n")
		if err != nil {
			t.Fatalf("ParseCPUStat: %v", err)
		}
		want := CPUStat{User: 10, Nice: 20, System: 30, Idle: 40, IOWait: 50, IRQ: 60, SoftIRQ: 70, Steal: 80}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("10_and_12_columns_with_guest", func(t *testing.T) {
		got, err := ParseCPUStat("cpu  100 10 50 200 10 5 15 10 40 5 999 888\n")
		if err != nil {
			t.Fatalf("ParseCPUStat: %v", err)
		}
		want := CPUStat{
			User: 100, Nice: 10, System: 50, Idle: 200, IOWait: 10,
			IRQ: 5, SoftIRQ: 15, Steal: 10, Guest: 40, GuestNice: 5,
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("errors", func(t *testing.T) {
		bad := []string{
			"",
			"cpu0 1 2 3 4\n",
			"cpu 1 2 3\n",
			"cpu 1 2 abc 4\n",
			"cpu -1 2 3 4\n",
		}
		for _, in := range bad {
			if _, err := ParseCPUStat(in); err == nil {
				t.Errorf("ParseCPUStat(%q): expected error, got nil", in)
			}
		}
	})
}

func TestReadCPUStatLargeIntrLine(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	// Create a synthetic /proc/stat with a >80 KiB intr line (exceeds bufio.Scanner 64 KiB limit).
	largeIntr := "intr " + strings.Repeat("12345 ", 14000) + "\n"
	content := "cpu  500 10 200 1000 50 5 25 10 0 0\ncpu0 500 10 200 1000 50 5 25 10 0 0\n" + largeIntr
	writeFile(t, filepath.Join(procRoot, "stat"), content)

	got, err := readCPUStat(procRoot)
	if err != nil {
		t.Fatalf("readCPUStat failed on large intr line: %v", err)
	}
	if got.User != 500 || got.SoftIRQ != 25 {
		t.Fatalf("unexpected CPUStat: %+v", got)
	}
}

func TestCalcCPUPercent(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		prev CPUStat
		cur  CPUStat
		want float64
	}{
		{
			name: "zero_delta_div_by_zero",
			prev: CPUStat{User: 100, Idle: 200},
			cur:  CPUStat{User: 100, Idle: 200},
			want: 0,
		},
		{
			name: "guest_not_double_counted",
			// dUser=50 (includes dGuest=40), dIdle=50 => busy=50, total=100 => 50% (NOT 90/140!)
			prev: CPUStat{User: 100, Idle: 100, Guest: 10, GuestNice: 5},
			cur:  CPUStat{User: 150, Idle: 150, Guest: 50, GuestNice: 15},
			want: 50,
		},
		{
			name: "softirq_irq_steal_busy_and_iowait_idle",
			// dSoftIRQ=20, dIRQ=5, dSteal=5 => busy=30; dIdle=50, dIOWait=20 => idleAll=70; total=100 => 30%
			prev: CPUStat{Idle: 100, IOWait: 10, IRQ: 1, SoftIRQ: 2, Steal: 3},
			cur:  CPUStat{Idle: 150, IOWait: 30, IRQ: 6, SoftIRQ: 22, Steal: 8},
			want: 30,
		},
		{
			name: "rounding_half_up",
			// busy=1, total=3 => 33.33 -> 33; busy=2, total=3 => 66.67 -> 67
			prev: CPUStat{},
			cur:  CPUStat{User: 2, Idle: 1},
			want: 67,
		},
		{
			name: "tickless_iowait_decrease",
			// iowait drops from 50 to 48; saturating delta = 0, user +25, idle +75 => 25%
			prev: CPUStat{User: 100, Idle: 100, IOWait: 50},
			cur:  CPUStat{User: 125, Idle: 175, IOWait: 48},
			want: 25,
		},
		{
			name: "full_counter_reset",
			prev: CPUStat{User: 500, System: 200, Idle: 1000},
			cur:  CPUStat{User: 10, System: 5, Idle: 20},
			want: 0,
		},
		{
			name: "100_percent_busy",
			prev: CPUStat{User: 10, Idle: 100},
			cur:  CPUStat{User: 110, Idle: 100},
			want: 100,
		},
		{
			name: "0_percent_busy",
			prev: CPUStat{User: 10, Idle: 100},
			cur:  CPUStat{User: 10, Idle: 200},
			want: 0,
		},
		{
			name: "max_uint64_saturation_safe",
			prev: CPUStat{User: 0, Idle: 0},
			cur:  CPUStat{User: math.MaxUint64, System: math.MaxUint64, Idle: 0},
			want: 100,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := calcCPUPercent(tc.prev, tc.cur)
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if math.IsNaN(got) || math.IsInf(got, 0) || math.Signbit(got) {
				t.Fatalf("invalid float value: %v", got)
			}
		})
	}
}

// ============================================================================
// 2. Memory Collector Tests
// ============================================================================

func TestParseMemInfo(t *testing.T) {
	t.Parallel()

	t.Run("modern_linux_prefers_MemAvailable", func(t *testing.T) {
		const fixture = `MemTotal:       16384000 kB
MemFree:         1000000 kB
MemAvailable:    9000000 kB
Buffers:          500000 kB
Cached:          4000000 kB
SReclaimable:     250000 kB
Shmem:            100000 kB
SwapTotal:       2097152 kB
SwapFree:        1500000 kB
`
		got, err := ParseMemInfo(fixture)
		if err != nil {
			t.Fatalf("ParseMemInfo: %v", err)
		}
		if got.MemoryTotal != 16384000 || got.MemoryUsed != 7384000 {
			t.Fatalf("unexpected memory: %+v", got)
		}
		if got.SwapTotal != 2097152 || got.SwapUsed != 597152 {
			t.Fatalf("unexpected swap: %+v", got)
		}
	})

	t.Run("explicit_MemAvailable_zero_does_not_fallback", func(t *testing.T) {
		const fixture = `MemTotal: 65536 kB
MemFree: 10000 kB
MemAvailable: 0 kB
Buffers: 5000 kB
Cached: 20000 kB
`
		got, err := ParseMemInfo(fixture)
		if err != nil {
			t.Fatalf("ParseMemInfo: %v", err)
		}
		if got.MemoryUsed != 65536 {
			t.Fatalf("MemoryUsed = %d, want 65536 (must honor explicit MemAvailable: 0)", got.MemoryUsed)
		}
	})

	t.Run("linux_3_4_padavan_fallback", func(t *testing.T) {
		// Padavan 3.4 lacks MemAvailable, SReclaimable, Shmem, and has 0 swap.
		const fixture = "MemTotal:         126840 kB\r\nMemFree:           62000 kB\r\nBuffers:            4200 kB\r\nCached:            18800 kB\r\nSwapTotal:             0 kB\r\nSwapFree:              0 kB\r\n"
		got, err := ParseMemInfo(fixture)
		if err != nil {
			t.Fatalf("ParseMemInfo: %v", err)
		}
		// avail = 62000 + 4200 + 18800 = 85000 => used = 126840 - 85000 = 41840
		if got.MemoryTotal != 126840 || got.MemoryUsed != 41840 || got.SwapTotal != 0 || got.SwapUsed != 0 {
			t.Fatalf("unexpected Padavan MemInfo: %+v", got)
		}
	})

	t.Run("linux_3_10_openwrt_fallback_with_SReclaimable_and_Shmem", func(t *testing.T) {
		const fixture = `MemTotal: 61440 KB
MemFree: 10000
Buffers: 2000 kB
Cached: 15000 kB
SReclaimable: 3000 kB
Shmem: 5000 kB
`
		got, err := ParseMemInfo(fixture)
		if err != nil {
			t.Fatalf("ParseMemInfo: %v", err)
		}
		// avail = 10000+2000+15000+3000-5000 = 25000 => used = 61440 - 25000 = 36440
		if got.MemoryUsed != 36440 {
			t.Fatalf("MemoryUsed = %d, want 36440", got.MemoryUsed)
		}
	})

	t.Run("underflow_guards", func(t *testing.T) {
		const fixture1 = `MemTotal: 10000 kB
MemFree: 1000 kB
Buffers: 500 kB
Cached: 500 kB
Shmem: 99999 kB
SwapTotal: 100 kB
SwapFree: 500 kB
`
		got1, err := ParseMemInfo(fixture1)
		if err != nil {
			t.Fatalf("ParseMemInfo: %v", err)
		}
		if got1.MemoryUsed != 10000 || got1.SwapUsed != 0 {
			t.Fatalf("underflow not saturated: %+v", got1)
		}

		const fixture2 = `MemTotal: 10000 kB
MemAvailable: 20000 kB
`
		got2, err := ParseMemInfo(fixture2)
		if err != nil {
			t.Fatalf("ParseMemInfo: %v", err)
		}
		if got2.MemoryUsed != 0 {
			t.Fatalf("MemoryUsed = %d, want 0", got2.MemoryUsed)
		}
	})

	t.Run("missing_MemTotal_returns_error", func(t *testing.T) {
		if _, err := ParseMemInfo("MemFree: 1000 kB\n"); err == nil {
			t.Fatal("expected error when MemTotal is missing")
		}
	})
}

// ============================================================================
// 3. Disk Collector & OpenWrt/Padavan Deduplication Tests
// ============================================================================

func TestParseMountsAndOctalUnescape(t *testing.T) {
	t.Parallel()

	const fixture = `# comment line

/dev/sda1 /mnt/My\040Drive\011Tab\012NL\134Back\043Hash ext4 rw,relatime 0 0
/dev/sdb1 /mnt/literal\134040dir vfat rw 0 0
/dev/sdc1 /mnt/bad\777octal xfs ro 0 0
malformed_only_two_cols /mnt
`
	entries := ParseMounts(fixture)
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d, want 3: %+v", len(entries), entries)
	}
	wantMP0 := "/mnt/My Drive\tTab\nNL\\Back#Hash"
	if entries[0].MountPoint != wantMP0 {
		t.Fatalf("entries[0].MountPoint = %q, want %q", entries[0].MountPoint, wantMP0)
	}
	// Anti-double-unescape: \134040 MUST become literal `\040`, NOT space!
	if entries[1].MountPoint != `/mnt/literal\040dir` {
		t.Fatalf("double-unescape bug! got %q, want %q", entries[1].MountPoint, `/mnt/literal\040dir`)
	}
	// Invalid octal >255 (\777 = 511) must be preserved literally.
	if entries[2].MountPoint != `/mnt/bad\777octal` {
		t.Fatalf("got %q, want %q", entries[2].MountPoint, `/mnt/bad\777octal`)
	}
}

func TestDiskFilesystemFilteringGeneralVsRouter(t *testing.T) {
	t.Parallel()

	const mountsFixture = `/dev/sda1 / ext4 rw 0 0
/dev/sda2 /data EXT4 rw 0 0
/dev/sdb1 /mnt/usb vfat rw 0 0
/dev/sdc1 /mnt/win ntfs3 rw 0 0
rclone:remote /mnt/cloud fuse.rclone rw 0 0
/dev/sdd1 /mnt/mac hfsplus rw 0 0
/dev/loop0 /snap/core/1 squashfs ro 0 0
/dev/mtdblock6 /overlay jffs2 rw 0 0
ubi0:rootfs_data /mnt/nand ubifs rw 0 0
overlayfs:/overlay /mnt/ovl overlay rw 0 0
overlayfs:/old /mnt/ovl2 overlayfs rw 0 0
ceph:/ /mnt/ceph cephfs rw 0 0
user@host:/ /mnt/ssh fuse.sshfs rw 0 0
tmpfs /tmp tmpfs rw 0 0
devtmpfs /dev devtmpfs rw 0 0
rootfs / rootfs rw 0 0
fusectl /sys/fs/fuse/connections fusectl rw 0 0
nfs:/export /mnt/nfs nfs rw 0 0
//srv/share /mnt/cifs cifs rw 0 0
/dev/sda1 /run/docker/netns ext4 rw 0 0
/dev/sda1 /proc/hidden ext4 rw 0 0
/dev/sda1 /sys/hidden ext4 rw 0 0
/dev/sde1 /run/media/usb ext4 rw 0 0
/dev/sdf1 /system ext4 rw 0 0
`
	procRoot := t.TempDir()
	writeFile(t, filepath.Join(procRoot, "mounts"), mountsFixture)

	generalFS := []string{
		"apfs", "hfs", "ext4", "ext3", "ext2", "f2fs", "reiserfs", "jfs",
		"btrfs", "fuseblk", "zfs", "simfs", "ntfs", "fat32", "vfat", "exfat",
		"xfs", "fuse.rclone",
	}
	routerFS := append(slices.Clone(generalFS), "overlay", "jffs2", "ubifs", "squashfs")

	t.Run("general_edition_rejects_squashfs_cephfs_sshfs_and_never_stats_nfs", func(t *testing.T) {
		var statted []string
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        generalFS,
			DeduplicateOpenWrt: false,
			StatfsFn: func(mp string, out *StatfsStat) error {
				statted = append(statted, mp)
				*out = StatfsStat{Blocks: 1000, Bfree: 400, Bavail: 400, Bsize: 4096}
				return nil
			},
		})
		_, _, disks := c.collectDisks()

		gotMPs := make(map[string]bool)
		for _, d := range disks {
			gotMPs[d.MountPoint] = true
		}

		for _, mustHave := range []string{"/", "/data", "/mnt/usb", "/mnt/win", "/mnt/cloud", "/mnt/mac", "/run/media/usb", "/system"} {
			if !gotMPs[mustHave] {
				t.Errorf("General Edition missing expected mount %q (got %v)", mustHave, gotMPs)
			}
		}
		for _, mustNotHave := range []string{
			"/snap/core/1", "/overlay", "/mnt/nand", "/mnt/ovl", "/mnt/ovl2",
			"/mnt/ceph", "/mnt/ssh", "/tmp", "/dev", "/mnt/nfs", "/mnt/cifs",
			"/run/docker/netns", "/proc/hidden", "/sys/hidden",
		} {
			if gotMPs[mustNotHave] {
				t.Errorf("General Edition MUST NOT match %q", mustNotHave)
			}
		}
		for _, mp := range statted {
			if mp == "/mnt/nfs" || mp == "/mnt/cifs" || mp == "/run/docker/netns" || mp == "/proc/hidden" || mp == "/sys/hidden" {
				t.Errorf("StatfsFn should NEVER be invoked for filtered mount %q", mp)
			}
		}
	})

	t.Run("router_edition_matches_overlay_overlayfs_jffs2_ubifs_squashfs_and_rejects_cephfs_sshfs", func(t *testing.T) {
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: false,
			StatfsFn: func(mp string, out *StatfsStat) error {
				*out = StatfsStat{Blocks: 1000, Bfree: 500, Bavail: 500, Bsize: 4096}
				return nil
			},
		})
		_, _, disks := c.collectDisks()

		gotMPs := make(map[string]bool)
		for _, d := range disks {
			gotMPs[d.MountPoint] = true
		}

		for _, mustHave := range []string{"/snap/core/1", "/overlay", "/mnt/nand", "/mnt/ovl", "/mnt/ovl2"} {
			if !gotMPs[mustHave] {
				t.Errorf("Router Edition missing expected flash mount %q", mustHave)
			}
		}
		for _, mustNotHave := range []string{"/mnt/ceph", "/mnt/ssh", "/tmp", "/mnt/nfs", "/mnt/cifs"} {
			if gotMPs[mustNotHave] {
				t.Errorf("Router Edition MUST NOT match %q", mustNotHave)
			}
		}
	})
}

func TestDiskOpenWrtAndPadavanDeduplication(t *testing.T) {
	t.Parallel()

	const MiB = 1 << 20
	routerFS := []string{"ext4", "vfat", "overlay", "jffs2", "ubifs", "squashfs"}

	mkStat := func(totalMiB, usedMiB uint64) StatfsStat {
		bsize := int64(4096)
		blocks := (totalMiB * MiB) / uint64(bsize)
		usedBlocks := (usedMiB * MiB) / uint64(bsize)
		avail := blocks - usedBlocks
		return StatfsStat{Blocks: blocks, Bfree: avail, Bavail: avail, Bsize: bsize}
	}

	t.Run("openwrt_nor_jffs2_dedup", func(t *testing.T) {
		procRoot := t.TempDir()
		// Real OpenWrt order: /rom and /overlay appear BEFORE /!
		writeFile(t, filepath.Join(procRoot, "mounts"), `/dev/root /rom squashfs ro 0 0
/dev/mtdblock6 /overlay jffs2 rw 0 0
overlayfs:/overlay / overlay rw 0 0
`)
		stats := map[string]StatfsStat{
			"/rom":     mkStat(10, 10),
			"/overlay": mkStat(4, 1),
			"/":        mkStat(4, 1),
		}
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn:           func(mp string, out *StatfsStat) error { *out = stats[mp]; return nil },
		})
		tot, used, disks := c.collectDisks()
		if len(disks) != 3 {
			t.Fatalf("len(disks) = %d, want 3 (all mounts reported in disks[])", len(disks))
		}
		if tot != 4 || used != 1 {
			t.Fatalf("OpenWrt NOR dedup: got (%d, %d) MiB, want (4, 1) MiB", tot, used)
		}
	})

	t.Run("openwrt_nand_ubifs_plus_usb", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `/dev/root /rom squashfs ro 0 0
ubi0:rootfs_data /overlay ubifs rw 0 0
overlayfs:/overlay / overlayfs rw 0 0
/dev/sda1 /mnt/usb ext4 rw 0 0
`)
		stats := map[string]StatfsStat{
			"/rom":     mkStat(16, 16),
			"/overlay": mkStat(64, 12),
			"/":        mkStat(64, 12),
			"/mnt/usb": mkStat(1024, 256),
		}
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn:           func(mp string, out *StatfsStat) error { *out = stats[mp]; return nil },
		})
		tot, used, disks := c.collectDisks()
		if len(disks) != 4 {
			t.Fatalf("len(disks) = %d, want 4", len(disks))
		}
		if tot != 1088 || used != 268 {
			t.Fatalf("OpenWrt NAND+USB: got (%d, %d) MiB, want (1088, 268)", tot, used)
		}
	})

	t.Run("openwrt_extroot_and_backing_device_bind_mount", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `/dev/vda /overlay ext4 rw 0 0
overlay / overlay rw 0 0
/dev/vda /var/lib/docker ext4 rw 0 0
/dev/sdb1 /mnt/extra ext4 rw 0 0
`)
		stats := map[string]StatfsStat{
			"/overlay":        mkStat(100, 20),
			"/":               mkStat(100, 20),
			"/var/lib/docker": mkStat(100, 20),
			"/mnt/extra":      mkStat(50, 5),
		}
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn:           func(mp string, out *StatfsStat) error { *out = stats[mp]; return nil },
		})
		tot, used, _ := c.collectDisks()
		if tot != 150 || used != 25 {
			t.Fatalf("Extroot bind-mount dedup: got (%d, %d), want (150, 25)", tot, used)
		}
	})

	t.Run("synthetic_same_device_overlay", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `overlay /overlay overlay rw 0 0
overlay / overlay rw 0 0
`)
		stats := map[string]StatfsStat{
			"/overlay": mkStat(32, 8),
			"/":        mkStat(32, 8),
		}
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn:           func(mp string, out *StatfsStat) error { *out = stats[mp]; return nil },
		})
		tot, used, _ := c.collectDisks()
		if tot != 32 || used != 8 {
			t.Fatalf("same-device overlay dedup: got (%d, %d), want (32, 8)", tot, used)
		}
	})

	t.Run("padavan_squashfs_root_not_over_deduped", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `rootfs / rootfs rw 0 0
/dev/root / squashfs ro 0 0
/dev/mtdblock5 /etc/storage jffs2 rw 0 0
/dev/sda1 /media/AiDisk_a1 ext4 rw 0 0
`)
		stats := map[string]StatfsStat{
			"/":                mkStat(12, 12),
			"/etc/storage":     mkStat(2, 1),
			"/media/AiDisk_a1": mkStat(500, 100),
		}
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn:           func(mp string, out *StatfsStat) error { *out = stats[mp]; return nil },
		})
		tot, used, disks := c.collectDisks()
		if len(disks) != 3 {
			t.Fatalf("Padavan len(disks) = %d, want 3", len(disks))
		}
		if tot != 514 || used != 113 {
			t.Fatalf("Padavan totals: got (%d, %d), want (514, 113)", tot, used)
		}
	})

	t.Run("openwrt_shadowed_non_overlay_root_and_bind_mount_no_double_count", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `/dev/root / squashfs ro 0 0
/dev/mtdblock6 /overlay jffs2 rw 0 0
overlayfs:/overlay / overlay rw 0 0
`)
		stats := map[string]StatfsStat{
			"/":        mkStat(10, 3),
			"/overlay": mkStat(10, 3),
		}
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn:           func(mp string, out *StatfsStat) error { *out = stats[mp]; return nil },
		})
		tot, used, disks := c.collectDisks()
		if len(disks) != 2 {
			t.Fatalf("len(disks) = %d, want 2 (shadowed /dev/root squashfs excluded)", len(disks))
		}
		if tot != 10 || used != 3 {
			t.Fatalf("shadowed non-overlay / dedup: got (%d, %d) MiB, want (10, 3) MiB", tot, used)
		}

		// Also verify a bind-mount of the shadowed /dev/root is NOT double-counted,
		// while an unrelated USB drive IS still counted.
		procRoot2 := t.TempDir()
		writeFile(t, filepath.Join(procRoot2, "mounts"), `/dev/root / squashfs ro 0 0
/dev/root /mnt/ro-root squashfs ro 0 0
/dev/mtdblock6 /overlay jffs2 rw 0 0
overlayfs:/overlay / overlay rw 0 0
/dev/sda1 /mnt/usb ext4 rw 0 0
`)
		stats2 := map[string]StatfsStat{
			"/":            mkStat(10, 3),
			"/mnt/ro-root": mkStat(12, 12),
			"/overlay":     mkStat(10, 3),
			"/mnt/usb":     mkStat(100, 20),
		}
		c2 := New(Options{
			ProcRoot:           procRoot2,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn:           func(mp string, out *StatfsStat) error { *out = stats2[mp]; return nil },
		})
		tot2, used2, _ := c2.collectDisks()
		if tot2 != 110 || used2 != 23 {
			t.Fatalf("shadowed /dev/root bind-mount + USB dedup: got (%d, %d) MiB, want (110, 23) MiB", tot2, used2)
		}
	})

	t.Run("general_edition_device_dedup_and_pseudo_overflow_guards", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `/dev/sda1 / ext4 rw 0 0
/dev/sda1 /home ext4 rw 0 0
/dev/sdb1 /zero ext4 rw 0 0
/dev/sdc1 /negbsize ext4 rw 0 0
/dev/sdd1 /err ext4 rw 0 0
/dev/sde1 /bavail_gt_blocks ext4 rw 0 0
/dev/sdf1 /huge ext4 rw 0 0
`)
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        []string{"ext4"},
			DeduplicateOpenWrt: false,
			StatfsFn: func(mp string, out *StatfsStat) error {
				switch mp {
				case "/", "/home":
					*out = mkStat(100, 40)
				case "/zero":
					*out = StatfsStat{Blocks: 0, Bsize: 4096}
				case "/negbsize":
					*out = StatfsStat{Blocks: 100, Bsize: -4096}
				case "/err":
					return errors.New("stale mount")
				case "/bavail_gt_blocks":
					*out = StatfsStat{Blocks: 256, Bavail: 500, Bsize: 4096} // 1 MiB, Free clamps to Total, Used = 0
				case "/huge":
					*out = StatfsStat{Blocks: math.MaxUint64, Bavail: 0, Bsize: 4096} // saturates safely
				}
				return nil
			},
		})
		tot, used, disks := c.collectDisks()
		// /, /home, /bavail_gt_blocks, /huge => 4 non-zero mounts
		if len(disks) != 4 {
			t.Fatalf("len(disks) = %d, want 4: %+v", len(disks), disks)
		}
		if disks[2].Total != 256*4096 || disks[2].Free != disks[2].Total || disks[2].Used != 0 || disks[2].Used+disks[2].Free != disks[2].Total {
			t.Fatalf("bavail > blocks invariant failed: got %+v, want Total=Free=%d Used=0", disks[2], 256*4096)
		}
		if disks[3].Total != math.MaxUint64 {
			t.Fatalf("huge Total = %d, want MaxUint64 saturation", disks[3].Total)
		}
		if tot == 0 || used == 0 {
			t.Fatalf("expected non-zero saturated totals, got (%d, %d)", tot, used)
		}
	})

	t.Run("empty_filesystems_yields_non_nil_empty_slice", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), "/dev/sda1 / ext4 rw 0 0\n")
		c := New(Options{
			ProcRoot:    procRoot,
			Filesystems: []string{}, // explicit empty -> match nothing!
		})
		tot, used, disks := c.collectDisks()
		if disks == nil || len(disks) != 0 || tot != 0 || used != 0 {
			t.Fatalf("got tot=%d used=%d disks=%#v, want 0, 0, non-nil empty slice", tot, used, disks)
		}
	})
}

func TestDefaultStatfsSmoke(t *testing.T) {
	t.Parallel()
	var st StatfsStat
	if err := defaultStatfs("/", &st); err != nil {
		t.Fatalf("defaultStatfs(\"/\"): %v", err)
	}
	if st.Blocks == 0 || st.Bsize <= 0 {
		t.Fatalf("unexpected root statfs: %+v", st)
	}
	if err := defaultStatfs("/", nil); err == nil {
		t.Fatal("expected error for nil StatfsStat")
	}
}

// ============================================================================
// 4. Uptime & LoadAvg Tests
// ============================================================================

func TestParseUptimeAndLoadAvg(t *testing.T) {
	t.Parallel()

	uptimeCases := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{"11451.62 17587.40\n", 11451, false},
		{"42 10\r\n", 42, false},
		{"0.45 0.90", 0, false},
		{".50 0.90", 0, false},
		{"18446744073709551615.99 0.00", math.MaxUint64, false},
		{"", 0, true},
		{".", 0, true},
		{"-10.5 0", 0, true},
		{"123.abc 0", 0, true},
		{"NaN 0", 0, true},
	}
	for _, tc := range uptimeCases {
		got, err := ParseUptime(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseUptime(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ParseUptime(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	l1, l5, l15, err := ParseLoadAvg("0.28 0.98 2.16 1/89 161723\n")
	if err != nil || l1 != 0.28 || l5 != 0.98 || l15 != 2.16 {
		t.Fatalf("ParseLoadAvg valid: got (%v,%v,%v,%v)", l1, l5, l15, err)
	}
	for _, bad := range []string{"", "0.1 0.2", "NaN 0.1 0.2", "+Inf 0.1 0.2", "-0.1 0.2 0.3", "abc 0.1 0.2"} {
		if _, _, _, err := ParseLoadAvg(bad); err == nil {
			t.Errorf("ParseLoadAvg(%q): expected error", bad)
		}
	}
}

// ============================================================================
// 5. Pure /proc T/U/P/D Tests (Fixes Issue #361)
// ============================================================================

func TestParseTUPD(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	// TCP IPv4: 2 entries; TCP IPv6: 1 entry + trailing blank line
	writeFile(t, filepath.Join(procRoot, "net", "tcp"), "  sl  local_address rem_address\n   0: 0100007F:0050 00000000:0000\n   1: 0100007F:1F90 00000000:0000\n\n")
	writeFile(t, filepath.Join(procRoot, "net", "tcp6"), "  sl  local_address\n   0: 00000000000000000000000000000001:0050\n")
	// UDP IPv4: header-only (0 sockets); UDP IPv6: intentionally missing (IPv6 disabled router)
	writeFile(t, filepath.Join(procRoot, "net", "udp"), "  sl  local_address rem_address\n")

	// PID 1: normal status with Threads: 5
	writeFile(t, filepath.Join(procRoot, "1", "status"), "Name:\tinit\nState:\tS (sleeping)\nThreads:\t5\n")
	// PID 100: status missing Threads:, falls back to task/ (3 threads)
	writeFile(t, filepath.Join(procRoot, "100", "status"), "Name:\tworker\n")
	for _, tid := range []string{"100", "101", "102"} {
		if err := os.MkdirAll(filepath.Join(procRoot, "100", "task", tid), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// PID 200: missing status, falls back to task/ (2 threads)
	for _, tid := range []string{"200", "201"} {
		if err := os.MkdirAll(filepath.Join(procRoot, "200", "task", tid), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// PID 300: vanished PID (empty dir with neither status nor task) -> skipped cleanly!
	if err := os.MkdirAll(filepath.Join(procRoot, "300"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-PID entries: regular file "999" (ENOTDIR), "0", "self", "sys" -> ignored!
	writeFile(t, filepath.Join(procRoot, "999"), "not a directory")
	if err := os.MkdirAll(filepath.Join(procRoot, "0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(procRoot, "self"), 0o755); err != nil {
		t.Fatal(err)
	}

	tcp, udp, procs, threads := ParseTUPD(procRoot)
	if tcp != 3 || udp != 0 || procs != 3 || threads != 10 {
		t.Fatalf("ParseTUPD = (tcp=%d, udp=%d, proc=%d, thread=%d), want (3, 0, 3, 10)", tcp, udp, procs, threads)
	}

	// DisableTUPD must return zeros even when procRoot has data.
	c := New(Options{ProcRoot: procRoot, DisableTUPD: true, DisableExtra: true})
	var req proto.StatRequest
	c.Snapshot(&req)
	if req.TCP != 0 || req.UDP != 0 || req.Process != 0 || req.Thread != 0 {
		t.Fatalf("DisableTUPD failed: got (%d,%d,%d,%d)", req.TCP, req.UDP, req.Process, req.Thread)
	}
}

func TestParseTUPDLiveProcSmoke(t *testing.T) {
	t.Parallel()
	_, _, procs, threads := ParseTUPD("/proc")
	if procs == 0 || threads < procs {
		t.Fatalf("live /proc TUPD invariant violated: procs=%d threads=%d", procs, threads)
	}
}

// ============================================================================
// 6. Network Parser, Filtering & 32-bit Wrap/Reset Tests
// ============================================================================

func TestParseProcNetDev(t *testing.T) {
	t.Parallel()

	const fixture = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 12345     100    0    0    0     0          0         0    12345     100    0    0    0     0       0          0
  eth0:123456789012345  1000    0    0    0     0          0         0 987654321098765  2000    0    0    0     0       0          0
br-lan:    500      10    0    0    0     0          0         0      600      10    0    0    0     0       0          0
badline without colon
malformed: 1 2 3
badnum: abc 1 2 3 4 5 6 7 def
`
	stats, err := ParseProcNetDev([]byte(fixture))
	if err != nil {
		t.Fatalf("ParseProcNetDev: %v", err)
	}
	if len(stats) != 3 {
		t.Fatalf("len(stats) = %d, want 3: %+v", len(stats), stats)
	}
	if stats[0].Name != "lo" || stats[0].RxBytes != 12345 || stats[0].TxBytes != 12345 {
		t.Fatalf("unexpected lo: %+v", stats[0])
	}
	if stats[1].Name != "eth0" || stats[1].RxBytes != 123456789012345 || stats[1].TxBytes != 987654321098765 {
		t.Fatalf("unexpected eth0 (zero-space after colon): %+v", stats[1])
	}
	if stats[2].Name != "br-lan" || stats[2].RxBytes != 500 || stats[2].TxBytes != 600 {
		t.Fatalf("unexpected br-lan: %+v", stats[2])
	}
}

func TestNetFilter(t *testing.T) {
	t.Parallel()

	// Default exclusions skip lo, docker0, veth123, br-lan, but allow eth0 & pppoe-wan.
	cDefault := New(Options{})
	for _, skipped := range []string{"lo", "  lo  ", "docker0", "veth9ab1", "vnet0", "vmbr0", "kube-ipvs0", "br-lan"} {
		if !cDefault.skipIface(skipped) {
			t.Errorf("default ExcludeIfaces should skip %q", skipped)
		}
	}
	for _, kept := range []string{"eth0", "pppoe-wan", "wlan0", "ens3"} {
		if cDefault.skipIface(kept) {
			t.Errorf("default ExcludeIfaces should keep %q", kept)
		}
	}

	// Explicit -i allowlist overrides default exclusions (even -i lo works!).
	cAllow := New(Options{Ifaces: []string{" lo ", "eth0"}})
	if cAllow.skipIface("lo") || cAllow.skipIface("  eth0") || !cAllow.skipIface("eth1") {
		t.Fatalf("explicit Ifaces allowlist failed")
	}

	// Explicit empty ExcludeIfaces ([]string{} from `-e ""`) excludes nothing.
	cEmptyExcl := New(Options{ExcludeIfaces: []string{}})
	if cEmptyExcl.skipIface("lo") || cEmptyExcl.skipIface("docker0") || cEmptyExcl.skipIface("br-lan") {
		t.Fatalf("explicit empty ExcludeIfaces must not exclude anything")
	}
}

func TestNet32BitWrapAndReset(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	t.Run("single_and_multi_32bit_wrap_across_8GiB", func(t *testing.T) {
		nt := newNetTracker()
		// Baseline near 4 GiB
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 4294960000, TxBytes: 0xFFFFFFFF}}, t0, nil, defaultExcludeIfaces[:])
		if nt.rxRate.Load() != 0 || nt.totalIn.Load() != 4294960000 {
			t.Fatalf("baseline mismatch: rx=%d in=%d", nt.rxRate.Load(), nt.totalIn.Load())
		}

		// 1st wrap: Rx wraps 4294960000 -> 10000 (delta = 17296); Tx wraps 0xFFFFFFFF -> 0 (delta = 1)
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 10000, TxBytes: 0}}, t0.Add(time.Second), nil, defaultExcludeIfaces[:])
		if nt.rxRate.Load() != 17296 || nt.totalIn.Load() != 4294960000+17296 {
			t.Fatalf("1st wrap Rx mismatch: rx=%d in=%d", nt.rxRate.Load(), nt.totalIn.Load())
		}
		if nt.txRate.Load() != 1 || nt.totalOut.Load() != u32Modulus {
			t.Fatalf("1st wrap Tx boundary mismatch: tx=%d out=%d", nt.txRate.Load(), nt.totalOut.Load())
		}

		// Climb near 4 GiB again on raw counter (total is now > 4 GiB, raw stays <= u32Max)
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 4294950000, TxBytes: 4294950000}}, t0.Add(2*time.Second), nil, defaultExcludeIfaces[:])
		// 2nd wrap past 8 GiB: 4294950000 -> 20000 (delta = 37296)
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 20000, TxBytes: 20000}}, t0.Add(3*time.Second), nil, defaultExcludeIfaces[:])
		wantRxTotal := uint64(2)*u32Modulus + 20000
		if nt.rxRate.Load() != 37296 || nt.totalIn.Load() != wantRxTotal {
			t.Fatalf("2nd wrap (8 GiB) mismatch: rx=%d in=%d wantIn=%d", nt.rxRate.Load(), nt.totalIn.Load(), wantRxTotal)
		}
	})

	t.Run("resets_100MB_3_5GB_3_5GiB_and_64bit_sticky", func(t *testing.T) {
		nt := newNetTracker()
		// 100 MB -> 0 reset
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 100_000_000}}, t0, nil, nil)
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 0}}, t0.Add(time.Second), nil, nil)
		if nt.rxRate.Load() != 0 || nt.totalIn.Load() != 100_000_000 {
			t.Fatalf("100MB->0 reset failed: rx=%d in=%d", nt.rxRate.Load(), nt.totalIn.Load())
		}

		// 3.5 GB -> 0 reset (no false wrap)
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 3_500_000_000}}, t0.Add(2*time.Second), nil, nil)
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 0}}, t0.Add(3*time.Second), nil, nil)
		if nt.rxRate.Load() != 0 || nt.totalIn.Load() != 3_600_000_000 {
			t.Fatalf("3.5GB->0 reset failed: rx=%d in=%d", nt.rxRate.Load(), nt.totalIn.Load())
		}

		// 3.5 GiB (exact 512 MiB from 4 GiB) -> 0 reset (strict < prevents false wrap)
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 3758096384}}, t0.Add(4*time.Second), nil, nil)
		prevTot := nt.totalIn.Load()
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 0}}, t0.Add(5*time.Second), nil, nil)
		if nt.rxRate.Load() != 0 || nt.totalIn.Load() != prevTot {
			t.Fatalf("3.5GiB->0 reset failed: rx=%d in=%d prev=%d", nt.rxRate.Load(), nt.totalIn.Load(), prevTot)
		}

		// 64-bit counter 10 GB -> 0 reset, then sticky seen64 prevents fake 32-bit wrap at 4.29 GB -> 1000
		nt64 := newNetTracker()
		nt64.Update([]NetDevStat{{Name: "eth0", RxBytes: 10_000_000_000}}, t0, nil, nil)
		nt64.Update([]NetDevStat{{Name: "eth0", RxBytes: 0}}, t0.Add(time.Second), nil, nil)
		if nt64.rxRate.Load() != 0 || nt64.totalIn.Load() != 10_000_000_000 {
			t.Fatalf("64-bit reset failed: rx=%d in=%d", nt64.rxRate.Load(), nt64.totalIn.Load())
		}
		nt64.Update([]NetDevStat{{Name: "eth0", RxBytes: 4294960000}}, t0.Add(2*time.Second), nil, nil)
		totBefore := nt64.totalIn.Load()
		nt64.Update([]NetDevStat{{Name: "eth0", RxBytes: 1000}}, t0.Add(3*time.Second), nil, nil)
		if nt64.rxRate.Load() != 0 || nt64.totalIn.Load() != totBefore+1000 {
			t.Fatalf("sticky seen64 failed: rx=%d in=%d want=%d", nt64.rxRate.Load(), nt64.totalIn.Load(), totBefore+1000)
		}
	})

	t.Run("jitter_and_stall_3_5GiB_reset_guard_and_genuine_wraps", func(t *testing.T) {
		const (
			gib35 uint64 = 3758096384 // exact 3.5 GiB (0xE0000000; 512 MiB below 4 GiB)
			gib36 uint64 = 3865470566 // ~3.6 GiB (~409.6 MiB below 4 GiB)
		)
		for _, dt := range []time.Duration{
			1000 * time.Millisecond,
			1005 * time.Millisecond,
			1500 * time.Millisecond,
			2000 * time.Millisecond,
			5000 * time.Millisecond,
		} {
			for _, startVal := range []uint64{gib35, gib36} {
				nt := newNetTracker()
				nt.Update([]NetDevStat{{Name: "eth0", RxBytes: startVal}}, t0, nil, nil)
				nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 0}}, t0.Add(dt), nil, nil)
				if nt.rxRate.Load() != 0 || nt.totalIn.Load() != startVal {
					t.Fatalf("reset %d->0 at dt=%v falsely wrapped: rxRate=%d totalIn=%d want=%d",
						startVal, dt, nt.rxRate.Load(), nt.totalIn.Load(), startVal)
				}
			}
		}

		// Genuine high-rate 32-bit wraps must still unwrap cleanly:
		// 1) 4294960000 -> 10000 at dt=1.005s (delta=17296)
		ntSmall := newNetTracker()
		ntSmall.Update([]NetDevStat{{Name: "eth0", RxBytes: 4294960000}}, t0, nil, nil)
		ntSmall.Update([]NetDevStat{{Name: "eth0", RxBytes: 10000}}, t0.Add(1005*time.Millisecond), nil, nil)
		wantSmallRate := uint64(math.Round(17296.0 / 1.005))
		if ntSmall.rxRate.Load() != wantSmallRate || ntSmall.totalIn.Load() != 4294960000+17296 {
			t.Fatalf("small wrap at dt=1.005s failed: rxRate=%d (want %d) totalIn=%d",
				ntSmall.rxRate.Load(), wantSmallRate, ntSmall.totalIn.Load())
		}

		// 2) 4200000000 -> 50000000 at dt=1.000s (~145 MB/s = ~1.16 Gbps, exceeds 1 Gbps MT7621)
		ntGig := newNetTracker()
		ntGig.Update([]NetDevStat{{Name: "eth0", RxBytes: 4200000000}}, t0, nil, nil)
		ntGig.Update([]NetDevStat{{Name: "eth0", RxBytes: 50000000}}, t0.Add(time.Second), nil, nil)
		wantGigDelta := (u32Modulus - 4200000000) + 50000000
		if ntGig.rxRate.Load() != wantGigDelta || ntGig.totalIn.Load() != 4200000000+wantGigDelta {
			t.Fatalf("1.16 Gbps wrap at dt=1s failed: rxRate=%d totalIn=%d wantDelta=%d",
				ntGig.rxRate.Load(), ntGig.totalIn.Load(), wantGigDelta)
		}

		// 3) 4100000000 -> 100000000 at dt=2.000s (~147 MB/s over 2s stall, < 384 MiB hard cap)
		ntStall := newNetTracker()
		ntStall.Update([]NetDevStat{{Name: "eth0", RxBytes: 4100000000}}, t0, nil, nil)
		ntStall.Update([]NetDevStat{{Name: "eth0", RxBytes: 100000000}}, t0.Add(2*time.Second), nil, nil)
		wantStallDelta := (u32Modulus - 4100000000) + 100000000
		wantStallRate := wantStallDelta / 2
		if ntStall.rxRate.Load() != wantStallRate || ntStall.totalIn.Load() != 4100000000+wantStallDelta {
			t.Fatalf("2s-stall wrap failed: rxRate=%d (want %d) totalIn=%d",
				ntStall.rxRate.Load(), wantStallRate, ntStall.totalIn.Load())
		}
	})

	t.Run("multi_nic_independent_wrap_and_disappear_reappear_and_zero_dt", func(t *testing.T) {
		nt := newNetTracker()
		nt.Update([]NetDevStat{
			{Name: "eth0", RxBytes: 4294960000},
			{Name: "wlan0", RxBytes: 1_000_000_000},
			{Name: "pppoe-wan", RxBytes: 50_000_000},
		}, t0, nil, nil)

		// eth0 wraps, wlan0 steady, pppoe-wan disappears
		nt.Update([]NetDevStat{
			{Name: "eth0", RxBytes: 10000},
			{Name: "wlan0", RxBytes: 1_000_001_000},
		}, t0.Add(time.Second), nil, nil)
		if nt.rxRate.Load() != 17296+1000 {
			t.Fatalf("multi-NIC wrap rate = %d, want %d", nt.rxRate.Load(), 17296+1000)
		}
		wantTot := uint64(4294960000+17296) + 1_000_001_000 + 50_000_000
		if nt.totalIn.Load() != wantTot {
			t.Fatalf("multi-NIC totalIn = %d, want %d", nt.totalIn.Load(), wantTot)
		}

		// pppoe-wan returns at 500 bytes (recreated interface) -> monotonic total, 0 rate spike
		nt.Update([]NetDevStat{
			{Name: "eth0", RxBytes: 10000},
			{Name: "wlan0", RxBytes: 1_000_001_000},
			{Name: "pppoe-wan", RxBytes: 500},
		}, t0.Add(2*time.Second), nil, nil)
		if nt.rxRate.Load() != 0 || nt.totalIn.Load() != wantTot+500 {
			t.Fatalf("reappeared iface failed: rx=%d in=%d want=%d", nt.rxRate.Load(), nt.totalIn.Load(), wantTot+500)
		}

		// Zero / negative dt guard
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 20000}}, t0.Add(2*time.Second), nil, nil)
		if nt.rxRate.Load() != 0 {
			t.Fatalf("zero dt rate = %d, want 0", nt.rxRate.Load())
		}
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 30000}}, t0.Add(time.Second), nil, nil)
		if nt.rxRate.Load() != 0 {
			t.Fatalf("negative dt rate = %d, want 0", nt.rxRate.Load())
		}
	})
}

// ============================================================================
// 7. Vnstat v1/v2, Month-Rotate & Graceful Degradation Tests
// ============================================================================

func TestParseVnstatV1AndV2(t *testing.T) {
	t.Parallel()

	// Verbatim upstream vnstat 1.15 fixture (client/src/vnstat.rs:192)
	const jsonV1 = `{"vnstatversion":"1.15","jsonversion":"1","interfaces":[{"id":"eth0","nick":"eth0","created":{"date":{"year":2022,"month":11,"day":8}},"updated":{"date":{"year":2022,"month":11,"day":8},"time":{"hour":17,"minutes":9}},"traffic":{"total":{"rx":376720,"tx":3780},"months":[{"id":0,"date":{"year":2022,"month":11},"rx":100000,"tx":1000}]}}]}`
	nowNov := time.Date(2022, 11, 8, 17, 10, 0, 0, time.UTC)

	totIn, totOut, mIn, mOut, err := ParseVnstatJSON([]byte(jsonV1), 1, nowNov, nil)
	if err != nil {
		t.Fatalf("ParseVnstatJSON v1: %v", err)
	}
	if totIn != 376720*1024 || totOut != 3780*1024 || mIn != 100000*1024 || mOut != 1000*1024 {
		t.Fatalf("v1 scaling mismatch: (%d,%d,%d,%d)", totIn, totOut, mIn, mOut)
	}

	// v1 with mr > 1 must error cleanly (no panic).
	if _, _, _, _, err := ParseVnstatJSON([]byte(jsonV1), 15, nowNov, nil); err == nil {
		t.Fatal("expected error for vnstat v1 with mr > 1")
	}

	// Verbatim upstream vnstat 2.9 multi-interface fixture (eth0 + eth1 + nebula)
	const jsonV2 = `{"vnstatversion":"2.9","jsonversion":"2","interfaces":[
		{"name":"eth0","traffic":{"total":{"rx":2192363238140,"tx":2052041474498},"month":[{"id":35,"date":{"year":2022,"month":10},"rx":38991886948,"tx":45623593944},{"id":38,"date":{"year":2022,"month":11},"rx":6508748853,"tx":11869178901}]}},
		{"name":"docker0","traffic":{"total":{"rx":999999,"tx":888888},"month":[{"id":1,"date":{"year":2022,"month":11},"rx":999,"tx":888}]}},
		{"name":"eth1","traffic":{"total":{"rx":3264,"tx":248603366},"month":[{"id":37,"date":{"year":2022,"month":11},"rx":0,"tx":13090}]}}
	]}`
	skipDocker := func(name string) bool { return skipIface(name, nil, defaultExcludeIfaces[:]) }
	totIn, totOut, mIn, mOut, err = ParseVnstatJSON([]byte(jsonV2), 1, nowNov, skipDocker)
	if err != nil {
		t.Fatalf("ParseVnstatJSON v2: %v", err)
	}
	if totIn != 2192363238140+3264 || totOut != 2052041474498+248603366 {
		t.Fatalf("v2 totals mismatch: (%d, %d)", totIn, totOut)
	}
	if mIn != 6508748853 || mOut != 11869178901+13090 {
		t.Fatalf("v2 month mismatch: (%d, %d)", mIn, mOut)
	}
}

func TestParseVnstatV2MonthRotateEdgeCases(t *testing.T) {
	t.Parallel()

	// Cross-year rollover: now = 2026-01-10, mr = 15 => Dec 15..31, 2025 + Jan 1..10, 2026
	const yearRollJSON = `{"vnstatversion":"2.9","jsonversion":"2","interfaces":[{"name":"eth0","traffic":{
		"total":{"rx":10000,"tx":20000},
		"day":[
			{"id":1,"date":{"year":2025,"month":12,"day":14},"rx":100,"tx":100},
			{"id":2,"date":{"year":2025,"month":12,"day":15},"rx":200,"tx":300},
			{"id":3,"date":{"year":2025,"month":12,"day":31},"rx":400,"tx":500},
			{"id":4,"date":{"year":2026,"month":1,"day":1},"rx":600,"tx":700},
			{"id":5,"date":{"year":2026,"month":1,"day":10},"rx":800,"tx":900},
			{"id":6,"date":{"year":2026,"month":1,"day":15},"rx":999,"tx":999}
		]
	}}]}`
	_, _, mIn, mOut, err := ParseVnstatJSON([]byte(yearRollJSON), 15, time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatalf("year rollover: %v", err)
	}
	if mIn != 200+400+600+800 || mOut != 300+500+700+900 {
		t.Fatalf("year rollover mismatch: got (%d, %d), want (2000, 2400)", mIn, mOut)
	}

	// Exact boundary curDay == mr (2026-01-15, mr=15): only Jan >= 15
	_, _, mIn, mOut, err = ParseVnstatJSON([]byte(yearRollJSON), 15, time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatalf("curDay==mr: %v", err)
	}
	if mIn != 999 || mOut != 999 {
		t.Fatalf("curDay==mr mismatch: got (%d, %d), want (999, 999)", mIn, mOut)
	}

	// Leap year Feb 28 + Feb 29 (now = 2024-03-05, mr = 28)
	const leapJSON = `{"vnstatversion":"2.9","jsonversion":"2","interfaces":[{"name":"eth0","traffic":{
		"total":{"rx":5000,"tx":5000},
		"day":[
			{"id":1,"date":{"year":2024,"month":2,"day":27},"rx":10,"tx":10},
			{"id":2,"date":{"year":2024,"month":2,"day":28},"rx":100,"tx":200},
			{"id":3,"date":{"year":2024,"month":2,"day":29},"rx":300,"tx":400},
			{"id":4,"date":{"year":2024,"month":3,"day":5},"rx":500,"tx":600}
		]
	}}]}`
	_, _, mIn, mOut, err = ParseVnstatJSON([]byte(leapJSON), 28, time.Date(2024, 3, 5, 0, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatalf("leap year mr=28: %v", err)
	}
	if mIn != 100+300+500 || mOut != 200+400+600 {
		t.Fatalf("leap year mismatch: got (%d, %d), want (900, 1200)", mIn, mOut)
	}

	// Saturating sub & v1 multiplication overflow guard
	const overflowV1 = `{"vnstatversion":"1.15","jsonversion":"1","interfaces":[{"id":"eth0","traffic":{"total":{"rx":18446744073709551615,"tx":10},"months":[{"id":0,"date":{"year":2026,"month":1},"rx":50,"tx":100}]}}]}`
	totIn, totOut, mIn, mOut, err := ParseVnstatJSON([]byte(overflowV1), 1, time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatalf("overflowV1: %v", err)
	}
	if totIn != math.MaxUint64 || satSub(totOut, mOut) != 0 {
		t.Fatalf("saturation failed: totIn=%d totOut=%d mIn=%d mOut=%d", totIn, totOut, mIn, mOut)
	}

	// Invalid MR, null, unsupported jsonversion
	for _, mr := range []uint32{0, 29, 100} {
		if _, _, _, _, err := ParseVnstatJSON([]byte(yearRollJSON), mr, time.Now(), nil); err == nil {
			t.Errorf("expected error for invalid mr=%d", mr)
		}
	}
	for _, bad := range []string{"", "null", "{", "{}", `{"jsonversion":"3"}`} {
		if _, _, _, _, err := ParseVnstatJSON([]byte(bad), 1, time.Now(), nil); err == nil {
			t.Errorf("expected error for bad vnstat JSON %q", bad)
		}
	}
}

func TestVnstatGracefulDegradationAndRateLimit(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	writeFile(t, filepath.Join(procRoot, "net", "dev"), `Inter-| Receive | Transmit
 face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed
  eth0: 50000 10 0 0 0 0 0 0 80000 20 0 0 0 0 0 0
`)

	var (
		clockMu  sync.Mutex
		fakeNow  = time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
		warnCnt  atomic.Int32
		failMode atomic.Bool
		lastArgs []string
		argsMu   sync.Mutex
	)
	failMode.Store(true)

	c := New(Options{
		ProcRoot:     procRoot,
		DisableExtra: true,
		DisableTUPD:  true,
		Vnstat:       true,
		VnstatMR:     15,
		NowFn: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return fakeNow
		},
		WarnFn: func(format string, args ...any) {
			warnCnt.Add(1)
		},
		VnstatCmdFn: func(ctx context.Context, bin string, args ...string) ([]byte, error) {
			argsMu.Lock()
			lastArgs = slices.Clone(args)
			argsMu.Unlock()
			if failMode.Load() {
				return nil, errors.New("vnstatd not running")
			}
			return []byte(`{"vnstatversion":"2.9","jsonversion":"2","interfaces":[{"name":"eth0","traffic":{"total":{"rx":9000,"tx":7000},"day":[{"id":1,"date":{"year":2026,"month":4,"day":15},"rx":1000,"tx":500},{"id":2,"date":{"year":2026,"month":5,"day":10},"rx":2000,"tx":1500}]}}]}`), nil
		},
	})

	// 1st failure: warns once, falls back to /proc/net/dev
	var req proto.StatRequest
	req.LastNetworkIn = 12345 // stale value must be cleared to 0 on fallback
	req.LastNetworkOut = 67890
	c.Snapshot(&req)
	if req.Vnstat || req.NetworkIn != 50000 || req.NetworkOut != 80000 || req.LastNetworkIn != 0 || req.LastNetworkOut != 0 {
		t.Fatalf("vnstat fallback mismatch: %+v", req)
	}
	if warnCnt.Load() != 1 {
		t.Fatalf("warnCnt = %d, want 1", warnCnt.Load())
	}
	argsMu.Lock()
	if !slices.Equal(lastArgs, []string{"--json", "d", "32"}) {
		t.Fatalf("vnstat mr=15 args = %v, want [--json d 32]", lastArgs)
	}
	argsMu.Unlock()

	// 2nd failure 10s later: warning suppressed (rate-limited to 60s)
	clockMu.Lock()
	fakeNow = fakeNow.Add(10 * time.Second)
	clockMu.Unlock()
	c.Snapshot(&req)
	if warnCnt.Load() != 1 {
		t.Fatalf("expected rate-limited suppression, warnCnt = %d", warnCnt.Load())
	}

	// 3rd failure 61s after 1st: warns again
	clockMu.Lock()
	fakeNow = fakeNow.Add(55 * time.Second)
	clockMu.Unlock()
	c.Snapshot(&req)
	if warnCnt.Load() != 2 {
		t.Fatalf("expected 2nd warning after >=60s, warnCnt = %d", warnCnt.Load())
	}

	// Recovery: succeeds, populates Vnstat=true and LastNetworkIn/Out, logs recovery
	failMode.Store(false)
	c.Snapshot(&req)
	if !req.Vnstat || req.NetworkIn != 9000 || req.NetworkOut != 7000 || req.LastNetworkIn != 6000 || req.LastNetworkOut != 5000 {
		t.Fatalf("vnstat recovery mismatch: vnstat=%v in=%d out=%d lastIn=%d lastOut=%d",
			req.Vnstat, req.NetworkIn, req.NetworkOut, req.LastNetworkIn, req.LastNetworkOut)
	}
	if warnCnt.Load() != 3 {
		t.Fatalf("expected recovery log, warnCnt = %d, want 3", warnCnt.Load())
	}

	// Missing binary (non-existent VnstatBin, real runner) must gracefully degrade without panicking.
	cMissing := New(Options{
		ProcRoot:     procRoot,
		DisableExtra: true,
		DisableTUPD:  true,
		Vnstat:       true,
		VnstatBin:    filepath.Join(t.TempDir(), "nonexistent-vnstat"),
		WarnFn:       func(string, ...any) {},
	})
	var req2 proto.StatRequest
	cMissing.Snapshot(&req2)
	if req2.Vnstat || req2.NetworkIn != 50000 || req2.NetworkOut != 80000 {
		t.Fatalf("missing vnstat binary fallback mismatch: %+v", req2)
	}

	// Invalid VnstatMR=29 falls back cleanly without panicking.
	cBadMR := New(Options{
		ProcRoot:     procRoot,
		DisableExtra: true,
		DisableTUPD:  true,
		Vnstat:       true,
		VnstatMR:     29,
		WarnFn:       func(string, ...any) {},
	})
	var req3 proto.StatRequest
	cBadMR.Snapshot(&req3)
	if req3.Vnstat || req3.NetworkIn != 50000 {
		t.Fatalf("invalid vnstat-mr fallback mismatch: %+v", req3)
	}
}

func TestVnstatGrandchildHangTermination(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	writeFile(t, filepath.Join(procRoot, "net", "dev"), `Inter-| Receive | Transmit
 face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed
  eth0: 50000 10 0 0 0 0 0 0 80000 20 0 0 0 0 0 0
`)

	t.Run("direct_sh_sleep_15_aborts_promptly_on_timeout", func(t *testing.T) {
		scriptPath := filepath.Join(t.TempDir(), "vnstat_hang.sh")
		if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\nsleep 15\n"), 0o755); err != nil {
			t.Fatalf("write hang script: %v", err)
		}

		c := New(Options{
			ProcRoot:     procRoot,
			DisableExtra: true,
			DisableTUPD:  true,
			Vnstat:       true,
			VnstatBin:    scriptPath,
			WarnFn:       func(string, ...any) {},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		c.Start(ctx)
		defer c.waitStopped()

		start := time.Now()
		var req proto.StatRequest
		c.Snapshot(&req)
		elapsed := time.Since(start)

		if elapsed >= 2*time.Second {
			t.Fatalf("Snapshot hung for %v (want < 2s, far below 15s grandchild sleep)", elapsed)
		}
		if req.Vnstat || req.NetworkIn != 50000 || req.NetworkOut != 80000 {
			t.Fatalf("expected clean fallback to /proc/net/dev: vnstat=%v in=%d out=%d", req.Vnstat, req.NetworkIn, req.NetworkOut)
		}
	})

	t.Run("grandchild_pid_killed_in_process_group_with_zero_leaks", func(t *testing.T) {
		tmpDir := t.TempDir()
		pidFile := filepath.Join(tmpDir, "grandchild.pid")
		pidTmp := pidFile + ".tmp"
		scriptPath := filepath.Join(tmpDir, "vnstat_grandchild.sh")
		script := fmt.Sprintf("#!/bin/sh\nsleep 15 &\npid=$!\necho \"$pid\" > %q\nmv %q %q\nwait \"$pid\"\n", pidTmp, pidTmp, pidFile)
		if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
			t.Fatalf("write grandchild script: %v", err)
		}

		var grandchildPID atomic.Int64
		t.Cleanup(func() {
			if pid := int(grandchildPID.Load()); pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		})

		c := New(Options{
			ProcRoot:     procRoot,
			DisableExtra: true,
			DisableTUPD:  true,
			Vnstat:       true,
			VnstatBin:    scriptPath,
			WarnFn:       func(string, ...any) {},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c.Start(ctx)
		defer c.waitStopped()

		// Cancel as soon as the grandchild sleep process is confirmed alive.
		watcherDone := make(chan struct{})
		go func() {
			defer close(watcherDone)
			deadline := time.Now().Add(1500 * time.Millisecond)
			for time.Now().Before(deadline) {
				if b, err := os.ReadFile(pidFile); err == nil {
					if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
						grandchildPID.Store(int64(pid))
						time.Sleep(25 * time.Millisecond)
						cancel()
						return
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
		}()

		start := time.Now()
		var req proto.StatRequest
		c.Snapshot(&req)
		elapsed := time.Since(start)
		<-watcherDone

		if elapsed >= 2500*time.Millisecond {
			t.Fatalf("Snapshot hung for %v (want prompt termination far below 15s)", elapsed)
		}
		if req.Vnstat || req.NetworkIn != 50000 || req.NetworkOut != 80000 {
			t.Fatalf("expected clean fallback to /proc/net/dev: vnstat=%v in=%d out=%d", req.Vnstat, req.NetworkIn, req.NetworkOut)
		}

		pid := int(grandchildPID.Load())
		if pid <= 0 {
			t.Fatalf("expected grandchild sleep PID to be recorded before cancel")
		}

		// Verify the grandchild was killed (ESRCH or already reaped; allow brief reap delay).
		dead := false
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			err := syscall.Kill(pid, 0)
			if errors.Is(err, syscall.ESRCH) {
				dead = true
				break
			}
			// If reparented to a non-reaping subreaper, verify at minimum it is zombie ('Z').
			if b, rerr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); rerr == nil {
				s := string(b)
				if idx := strings.LastIndexByte(s, ')'); idx >= 0 && idx+2 < len(s) && s[idx+2] == 'Z' {
					dead = true
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !dead {
			t.Fatalf("grandchild sleep process %d survived process-group SIGKILL", pid)
		}
	})

	t.Run("defaultRunVnstat_fast_success_and_timeout_error", func(t *testing.T) {
		tmpDir := t.TempDir()
		okScript := filepath.Join(tmpDir, "vnstat_ok.sh")
		if err := os.WriteFile(okScript, []byte("#!/bin/sh\nprintf '{\"jsonversion\":\"2\"}'\n"), 0o755); err != nil {
			t.Fatalf("write ok script: %v", err)
		}
		out, err := defaultRunVnstat(context.Background(), okScript)
		if err != nil || string(out) != `{"jsonversion":"2"}` {
			t.Fatalf("defaultRunVnstat fast success failed: out=%q err=%v", string(out), err)
		}

		hangScript := filepath.Join(tmpDir, "vnstat_hang2.sh")
		if err := os.WriteFile(hangScript, []byte("#!/bin/sh\nsleep 15\n"), 0o755); err != nil {
			t.Fatalf("write hang2 script: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = defaultRunVnstat(ctx, hangScript)
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("defaultRunVnstat hung for %v", elapsed)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("defaultRunVnstat timeout err = %v, want DeadlineExceeded", err)
		}
	})
}

// ============================================================================
// 8. SysInfo, OSRelease, MIPS/ARM/x86 CPUInfo, Utsname, sys_id & Table Tests
// ============================================================================

func TestParseOSReleaseAndServerOSListParity(t *testing.T) {
	t.Parallel()

	// Exact server OS_LIST from upstream server/src/stats.rs:23-25
	serverOSList := []string{"centos", "debian", "ubuntu", "arch", "windows", "macos", "pi", "android", "linux", "freebsd"}
	matchServerOS := func(osRelease string) string {
		low := strings.ToLower(osRelease)
		for _, osName := range serverOSList {
			if strings.Contains(low, osName) {
				return osName
			}
		}
		return ""
	}

	cases := []struct {
		name         string
		raw          string
		wantLong     string
		wantServerOS string
	}{
		{
			name: "openwrt_single_quoted",
			raw: `DISTRIB_ID='OpenWrt'
DISTRIB_RELEASE='23.05.5'
DISTRIB_DESCRIPTION='OpenWrt 23.05.5 r24106-10cc5fcd00'
`,
			wantLong:     "Linux (OpenWrt 23.05.5)",
			wantServerOS: "linux",
		},
		{
			name: "ubuntu_24_04",
			raw: `PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
ID=ubuntu
`,
			wantLong:     "Linux (Ubuntu 24.04)",
			wantServerOS: "ubuntu",
		},
		{
			name: "debian_12",
			raw: `NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
`,
			wantLong:     "Linux (Debian GNU/Linux 12)",
			wantServerOS: "debian",
		},
		{
			name: "arch_no_version_id",
			raw: `NAME="Arch Linux"
ID=arch
`,
			wantLong:     "Linux (Arch Linux)",
			wantServerOS: "arch",
		},
		{
			name: "alpine_3_20",
			raw: `NAME="Alpine Linux"
ID=alpine
VERSION_ID=3.20.3 # inline comment
`,
			wantLong: "Linux (Alpine Linux 3.20.3)",
			// Upstream stat_server scans OS_LIST substring-by-substring ("pi" before "linux")
			// so "alPIne" matches "pi" identically to upstream Rust sysinfo::long_os_version().
			wantServerOS: "pi",
		},
		{
			name: "centos_7",
			raw: `NAME="CentOS Linux"
VERSION_ID="7"
ID="centos"
`,
			wantLong:     "Linux (CentOS Linux 7)",
			wantServerOS: "centos",
		},
		{
			name: "fedora_40",
			raw: `NAME="Fedora Linux"
VERSION_ID=40
`,
			wantLong:     "Linux (Fedora Linux 40)",
			wantServerOS: "linux",
		},
		{
			name: "lsb_release_legacy",
			raw: `DISTRIB_ID=Ubuntu
DISTRIB_RELEASE=22.04
DISTRIB_DESCRIPTION="Ubuntu 22.04.4 LTS"
`,
			wantLong:     "Linux (Ubuntu 22.04)",
			wantServerOS: "ubuntu",
		},
		{
			name: "quoted_values_with_trailing_inline_comments",
			raw: `NAME="Ubuntu" # inline comment
VERSION_ID='24.04' # another
`,
			wantLong:     "Linux (Ubuntu 24.04)",
			wantServerOS: "ubuntu",
		},
		{
			name: "openwrt_single_quoted_with_trailing_comment",
			raw: `DISTRIB_ID='OpenWrt' # custom
DISTRIB_RELEASE='23.05.5' # release
`,
			wantLong:     "Linux (OpenWrt 23.05.5)",
			wantServerOS: "linux",
		},
		{
			name:         "double_quoted_hash_preserved_with_trailing_comment",
			raw:          "NAME=\"Foo # Bar\" # trailing\n",
			wantLong:     "Linux (Foo # Bar)",
			wantServerOS: "linux",
		},
		{
			name:         "single_quoted_hash_preserved_with_trailing_comment",
			raw:          "DISTRIB_ID='OpenWrt #1' # note\n",
			wantLong:     "Linux (OpenWrt #1)",
			wantServerOS: "linux",
		},
		{
			name:         "comment_only_unquoted_value_ignored",
			raw:          "NAME=\"Debian\"\nVERSION_ID= # comment only\n",
			wantLong:     "Linux (Debian)",
			wantServerOS: "debian",
		},
		{
			name:         "whitespace_only_quoted_no_panic",
			raw:          "NAME=\"   \"\nVERSION_ID=\"\"\n",
			wantLong:     "Linux",
			wantServerOS: "linux",
		},
		{
			name:         "empty_padavan_fallback",
			raw:          "",
			wantLong:     "Linux",
			wantServerOS: "linux",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rel := ParseOSRelease([]byte(tc.raw))
			got := rel.FormatLongOSVersion()
			if got != tc.wantLong {
				t.Fatalf("FormatLongOSVersion() = %q, want %q", got, tc.wantLong)
			}
			if srvOS := matchServerOS(got); srvOS != tc.wantServerOS {
				t.Fatalf("server OS_LIST match for %q = %q, want %q", got, srvOS, tc.wantServerOS)
			}
		})
	}

	t.Run("unquote_escaped_quotes_backslashes_and_unclosed_fallback", func(t *testing.T) {
		rel := ParseOSRelease([]byte("NAME=\"He said \\\"hi\\\"\" # note\nVERSION_ID=\"v1\\\\\" # slash\n"))
		if rel.Name != `He said "hi"` {
			t.Fatalf("escaped quote Name = %q, want %q", rel.Name, `He said "hi"`)
		}
		if rel.VersionID != `v1\` {
			t.Fatalf("escaped backslash VersionID = %q, want %q", rel.VersionID, `v1\`)
		}

		// Unclosed quotes must not panic and should fall back safely to unquoted comment stripping.
		relUnclosed := ParseOSRelease([]byte("NAME=\"Unclosed # comment\nVERSION_ID='UnclosedSingle # comment\n"))
		if relUnclosed.Name != `"Unclosed` || relUnclosed.VersionID != `'UnclosedSingle` {
			t.Fatalf("unclosed quote fallback mismatch: %+v", relUnclosed)
		}
	})
}

func TestNewDefaultsAndEditionIsolation(t *testing.T) {
	t.Parallel()

	c := New(Options{})
	if c.opts.ProcRoot != "/proc" || c.opts.EtcRoot != "/etc" {
		t.Fatalf("default roots = (%q, %q), want (/proc, /etc)", c.opts.ProcRoot, c.opts.EtcRoot)
	}
	if c.opts.VnstatMR != 1 {
		t.Fatalf("default VnstatMR = %d, want 1", c.opts.VnstatMR)
	}
	if len(c.opts.ExcludeIfaces) != 7 {
		t.Fatalf("default ExcludeIfaces len = %d, want 7: %v", len(c.opts.ExcludeIfaces), c.opts.ExcludeIfaces)
	}
	if wantFS := edition.Current().DefaultFilesystems; !slices.Equal(c.opts.Filesystems, wantFS) {
		t.Fatalf("default Filesystems = %v, want %v", c.opts.Filesystems, wantFS)
	}
	// Booleans MUST remain explicit false even under -tags router!
	if c.opts.DeduplicateOpenWrt || c.opts.PreferPersistentSysID || c.opts.DisableTUPD || c.opts.DisableExtra || c.opts.Vnstat {
		t.Fatalf("New(Options{}) must NEVER override boolean options from edition.Current(): %+v", c.opts)
	}
}

func TestParseMIPSCPUInfoMultiArch(t *testing.T) {
	t.Parallel()

	t.Run("mt7620a_openwrt_embedded_colons", func(t *testing.T) {
		const fixture = `system type		: MediaTek MT7620A ver:2 eco:6
machine			: Lenovo Y1
processor		: 0
cpu model		: MIPS 24KEc V5.0
BogoMIPS		: 385.84
`
		got := ParseMIPSCPUInfo([]byte(fixture))
		if got.Count != 1 {
			t.Fatalf("Count = %d, want 1", got.Count)
		}
		if got.Brand != "MediaTek MT7620A ver:2 eco:6 (MIPS 24KEc V5.0)" {
			t.Fatalf("Brand = %q", got.Brand)
		}
		if got.VendorID != "MediaTek" {
			t.Fatalf("VendorID = %q, want MediaTek", got.VendorID)
		}
	})

	t.Run("mt7621_4_threads", func(t *testing.T) {
		const fixture = `system type		: MediaTek MT7621 ver:1 eco:3
processor		: 0
cpu model		: MIPS 1004Kc V2.15
processor		: 1
cpu model		: MIPS 1004Kc V2.15
processor		: 2
cpu model		: MIPS 1004Kc V2.15
processor		: 3
cpu model		: MIPS 1004Kc V2.15
`
		got := ParseMIPSCPUInfo([]byte(fixture))
		if got.Count != 4 || got.VendorID != "MediaTek" {
			t.Fatalf("MT7621 mismatch: %+v", got)
		}
	})

	t.Run("padavan_3_4_ralink", func(t *testing.T) {
		const fixture = `system type		: Ralink SoC
processor		: 0
cpu model		: MIPS 24Kc V5.0
`
		got := ParseMIPSCPUInfo([]byte(fixture))
		if got.Count != 1 || got.VendorID != "Ralink" || got.Brand != "Ralink SoC (MIPS 24Kc V5.0)" {
			t.Fatalf("Padavan Ralink mismatch: %+v", got)
		}
	})

	t.Run("x86_64_xeon", func(t *testing.T) {
		const fixture = `processor	: 0
vendor_id	: GenuineIntel
model name	: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
processor	: 1
vendor_id	: GenuineIntel
model name	: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
`
		got := ParseMIPSCPUInfo([]byte(fixture))
		if got.Count != 2 || got.VendorID != "GenuineIntel" || got.Brand != "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz" {
			t.Fatalf("x86 mismatch: %+v", got)
		}
	})

	t.Run("armv7_legacy_Processor_line_not_counted_as_core", func(t *testing.T) {
		const fixture = `Processor	: ARMv7 Processor rev 5 (v7l)
processor	: 0
processor	: 1
processor	: 2
processor	: 3
CPU implementer	: 0x41
CPU part	: 0xc07 & 0xc0f
Hardware	: Kirin925
`
		got := ParseMIPSCPUInfo([]byte(fixture))
		if got.Count != 4 || got.VendorID != "ARM" || got.Brand != "Kirin925" {
			t.Fatalf("ARMv7 mismatch: %+v", got)
		}
	})

	t.Run("arm64_minimal_cortex_a72", func(t *testing.T) {
		const fixture = `processor	: 0
CPU implementer	: 0x41
CPU part	: 0xd08
processor	: 1
CPU implementer	: 0x41
CPU part	: 0xd08
`
		got := ParseMIPSCPUInfo([]byte(fixture))
		if got.Count != 2 || got.VendorID != "ARM" || got.Brand != "Cortex-A72" {
			t.Fatalf("ARM64 mismatch: %+v", got)
		}
	})

	t.Run("negative_processor_id_ignored", func(t *testing.T) {
		const fixture = `system type : MediaTek MT7620A ver:2 eco:6
processor : -1
processor : +2
processor : 0
cpu model : MIPS 24KEc V5.0
`
		got := ParseMIPSCPUInfo([]byte(fixture))
		if got.Count != 1 {
			t.Fatalf("Count = %d, want 1 (negative/signed processor IDs must not be counted)", got.Count)
		}
		if got.Brand != "MediaTek MT7620A ver:2 eco:6 (MIPS 24KEc V5.0)" || got.VendorID != "MediaTek" {
			t.Fatalf("unexpected MIPS CPUInfo: %+v", got)
		}
	})
}

func TestUtsStringGeneric(t *testing.T) {
	t.Parallel()

	i8 := []int8{'m', 'i', 'p', 's', 0, 'x'}
	if got := utsString(i8); got != "mips" {
		t.Fatalf("utsString(int8) = %q, want mips", got)
	}
	u8 := []uint8{'a', 'r', 'm', 'v', '7', 'l', 0}
	if got := utsString(u8); got != "armv7l" {
		t.Fatalf("utsString(uint8) = %q, want armv7l", got)
	}
	full := [65]uint8{}
	for i := range full {
		full[i] = 'a'
	}
	if got := utsString(full[:]); len(got) != 65 {
		t.Fatalf("full 65-byte without NUL len = %d, want 65", len(got))
	}
	if got := utsString([]int8{0}); got != "" {
		t.Fatalf("empty NUL string = %q", got)
	}
}

func TestSysIDPersistenceAndReadOnlyFallbacks(t *testing.T) {
	// Not parallel because subtests use t.Chdir for isolated CWD testing.

	mkFixture := func(t *testing.T) (procRoot, etcRoot string) {
		t.Helper()
		procRoot = t.TempDir()
		etcRoot = t.TempDir()
		writeFile(t, filepath.Join(procRoot, "stat"), "cpu 1 2 3 4\nbtime 1700000000\n")
		writeFile(t, filepath.Join(procRoot, "uptime"), "3600.00 3500.00\n")
		writeFile(t, filepath.Join(procRoot, "cpuinfo"), "system type : MediaTek MT7620A ver:2 eco:6\nprocessor : 0\ncpu model : MIPS 24KEc V5.0\n")
		writeFile(t, filepath.Join(etcRoot, "openwrt_release"), "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n")
		return procRoot, etcRoot
	}

	fakeUname := func() (string, string, string, string, error) {
		return "Linux", "OpenWrt", "5.15.137", "mips", nil
	}

	t.Run("deterministic_md5_matches_upstream_formula", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		sysIDPath := filepath.Join(t.TempDir(), "nested", "sys_id")

		c := New(Options{
			ProcRoot:  procRoot,
			EtcRoot:   etcRoot,
			SysIDFile: sysIDPath,
			Version:   "1.8.2",
			UnameFn:   fakeUname,
		})
		info, sysID := c.CollectSysInfo()

		wantRaw := "OpenWrt/linux/mips/unix/Linux (OpenWrt 23.05.5)/5.15.137/MediaTek MT7620A ver:2 eco:6 (MIPS 24KEc V5.0)/1700000000"
		sum := md5.Sum([]byte(wantRaw))
		wantID := hex.EncodeToString(sum[:])

		if sysID != wantID {
			t.Fatalf("sysID = %q, want %q", sysID, wantID)
		}
		if info.OSArch != "mips" || info.KernelVersion != "5.15.137" || info.CPUNum != 1 || info.CPUVenderID != "MediaTek" {
			t.Fatalf("unexpected SysInfo: %+v", info)
		}
		diskData, err := os.ReadFile(sysIDPath)
		if err != nil || string(diskData) != wantID {
			t.Fatalf("persisted sys_id mismatch: data=%q err=%v", string(diskData), err)
		}

		// Mutating returned info must not affect cached copy.
		info.HostName = "MUTATED"
		info2, sysID2 := c.CollectSysInfo()
		if info2.HostName != "OpenWrt" || sysID2 != wantID {
			t.Fatalf("defensive copy broken: info2=%+v sysID2=%q", info2, sysID2)
		}
	})

	t.Run("reads_existing_trimmed_and_regenerates_whitespace_only", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		idFile := filepath.Join(t.TempDir(), "existing_id")
		writeFile(t, idFile, "  custom1234567890abcdef1234567890  \n")

		c := New(Options{ProcRoot: procRoot, EtcRoot: etcRoot, SysIDFile: idFile, UnameFn: fakeUname})
		_, id := c.CollectSysInfo()
		if id != "custom1234567890abcdef1234567890" {
			t.Fatalf("existing sysID = %q", id)
		}

		wsFile := filepath.Join(t.TempDir(), "ws_id")
		writeFile(t, wsFile, "   \n\t  ")
		c2 := New(Options{ProcRoot: procRoot, EtcRoot: etcRoot, SysIDFile: wsFile, UnameFn: fakeUname})
		_, id2 := c2.CollectSysInfo()
		if len(id2) != 32 {
			t.Fatalf("whitespace-only sysID should regenerate 32-char MD5, got %q", id2)
		}
	})

	t.Run("uptime_fallback_boot_time_when_btime_absent", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		writeFile(t, filepath.Join(procRoot, "stat"), "cpu 1 2 3 4\n") // no btime
		writeFile(t, filepath.Join(procRoot, "uptime"), "100.50 90.00\n")

		fixedNow := time.Unix(1700001000, 0)
		idFile := filepath.Join(t.TempDir(), "id")
		c := New(Options{
			ProcRoot:  procRoot,
			EtcRoot:   etcRoot,
			SysIDFile: idFile,
			UnameFn:   fakeUname,
			NowFn:     func() time.Time { return fixedNow },
		})
		_, id := c.CollectSysInfo()
		// bootTime = 1700001000 - 100 = 1700000900
		wantRaw := "OpenWrt/linux/mips/unix/Linux (OpenWrt 23.05.5)/5.15.137/MediaTek MT7620A ver:2 eco:6 (MIPS 24KEc V5.0)/1700000900"
		sum := md5.Sum([]byte(wantRaw))
		if id != hex.EncodeToString(sum[:]) {
			t.Fatalf("fallback bootTime sysID = %q, want %q", id, hex.EncodeToString(sum[:]))
		}
	})

	t.Run("router_preference_etc_then_cwd_then_tmp_then_inmemory", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		workDir := t.TempDir()
		t.Chdir(workDir)

		// 1. Router Edition writes to <EtcRoot>/stat_client_sys_id when writable.
		c1 := New(Options{
			ProcRoot:              procRoot,
			EtcRoot:               etcRoot,
			PreferPersistentSysID: true,
			UnameFn:               fakeUname,
		})
		c1.fallbackTmpSysID = filepath.Join(t.TempDir(), "tmp_sys_id")
		_, id1 := c1.CollectSysInfo()
		if b, err := os.ReadFile(filepath.Join(etcRoot, "stat_client_sys_id")); err != nil || string(b) != id1 {
			t.Fatalf("expected sys_id written to EtcRoot: err=%v data=%q", err, string(b))
		}

		// 2. When EtcRoot is unwritable (point EtcRoot at a regular file so ENOTDIR fails even as root),
		//    Router Edition falls back to ./.server_status_sys_id.
		blockerFile := filepath.Join(t.TempDir(), "not_a_dir")
		writeFile(t, blockerFile, "x")
		c2 := New(Options{
			ProcRoot:              procRoot,
			EtcRoot:               blockerFile,
			PreferPersistentSysID: true,
			UnameFn:               fakeUname,
		})
		c2.fallbackTmpSysID = filepath.Join(t.TempDir(), "tmp_sys_id")
		_, id2 := c2.CollectSysInfo()
		if b, err := os.ReadFile(filepath.Join(workDir, ".server_status_sys_id")); err != nil || string(b) != id2 {
			t.Fatalf("expected fallback to ./.server_status_sys_id: err=%v data=%q", err, string(b))
		}

		// 3. When all candidate paths are unwritable, warn once and remain stable in memory.
		var warned atomic.Int32
		c3 := New(Options{
			ProcRoot:              procRoot,
			EtcRoot:               blockerFile,
			SysIDFile:             filepath.Join(blockerFile, "cannot_create"),
			PreferPersistentSysID: true,
			UnameFn:               fakeUname,
			WarnFn:                func(string, ...any) { warned.Add(1) },
		})
		_, id3a := c3.CollectSysInfo()
		_, id3b := c3.CollectSysInfo()
		if len(id3a) != 32 || id3a != id3b || warned.Load() != 1 {
			t.Fatalf("read-only fallback failed: id3a=%q id3b=%q warned=%d", id3a, id3b, warned.Load())
		}
	})

	t.Run("general_edition_uses_cwd_file", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		workDir := t.TempDir()
		t.Chdir(workDir)

		c := New(Options{
			ProcRoot:              procRoot,
			EtcRoot:               etcRoot,
			PreferPersistentSysID: false,
			UnameFn:               fakeUname,
		})
		_, id := c.CollectSysInfo()
		if b, err := os.ReadFile(filepath.Join(workDir, ".server_status_sys_id")); err != nil || string(b) != id {
			t.Fatalf("General Edition expected ./.server_status_sys_id: err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(etcRoot, "stat_client_sys_id")); !os.IsNotExist(err) {
			t.Fatalf("General Edition must not write to EtcRoot")
		}
	})

	t.Run("writeSysIDFile_cleans_temp_on_rename_failure", func(t *testing.T) {
		dir := t.TempDir()
		// Target path is an existing directory: CreateTemp in dir succeeds, Rename fails
		// (EISDIR), and fallback os.WriteFile also fails cleanly without leaking temp files.
		targetDir := filepath.Join(dir, "existing_dir")
		if err := os.Mkdir(targetDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writeSysIDFile(targetDir, "0123456789abcdef0123456789abcdef"); err == nil {
			t.Fatal("expected error writing sys_id onto a directory")
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".stat_client_sys_id.") {
				t.Fatalf("leaked temp file after failed Rename: %s", e.Name())
			}
		}
	})
}

func TestFormatSysInfoTable(t *testing.T) {
	t.Parallel()

	// Nil-safe check
	nilOut := FormatSysInfoTable(nil, "abc123", edition.Current())
	if !strings.Contains(nilOut, "abc123") || !strings.Contains(nilOut, "| Field") {
		t.Fatalf("FormatSysInfoTable(nil) unexpected output:\n%s", nilOut)
	}

	info := &proto.SysInfo{
		Name:          "router-1",
		Version:       "1.8.2",
		OSName:        "linux",
		OSArch:        "mips",
		OSFamily:      "unix",
		OSRelease:     "Linux (OpenWrt 23.05.5)",
		KernelVersion: "5.15.137",
		CPUNum:        1,
		CPUBrand:      "MediaTek\nMT7620A\tver:2",
		CPUVenderID:   "MediaTek",
		HostName:      "OpenWrt\rNode",
	}
	profile := edition.Profile{
		Name:        "router",
		DisplayName: "OpenWrt/Padavan Router Edition",
	}
	out := FormatSysInfoTable(info, "0123456789abcdef0123456789abcdef", profile)

	for _, want := range []string{
		"OpenWrt/Padavan Router Edition (router)",
		"0123456789abcdef0123456789abcdef",
		"router-1",
		"Linux (OpenWrt 23.05.5)",
		"MediaTek MT7620A ver:2",
		"OpenWrt Node",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}

	// Verify every non-empty line has identical width (no broken borders from embedded newlines/tabs).
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	width := len(lines[0])
	for i, line := range lines {
		if len(line) != width {
			t.Errorf("line %d width %d != %d: %q", i, len(line), width, line)
		}
	}
}

// ============================================================================
// 9. Collector Lifecycle, Concurrency, Snapshot & Proto Wire/JSON Integration
// ============================================================================

func TestCollectorLifecycleRaceAndSnapshotPreservation(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	etcRoot := t.TempDir()
	sysIDFile := filepath.Join(t.TempDir(), "sys_id")

	writeFile(t, filepath.Join(procRoot, "stat"), "cpu  100 0 0 900 0 0 0 0\nbtime 1700000000\n")
	writeFile(t, filepath.Join(procRoot, "meminfo"), "MemTotal: 65536 kB\nMemAvailable: 32768 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
	writeFile(t, filepath.Join(procRoot, "uptime"), "1234.56 1200.00\n")
	writeFile(t, filepath.Join(procRoot, "loadavg"), "0.15 0.25 0.35 1/40 123\n")
	writeFile(t, filepath.Join(procRoot, "mounts"), "/dev/sda1 / ext4 rw 0 0\n")
	writeFile(t, filepath.Join(procRoot, "net", "dev"), "Inter-| R | T\n face |b p e d f fr c m|b p e d f c ca co\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n")
	writeFile(t, filepath.Join(procRoot, "net", "tcp"), "sl local\n 0: 0100007F:0050\n")
	writeFile(t, filepath.Join(procRoot, "1", "status"), "Name:\tinit\nThreads:\t2\n")
	writeFile(t, filepath.Join(procRoot, "cpuinfo"), "processor : 0\nvendor_id : GenuineIntel\nmodel name : TestCPU\n")
	writeFile(t, filepath.Join(etcRoot, "os-release"), "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\n")

	// Defensive copy check on Options slices.
	callerFS := []string{"ext4"}
	callerIfaces := []string{"eth0"}
	c := New(Options{
		ProcRoot:    procRoot,
		EtcRoot:     etcRoot,
		Filesystems: callerFS,
		Ifaces:      callerIfaces,
		SysIDFile:   sysIDFile,
		Version:     "1.8.2",
		StatfsFn: func(mp string, out *StatfsStat) error {
			*out = StatfsStat{Blocks: 1024, Bfree: 512, Bavail: 512, Bsize: 4096}
			return nil
		},
		UnameFn: func() (string, string, string, string, error) {
			return "Linux", "test-host", "6.1.0", "x86_64", nil
		},
	})
	callerFS[0] = "MUTATED"
	callerIfaces[0] = "MUTATED"
	c.sampleInterval = 15 * time.Millisecond

	// Nil request safety
	c.Snapshot(nil)

	ctx, cancel := context.WithCancel(context.Background())
	// Double Start must be idempotent.
	c.Start(ctx)
	c.Start(ctx)

	// Verify synchronous baseline captured by Start before returning.
	var baseReq proto.StatRequest
	c.Snapshot(&baseReq)
	if baseReq.NetworkIn != 1000 || baseReq.NetworkOut != 2000 {
		t.Fatalf("Start() did not capture synchronous net baseline: in=%d out=%d", baseReq.NetworkIn, baseReq.NetworkOut)
	}

	// Atomically advance /proc/stat (50% busy steps) and /proc/net/dev so the real
	// background sampler goroutine computes a real CPU delta & updated net totals
	// reliably even under slow QEMU emulation.
	writeFile(t, filepath.Join(procRoot, "net", "dev"), "Inter-| R | T\n face |b p e d f fr c m|b p e d f c ca co\n  eth0: 5000 2 0 0 0 0 0 0 9000 2 0 0 0 0 0 0\n")

	var (
		gotUpdate bool
		userTicks uint64 = 100
		idleTicks uint64 = 900
	)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		userTicks += 50
		idleTicks += 50
		tmpStat := filepath.Join(procRoot, "stat.tmp")
		writeFile(t, tmpStat, fmt.Sprintf("cpu  %d 0 0 %d 0 0 0 0\nbtime 1700000000\n", userTicks, idleTicks))
		if err := os.Rename(tmpStat, filepath.Join(procRoot, "stat")); err != nil {
			t.Fatalf("rename stat: %v", err)
		}

		var probeReq proto.StatRequest
		c.Snapshot(&probeReq)
		if probeReq.CPU == 50 && probeReq.NetworkIn == 5000 {
			gotUpdate = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !gotUpdate {
		t.Fatal("background sampler did not observe CPU=50 and NetworkIn=5000 before deadline")
	}

	// Concurrent Snapshot stress under -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			custom := "hello"
			for j := 0; j < 20; j++ {
				req := proto.StatRequest{
					Name:      fmt.Sprintf("node-%d", id),
					GID:       "grp-1",
					Alias:     "my-router",
					Online4:   true,
					Ping10010: 1.5,
					Custom:    &custom,
					IpInfo:    &proto.IpInfo{Query: "1.2.3.4", Source: "ip.sb"},
					SI:        true, // must be overwritten to false
					Disks:     []proto.DiskInfo{{Name: "STALE"}},
				}
				c.Snapshot(&req)
				if req.SI {
					t.Errorf("req.SI must be false")
				}
				if req.Name != fmt.Sprintf("node-%d", id) || req.GID != "grp-1" || !req.Online4 || req.Ping10010 != 1.5 || req.IpInfo == nil {
					t.Errorf("caller-owned fields overwritten: %+v", req)
				}
				if len(req.Disks) != 1 || req.Disks[0].Name != "/dev/sda1" {
					t.Errorf("stale Disks not replaced: %+v", req.Disks)
				}
				if req.SysInfo == nil || req.SysInfo.Name != fmt.Sprintf("node-%d", id) {
					t.Errorf("SysInfo not populated properly: %+v", req.SysInfo)
				}
			}
		}(i)
	}
	wg.Wait()

	cancel()
	stopped := make(chan struct{})
	go func() {
		c.waitStopped()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("background sampler goroutine did not stop promptly on ctx cancel")
	}

	// Verify M1 proto wire + JSON serialization round-trip on a full Snapshot.
	var finalReq proto.StatRequest
	finalReq.Name = "mt7620-router"
	c.Snapshot(&finalReq)

	wireBytes := proto.EncodeStatRequest(&finalReq)
	decoded, err := proto.DecodeStatRequest(wireBytes)
	if err != nil {
		t.Fatalf("DecodeStatRequest: %v", err)
	}
	if decoded.MemoryTotal != 65536 || decoded.Uptime != 1234 || decoded.SysInfo == nil || len(decoded.Disks) != 1 {
		t.Fatalf("wire round-trip mismatch: %+v", decoded)
	}

	jsonBytes, err := proto.MarshalStatRequestJSON(&finalReq)
	if err != nil {
		t.Fatalf("MarshalStatRequestJSON: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(jsonBytes, &raw); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if raw["si"] != false {
		t.Fatalf("JSON si = %v, want false", raw["si"])
	}
	sysInfoMap, ok := raw["sys_info"].(map[string]any)
	if !ok || sysInfoMap["cpu_vender_id"] != "GenuineIntel" {
		t.Fatalf("JSON sys_info missing cpu_vender_id: %v", raw["sys_info"])
	}

	// Verify DisableExtra clears SysInfo even if pre-populated.
	cNoExtra := New(Options{ProcRoot: procRoot, EtcRoot: etcRoot, DisableExtra: true, Filesystems: []string{}})
	finalReq.SysInfo = &proto.SysInfo{Name: "old"}
	cNoExtra.Snapshot(&finalReq)
	if finalReq.SysInfo != nil {
		t.Fatalf("DisableExtra must clear req.SysInfo, got %+v", finalReq.SysInfo)
	}
}

// ============================================================================
// Tier-5 Adversarial Remediation & Coverage Hardening Tests (C1-01, C1-03, C1-05)
// ============================================================================

func TestSysIDCorruptionHealingAndSanitizeCell(t *testing.T) {
	mkFixture := func(t *testing.T) (procRoot, etcRoot string) {
		t.Helper()
		procRoot = t.TempDir()
		etcRoot = t.TempDir()
		writeFile(t, filepath.Join(procRoot, "stat"), "cpu 1 2 3 4\nbtime 1700000000\n")
		writeFile(t, filepath.Join(procRoot, "cpuinfo"), "system type : MediaTek MT7620A\nprocessor : 0\n")
		writeFile(t, filepath.Join(etcRoot, "openwrt_release"), "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n")
		return procRoot, etcRoot
	}
	fakeUname := func() (string, string, string, string, error) {
		return "Linux", "OpenWrt", "5.15.167", "mips", nil
	}
	isHex32 := func(s string) bool {
		if len(s) != 32 {
			return false
		}
		_, err := hex.DecodeString(s)
		return err == nil && s == strings.ToLower(s)
	}

	corruptCases := []struct {
		name string
		raw  []byte
	}{
		{"non_utf8_flash_corruption", []byte("\x00\xff\xfe\x80flashcorrupt\x81\x82")},
		{"all_nul_nor_flash", make([]byte, 32)},
		{"embedded_newline", []byte("abc\ndef\n")},
		{"embedded_space", []byte("abc def\n")},
		{"embedded_bel_and_ansi", []byte("abc\x07\x1b[31m")},
		{"del_control_byte", []byte("router\x7f01")},
		{"too_long_id_257", []byte(strings.Repeat("a", 257))},
		{"oversized_file_64k", []byte(strings.Repeat("A", 65536))},
	}

	for _, tc := range corruptCases {
		t.Run(tc.name, func(t *testing.T) {
			procRoot, etcRoot := mkFixture(t)
			sysIDPath := filepath.Join(t.TempDir(), "stat_client_sys_id")
			if err := os.WriteFile(sysIDPath, tc.raw, 0o644); err != nil {
				t.Fatalf("seed corrupt sys_id: %v", err)
			}
			// Bounded read sanity check for oversized files.
			if len(tc.raw) > maxSysIDFileBytes {
				b, err := readSysIDFile(sysIDPath)
				if err != nil {
					t.Fatalf("readSysIDFile: %v", err)
				}
				if len(b) != maxSysIDFileBytes+1 {
					t.Fatalf("readSysIDFile read %d bytes, want bounded %d", len(b), maxSysIDFileBytes+1)
				}
			}

			var warned atomic.Int32
			c := New(Options{
				ProcRoot:  procRoot,
				EtcRoot:   etcRoot,
				SysIDFile: sysIDPath,
				UnameFn:   fakeUname,
				WarnFn:    func(string, ...any) { warned.Add(1) },
			})
			_, id := c.CollectSysInfo()
			if !isHex32(id) {
				t.Fatalf("expected healed 32-hex MD5 sys_id, got %q", id)
			}
			if warned.Load() < 1 {
				t.Fatalf("expected WarnFn to be invoked for corrupt sys_id %s", tc.name)
			}
			healed, err := os.ReadFile(sysIDPath)
			if err != nil || string(healed) != id {
				t.Fatalf("sys_id file not atomically healed on disk: err=%v data=%q want=%q", err, string(healed), id)
			}
		})
	}

	t.Run("valid_custom_preseeded_ids_preserved_without_warning", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		for _, tc := range []struct {
			raw  string
			want string
		}{
			{"deadbeef0123456789abcdef01234567\n", "deadbeef0123456789abcdef01234567"},
			{"  router-01  \r\n", "router-01"},
			{strings.Repeat("x", 256) + "\n", strings.Repeat("x", 256)},
		} {
			p := filepath.Join(t.TempDir(), "sys_id")
			writeFile(t, p, tc.raw)
			var warned atomic.Int32
			c := New(Options{
				ProcRoot:  procRoot,
				EtcRoot:   etcRoot,
				SysIDFile: p,
				UnameFn:   fakeUname,
				WarnFn:    func(string, ...any) { warned.Add(1) },
			})
			_, id := c.CollectSysInfo()
			if id != tc.want || warned.Load() != 0 {
				t.Fatalf("valid custom id: got (%q, warned=%d), want (%q, 0)", id, warned.Load(), tc.want)
			}
		}
	})

	t.Run("corrupt_first_candidate_falls_through_to_valid_second", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		workDir := t.TempDir()
		t.Chdir(workDir)

		if err := os.WriteFile(filepath.Join(etcRoot, "stat_client_sys_id"), []byte{0xff, 0x00, 0xfe}, 0o644); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(workDir, ".server_status_sys_id"), "valid-fallback-router-id\n")

		var warned atomic.Int32
		c := New(Options{
			ProcRoot:              procRoot,
			EtcRoot:               etcRoot,
			PreferPersistentSysID: true,
			UnameFn:               fakeUname,
			WarnFn:                func(string, ...any) { warned.Add(1) },
		})
		_, id := c.CollectSysInfo()
		if id != "valid-fallback-router-id" || warned.Load() != 1 {
			t.Fatalf("fallback from corrupt first candidate: got (%q, warned=%d)", id, warned.Load())
		}
	})

	t.Run("sanitizeCell_strips_all_control_and_invalid_utf8", func(t *testing.T) {
		info := &proto.SysInfo{
			Name:          "host\x07\x1b[31mred\x00\x7f\u009b",
			Version:       "1.0",
			OSName:        "linux",
			OSArch:        "mips",
			OSFamily:      "unix",
			OSRelease:     "OpenWrt\xff\xfe",
			KernelVersion: "5.15",
			CPUNum:        1,
			CPUBrand:      "MT7620\r\n\tA",
			CPUVenderID:   "MediaTek",
			HostName:      "ap\x1b]0;title\x07",
		}
		out := FormatSysInfoTable(info, "id\x07\x1b[32m", edition.Profile{Name: "router"})
		if !utf8.ValidString(out) {
			t.Fatalf("FormatSysInfoTable emitted invalid UTF-8: %q", out)
		}
		for _, r := range out {
			if r != '\n' && unicode.IsControl(r) {
				t.Fatalf("FormatSysInfoTable leaked control rune U+%04X in:\n%s", r, out)
			}
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		w0 := utf8.RuneCountInString(lines[0])
		for i, ln := range lines {
			if utf8.RuneCountInString(ln) != w0 {
				t.Fatalf("table line %d rune width %d != %d: %q", i, utf8.RuneCountInString(ln), w0, ln)
			}
		}
	})
}

func TestDiskShadowedMountsAndMatchFilesystemEdgeCases(t *testing.T) {
	t.Parallel()

	mkStat := func(totalMiB, usedMiB uint64) StatfsStat {
		const bsize = 4096
		totalBlocks := (totalMiB * (1 << 20)) / bsize
		freeBlocks := ((totalMiB - usedMiB) * (1 << 20)) / bsize
		return StatfsStat{Blocks: totalBlocks, Bfree: freeBlocks, Bavail: freeBlocks, Bsize: bsize}
	}
	routerFS := []string{"ext4", "vfat", "overlay", "jffs2", "ubifs", "squashfs"}

	t.Run("shadowed_non_overlay_root_no_double_count", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `/dev/root / squashfs ro 0 0
/dev/sda1 / ext4 rw 0 0
`)
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn: func(mp string, out *StatfsStat) error {
				*out = mkStat(32768, 1024)
				return nil
			},
		})
		tot, used, disks := c.collectDisks()
		if len(disks) != 1 || disks[0].Name != "/dev/sda1" || disks[0].FileSystem != "ext4" {
			t.Fatalf("unexpected disks: %+v", disks)
		}
		if tot != 32768 || used != 1024 {
			t.Fatalf("got (%d, %d) MiB, want (32768, 1024) MiB", tot, used)
		}
	})

	t.Run("stacked_mnt_usb_both_editions", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `/dev/sda1 / ext4 rw 0 0
/dev/sdb1 /mnt/usb ext4 rw 0 0
/dev/sdc1 /mnt/usb ext4 rw 0 0
`)
		for _, dedup := range []bool{false, true} {
			c := New(Options{
				ProcRoot:           procRoot,
				Filesystems:        routerFS,
				DeduplicateOpenWrt: dedup,
				StatfsFn: func(mp string, out *StatfsStat) error {
					if mp == "/" {
						*out = mkStat(100, 10)
					} else {
						*out = mkStat(500, 50)
					}
					return nil
				},
			})
			tot, used, disks := c.collectDisks()
			if len(disks) != 2 || disks[1].Name != "/dev/sdc1" {
				t.Fatalf("dedup=%v unexpected disks: %+v", dedup, disks)
			}
			if tot != 600 || used != 60 {
				t.Fatalf("dedup=%v got (%d, %d), want (600, 60)", dedup, tot, used)
			}
		}
	})

	t.Run("allowed_fs_shadowed_by_unlisted_tmpfs", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `/dev/sda1 / ext4 rw 0 0
/dev/sdb1 /mnt/cache ext4 rw 0 0
tmpfs /mnt/cache tmpfs rw 0 0
`)
		var stattedCache atomic.Int32
		c := New(Options{
			ProcRoot:    procRoot,
			Filesystems: []string{"ext4"},
			StatfsFn: func(mp string, out *StatfsStat) error {
				if mp == "/mnt/cache" {
					stattedCache.Add(1)
					*out = mkStat(4096, 128)
					return nil
				}
				*out = mkStat(100, 20)
				return nil
			},
		})
		tot, used, disks := c.collectDisks()
		if stattedCache.Load() != 0 {
			t.Fatalf("StatfsFn called %d times for mount shadowed by unlisted tmpfs", stattedCache.Load())
		}
		if len(disks) != 1 || tot != 100 || used != 20 {
			t.Fatalf("got len=%d (%d, %d), want len=1 (100, 20)", len(disks), tot, used)
		}
	})

	t.Run("stacked_overlay_on_root_picks_topmost", func(t *testing.T) {
		procRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "mounts"), `overlay1 / overlay rw 0 0
/dev/mtdblock6 /overlay jffs2 rw 0 0
overlay2 / overlay rw 0 0
`)
		c := New(Options{
			ProcRoot:           procRoot,
			Filesystems:        routerFS,
			DeduplicateOpenWrt: true,
			StatfsFn: func(mp string, out *StatfsStat) error {
				*out = mkStat(16, 4)
				return nil
			},
		})
		tot, used, disks := c.collectDisks()
		if len(disks) != 2 || disks[1].Name != "overlay2" || tot != 16 || used != 4 {
			t.Fatalf("stacked overlay: disks=%+v tot=%d used=%d", disks, tot, used)
		}

		// Direct calcHDDStats with two "/" overlay entries also chooses the last (topmost) one.
		dtot, dused := calcHDDStats([]proto.DiskInfo{
			{Name: "ov1", MountPoint: "/", FileSystem: "overlay", Total: 8 << 20, Used: 2 << 20},
			{Name: "ov2", MountPoint: "/", FileSystem: "overlay", Total: 32 << 20, Used: 10 << 20},
		}, true, nil)
		if dtot != 32 || dused != 10 {
			t.Fatalf("calcHDDStats stacked overlay = (%d, %d), want (32, 10)", dtot, dused)
		}
	})

	t.Run("matchFilesystem_aliases_and_empty_inputs", func(t *testing.T) {
		if matchFilesystem("", []string{"ext4"}) || matchFilesystem("  ", []string{"ext4"}) {
			t.Error("empty fsType must not match")
		}
		if matchFilesystem("ext4", []string{"", "   "}) {
			t.Error("empty allowed entries must not match")
		}
		for _, tc := range []struct {
			fs      string
			allowed []string
			want    bool
		}{
			{"overlayfs", []string{"overlay"}, true},
			{"overlay", []string{"overlayfs"}, true},
			{"hfsplus", []string{"hfs"}, true},
			{"ext4dev", []string{"ext4"}, true},
			{"fuse.rclone.s3", []string{"fuse.rclone"}, true},
			{"fuse.ntfs-3g", []string{"ntfs"}, true},
		} {
			if got := matchFilesystem(tc.fs, tc.allowed); got != tc.want {
				t.Errorf("matchFilesystem(%q, %v) = %v, want %v", tc.fs, tc.allowed, got, tc.want)
			}
		}
	})
}

func TestCollectorCoverageHardening(t *testing.T) {
	t.Run("defaultUname_real_syscall", func(t *testing.T) {
		sys, _, rel, mach, err := defaultUname()
		if err != nil || sys == "" || rel == "" || mach == "" {
			t.Fatalf("defaultUname() = (%q, _, %q, %q, %v)", sys, rel, mach, err)
		}
	})

	t.Run("FormatLongOSVersion_all_branches", func(t *testing.T) {
		if got := (OSRelease{PrettyName: "Linux"}).FormatLongOSVersion(); got != "Linux" {
			t.Errorf("PrettyName=Linux -> %q", got)
		}
		if got := (OSRelease{PrettyName: "Alpine Linux 3.20"}).FormatLongOSVersion(); got != "Linux (Alpine Linux 3.20)" {
			t.Errorf("PrettyName=Alpine -> %q", got)
		}
		if got := (OSRelease{Name: "OpenWrt"}).FormatLongOSVersion(); got != "Linux (OpenWrt)" {
			t.Errorf("Name-only -> %q", got)
		}
		if got := (OSRelease{}).FormatLongOSVersion(); got != "Linux" {
			t.Errorf("empty -> %q", got)
		}
	})

	t.Run("ARM_RISCV_MIPS_CPUInfo_vendor_and_brand_fallbacks", func(t *testing.T) {
		for hexCode, want := range map[string]string{
			"0x41": "ARM", "0x42": "Broadcom", "0x43": "Cavium", "0x46": "FUJITSU",
			"0x48": "HiSilicon", "0x4e": "NVIDIA", "0x51": "Qualcomm", "0x53": "Samsung",
			"0x56": "Marvell", "0x61": "Apple", "0x69": "Intel", "0xc0": "Ampere",
			"0x99": "", "nothex": "", "": "",
		} {
			if got := lookupARMImplementer(hexCode); got != want {
				t.Errorf("lookupARMImplementer(%q) = %q, want %q", hexCode, got, want)
			}
		}
		for part, want := range map[string]string{
			"0xc07": "Cortex-A7", "0xc09": "Cortex-A9", "0xc0f": "Cortex-A15",
			"0xd03": "Cortex-A53", "0xd04": "Cortex-A35", "0xd05": "Cortex-A55",
			"0xd07": "Cortex-A57", "0xd08": "Cortex-A72", "0xd09": "Cortex-A73",
			"0xd0a": "Cortex-A75", "0xd0b": "Cortex-A76", "0xd0c": "Neoverse-N1",
			"0xd40": "Neoverse-V1", "0xd49": "Neoverse-N2", "0xfff": "", "bad": "",
		} {
			if got := lookupARMPart("0x41", part); got != want {
				t.Errorf("lookupARMPart(0x41, %q) = %q, want %q", part, got, want)
			}
		}
		if got := lookupARMPart("0x51", "0xd03"); got != "" {
			t.Errorf("lookupARMPart(non-0x41) = %q, want empty", got)
		}

		// resolveCPUVendor branches
		for _, tc := range []struct {
			sysType, cpuModel, impl, uarch, want string
		}{
			{"Qualcomm Atheros QCA9531", "", "", "", "Qualcomm Atheros"},
			{"Broadcom BCM4708", "", "", "", "Broadcom"},
			{"Realtek RTL8196E", "", "", "", "Realtek"},
			{"Lantiq XRX200", "", "", "", "Lantiq"},
			{"Loongson 3A5000", "", "", "", "Loongson"},
			{"", "MIPS 74Kc V4.12", "", "", "MIPS"},
			{"CustomSoC Foo", "", "", "", "CustomSoC"},
			{"", "GenericCore Rev1", "", "", "GenericCore"},
			{"", "", "0x99", "", "0x99"},
			{"", "", "", "sifive,u74-mc", "sifive"},
			{"", "", "", "nocomma", ""},
		} {
			if got := resolveCPUVendor("", tc.sysType, tc.cpuModel, tc.impl, tc.uarch); got != tc.want {
				t.Errorf("resolveCPUVendor(%q,%q,%q,%q) = %q, want %q",
					tc.sysType, tc.cpuModel, tc.impl, tc.uarch, got, tc.want)
			}
		}

		// resolveCPUBrand branches + ParseMIPSCPUInfo RISC-V / ARM Model / no trailing newline
		if got := resolveCPUBrand("", "MT7620", "", "", "", "", "", "", "", "", ""); got != "MT7620" {
			t.Errorf("systemType-only brand = %q", got)
		}
		if got := resolveCPUBrand("", "", "MIPS 24KEc", "", "", "", "", "", "", "", ""); got != "MIPS 24KEc" {
			t.Errorf("cpuModel-only brand = %q", got)
		}
		if got := resolveCPUBrand("", "", "", "Xiaomi Mi Router 3", "", "", "", "", "", "", ""); got != "Xiaomi Mi Router 3" {
			t.Errorf("machine brand = %q", got)
		}
		if got := resolveCPUBrand("", "", "", "", "Raspberry Pi 4", "", "", "", "", "", ""); got != "Raspberry Pi 4" {
			t.Errorf("armModel brand = %q", got)
		}
		if got := resolveCPUBrand("", "", "", "", "", "", "ARMv7 Processor", "", "", "", ""); got != "ARMv7 Processor" {
			t.Errorf("armLegacyProc brand = %q", got)
		}
		if got := resolveCPUBrand("", "", "", "", "", "", "", "0x51", "0x800", "", ""); got != "0x800" {
			t.Errorf("raw cpuPart brand = %q", got)
		}
		rv := ParseMIPSCPUInfo([]byte("processor : 0\nuarch : sifive,u74-mc\nisa : rv64imafdc"))
		if rv.Count != 1 || rv.Brand != "sifive,u74-mc" || rv.VendorID != "sifive" {
			t.Errorf("RISC-V ParseMIPSCPUInfo = %+v", rv)
		}
		rvISA := ParseMIPSCPUInfo([]byte("processor : 0\nisa : rv64gc"))
		if rvISA.Brand != "rv64gc" {
			t.Errorf("RISC-V ISA-only brand = %q", rvISA.Brand)
		}
		armM := ParseMIPSCPUInfo([]byte("processor : 0\nModel : Orange Pi Zero 2"))
		if armM.Brand != "Orange Pi Zero 2" {
			t.Errorf("ARM Model brand = %q", armM.Brand)
		}
	})

	t.Run("CollectSysInfo_fallbacks_and_nil_receiver", func(t *testing.T) {
		var nilC *Collector
		info, id := nilC.CollectSysInfo()
		if info == nil || id != "" {
			t.Fatalf("nil CollectSysInfo = (%+v, %q)", info, id)
		}
		nilC.Start(nil)
		nilC.waitStopped()

		procRoot := t.TempDir()
		etcRoot := t.TempDir()
		writeFile(t, filepath.Join(procRoot, "sys", "kernel", "osrelease"), "5.15.99-fallback\n")
		writeFile(t, filepath.Join(procRoot, "sys", "kernel", "hostname"), "proc-host\n")
		writeFile(t, filepath.Join(procRoot, "stat"), "cpu 1 2 3 4\nbtime 1700000000\n")

		c := New(Options{
			ProcRoot:  procRoot,
			EtcRoot:   etcRoot,
			SysIDFile: filepath.Join(t.TempDir(), "id"),
			UnameFn:   func() (string, string, string, string, error) { return "Linux", "", "", "", errors.New("uname fail") },
		})
		si, sid := c.CollectSysInfo()
		if si.OSArch != runtime.GOARCH || si.KernelVersion != "5.15.99-fallback" || si.CPUNum < 1 || len(sid) != 32 {
			t.Fatalf("CollectSysInfo fallback mismatch: %+v sid=%q", si, sid)
		}
	})

	t.Run("netTracker_absent_retirement_over_256_and_safeRatePerSec", func(t *testing.T) {
		nt := newNetTracker()
		t0 := time.Unix(1700000000, 0)

		// Tick 1: 270 ephemeral interfaces (> maxTrackedAbsent=256) with 1000 rx / 500 tx each.
		stats1 := make([]NetDevStat, 0, 270)
		for i := 0; i < 270; i++ {
			stats1 = append(stats1, NetDevStat{
				Name:    fmt.Sprintf("ephem%d", i),
				RxBytes: 1000,
				TxBytes: 500,
			})
		}
		nt.Update(stats1, t0, nil, nil)
		beforeIn := nt.totalIn.Load()
		beforeOut := nt.totalOut.Load()
		if beforeIn != 270000 || beforeOut != 135000 {
			t.Fatalf("before totals = (%d, %d), want (270000, 135000)", beforeIn, beforeOut)
		}

		// Tick 2: all 270 ephemeral interfaces vanish and only eth0 remains -> triggers absent retirement.
		nt.Update([]NetDevStat{{Name: "eth0", RxBytes: 500, TxBytes: 250}}, t0.Add(time.Second), nil, nil)
		if len(nt.ifaces) != 1 {
			t.Fatalf("expected absent ephemeral ifaces retired to len=1, got %d", len(nt.ifaces))
		}
		if nt.totalIn.Load() != 270500 || nt.totalOut.Load() != 135250 {
			t.Fatalf("monotonic totals broken after retirement: (%d, %d)", nt.totalIn.Load(), nt.totalOut.Load())
		}

		// seen64 sticky transition on both increase and reset.
		var dc dirCounter
		dc.prevRaw = 10
		advanceDirCounter(&dc, u32Max+100, 1.0, false)
		if !dc.seen64 {
			t.Error("expected seen64=true after crossing u32Max")
		}
		dc2 := dirCounter{prevRaw: u32Max + 500, accum: u32Max + 500, seen64: false}
		advanceDirCounter(&dc2, u32Max+100, 1.0, false)
		if !dc2.seen64 {
			t.Error("expected seen64=true on B2 reset with currRaw > u32Max")
		}

		// safeRatePerSec overflow & non-finite clamps.
		if got := safeRatePerSec(math.MaxUint64, 1e-9); got != math.MaxUint64 {
			t.Errorf("safeRatePerSec overflow = %d, want MaxUint64", got)
		}
		if got := safeRatePerSec(100, math.NaN()); got != 0 {
			t.Errorf("safeRatePerSec(NaN) = %d, want 0", got)
		}
		if got := safeRatePerSec(100, math.Inf(1)); got != 0 {
			t.Errorf("safeRatePerSec(+Inf) = %d, want 0", got)
		}
		if got := safeRatePerSec(1, 1e308); got != 0 {
			t.Errorf("safeRatePerSec(underflow to 0) = %d, want 0", got)
		}
	})

	t.Run("resolveVnstatBin_and_defaultRunVnstat_error_paths", func(t *testing.T) {
		if p, err := resolveVnstatBin(" /custom/vnstat "); err != nil || p != "/custom/vnstat" {
			t.Fatalf("resolveVnstatBin configured = (%q, %v)", p, err)
		}

		// PATH lookup hit using temporary executable named "vnstat".
		binDir := t.TempDir()
		fakeVnstat := filepath.Join(binDir, "vnstat")
		if err := os.WriteFile(fakeVnstat, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if p, err := resolveVnstatBin(""); err != nil || p != fakeVnstat {
			t.Fatalf("resolveVnstatBin PATH hit = (%q, %v), want %q", p, err, fakeVnstat)
		}

		// defaultRunVnstat: success, exit w/ short stderr, exit w/ >200B stderr, exit w/ empty stderr, canceled ctx.
		out, err := defaultRunVnstat(context.Background(), fakeVnstat)
		if err != nil || strings.TrimSpace(string(out)) != "ok" {
			t.Fatalf("defaultRunVnstat ok = (%q, %v)", string(out), err)
		}

		shortErrScript := filepath.Join(binDir, "vnstat_short_err")
		_ = os.WriteFile(shortErrScript, []byte("#!/bin/sh\necho 'bad db' >&2\nexit 2\n"), 0o755)
		if _, err := defaultRunVnstat(context.Background(), shortErrScript); err == nil || !strings.Contains(err.Error(), "bad db") {
			t.Errorf("short stderr err = %v", err)
		}

		longErrScript := filepath.Join(binDir, "vnstat_long_err")
		longMsg := strings.Repeat("E", 260)
		_ = os.WriteFile(longErrScript, []byte("#!/bin/sh\nprintf '%s' '"+longMsg+"' >&2\nexit 3\n"), 0o755)
		if _, err := defaultRunVnstat(context.Background(), longErrScript); err == nil || len(err.Error()) > 260 {
			t.Errorf("long stderr should truncate to <=200B snippet, got len=%d err=%v", len(err.Error()), err)
		}

		emptyErrScript := filepath.Join(binDir, "vnstat_empty_err")
		_ = os.WriteFile(emptyErrScript, []byte("#!/bin/sh\nexit 4\n"), 0o755)
		if _, err := defaultRunVnstat(context.Background(), emptyErrScript); err == nil || !strings.Contains(err.Error(), "code 4") {
			t.Errorf("empty stderr err = %v", err)
		}

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := defaultRunVnstat(canceledCtx, fakeVnstat); !errors.Is(err, context.Canceled) {
			t.Errorf("canceled ctx err = %v, want context.Canceled", err)
		}
	})

	t.Run("tupd_readPIDThreads_and_math_cpu_mem_guards", func(t *testing.T) {
		procRoot := t.TempDir()
		// 0-byte /proc/net/tcp
		writeFile(t, filepath.Join(procRoot, "net", "tcp"), "")
		// Mixed alphanumeric entry "123a" ignored by isNumericPID
		if isNumericPID("123a") || isNumericPID("0") || isNumericPID("") {
			t.Error("isNumericPID accepted invalid PID")
		}
		// PID 100: malformed Threads: line -> falls back to task/ with 2 threads
		writeFile(t, filepath.Join(procRoot, "100", "status"), "Name:\ttest\nThreads:\tbad\n")
		_ = os.MkdirAll(filepath.Join(procRoot, "100", "task", "100"), 0o755)
		_ = os.MkdirAll(filepath.Join(procRoot, "100", "task", "101"), 0o755)
		if n, ok := readPIDThreads(procRoot, "100"); !ok || n != 2 {
			t.Errorf("PID 100 malformed Threads fallback = (%d, %v), want (2, true)", n, ok)
		}
		// PID 101: empty task/ directory -> returns (1, true)
		_ = os.MkdirAll(filepath.Join(procRoot, "101", "task"), 0o755)
		if n, ok := readPIDThreads(procRoot, "101"); !ok || n != 1 {
			t.Errorf("PID 101 empty task/ = (%d, %v), want (1, true)", n, ok)
		}
		// PID 102: readable status without Threads: and missing task/ -> returns (1, true)
		writeFile(t, filepath.Join(procRoot, "102", "status"), "Name:\tonlystatus\n")
		if n, ok := readPIDThreads(procRoot, "102"); !ok || n != 1 {
			t.Errorf("PID 102 status-only = (%d, %v), want (1, true)", n, ok)
		}
		// PID 103: non-directory file -> ENOTDIR -> (0, false)
		writeFile(t, filepath.Join(procRoot, "103"), "not-a-dir")
		if n, ok := readPIDThreads(procRoot, "103"); ok || n != 0 {
			t.Errorf("PID 103 regular file = (%d, %v), want (0, false)", n, ok)
		}

		// Overflow clamps, readCPUStat EOF, cpuPercent clamp, ParseMemInfo malformed, Start pre-canceled ctx.
		if satAddU32(math.MaxUint32-1, 10) != math.MaxUint32 {
			t.Error("satAddU32 did not clamp")
		}
		if clampU32(uint64(math.MaxUint32)+99) != math.MaxUint32 {
			t.Error("clampU32 did not clamp")
		}
		writeFile(t, filepath.Join(procRoot, "stat"), "cpu0 1 2 3 4\nintr 100 200\n")
		if _, err := readCPUStat(procRoot); err == nil {
			t.Error("readCPUStat without aggregate cpu line should error")
		}

		c := New(Options{ProcRoot: procRoot, Filesystems: []string{" ", "ext4", "EXT4"}})
		if len(c.opts.Filesystems) != 1 || c.opts.Filesystems[0] != "ext4" {
			t.Errorf("normalizeFilesystems = %v, want [ext4]", c.opts.Filesystems)
		}
		c.cpuBits.Store(math.Float64bits(150.0))
		if got := c.cpuPercent(); got != 100 {
			t.Errorf("cpuPercent(150) = %v, want 100", got)
		}
		c.sampleInterval = -1
		preCtx, cancel := context.WithCancel(context.Background())
		cancel()
		c.Start(preCtx)
		c.waitStopped()

		mem, err := ParseMemInfo("badline_without_colon\nMemTotal: notanumber kB\nMemTotal: 4096 kB\nMemFree: 100 MB\nSwapTotal: 2048 kB")
		if err != nil || mem.MemoryTotal != 4096 || mem.SwapTotal != 2048 {
			t.Errorf("ParseMemInfo trailing line without newline: mem=%+v err=%v", mem, err)
		}
	})
}

func TestSysIDNonRegularFileSafety(t *testing.T) {
	mkFixture := func(t *testing.T) (procRoot, etcRoot string) {
		t.Helper()
		procRoot = t.TempDir()
		etcRoot = t.TempDir()
		writeFile(t, filepath.Join(procRoot, "stat"), "cpu 1 2 3 4\nbtime 1700000000\n")
		writeFile(t, filepath.Join(procRoot, "cpuinfo"), "system type : MediaTek MT7620A\nprocessor : 0\n")
		writeFile(t, filepath.Join(etcRoot, "openwrt_release"), "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n")
		return procRoot, etcRoot
	}
	fakeUname := func() (string, string, string, string, error) {
		return "Linux", "OpenWrt", "5.15.167", "mips", nil
	}
	isHex32 := func(s string) bool {
		if len(s) != 32 {
			return false
		}
		_, err := hex.DecodeString(s)
		return err == nil && s == strings.ToLower(s)
	}

	t.Run("fifo_in_writable_dir_returns_fast_and_preserves_fifo", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		fifoPath := filepath.Join(t.TempDir(), "sysid.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o644); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}

		var (
			mu    sync.Mutex
			warns []string
		)
		c := New(Options{
			ProcRoot:  procRoot,
			EtcRoot:   etcRoot,
			SysIDFile: fifoPath,
			UnameFn:   fakeUname,
			WarnFn: func(format string, args ...any) {
				mu.Lock()
				warns = append(warns, fmt.Sprintf(format, args...))
				mu.Unlock()
			},
		})

		done := make(chan string, 1)
		go func() {
			_, id := c.CollectSysInfo()
			done <- id
		}()
		var id string
		select {
		case id = <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("CollectSysInfo hung on FIFO in writable directory")
		}
		if !isHex32(id) {
			t.Fatalf("expected valid 32-hex in-memory sys_id, got %q", id)
		}
		fi, err := os.Lstat(fifoPath)
		if err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("FIFO was altered or replaced: err=%v mode=%v", err, fi.Mode())
		}
		mu.Lock()
		joined := strings.Join(warns, "\n")
		mu.Unlock()
		if !strings.Contains(joined, "non-regular") || !strings.Contains(joined, "failed to persist sys_id") {
			t.Fatalf("expected non-regular and persistence warnings, got: %q", joined)
		}
	})

	t.Run("fifo_in_readonly_0555_dir_returns_fast_no_hang", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		roDir := filepath.Join(t.TempDir(), "ro")
		if err := os.Mkdir(roDir, 0o755); err != nil {
			t.Fatal(err)
		}
		fifoPath := filepath.Join(roDir, "sysid.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o644); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })

		var warnCount atomic.Int32
		c := New(Options{
			ProcRoot:  procRoot,
			EtcRoot:   etcRoot,
			SysIDFile: fifoPath,
			UnameFn:   fakeUname,
			WarnFn:    func(string, ...any) { warnCount.Add(1) },
		})

		done := make(chan string, 1)
		go func() {
			_, id := c.CollectSysInfo()
			done <- id
		}()
		var id string
		select {
		case id = <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("CollectSysInfo hung on FIFO in read-only 0555 directory")
		}
		if !isHex32(id) || warnCount.Load() < 2 {
			t.Fatalf("unexpected result on RO FIFO: id=%q warnCount=%d", id, warnCount.Load())
		}
		fi, err := os.Lstat(fifoPath)
		if err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("RO FIFO was altered: err=%v mode=%v", err, fi.Mode())
		}
	})

	t.Run("dev_null_and_dev_zero_rejected_with_persistence_warning", func(t *testing.T) {
		for _, devPath := range []string{"/dev/null", "/dev/zero"} {
			t.Run(filepath.Base(devPath), func(t *testing.T) {
				if _, err := readSysIDFile(devPath); !errors.Is(err, errNonRegularSysIDFile) {
					t.Fatalf("readSysIDFile(%q) err = %v, want errNonRegularSysIDFile", devPath, err)
				}
				if err := writeSysIDFile(devPath, "0123456789abcdef0123456789abcdef"); err == nil || !strings.Contains(err.Error(), "non-regular") {
					t.Fatalf("writeSysIDFile(%q) err = %v, want non-regular refusal", devPath, err)
				}
				if err := writeRegularFileFallback(devPath, []byte("0123456789abcdef0123456789abcdef")); err == nil || !strings.Contains(err.Error(), "non-regular") {
					t.Fatalf("writeRegularFileFallback(%q) err = %v, want non-regular refusal", devPath, err)
				}

				procRoot, etcRoot := mkFixture(t)
				var (
					mu    sync.Mutex
					warns []string
				)
				c := New(Options{
					ProcRoot:  procRoot,
					EtcRoot:   etcRoot,
					SysIDFile: devPath,
					UnameFn:   fakeUname,
					WarnFn: func(format string, args ...any) {
						mu.Lock()
						warns = append(warns, fmt.Sprintf(format, args...))
						mu.Unlock()
					},
				})
				_, id := c.CollectSysInfo()
				if !isHex32(id) {
					t.Fatalf("CollectSysInfo(%q) returned invalid id %q", devPath, id)
				}
				mu.Lock()
				joined := strings.Join(warns, "\n")
				mu.Unlock()
				if !strings.Contains(joined, "failed to persist sys_id") {
					t.Fatalf("CollectSysInfo(%q) did not emit persistence warning: %q", devPath, joined)
				}
			})
		}
	})

	t.Run("symlink_to_nonregular_rejected_and_symlink_to_regular_preserved", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		dir := t.TempDir()

		// 1. Symlink to FIFO rejected without hanging.
		fifoPath := filepath.Join(dir, "target.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o644); err != nil {
			t.Fatal(err)
		}
		linkToFIFO := filepath.Join(dir, "link_fifo")
		if err := os.Symlink(fifoPath, linkToFIFO); err != nil {
			t.Fatal(err)
		}
		if _, err := readSysIDFile(linkToFIFO); !errors.Is(err, errNonRegularSysIDFile) {
			t.Fatalf("readSysIDFile(linkToFIFO) = %v, want errNonRegularSysIDFile", err)
		}
		if err := writeSysIDFile(linkToFIFO, "0123456789abcdef0123456789abcdef"); err == nil || !strings.Contains(err.Error(), "non-regular symlink target") {
			t.Fatalf("writeSysIDFile(linkToFIFO) = %v, want non-regular symlink refusal", err)
		}

		// 2. Symlink to /dev/null rejected.
		linkToDevNull := filepath.Join(dir, "link_devnull")
		if err := os.Symlink("/dev/null", linkToDevNull); err != nil {
			t.Fatal(err)
		}
		if err := writeSysIDFile(linkToDevNull, "0123456789abcdef0123456789abcdef"); err == nil || !strings.Contains(err.Error(), "non-regular symlink target") {
			t.Fatalf("writeSysIDFile(linkToDevNull) = %v, want non-regular symlink refusal", err)
		}

		// 3. Symlink to valid regular file works with 0 warnings.
		realValid := filepath.Join(dir, "real_valid")
		writeFile(t, realValid, "router-symlink-valid-id\n")
		linkValid := filepath.Join(dir, "link_valid")
		if err := os.Symlink(realValid, linkValid); err != nil {
			t.Fatal(err)
		}
		var warned atomic.Int32
		cValid := New(Options{
			ProcRoot:  procRoot,
			EtcRoot:   etcRoot,
			SysIDFile: linkValid,
			UnameFn:   fakeUname,
			WarnFn:    func(string, ...any) { warned.Add(1) },
		})
		if _, id := cValid.CollectSysInfo(); id != "router-symlink-valid-id" || warned.Load() != 0 {
			t.Fatalf("symlink to valid file: id=%q warned=%d", id, warned.Load())
		}

		// 4. Symlink to corrupt regular file heals cleanly via atomic rename.
		realCorrupt := filepath.Join(dir, "real_corrupt")
		if err := os.WriteFile(realCorrupt, []byte{0xff, 0x00, 0xfe}, 0o644); err != nil {
			t.Fatal(err)
		}
		linkCorrupt := filepath.Join(dir, "link_corrupt")
		if err := os.Symlink(realCorrupt, linkCorrupt); err != nil {
			t.Fatal(err)
		}
		cCorrupt := New(Options{
			ProcRoot:  procRoot,
			EtcRoot:   etcRoot,
			SysIDFile: linkCorrupt,
			UnameFn:   fakeUname,
		})
		_, healedID := cCorrupt.CollectSysInfo()
		if !isHex32(healedID) {
			t.Fatalf("symlink to corrupt file healed to %q", healedID)
		}
		if b, err := os.ReadFile(linkCorrupt); err != nil || string(b) != healedID {
			t.Fatalf("healed symlink content mismatch: err=%v data=%q", err, string(b))
		}

		// 5. Dangling symlink heals cleanly.
		linkDangling := filepath.Join(dir, "link_dangling")
		if err := os.Symlink(filepath.Join(dir, "does_not_exist"), linkDangling); err != nil {
			t.Fatal(err)
		}
		cDangling := New(Options{
			ProcRoot:  procRoot,
			EtcRoot:   etcRoot,
			SysIDFile: linkDangling,
			UnameFn:   fakeUname,
		})
		_, danglingID := cDangling.CollectSysInfo()
		if !isHex32(danglingID) {
			t.Fatalf("dangling symlink healed to %q", danglingID)
		}
		if b, err := os.ReadFile(linkDangling); err != nil || string(b) != danglingID {
			t.Fatalf("dangling symlink written mismatch: err=%v data=%q", err, string(b))
		}

		// 6. Symlink loop rejected cleanly with ELOOP.
		loopA := filepath.Join(dir, "loop_a")
		loopB := filepath.Join(dir, "loop_b")
		_ = os.Symlink(loopB, loopA)
		_ = os.Symlink(loopA, loopB)
		if err := writeSysIDFile(loopA, "0123456789abcdef0123456789abcdef"); err == nil {
			t.Fatal("expected error writing to symlink loop")
		}
	})

	t.Run("router_mode_skips_fifo_candidate_and_persists_to_next", func(t *testing.T) {
		procRoot, etcRoot := mkFixture(t)
		workDir := t.TempDir()
		t.Chdir(workDir)

		etcFIFO := filepath.Join(etcRoot, "stat_client_sys_id")
		if err := syscall.Mkfifo(etcFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		var warned atomic.Int32
		c := New(Options{
			ProcRoot:              procRoot,
			EtcRoot:               etcRoot,
			PreferPersistentSysID: true,
			UnameFn:               fakeUname,
			WarnFn:                func(string, ...any) { warned.Add(1) },
		})
		c.fallbackTmpSysID = filepath.Join(t.TempDir(), "tmp_sys_id")
		_, id := c.CollectSysInfo()
		if !isHex32(id) || warned.Load() < 1 {
			t.Fatalf("router fallback from FIFO failed: id=%q warned=%d", id, warned.Load())
		}
		if b, err := os.ReadFile(filepath.Join(workDir, ".server_status_sys_id")); err != nil || string(b) != id {
			t.Fatalf("expected fallback persistence to ./.server_status_sys_id: err=%v data=%q", err, string(b))
		}
		if fi, err := os.Lstat(etcFIFO); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
			t.Fatalf("etc FIFO was clobbered: err=%v mode=%v", err, fi.Mode())
		}
	})

	t.Run("writeRegularFileFallback_writes_regular_file_and_rejects_fifo", func(t *testing.T) {
		dir := t.TempDir()
		regPath := filepath.Join(dir, "reg_id")
		writeFile(t, regPath, "old-longer-corrupt-content")
		const want = "0123456789abcdef0123456789abcdef"
		if err := writeRegularFileFallback(regPath, []byte(want)); err != nil {
			t.Fatalf("writeRegularFileFallback(regular) error: %v", err)
		}
		if b, err := os.ReadFile(regPath); err != nil || string(b) != want {
			t.Fatalf("writeRegularFileFallback content = (%q, %v), want %q", string(b), err, want)
		}

		fifoPath := filepath.Join(dir, "fallback.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writeRegularFileFallback(fifoPath, []byte(want)); err == nil {
			t.Fatal("writeRegularFileFallback unexpectedly succeeded on FIFO")
		}
	})
}

