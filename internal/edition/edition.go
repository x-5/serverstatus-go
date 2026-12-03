package edition

import (
	"math"
	"os"
	"runtime/debug"
	"slices"
	"strings"
)

// Profile describes compile-time defaults and capabilities for the active build edition.
type Profile struct {
	Name                  string   // "general" | "router"
	DisplayName           string   // "General Linux Edition" | "OpenWrt/Padavan Router Edition"
	DefaultMemLimitBytes  int64    // 0 (general) | 8*1024*1024 (router)
	DefaultGOGC           int      // 0 (Go default 100) | 50 (router)
	DefaultFilesystems    []string // general: 18 standard FS; router: standard + overlay,jffs2,ubifs,squashfs (22)
	DeduplicateOpenWrtFS  bool     // false (general) | true (router)
	PreferPersistentSysID bool     // false (general) | true (router)
	EmbeddedFallbackCA    bool     // false (general unless -tags fallbackca) | true (router)
}

// standardFilesystems lists the 18 General Edition default filesystem types
// (upstream G_EXPECT_FS 17 types + vfat). Never expose directly; always clone in Current().
var standardFilesystems = []string{
	"apfs",
	"hfs",
	"ext4",
	"ext3",
	"ext2",
	"f2fs",
	"reiserfs",
	"jfs",
	"btrfs",
	"fuseblk",
	"zfs",
	"simfs",
	"ntfs",
	"fat32",
	"vfat",
	"exfat",
	"xfs",
	"fuse.rclone",
}

// Current returns a copy of the active build edition's Profile.
// DefaultFilesystems is defensively cloned so callers cannot mutate package state.
func Current() Profile {
	p := baseProfile
	p.DefaultFilesystems = slices.Clone(baseProfile.DefaultFilesystems)
	p.EmbeddedFallbackCA = embeddedFallbackCA
	return p
}

// ApplyRuntimeTuning configures Go's soft memory limit and GC target percentage
// according to CLI overrides, environment variables, and the active edition profile.
//
// Precedence for memory limit:
//   - memLimitOverrideBytes > 0: unconditionally sets debug.SetMemoryLimit(memLimitOverrideBytes).
//   - memLimitOverrideBytes == 0: explicitly disables any soft limit via math.MaxInt64 (never 0).
//   - memLimitOverrideBytes < 0 (canonical -1): applies profile.DefaultMemLimitBytes only if
//     GOMEMLIMIT is unset/blank and profile.DefaultMemLimitBytes > 0.
//
// Precedence for GOGC:
//   - Applies profile.DefaultGOGC only if GOGC is unset/blank and profile.DefaultGOGC > 0.
func ApplyRuntimeTuning(memLimitOverrideBytes int64) (appliedMemLimit int64, appliedGOGC int) {
	return applyRuntimeTuning(
		Current(),
		memLimitOverrideBytes,
		os.Getenv,
		debug.SetMemoryLimit,
		debug.SetGCPercent,
	)
}

func applyRuntimeTuning(
	profile Profile,
	memLimitOverrideBytes int64,
	getenv func(string) string,
	setMemoryLimit func(int64) int64,
	setGCPercent func(int) int,
) (appliedMemLimit int64, appliedGOGC int) {
	if getenv == nil {
		getenv = os.Getenv
	}

	switch {
	case memLimitOverrideBytes > 0:
		setMemoryLimit(memLimitOverrideBytes)
		appliedMemLimit = memLimitOverrideBytes
	case memLimitOverrideBytes == 0:
		// Explicit off/unlimited (--mem-limit=0|off|unlimited): disable any soft
		// memory limit (including an inherited GOMEMLIMIT env var) via math.MaxInt64.
		// Never pass 0 to debug.SetMemoryLimit, which causes continuous GC thrashing.
		setMemoryLimit(math.MaxInt64)
		appliedMemLimit = 0
	default: // memLimitOverrideBytes < 0 (canonical -1: unset)
		if strings.TrimSpace(getenv("GOMEMLIMIT")) == "" && profile.DefaultMemLimitBytes > 0 {
			setMemoryLimit(profile.DefaultMemLimitBytes)
			appliedMemLimit = profile.DefaultMemLimitBytes
		}
	}

	if strings.TrimSpace(getenv("GOGC")) == "" && profile.DefaultGOGC > 0 {
		setGCPercent(profile.DefaultGOGC)
		appliedGOGC = profile.DefaultGOGC
	}

	return appliedMemLimit, appliedGOGC
}
