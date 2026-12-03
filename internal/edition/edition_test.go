package edition

import (
	"math"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"unicode"
)

func activeBuildTags(t *testing.T) map[string]bool {
	t.Helper()
	tags := make(map[string]bool)
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("debug.ReadBuildInfo() returned ok=false")
	}
	for _, s := range bi.Settings {
		if s.Key == "-tags" {
			parts := strings.FieldsFunc(s.Value, func(r rune) bool {
				return r == ',' || unicode.IsSpace(r)
			})
			for _, tag := range parts {
				if tag != "" {
					tags[tag] = true
				}
			}
		}
	}
	return tags
}

func TestCurrentProfile(t *testing.T) {
	tags := activeBuildTags(t)
	isRouter := tags["router"]
	hasFallbackCA := isRouter || tags["fallbackca"]

	p := Current()

	expectedStandardFS := []string{
		"apfs", "hfs", "ext4", "ext3", "ext2", "f2fs", "reiserfs", "jfs",
		"btrfs", "fuseblk", "zfs", "simfs", "ntfs", "fat32", "vfat", "exfat",
		"xfs", "fuse.rclone",
	}
	routerExtraFS := []string{"overlay", "jffs2", "ubifs", "squashfs"}

	if isRouter {
		if p.Name != "router" {
			t.Errorf("Name = %q, want %q", p.Name, "router")
		}
		if p.DisplayName != "OpenWrt/Padavan Router Edition" {
			t.Errorf("DisplayName = %q, want %q", p.DisplayName, "OpenWrt/Padavan Router Edition")
		}
		if p.DefaultMemLimitBytes != 8*1024*1024 {
			t.Errorf("DefaultMemLimitBytes = %d, want %d", p.DefaultMemLimitBytes, 8*1024*1024)
		}
		if p.DefaultGOGC != 50 {
			t.Errorf("DefaultGOGC = %d, want %d", p.DefaultGOGC, 50)
		}
		if !p.DeduplicateOpenWrtFS {
			t.Error("DeduplicateOpenWrtFS = false, want true")
		}
		if !p.PreferPersistentSysID {
			t.Error("PreferPersistentSysID = false, want true")
		}
		wantFS := append(slices.Clone(expectedStandardFS), routerExtraFS...)
		if !slices.Equal(p.DefaultFilesystems, wantFS) {
			t.Errorf("DefaultFilesystems = %v (len %d), want %v (len %d)", p.DefaultFilesystems, len(p.DefaultFilesystems), wantFS, len(wantFS))
		}
		for _, rfs := range routerExtraFS {
			if !slices.Contains(p.DefaultFilesystems, rfs) {
				t.Errorf("router DefaultFilesystems missing %q", rfs)
			}
		}
	} else {
		if p.Name != "general" {
			t.Errorf("Name = %q, want %q", p.Name, "general")
		}
		if p.DisplayName != "General Linux Edition" {
			t.Errorf("DisplayName = %q, want %q", p.DisplayName, "General Linux Edition")
		}
		if p.DefaultMemLimitBytes != 0 {
			t.Errorf("DefaultMemLimitBytes = %d, want 0", p.DefaultMemLimitBytes)
		}
		if p.DefaultGOGC != 0 {
			t.Errorf("DefaultGOGC = %d, want 0", p.DefaultGOGC)
		}
		if p.DeduplicateOpenWrtFS {
			t.Error("DeduplicateOpenWrtFS = true, want false")
		}
		if p.PreferPersistentSysID {
			t.Error("PreferPersistentSysID = true, want false")
		}
		if !slices.Equal(p.DefaultFilesystems, expectedStandardFS) {
			t.Errorf("DefaultFilesystems = %v (len %d), want %v (len %d)", p.DefaultFilesystems, len(p.DefaultFilesystems), expectedStandardFS, len(expectedStandardFS))
		}
		for _, rfs := range routerExtraFS {
			if slices.Contains(p.DefaultFilesystems, rfs) {
				t.Errorf("general DefaultFilesystems should not contain router FS %q", rfs)
			}
		}
	}

	if p.EmbeddedFallbackCA != hasFallbackCA {
		t.Errorf("EmbeddedFallbackCA = %v, want %v (tags=%v)", p.EmbeddedFallbackCA, hasFallbackCA, tags)
	}
}

func TestCurrentDefensiveCopy(t *testing.T) {
	p1 := Current()
	origLen := len(p1.DefaultFilesystems)
	origFirst := p1.DefaultFilesystems[0]

	p1.DefaultFilesystems[0] = "MUTATED"
	p1.DefaultFilesystems = append(p1.DefaultFilesystems, "mutated_extra_fs")

	p2 := Current()
	if len(p2.DefaultFilesystems) != origLen {
		t.Fatalf("len(DefaultFilesystems) = %d after caller mutation, want %d", len(p2.DefaultFilesystems), origLen)
	}
	if p2.DefaultFilesystems[0] != origFirst {
		t.Fatalf("DefaultFilesystems[0] = %q after caller mutation, want %q", p2.DefaultFilesystems[0], origFirst)
	}
	if slices.Contains(p2.DefaultFilesystems, "MUTATED") || slices.Contains(p2.DefaultFilesystems, "mutated_extra_fs") {
		t.Fatalf("DefaultFilesystems leaked caller mutation: %v", p2.DefaultFilesystems)
	}
}

func TestApplyRuntimeTuningMatrix(t *testing.T) {
	general := Profile{
		Name:                 "general",
		DefaultMemLimitBytes: 0,
		DefaultGOGC:          0,
	}
	router := Profile{
		Name:                 "router",
		DefaultMemLimitBytes: 8 << 20,
		DefaultGOGC:          50,
	}

	tests := []struct {
		name           string
		profile        Profile
		override       int64
		env            map[string]string
		wantMemCalls   []int64
		wantGOGCCalls  []int
		wantAppliedMem int64
		wantAppliedGC  int
	}{
		{
			name:           "general_unset_env_empty",
			profile:        general,
			override:       -1,
			env:            map[string]string{},
			wantAppliedMem: 0,
			wantAppliedGC:  0,
		},
		{
			name:           "general_unset_env_set",
			profile:        general,
			override:       -1,
			env:            map[string]string{"GOMEMLIMIT": "16MiB", "GOGC": "200"},
			wantAppliedMem: 0,
			wantAppliedGC:  0,
		},
		{
			name:           "general_explicit_off_overrides_env",
			profile:        general,
			override:       0,
			env:            map[string]string{"GOMEMLIMIT": "16MiB"},
			wantMemCalls:   []int64{math.MaxInt64},
			wantAppliedMem: 0,
			wantAppliedGC:  0,
		},
		{
			name:           "general_explicit_positive_overrides_env",
			profile:        general,
			override:       16 << 20,
			env:            map[string]string{"GOMEMLIMIT": "32MiB"},
			wantMemCalls:   []int64{16 << 20},
			wantAppliedMem: 16 << 20,
			wantAppliedGC:  0,
		},
		{
			name:           "router_unset_env_empty",
			profile:        router,
			override:       -1,
			env:            map[string]string{"GOMEMLIMIT": "   ", "GOGC": ""},
			wantMemCalls:   []int64{8 << 20},
			wantGOGCCalls:  []int{50},
			wantAppliedMem: 8 << 20,
			wantAppliedGC:  50,
		},
		{
			name:           "router_unset_gomemlimit_set",
			profile:        router,
			override:       -1,
			env:            map[string]string{"GOMEMLIMIT": "16MiB"},
			wantGOGCCalls:  []int{50},
			wantAppliedMem: 0,
			wantAppliedGC:  50,
		},
		{
			name:           "router_unset_env_off",
			profile:        router,
			override:       -1,
			env:            map[string]string{"GOMEMLIMIT": "off", "GOGC": "off"},
			wantAppliedMem: 0,
			wantAppliedGC:  0,
		},
		{
			name:           "router_unset_gogc_set",
			profile:        router,
			override:       -1,
			env:            map[string]string{"GOGC": "100"},
			wantMemCalls:   []int64{8 << 20},
			wantAppliedMem: 8 << 20,
			wantAppliedGC:  0,
		},
		{
			name:           "router_explicit_off_gogc_unset",
			profile:        router,
			override:       0,
			env:            map[string]string{"GOMEMLIMIT": "16MiB"},
			wantMemCalls:   []int64{math.MaxInt64},
			wantGOGCCalls:  []int{50},
			wantAppliedMem: 0,
			wantAppliedGC:  50,
		},
		{
			name:           "router_explicit_off_gogc_set",
			profile:        router,
			override:       0,
			env:            map[string]string{"GOMEMLIMIT": "16MiB", "GOGC": "100"},
			wantMemCalls:   []int64{math.MaxInt64},
			wantAppliedMem: 0,
			wantAppliedGC:  0,
		},
		{
			name:           "router_explicit_positive_gogc_unset",
			profile:        router,
			override:       12 << 20,
			env:            map[string]string{"GOMEMLIMIT": "16MiB"},
			wantMemCalls:   []int64{12 << 20},
			wantGOGCCalls:  []int{50},
			wantAppliedMem: 12 << 20,
			wantAppliedGC:  50,
		},
		{
			name:           "router_explicit_positive_gogc_set",
			profile:        router,
			override:       12 << 20,
			env:            map[string]string{"GOMEMLIMIT": "16MiB", "GOGC": "100"},
			wantMemCalls:   []int64{12 << 20},
			wantAppliedMem: 12 << 20,
			wantAppliedGC:  0,
		},
		{
			name:           "router_any_negative_override_acts_as_unset",
			profile:        router,
			override:       -5,
			env:            map[string]string{},
			wantMemCalls:   []int64{8 << 20},
			wantGOGCCalls:  []int{50},
			wantAppliedMem: 8 << 20,
			wantAppliedGC:  50,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var memCalls []int64
			var gogcCalls []int

			getenv := func(k string) string { return tc.env[k] }
			setMem := func(limit int64) int64 {
				if limit == 0 {
					t.Error("setMemoryLimit MUST NEVER be called with 0")
				}
				memCalls = append(memCalls, limit)
				return math.MaxInt64
			}
			setGC := func(pct int) int {
				gogcCalls = append(gogcCalls, pct)
				return 100
			}

			gotMem, gotGC := applyRuntimeTuning(tc.profile, tc.override, getenv, setMem, setGC)
			if gotMem != tc.wantAppliedMem || gotGC != tc.wantAppliedGC {
				t.Errorf("applyRuntimeTuning() = (%d, %d), want (%d, %d)",
					gotMem, gotGC, tc.wantAppliedMem, tc.wantAppliedGC)
			}
			if !slices.Equal(memCalls, tc.wantMemCalls) {
				t.Errorf("setMemoryLimit calls = %v, want %v", memCalls, tc.wantMemCalls)
			}
			if !slices.Equal(gogcCalls, tc.wantGOGCCalls) {
				t.Errorf("setGCPercent calls = %v, want %v", gogcCalls, tc.wantGOGCCalls)
			}
		})
	}
}

func restoreRuntimeTuning(t *testing.T) {
	t.Helper()
	prevMem := debug.SetMemoryLimit(-1)
	prevGOGC := debug.SetGCPercent(100)
	debug.SetGCPercent(prevGOGC)
	t.Cleanup(func() {
		debug.SetMemoryLimit(prevMem)
		debug.SetGCPercent(prevGOGC)
	})
}

func currentGOGC() int {
	prev := debug.SetGCPercent(100)
	debug.SetGCPercent(prev)
	return prev
}

func TestApplyRuntimeTuningRealRuntime(t *testing.T) {
	p := Current()

	t.Run("default_unset", func(t *testing.T) {
		restoreRuntimeTuning(t)
		t.Setenv("GOMEMLIMIT", "")
		t.Setenv("GOGC", "")

		// Establish a known baseline before invoking ApplyRuntimeTuning(-1).
		const baselineMem = 64 << 20
		const baselineGOGC = 110
		debug.SetMemoryLimit(baselineMem)
		debug.SetGCPercent(baselineGOGC)

		appliedMem, appliedGC := ApplyRuntimeTuning(-1)
		gotMem := debug.SetMemoryLimit(-1)
		gotGC := currentGOGC()

		// Restore immediately before any formatting allocations to avoid low-limit GC churn under -race.
		debug.SetMemoryLimit(math.MaxInt64)
		debug.SetGCPercent(baselineGOGC)

		if p.DefaultMemLimitBytes > 0 {
			if appliedMem != p.DefaultMemLimitBytes || gotMem != p.DefaultMemLimitBytes {
				t.Errorf("appliedMem=%d runtimeMem=%d, want %d", appliedMem, gotMem, p.DefaultMemLimitBytes)
			}
		} else {
			if appliedMem != 0 || gotMem != baselineMem {
				t.Errorf("appliedMem=%d runtimeMem=%d, want applied=0 runtime=%d", appliedMem, gotMem, baselineMem)
			}
		}

		if p.DefaultGOGC > 0 {
			if appliedGC != p.DefaultGOGC || gotGC != p.DefaultGOGC {
				t.Errorf("appliedGC=%d runtimeGC=%d, want %d", appliedGC, gotGC, p.DefaultGOGC)
			}
		} else {
			if appliedGC != 0 || gotGC != baselineGOGC {
				t.Errorf("appliedGC=%d runtimeGC=%d, want applied=0 runtime=%d", appliedGC, gotGC, baselineGOGC)
			}
		}
	})

	t.Run("explicit_positive_override", func(t *testing.T) {
		restoreRuntimeTuning(t)
		t.Setenv("GOMEMLIMIT", "16MiB")
		t.Setenv("GOGC", "100")

		const wantMem = 32 << 20
		appliedMem, appliedGC := ApplyRuntimeTuning(wantMem)
		gotMem := debug.SetMemoryLimit(-1)
		if appliedMem != wantMem || gotMem != wantMem {
			t.Errorf("appliedMem=%d runtimeMem=%d, want %d", appliedMem, gotMem, wantMem)
		}
		if appliedGC != 0 {
			t.Errorf("appliedGC=%d, want 0 when GOGC env is set", appliedGC)
		}
	})

	t.Run("explicit_off_disables_limit", func(t *testing.T) {
		restoreRuntimeTuning(t)
		t.Setenv("GOMEMLIMIT", "16MiB")
		t.Setenv("GOGC", "100")
		debug.SetMemoryLimit(16 << 20)

		appliedMem, appliedGC := ApplyRuntimeTuning(0)
		gotMem := debug.SetMemoryLimit(-1)
		if appliedMem != 0 || appliedGC != 0 {
			t.Errorf("ApplyRuntimeTuning(0) = (%d, %d), want (0, 0)", appliedMem, appliedGC)
		}
		if gotMem != math.MaxInt64 {
			t.Errorf("runtime memory limit = %d, want math.MaxInt64 (%d)", gotMem, int64(math.MaxInt64))
		}
	})

	t.Run("respects_env_off", func(t *testing.T) {
		restoreRuntimeTuning(t)
		t.Setenv("GOMEMLIMIT", "off")
		t.Setenv("GOGC", "off")

		const sentinelMem = 48 << 20
		const sentinelGC = 125
		debug.SetMemoryLimit(sentinelMem)
		debug.SetGCPercent(sentinelGC)

		appliedMem, appliedGC := ApplyRuntimeTuning(-1)
		gotMem := debug.SetMemoryLimit(-1)
		gotGC := currentGOGC()

		if appliedMem != 0 || appliedGC != 0 {
			t.Errorf("ApplyRuntimeTuning(-1) with env=off returned (%d, %d), want (0, 0)", appliedMem, appliedGC)
		}
		if gotMem != sentinelMem {
			t.Errorf("runtime memory limit = %d, want unchanged %d", gotMem, sentinelMem)
		}
		if gotGC != sentinelGC {
			t.Errorf("runtime GOGC = %d, want unchanged %d", gotGC, sentinelGC)
		}
	})
}
