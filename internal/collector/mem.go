package collector

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// MemInfo holds system memory and swap metrics in KiB (SI=false).
type MemInfo struct {
	MemoryTotal uint64
	MemoryUsed  uint64
	SwapTotal   uint64
	SwapUsed    uint64
}

// ParseMemInfo parses /proc/meminfo content into KiB memory and swap counters.
// It prefers MemAvailable when explicitly present (including MemAvailable: 0 kB)
// and falls back safely on Linux < 3.14 (such as Padavan 3.4) to
// satSub(MemFree + Buffers + Cached + SReclaimable, Shmem).
func ParseMemInfo(content string) (MemInfo, error) {
	var (
		memTotal        uint64
		memFree         uint64
		memAvailable    uint64
		buffers         uint64
		cached          uint64
		sReclaimable    uint64
		shmem           uint64
		swapTotal       uint64
		swapFree        uint64
		hasMemTotal     bool
		hasMemAvailable bool
	)

	for len(content) > 0 {
		var line string
		if idx := strings.IndexByte(content, '\n'); idx >= 0 {
			line = content[:idx]
			content = content[idx+1:]
		} else {
			line = content
			content = ""
		}

		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		switch key {
		case "MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached", "SReclaimable", "Shmem", "SwapTotal", "SwapFree":
		default:
			continue
		}

		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		if len(fields) >= 2 && !strings.EqualFold(fields[1], "kb") && !strings.EqualFold(fields[1], "kib") {
			continue
		}
		val, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}

		switch key {
		case "MemTotal":
			memTotal = val
			hasMemTotal = true
		case "MemFree":
			memFree = val
		case "MemAvailable":
			memAvailable = val
			hasMemAvailable = true
		case "Buffers":
			buffers = val
		case "Cached":
			cached = val
		case "SReclaimable":
			sReclaimable = val
		case "Shmem":
			shmem = val
		case "SwapTotal":
			swapTotal = val
		case "SwapFree":
			swapFree = val
		}
	}

	if !hasMemTotal {
		return MemInfo{}, errors.New("collector: MemTotal missing from /proc/meminfo")
	}

	avail := memAvailable
	if !hasMemAvailable {
		avail = satSub(
			satAdd(satAdd(satAdd(memFree, buffers), cached), sReclaimable),
			shmem,
		)
	}

	return MemInfo{
		MemoryTotal: memTotal,
		MemoryUsed:  satSub(memTotal, avail),
		SwapTotal:   swapTotal,
		SwapUsed:    satSub(swapTotal, swapFree),
	}, nil
}

func readMemInfo(procRoot string) (MemInfo, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return MemInfo{}, err
	}
	return ParseMemInfo(string(b))
}
