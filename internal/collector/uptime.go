package collector

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ParseUptime parses the first field of /proc/uptime into integer seconds.
func ParseUptime(content string) (uint64, error) {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0, errors.New("collector: empty /proc/uptime")
	}

	intPart, fracPart, hasDot := strings.Cut(fields[0], ".")
	if hasDot {
		if intPart == "" && fracPart == "" {
			return 0, fmt.Errorf("collector: invalid /proc/uptime token %q", fields[0])
		}
		for i := 0; i < len(fracPart); i++ {
			if fracPart[i] < '0' || fracPart[i] > '9' {
				return 0, fmt.Errorf("collector: invalid /proc/uptime fractional part %q", fields[0])
			}
		}
	}
	if intPart == "" {
		return 0, nil
	}

	secs, err := strconv.ParseUint(intPart, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("collector: parse /proc/uptime %q: %w", fields[0], err)
	}
	return secs, nil
}

// ParseLoadAvg parses the first three load average floats from /proc/loadavg.
func ParseLoadAvg(content string) (load1, load5, load15 float64, err error) {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("collector: /proc/loadavg has %d fields, need at least 3", len(fields))
	}

	var vals [3]float64
	for i := 0; i < 3; i++ {
		v, parseErr := strconv.ParseFloat(fields[i], 64)
		if parseErr != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return 0, 0, 0, fmt.Errorf("collector: invalid /proc/loadavg value %q", fields[i])
		}
		if v == 0 {
			v = 0
		}
		vals[i] = v
	}
	return vals[0], vals[1], vals[2], nil
}

func readUptime(procRoot string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, "uptime"))
	if err != nil {
		return 0, err
	}
	return ParseUptime(string(b))
}

func readLoadAvg(procRoot string) (float64, float64, float64, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, "loadavg"))
	if err != nil {
		return 0, 0, 0, err
	}
	return ParseLoadAvg(string(b))
}
