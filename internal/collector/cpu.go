package collector

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CPUStat represents cumulative jiffies from the aggregate "cpu" line in /proc/stat.
// Note that on Linux, Guest is already included in User and GuestNice is already
// included in Nice, so utilization sums only the first 8 non-overlapping fields.
type CPUStat struct {
	User      uint64
	Nice      uint64
	System    uint64
	Idle      uint64
	IOWait    uint64
	IRQ       uint64
	SoftIRQ   uint64
	Steal     uint64
	Guest     uint64
	GuestNice uint64
}

// ParseCPUStat parses the aggregate "cpu" line from /proc/stat content.
func ParseCPUStat(content string) (CPUStat, error) {
	for len(content) > 0 {
		var line string
		if idx := strings.IndexByte(content, '\n'); idx >= 0 {
			line = content[:idx]
			content = content[idx+1:]
		} else {
			line = content
			content = ""
		}

		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "cpu" {
			continue
		}
		if len(fields) < 5 {
			return CPUStat{}, fmt.Errorf("collector: /proc/stat cpu line has %d columns, need at least 5", len(fields))
		}

		var vals [10]uint64
		limit := len(fields) - 1
		if limit > len(vals) {
			limit = len(vals)
		}
		for i := 0; i < limit; i++ {
			v, err := strconv.ParseUint(fields[i+1], 10, 64)
			if err != nil {
				return CPUStat{}, fmt.Errorf("collector: parse /proc/stat cpu column %d: %w", i+1, err)
			}
			vals[i] = v
		}

		return CPUStat{
			User:      vals[0],
			Nice:      vals[1],
			System:    vals[2],
			Idle:      vals[3],
			IOWait:    vals[4],
			IRQ:       vals[5],
			SoftIRQ:   vals[6],
			Steal:     vals[7],
			Guest:     vals[8],
			GuestNice: vals[9],
		}, nil
	}

	return CPUStat{}, errors.New("collector: aggregate cpu line not found in /proc/stat")
}

// readCPUStat reads only until the aggregate "cpu" line (normally line 1) using
// bufio.Reader.ReadString so arbitrarily large later lines (such as "intr" on
// high-core hosts) are never read or hit bufio.Scanner token limits.
func readCPUStat(procRoot string) (CPUStat, error) {
	f, err := os.Open(filepath.Join(procRoot, "stat"))
	if err != nil {
		return CPUStat{}, err
	}
	defer f.Close()

	r := bufio.NewReader(f)
	for {
		line, readErr := r.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimLeft(line, " \t")
			if strings.HasPrefix(trimmed, "cpu") && (len(trimmed) == 3 || trimmed[3] == ' ' || trimmed[3] == '\t') {
				return ParseCPUStat(trimmed)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return CPUStat{}, readErr
		}
	}

	return CPUStat{}, errors.New("collector: aggregate cpu line not found in /proc/stat")
}

// calcCPUPercent computes rounded CPU utilization in [0, 100] across the 8
// non-overlapping Linux /proc/stat fields (user..steal). Guest and GuestNice are
// intentionally excluded because Linux already includes them in User and Nice.
func calcCPUPercent(prev, cur CPUStat) float64 {
	dUser := satSub(cur.User, prev.User)
	dNice := satSub(cur.Nice, prev.Nice)
	dSystem := satSub(cur.System, prev.System)
	dIdle := satSub(cur.Idle, prev.Idle)
	dIOWait := satSub(cur.IOWait, prev.IOWait)
	dIRQ := satSub(cur.IRQ, prev.IRQ)
	dSoftIRQ := satSub(cur.SoftIRQ, prev.SoftIRQ)
	dSteal := satSub(cur.Steal, prev.Steal)

	dBusy := satAdd(satAdd(satAdd(satAdd(satAdd(dUser, dNice), dSystem), dIRQ), dSoftIRQ), dSteal)
	dIdleAll := satAdd(dIdle, dIOWait)
	dTotal := satAdd(dBusy, dIdleAll)
	if dTotal == 0 {
		return 0
	}

	pct := (float64(dBusy) / float64(dTotal)) * 100.0
	if math.IsNaN(pct) || math.IsInf(pct, 0) || pct <= 0 {
		return 0
	}
	if pct >= 100.0 {
		return 100.0
	}
	pct = math.Round(pct)
	if pct == 0 {
		return 0
	}
	return pct
}

func (c *Collector) sampleCPUOnce() {
	cur, err := readCPUStat(c.opts.ProcRoot)
	if err != nil {
		return
	}

	c.cpuMu.Lock()
	if !c.hasPrevCPU {
		c.prevCPU = cur
		c.hasPrevCPU = true
		c.cpuMu.Unlock()
		return
	}
	pct := calcCPUPercent(c.prevCPU, cur)
	c.prevCPU = cur
	c.cpuMu.Unlock()

	c.cpuBits.Store(math.Float64bits(pct))
}

func (c *Collector) cpuPercent() float64 {
	v := math.Float64frombits(c.cpuBits.Load())
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
