package collector

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	u32Modulus        uint64 = 1 << 32           // 4 GiB (32-bit counter wrap modulus)
	u32Max            uint64 = 0xFFFFFFFF        // 4,294,967,295
	maxWrapRatePerSec uint64 = 256 * 1024 * 1024 // 256 MiB/s (~2.15 Gbps; >20x MT7620, >2x MT7621)
	maxWrapDeltaHard  uint64 = 384 * 1024 * 1024 // 384 MiB hard ceiling (strictly < 512 MiB so 3.5 GiB -> 0 resets never false-wrap)
	maxTrackedAbsent         = 256               // bound memory for ephemeral interfaces
)

// NetDevStat represents raw cumulative byte counters for one interface in /proc/net/dev.
type NetDevStat struct {
	Name    string
	RxBytes uint64
	TxBytes uint64
}

// ParseProcNetDev parses /proc/net/dev content into per-interface Rx/Tx byte counters.
// It skips the two kernel header lines, splits each interface line on the last ':',
// strictly trims interface names, and parses column 0 (rx bytes) and column 8 (tx bytes).
func ParseProcNetDev(data []byte) ([]NetDevStat, error) {
	stats := make([]NetDevStat, 0)
	content := string(data)
	lineIdx := 0

	for len(content) > 0 {
		var line string
		if idx := strings.IndexByte(content, '\n'); idx >= 0 {
			line = content[:idx]
			content = content[idx+1:]
		} else {
			line = content
			content = ""
		}

		if lineIdx < 2 {
			lineIdx++
			continue
		}
		lineIdx++

		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}

		colon := strings.LastIndexByte(line, ':')
		if colon < 0 {
			continue
		}

		name := strings.TrimSpace(line[:colon])
		if name == "" {
			continue
		}

		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}

		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}

		stats = append(stats, NetDevStat{
			Name:    name,
			RxBytes: rx,
			TxBytes: tx,
		})
	}

	return stats, nil
}

// skipIface matches internal/config.Config.SkipIface verbatim: exact match against
// ifaces when non-empty (overriding excludeIfaces); otherwise substring match against
// non-empty entries of excludeIfaces.
func skipIface(name string, ifaces, excludeIfaces []string) bool {
	name = strings.TrimSpace(name)
	if len(ifaces) > 0 {
		for _, allow := range ifaces {
			if name == allow {
				return false
			}
		}
		return true
	}
	for _, excl := range excludeIfaces {
		if excl != "" && strings.Contains(name, excl) {
			return true
		}
	}
	return false
}

type dirCounter struct {
	prevRaw uint64 // last raw kernel counter observed
	accum   uint64 // unwrapped monotonic cumulative bytes
	seen64  bool   // sticky true once any raw sample exceeds 32-bit u32Max
}

type ifaceNetState struct {
	rx     dirCounter
	tx     dirCounter
	absent bool
}

type netTracker struct {
	mu          sync.Mutex
	ifaces      map[string]*ifaceNetState
	retiredIn   uint64
	retiredOut  uint64
	lastSample  time.Time
	initialized bool

	// Lock-free published snapshots (atomic.Uint64 guarantees 8-byte alignment on 32-bit MIPS).
	rxRate    atomic.Uint64
	txRate    atomic.Uint64
	totalIn   atomic.Uint64
	totalOut  atomic.Uint64
	hasSample atomic.Bool
}

func newNetTracker() netTracker {
	return netTracker{
		ifaces: make(map[string]*ifaceNetState),
	}
}

func advanceDirCounter(c *dirCounter, currRaw uint64, dtSec float64, wasAbsent bool) uint64 {
	maxWrap := maxWrapRatePerSec
	if dtSec > 1.0 {
		scaled := dtSec * float64(maxWrapRatePerSec)
		if math.IsInf(scaled, 0) || math.IsNaN(scaled) || scaled >= float64(maxWrapDeltaHard) {
			maxWrap = maxWrapDeltaHard
		} else {
			maxWrap = uint64(scaled)
		}
	}

	// Case A: normal monotonic increase.
	if currRaw >= c.prevRaw {
		delta := currRaw - c.prevRaw
		c.accum = satAdd(c.accum, delta)
		c.prevRaw = currRaw
		if currRaw > u32Max {
			c.seen64 = true
		}
		return delta
	}

	// Case B: counter decreased.
	// Subcase B1: plausible 32-bit 4 GiB counter wraparound on a continuously present interface.
	if !wasAbsent && !c.seen64 && c.prevRaw <= u32Max {
		wrapDelta := (u32Modulus - c.prevRaw) + currRaw
		if wrapDelta < maxWrap {
			c.accum = satAdd(c.accum, wrapDelta)
			c.prevRaw = currRaw
			return wrapDelta
		}
	}

	// Subcase B2: interface reset / recreation / 64-bit reset / counter glitch.
	// Keep cumulative total monotonic and emit 0 rate delta (no fake rate spike or underflow).
	if currRaw <= maxWrap {
		c.accum = satAdd(c.accum, currRaw)
	}
	c.prevRaw = currRaw
	if currRaw > u32Max {
		c.seen64 = true
	}
	return 0
}

func safeRatePerSec(delta uint64, dtSec float64) uint64 {
	if delta == 0 || dtSec <= 0 || math.IsNaN(dtSec) || math.IsInf(dtSec, 0) {
		return 0
	}
	rate := math.Round(float64(delta) / dtSec)
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate <= 0 {
		return 0
	}
	if rate >= float64(math.MaxUint64) {
		return math.MaxUint64
	}
	return uint64(rate)
}

func (nt *netTracker) Update(stats []NetDevStat, now time.Time, ifaces, excludeIfaces []string) {
	nt.mu.Lock()
	defer nt.mu.Unlock()

	if nt.ifaces == nil {
		nt.ifaces = make(map[string]*ifaceNetState)
	}

	isFirstGlobal := !nt.initialized
	var dt float64
	if !isFirstGlobal {
		dt = now.Sub(nt.lastSample).Seconds()
	}

	seenThisTick := make(map[string]struct{}, len(stats))
	var tickRxDelta, tickTxDelta uint64

	for _, st := range stats {
		if skipIface(st.Name, ifaces, excludeIfaces) {
			continue
		}
		seenThisTick[st.Name] = struct{}{}

		ent := nt.ifaces[st.Name]
		if ent == nil {
			nt.ifaces[st.Name] = &ifaceNetState{
				rx: dirCounter{
					prevRaw: st.RxBytes,
					accum:   st.RxBytes,
					seen64:  st.RxBytes > u32Max,
				},
				tx: dirCounter{
					prevRaw: st.TxBytes,
					accum:   st.TxBytes,
					seen64:  st.TxBytes > u32Max,
				},
			}
			continue
		}

		wasAbsent := ent.absent
		ent.absent = false
		tickRxDelta = satAdd(tickRxDelta, advanceDirCounter(&ent.rx, st.RxBytes, dt, wasAbsent))
		tickTxDelta = satAdd(tickTxDelta, advanceDirCounter(&ent.tx, st.TxBytes, dt, wasAbsent))
	}

	for name, ent := range nt.ifaces {
		if _, ok := seenThisTick[name]; !ok {
			ent.absent = true
		}
	}

	if len(nt.ifaces) > maxTrackedAbsent {
		for name, ent := range nt.ifaces {
			if ent.absent {
				nt.retiredIn = satAdd(nt.retiredIn, ent.rx.accum)
				nt.retiredOut = satAdd(nt.retiredOut, ent.tx.accum)
				delete(nt.ifaces, name)
			}
		}
	}

	totIn := nt.retiredIn
	totOut := nt.retiredOut
	for _, ent := range nt.ifaces {
		totIn = satAdd(totIn, ent.rx.accum)
		totOut = satAdd(totOut, ent.tx.accum)
	}

	var rxRate, txRate uint64
	if !isFirstGlobal && dt > 0 {
		rxRate = safeRatePerSec(tickRxDelta, dt)
		txRate = safeRatePerSec(tickTxDelta, dt)
	}

	nt.lastSample = now
	nt.initialized = true

	nt.rxRate.Store(rxRate)
	nt.txRate.Store(txRate)
	nt.totalIn.Store(totIn)
	nt.totalOut.Store(totOut)
	nt.hasSample.Store(true)
}

func (c *Collector) sampleNetOnce() {
	b, err := os.ReadFile(filepath.Join(c.opts.ProcRoot, "net", "dev"))
	if err != nil {
		c.net.rxRate.Store(0)
		c.net.txRate.Store(0)
		return
	}
	stats, err := ParseProcNetDev(b)
	if err != nil {
		c.net.rxRate.Store(0)
		c.net.txRate.Store(0)
		return
	}
	c.net.Update(stats, c.opts.NowFn(), c.opts.Ifaces, c.opts.ExcludeIfaces)
}
