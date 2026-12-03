package collector

import (
	"context"
	"errors"
	"log"
	"math"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"stat_client_go/internal/edition"
	"stat_client_go/internal/proto"
)

var defaultExcludeIfaces = [...]string{
	"lo", "docker", "vnet", "veth", "vmbr", "kube", "br-",
}

// StatfsStat is an architecture-neutral subset of Linux statfs(2) output.
type StatfsStat struct {
	Blocks uint64
	Bfree  uint64
	Bavail uint64
	Bsize  int64
}

// Options configures a Collector. Zero values select safe Linux defaults.
// Boolean options are always honored verbatim and never overridden from edition.Current().
type Options struct {
	ProcRoot              string
	EtcRoot               string
	StatfsFn              func(string, *StatfsStat) error
	Filesystems           []string
	DeduplicateOpenWrt    bool
	Ifaces                []string
	ExcludeIfaces         []string
	DisableTUPD           bool
	DisableExtra          bool
	Vnstat                bool
	VnstatMR              uint32
	VnstatBin             string
	SysIDFile             string
	PreferPersistentSysID bool
	Version               string

	// Optional zero-value-safe hooks for host metadata, testing, and logging.
	User        string
	VnstatCmdFn func(ctx context.Context, bin string, args ...string) ([]byte, error)
	NowFn       func() time.Time
	UnameFn     func() (sysname, nodename, release, machine string, err error)
	WarnFn      func(format string, args ...any)
}

// Collector samples Linux system metrics directly from /proc, /etc, and syscall.Statfs.
type Collector struct {
	opts           Options
	hasCustomUname bool
	sampleInterval time.Duration // default time.Second; overridable in package tests

	started atomic.Bool
	startMu sync.Mutex
	bgCtx   context.Context
	done    chan struct{}

	// CPU sampler state (atomic.Uint64 guarantees 8-byte alignment on 32-bit MIPS).
	cpuMu      sync.Mutex
	prevCPU    CPUStat
	hasPrevCPU bool
	cpuBits    atomic.Uint64

	// Network sampler state (per-interface 32-bit wrap & reset protection).
	net netTracker

	// vnstat rate-limited warning state.
	vnstatMu       sync.Mutex
	vnstatFailed   bool
	vnstatLastWarn time.Time

	// Cached SysInfo and persistent sys_id.
	sysInfoMu        sync.RWMutex
	cachedSysInfo    *proto.SysInfo
	cachedSysID      string
	fallbackTmpSysID string // defaults to "/tmp/.server_status_sys_id"; overridable in package tests
}

// New constructs a Collector with normalized defaults and defensive copies of slice options.
func New(opts Options) *Collector {
	norm := opts
	if norm.ProcRoot == "" {
		norm.ProcRoot = "/proc"
	}
	if norm.EtcRoot == "" {
		norm.EtcRoot = "/etc"
	}
	if norm.StatfsFn == nil {
		norm.StatfsFn = defaultStatfs
	}
	if norm.Filesystems == nil {
		norm.Filesystems = normalizeFilesystems(edition.Current().DefaultFilesystems)
	} else {
		norm.Filesystems = normalizeFilesystems(norm.Filesystems)
	}

	norm.Ifaces = normalizeTrimmedList(opts.Ifaces)
	if opts.ExcludeIfaces == nil {
		norm.ExcludeIfaces = slices.Clone(defaultExcludeIfaces[:])
	} else {
		norm.ExcludeIfaces = slices.Clone(opts.ExcludeIfaces)
	}

	if norm.VnstatMR == 0 {
		norm.VnstatMR = 1
	}
	if norm.NowFn == nil {
		norm.NowFn = time.Now
	}
	hasCustomUname := opts.UnameFn != nil
	if norm.UnameFn == nil {
		norm.UnameFn = defaultUname
	}
	if norm.WarnFn == nil {
		norm.WarnFn = log.Printf
	}

	return &Collector{
		opts:           norm,
		hasCustomUname: hasCustomUname,
		sampleInterval: time.Second,
		net:            newNetTracker(),
	}
}

// Start captures synchronous initial CPU and network baselines and launches a single
// lightweight 1-second background sampler goroutine. Calling Start multiple times is a no-op.
func (c *Collector) Start(ctx context.Context) {
	if c == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !c.started.CompareAndSwap(false, true) {
		return
	}

	c.startMu.Lock()
	c.bgCtx = ctx
	done := make(chan struct{})
	c.done = done
	c.startMu.Unlock()

	// Capture synchronous baselines so the very first tick produces a real delta
	// and immediate Snapshot calls see real cumulative network counters.
	c.sampleCPUOnce()
	c.sampleNetOnce()

	interval := c.sampleInterval
	if interval <= 0 {
		interval = time.Second
	}

	go func() {
		defer close(done)
		if ctx.Err() != nil {
			return
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.sampleCPUOnce()
				c.sampleNetOnce()
			}
		}
	}()
}

// waitStopped waits for the background sampler goroutine to exit (used by tests).
func (c *Collector) waitStopped() {
	if c == nil {
		return
	}
	c.startMu.Lock()
	done := c.done
	c.startMu.Unlock()
	if done != nil {
		<-done
	}
}

func (c *Collector) backgroundContext() context.Context {
	c.startMu.Lock()
	ctx := c.bgCtx
	c.startMu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// Snapshot populates all collector-owned system metrics on req without overwriting
// caller-owned identity, probe, or GeoIP fields.
func (c *Collector) Snapshot(req *proto.StatRequest) {
	if c == nil || req == nil {
		return
	}

	req.SI = false
	if c.opts.Version != "" {
		req.Version = c.opts.Version
	}

	if uptime, err := readUptime(c.opts.ProcRoot); err == nil {
		req.Uptime = uptime
	} else {
		req.Uptime = 0
	}

	if l1, l5, l15, err := readLoadAvg(c.opts.ProcRoot); err == nil {
		req.Load1, req.Load5, req.Load15 = l1, l5, l15
	} else {
		req.Load1, req.Load5, req.Load15 = 0, 0, 0
	}

	req.CPU = c.cpuPercent()

	if mem, err := readMemInfo(c.opts.ProcRoot); err == nil {
		req.MemoryTotal = mem.MemoryTotal
		req.MemoryUsed = mem.MemoryUsed
		req.SwapTotal = mem.SwapTotal
		req.SwapUsed = mem.SwapUsed
	} else {
		req.MemoryTotal = 0
		req.MemoryUsed = 0
		req.SwapTotal = 0
		req.SwapUsed = 0
	}

	hddTotal, hddUsed, disks := c.collectDisks()
	req.HDDTotal = hddTotal
	req.HDDUsed = hddUsed
	req.Disks = disks

	if c.opts.DisableTUPD {
		req.TCP = 0
		req.UDP = 0
		req.Process = 0
		req.Thread = 0
	} else {
		req.TCP, req.UDP, req.Process, req.Thread = ParseTUPD(c.opts.ProcRoot)
	}

	if !c.started.Load() || !c.net.hasSample.Load() {
		c.sampleNetOnce()
	}
	req.NetworkRx = c.net.rxRate.Load()
	req.NetworkTx = c.net.txRate.Load()

	if c.opts.Vnstat {
		if totalIn, totalOut, monthIn, monthOut, err := c.readVnstatTraffic(); err == nil {
			req.Vnstat = true
			req.NetworkIn = totalIn
			req.NetworkOut = totalOut
			req.LastNetworkIn = satSub(totalIn, monthIn)
			req.LastNetworkOut = satSub(totalOut, monthOut)
		} else {
			c.recordVnstatError(err)
			req.Vnstat = false
			req.NetworkIn = c.net.totalIn.Load()
			req.NetworkOut = c.net.totalOut.Load()
			req.LastNetworkIn = 0
			req.LastNetworkOut = 0
		}
	} else {
		req.Vnstat = false
		req.NetworkIn = c.net.totalIn.Load()
		req.NetworkOut = c.net.totalOut.Load()
		req.LastNetworkIn = 0
		req.LastNetworkOut = 0
	}

	if c.opts.DisableExtra {
		req.SysInfo = nil
	} else if req.SysInfo == nil {
		info, _ := c.CollectSysInfo()
		if info != nil {
			if info.Name == "" && req.Name != "" {
				info.Name = req.Name
			}
			req.SysInfo = info
		}
	}
}

func defaultStatfs(path string, out *StatfsStat) error {
	if out == nil {
		return errors.New("collector: nil StatfsStat")
	}
	var st syscall.Statfs_t
	for {
		err := syscall.Statfs(path, &st)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		break
	}
	bsize := int64(st.Bsize)
	if int64(st.Frsize) > 0 {
		bsize = int64(st.Frsize)
	}
	out.Blocks = uint64(st.Blocks)
	out.Bfree = uint64(st.Bfree)
	out.Bavail = uint64(st.Bavail)
	out.Bsize = bsize
	return nil
}

func normalizeFilesystems(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func normalizeTrimmedList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (c *Collector) skipIface(name string) bool {
	return skipIface(name, c.opts.Ifaces, c.opts.ExcludeIfaces)
}

func satAdd(a, b uint64) uint64 {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return math.MaxUint64
	}
	return sum
}

func satSub(a, b uint64) uint64 {
	if a <= b {
		return 0
	}
	return a - b
}

func satMul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}

func satAddU32(a, b uint32) uint32 {
	if a > math.MaxUint32-b {
		return math.MaxUint32
	}
	return a + b
}

func clampU32(v uint64) uint32 {
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}
