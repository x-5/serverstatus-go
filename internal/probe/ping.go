package probe

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultPingInterval    = 1000 * time.Millisecond
	defaultPingTimeout     = 1000 * time.Millisecond
	defaultPingDNSTTL      = 5 * time.Minute
	defaultPingFailRefresh = 5
	pingWindowSize         = 101 // matches upstream: evict when len > 100, then push
	pingWarmupSamples      = 30  // matches upstream: report loss only once len > 30
)

type carrierState struct {
	target   string
	pingBits atomic.Uint64 // math.Float64bits(lossPct 0..100); 8-byte aligned on 32-bit MIPS
	timeBits atomic.Uint64 // math.Float64bits(lastElapsedMs); 8-byte aligned on 32-bit MIPS
}

// PingManager runs 3-carrier TCPing workers (10010=CU, 189=CT, 10086=CM) with
// lazy DNS resolution, ECONNREFUSED reachability, and zero-allocation 101-sample
// sliding loss windows.
type PingManager struct {
	disabled bool
	cu       carrierState // 10010 = China Unicom
	ct       carrierState // 189   = China Telecom
	cm       carrierState // 10086 = China Mobile

	started atomic.Bool
	wg      sync.WaitGroup

	// Unexported hooks for fast deterministic unit testing inside package probe.
	interval         time.Duration
	timeout          time.Duration
	dnsTTL           time.Duration
	dnsFailThreshold int
	dialFn           func(ctx context.Context, network, addr string) (net.Conn, error)
	resolveFn        func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// NewPingManager creates a PingManager without performing any DNS lookups,
// network dials, or goroutine spawns (safe on routers booting before WAN/DNS).
func NewPingManager(cu, ct, cm string, disabled bool) *PingManager {
	return &PingManager{
		disabled:         disabled,
		cu:               carrierState{target: strings.TrimSpace(cu)},
		ct:               carrierState{target: strings.TrimSpace(ct)},
		cm:               carrierState{target: strings.TrimSpace(cm)},
		interval:         defaultPingInterval,
		timeout:          defaultPingTimeout,
		dnsTTL:           defaultPingDNSTTL,
		dnsFailThreshold: defaultPingFailRefresh,
		dialFn:           (&net.Dialer{}).DialContext,
		resolveFn:        net.DefaultResolver.LookupIPAddr,
	}
}

// Start launches background TCPing goroutines for configured carriers.
// Calling Start multiple times or when disabled is a safe no-op.
func (m *PingManager) Start(ctx context.Context) {
	if m == nil || m.disabled {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if !m.started.CompareAndSwap(false, true) {
		return
	}

	carriers := []*carrierState{&m.cu, &m.ct, &m.cm}
	for _, c := range carriers {
		if c.target == "" {
			continue
		}
		m.wg.Add(1)
		go m.runCarrier(ctx, c)
	}
}

// Snapshot returns the latest (loss%, lastRTTms) measurements lock-free.
func (m *PingManager) Snapshot() (ping10010, ping189, ping10086, time10010, time189, time10086 float64) {
	if m == nil || m.disabled {
		return 0, 0, 0, 0, 0, 0
	}
	return loadNonNegFloat(&m.cu.pingBits),
		loadNonNegFloat(&m.ct.pingBits),
		loadNonNegFloat(&m.cm.pingBits),
		loadNonNegFloat(&m.cu.timeBits),
		loadNonNegFloat(&m.ct.timeBits),
		loadNonNegFloat(&m.cm.timeBits)
}

// wait blocks until all carrier goroutines exit (used in unit tests).
func (m *PingManager) wait() {
	if m == nil {
		return
	}
	m.wg.Wait()
}

func loadNonNegFloat(bits *atomic.Uint64) float64 {
	v := math.Float64frombits(bits.Load())
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	return v
}

// pingWindow is a zero-allocation 101-sample circular buffer matching upstream
// ServerStatus-Rust's sliding window and 30-sample warmup semantics exactly.
type pingWindow struct {
	buf   [pingWindowSize]bool // true = reachable, false = lost
	head  int                  // oldest slot index when count == pingWindowSize
	count int                  // 0..101
	lost  int                  // count of false entries currently in window
}

func (w *pingWindow) record(reachable bool) (lossPct float64, ready bool) {
	if w.count == pingWindowSize {
		if !w.buf[w.head] {
			w.lost--
		}
		w.buf[w.head] = reachable
		if !reachable {
			w.lost++
		}
		w.head++
		if w.head == pingWindowSize {
			w.head = 0
		}
	} else {
		idx := (w.head + w.count) % pingWindowSize
		w.buf[idx] = reachable
		if !reachable {
			w.lost++
		}
		w.count++
	}

	if w.count > pingWarmupSamples {
		return float64((w.lost * 100) / w.count), true
	}
	return 0, false
}

type carrierLoopState struct {
	host        string
	port        string
	malformed   bool
	literalAddr string

	win         pingWindow
	cachedAddrs []string
	addrIdx     int
	resolvedAt  time.Time
	failStreak  int
}

func (m *PingManager) runCarrier(ctx context.Context, c *carrierState) {
	defer m.wg.Done()

	host, port, splitErr := net.SplitHostPort(c.target)
	st := carrierLoopState{
		host:      host,
		port:      port,
		malformed: splitErr != nil || host == "" || port == "",
	}
	if !st.malformed {
		if _, ipErr := netip.ParseAddr(host); ipErr == nil {
			st.literalAddr = net.JoinHostPort(host, port)
		}
	}

	interval := m.interval
	if interval <= 0 {
		interval = defaultPingInterval
	}

	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		if !m.probeOnce(ctx, c, &st) {
			return
		}
		if timer == nil {
			timer = time.NewTimer(interval)
		} else {
			timer.Reset(interval)
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

func (m *PingManager) probeOnce(ctx context.Context, c *carrierState, st *carrierLoopState) bool {
	if ctx.Err() != nil {
		return false
	}

	timeout := m.timeout
	if timeout <= 0 {
		timeout = defaultPingTimeout
	}
	dnsTTL := m.dnsTTL
	if dnsTTL <= 0 {
		dnsTTL = defaultPingDNSTTL
	}
	failThreshold := m.dnsFailThreshold
	if failThreshold <= 0 {
		failThreshold = defaultPingFailRefresh
	}
	dialFn := m.dialFn
	if dialFn == nil {
		dialFn = (&net.Dialer{}).DialContext
	}
	resolveFn := m.resolveFn
	if resolveFn == nil {
		resolveFn = net.DefaultResolver.LookupIPAddr
	}

	if st.malformed {
		lossPct, ready := st.win.record(false)
		c.timeBits.Store(math.Float64bits(0))
		if ready {
			c.pingBits.Store(math.Float64bits(lossPct))
		}
		return true
	}

	var dialAddr string
	if st.literalAddr != "" {
		dialAddr = st.literalAddr
	} else {
		needResolve := len(st.cachedAddrs) == 0 ||
			time.Since(st.resolvedAt) >= dnsTTL ||
			st.failStreak >= failThreshold

		if needResolve {
			resolveStart := time.Now()
			resCtx, resCancel := context.WithTimeout(ctx, timeout)
			ips, err := resolveFn(resCtx, st.host)
			resCancel()

			if ctx.Err() != nil {
				return false
			}
			if err != nil || len(ips) == 0 {
				st.cachedAddrs = nil
				st.addrIdx = 0
				elapsedMs := elapsedMilliseconds(resolveStart)
				lossPct, ready := st.win.record(false)
				c.timeBits.Store(math.Float64bits(elapsedMs))
				if ready {
					c.pingBits.Store(math.Float64bits(lossPct))
				}
				return true
			}

			addrs := make([]string, 0, len(ips))
			seen := make(map[string]struct{}, len(ips))
			for _, ip := range ips {
				ipStr := ip.String()
				if ipStr == "" {
					continue
				}
				joined := net.JoinHostPort(ipStr, st.port)
				if _, dup := seen[joined]; dup {
					continue
				}
				seen[joined] = struct{}{}
				addrs = append(addrs, joined)
			}
			if len(addrs) == 0 {
				st.cachedAddrs = nil
				st.addrIdx = 0
				elapsedMs := elapsedMilliseconds(resolveStart)
				lossPct, ready := st.win.record(false)
				c.timeBits.Store(math.Float64bits(elapsedMs))
				if ready {
					c.pingBits.Store(math.Float64bits(lossPct))
				}
				return true
			}

			st.cachedAddrs = addrs
			st.addrIdx = 0
			st.resolvedAt = time.Now()
			st.failStreak = 0
		}

		dialAddr = st.cachedAddrs[st.addrIdx]
	}

	dialStart := time.Now()
	dialCtx, dialCancel := context.WithTimeout(ctx, timeout)
	conn, err := dialFn(dialCtx, "tcp", dialAddr)
	elapsedMs := elapsedMilliseconds(dialStart)
	dialCancel()

	if conn != nil {
		_ = conn.Close()
	}
	if ctx.Err() != nil {
		return false
	}

	reachable := err == nil || errors.Is(err, syscall.ECONNREFUSED)
	if reachable {
		st.failStreak = 0
	} else {
		st.failStreak++
		if len(st.cachedAddrs) > 1 {
			st.addrIdx = (st.addrIdx + 1) % len(st.cachedAddrs)
		}
		if st.failStreak >= failThreshold {
			st.cachedAddrs = nil
			st.addrIdx = 0
		}
	}

	lossPct, ready := st.win.record(reachable)
	c.timeBits.Store(math.Float64bits(elapsedMs))
	if ready {
		c.pingBits.Store(math.Float64bits(lossPct))
	}
	return true
}

func elapsedMilliseconds(start time.Time) float64 {
	ms := time.Since(start).Milliseconds()
	if ms <= 0 {
		return 0
	}
	return float64(ms)
}
