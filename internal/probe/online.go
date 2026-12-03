package probe

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stat_client_go/internal/config"
)

const defaultOnlineProbeTimeout = 1000 * time.Millisecond

// OnlineState tracks IPv4 and IPv6 connectivity via -o overrides, initial TCP
// probes, and additive connected server peer IP observations.
type OnlineState struct {
	mode     uint8
	ipv4Addr string
	ipv6Addr string

	online4 atomic.Bool
	online6 atomic.Bool

	// Unexported hooks for deterministic offline unit tests inside package probe.
	timeout time.Duration
	dialFn  func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewOnlineState initializes OnlineState from cfg without performing any network I/O.
// Override bits (-o 1|2|3) take effect immediately so Status() is accurate before ProbeInitial.
func NewOnlineState(cfg *config.Config) *OnlineState {
	o := &OnlineState{
		timeout: defaultOnlineProbeTimeout,
		dialFn:  (&net.Dialer{}).DialContext,
	}
	if cfg == nil {
		return o
	}

	o.mode = cfg.Online
	o.ipv4Addr = strings.TrimSpace(cfg.IPv4Addr)
	o.ipv6Addr = strings.TrimSpace(cfg.IPv6Addr)

	if (o.mode & 1) != 0 {
		o.online4.Store(true)
	}
	if (o.mode & 2) != 0 {
		o.online6.Store(true)
	}
	return o
}

// ProbeInitial performs initial IPv4 and IPv6 reachability checks when -o is 0.
// When -o specifies 1, 2, or 3, override flags are applied with zero network dials.
// Only a full TCP connect (err == nil) marks a family online; failures never clear
// a previously set true state.
func (o *OnlineState) ProbeInitial(ctx context.Context) {
	if o == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if (o.mode & 1) != 0 {
		o.online4.Store(true)
	}
	if (o.mode & 2) != 0 {
		o.online6.Store(true)
	}
	if (o.mode & 3) != 0 {
		return
	}
	if ctx.Err() != nil {
		return
	}

	var wg sync.WaitGroup
	if o.ipv4Addr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.probeOne(ctx, "tcp4", o.ipv4Addr, &o.online4)
		}()
	}
	if o.ipv6Addr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.probeOne(ctx, "tcp6", o.ipv6Addr, &o.online6)
		}()
	}
	wg.Wait()
}

func (o *OnlineState) probeOne(ctx context.Context, network, addr string, flag *atomic.Bool) {
	timeout := o.timeout
	if timeout <= 0 {
		timeout = defaultOnlineProbeTimeout
	}
	dialFn := o.dialFn
	if dialFn == nil {
		dialFn = (&net.Dialer{}).DialContext
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialFn(dialCtx, network, addr)
	if err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		flag.Store(true)
	}
}

// MarkConnectedIP performs an additive OR based on a connected server peer IP's family
// strictly in auto-detection mode (-o 0). Explicit -o 1/2/3 overrides are preserved.
// IPv4-mapped IPv6 addresses (e.g. ::ffff:192.0.2.1) are classified strictly as IPv4.
func (o *OnlineState) MarkConnectedIP(ip net.IP) {
	if o == nil || (o.mode&3) != 0 || len(ip) == 0 {
		return
	}
	if ip.To4() != nil {
		o.online4.Store(true)
		return
	}
	if ip.To16() != nil {
		o.online6.Store(true)
	}
}

// Status returns the current IPv4 and IPv6 online flags lock-free.
func (o *OnlineState) Status() (online4, online6 bool) {
	if o == nil {
		return false, false
	}
	return o.online4.Load(), o.online6.Load()
}
