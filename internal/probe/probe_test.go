package probe

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"stat_client_go/internal/config"
)

// ============================================================================
// 1. OnlineState Tests
// ============================================================================

func TestOnlineStateOverrideModes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		mode  uint8
		want4 bool
		want6 bool
	}{
		{1, true, false},
		{2, false, true},
		{3, true, true},
	}

	for _, tc := range cases {
		var dialCalls atomic.Int32
		st := NewOnlineState(&config.Config{
			Online:   tc.mode,
			IPv4Addr: "ipv4.google.com:80",
			IPv6Addr: "ipv6.google.com:80",
		})
		st.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("must not dial in override mode")
		}

		// Immediate Status() before ProbeInitial
		o4, o6 := st.Status()
		if o4 != tc.want4 || o6 != tc.want6 {
			t.Fatalf("mode %d pre-probe Status() = (%v,%v), want (%v,%v)", tc.mode, o4, o6, tc.want4, tc.want6)
		}

		st.ProbeInitial(context.Background())
		o4, o6 = st.Status()
		if o4 != tc.want4 || o6 != tc.want6 {
			t.Fatalf("mode %d post-probe Status() = (%v,%v), want (%v,%v)", tc.mode, o4, o6, tc.want4, tc.want6)
		}
		if dialCalls.Load() != 0 {
			t.Fatalf("mode %d performed %d dials, want 0", tc.mode, dialCalls.Load())
		}
	}
}

func TestOnlineStateAutoProbeConcurrencyAndSemantics(t *testing.T) {
	t.Parallel()

	// Verify concurrent execution of tcp4 and tcp6 (wait for both to enter dialFn simultaneously).
	bothEntered := make(chan struct{})
	var entered atomic.Int32
	var gotNetworks sync.Map

	st := NewOnlineState(&config.Config{
		Online:   0,
		IPv4Addr: "example.com:80",
		IPv6Addr: "example.com:80",
	})
	st.timeout = 2 * time.Second
	st.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		gotNetworks.Store(network, addr)
		if entered.Add(1) == 2 {
			close(bothEntered)
		}
		select {
		case <-bothEntered:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if network == "tcp4" {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		// ECONNREFUSED MUST NOT mark online in OnlineState (unlike PingManager!).
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
	}

	st.ProbeInitial(context.Background())

	if _, ok := gotNetworks.Load("tcp4"); !ok {
		t.Fatal("expected tcp4 dial")
	}
	if _, ok := gotNetworks.Load("tcp6"); !ok {
		t.Fatal("expected tcp6 dial")
	}
	o4, o6 := st.Status()
	if !o4 || o6 {
		t.Fatalf("Status() = (%v,%v), want (true,false) (ECONNREFUSED must NOT mark online)", o4, o6)
	}

	// Failed re-probe must NOT clear existing true state.
	st.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("network down")
	}
	st.ProbeInitial(context.Background())
	if o4, o6 := st.Status(); !o4 || o6 {
		t.Fatalf("failed re-probe cleared online4: (%v,%v)", o4, o6)
	}

	// Nil config, nil receiver, empty addrs, pre-canceled ctx safety.
	var nilState *OnlineState
	nilState.ProbeInitial(context.Background())
	nilState.MarkConnectedIP(net.ParseIP("127.0.0.1"))
	if a, b := nilState.Status(); a || b {
		t.Fatalf("nil receiver Status() = (%v,%v)", a, b)
	}

	stNilCfg := NewOnlineState(nil)
	stNilCfg.ProbeInitial(context.Background())
	if a, b := stNilCfg.Status(); a || b {
		t.Fatalf("nil cfg Status() = (%v,%v)", a, b)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	var canceledCalls atomic.Int32
	stCanceled := NewOnlineState(&config.Config{IPv4Addr: "127.0.0.1:80"})
	stCanceled.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		canceledCalls.Add(1)
		return nil, ctx.Err()
	}
	stCanceled.ProbeInitial(canceledCtx)
	if canceledCalls.Load() != 0 {
		t.Fatalf("pre-canceled ctx dialed %d times, want 0", canceledCalls.Load())
	}
}

func TestOnlineStateLoopbackRealSocket(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Closed loopback port for negative test.
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen closed: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	stOpen := NewOnlineState(&config.Config{Online: 0, IPv4Addr: ln.Addr().String()})
	stOpen.ProbeInitial(context.Background())
	if o4, o6 := stOpen.Status(); !o4 || o6 {
		t.Fatalf("real open loopback Status() = (%v,%v), want (true,false)", o4, o6)
	}

	stClosed := NewOnlineState(&config.Config{Online: 0, IPv4Addr: closedAddr})
	stClosed.ProbeInitial(context.Background())
	if o4, o6 := stClosed.Status(); o4 || o6 {
		t.Fatalf("real closed loopback Status() = (%v,%v), want (false,false)", o4, o6)
	}
}

func TestOnlineStateMarkConnectedIPAndRace(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		ip    net.IP
		want4 bool
		want6 bool
	}{
		{"nil", nil, false, false},
		{"empty", net.IP{}, false, false},
		{"malformed_len_3", net.IP{1, 2, 3}, false, false},
		{"malformed_len_20", make(net.IP, 20), false, false},
		{"4byte_ipv4", net.IP{127, 0, 0, 1}, true, false},
		{"16byte_net_IPv4", net.IPv4(192, 0, 2, 1), true, false},
		{"ipv4_mapped_ipv6", net.ParseIP("::ffff:192.0.2.1"), true, false},
		{"pure_ipv6_loopback", net.ParseIP("::1"), false, true},
		{"pure_ipv6_global", net.ParseIP("2001:db8::1"), false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := NewOnlineState(&config.Config{})
			st.MarkConnectedIP(tc.ip)
			o4, o6 := st.Status()
			if o4 != tc.want4 || o6 != tc.want6 {
				t.Fatalf("MarkConnectedIP(%v) => (%v,%v), want (%v,%v)", tc.ip, o4, o6, tc.want4, tc.want6)
			}
		})
	}

	// Additive OR + concurrent race check.
	st := NewOnlineState(&config.Config{IPv4Addr: "127.0.0.1:1", IPv6Addr: "[::1]:1"})
	st.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("unreachable")
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		st.ProbeInitial(context.Background())
	}()
	go func() {
		defer wg.Done()
		st.MarkConnectedIP(net.ParseIP("198.51.100.1"))
		st.MarkConnectedIP(net.ParseIP("2001:db8::9"))
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = st.Status()
		}
	}()
	wg.Wait()

	if o4, o6 := st.Status(); !o4 || !o6 {
		t.Fatalf("additive OR lost state: (%v,%v), want (true,true)", o4, o6)
	}
}

// ============================================================================
// 2. pingWindow Sliding Window Math Tests
// ============================================================================

func TestPingWindowExactMath(t *testing.T) {
	t.Parallel()

	var w pingWindow
	// Samples 1..30: 100% lost, MUST stay warmup (ready=false, lossPct=0).
	for i := 1; i <= 30; i++ {
		pct, ready := w.record(false)
		if ready || pct != 0 {
			t.Fatalf("sample %d warmup violated: pct=%v ready=%v", i, pct, ready)
		}
	}

	// Sample 31: 30 lost, 1 reachable => (30 * 100) / 31 = 96 (integer truncation).
	pct, ready := w.record(true)
	if !ready || pct != 96 {
		t.Fatalf("sample 31: got (%v, %v), want (96, true)", pct, ready)
	}

	// Check specific truncation: 10 lost of 31 => 10*100/31 == 32 (NOT 32.25 or 33).
	var w2 pingWindow
	for i := 0; i < 10; i++ {
		w2.record(false)
	}
	for i := 0; i < 20; i++ {
		w2.record(true)
	}
	pct2, ready2 := w2.record(true)
	if !ready2 || pct2 != 32 {
		t.Fatalf("10/31 truncation: got (%v,%v), want (32,true)", pct2, ready2)
	}

	// Boundary 100 -> 101 -> 102:
	// Fill 101 lost samples: 101st sample must NOT evict 1st.
	var w3 pingWindow
	for i := 1; i <= 101; i++ {
		p, r := w3.record(false)
		if i == 101 && (!r || p != 100 || w3.count != 101 || w3.lost != 101) {
			t.Fatalf("sample 101 state: pct=%v ready=%v count=%d lost=%d", p, r, w3.count, w3.lost)
		}
	}

	// Next 101 reachable samples evict all 101 lost samples one-by-one.
	for i := 1; i <= 101; i++ {
		p, r := w3.record(true)
		wantLost := 101 - i
		wantPct := float64((wantLost * 100) / 101)
		if !r || p != wantPct || w3.count != 101 || w3.lost != wantLost {
			t.Fatalf("evict step %d: pct=%v want=%v count=%d lost=%d", i, p, wantPct, w3.count, w3.lost)
		}
	}
}

// ============================================================================
// 3. PingManager End-to-End, Lazy DNS & Resilience Tests
// ============================================================================

func TestPingManagerDisabledAndCarrierMapping(t *testing.T) {
	t.Parallel()

	// Disabled manager spawns 0 goroutines and returns all zeros.
	mDis := NewPingManager("127.0.0.1:80", "127.0.0.1:80", "127.0.0.1:80", true)
	var called atomic.Int32
	mDis.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		called.Add(1)
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	mDis.Start(ctx)
	cancel()
	mDis.wait()
	if called.Load() != 0 {
		t.Fatalf("disabled manager dialed %d times", called.Load())
	}
	p1, p2, p3, t1, t2, t3 := mDis.Snapshot()
	if p1 != 0 || p2 != 0 || p3 != 0 || t1 != 0 || t2 != 0 || t3 != 0 {
		t.Fatalf("disabled Snapshot non-zero: %v %v %v %v %v %v", p1, p2, p3, t1, t2, t3)
	}

	// Carrier slot mapping: CU=10010 (0% loss via OK), CT=189 (0% loss via ECONNREFUSED), CM=10086 (100% loss via timeout).
	m := NewPingManager("192.0.2.1:80", "192.0.2.2:80", "192.0.2.3:80", false)
	m.interval = 2 * time.Millisecond
	m.timeout = 200 * time.Millisecond
	var cuCnt, ctCnt, cmCnt atomic.Int32
	m.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch addr {
		case "192.0.2.1:80":
			cuCnt.Add(1)
			time.Sleep(1 * time.Millisecond)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		case "192.0.2.2:80":
			ctCnt.Add(1)
			time.Sleep(1 * time.Millisecond)
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		case "192.0.2.3:80":
			cmCnt.Add(1)
			time.Sleep(1 * time.Millisecond)
			return nil, context.DeadlineExceeded
		default:
			return nil, errors.New("unexpected addr: " + addr)
		}
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	// Idempotent double Start
	m.Start(ctx2)
	m.Start(ctx2)

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cuCnt.Load() >= 35 && ctCnt.Load() >= 35 && cmCnt.Load() >= 35 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	pCU, pCT, pCM, tCU, tCT, tCM := m.Snapshot()
	cancel2()
	m.wait()

	if pCU != 0 || pCT != 0 || pCM != 100 {
		t.Fatalf("carrier loss mismatch: CU=%v CT=%v CM=%v (counts=%d,%d,%d)", pCU, pCT, pCM, cuCnt.Load(), ctCnt.Load(), cmCnt.Load())
	}
	if tCU < 0 || tCT < 0 || tCM < 0 {
		t.Fatalf("negative RTT: %v %v %v", tCU, tCT, tCM)
	}
}

func TestPingManagerBootWithoutDNSAndFailRefresh(t *testing.T) {
	t.Parallel()

	// Boot-without-DNS: resolveFn fails first 5 attempts, then returns an IP that fails 5 dials,
	// triggering DNS refresh to a working IP!
	var resolveCalls atomic.Int32
	var dialToGood atomic.Int32

	m := NewPingManager("cu.example.invalid:80", "", "", false)
	m.interval = 2 * time.Millisecond
	m.timeout = 200 * time.Millisecond
	m.dnsFailThreshold = 5
	m.resolveFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		n := resolveCalls.Add(1)
		if n <= 5 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		if n == 6 {
			// Return dead IP first -> after 5 dial failures, manager must re-resolve!
			return []net.IPAddr{{IP: net.ParseIP("198.51.100.10")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("198.51.100.20")}}, nil
	}
	m.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "198.51.100.20:80" {
			dialToGood.Add(1)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		return nil, syscall.ENETUNREACH
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.Start(ctx)

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if dialToGood.Load() >= 25 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	p10010, _, _, _, _, _ := m.Snapshot()
	cancel()
	m.wait()

	if resolveCalls.Load() < 7 {
		t.Fatalf("expected >=7 resolve calls (5 boot failures + dead IP + refresh), got %d", resolveCalls.Load())
	}
	if dialToGood.Load() < 25 {
		t.Fatalf("did not recover onto refreshed IP, dialToGood=%d", dialToGood.Load())
	}
	// Total samples >= 35 with 10 lost (5 DNS + 5 dead IP) => partial loss strictly between 0 and 100.
	if p10010 == 0 || p10010 >= 100 {
		t.Fatalf("expected partial loss after outage+recovery, got %v", p10010)
	}
}

func TestPingManagerRealLoopbackECONNREFUSEDAndMalformedTargets(t *testing.T) {
	t.Parallel()

	// Closed loopback port produces real kernel syscall.ECONNREFUSED -> reachable (0% loss).
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	// Mix real closed loopback port + malformed targets ("no-port", "[::1") -> zero panics!
	m := NewPingManager(closedAddr, "no-port", "[::1", false)
	m.interval = 2 * time.Millisecond
	m.timeout = 500 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	m.Start(ctx)

	// Wait until malformed carriers pass the 30-sample warmup and report 100% loss.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_, pCT, pCM, _, _, _ := m.Snapshot()
		if pCT == 100 && pCM == 100 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	pCU, pCT, pCM, _, _, _ := m.Snapshot()
	cancel()
	m.wait()

	if pCU != 0 {
		t.Fatalf("real loopback ECONNREFUSED loss = %v, want 0", pCU)
	}
	if pCT != 100 || pCM != 100 {
		t.Fatalf("malformed targets expected 100%% loss after warmup, got CT=%v CM=%v", pCT, pCM)
	}
}

func TestOnlineStateMarkConnectedIPPreservesOverrides(t *testing.T) {
	t.Parallel()

	// -o 1 (force IPv4 only): MarkConnectedIP with IPv6 must NOT flip online6 to true.
	o1 := NewOnlineState(&config.Config{Online: 1})
	o1.MarkConnectedIP(net.ParseIP("::1"))
	o1.MarkConnectedIP(net.ParseIP("2001:db8::1"))
	if v4, v6 := o1.Status(); !v4 || v6 {
		t.Fatalf("-o 1 after IPv6 MarkConnectedIP = (%v, %v), want (true, false)", v4, v6)
	}

	// -o 2 (force IPv6 only): MarkConnectedIP with IPv4 / IPv4-mapped IPv6 must NOT flip online4 to true.
	o2 := NewOnlineState(&config.Config{Online: 2})
	o2.MarkConnectedIP(net.ParseIP("127.0.0.1"))
	o2.MarkConnectedIP(net.ParseIP("::ffff:127.0.0.1"))
	if v4, v6 := o2.Status(); v4 || !v6 {
		t.Fatalf("-o 2 after IPv4 MarkConnectedIP = (%v, %v), want (false, true)", v4, v6)
	}

	// -o 3 (force dual-stack): stays (true, true).
	o3 := NewOnlineState(&config.Config{Online: 3})
	o3.MarkConnectedIP(net.ParseIP("127.0.0.1"))
	if v4, v6 := o3.Status(); !v4 || !v6 {
		t.Fatalf("-o 3 after MarkConnectedIP = (%v, %v), want (true, true)", v4, v6)
	}

	// -o 0 (auto-detection): additive peer-IP fallback still rescues both families.
	o0 := NewOnlineState(&config.Config{Online: 0})
	o0.MarkConnectedIP(net.ParseIP("127.0.0.1"))
	if v4, v6 := o0.Status(); !v4 || v6 {
		t.Fatalf("-o 0 after IPv4 MarkConnectedIP = (%v, %v), want (true, false)", v4, v6)
	}
	o0.MarkConnectedIP(net.ParseIP("::1"))
	if v4, v6 := o0.Status(); !v4 || !v6 {
		t.Fatalf("-o 0 after IPv6 MarkConnectedIP = (%v, %v), want (true, true)", v4, v6)
	}
}

func TestPingWindowFullLossEvictionAndMultiIPFailover(t *testing.T) {
	t.Parallel()

	t.Run("pingWindow_full_101_loss_push_and_eviction", func(t *testing.T) {
		var w pingWindow
		var ref []bool
		// Push 101 reachable, then 40 lost (exercises pushing false onto full ring), then 110 reachable.
		seq := make([]bool, 0, 251)
		for i := 0; i < 101; i++ {
			seq = append(seq, true)
		}
		for i := 0; i < 40; i++ {
			seq = append(seq, false)
		}
		for i := 0; i < 110; i++ {
			seq = append(seq, true)
		}

		for step, ok := range seq {
			gotPct, gotReady := w.record(ok)
			if len(ref) == pingWindowSize {
				ref = ref[1:]
			}
			ref = append(ref, ok)
			wantLost := 0
			for _, v := range ref {
				if !v {
					wantLost++
				}
			}
			wantReady := len(ref) > pingWarmupSamples
			var wantPct float64
			if wantReady {
				wantPct = float64((wantLost * 100) / len(ref))
			}
			if gotReady != wantReady || gotPct != wantPct || w.lost != wantLost || w.count != len(ref) {
				t.Fatalf("step %d: got (pct=%v ready=%v lost=%d count=%d), want (%v %v %d %d)",
					step, gotPct, gotReady, w.lost, w.count, wantPct, wantReady, wantLost, len(ref))
			}
		}
	})

	t.Run("multi_ip_dns_round_robin_and_empty_dup_filtering", func(t *testing.T) {
		m := NewPingManager("multi.example.invalid:80", "", "", false)
		m.timeout = 200 * time.Millisecond
		m.dnsTTL = time.Hour
		m.dnsFailThreshold = 5

		m.resolveFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{}, // empty IP filtered out
				{IP: net.ParseIP("198.51.100.1")},
				{IP: net.ParseIP("198.51.100.1")}, // duplicate filtered out
				{IP: net.ParseIP("198.51.100.2")},
			}, nil
		}

		var dialed []string
		m.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if addr == "198.51.100.1:80" {
				return nil, context.DeadlineExceeded
			}
			return nil, syscall.ECONNREFUSED // reachable on failover IP
		}

		st := carrierLoopState{host: "multi.example.invalid", port: "80"}
		// Probe 1 hits .1 (fails, increments failStreak, rotates addrIdx -> 1)
		if !m.probeOnce(context.Background(), &m.cu, &st) {
			t.Fatal("probe 1 returned false")
		}
		if st.addrIdx != 1 || st.failStreak != 1 {
			t.Fatalf("after probe 1: addrIdx=%d failStreak=%d, want (1, 1)", st.addrIdx, st.failStreak)
		}
		// Probe 2 hits .2 (succeeds, resets failStreak to 0)
		if !m.probeOnce(context.Background(), &m.cu, &st) {
			t.Fatal("probe 2 returned false")
		}
		if st.failStreak != 0 {
			t.Fatalf("after failover probe 2: failStreak=%d, want 0", st.failStreak)
		}
		if len(dialed) != 2 || dialed[0] != "198.51.100.1:80" || dialed[1] != "198.51.100.2:80" {
			t.Fatalf("dialed sequence = %v, want [198.51.100.1:80 198.51.100.2:80]", dialed)
		}
	})

	t.Run("dns_empty_filtered_addrs_mid_dns_cancel_and_post_warmup_failure", func(t *testing.T) {
		// 1. All-empty IPAddr slice after filtering -> counts loss without dialing.
		m := NewPingManager("empty.example.invalid:80", "", "", false)
		m.timeout = 100 * time.Millisecond
		m.resolveFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return []net.IPAddr{{}}, nil
		}
		st := carrierLoopState{host: "empty.example.invalid", port: "80"}
		// Pre-fill 30 reachable samples so the 31st triggers ready=true on empty filtered addrs.
		for i := 0; i < 30; i++ {
			st.win.record(true)
		}
		if !m.probeOnce(context.Background(), &m.cu, &st) {
			t.Fatal("empty filtered addrs probeOnce returned false")
		}
		p1, _, _, _, _, _ := m.Snapshot()
		if p1 <= 0 {
			t.Fatalf("expected non-zero loss after 31st empty-addr DNS failure, got %v", p1)
		}

		// 2. DNS error after 30-sample warmup updates pingBits.
		mErr := NewPingManager("fail.example.invalid:80", "", "", false)
		mErr.timeout = 100 * time.Millisecond
		mErr.resolveFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return nil, errors.New("nxdomain")
		}
		stErr := carrierLoopState{host: "fail.example.invalid", port: "80"}
		for i := 0; i < 30; i++ {
			stErr.win.record(true)
		}
		if !mErr.probeOnce(context.Background(), &mErr.cu, &stErr) {
			t.Fatal("post-warmup DNS err probeOnce returned false")
		}
		p2, _, _, _, _, _ := mErr.Snapshot()
		if p2 <= 0 {
			t.Fatalf("expected non-zero loss after post-warmup DNS err, got %v", p2)
		}

		// 3. Context canceled during DNS resolution -> probeOnce returns false immediately.
		ctx, cancel := context.WithCancel(context.Background())
		mCancel := NewPingManager("cancel.example.invalid:80", "", "", false)
		mCancel.timeout = 200 * time.Millisecond
		mCancel.resolveFn = func(rctx context.Context, host string) ([]net.IPAddr, error) {
			cancel()
			return nil, rctx.Err()
		}
		stCancel := carrierLoopState{host: "cancel.example.invalid", port: "80"}
		if mCancel.probeOnce(ctx, &mCancel.cu, &stCancel) {
			t.Fatal("expected probeOnce to return false when ctx canceled mid-DNS")
		}
	})
}
