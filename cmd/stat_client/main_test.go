package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"stat_client_go/internal/collector"
	"stat_client_go/internal/config"
	"stat_client_go/internal/edition"
	"stat_client_go/internal/probe"
	"stat_client_go/internal/proto"
	"stat_client_go/internal/transport"
)

func preserveRuntimeTuning(t *testing.T) {
	t.Helper()
	prevMem := debug.SetMemoryLimit(-1)
	prevGC := debug.SetGCPercent(100)
	debug.SetGCPercent(prevGC)
	t.Cleanup(func() {
		debug.SetMemoryLimit(prevMem)
		debug.SetGCPercent(prevGC)
	})
}

func emptyEnv(string) string { return "" }

// --- 1. CLI Modes: --help, --version, parse errors, --sys-info, --ip-info, runtime tuning ---

func TestCLIHelpVersionAndParseErrors(t *testing.T) {
	// -h and --help exit 0, print usage to stdout, leave stderr empty, and do NOT touch runtime tuning.
	for _, flag := range []string{"-h", "--help"} {
		var stdout, stderr bytes.Buffer
		tuningCalled := false
		deps := defaultRunDeps()
		deps.applyRuntimeTuning = func(int64) (int64, int) {
			tuningCalled = true
			return 0, 0
		}
		code := runWithDeps(context.Background(), []string{flag}, emptyEnv, &stdout, &stderr, deps)
		if code != 0 {
			t.Fatalf("%s: exit=%d, want 0", flag, code)
		}
		if stdout.Len() == 0 || !strings.Contains(stdout.String(), "--addr") {
			t.Fatalf("%s: unexpected stdout %q", flag, stdout.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("%s: expected empty stderr, got %q", flag, stderr.String())
		}
		if tuningCalled {
			t.Fatalf("%s: applyRuntimeTuning must not be called", flag)
		}
	}

	// -V and --version exit 0, print structured version + edition info, do NOT touch runtime tuning.
	origVer, origCommit, origBuilt := Version, Commit, BuildTime
	Version, Commit, BuildTime = "v1.2.3-test", "abc1234", "2026-12-02T22:00:00Z"
	t.Cleanup(func() {
		Version, Commit, BuildTime = origVer, origCommit, origBuilt
	})

	prof := edition.Current()
	for _, flag := range []string{"-V", "--version"} {
		var stdout, stderr bytes.Buffer
		tuningCalled := false
		deps := defaultRunDeps()
		deps.applyRuntimeTuning = func(int64) (int64, int) {
			tuningCalled = true
			return 0, 0
		}
		code := runWithDeps(context.Background(), []string{flag}, emptyEnv, &stdout, &stderr, deps)
		if code != 0 {
			t.Fatalf("%s: exit=%d, want 0", flag, code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("%s: expected empty stderr, got %q", flag, stderr.String())
		}
		if tuningCalled {
			t.Fatalf("%s: applyRuntimeTuning must not be called", flag)
		}
		out := stdout.String()
		for _, want := range []string{
			prof.Name,
			prof.DisplayName,
			"v1.2.3-test",
			"abc1234",
			"2026-12-02T22:00:00Z",
			runtime.Version(),
			runtime.GOOS + "/" + runtime.GOARCH,
			"default_gomemlimit:",
			"default_gogc:",
			fmt.Sprintf("fallback_ca:        %t", prof.EmbeddedFallbackCA),
			fmt.Sprintf("openwrt_dedup:      %t", prof.DeduplicateOpenWrtFS),
			fmt.Sprintf("persistent_sys_id:  %t", prof.PreferPersistentSysID),
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s stdout missing %q:\n%s", flag, want, out)
			}
		}
	}

	// Parse/validation errors exit 2 with message on stderr and empty stdout.
	badArgSets := [][]string{
		{"--unknown-flag"},
		{"--interval", "0"},
		{"--addr", "ftp://127.0.0.1:8080/report"},
		{"--online", "9"},
	}
	for _, args := range badArgSets {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), args, emptyEnv, &stdout, &stderr)
		if code != 2 {
			t.Errorf("args=%v: exit=%d, want 2", args, code)
		}
		if stdout.Len() != 0 {
			t.Errorf("args=%v: expected empty stdout, got %q", args, stdout.String())
		}
		if stderr.Len() == 0 {
			t.Errorf("args=%v: expected non-empty stderr", args)
		}
	}
}

func TestCLISysInfoAndRuntimeTuning(t *testing.T) {
	preserveRuntimeTuning(t)

	sysIDPath := filepath.Join(t.TempDir(), "sys_id")
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"--sys-info",
		"--sys-id-file", sysIDPath,
		"--mem-limit", "0",
	}, emptyEnv, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("--sys-info exit=%d, stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"Edition", "Sys ID", "Host Name", "OS Name", "OS Arch", "Kernel", "CPU"} {
		if !strings.Contains(out, want) {
			t.Errorf("--sys-info output missing %q:\n%s", want, out)
		}
	}
	savedID, err := os.ReadFile(sysIDPath)
	if err != nil || len(strings.TrimSpace(string(savedID))) != 32 {
		t.Fatalf("expected 32-char persisted sys_id in %s, got %q err=%v", sysIDPath, string(savedID), err)
	}

	// Verify --mem-limit forwarding to applyRuntimeTuning (16MiB, 0, unset=-1).
	for _, tc := range []struct {
		args []string
		want int64
	}{
		{[]string{"--sys-info", "--sys-id-file", sysIDPath, "--mem-limit", "16MiB"}, 16 << 20},
		{[]string{"--sys-info", "--sys-id-file", sysIDPath, "--mem-limit", "0"}, 0},
		{[]string{"--sys-info", "--sys-id-file", sysIDPath}, -1},
	} {
		var got int64 = -999
		deps := defaultRunDeps()
		deps.applyRuntimeTuning = func(v int64) (int64, int) {
			got = v
			return 0, 0
		}
		var outBuf, errBuf bytes.Buffer
		c := runWithDeps(context.Background(), tc.args, emptyEnv, &outBuf, &errBuf, deps)
		if c != 0 || got != tc.want {
			t.Errorf("args=%v: exit=%d gotMemLimit=%d, want %d", tc.args, c, got, tc.want)
		}
	}
}

func TestCLIIPInfoMode(t *testing.T) {
	preserveRuntimeTuning(t)

	// 1. Offline ip-api.com mock server (verifying --mtls --tls-dir /missing does NOT break GeoIP!).
	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"status":"success",
			"query":"203.0.113.42",
			"continent":"Asia",
			"country":"Japan",
			"regionName":"Tokyo",
			"city":"Shibuya",
			"isp":"TestISP",
			"org":"TestOrg",
			"as":"AS64512 TestNet",
			"asname":"TESTNET",
			"lat":35.6595,
			"lon":139.7004,
			"timezone":"Asia/Tokyo"
		}`)
	}))
	defer geoSrv.Close()

	deps := defaultRunDeps()
	deps.geoipEndpoint = geoSrv.URL
	var stdout, stderr bytes.Buffer
	code := runWithDeps(context.Background(), []string{
		"--ip-info",
		"--ip-source", "ip-api.com",
		"--mtls", "--tls-dir", "/nonexistent/mtls/dir",
		"--mem-limit", "0",
	}, emptyEnv, &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("--ip-info exit=%d stderr=%q", code, stderr.String())
	}
	var info proto.IpInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
		t.Fatalf("unmarshal --ip-info stdout: %v\n%s", err, stdout.String())
	}
	if info.Query != "203.0.113.42" || info.Country != "Japan" || info.ASName != "TESTNET" {
		t.Fatalf("unexpected IpInfo: %+v", info)
	}

	// 2. HTTPS GeoIP server with custom --ca-cert.
	pki := generateMainTestPKI(t)
	tlsGeoSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ip":"198.51.100.7","continent_code":"EU","country":"Germany","region":"Berlin","city":"Berlin","isp":"SBISP","organization":"SBOrg","asn":64513,"asn_organization":"SBASN","latitude":52.52,"longitude":13.405,"timezone":"Europe/Berlin"}`)
	}))
	tlsGeoSrv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLSCert}}
	tlsGeoSrv.StartTLS()
	defer tlsGeoSrv.Close()

	depsTLS := defaultRunDeps()
	depsTLS.geoipEndpoint = tlsGeoSrv.URL
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps(context.Background(), []string{
		"--ip-info",
		"--ip-source", "ip.sb",
		"--ca-cert", pki.caPath,
		"--mem-limit", "0",
	}, emptyEnv, &stdout, &stderr, depsTLS)
	if code != 0 {
		t.Fatalf("--ip-info HTTPS --ca-cert exit=%d stderr=%q", code, stderr.String())
	}
	var sbInfo proto.IpInfo
	if err := json.Unmarshal(stdout.Bytes(), &sbInfo); err != nil || sbInfo.Query != "198.51.100.7" {
		t.Fatalf("unexpected ip.sb IpInfo: %+v err=%v", sbInfo, err)
	}

	// 2b. --ip-info honors explicit --proxy (even for 127.0.0.1 target).
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		outReq := r.Clone(r.Context())
		outReq.RequestURI = ""
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer proxySrv.Close()

	stdout.Reset()
	stderr.Reset()
	code = runWithDeps(context.Background(), []string{
		"--ip-info",
		"--ip-source", "ip-api.com",
		"--proxy", proxySrv.URL,
		"--mem-limit", "0",
	}, emptyEnv, &stdout, &stderr, deps)
	if code != 0 || proxyHits.Load() < 1 {
		t.Fatalf("--ip-info --proxy exit=%d proxyHits=%d stderr=%q", code, proxyHits.Load(), stderr.String())
	}

	// 3. Failure cases: HTTP 500, missing --ca-cert, invalid --proxy -> exit 1.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	depsFail := defaultRunDeps()
	depsFail.geoipEndpoint = failSrv.URL
	for _, tc := range []struct {
		name string
		args []string
		d    runDeps
	}{
		{"HTTP500", []string{"--ip-info", "--mem-limit", "0"}, depsFail},
		{"MissingCACert", []string{"--ip-info", "--ca-cert", "/nonexistent/ca.pem", "--mem-limit", "0"}, deps},
		{"BadProxy", []string{"--ip-info", "--proxy", "http://bad proxy", "--mem-limit", "0"}, deps},
	} {
		stdout.Reset()
		stderr.Reset()
		if c := runWithDeps(context.Background(), tc.args, emptyEnv, &stdout, &stderr, tc.d); c != 1 {
			t.Errorf("%s: exit=%d, want 1", tc.name, c)
		}
		if stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("%s: expected empty stdout & non-empty stderr, got stdout=%q stderr=%q", tc.name, stdout.String(), stderr.String())
		}
	}
}

// --- 2. Fail-Fast Daemon Startup Validation ---

func TestDaemonFailFastStartupErrors(t *testing.T) {
	preserveRuntimeTuning(t)

	sysIDPath := filepath.Join(t.TempDir(), "sys_id")
	cases := []struct {
		name string
		args []string
	}{
		{"MissingCACert", []string{"--ca-cert", "/nonexistent/ca.pem", "--sys-id-file", sysIDPath, "--mem-limit", "0"}},
		{"MissingMTLS", []string{"--mtls", "--tls-dir", "/nonexistent/tls", "--sys-id-file", sysIDPath, "--mem-limit", "0"}},
		{"BadProxy", []string{"--proxy", "http://bad proxy", "--sys-id-file", sysIDPath, "--mem-limit", "0"}},
	}
	for _, tc := range cases {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), tc.args, emptyEnv, &stdout, &stderr)
		if code != 1 {
			t.Errorf("%s: exit=%d, want 1 (stderr=%q)", tc.name, code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("%s: daemon must never write stdout, got %q", tc.name, stdout.String())
		}
		if stderr.Len() == 0 {
			t.Errorf("%s: expected error on stderr", tc.name)
		}
	}
}

// --- 3. Identity Resolution & Payload Invariants (Single vs Group Mode) ---

func TestIdentityResolutionAndPayloadInvariants(t *testing.T) {
	const fakeSysID = "0123456789abcdef0123456789abcdef"

	// Single mode (Orchestrator Decision #3): gid="", hostName=cfg.User, alias=cfg.Alias.
	cfgSingle, err := config.Parse([]string{"-u", "host1", "--alias", "custom-single"}, emptyEnv)
	if err != nil {
		t.Fatalf("Parse single: %v", err)
	}
	gid, name, alias := resolveHostIdentity(cfgSingle, fakeSysID)
	if gid != "" || name != "host1" || alias != "custom-single" {
		t.Fatalf("single mode got (%q, %q, %q)", gid, name, alias)
	}

	// Single mode defaults.
	cfgSingleDef, _ := config.Parse([]string{"-u", "h1"}, emptyEnv)
	gid, name, alias = resolveHostIdentity(cfgSingleDef, fakeSysID)
	if gid != "" || name != "h1" || alias != config.DefaultAlias {
		t.Fatalf("single default got (%q, %q, %q)", gid, name, alias)
	}

	// Group mode default user/alias -> trimmed gid, name=sysID, alias=sysID.
	cfgGrpDef, _ := config.Parse([]string{"-g", " g1 ", "-p", "gp1"}, emptyEnv)
	gid, name, alias = resolveHostIdentity(cfgGrpDef, fakeSysID)
	if gid != "g1" || name != fakeSysID || alias != fakeSysID {
		t.Fatalf("group default got (%q, %q, %q)", gid, name, alias)
	}

	// Group mode custom user & alias.
	cfgGrpCust, _ := config.Parse([]string{"-g", "g1", "-u", "router1", "--alias", "HomeMT7620", "--disable-notify"}, emptyEnv)
	gid, name, alias = resolveHostIdentity(cfgGrpCust, fakeSysID)
	if gid != "g1" || name != "router1" || alias != "HomeMT7620" {
		t.Fatalf("group custom got (%q, %q, %q)", gid, name, alias)
	}

	// Verify buildStatRequest produces fresh *proto.SysInfo copies every call and respects --disable-extra.
	col := collector.New(collector.Options{
		SysIDFile: filepath.Join(t.TempDir(), "sys_id"),
		Version:   "v1.0.0",
	})
	baseSys, _ := col.CollectSysInfo()
	baseSys.Name = name
	baseSys.Version = "v1.0.0"

	online := probe.NewOnlineState(cfgGrpCust)
	pingMgr := probe.NewPingManager("", "", "", true)

	r1 := buildStatRequest(cfgGrpCust, gid, name, alias, "v1.0.0", baseSys, col, online, pingMgr, nil, time.Unix(1700000000, 0))
	r2 := buildStatRequest(cfgGrpCust, gid, name, alias, "v1.0.0", baseSys, col, online, pingMgr, nil, time.Unix(1700000001, 0))
	if r1.Frame != "data" || r1.Notify != false || r1.SI != false || r1.Disks == nil {
		t.Fatalf("unexpected StatRequest invariants: %+v", r1)
	}
	if r1.SysInfo == nil || r2.SysInfo == nil || r1.SysInfo == r2.SysInfo || r1.SysInfo == baseSys {
		t.Fatal("expected distinct fresh *proto.SysInfo copy on every report")
	}
	if r1.SysInfo.Name != "router1" {
		t.Fatalf("SysInfo.Name=%q, want router1", r1.SysInfo.Name)
	}

	// --disable-extra keeps Name=sysID in group mode while setting SysInfo=nil and IpInfo=nil.
	cfgNoExtra, _ := config.Parse([]string{"-g", "g1", "--disable-extra"}, emptyEnv)
	g3, n3, a3 := resolveHostIdentity(cfgNoExtra, fakeSysID)
	r3 := buildStatRequest(cfgNoExtra, g3, n3, a3, "v1.0.0", baseSys, col, online, pingMgr, nil, time.Unix(1700000002, 0))
	if r3.Name != fakeSysID || r3.SysInfo != nil || r3.IpInfo != nil {
		t.Fatalf("disable-extra mismatch: name=%q sys=%v ip=%v", r3.Name, r3.SysInfo, r3.IpInfo)
	}
}

// --- 4. Daemon Resilience, Backoff Cap, Offline->Online Immediate Refresh & Graceful Shutdown ---

func TestNextBackoffSequence(t *testing.T) {
	want := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	var cur time.Duration
	for i, w := range want {
		cur = nextBackoff(cur, 1*time.Second, 30*time.Second)
		if cur != w {
			t.Fatalf("step %d: got %v, want %v", i, cur, w)
		}
	}
	// Overflow safety check.
	if got := nextBackoff(time.Duration(math.MaxInt64), 1*time.Second, 30*time.Second); got != 30*time.Second {
		t.Fatalf("overflow backoff=%v, want 30s", got)
	}
}

type scriptReporter struct {
	mu      sync.Mutex
	calls   int
	reqs    []proto.StatRequest
	peerIP  net.IP
	closed  atomic.Int32
	handler func(ctx context.Context, call int, req *proto.StatRequest) error
}

func (r *scriptReporter) Report(ctx context.Context, req *proto.StatRequest) error {
	r.mu.Lock()
	r.calls++
	call := r.calls
	if req != nil {
		cp := *req
		r.reqs = append(r.reqs, cp)
	}
	h := r.handler
	r.mu.Unlock()
	if h != nil {
		return h(ctx, call, req)
	}
	return nil
}

func (r *scriptReporter) LastPeerIP() net.IP {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peerIP == nil {
		return nil
	}
	return append(net.IP(nil), r.peerIP...)
}

func (r *scriptReporter) Close() error {
	r.closed.Add(1)
	return nil
}

func TestDaemonResilienceRecoveryAndGracefulShutdown(t *testing.T) {
	preserveRuntimeTuning(t)

	// Local GeoIP endpoint so daemon populates IpInfo too.
	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"success","query":"203.0.113.99","country":"CN","city":"Shenzhen","as":"AS4134","asname":"CHINANET","lat":22.5,"lon":114.0,"timezone":"Asia/Shanghai"}`)
	}))
	defer geoSrv.Close()

	// Fail first 6 attempts with diverse boot/transient errors, then succeed on call #7 (sets peer IP)
	// which triggers immediate one-time offline->online refresh on call #8 with online4==true!
	errs := []error{
		errors.New("lookup stat.example.com: no such host"),
		errors.New("dial tcp 127.0.0.1:8080: connect: connection refused"),
		&transport.HTTPStatusError{StatusCode: 401, Status: "401 Unauthorized"},
		&transport.HTTPStatusError{StatusCode: 500, Status: "500 Internal Server Error"},
		&transport.GRPCStatusError{Code: 16, Message: "unauthenticated"},
		context.DeadlineExceeded,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mock *scriptReporter
	mock = &scriptReporter{
		handler: func(rctx context.Context, call int, req *proto.StatRequest) error {
			if call <= len(errs) {
				return errs[call-1]
			}
			mock.mu.Lock()
			mock.peerIP = net.ParseIP("127.0.0.1")
			mock.mu.Unlock()
			if call >= len(errs)+2 {
				cancel()
			}
			return nil
		},
	}

	deps := defaultRunDeps()
	deps.newReporter = func(cfg *config.Config, version string) (transport.Reporter, error) {
		return mock, nil
	}
	deps.geoipEndpoint = geoSrv.URL
	deps.onlineProbeTimeout = 100 * time.Millisecond
	deps.backoffInitial = 5 * time.Millisecond
	deps.backoffMax = 20 * time.Millisecond
	deps.intervalOverride = 2 * time.Second // large interval proves immediate refresh fired without waiting 2s!

	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := runWithDeps(ctx, []string{
		"-u", "h1", "-p", "p1",
		"-o", "0",
		"--ipv4-addr", "127.0.0.1:1",
		"--ipv6-addr", "[::1]:1",
		"--disable-ping",
		"--sys-id-file", filepath.Join(t.TempDir(), "sys_id"),
		"--mem-limit", "0",
	}, emptyEnv, &stdout, &stderr, deps)

	if code != 0 {
		t.Fatalf("daemon exit=%d, want 0 (stderr=%q)", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("daemon wrote unexpected stdout: %q", stdout.String())
	}
	if mock.closed.Load() != 1 {
		t.Fatalf("reporter.Close() called %d times, want 1", mock.closed.Load())
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("expected immediate offline->online refresh before 2s interval, took %v", elapsed)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.reqs) < len(errs)+2 {
		t.Fatalf("expected at least %d report calls, got %d", len(errs)+2, len(mock.reqs))
	}
	firstSuccess := mock.reqs[len(errs)]
	immediateRefresh := mock.reqs[len(errs)+1]
	if firstSuccess.Online4 {
		t.Errorf("expected firstSuccess.Online4 == false (failed initial probe), got true")
	}
	if !immediateRefresh.Online4 {
		t.Errorf("expected immediateRefresh.Online4 == true after MarkConnectedIP(127.0.0.1), got false")
	}

	// Test graceful cancellation during in-flight Report and during interval sleep (<200ms).
	t.Run("CancelInFlightAndSleep", func(t *testing.T) {
		inFlightStarted := make(chan struct{})
		ctxInFlight, cancelInFlight := context.WithCancel(context.Background())
		inFlightRep := &scriptReporter{
			handler: func(rctx context.Context, call int, req *proto.StatRequest) error {
				select {
				case <-inFlightStarted:
				default:
					close(inFlightStarted)
				}
				<-rctx.Done()
				return rctx.Err()
			},
		}
		d2 := defaultRunDeps()
		d2.newReporter = func(*config.Config, string) (transport.Reporter, error) { return inFlightRep, nil }
		d2.reportTimeout = 5 * time.Second

		doneCh := make(chan int, 1)
		go func() {
			doneCh <- runWithDeps(ctxInFlight, []string{
				"-o", "1", "--disable-ping", "--disable-extra",
				"--sys-id-file", filepath.Join(t.TempDir(), "sys_id"),
				"--mem-limit", "0",
			}, emptyEnv, nil, nil, d2)
		}()

		<-inFlightStarted
		t0 := time.Now()
		cancelInFlight()
		select {
		case c := <-doneCh:
			if c != 0 {
				t.Fatalf("cancel in-flight exit=%d, want 0", c)
			}
			if time.Since(t0) > 500*time.Millisecond {
				t.Fatalf("cancel in-flight took too long: %v", time.Since(t0))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for in-flight cancel")
		}
		if inFlightRep.closed.Load() != 1 {
			t.Fatalf("in-flight Close()=%d, want 1", inFlightRep.closed.Load())
		}
	})

	// Cancel during backoff sleep and during interval sleep -> immediate clean exit 0.
	t.Run("CancelDuringBackoffAndIntervalSleep", func(t *testing.T) {
		// Backoff sleep cancel.
		failedOnce := make(chan struct{})
		ctxBackoff, cancelBackoff := context.WithCancel(context.Background())
		errRep := &scriptReporter{
			handler: func(rctx context.Context, call int, req *proto.StatRequest) error {
				if call == 1 {
					close(failedOnce)
				}
				return errors.New("simulated transient error")
			},
		}
		dBackoff := defaultRunDeps()
		dBackoff.newReporter = func(*config.Config, string) (transport.Reporter, error) { return errRep, nil }
		dBackoff.backoffInitial = 10 * time.Second
		dBackoff.backoffMax = 30 * time.Second
		doneB := make(chan int, 1)
		go func() {
			doneB <- runWithDeps(ctxBackoff, []string{
				"-o", "1", "--disable-ping", "--disable-extra",
				"--sys-id-file", filepath.Join(t.TempDir(), "sys_id_b"),
				"--mem-limit", "0",
			}, emptyEnv, nil, nil, dBackoff)
		}()
		<-failedOnce
		time.Sleep(15 * time.Millisecond)
		t0 := time.Now()
		cancelBackoff()
		if c := <-doneB; c != 0 || time.Since(t0) > 500*time.Millisecond {
			t.Fatalf("backoff cancel: exit=%d elapsed=%v", c, time.Since(t0))
		}
		if errRep.closed.Load() != 1 {
			t.Fatalf("backoff Close()=%d, want 1", errRep.closed.Load())
		}

		// Interval sleep cancel.
		succeededOnce := make(chan struct{})
		ctxInt, cancelInt := context.WithCancel(context.Background())
		okRep := &scriptReporter{
			handler: func(rctx context.Context, call int, req *proto.StatRequest) error {
				if call == 1 {
					close(succeededOnce)
				}
				return nil
			},
		}
		dInt := defaultRunDeps()
		dInt.newReporter = func(*config.Config, string) (transport.Reporter, error) { return okRep, nil }
		dInt.intervalOverride = 10 * time.Second
		doneI := make(chan int, 1)
		go func() {
			doneI <- runWithDeps(ctxInt, []string{
				"-o", "1", "--disable-ping", "--disable-extra",
				"--sys-id-file", filepath.Join(t.TempDir(), "sys_id_i"),
				"--mem-limit", "0",
			}, emptyEnv, nil, nil, dInt)
		}()
		<-succeededOnce
		time.Sleep(15 * time.Millisecond)
		t1 := time.Now()
		cancelInt()
		if c := <-doneI; c != 0 || time.Since(t1) > 500*time.Millisecond {
			t.Fatalf("interval cancel: exit=%d elapsed=%v", c, time.Since(t1))
		}
		if okRep.closed.Load() != 1 {
			t.Fatalf("interval Close()=%d, want 1", okRep.closed.Load())
		}

		// Cancel during initial ProbeInitial (already-canceled ctx returns 0 immediately before reporting).
		ctxPre, cancelPre := context.WithCancel(context.Background())
		cancelPre()
		preRep := &scriptReporter{}
		dPre := defaultRunDeps()
		dPre.newReporter = func(*config.Config, string) (transport.Reporter, error) { return preRep, nil }
		cPre := runWithDeps(ctxPre, []string{
			"-o", "0", "--ipv4-addr", "127.0.0.1:1", "--ipv6-addr", "[::1]:1",
			"--disable-ping", "--disable-extra",
			"--sys-id-file", filepath.Join(t.TempDir(), "sys_id_p"),
			"--mem-limit", "0",
		}, emptyEnv, nil, nil, dPre)
		if cPre != 0 || preRep.closed.Load() != 1 {
			t.Fatalf("pre-canceled ProbeInitial exit=%d closed=%d", cPre, preRep.closed.Load())
		}
	})
}

// --- 5. Live Real Upstream v1.8.1 stat_server End-to-End CLI Tests ---

const upstreamStatServerPath = "/home/antigravity/upstream_ref/bin/stat_server"

type mainTestPKI struct {
	dir           string
	caPath        string
	serverTLSCert tls.Certificate
}

func generateMainTestPKI(t *testing.T) *mainTestPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "main-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(caPath, caPEM, 0o600)

	makePair := func(serial int64, cn string, eku x509.ExtKeyUsage, certName, keyName string) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create %s cert: %v", cn, err)
		}
		cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		kDER, _ := x509.MarshalPKCS8PrivateKey(k)
		kPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kDER})
		_ = os.WriteFile(filepath.Join(dir, certName), cPEM, 0o600)
		_ = os.WriteFile(filepath.Join(dir, keyName), kPEM, 0o600)
		pair, err := tls.X509KeyPair(cPEM, kPEM)
		if err != nil {
			t.Fatalf("X509KeyPair %s: %v", cn, err)
		}
		return pair
	}

	srvPair := makePair(2, "main-srv", x509.ExtKeyUsageServerAuth, "server.pem", "server.key")
	_ = makePair(3, "main-cli", x509.ExtKeyUsageClientAuth, "client.pem", "client.key")

	return &mainTestPKI{
		dir:           dir,
		caPath:        caPath,
		serverTLSCert: srvPair,
	}
}

func reservePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reservePort: %v", err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

type liveServerHandle struct {
	httpAddr  string
	grpcAddr  string
	adminUser string
	adminPass string
	cmd       *exec.Cmd
}

func startStatServerOnPorts(t *testing.T, httpPort, grpcPort, grpcTLS int, tlsDir string) *liveServerHandle {
	t.Helper()
	if _, err := os.Stat(upstreamStatServerPath); err != nil {
		t.Skipf("real upstream stat_server not found at %s", upstreamStatServerPath)
	}

	workDir := t.TempDir()
	httpAddr := fmt.Sprintf("127.0.0.1:%d", httpPort)
	grpcAddr := fmt.Sprintf("127.0.0.1:%d", grpcPort)
	if tlsDir == "" {
		tlsDir = workDir
	}

	const adminUser = "admin"
	const adminPass = "main-test-pass"
	cfg := fmt.Sprintf(`http_addr = %q
grpc_addr = %q
offline_threshold = 30
notify_interval = 30
group_gc = 30
grpc_tls = %d
tls_dir = %q
admin_user = %q
admin_pass = %q
jwt_secret = "m3-main-jwt-secret-0123456789abcdef"

hosts = [
  { name = "h1", password = "p1", alias = "node-h1", location = "CN", type = "kvm" },
  { name = "h2", password = "p2", alias = "node-h2", location = "US", type = "router" },
]

hosts_group = [
  { gid = "g1", password = "gp1", location = "JP", type = "openwrt" },
]
`, httpAddr, grpcAddr, grpcTLS, tlsDir, adminUser, adminPass)

	cfgPath := filepath.Join(workDir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}

	cmd := exec.Command(upstreamStatServerPath, "-c", cfgPath)
	// CRITICAL: isolated temp working directory so stat_server NEVER writes /home/antigravity/stats.json.
	cmd.Dir = workDir
	var logs bytes.Buffer
	logW := &syncWriter{w: &logs}
	cmd.Stdout = logW
	cmd.Stderr = logW
	if err := cmd.Start(); err != nil {
		t.Fatalf("start stat_server: %v", err)
	}

	h := &liveServerHandle{
		httpAddr:  httpAddr,
		grpcAddr:  grpcAddr,
		adminUser: adminUser,
		adminPass: adminPass,
		cmd:       cmd,
	}
	t.Cleanup(func() {
		if h.cmd != nil && h.cmd.Process != nil {
			_ = h.cmd.Process.Signal(syscall.SIGTERM)
			done := make(chan struct{})
			go func() {
				_ = h.cmd.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = h.cmd.Process.Kill()
				<-done
			}
			h.cmd = nil
		}
	})

	deadline := time.Now().Add(8 * time.Second)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	httpOK, grpcOK := false, false
	for time.Now().Before(deadline) {
		if !httpOK {
			resp, err := client.Get("http://" + httpAddr + "/json/stats.json")
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					httpOK = true
				}
			}
		}
		if !grpcOK {
			c, err := net.DialTimeout("tcp", grpcAddr, 300*time.Millisecond)
			if err == nil {
				_ = c.Close()
				grpcOK = true
			}
		}
		if httpOK && grpcOK {
			return h
		}
		time.Sleep(50 * time.Millisecond)
	}
	logW.mu.Lock()
	logOut := logs.String()
	logW.mu.Unlock()
	t.Fatalf("stat_server not ready (http=%v grpc=%v), logs:\n%s", httpOK, grpcOK, logOut)
	return nil
}

func (h *liveServerHandle) waitNode(t *testing.T, name string) (pubNode, admNode map[string]any) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(6 * time.Second)

	for time.Now().Before(deadline) {
		// Public /json/stats.json
		resp, err := client.Get("http://" + h.httpAddr + "/json/stats.json")
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		var pub struct {
			Servers []map[string]any `json:"servers"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&pub)
		_ = resp.Body.Close()

		var pMatch map[string]any
		for _, s := range pub.Servers {
			if s["name"] == name && s["online4"] == true {
				pMatch = s
				break
			}
		}
		if pMatch == nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}

		// JWT Authorize + /api/admin/stats.json
		authBody := fmt.Sprintf(`{"username":%q,"password":%q}`, h.adminUser, h.adminPass)
		authResp, err := client.Post("http://"+h.httpAddr+"/api/admin/authorize", "application/json", strings.NewReader(authBody))
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.NewDecoder(authResp.Body).Decode(&tok)
		_ = authResp.Body.Close()
		if tok.AccessToken == "" {
			time.Sleep(100 * time.Millisecond)
			continue
		}

		admReq, _ := http.NewRequest(http.MethodGet, "http://"+h.httpAddr+"/api/admin/stats.json", nil)
		admReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		admResp, err := client.Do(admReq)
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		var adm struct {
			Servers []map[string]any `json:"servers"`
		}
		_ = json.NewDecoder(admResp.Body).Decode(&adm)
		_ = admResp.Body.Close()

		for _, s := range adm.Servers {
			if s["name"] == name && s["online4"] == true {
				return pMatch, s
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for node %q in /json/stats.json and /api/admin/stats.json", name)
	return nil, nil
}

func TestLiveStatServerCLIEndToEnd(t *testing.T) {
	if _, err := os.Stat(upstreamStatServerPath); err != nil {
		t.Skipf("real upstream stat_server not found at %s", upstreamStatServerPath)
	}
	preserveRuntimeTuning(t)

	// 1. Live HTTP Protobuf, HTTP JSON, and gRPC h2c Group mode against real stat_server.
	t.Run("HTTP_Protobuf_JSON_And_GRPC_Group", func(t *testing.T) {
		srv := startStatServerOnPorts(t, reservePort(t), reservePort(t), 0, "")

		runOneClient := func(args []string, expectedNode string) (map[string]any, map[string]any) {
			ctx, cancel := context.WithCancel(context.Background())
			var stdout, stderr bytes.Buffer
			deps := defaultRunDeps()
			deps.onlineProbeTimeout = 150 * time.Millisecond
			deps.intervalOverride = 200 * time.Millisecond
			deps.backoffInitial = 50 * time.Millisecond

			done := make(chan int, 1)
			go func() {
				done <- runWithDeps(ctx, args, emptyEnv, &stdout, &stderr, deps)
			}()

			pub, adm := srv.waitNode(t, expectedNode)
			cancel()
			select {
			case code := <-done:
				if code != 0 {
					t.Fatalf("client %s exited %d, want 0 (stderr=%q)", expectedNode, code, stderr.String())
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("client %s did not exit cleanly after cancel", expectedNode)
			}
			if stdout.Len() != 0 {
				t.Fatalf("daemon wrote stdout: %q", stdout.String())
			}
			return pub, adm
		}

		// HTTP Protobuf (h1/p1).
		pub1, adm1 := runOneClient([]string{
			"-a", "http://" + srv.httpAddr + "/report",
			"-u", "h1", "-p", "p1",
			"-o", "1",
			"--disable-ping",
			"--sys-id-file", filepath.Join(t.TempDir(), "sys_id_1"),
			"--mem-limit", "0",
		}, "h1")
		if memTotal, _ := pub1["memory_total"].(float64); memTotal <= 0 {
			t.Errorf("h1 memory_total=%v, want > 0", pub1["memory_total"])
		}
		if tcpCount, _ := pub1["tcp_count"].(float64); tcpCount >= 1_000_000 {
			t.Errorf("h1 tcp_count underflowed: %v", tcpCount)
		}
		if procCount, _ := pub1["process_count"].(float64); procCount <= 0 {
			t.Errorf("h1 process_count=%v, want > 0", procCount)
		}
		if si, _ := pub1["si"].(bool); si {
			t.Errorf("h1 si=true, want false")
		}
		sys1, _ := adm1["sys_info"].(map[string]any)
		if sys1 == nil || sys1["os_name"] != "linux" || sys1["cpu_num"].(float64) <= 0 {
			t.Errorf("h1 admin sys_info invalid: %#v", adm1["sys_info"])
		}
		if _, hasVender := sys1["cpu_vender_id"]; !hasVender {
			t.Errorf("h1 admin sys_info missing cpu_vender_id: %#v", sys1)
		}

		// HTTP JSON (h2/p2).
		_, adm2 := runOneClient([]string{
			"-a", "http://" + srv.httpAddr + "/report",
			"-u", "h2", "-p", "p2",
			"--json",
			"-o", "1",
			"--disable-ping",
			"--sys-id-file", filepath.Join(t.TempDir(), "sys_id_2"),
			"--mem-limit", "0",
		}, "h2")
		if sys2, _ := adm2["sys_info"].(map[string]any); sys2 == nil || sys2["os_name"] != "linux" {
			t.Errorf("h2 JSON admin sys_info invalid: %#v", adm2["sys_info"])
		}

		// Group mode over grpc:// h2c with -o 0 and unreachable probe targets (verifying MarkConnectedIP fallback!).
		sysIDFile := filepath.Join(t.TempDir(), "sys_id_grp")
		preSysID := "a1b2c3d4e5f60718293a4b5c6d7e8f90"
		if err := os.WriteFile(sysIDFile, []byte(preSysID+"\n"), 0o600); err != nil {
			t.Fatalf("write preSysID: %v", err)
		}
		pubG, admG := runOneClient([]string{
			"-a", "grpc://" + srv.grpcAddr,
			"-g", "g1", "-p", "gp1",
			"--alias", "live-group-node",
			"-o", "0",
			"--ipv4-addr", "127.0.0.1:1",
			"--ipv6-addr", "[::1]:1",
			"--disable-ping",
			"--sys-id-file", sysIDFile,
			"--mem-limit", "0",
		}, preSysID)
		if pubG["gid"] != "g1" || pubG["alias"] != "live-group-node" || pubG["online4"] != true {
			t.Errorf("group h2c public node mismatch: %+v", pubG)
		}
		if sysG, _ := admG["sys_info"].(map[string]any); sysG == nil || sysG["name"] != preSysID {
			t.Errorf("group h2c admin sys_info mismatch: %#v", admG["sys_info"])
		}
	})

	// 2. Live gRPC mTLS (grpc_tls=2) + --disable-extra verification.
	t.Run("GRPC_MTLS_And_DisableExtra", func(t *testing.T) {
		pki := generateMainTestPKI(t)
		srv := startStatServerOnPorts(t, reservePort(t), reservePort(t), 2, pki.dir)

		ctx, cancel := context.WithCancel(context.Background())
		deps := defaultRunDeps()
		deps.intervalOverride = 200 * time.Millisecond
		done := make(chan int, 1)
		go func() {
			done <- runWithDeps(ctx, []string{
				"-a", "grpcs://" + srv.grpcAddr,
				"-u", "h1", "-p", "p1",
				"--mtls", "--tls-dir", pki.dir,
				"-o", "1",
				"--disable-ping",
				"--disable-extra",
				"--sys-id-file", filepath.Join(t.TempDir(), "sys_id_mtls"),
				"--mem-limit", "0",
			}, emptyEnv, nil, nil, deps)
		}()

		_, adm := srv.waitNode(t, "h1")
		cancel()
		if code := <-done; code != 0 {
			t.Fatalf("mTLS client exit=%d, want 0", code)
		}
		if adm["sys_info"] != nil {
			t.Fatalf("expected sys_info == nil with --disable-extra, got %#v", adm["sys_info"])
		}
	})

	// 3. Boot-before-WAN delayed server startup recovery.
	t.Run("BootBeforeWAN_DelayedServerStartup", func(t *testing.T) {
		httpPort := reservePort(t)
		grpcPort := reservePort(t)

		ctx, cancel := context.WithCancel(context.Background())
		var stderr bytes.Buffer
		deps := defaultRunDeps()
		deps.onlineProbeTimeout = 100 * time.Millisecond
		deps.backoffInitial = 50 * time.Millisecond
		deps.backoffMax = 200 * time.Millisecond
		deps.intervalOverride = 200 * time.Millisecond

		done := make(chan int, 1)
		go func() {
			done <- runWithDeps(ctx, []string{
				"-a", fmt.Sprintf("http://127.0.0.1:%d/report", httpPort),
				"-u", "h1", "-p", "p1",
				"-o", "0",
				"--ipv4-addr", "127.0.0.1:1",
				"--ipv6-addr", "[::1]:1",
				"--disable-ping",
				"--sys-id-file", filepath.Join(t.TempDir(), "sys_id_boot"),
				"--mem-limit", "0",
			}, emptyEnv, nil, &stderr, deps)
		}()

		// Wait long enough for multiple connection-refused retries before server comes online.
		time.Sleep(250 * time.Millisecond)

		srv := startStatServerOnPorts(t, httpPort, grpcPort, 0, "")
		pub, adm := srv.waitNode(t, "h1")
		cancel()
		if code := <-done; code != 0 {
			t.Fatalf("delayed-boot client exit=%d, want 0 (stderr=%q)", code, stderr.String())
		}
		if pub["online4"] != true || adm["sys_info"] == nil {
			t.Fatalf("delayed-boot recovery mismatch: pub=%v adm=%v", pub, adm)
		}
	})
}

// ============================================================================
// Tier-5 Adversarial Remediation & Coverage Hardening Tests (C2-02, C2-05, C2-08)
// ============================================================================

func TestDaemonMultiReportPreservesOnlineOverrideAndDebugLogging(t *testing.T) {
	preserveRuntimeTuning(t)

	var (
		mu      sync.Mutex
		reports []proto.StatRequest
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req proto.StatRequest
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, req)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	var stderr bytes.Buffer
	deps := defaultRunDeps()
	deps.intervalOverride = 25 * time.Millisecond
	deps.onlineProbeTimeout = 50 * time.Millisecond

	done := make(chan int, 1)
	go func() {
		done <- runWithDeps(ctx, []string{
			"-a", srv.URL + "/report",
			"-u", "h1", "-p", "p1",
			"--json",
			"-o", "2", // force IPv6-only on an IPv4 server
			"-d",
			"--disable-ping",
			"--disable-extra",
			"--sys-id-file", filepath.Join(t.TempDir(), "sys_id"),
			"--mem-limit", "0",
		}, emptyEnv, nil, &stderr, deps)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(reports)
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("daemon exit=%d, want 0 (stderr=%s)", code, stderr.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reports) < 3 {
		t.Fatalf("expected >=3 reports, got %d", len(reports))
	}
	for i, r := range reports {
		if r.Online4 || !r.Online6 {
			t.Errorf("report #%d violated -o 2 override: online4=%v online6=%v, want (false, true)", i+1, r.Online4, r.Online6)
		}
	}
	if !strings.Contains(stderr.String(), "[debug] report ok") {
		t.Errorf("expected -d debug report ok line in stderr, got %q", stderr.String())
	}
}

func TestRunIPInfoModeHonorsTimeoutAndMainCoverageHelpers(t *testing.T) {
	preserveRuntimeTuning(t)

	t.Run("runIPInfoMode_honors_custom_ipInfoTimeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(80 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ip":"203.0.113.77","country":"SG","city":"Singapore"}`))
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		deps := defaultRunDeps()
		deps.geoipEndpoint = srv.URL
		deps.ipInfoTimeout = 400 * time.Millisecond
		code := runWithDeps(context.Background(), []string{"--ip-info", "--ip-source", "ip.sb", "--mem-limit", "0"}, emptyEnv, &stdout, &stderr, deps)
		if code != 0 {
			t.Fatalf("--ip-info failed (code=%d): stderr=%s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "203.0.113.77") {
			t.Fatalf("unexpected --ip-info stdout: %s", stdout.String())
		}

		// Tight ipInfoTimeout should fail cleanly with exit 1.
		stdout.Reset()
		stderr.Reset()
		deps.ipInfoTimeout = 20 * time.Millisecond
		codeTimeout := runWithDeps(context.Background(), []string{"--ip-info", "--ip-source", "ip.sb", "--mem-limit", "0"}, emptyEnv, &stdout, &stderr, deps)
		if codeTimeout != 1 || !strings.Contains(stderr.String(), "fetch ip info") {
			t.Fatalf("expected timeout exit=1, got code=%d stderr=%q", codeTimeout, stderr.String())
		}
	})

	t.Run("buildCollectorOptions_WarnFn_and_formatDefaultMemLimit_and_fillDefaultDeps", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := &config.Config{User: "h1"}
		opts := buildCollectorOptions(cfg, edition.Current(), "1.8.2", &buf)
		opts.WarnFn("warn without newline %d", 1)
		opts.WarnFn("warn with newline %d\n", 2)
		if buf.String() != "warn without newline 1\nwarn with newline 2\n" {
			t.Fatalf("WarnFn output mismatch: %q", buf.String())
		}
		// Nil errOut must be a safe no-op.
		optsNil := buildCollectorOptions(cfg, edition.Current(), "1.8.2", nil)
		optsNil.WarnFn("ignored")

		// formatDefaultMemLimit all branches: default, MiB, KiB, B.
		for _, tc := range []struct {
			in   int64
			want string
		}{
			{0, "default"},
			{-1, "default"},
			{8 * 1024 * 1024, "8MiB"},
			{512 * 1024, "512KiB"},
			{1500, "1500B"},
		} {
			if got := formatDefaultMemLimit(tc.in); got != tc.want {
				t.Errorf("formatDefaultMemLimit(%d) = %q, want %q", tc.in, got, tc.want)
			}
		}

		// fillDefaultDeps zero-value filling.
		filled := fillDefaultDeps(runDeps{})
		if filled.newReporter == nil || filled.buildTLSConfig == nil || filled.buildHTTPClient == nil ||
			filled.applyRuntimeTuning == nil || filled.newCollector == nil || filled.now == nil ||
			filled.onlineProbeTimeout != defaultOnlineProbeTimeout || filled.ipInfoTimeout != defaultIPInfoTimeout {
			t.Fatalf("fillDefaultDeps did not populate all defaults: %+v", filled)
		}

		// runDaemonMode geoip init failure branches (TLS error & HTTP client error).
		var errBuf bytes.Buffer
		dTLSFail := defaultRunDeps()
		dTLSFail.newReporter = func(*config.Config, string) (transport.Reporter, error) { return &noopReporter{}, nil }
		dTLSFail.buildTLSConfig = func(string, bool, bool, string, string) (*tls.Config, error) { return nil, errors.New("bad geoip tls") }
		if code := runWithDeps(context.Background(), []string{"--mem-limit", "0"}, emptyEnv, nil, &errBuf, dTLSFail); code != 1 || !strings.Contains(errBuf.String(), "init geoip TLS") {
			t.Fatalf("geoip TLS error branch: code=%d stderr=%q", code, errBuf.String())
		}

		errBuf.Reset()
		dHTTPFail := defaultRunDeps()
		dHTTPFail.newReporter = func(*config.Config, string) (transport.Reporter, error) { return &noopReporter{}, nil }
		dHTTPFail.buildHTTPClient = func(string, string, *tls.Config, time.Duration) (*http.Client, error) {
			return nil, errors.New("bad geoip http")
		}
		if code := runWithDeps(context.Background(), []string{"--mem-limit", "0"}, emptyEnv, nil, &errBuf, dHTTPFail); code != 1 || !strings.Contains(errBuf.String(), "init geoip HTTP client") {
			t.Fatalf("geoip HTTP error branch: code=%d stderr=%q", code, errBuf.String())
		}
	})
}

type noopReporter struct{}

func (n *noopReporter) Report(context.Context, *proto.StatRequest) error { return nil }
func (n *noopReporter) LastPeerIP() net.IP                               { return nil }
func (n *noopReporter) Close() error                                     { return nil }
