package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"stat_client_go/internal/collector"
	"stat_client_go/internal/config"
	"stat_client_go/internal/edition"
	"stat_client_go/internal/geoip"
	"stat_client_go/internal/probe"
	"stat_client_go/internal/proto"
	"stat_client_go/internal/transport"
)

// Build metadata injected via -ldflags "-X main.Version=... -X main.Commit=... -X main.BuildTime=...".
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildTime = "unknown"
)

const (
	defaultOnlineProbeTimeout = 1200 * time.Millisecond
	defaultReportTimeout      = 5 * time.Second
	defaultIPInfoTimeout      = 10 * time.Second
	defaultBackoffInitial     = 1 * time.Second
	defaultBackoffMax         = 30 * time.Second
	errorLogThrottleInterval  = 30 * time.Second
)

type runDeps struct {
	newReporter        func(cfg *config.Config, version string) (transport.Reporter, error)
	buildTLSConfig     func(caCertPath string, insecure bool, mtls bool, tlsDir string, serverName string) (*tls.Config, error)
	buildHTTPClient    func(proxyURL, noProxy string, tlsCfg *tls.Config, timeout time.Duration) (*http.Client, error)
	applyRuntimeTuning func(memLimitOverrideBytes int64) (int64, int)
	newCollector       func(opts collector.Options) *collector.Collector
	geoipEndpoint      string
	onlineProbeTimeout time.Duration
	reportTimeout      time.Duration
	ipInfoTimeout      time.Duration
	backoffInitial     time.Duration
	backoffMax         time.Duration
	intervalOverride   time.Duration
	now                func() time.Time
}

func defaultRunDeps() runDeps {
	return runDeps{
		newReporter:        transport.NewReporter,
		buildTLSConfig:     transport.BuildTLSConfig,
		buildHTTPClient:    transport.BuildHTTPClient,
		applyRuntimeTuning: edition.ApplyRuntimeTuning,
		newCollector:       collector.New,
		onlineProbeTimeout: defaultOnlineProbeTimeout,
		reportTimeout:      defaultReportTimeout,
		ipInfoTimeout:      defaultIPInfoTimeout,
		backoffInitial:     defaultBackoffInitial,
		backoffMax:         defaultBackoffMax,
		now:                time.Now,
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (sw *syncWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.w.Write(p)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	return runWithDeps(ctx, args, getenv, stdout, stderr, defaultRunDeps())
}

func runWithDeps(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, deps runDeps) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	errOut := &syncWriter{w: stderr}
	deps = fillDefaultDeps(deps)

	cfg, err := config.Parse(args, getenv)
	if err != nil {
		if errors.Is(err, config.ErrHelp) {
			_, _ = io.WriteString(stdout, config.Usage())
			return 0
		}
		fmt.Fprintf(errOut, "stat_client: %v\n", err)
		return 2
	}

	profile := edition.Current()
	ver := effectiveString(Version, "dev")

	// Handle --version before runtime GC/memory tuning so one-shot metadata queries stay side-effect free.
	if cfg.Version {
		_, _ = io.WriteString(stdout, formatVersionInfo(profile, ver, effectiveString(Commit, "unknown"), effectiveString(BuildTime, "unknown")))
		return 0
	}

	appliedMem, appliedGOGC := deps.applyRuntimeTuning(cfg.MemLimitBytes)
	if cfg.Debug {
		fmt.Fprintf(errOut, "[debug] edition=%s version=%s gomemlimit=%d gogc=%d\n",
			profile.Name, ver, appliedMem, appliedGOGC)
	}

	if cfg.SysInfo {
		col := deps.newCollector(buildCollectorOptions(cfg, profile, ver, errOut))
		sysInfo, sysID := col.CollectSysInfo()
		_, hostName, _ := resolveHostIdentity(cfg, sysID)
		if sysInfo != nil {
			sysInfo.Name = hostName
			sysInfo.Version = ver
		}
		_, _ = io.WriteString(stdout, collector.FormatSysInfoTable(sysInfo, sysID, profile))
		return 0
	}

	if cfg.IPInfo {
		return runIPInfoMode(ctx, cfg, stdout, errOut, deps)
	}

	return runDaemonMode(ctx, cfg, profile, ver, errOut, deps)
}

func runIPInfoMode(ctx context.Context, cfg *config.Config, stdout, errOut io.Writer, deps runDeps) int {
	// Explicitly disable mTLS for public GeoIP requests so server client certs never leak.
	geoTLS, err := deps.buildTLSConfig(cfg.CACert, cfg.Insecure, false, "", "")
	if err != nil {
		fmt.Fprintf(errOut, "stat_client: init geoip TLS: %v\n", err)
		return 1
	}
	geoHTTP, err := deps.buildHTTPClient(cfg.Proxy, cfg.NoProxy, geoTLS, deps.ipInfoTimeout)
	if err != nil {
		fmt.Fprintf(errOut, "stat_client: init geoip HTTP client: %v\n", err)
		return 1
	}
	defer geoHTTP.CloseIdleConnections()

	mgr := geoip.NewManager(cfg.IPSource, cfg.IPv6, geoHTTP, cfg.Debug)
	if deps.geoipEndpoint != "" {
		mgr.SetEndpointURL(deps.geoipEndpoint)
	}

	ipCtx, cancel := context.WithTimeout(ctx, deps.ipInfoTimeout)
	defer cancel()

	info, err := mgr.FetchOnce(ipCtx)
	if err != nil {
		fmt.Fprintf(errOut, "stat_client: fetch ip info: %v\n", err)
		return 1
	}

	out, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		fmt.Fprintf(errOut, "stat_client: encode ip info: %v\n", err)
		return 1
	}
	_, _ = stdout.Write(append(out, '\n'))
	return 0
}

func runDaemonMode(ctx context.Context, cfg *config.Config, profile edition.Profile, ver string, errOut io.Writer, deps runDeps) int {
	// Fail-fast transport & GeoIP HTTP client validation before spawning background goroutines.
	reporter, err := deps.newReporter(cfg, ver)
	if err != nil {
		fmt.Fprintf(errOut, "stat_client: init reporter: %v\n", err)
		return 1
	}
	defer func() {
		_ = reporter.Close()
	}()

	var geoipMgr *geoip.Manager
	if !cfg.DisableExtra {
		// Explicitly disable mTLS for public GeoIP requests.
		geoTLS, err := deps.buildTLSConfig(cfg.CACert, cfg.Insecure, false, "", "")
		if err != nil {
			fmt.Fprintf(errOut, "stat_client: init geoip TLS: %v\n", err)
			return 1
		}
		geoHTTP, err := deps.buildHTTPClient(cfg.Proxy, cfg.NoProxy, geoTLS, geoip.DefaultRequestTimeout)
		if err != nil {
			fmt.Fprintf(errOut, "stat_client: init geoip HTTP client: %v\n", err)
			return 1
		}
		defer geoHTTP.CloseIdleConnections()

		geoipMgr = geoip.NewManager(cfg.IPSource, cfg.IPv6, geoHTTP, cfg.Debug)
		if deps.geoipEndpoint != "" {
			geoipMgr.SetEndpointURL(deps.geoipEndpoint)
		}
	}

	col := deps.newCollector(buildCollectorOptions(cfg, profile, ver, errOut))
	// Always collect SysInfo once at startup even when --disable-extra is set, so Group mode
	// still obtains a stable persistent sys_id.
	baseSysInfo, sysID := col.CollectSysInfo()
	gid, hostName, alias := resolveHostIdentity(cfg, sysID)
	if baseSysInfo != nil {
		baseSysInfo.Name = hostName
		baseSysInfo.Version = ver
	}

	onlineState := probe.NewOnlineState(cfg)
	pingMgr := probe.NewPingManager(cfg.CUAddr, cfg.CTAddr, cfg.CMAddr, cfg.DisablePing)

	col.Start(ctx)
	pingMgr.Start(ctx)
	if geoipMgr != nil {
		geoipMgr.Start(ctx)
	}

	probeCtx, probeCancel := context.WithTimeout(ctx, deps.onlineProbeTimeout)
	onlineState.ProbeInitial(probeCtx)
	probeCancel()
	if ctx.Err() != nil {
		return 0
	}

	interval := time.Duration(cfg.Interval) * time.Second
	if deps.intervalOverride > 0 {
		interval = deps.intervalOverride
	}

	var (
		timer      *time.Timer
		backoff    time.Duration
		errStreak  int
		lastErrLog time.Time
	)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		if ctx.Err() != nil {
			return 0
		}

		now := deps.now()
		req := buildStatRequest(cfg, gid, hostName, alias, ver, baseSysInfo, col, onlineState, pingMgr, geoipMgr, now)
		before4, before6 := req.Online4, req.Online6

		reqCtx, reqCancel := context.WithTimeout(ctx, deps.reportTimeout)
		err := reporter.Report(reqCtx, &req)
		reqCancel()

		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			errStreak++
			backoff = nextBackoff(backoff, deps.backoffInitial, deps.backoffMax)
			logNow := deps.now()
			if cfg.Debug || errStreak <= 3 || lastErrLog.IsZero() || logNow.Sub(lastErrLog) >= errorLogThrottleInterval {
				fmt.Fprintf(errOut, "stat_client: report error (attempt %d, retry in %s): %v\n", errStreak, backoff, err)
				lastErrLog = logNow
			}
			if !sleepWithContext(ctx, &timer, backoff) {
				return 0
			}
			continue
		}

		backoff = 0
		errStreak = 0
		lastErrLog = time.Time{}

		if peerIP := reporter.LastPeerIP(); len(peerIP) > 0 {
			onlineState.MarkConnectedIP(peerIP)
		}
		after4, after6 := onlineState.Status()
		if cfg.Debug {
			fmt.Fprintf(errOut, "[debug] report ok host=%s gid=%s online4=%t online6=%t\n", hostName, gid, after4, after6)
		}

		// Monotonic offline-to-online immediate follow-up: fires at most once per process
		// lifetime when initial probe saw neither IPv4 nor IPv6 (e.g. firewalled/booting router)
		// and the first successful server report revealed the connected peer IP family.
		if !before4 && !before6 && (after4 || after6) {
			continue
		}

		if !sleepWithContext(ctx, &timer, interval) {
			return 0
		}
	}
}

func resolveHostIdentity(cfg *config.Config, sysID string) (gid, hostName, alias string) {
	if cfg.IsGroupMode() {
		gid = strings.TrimSpace(cfg.GID)
		hostName = cfg.User
		if hostName == "" || hostName == config.DefaultUser {
			hostName = sysID
		}
		alias = cfg.Alias
		if alias == "" || alias == config.DefaultAlias {
			alias = hostName
		}
		return gid, hostName, alias
	}
	return "", cfg.User, cfg.Alias
}

func buildCollectorOptions(cfg *config.Config, profile edition.Profile, version string, errOut io.Writer) collector.Options {
	return collector.Options{
		Filesystems:           cfg.EffectiveFilesystems(profile),
		DeduplicateOpenWrt:    profile.DeduplicateOpenWrtFS,
		Ifaces:                cfg.Ifaces,
		ExcludeIfaces:         cfg.ExcludeIfaces,
		DisableTUPD:           cfg.DisableTUPD,
		DisableExtra:          cfg.DisableExtra,
		Vnstat:                cfg.Vnstat,
		VnstatMR:              cfg.VnstatMR,
		SysIDFile:             cfg.SysIDFile,
		PreferPersistentSysID: profile.PreferPersistentSysID,
		Version:               version,
		User:                  cfg.User,
		WarnFn: func(format string, args ...any) {
			if errOut == nil {
				return
			}
			msg := fmt.Sprintf(format, args...)
			if !strings.HasSuffix(msg, "\n") {
				msg += "\n"
			}
			_, _ = io.WriteString(errOut, msg)
		},
	}
}

func buildStatRequest(
	cfg *config.Config,
	gid, hostName, alias, version string,
	baseSysInfo *proto.SysInfo,
	col *collector.Collector,
	onlineState *probe.OnlineState,
	pingMgr *probe.PingManager,
	geoipMgr *geoip.Manager,
	now time.Time,
) proto.StatRequest {
	online4, online6 := onlineState.Status()
	p10010, p189, p10086, t10010, t189, t10086 := pingMgr.Snapshot()

	var latestTS uint64
	if unix := now.Unix(); unix > 0 {
		latestTS = uint64(unix)
	}

	req := proto.StatRequest{
		Name:      hostName,
		Version:   version,
		LatestTS:  latestTS,
		Frame:     "data",
		Online4:   online4,
		Online6:   online6,
		Ping10010: p10010,
		Ping189:   p189,
		Ping10086: p10086,
		Time10010: t10010,
		Time189:   t189,
		Time10086: t10086,
		GID:       gid,
		Alias:     alias,
		Weight:    cfg.Weight,
		Type:      cfg.HostType,
		Location:  cfg.Location,
		Notify:    !cfg.DisableNotify,
		SI:        false,
	}

	// Snapshot populates Uptime, Load*, CPU, Memory*, Swap*, HDD*, Disks, T/U/P/D,
	// Network*, LastNetwork*, and Vnstat (honoring graceful fallback if vnstat is missing).
	col.Snapshot(&req)

	// Attach fresh copies of SysInfo & IpInfo on every report unless --disable-extra.
	if cfg.DisableExtra {
		req.SysInfo = nil
		req.IpInfo = nil
	} else {
		if baseSysInfo != nil {
			cp := *baseSysInfo
			req.SysInfo = &cp
		}
		if geoipMgr != nil {
			req.IpInfo = geoipMgr.Latest()
		}
	}

	return req
}

func nextBackoff(current, initial, maxBackoff time.Duration) time.Duration {
	if initial <= 0 {
		initial = defaultBackoffInitial
	}
	if maxBackoff < initial {
		maxBackoff = initial
	}
	if current <= 0 {
		return initial
	}
	if current >= maxBackoff/2 {
		return maxBackoff
	}
	return current * 2
}

func sleepWithContext(ctx context.Context, timer **time.Timer, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	if *timer == nil {
		*timer = time.NewTimer(d)
	} else {
		(*timer).Reset(d)
	}
	select {
	case <-ctx.Done():
		(*timer).Stop()
		return false
	case <-(*timer).C:
		return ctx.Err() == nil
	}
}

func formatVersionInfo(profile edition.Profile, version, commit, buildTime string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "stat_client %s (edition=%s, commit=%s, built=%s, %s, %s/%s)\n",
		version, profile.Name, commit, buildTime, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&b, "edition:            %s (%s)\n", profile.Name, profile.DisplayName)
	fmt.Fprintf(&b, "version:            %s\n", version)
	fmt.Fprintf(&b, "commit:             %s\n", commit)
	fmt.Fprintf(&b, "build_time:         %s\n", buildTime)
	fmt.Fprintf(&b, "go_version:         %s\n", runtime.Version())
	fmt.Fprintf(&b, "platform:           %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&b, "default_gomemlimit: %s\n", formatDefaultMemLimit(profile.DefaultMemLimitBytes))
	fmt.Fprintf(&b, "default_gogc:       %s\n", formatDefaultGOGC(profile.DefaultGOGC))
	fmt.Fprintf(&b, "fallback_ca:        %t\n", profile.EmbeddedFallbackCA)
	fmt.Fprintf(&b, "openwrt_dedup:      %t\n", profile.DeduplicateOpenWrtFS)
	fmt.Fprintf(&b, "persistent_sys_id:  %t\n", profile.PreferPersistentSysID)
	return b.String()
}

func formatDefaultMemLimit(bytes int64) string {
	if bytes <= 0 {
		return "default"
	}
	const (
		kib = 1024
		mib = 1024 * 1024
	)
	if bytes%mib == 0 {
		return fmt.Sprintf("%dMiB", bytes/mib)
	}
	if bytes%kib == 0 {
		return fmt.Sprintf("%dKiB", bytes/kib)
	}
	return fmt.Sprintf("%dB", bytes)
}

func formatDefaultGOGC(gogc int) string {
	if gogc <= 0 {
		return "default"
	}
	return strconv.Itoa(gogc)
}

func effectiveString(val, fallback string) string {
	if s := strings.TrimSpace(val); s != "" {
		return s
	}
	return fallback
}

func fillDefaultDeps(d runDeps) runDeps {
	def := defaultRunDeps()
	if d.newReporter == nil {
		d.newReporter = def.newReporter
	}
	if d.buildTLSConfig == nil {
		d.buildTLSConfig = def.buildTLSConfig
	}
	if d.buildHTTPClient == nil {
		d.buildHTTPClient = def.buildHTTPClient
	}
	if d.applyRuntimeTuning == nil {
		d.applyRuntimeTuning = def.applyRuntimeTuning
	}
	if d.newCollector == nil {
		d.newCollector = def.newCollector
	}
	if d.onlineProbeTimeout <= 0 {
		d.onlineProbeTimeout = def.onlineProbeTimeout
	}
	if d.reportTimeout <= 0 {
		d.reportTimeout = def.reportTimeout
	}
	if d.ipInfoTimeout <= 0 {
		d.ipInfoTimeout = def.ipInfoTimeout
	}
	if d.backoffInitial <= 0 {
		d.backoffInitial = def.backoffInitial
	}
	if d.backoffMax <= 0 {
		d.backoffMax = def.backoffMax
	}
	if d.now == nil {
		d.now = def.now
	}
	return d
}
