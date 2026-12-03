package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stat_client_go/internal/config"
	"stat_client_go/internal/proto"
)

const (
	// DefaultRefreshInterval is the standard hourly cadence between GeoIP refreshes.
	DefaultRefreshInterval = time.Hour
	// DefaultRequestTimeout caps each GeoIP HTTP request.
	DefaultRequestTimeout = 5 * time.Second

	defaultInitialRetry = 30 * time.Second
	maxResponseBytes    = 64 * 1024 // 64 KiB cap protects low-RAM routers from captive portals
)

// Verbatim browser User-Agent pool from upstream ServerStatus-Rust client/src/geoip/mod.rs.
var staticUserAgents = [...]string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:51.0) Gecko/20100101 Firefox/51.0",
	"Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/50.0.2676.43 Safari/537.36",
	"Mozilla/5.0 (Android 4.4.1; Tablet; rv:50.0) Gecko/50.0 Firefox/50.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.8; rv:48.0) Gecko/20100101 Firefox/48.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.74 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_9_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/52.0.2760.0 Safari/537.36",
	"Mozilla/5.0 (Android 5.1.1; Tablet; rv:45.0) Gecko/45.0 Firefox/45.0",
	"Mozilla/5.0 (X11; Linux i686 on x86_64; rv:49.0) Gecko/20100101 Firefox/49.0",
	"Mozilla/5.0 (X11; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/52.0.2743.72 Safari/537.36",
}

func randomUserAgent() string {
	return staticUserAgents[rand.IntN(len(staticUserAgents))]
}

// Manager fetches and asynchronously caches public IP/GeoIP metadata from one
// of the five supported providers.
type Manager struct {
	provider   providerID
	sourceName string
	ipv6Only   bool
	client     *http.Client
	debug      bool

	timeout         time.Duration
	refreshInterval time.Duration
	initialRetryMin time.Duration

	mu          sync.RWMutex
	endpointURL string
	latest      *proto.IpInfo

	started atomic.Bool
	wg      sync.WaitGroup
}

// NewManager creates a GeoIP Manager for the selected provider source.
// When client is non-nil, it is used directly without mutating any of its fields.
func NewManager(source string, ipv6Only bool, client *http.Client, debug bool) *Manager {
	id, canonicalSource, defaultURL := resolveProvider(source, ipv6Only)

	httpClient := client
	if httpClient == nil {
		tr := &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			MaxIdleConns:        2,
			MaxIdleConnsPerHost: 1,
			IdleConnTimeout:     30 * time.Second,
			DialContext: (&net.Dialer{
				Timeout:   DefaultRequestTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   DefaultRequestTimeout,
			ResponseHeaderTimeout: DefaultRequestTimeout,
		}
		httpClient = &http.Client{
			Transport: tr,
			Timeout:   DefaultRequestTimeout,
		}
	}

	return &Manager{
		provider:        id,
		sourceName:      canonicalSource,
		ipv6Only:        ipv6Only,
		endpointURL:     defaultURL,
		client:          httpClient,
		debug:           debug,
		timeout:         DefaultRequestTimeout,
		refreshInterval: DefaultRefreshInterval,
		initialRetryMin: defaultInitialRetry,
	}
}

// EndpointURL returns the active endpoint URL for this Manager instance.
func (m *Manager) EndpointURL() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	u := m.endpointURL
	m.mu.RUnlock()
	return u
}

// SetEndpointURL overrides the endpoint URL for this Manager instance only
// (thread-safe, suitable for offline httptest servers and parallel tests).
func (m *Manager) SetEndpointURL(rawURL string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.endpointURL = strings.TrimSpace(rawURL)
	m.mu.Unlock()
}

// FetchOnce fetches GeoIP metadata synchronously, updates the cached Latest()
// on success (preserving any prior valid cache on error), and returns an isolated
// copy of the fetched IpInfo.
func (m *Manager) FetchOnce(ctx context.Context) (*proto.IpInfo, error) {
	if m == nil {
		return nil, errors.New("geoip: nil Manager")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	rawURL := m.EndpointURL()
	if rawURL == "" {
		return nil, fmt.Errorf("geoip %s: empty endpoint URL", m.sourceName)
	}
	safeURL := config.RedactURL(rawURL, false)

	reqCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		timeout := m.timeout
		if timeout <= 0 {
			timeout = DefaultRequestTimeout
		}
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("geoip %s: build request: %w", m.sourceName, config.RedactURLError(err, rawURL))
	}
	req.Header.Set("User-Agent", randomUserAgent())
	req.Header.Set("Accept", "application/json")

	client := m.client
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue != nil && strings.Contains(ue.URL, "@") {
			err = &url.Error{Op: ue.Op, URL: config.RedactURL(ue.URL, false), Err: ue.Err}
		}
		if m.debug {
			fmt.Fprintf(os.Stderr, "[geoip debug] %s GET %s error: %v\n", m.sourceName, safeURL, err)
		}
		return nil, fmt.Errorf("geoip %s: request failed: %w", m.sourceName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		err := fmt.Errorf("geoip %s: HTTP status %d", m.sourceName, resp.StatusCode)
		if m.debug {
			fmt.Fprintf(os.Stderr, "[geoip debug] %s GET %s %v\n", m.sourceName, safeURL, err)
		}
		return nil, err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		if m.debug {
			fmt.Fprintf(os.Stderr, "[geoip debug] %s GET %s status=%d read error: %v\n", m.sourceName, safeURL, resp.StatusCode, err)
		}
		return nil, fmt.Errorf("geoip %s: read body: %w", m.sourceName, err)
	}
	if len(body) > maxResponseBytes {
		err := fmt.Errorf("geoip %s: response exceeds %d bytes", m.sourceName, maxResponseBytes)
		if m.debug {
			fmt.Fprintf(os.Stderr, "[geoip debug] %s GET %s %v\n", m.sourceName, safeURL, err)
		}
		return nil, err
	}

	info, err := parseProviderResponse(m.provider, body)
	if err != nil {
		if m.debug {
			fmt.Fprintf(os.Stderr, "[geoip debug] %s GET %s status=%d parse error: %v\n", m.sourceName, safeURL, resp.StatusCode, err)
		}
		return nil, err
	}

	if m.debug {
		fmt.Fprintf(os.Stderr, "[geoip debug] %s GET %s status=%d ip=%s country=%s city=%s\n",
			m.sourceName, safeURL, resp.StatusCode, info.Query, info.Country, info.City)
	}

	cached := *info
	m.mu.Lock()
	m.latest = &cached
	m.mu.Unlock()

	ret := *info
	return &ret, nil
}

// Start launches a single background goroutine that immediately fetches GeoIP
// metadata and refreshes it hourly. If initial fetches fail while Latest() is still
// nil (e.g. router booting without WAN/DNS), it retries with capped exponential
// backoff up to refreshInterval while never clearing a previously valid cache.
func (m *Manager) Start(ctx context.Context) {
	if m == nil {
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

	m.wg.Add(1)
	go m.refreshLoop(ctx)
}

func (m *Manager) refreshLoop(ctx context.Context) {
	defer m.wg.Done()

	refreshInterval := m.refreshInterval
	if refreshInterval <= 0 {
		refreshInterval = DefaultRefreshInterval
	}
	initialRetry := m.initialRetryMin
	if initialRetry <= 0 {
		initialRetry = defaultInitialRetry
	}
	if initialRetry > refreshInterval {
		initialRetry = refreshInterval
	}

	retryDelay := initialRetry
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		if ctx.Err() != nil {
			return
		}

		_, err := m.FetchOnce(ctx)
		if ctx.Err() != nil {
			return
		}

		waitDur := refreshInterval
		if err == nil || m.Latest() != nil {
			retryDelay = initialRetry
			waitDur = refreshInterval
		} else {
			waitDur = retryDelay
			next := retryDelay * 2
			if next <= 0 || next > refreshInterval {
				next = refreshInterval
			}
			retryDelay = next
		}

		if timer == nil {
			timer = time.NewTimer(waitDur)
		} else {
			timer.Reset(waitDur)
		}

		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

// Latest returns a deep copy of the most recently fetched IpInfo, or nil if none
// has succeeded yet. Mutating the returned struct cannot affect cached state.
func (m *Manager) Latest() *proto.IpInfo {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	if m.latest == nil {
		m.mu.RUnlock()
		return nil
	}
	cp := *m.latest
	m.mu.RUnlock()
	return &cp
}

// wait blocks until the background refresh goroutine exits (used in unit tests).
func (m *Manager) wait() {
	if m == nil {
		return
	}
	m.wg.Wait()
}
