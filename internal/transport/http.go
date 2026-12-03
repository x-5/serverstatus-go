package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"stat_client_go/internal/config"
	"stat_client_go/internal/proto"
)

const (
	defaultDialTimeout          = 5 * time.Second
	defaultHTTPTimeout          = 5 * time.Second
	defaultHTTPReportTimeout    = 5 * time.Second
	httpInitialBufCap           = 1024
	maxHTTPSuccessDrainBytes    = 64 * 1024
	maxHTTPErrorSnippetBytes    = 512
	maxHTTPErrorSnippetCleaned  = 200
	maxHTTPErrorDrainExtraBytes = 4096
)

// HTTPStatusError represents a non-2xx HTTP response returned by the report server.
type HTTPStatusError struct {
	StatusCode int
	Status     string
	Body       string
}

func (e *HTTPStatusError) Error() string {
	status := e.Status
	if status == "" {
		status = fmt.Sprintf("%d %s", e.StatusCode, http.StatusText(e.StatusCode))
	}
	if e.Body != "" {
		return fmt.Sprintf("http report failed: status %s: %s", status, e.Body)
	}
	return fmt.Sprintf("http report failed: status %s", status)
}

type ipRule struct {
	ip   netip.Addr
	port string
}

type domainRule struct {
	suffix    string // always starts with "."
	apex      string // without leading ".", used iff matchApex == true
	port      string
	matchApex bool
}

// noProxyMatcher matches comma-separated --no-proxy rules without hardcoded loopback
// or localhost exemptions so explicit proxies can proxy loopback targets unless excluded.
type noProxyMatcher struct {
	matchAll bool
	cidrs    []netip.Prefix
	ips      []ipRule
	domains  []domainRule
}

func newNoProxyMatcher(spec string) *noProxyMatcher {
	m := &noProxyMatcher{}
	if strings.TrimSpace(spec) == "" {
		return m
	}

	for _, rawTok := range strings.Split(spec, ",") {
		tok := strings.ToLower(strings.TrimSpace(rawTok))
		if tok == "" {
			continue
		}
		if tok == "*" {
			m.matchAll = true
			return m
		}

		// CIDR prefix (IPv4 or IPv6, normalizing IPv4-mapped IPv6 prefixes).
		if prefix, err := netip.ParsePrefix(tok); err == nil {
			if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			m.cidrs = append(m.cidrs, prefix.Masked())
			continue
		}

		// Split host and optional :port while properly supporting bracketed IPv6
		// both without port ("[::1]") and with port ("[::1]:8080").
		var host, port string
		switch {
		case strings.HasPrefix(tok, "["):
			if strings.HasSuffix(tok, "]") {
				host = tok[1 : len(tok)-1]
			} else {
				h, p, err := net.SplitHostPort(tok)
				if err != nil || h == "" || p == "" {
					continue
				}
				host, port = h, p
			}
		case strings.Count(tok, ":") == 1:
			h, p, err := net.SplitHostPort(tok)
			if err != nil || h == "" || p == "" {
				continue
			}
			host, port = h, p
		default:
			host = tok
		}

		// Exact IP rule (unmap IPv4-mapped IPv6 and strip zone).
		if addr, err := netip.ParseAddr(host); err == nil {
			m.ips = append(m.ips, ipRule{
				ip:   addr.Unmap().WithZone(""),
				port: port,
			})
			continue
		}

		// Domain rule.
		host = strings.TrimSuffix(host, ".")
		if host == "" || host == "." {
			continue
		}
		if strings.HasPrefix(host, "*.") {
			host = host[1:] // normalize "*.example.com" -> ".example.com"
		}
		if host == "." {
			continue
		}

		if strings.HasPrefix(host, ".") {
			m.domains = append(m.domains, domainRule{
				suffix:    host,
				port:      port,
				matchApex: false,
			})
		} else {
			m.domains = append(m.domains, domainRule{
				suffix:    "." + host,
				apex:      host,
				port:      port,
				matchApex: true,
			})
		}
	}

	return m
}

func (m *noProxyMatcher) matchesURL(u *url.URL) bool {
	if m == nil || u == nil {
		return false
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http", "grpc":
			port = "80"
		case "https", "grpcs":
			port = "443"
		}
	}
	return m.matches(host, port)
}

func (m *noProxyMatcher) matchesAddr(addr string) bool {
	if m == nil {
		return false
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = ""
	}
	return m.matches(host, port)
}

func (m *noProxyMatcher) matches(host, port string) bool {
	if m == nil {
		return false
	}
	if m.matchAll {
		return true
	}

	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && len(host) >= 2 {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return false
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap().WithZone("")
		for _, prefix := range m.cidrs {
			if prefix.Contains(addr) {
				return true
			}
		}
		for _, rule := range m.ips {
			if rule.ip == addr && (rule.port == "" || rule.port == port) {
				return true
			}
		}
		return false
	}

	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for _, rule := range m.domains {
		if rule.port != "" && rule.port != port {
			continue
		}
		if strings.HasSuffix(host, rule.suffix) || (rule.matchApex && host == rule.apex) {
			return true
		}
	}
	return false
}

// BuildHTTPClient constructs a low-memory *http.Client honoring explicit HTTP/HTTPS/SOCKS5/SOCKS5H
// proxies, full --no-proxy bypass rules (including loopback proxying when not excluded),
// cloned *tls.Config, and bounded dial/TLS/request timeouts.
func BuildHTTPClient(proxyURL, noProxy string, tlsCfg *tls.Config, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	phaseTimeout := defaultDialTimeout
	if timeout < phaseTimeout {
		phaseTimeout = timeout
	}

	baseDialer := &net.Dialer{
		Timeout:   phaseTimeout,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		DialContext:           baseDialer.DialContext,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   phaseTimeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg.Clone()
	}

	if proxyURL == "" {
		if strings.TrimSpace(noProxy) == "" {
			tr.Proxy = http.ProxyFromEnvironment
		} else {
			matcher := newNoProxyMatcher(noProxy)
			tr.Proxy = func(req *http.Request) (*url.URL, error) {
				if matcher.matchesURL(req.URL) {
					return nil, nil
				}
				return http.ProxyFromEnvironment(req)
			}
		}
	} else {
		parsed, err := parseProxyURL(proxyURL)
		if err != nil {
			return nil, err
		}
		matcher := newNoProxyMatcher(noProxy)

		switch parsed.scheme {
		case "http", "https":
			if parsed.scheme == "https" {
				// Go stdlib net/http.Transport only supports HTTP/1.1 on https:// proxy
				// hops (ALPN h2 breaks both http:// forwarding and https:// CONNECT).
				var h1Only http.Protocols
				h1Only.SetHTTP1(true)
				tr.Protocols = &h1Only
				tr.ForceAttemptHTTP2 = false
				if tr.TLSClientConfig != nil {
					tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
				}
			}
			proxyCopy := *parsed.raw
			tr.Proxy = func(req *http.Request) (*url.URL, error) {
				if matcher.matchesURL(req.URL) {
					return nil, nil
				}
				u := proxyCopy
				return &u, nil
			}
		case "socks5", "socks5h":
			s5 := newSOCKS5Dialer(parsed, baseDialer.DialContext)
			tr.Proxy = nil
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if matcher.matchesAddr(addr) {
					return baseDialer.DialContext(ctx, network, addr)
				}
				return s5.DialContext(ctx, network, addr)
			}
		default:
			return nil, fmt.Errorf("transport: unsupported proxy scheme %q", parsed.scheme)
		}
	}

	// Wrap first-hop TLS dials (direct https://, SOCKS5 -> https://, and https:// proxy hops)
	// so RFC 6874 IPv6 %zone identifiers are stripped before crypto/tls & crypto/x509 verify
	// IP SANs (without mutating tr.TLSClientConfig.ServerName, preserving per-hop verification
	// for CONNECT tunnels to https:// targets behind an https:// proxy).
	tr.DialTLSContext = newNormalizedTLSDialer(tr, tr.DialContext)

	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

func newNormalizedTLSDialer(
	tr *http.Transport,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}

		rawConn, err := dialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		var cfg *tls.Config
		if tr.TLSClientConfig != nil {
			cfg = tr.TLSClientConfig.Clone()
		} else {
			cfg = &tls.Config{}
			if tr.Protocols != nil && !tr.Protocols.HTTP2() {
				cfg.NextProtos = []string{"http/1.1"}
			}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = normalizeTLSServerName(host)
		} else {
			cfg.ServerName = normalizeTLSServerName(cfg.ServerName)
		}

		tlsConn := tls.Client(rawConn, cfg)
		hsCtx := ctx
		var cancel context.CancelFunc
		if tr.TLSHandshakeTimeout > 0 {
			hsCtx, cancel = context.WithTimeout(ctx, tr.TLSHandshakeTimeout)
			defer cancel()
		}
		if err := tlsConn.HandshakeContext(hsCtx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
}

// HTTPReporter delivers StatRequest snapshots via HTTP/HTTPS POST using either
// uncompressed Protobuf (application/octet-stream) or strict JSON (application/json).
type HTTPReporter struct {
	addr      string
	safeAddr  string
	basicAuth string
	ssrAuth   string
	userAgent string
	useJSON   bool
	client    *http.Client
	peerIP    peerIPStore
}

func newHTTPReporter(cfg *config.Config, normalizedAddr string, parsedURL *url.URL, version string) (*HTTPReporter, error) {
	// Pass serverName="" so http.Transport supplies exact per-hop SNI/verification
	// for https:// proxies and target endpoints.
	tlsCfg, err := BuildTLSConfig(cfg.CACert, cfg.Insecure, cfg.MTLS, cfg.TLSDir, "")
	if err != nil {
		return nil, err
	}

	client, err := BuildHTTPClient(cfg.Proxy, cfg.NoProxy, tlsCfg, defaultHTTPReportTimeout)
	if err != nil {
		return nil, err
	}
	// Never follow redirects on authenticated POST /report calls (matches GRPCReporter):
	// prevents 307/308 HTTPS->HTTP credential downgrade leaks, cross-host telemetry
	// exfiltration, and 301/302/303 captive-portal silent POST->GET metric drops.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	storedAddr := normalizedAddr
	if parsedURL != nil && parsedURL.User != nil {
		sanitized := *parsedURL
		sanitized.User = nil
		storedAddr = sanitized.String()
	}
	safeAddr := storedAddr
	if config.IsSuspiciousCredentialURL(normalizedAddr, parsedURL) {
		safeAddr = config.RedactURL(normalizedAddr, false)
	}

	basicCreds := cfg.AuthUser() + ":" + cfg.Pass
	return &HTTPReporter{
		addr:      storedAddr,
		safeAddr:  safeAddr,
		basicAuth: "Basic " + base64.StdEncoding.EncodeToString([]byte(basicCreds)),
		ssrAuth:   cfg.AuthMode(),
		userAgent: formatUserAgent(version),
		useJSON:   cfg.JSON,
		client:    client,
	}, nil
}

// Report encodes and sends a single StatRequest over HTTP/HTTPS.
// Peer IP is committed to LastPeerIP only after a 2xx response succeeds.
func (r *HTTPReporter) Report(ctx context.Context, req *proto.StatRequest) error {
	if r == nil || r.client == nil {
		return errors.New("transport: HTTP reporter is not initialized")
	}
	if req == nil {
		return proto.ErrNilStatRequest
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		contentType string
		payload     []byte
		err         error
	)
	if r.useJSON {
		contentType = "application/json"
		payload, err = proto.MarshalStatRequestJSON(req)
		if err != nil {
			return fmt.Errorf("http report: marshal json: %w", err)
		}
	} else {
		contentType = "application/octet-stream"
		payload = proto.AppendStatRequest(make([]byte, 0, httpInitialBufCap), req)
	}

	var peerPtr atomic.Pointer[net.IP]
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if ip := extractPeerIP(info.Conn); len(ip) > 0 {
				peerPtr.Store(&ip)
			}
		},
	}

	httpReq, err := http.NewRequestWithContext(
		httptrace.WithClientTrace(ctx, trace),
		http.MethodPost,
		r.addr,
		bytes.NewReader(payload),
	)
	if err != nil {
		return fmt.Errorf("http report: build request: %w", config.RedactURLError(err, r.addr))
	}

	httpReq.Header.Set("Authorization", r.basicAuth)
	httpReq.Header.Set("ssr-auth", r.ssrAuth)
	httpReq.Header.Set("User-Agent", r.userAgent)
	httpReq.Header.Set("Content-Type", contentType)

	resp, err := r.client.Do(httpReq)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue != nil && (strings.Contains(ue.URL, "@") || (r.safeAddr != "" && r.safeAddr != r.addr)) {
			redactedURL := r.safeAddr
			if redactedURL == "" || (ue.URL != r.addr && ue.URL != httpReq.URL.String()) {
				redactedURL = config.RedactURL(ue.URL, false)
			}
			err = &url.Error{Op: ue.Op, URL: redactedURL, Err: ue.Err}
		}
		return fmt.Errorf("http report: %w", err)
	}

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPSuccessDrainBytes))
		_ = resp.Body.Close()

		if ipPtr := peerPtr.Load(); ipPtr != nil && len(*ipPtr) > 0 {
			r.peerIP.set(*ipPtr)
		}
		return nil
	}

	snippetBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPErrorSnippetBytes))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPErrorDrainExtraBytes))
	_ = resp.Body.Close()

	return &HTTPStatusError{
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		Body:       sanitizeBodySnippet(snippetBytes),
	}
}

// LastPeerIP returns a defensive copy of the remote peer IP observed on the last successful report.
func (r *HTTPReporter) LastPeerIP() net.IP {
	if r == nil {
		return nil
	}
	return r.peerIP.get()
}

// Close releases idle HTTP connections. It is nil-safe and idempotent.
func (r *HTTPReporter) Close() error {
	if r == nil || r.client == nil {
		return nil
	}
	r.client.CloseIdleConnections()
	return nil
}

func sanitizeBodySnippet(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxHTTPErrorSnippetCleaned))
	prevSpace := false
	for _, r := range string(raw) {
		if b.Len() >= maxHTTPErrorSnippetCleaned {
			break
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if b.Len() > 0 && !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxHTTPErrorSnippetCleaned {
			break
		}
		b.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}
