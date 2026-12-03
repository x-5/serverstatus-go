package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode"

	"stat_client_go/internal/config"
	"stat_client_go/internal/proto"
)

// Reporter sends StatRequest snapshots to a ServerStatus-Rust backend over HTTP(S) or gRPC(S).
type Reporter interface {
	Report(ctx context.Context, req *proto.StatRequest) error
	LastPeerIP() net.IP
	Close() error
}

// NewReporter validates transport, TLS/mTLS, and proxy settings fail-fast and returns
// either an HTTP(S) or lightweight stdlib HTTP/2 gRPC(S) Reporter based on cfg.Addr's scheme.
// It performs only local validation (no synchronous DNS lookup or network dial) so routers
// booting before WAN/DNS comes up can still enter the daemon retry loop.
func NewReporter(cfg *config.Config, version string) (Reporter, error) {
	if cfg == nil {
		return nil, errors.New("transport: nil config")
	}

	normalizedAddr, parsedURL, err := validateTargetAddr(cfg.Addr)
	if err != nil {
		return nil, err
	}

	// Validate --proxy fail-fast across all 4 target schemes (http, https, grpc, grpcs).
	if cfg.Proxy != "" {
		if _, err := parseProxyURL(cfg.Proxy); err != nil {
			return nil, err
		}
	}

	switch parsedURL.Scheme {
	case "http", "https":
		return newHTTPReporter(cfg, normalizedAddr, parsedURL, version)
	case "grpc", "grpcs":
		return newGRPCReporter(cfg, parsedURL, version)
	default:
		return nil, fmt.Errorf("transport: unsupported scheme %q", parsedURL.Scheme)
	}
}

// validateTargetAddr delegates to config.ValidateTargetAddr (single source of truth)
// so callers constructing &config.Config directly receive identical fail-fast
// validation and fail-closed credential redaction.
func validateTargetAddr(raw string) (string, *url.URL, error) {
	normalized, u, err := config.ValidateTargetAddr(raw)
	if err != nil {
		return "", nil, fmt.Errorf("transport: %w", err)
	}
	return normalized, u, nil
}

// formatUserAgent builds an upstream-compatible "stat_client/<version>" User-Agent,
// stripping any control characters and defaulting empty versions to "dev".
func formatUserAgent(version string) string {
	var b strings.Builder
	trimmed := strings.TrimSpace(version)
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	clean := strings.TrimSpace(b.String())
	if clean == "" {
		clean = "dev"
	}
	return "stat_client/" + clean
}

// isValidHeaderValue rejects ASCII control bytes (other than HTAB) in raw HTTP/2 header values.
func isValidHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		b := v[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return false
		}
	}
	return true
}

// peerIPStore stores the most recently verified remote peer IP safely across goroutines
// and 32-bit architectures (using sync.RWMutex instead of 64-bit atomics).
type peerIPStore struct {
	mu sync.RWMutex
	ip net.IP
}

func (s *peerIPStore) set(ip net.IP) {
	norm := normalizePeerIP(ip)
	if len(norm) == 0 {
		return
	}
	s.mu.Lock()
	s.ip = norm
	s.mu.Unlock()
}

func (s *peerIPStore) get() net.IP {
	s.mu.RLock()
	cp := slices.Clone(s.ip)
	s.mu.RUnlock()
	return cp
}

// normalizePeerIP unmaps IPv4-mapped IPv6 addresses to 4-byte IPv4 and clones the backing slice.
func normalizePeerIP(ip net.IP) net.IP {
	if len(ip) == 0 {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		return slices.Clone(ip4)
	}
	if ip16 := ip.To16(); ip16 != nil {
		return slices.Clone(ip16)
	}
	return nil
}

// extractPeerIP safely extracts and normalizes the remote IP from a net.Conn (including *tls.Conn).
func extractPeerIP(conn net.Conn) net.IP {
	if conn == nil {
		return nil
	}
	remote := conn.RemoteAddr()
	if remote == nil {
		return nil
	}
	if tcpAddr, ok := remote.(*net.TCPAddr); ok && len(tcpAddr.IP) > 0 {
		return normalizePeerIP(tcpAddr.IP)
	}

	raw := remote.String()
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && len(host) >= 2 {
		host = host[1 : len(host)-1]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	addr = addr.Unmap().WithZone("")
	return net.IP(addr.AsSlice())
}
