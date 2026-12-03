package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"stat_client_go/internal/config"
)

const (
	socks5Version         byte = 0x05
	socks5AuthNone        byte = 0x00
	socks5AuthUserPass    byte = 0x02
	socks5AuthNoAccept    byte = 0xFF
	socks5UserPassVersion byte = 0x01

	socks5CmdConnect byte = 0x01
	socks5ATYPIPv4   byte = 0x01
	socks5ATYPDomain byte = 0x03
	socks5ATYPIPv6   byte = 0x04
)

type parsedProxy struct {
	raw       *url.URL
	scheme    string // "http" | "https" | "socks5" | "socks5h"
	hostPort  string // canonical host:port with scheme default port applied
	username  string
	password  string
	hasAuth   bool
	remoteDNS bool // true for socks5h, false for socks5
}

// parseProxyURL strictly validates an explicit proxy URL (http, https, socks5, socks5h).
func parseProxyURL(raw string) (*parsedProxy, error) {
	if raw == "" {
		return nil, errors.New("transport: proxy URL must not be empty")
	}
	safe := config.RedactURL(raw, true)
	if config.HasWhitespaceOrControl(raw) {
		return nil, fmt.Errorf("transport: invalid proxy %q: contains whitespace or control character", safe)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("transport: invalid proxy %q: %w", safe, config.RedactURLError(err, raw))
	}

	scheme := strings.ToLower(u.Scheme)
	var defaultPort string
	switch scheme {
	case "http":
		defaultPort = "80"
	case "https":
		defaultPort = "443"
	case "socks5", "socks5h":
		defaultPort = "1080"
	default:
		if strings.Contains(raw, "@") && u.Scheme != "" {
			if u.Opaque != "" || !strings.HasPrefix(strings.ToLower(raw), scheme+"://") {
				return nil, fmt.Errorf("transport: invalid proxy %q: missing scheme (must be http, https, socks5, or socks5h)", safe)
			}
			if !config.IsKnownURLScheme(scheme) {
				return nil, fmt.Errorf("transport: invalid proxy %q: unsupported scheme (must be http, https, socks5, or socks5h)", safe)
			}
		}
		return nil, fmt.Errorf("transport: invalid proxy %q: unsupported scheme %q (must be http, https, socks5, or socks5h)", safe, u.Scheme)
	}
	u.Scheme = scheme

	if u.Opaque != "" || !strings.HasPrefix(strings.ToLower(raw), scheme+"://") {
		return nil, fmt.Errorf("transport: invalid proxy %q: missing authority (expected %s://host)", safe, scheme)
	}
	suspiciousCreds := config.IsSuspiciousCredentialURL(raw, u)
	if err := config.ValidateURLHost(u, suspiciousCreds); err != nil {
		return nil, fmt.Errorf("transport: invalid proxy %q: %w", safe, err)
	}
	if u.Path != "" && u.Path != "/" {
		if suspiciousCreds {
			return nil, fmt.Errorf("transport: invalid proxy %q: unexpected path (proxy URL must not include a path; percent-encode '/' in credentials)", safe)
		}
		return nil, fmt.Errorf("transport: invalid proxy %q: unexpected path %q", safe, u.Path)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("transport: invalid proxy %q: query and fragment are not allowed", safe)
	}

	port := u.Port()
	if port == "" {
		port = defaultPort
	}

	p := &parsedProxy{
		raw:       u,
		scheme:    scheme,
		hostPort:  net.JoinHostPort(u.Hostname(), port),
		remoteDNS: scheme == "socks5h",
	}

	if (scheme == "socks5" || scheme == "socks5h") && u.User != nil {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if len(user) < 1 || len(user) > 255 {
			return nil, fmt.Errorf("transport: invalid proxy %q: SOCKS5 username length must be 1..255 bytes", safe)
		}
		if len(pass) > 255 {
			return nil, fmt.Errorf("transport: invalid proxy %q: SOCKS5 password length must be <= 255 bytes", safe)
		}
		p.username = user
		p.password = pass
		p.hasAuth = true
	}

	return p, nil
}

// socks5Dialer implements a zero-dependency RFC 1928 / RFC 1929 SOCKS5 TCP dialer
// with explicit socks5:// (local DNS) vs socks5h:// (remote DNS) semantics and
// race-free, goroutine-leak-free context cancellation.
type socks5Dialer struct {
	proxyAddr   string
	username    string
	password    string
	hasAuth     bool
	remoteDNS   bool
	baseDialer  func(ctx context.Context, network, addr string) (net.Conn, error)
	lookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func newSOCKS5Dialer(p *parsedProxy, baseDialer func(ctx context.Context, network, addr string) (net.Conn, error)) *socks5Dialer {
	if baseDialer == nil {
		baseDialer = (&net.Dialer{
			Timeout:   defaultDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}
	return &socks5Dialer{
		proxyAddr:   p.hostPort,
		username:    p.username,
		password:    p.password,
		hasAuth:     p.hasAuth,
		remoteDNS:   p.remoteDNS,
		baseDialer:  baseDialer,
		lookupNetIP: net.DefaultResolver.LookupNetIP,
	}
}

type socks5Target struct {
	atyp byte
	addr []byte
}

// socks5ReplyError represents a non-zero RFC 1928 REP status code returned by
// the SOCKS5 server in response to a CONNECT request for a specific target.
type socks5ReplyError struct {
	code byte
}

func (e *socks5ReplyError) Error() string {
	return fmt.Sprintf("socks5: connect failed: %s (0x%02x)", socks5ReplyString(e.code), e.code)
}

func (d *socks5Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("socks5: %w", err)
	}

	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("socks5: unsupported network %q", network)
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid target address %q: %w", address, err)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && len(host) >= 2 {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return nil, fmt.Errorf("socks5: empty target host in %q", address)
	}

	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks5: invalid target port %q", portStr)
	}

	targets, err := d.resolveTargets(ctx, network, host)
	if err != nil {
		return nil, err
	}

	baseDial := d.baseDialer
	if baseDial == nil {
		baseDial = (&net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30 * time.Second}).DialContext
	}

	var lastErr error
	for i, target := range targets {
		conn, dialErr := d.dialTarget(ctx, baseDial, target, uint16(port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr

		// Only fall back across remaining locally resolved IPs when the SOCKS5 proxy
		// reported a target-level CONNECT failure (REP != 0x00) and ctx is still active.
		// Proxy-level failures (TCP dial, bad VER, 0xFF, RFC 1929 auth failure, framing
		// errors, cancellation/timeout) terminate immediately on the first attempt.
		var replyErr *socks5ReplyError
		if !errors.As(dialErr, &replyErr) || ctx.Err() != nil || i == len(targets)-1 {
			return nil, dialErr
		}
	}

	return nil, lastErr
}

func (d *socks5Dialer) dialTarget(
	ctx context.Context,
	baseDial func(ctx context.Context, network, addr string) (net.Conn, error),
	target socks5Target,
	port uint16,
) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("socks5: %w", err)
	}

	conn, err := baseDial(ctx, "tcp", d.proxyAddr)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			return nil, fmt.Errorf("socks5: dial proxy %s: %w", d.proxyAddr, ctxErr)
		}
		return nil, fmt.Errorf("socks5: dial proxy %s: %w", d.proxyAddr, err)
	}

	// Rely exclusively on context.AfterFunc to interrupt handshake I/O on cancel/deadline.
	// Because Go's context sets ctx.Err() before invoking AfterFunc, this avoids racing
	// netpoll's conn.SetDeadline timer against timerCtx and deterministically returns ctx.Err().
	cancelDone := make(chan struct{})
	var cancelTriggered atomic.Bool
	stopCancel := context.AfterFunc(ctx, func() {
		defer close(cancelDone)
		cancelTriggered.Store(true)
		_ = conn.SetDeadline(time.Unix(1, 0))
	})

	err = d.handshake(conn, target.atyp, target.addr, port)

	if !stopCancel() {
		// Context cancellation/deadline callback already started or completed; synchronize
		// before closing so SetDeadline can never race with subsequent operations.
		<-cancelDone
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("socks5: %w", ctxErr)
		}
		if err != nil {
			return nil, err
		}
		if cancelTriggered.Load() {
			return nil, fmt.Errorf("socks5: %w", context.Canceled)
		}
		return nil, errors.New("socks5: handshake aborted")
	}

	if err != nil {
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("socks5: %w", ctxErr)
		}
		return nil, err
	}

	return conn, nil
}

func (d *socks5Dialer) resolveTargets(ctx context.Context, network, host string) ([]socks5Target, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap().WithZone("")
		atyp, addrBytes, err := encodeSOCKS5IP(network, addr)
		if err != nil {
			return nil, err
		}
		return []socks5Target{{atyp: atyp, addr: addrBytes}}, nil
	}

	if d.remoteDNS {
		if len(host) > 255 {
			return nil, fmt.Errorf("socks5: target hostname %q exceeds 255 bytes", host)
		}
		return []socks5Target{{atyp: socks5ATYPDomain, addr: []byte(host)}}, nil
	}

	lookup := d.lookupNetIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	ips, err := lookup(ctx, ipNetForTCP(network), host)
	if err != nil {
		return nil, fmt.Errorf("socks5: resolve %q: %w", host, err)
	}

	targets := make([]socks5Target, 0, len(ips))
	seen := make(map[netip.Addr]struct{}, len(ips))
	for _, rawIP := range ips {
		addr := rawIP.Unmap().WithZone("")
		if _, dup := seen[addr]; dup {
			continue
		}
		atyp, addrBytes, matchErr := encodeSOCKS5IP(network, addr)
		if matchErr != nil {
			continue
		}
		seen[addr] = struct{}{}
		targets = append(targets, socks5Target{atyp: atyp, addr: addrBytes})
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("socks5: no matching %s address resolved for %q", network, host)
	}
	return targets, nil
}

func ipNetForTCP(network string) string {
	switch network {
	case "tcp4":
		return "ip4"
	case "tcp6":
		return "ip6"
	default:
		return "ip"
	}
}

func encodeSOCKS5IP(network string, addr netip.Addr) (byte, []byte, error) {
	if addr.Is4() {
		if network == "tcp6" {
			return 0, nil, fmt.Errorf("socks5: IPv4 address %s incompatible with network %s", addr, network)
		}
		a4 := addr.As4()
		out := make([]byte, 4)
		copy(out, a4[:])
		return socks5ATYPIPv4, out, nil
	}
	if addr.Is6() {
		if network == "tcp4" {
			return 0, nil, fmt.Errorf("socks5: IPv6 address %s incompatible with network %s", addr, network)
		}
		a16 := addr.As16()
		out := make([]byte, 16)
		copy(out, a16[:])
		return socks5ATYPIPv6, out, nil
	}
	return 0, nil, fmt.Errorf("socks5: invalid IP address %v", addr)
}

func (d *socks5Dialer) handshake(conn net.Conn, dstATYP byte, dstAddr []byte, dstPort uint16) error {
	// Step 1: RFC 1928 method greeting.
	var greeting []byte
	if d.hasAuth {
		greeting = []byte{socks5Version, 0x02, socks5AuthNone, socks5AuthUserPass}
	} else {
		greeting = []byte{socks5Version, 0x01, socks5AuthNone}
	}
	if err := writeAll(conn, greeting); err != nil {
		return fmt.Errorf("socks5: send greeting: %w", err)
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("socks5: read method selection: %w", err)
	}
	if methodResp[0] != socks5Version {
		return fmt.Errorf("socks5: invalid protocol version 0x%02x in method selection", methodResp[0])
	}

	// Step 2: Authentication method dispatch.
	switch methodResp[1] {
	case socks5AuthNone:
		// No authentication required.
	case socks5AuthUserPass:
		if !d.hasAuth {
			return errors.New("socks5: server selected username/password authentication without credentials offered")
		}
		if err := d.authenticateUserPass(conn); err != nil {
			return err
		}
	case socks5AuthNoAccept:
		return errors.New("socks5: no acceptable authentication methods")
	default:
		return fmt.Errorf("socks5: unsupported authentication method 0x%02x", methodResp[1])
	}

	// Step 3: RFC 1928 CONNECT request.
	reqLen := 4 + len(dstAddr) + 2
	if dstATYP == socks5ATYPDomain {
		reqLen++
	}
	reqBuf := make([]byte, 0, reqLen)
	reqBuf = append(reqBuf, socks5Version, socks5CmdConnect, 0x00, dstATYP)
	if dstATYP == socks5ATYPDomain {
		reqBuf = append(reqBuf, byte(len(dstAddr)))
	}
	reqBuf = append(reqBuf, dstAddr...)
	reqBuf = append(reqBuf, byte(dstPort>>8), byte(dstPort))

	if err := writeAll(conn, reqBuf); err != nil {
		return fmt.Errorf("socks5: send connect request: %w", err)
	}

	// Step 4: RFC 1928 CONNECT reply and exact BND.ADDR + BND.PORT drain.
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5: read connect reply: %w", err)
	}
	if hdr[0] != socks5Version {
		return fmt.Errorf("socks5: invalid protocol version 0x%02x in connect reply", hdr[0])
	}
	if hdr[1] != 0x00 {
		return &socks5ReplyError{code: hdr[1]}
	}
	if hdr[2] != 0x00 {
		return fmt.Errorf("socks5: non-zero reserved byte 0x%02x in connect reply", hdr[2])
	}

	var discard [260]byte
	switch hdr[3] {
	case socks5ATYPIPv4:
		if _, err := io.ReadFull(conn, discard[:6]); err != nil {
			return fmt.Errorf("socks5: read IPv4 bind address: %w", err)
		}
	case socks5ATYPIPv6:
		if _, err := io.ReadFull(conn, discard[:18]); err != nil {
			return fmt.Errorf("socks5: read IPv6 bind address: %w", err)
		}
	case socks5ATYPDomain:
		if _, err := io.ReadFull(conn, discard[:1]); err != nil {
			return fmt.Errorf("socks5: read domain bind length: %w", err)
		}
		alen := int(discard[0])
		if _, err := io.ReadFull(conn, discard[:alen+2]); err != nil {
			return fmt.Errorf("socks5: read domain bind address: %w", err)
		}
	default:
		return fmt.Errorf("socks5: unknown reply address type 0x%02x", hdr[3])
	}

	return nil
}

func (d *socks5Dialer) authenticateUserPass(conn net.Conn) error {
	buf := make([]byte, 0, 3+len(d.username)+len(d.password))
	buf = append(buf, socks5UserPassVersion, byte(len(d.username)))
	buf = append(buf, d.username...)
	buf = append(buf, byte(len(d.password)))
	buf = append(buf, d.password...)

	if err := writeAll(conn, buf); err != nil {
		return fmt.Errorf("socks5: send username/password auth: %w", err)
	}

	var authResp [2]byte
	if _, err := io.ReadFull(conn, authResp[:]); err != nil {
		return fmt.Errorf("socks5: read username/password auth reply: %w", err)
	}
	if authResp[0] != socks5UserPassVersion {
		return fmt.Errorf("socks5: invalid username/password auth version 0x%02x", authResp[0])
	}
	if authResp[1] != 0x00 {
		return fmt.Errorf("socks5: username/password authentication failed (status 0x%02x)", authResp[1])
	}
	return nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func socks5ReplyString(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}
