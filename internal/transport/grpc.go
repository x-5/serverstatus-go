package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"stat_client_go/internal/config"
	"stat_client_go/internal/proto"
)

const (
	grpcReportMethodPath = "/server_status.ServerStatus/Report"
	grpcContentType      = "application/grpc"
	grpcDialTimeout      = 5 * time.Second
	grpcRequestTimeout   = 5 * time.Second
	grpcIdleConnTimeout  = 90 * time.Second
	grpcInitialBufCap    = 1024
	maxGRPCResponseBytes = 1 << 20 // 1 MiB cap protects low-RAM routers
)

// GRPCStatusError represents a non-OK gRPC status returned by the server in either
// HTTP/2 trailing HEADERS or a Trailers-Only initial HEADERS frame.
type GRPCStatusError struct {
	Code    int
	Message string
}

func (e *GRPCStatusError) Error() string {
	name := grpcStatusName(e.Code)
	if e.Message != "" {
		return fmt.Sprintf("grpc status %d (%s): %s", e.Code, name, e.Message)
	}
	return fmt.Sprintf("grpc status %d (%s)", e.Code, name)
}

func grpcStatusName(code int) string {
	switch code {
	case 0:
		return "OK"
	case 1:
		return "CANCELLED"
	case 2:
		return "UNKNOWN"
	case 3:
		return "INVALID_ARGUMENT"
	case 4:
		return "DEADLINE_EXCEEDED"
	case 5:
		return "NOT_FOUND"
	case 6:
		return "ALREADY_EXISTS"
	case 7:
		return "PERMISSION_DENIED"
	case 8:
		return "RESOURCE_EXHAUSTED"
	case 9:
		return "FAILED_PRECONDITION"
	case 10:
		return "ABORTED"
	case 11:
		return "OUT_OF_RANGE"
	case 12:
		return "UNIMPLEMENTED"
	case 13:
		return "INTERNAL"
	case 14:
		return "UNAVAILABLE"
	case 15:
		return "DATA_LOSS"
	case 16:
		return "UNAUTHENTICATED"
	default:
		return "CODE_" + strconv.Itoa(code)
	}
}

// GRPCReporter implements a pure Go 1.24 stdlib HTTP/2 gRPC Unary reporter for
// /server_status.ServerStatus/Report with zero third-party gRPC dependencies.
// Scheme strictly governs transport security:
//   - grpc://  -> HTTP/2 cleartext prior-knowledge (h2c) via Protocols.SetUnencryptedHTTP2(true)
//   - grpcs:// -> HTTP/2 over TLS ALPN "h2" via Protocols.SetHTTP2(true) + BuildTLSConfig
type GRPCReporter struct {
	targetURL  string
	authHeader string
	authMode   string
	userAgent  string
	transport  *http.Transport
	client     *http.Client
	peerIP     peerIPStore
}

func newGRPCReporter(cfg *config.Config, u *url.URL, version string) (*GRPCReporter, error) {
	if cfg == nil || u == nil {
		return nil, errors.New("transport: nil gRPC config or URL")
	}

	var (
		useTLS     bool
		httpScheme string
	)
	switch strings.ToLower(u.Scheme) {
	case "grpc":
		useTLS = false
		httpScheme = "http"
	case "grpcs":
		useTLS = true
		httpScheme = "https"
	default:
		return nil, fmt.Errorf("transport: unsupported gRPC scheme %q", u.Scheme)
	}

	targetURL := (&url.URL{
		Scheme: httpScheme,
		Host:   u.Host,
		Path:   grpcReportMethodPath,
	}).String()

	authHeader := cfg.AuthUser() + "@_@" + cfg.Pass
	if !isValidHeaderValue(authHeader) {
		return nil, errors.New("transport: invalid control character in gRPC authorization credentials")
	}

	serverName, _, _ := strings.Cut(u.Hostname(), "%")

	// Always validate --ca-cert and --mtls cert files fail-fast across both grpc:// and grpcs://.
	var tlsCfg *tls.Config
	if useTLS || cfg.CACert != "" || cfg.MTLS {
		var err error
		tlsCfg, err = BuildTLSConfig(cfg.CACert, cfg.Insecure, cfg.MTLS, cfg.TLSDir, serverName)
		if err != nil {
			return nil, err
		}
	}

	dialer := &net.Dialer{
		Timeout:   grpcDialTimeout,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		DisableCompression:    true,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       grpcIdleConnTimeout,
		TLSHandshakeTimeout:   grpcDialTimeout,
		ResponseHeaderTimeout: grpcRequestTimeout,
		ForceAttemptHTTP2:     true,
	}

	var protos http.Protocols
	if useTLS {
		tlsCfg.NextProtos = []string{"h2"}
		protos.SetHTTP2(true)
		tr.Protocols = &protos
		tr.TLSClientConfig = tlsCfg
	} else {
		protos.SetUnencryptedHTTP2(true)
		tr.Protocols = &protos
		tr.TLSClientConfig = nil
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   grpcRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &GRPCReporter{
		targetURL:  targetURL,
		authHeader: authHeader,
		authMode:   cfg.AuthMode(),
		userAgent:  formatUserAgent(version),
		transport:  tr,
		client:     client,
	}, nil
}

// Report sends a single StatRequest via gRPC Unary POST over HTTP/2 and validates
// protocol version, HTTP status, gRPC status (trailer or Trailers-Only header),
// 5-byte LPM framing, and decoded proto.Response.
// Peer IP is committed to LastPeerIP only after full end-to-end RPC success.
func (r *GRPCReporter) Report(ctx context.Context, req *proto.StatRequest) error {
	if r == nil || r.client == nil {
		return errors.New("transport: gRPC reporter is not initialized")
	}
	if req == nil {
		return proto.ErrNilStatRequest
	}
	if ctx == nil {
		ctx = context.Background()
	}

	buf, err := encodeGRPCRequestFrame(req)
	if err != nil {
		return err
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
		r.targetURL,
		bytes.NewReader(buf),
	)
	if err != nil {
		return fmt.Errorf("grpc report: build request: %w", err)
	}

	httpReq.Header.Set("Content-Type", grpcContentType)
	httpReq.Header.Set("TE", "trailers")
	httpReq.Header.Set("authorization", r.authHeader)
	httpReq.Header.Set("ssr-auth", r.authMode)
	httpReq.Header.Set("User-Agent", r.userAgent)

	resp, err := r.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("grpc report: %w", err)
	}
	defer resp.Body.Close()

	// Always read body to EOF before inspecting resp.Trailer (Go copies HTTP/2 trailers at EOF).
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGRPCResponseBytes+1))
	if err != nil {
		return fmt.Errorf("grpc report: read response body: %w", err)
	}
	if len(body) > maxGRPCResponseBytes {
		return fmt.Errorf("grpc report: response body exceeds limit (%d bytes)", maxGRPCResponseBytes)
	}

	if resp.ProtoMajor != 2 {
		return fmt.Errorf("grpc report: expected HTTP/2 response, got %s", resp.Proto)
	}

	if resp.StatusCode != http.StatusOK {
		if statusErr, ok := parseGRPCStatus(resp.Header, resp.Trailer); ok && statusErr != nil {
			return fmt.Errorf("grpc report: HTTP %d (%w)", resp.StatusCode, statusErr)
		}
		return fmt.Errorf("grpc report: unexpected HTTP status %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	statusErr, hasStatus := parseGRPCStatus(resp.Header, resp.Trailer)
	if !hasStatus {
		return errors.New("grpc report: missing grpc-status header/trailer")
	}
	if statusErr != nil {
		return statusErr
	}

	if len(body) < 5 {
		return fmt.Errorf("grpc report: truncated response frame (%d bytes)", len(body))
	}
	if body[0] != 0x00 {
		return fmt.Errorf("grpc report: unsupported compressed response frame (flag=0x%02x)", body[0])
	}
	frameLen := uint64(binary.BigEndian.Uint32(body[1:5]))
	payload := body[5:]
	if frameLen > uint64(len(payload)) {
		return fmt.Errorf("grpc report: truncated response payload (declared %d bytes, got %d)", frameLen, len(payload))
	}
	if frameLen < uint64(len(payload)) {
		return fmt.Errorf("grpc report: unexpected trailing bytes in unary response (declared %d bytes, got %d)", frameLen, len(payload))
	}

	respMsg, err := proto.DecodeResponse(payload)
	if err != nil {
		return fmt.Errorf("grpc report: decode response: %w", err)
	}
	if respMsg.Code != 0 {
		return fmt.Errorf("grpc report: server returned error code %d: %s", respMsg.Code, respMsg.Message)
	}

	if ipPtr := peerPtr.Load(); ipPtr != nil && len(*ipPtr) > 0 {
		r.peerIP.set(*ipPtr)
	}
	return nil
}

// LastPeerIP returns a defensive copy of the remote peer IP observed on the last successful RPC.
func (r *GRPCReporter) LastPeerIP() net.IP {
	if r == nil {
		return nil
	}
	return r.peerIP.get()
}

// Close closes idle HTTP/2 connections. It is nil-safe and idempotent.
func (r *GRPCReporter) Close() error {
	if r == nil || r.transport == nil {
		return nil
	}
	r.transport.CloseIdleConnections()
	return nil
}

func encodeGRPCRequestFrame(req *proto.StatRequest) ([]byte, error) {
	buf := make([]byte, 5, grpcInitialBufCap)
	buf = proto.AppendStatRequest(buf, req)
	payloadLen := len(buf) - 5
	if uint64(payloadLen) > math.MaxUint32 {
		return nil, fmt.Errorf("grpc report: encoded payload size %d exceeds uint32 frame limit", payloadLen)
	}
	buf[0] = 0x00
	binary.BigEndian.PutUint32(buf[1:5], uint32(payloadLen))
	return buf, nil
}

func parseGRPCStatus(header, trailer http.Header) (error, bool) {
	statusStr := trailer.Get("Grpc-Status")
	rawMsg := trailer.Get("Grpc-Message")
	if statusStr == "" {
		statusStr = header.Get("Grpc-Status")
		if rawMsg == "" {
			rawMsg = header.Get("Grpc-Message")
		}
	}
	if statusStr == "" {
		return nil, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(statusStr))
	if err != nil {
		return fmt.Errorf("grpc report: invalid grpc-status %q", statusStr), true
	}
	if code != 0 {
		return &GRPCStatusError{
			Code:    code,
			Message: unescapeGRPCMessage(rawMsg),
		}, true
	}
	return nil, true
}

func unescapeGRPCMessage(raw string) string {
	if raw == "" {
		return ""
	}
	// gRPC uses RFC 3986 percent-encoding (not form encoding): '+' remains literal '+'.
	if decoded, err := url.PathUnescape(raw); err == nil {
		return decoded
	}
	return raw
}
