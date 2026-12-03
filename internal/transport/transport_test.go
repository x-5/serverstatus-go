package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"stat_client_go/internal/config"
	"stat_client_go/internal/proto"
)

// --- Shared Pure-Go Certificate Generation & Test Fixtures ---

type testPKI struct {
	dir           string
	caPath        string
	serverCert    string
	serverKey     string
	clientCert    string
	clientKey     string
	caPool        *x509.CertPool
	serverTLSCert tls.Certificate
	clientTLSCert tls.Certificate
	caPEM         []byte
}

func generateTestPKI(t *testing.T, cnPrefix string) *testPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cnPrefix + "-ca"},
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
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	writeKeyAndCert := func(serial int64, cn string, eku x509.ExtKeyUsage, dnsNames []string, ips []net.IP, certFile, keyFile string) (tls.Certificate, string, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate %s key: %v", cn, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     dnsNames,
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create %s cert: %v", cn, err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("marshal %s key: %v", cn, err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

		cp := filepath.Join(dir, certFile)
		kp := filepath.Join(dir, keyFile)
		if err := os.WriteFile(cp, certPEM, 0o600); err != nil {
			t.Fatalf("write %s: %v", cp, err)
		}
		if err := os.WriteFile(kp, keyPEM, 0o600); err != nil {
			t.Fatalf("write %s: %v", kp, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("load %s keypair: %v", cn, err)
		}
		return pair, cp, kp
	}

	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	srvPair, srvCertPath, srvKeyPath := writeKeyAndCert(
		2,
		cnPrefix+"-server",
		x509.ExtKeyUsageServerAuth,
		[]string{"localhost", "ssr.server"},
		[]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		"server.pem",
		"server.key",
	)
	cliPair, cliCertPath, cliKeyPath := writeKeyAndCert(
		3,
		cnPrefix+"-client",
		x509.ExtKeyUsageClientAuth,
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		"client.pem",
		"client.key",
	)

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("append CA cert to pool failed")
	}

	return &testPKI{
		dir:           dir,
		caPath:        caPath,
		serverCert:    srvCertPath,
		serverKey:     srvKeyPath,
		clientCert:    cliCertPath,
		clientKey:     cliKeyPath,
		caPool:        pool,
		serverTLSCert: srvPair,
		clientTLSCert: cliPair,
		caPEM:         caPEM,
	}
}

func sampleStatRequest(name, gid, alias string) *proto.StatRequest {
	return &proto.StatRequest{
		Name:        name,
		Version:     "v1.0.0-test",
		LatestTS:    uint64(time.Now().Unix()),
		Frame:       "data",
		Online4:     true,
		Online6:     false,
		Uptime:      3661,
		Load1:       0.25,
		Load5:       0.5,
		Load15:      0.75,
		TCP:         12,
		UDP:         3,
		Process:     45,
		Thread:      90,
		NetworkRx:   1024,
		NetworkTx:   2048,
		NetworkIn:   100000,
		NetworkOut:  200000,
		CPU:         12.5,
		MemoryTotal: 65536,
		MemoryUsed:  24576,
		SwapTotal:   0,
		SwapUsed:    0,
		HDDTotal:    16,
		HDDUsed:     8,
		GID:         gid,
		Alias:       alias,
		Weight:      10,
		Type:        "router",
		Location:    "CN",
		Notify:      true,
		SI:          false,
		SysInfo: &proto.SysInfo{
			Name:          name,
			Version:       "v1.0.0-test",
			OSName:        "linux",
			OSArch:        "mipsle",
			OSFamily:      "unix",
			OSRelease:     "OpenWrt 23.05",
			KernelVersion: "5.15.134",
			CPUNum:        1,
			CPUBrand:      "MIPS 24KEc V5.0",
			CPUVenderID:   "MediaTek MT7620A",
			HostName:      "mt7620-test",
		},
		Disks: []proto.DiskInfo{
			{
				Name:       "/dev/mtdblock6",
				MountPoint: "/overlay",
				FileSystem: "jffs2",
				Total:      16 * 1024 * 1024,
				Used:       4 * 1024 * 1024,
				Free:       12 * 1024 * 1024,
			},
		},
	}
}

func makeGRPCResponseFrame(code int32, msg string) []byte {
	var payload []byte
	if code != 0 {
		payload = append(payload, 0x08) // field 1 varint
		var v [10]byte
		n := binary.PutUvarint(v[:], uint64(int64(code)))
		payload = append(payload, v[:n]...)
	}
	if msg != "" {
		payload = append(payload, 0x12) // field 2 bytes
		var v [10]byte
		n := binary.PutUvarint(v[:], uint64(len(msg)))
		payload = append(payload, v[:n]...)
		payload = append(payload, msg...)
	}
	frame := make([]byte, 5+len(payload))
	frame[0] = 0x00
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)
	return frame
}

func reserveTCPPort(t *testing.T, network, addr string) int {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("reserveTCPPort(%s, %s): %v", network, addr, err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// --- 1. NewReporter Fail-Fast Validation Matrix ---

func TestNewReporterValidationMatrix(t *testing.T) {
	pki := generateTestPKI(t, "val")
	pkiOther := generateTestPKI(t, "other")

	if _, err := NewReporter(nil, "1.0"); err == nil {
		t.Fatal("expected error for nil config")
	}

	invalidAddrs := []string{
		"",
		"   ",
		"http://127.0.0.1:8080/report\n",
		"http://127.0.0.1:8080/rep ort",
		"ftp://127.0.0.1:8080/report",
		"ws://127.0.0.1:8080/report",
		"socks5://127.0.0.1:1080",
		"http:127.0.0.1:8080/report",
		"http:///report",
		"http://127.0.0.1:/report",
		"http://127.0.0.1:0/report",
		"http://127.0.0.1:65536/report",
		"http://::1:8080/report",
		"http://[not-ipv6]:8080/report",
		"http://[::1]abc:8080/report",
		"grpc://[fe80::1%25bad!zone]:9394",
		"http://bad$host:8080/report",
	}
	for _, addr := range invalidAddrs {
		_, err := NewReporter(&config.Config{Addr: addr, User: "h1", Pass: "p1"}, "1.0")
		if err == nil {
			t.Errorf("NewReporter(addr=%q): expected error, got nil", addr)
		}
	}

	schemes := []string{
		"http://127.0.0.1:8080/report",
		"https://127.0.0.1:8443/report",
		"grpc://127.0.0.1:9394",
		"grpcs://127.0.0.1:9394",
	}

	invalidProxies := []string{
		"   ",
		"http://127.0.0.1:8888\r\n",
		"http://127.0.0.1:8888 bad",
		"ftp://127.0.0.1:8888",
		"socks4://127.0.0.1:1080",
		"socks5:///nohost",
		"socks5://127.0.0.1:0",
		"socks5://127.0.0.1:65536",
		"http://127.0.0.1:8888/extra-path",
		"http://127.0.0.1:8888?q=1",
		"http://127.0.0.1:8888/?",
		"http://127.0.0.1:8888?",
		"socks5://127.0.0.1:1080?",
		"socks5://@127.0.0.1:1080",
		"socks5://:pass@127.0.0.1:1080",
		"socks5://" + strings.Repeat("u", 256) + ":p@127.0.0.1:1080",
		"socks5://u:" + strings.Repeat("p", 256) + "@127.0.0.1:1080",
	}
	for _, addr := range schemes {
		for _, proxy := range invalidProxies {
			_, err := NewReporter(&config.Config{Addr: addr, User: "h1", Pass: "p1", Proxy: proxy}, "1.0")
			if err == nil {
				t.Errorf("NewReporter(addr=%q, proxy=%q): expected error, got nil", addr, proxy)
			}
		}
	}

	// Bad --ca-cert files must fail fast across ALL 4 schemes, even with Insecure: true.
	emptyFile := filepath.Join(t.TempDir(), "empty.pem")
	_ = os.WriteFile(emptyFile, []byte("   \n"), 0o600)
	corruptFile := filepath.Join(t.TempDir(), "corrupt.pem")
	_ = os.WriteFile(corruptFile, []byte("not a pem certificate"), 0o600)
	dirPath := t.TempDir()

	badCACerts := []string{
		"   ",
		filepath.Join(t.TempDir(), "does-not-exist.pem"),
		dirPath,
		emptyFile,
		corruptFile,
		pki.clientKey, // private key PEM with zero certificates
	}
	for _, addr := range schemes {
		for _, ca := range badCACerts {
			for _, insecure := range []bool{false, true} {
				_, err := NewReporter(&config.Config{
					Addr:     addr,
					User:     "h1",
					Pass:     "p1",
					CACert:   ca,
					Insecure: insecure,
				}, "1.0")
				if err == nil {
					t.Errorf("NewReporter(addr=%q, ca=%q, insecure=%v): expected fail-fast error", addr, ca, insecure)
				}
			}
		}
	}

	// Bad --mtls directories must fail fast across ALL 4 schemes.
	makePartialDir := func(includeCA, includeCert, includeKey, mismatchKey bool) string {
		d := t.TempDir()
		if includeCA {
			b, _ := os.ReadFile(pki.caPath)
			_ = os.WriteFile(filepath.Join(d, "ca.pem"), b, 0o600)
		}
		if includeCert {
			b, _ := os.ReadFile(pki.clientCert)
			_ = os.WriteFile(filepath.Join(d, "client.pem"), b, 0o600)
		}
		if includeKey {
			src := pki.clientKey
			if mismatchKey {
				src = pkiOther.clientKey
			}
			b, _ := os.ReadFile(src)
			_ = os.WriteFile(filepath.Join(d, "client.key"), b, 0o600)
		}
		return d
	}

	badMTLSDirs := []string{
		"",
		"   ",
		filepath.Join(t.TempDir(), "missing-tls-dir"),
		makePartialDir(false, true, true, false), // missing ca.pem
		makePartialDir(true, false, true, false), // missing client.pem
		makePartialDir(true, true, false, false), // missing client.key
		makePartialDir(true, true, true, true),   // mismatched client cert/key
	}
	for _, addr := range schemes {
		for _, d := range badMTLSDirs {
			_, err := NewReporter(&config.Config{
				Addr:   addr,
				User:   "h1",
				Pass:   "p1",
				MTLS:   true,
				TLSDir: d,
			}, "1.0")
			if err == nil {
				t.Errorf("NewReporter(addr=%q, mtls=true, tlsDir=%q): expected fail-fast error", addr, d)
			}
		}
	}

	// Control characters in gRPC credentials must fail fast.
	for _, bad := range []struct{ user, gid, pass string }{
		{"bad\ruser", "", "p1"},
		{"bad\nuser", "", "p1"},
		{"h1", "", "bad\x00pass"},
		{"h1", "bad\x7fgid", "p1"},
	} {
		_, err := NewReporter(&config.Config{
			Addr: "grpc://127.0.0.1:9394",
			User: bad.user,
			GID:  bad.gid,
			Pass: bad.pass,
		}, "1.0")
		if err == nil {
			t.Errorf("expected control-char gRPC credential error for %+v", bad)
		}
	}

	// Uppercase schemes normalize cleanly and dispatch to expected types.
	for _, tc := range []struct {
		addr     string
		wantGRPC bool
	}{
		{"HTTP://127.0.0.1:8080/report", false},
		{"HTTPS://127.0.0.1:8443/report", false},
		{"GRPC://127.0.0.1:9394", true},
		{"GRPCS://127.0.0.1:9394", true},
		{"grpc://[::1]:9394", true},
		{"grpcs://example.com", true},
	} {
		rep, err := NewReporter(&config.Config{Addr: tc.addr, User: "h1", Pass: "p1"}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter(%q) unexpected error: %v", tc.addr, err)
		}
		_, isGRPC := rep.(*GRPCReporter)
		if isGRPC != tc.wantGRPC {
			t.Errorf("NewReporter(%q): isGRPC=%v, want %v", tc.addr, isGRPC, tc.wantGRPC)
		}
		_ = rep.Close()
	}
}

// --- 2. BuildTLSConfig Unit & Real TLS/mTLS Handshake Tests ---

func TestBuildTLSConfigUnitAndHandshakes(t *testing.T) {
	pki1 := generateTestPKI(t, "tls1")
	pki2 := generateTestPKI(t, "tls2")

	// Default: RootCAs MUST remain nil so OS roots / Router Edition fallback CA work automatically.
	defCfg, err := BuildTLSConfig("", false, false, "", "")
	if err != nil {
		t.Fatalf("BuildTLSConfig default: %v", err)
	}
	if defCfg.RootCAs != nil {
		t.Fatal("expected RootCAs == nil when caCertPath==\"\" && !mtls")
	}
	if defCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion=%x, want TLS 1.2", defCfg.MinVersion)
	}
	if defCfg.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=false")
	}

	// ServerName normalization (DNS, IPv4, bracketed IPv6, zoned IPv6).
	snCases := []struct{ in, want string }{
		{"", ""},
		{"  localhost  ", "localhost"},
		{"127.0.0.1", "127.0.0.1"},
		{"[::1]", "::1"},
		{"[fe80::1%eth0]", "fe80::1"},
		{"fe80::1%eth0", "fe80::1"},
	}
	for _, tc := range snCases {
		c, err := BuildTLSConfig("", true, false, "", tc.in)
		if err != nil {
			t.Fatalf("BuildTLSConfig(serverName=%q): %v", tc.in, err)
		}
		if c.ServerName != tc.want {
			t.Errorf("ServerName(%q) = %q, want %q", tc.in, c.ServerName, tc.want)
		}
		if !c.InsecureSkipVerify {
			t.Errorf("expected InsecureSkipVerify=true")
		}
	}

	// Bare-router simulation: broken SSL_CERT_FILE/SSL_CERT_DIR still works with custom --ca-cert.
	t.Run("BareRouterCustomCA", func(t *testing.T) {
		t.Setenv("SSL_CERT_FILE", "/nonexistent/ca.crt")
		t.Setenv("SSL_CERT_DIR", "/nonexistent/certs")
		c, err := BuildTLSConfig(pki1.caPath, false, false, "", "")
		if err != nil {
			t.Fatalf("BuildTLSConfig under bare router env: %v", err)
		}
		if c.RootCAs == nil {
			t.Fatal("expected non-nil RootCAs")
		}
	})

	// Multi-cert CA bundle with comments + real HTTPS server verification.
	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")
	bundleBytes := append([]byte("# Comment line 1\n"), pki1.caPEM...)
	bundleBytes = append(bundleBytes, []byte("\n# Second CA\n")...)
	bundleBytes = append(bundleBytes, pki2.caPEM...)
	if err := os.WriteFile(bundlePath, bundleBytes, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki1.serverTLSCert}}
	srv.StartTLS()
	defer srv.Close()

	// Rejected without CA & without --insecure.
	repReject, err := NewReporter(&config.Config{Addr: srv.URL, User: "h1", Pass: "p1"}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter: %v", err)
	}
	defer repReject.Close()
	if err := repReject.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
		t.Fatal("expected TLS verification failure against self-signed cert")
	}
	if repReject.LastPeerIP() != nil {
		t.Fatalf("expected nil LastPeerIP after TLS failure, got %v", repReject.LastPeerIP())
	}

	// Accepted with custom multi-cert CA bundle.
	repCA, err := NewReporter(&config.Config{Addr: srv.URL, User: "h1", Pass: "p1", CACert: bundlePath}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter with CA bundle: %v", err)
	}
	defer repCA.Close()
	if err := repCA.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("Report with CA bundle failed: %v", err)
	}

	// Accepted with --insecure.
	repInsec, err := NewReporter(&config.Config{Addr: srv.URL, User: "h1", Pass: "p1", Insecure: true}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter insecure: %v", err)
	}
	defer repInsec.Close()
	if err := repInsec.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("Report with --insecure failed: %v", err)
	}

	// Real mTLS HTTPS server + combined --ca-cert & --mtls trusting BOTH CAs.
	mtlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	mtlsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki1.serverTLSCert},
		ClientCAs:    pki1.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	mtlsSrv.StartTLS()
	defer mtlsSrv.Close()

	// Without client cert -> fails and LastPeerIP stays nil.
	repNoClient, err := NewReporter(&config.Config{Addr: mtlsSrv.URL, User: "h1", Pass: "p1", CACert: pki1.caPath}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter no client cert: %v", err)
	}
	defer repNoClient.Close()
	if err := repNoClient.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
		t.Fatal("expected mTLS failure without client cert")
	}
	if repNoClient.LastPeerIP() != nil {
		t.Fatalf("expected nil LastPeerIP after TLS 1.3 mTLS alert, got %v", repNoClient.LastPeerIP())
	}

	// With valid mTLS + extra --ca-cert from pki2 -> succeeds against BOTH pki1 mTLS server and pki2 server.
	repMTLS, err := NewReporter(&config.Config{
		Addr:   mtlsSrv.URL,
		User:   "h1",
		Pass:   "p1",
		MTLS:   true,
		TLSDir: pki1.dir,
		CACert: pki2.caPath,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter mTLS+CA: %v", err)
	}
	defer repMTLS.Close()
	if err := repMTLS.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("mTLS report failed: %v", err)
	}
	if got := repMTLS.LastPeerIP(); !got.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("LastPeerIP=%v, want 127.0.0.1", got)
	}

	// Verify BuildHTTPClient clones caller's *tls.Config.
	callerTLS, err := BuildTLSConfig(pki1.caPath, false, false, "", "")
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	hc, err := BuildHTTPClient("", "", callerTLS, 2*time.Second)
	if err != nil {
		t.Fatalf("BuildHTTPClient: %v", err)
	}
	defer hc.CloseIdleConnections()
	callerTLS.InsecureSkipVerify = true
	callerTLS.ServerName = "mutated.invalid"
	tr := hc.Transport.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != "" {
		t.Fatal("BuildHTTPClient did not clone caller *tls.Config")
	}
}

// --- 3. Exhaustive noProxyMatcher Unit Table ---

func TestNoProxyMatcher(t *testing.T) {
	cases := []struct {
		spec   string
		target string
		want   bool
	}{
		{"", "http://127.0.0.1:8080/report", false},
		{"   ", "http://localhost:8080/report", false},
		{"*", "http://anything.example.com:9999/report", true},
		{" , EXAMPLE.COM , ", "http://example.com/report", true},
		{"example.com", "http://sub.example.com/report", true},
		{"example.com", "http://a.b.example.com./report", true},
		{"example.com", "http://notexample.com/report", false},
		{".example.com", "http://sub.example.com/report", true},
		{".example.com", "http://example.com/report", false},
		{"*.example.com", "http://sub.example.com/report", true},
		{"*.example.com", "http://example.com/report", false},
		{"example.com:80", "http://example.com/report", true},
		{"example.com:443", "https://example.com/report", true},
		{"example.com:80", "http://example.com:8080/report", false},
		{"127.0.0.1", "http://127.0.0.1:8080/report", true},
		{"127.0.0.1:8080", "http://127.0.0.1:8080/report", true},
		{"127.0.0.1:8080", "http://127.0.0.1:9090/report", false},
		{"127.0.0.0/8,10.0.0.0/8", "http://127.0.0.2:8080/report", true},
		{"127.0.0.0/8,10.0.0.0/8", "http://10.20.30.40/report", true},
		{"127.0.0.0/8,10.0.0.0/8", "http://192.168.1.1/report", false},
		{"::1", "http://[::1]:8080/report", true},
		{"[::1]", "http://[::1]:8080/report", true},
		{"[::1]:8080", "http://[::1]:8080/report", true},
		{"[::1]:8080", "http://[::1]:9090/report", false},
		{"::1/128,2001:db8::/32", "http://[2001:db8::42]:8080/report", true},
		{"[fe80::1%eth0]", "http://[fe80::1%25eth0]:8080/report", true},
		{"127.0.0.1", "http://[::ffff:127.0.0.1]:8080/report", true},
		{"127.0.0.0/8", "http://[::ffff:127.0.0.1]:8080/report", true},
		{"[bad,.,127.0.0.1", "http://127.0.0.1:8080/report", true},
		{"localhost", "http://127.0.0.1:8080/report", false},
	}

	for _, tc := range cases {
		m := newNoProxyMatcher(tc.spec)
		u, err := url.Parse(tc.target)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.target, err)
		}
		if got := m.matchesURL(u); got != tc.want {
			t.Errorf("noProxy(%q).matchesURL(%q) = %v, want %v", tc.spec, tc.target, got, tc.want)
		}
	}

	// Verify matchesAddr on bracketed IPv6 and host:port.
	m := newNoProxyMatcher("[::1]:8080,10.0.0.0/8")
	if !m.matchesAddr("[::1]:8080") || m.matchesAddr("[::1]:9090") || !m.matchesAddr("10.1.2.3:443") {
		t.Fatal("matchesAddr failed expected IPv6/CIDR assertions")
	}
}

// --- 4. Pure-Go SOCKS5 Protocol, socks5 vs socks5h, Fault Injection & Cancellation ---

type mockSOCKS5Opts struct {
	requireUser   string
	requirePass   string
	replyATYP     byte
	forceTarget   string // if non-empty, proxy dials this addr instead of requested addr
	onConnect     func(atyp byte, addr string, port uint16)
	replyOverride func(atyp byte, addr string, port uint16) byte // non-zero sends RFC 1928 REP failure without dialing
}

func startMockSOCKS5Server(t *testing.T, opts mockSOCKS5Opts) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	var hits atomic.Int64
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go handleMockSOCKS5Conn(c, opts)
		}
	}()
	return ln.Addr().String(), &hits
}

func handleMockSOCKS5Conn(c net.Conn, opts mockSOCKS5Opts) {
	defer c.Close()

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	if opts.requireUser != "" {
		hasUP := false
		for _, m := range methods {
			if m == 0x02 {
				hasUP = true
			}
		}
		if !hasUP {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})

		var uh [2]byte
		if _, err := io.ReadFull(c, uh[:]); err != nil || uh[0] != 0x01 {
			return
		}
		ubuf := make([]byte, uh[1])
		if _, err := io.ReadFull(c, ubuf); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return
		}
		pbuf := make([]byte, pl[0])
		if _, err := io.ReadFull(c, pbuf); err != nil {
			return
		}
		if string(ubuf) != opts.requireUser || string(pbuf) != opts.requirePass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	if opts.onConnect != nil {
		opts.onConnect(reqHdr[3], host, port)
	}
	if opts.replyOverride != nil {
		if rep := opts.replyOverride(reqHdr[3], host, port); rep != 0 {
			_, _ = c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
	}

	dialTarget := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	if opts.forceTarget != "" {
		dialTarget = opts.forceTarget
	}
	upstream, err := net.DialTimeout("tcp", dialTarget, 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	// Send configurable BND.ATYP reply (IPv4 / IPv6 / domain) to verify exact drain.
	switch opts.replyATYP {
	case 0x04:
		reply := make([]byte, 4+16+2)
		reply[0], reply[1], reply[2], reply[3] = 0x05, 0x00, 0x00, 0x04
		copy(reply[4:20], net.IPv6loopback.To16())
		reply[20], reply[21] = 0x1F, 0x90
		_, _ = c.Write(reply)
	case 0x03:
		dom := "proxy.bnd.local"
		reply := make([]byte, 0, 4+1+len(dom)+2)
		reply = append(reply, 0x05, 0x00, 0x00, 0x03, byte(len(dom)))
		reply = append(reply, dom...)
		reply = append(reply, 0x1F, 0x90)
		_, _ = c.Write(reply)
	default:
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, c)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, upstream)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func TestSOCKS5DialerProtocolAndSemantics(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Verify all 3 BND.ATYP reply formats (IPv4, IPv6, domain) + no-auth + user/pass + empty pass.
	for _, tc := range []struct {
		name      string
		proxyURL  string
		reqUser   string
		reqPass   string
		replyATYP byte
	}{
		{"NoAuth_IPv4Reply", "socks5://HOST", "", "", 0x01},
		{"UserPass_IPv6Reply", "socks5://alice%40dom:s3cr%3At@HOST", "alice@dom", "s3cr:t", 0x04},
		{"EmptyPass_DomainReply", "socks5://alice:@HOST", "alice", "", 0x03},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotATYP atomic.Uint32
			proxyAddr, _ := startMockSOCKS5Server(t, mockSOCKS5Opts{
				requireUser: tc.reqUser,
				requirePass: tc.reqPass,
				replyATYP:   tc.replyATYP,
				onConnect: func(atyp byte, addr string, port uint16) {
					gotATYP.Store(uint32(atyp))
				},
			})
			parsed, err := parseProxyURL(strings.Replace(tc.proxyURL, "HOST", proxyAddr, 1))
			if err != nil {
				t.Fatalf("parseProxyURL: %v", err)
			}
			d := newSOCKS5Dialer(parsed, nil)
			conn, err := d.DialContext(context.Background(), "tcp", echoLn.Addr().String())
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer conn.Close()

			const msg = "hello-socks5-framing-check"
			if _, err := conn.Write([]byte(msg)); err != nil {
				t.Fatalf("write: %v", err)
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if string(buf) != msg {
				t.Fatalf("echo mismatch: got %q, want %q", string(buf), msg)
			}
			if gotATYP.Load() != 0x01 {
				t.Fatalf("expected ATYP=0x01 for literal IPv4, got 0x%02x", gotATYP.Load())
			}
		})
	}

	// Verify socks5:// (local DNS -> ATYP=0x01/0x04, fails on DNS error without dialing proxy)
	// vs socks5h:// (ZERO local DNS -> ATYP=0x03).
	t.Run("SOCKS5_vs_SOCKS5H_DNS", func(t *testing.T) {
		var mu sync.Mutex
		var seenATYP byte
		var seenAddr string
		proxyAddr, hits := startMockSOCKS5Server(t, mockSOCKS5Opts{
			forceTarget: echoLn.Addr().String(),
			onConnect: func(atyp byte, addr string, port uint16) {
				mu.Lock()
				seenATYP = atyp
				seenAddr = addr
				mu.Unlock()
			},
		})

		// socks5:// local DNS success -> sends ATYP=0x01.
		p5, _ := parseProxyURL("socks5://" + proxyAddr)
		d5 := newSOCKS5Dialer(p5, nil)
		var lookupCalls atomic.Int32
		d5.lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			lookupCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		c, err := d5.DialContext(context.Background(), "tcp", "local-resolved.example:8080")
		if err != nil {
			t.Fatalf("socks5:// local resolve dial failed: %v", err)
		}
		_ = c.Close()
		if lookupCalls.Load() != 1 {
			t.Fatalf("expected 1 local DNS lookup, got %d", lookupCalls.Load())
		}
		mu.Lock()
		if seenATYP != 0x01 || seenAddr != "127.0.0.1" {
			t.Fatalf("socks5:// sent atyp=0x%02x addr=%q, want 0x01/127.0.0.1", seenATYP, seenAddr)
		}
		mu.Unlock()

		// socks5:// local DNS error -> fails BEFORE dialing proxy!
		hitsBefore := hits.Load()
		d5.lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return nil, errors.New("nxdomain")
		}
		if _, err := d5.DialContext(context.Background(), "tcp", "missing.invalid:8080"); err == nil {
			t.Fatal("expected socks5:// local DNS error")
		}
		if hits.Load() != hitsBefore {
			t.Fatal("socks5:// dialed proxy despite local DNS failure")
		}

		// socks5h:// NEVER calls local DNS -> sends ATYP=0x03.
		p5h, _ := parseProxyURL("socks5h://" + proxyAddr)
		d5h := newSOCKS5Dialer(p5h, nil)
		d5h.lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			t.Error("socks5h:// MUST NOT call local DNS resolver")
			return nil, errors.New("unexpected local DNS call")
		}
		c2, err := d5h.DialContext(context.Background(), "tcp", "proxy-only.invalid:8080")
		if err != nil {
			t.Fatalf("socks5h:// dial failed: %v", err)
		}
		_ = c2.Close()
		mu.Lock()
		if seenATYP != 0x03 || seenAddr != "proxy-only.invalid" {
			t.Fatalf("socks5h:// sent atyp=0x%02x addr=%q, want 0x03/proxy-only.invalid", seenATYP, seenAddr)
		}
		mu.Unlock()

		// Literal IPv6 target sends ATYP=0x04 under both socks5:// and socks5h://,
		// and socks5:// local DNS resolving IPv6 sends ATYP=0x04.
		d5.lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("::1")}, nil
		}
		c3, err := d5.DialContext(context.Background(), "tcp", "v6-resolved.example:8080")
		if err != nil {
			t.Fatalf("socks5:// IPv6 local resolve dial failed: %v", err)
		}
		_ = c3.Close()
		mu.Lock()
		if seenATYP != 0x04 || seenAddr != "::1" {
			t.Fatalf("socks5:// IPv6 sent atyp=0x%02x addr=%q, want 0x04/::1", seenATYP, seenAddr)
		}
		mu.Unlock()

		c4, err := d5h.DialContext(context.Background(), "tcp", "[::1]:8080")
		if err != nil {
			t.Fatalf("socks5h:// literal IPv6 dial failed: %v", err)
		}
		_ = c4.Close()
		mu.Lock()
		if seenATYP != 0x04 || seenAddr != "::1" {
			t.Fatalf("socks5h:// literal IPv6 sent atyp=0x%02x addr=%q, want 0x04/::1", seenATYP, seenAddr)
		}
		mu.Unlock()
	})

	// Fault injection matrix for malformed SOCKS5 server replies.
	t.Run("FaultInjectionReplies", func(t *testing.T) {
		faults := []struct {
			name    string
			hasAuth bool
			respond func(c net.Conn)
			wantSub string
		}{
			{"BadGreetingVersion", false, func(c net.Conn) {
				var b [3]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x04, 0x00})
			}, "invalid protocol version"},
			{"NoAcceptableMethod", false, func(c net.Conn) {
				var b [3]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05, 0xFF})
			}, "no acceptable authentication"},
			{"UnsolicitedUserPass", false, func(c net.Conn) {
				var b [3]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05, 0x02})
			}, "without credentials offered"},
			{"BadAuthVersion", true, func(c net.Conn) {
				var b [4]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05, 0x02})
				_, _ = c.Read(make([]byte, 64))
				_, _ = c.Write([]byte{0x05, 0x00})
			}, "invalid username/password auth version"},
			{"AuthRejected", true, func(c net.Conn) {
				var b [4]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05, 0x02})
				_, _ = c.Read(make([]byte, 64))
				_, _ = c.Write([]byte{0x01, 0x01})
			}, "authentication failed"},
			{"ConnectRefused0x05", false, func(c net.Conn) {
				var b [3]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05, 0x00})
				_, _ = c.Read(make([]byte, 64))
				_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}, "connection refused"},
			{"ConnectUnknown0x99", false, func(c net.Conn) {
				var b [3]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05, 0x00})
				_, _ = c.Read(make([]byte, 64))
				_, _ = c.Write([]byte{0x05, 0x99, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			}, "unknown error"},
			{"NonZeroRSV", false, func(c net.Conn) {
				var b [3]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05, 0x00})
				_, _ = c.Read(make([]byte, 64))
				_, _ = c.Write([]byte{0x05, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0, 0})
			}, "non-zero reserved"},
			{"UnknownReplyATYP", false, func(c net.Conn) {
				var b [3]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05, 0x00})
				_, _ = c.Read(make([]byte, 64))
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x09})
			}, "unknown reply address type"},
			{"TruncatedEOF", false, func(c net.Conn) {
				var b [3]byte
				_, _ = io.ReadFull(c, b[:])
				_, _ = c.Write([]byte{0x05})
			}, "read method selection"},
		}

		for _, tc := range faults {
			t.Run(tc.name, func(t *testing.T) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen: %v", err)
				}
				defer ln.Close()
				go func() {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					tc.respond(c)
				}()

				u := "socks5://" + ln.Addr().String()
				if tc.hasAuth {
					u = "socks5://u:p@" + ln.Addr().String()
				}
				p, _ := parseProxyURL(u)
				d := newSOCKS5Dialer(p, nil)
				_, err = d.DialContext(context.Background(), "tcp", "127.0.0.1:80")
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("got err=%v, want substring %q", err, tc.wantSub)
				}
			})
		}

		// All RFC 1928 reply strings 0x01..0x08 verified non-empty.
		for code := byte(0x01); code <= 0x08; code++ {
			if s := socks5ReplyString(code); s == "" || s == "unknown error" {
				t.Errorf("unexpected reply string for 0x%02x: %q", code, s)
			}
		}

		// Oversized hostname > 255 bytes on socks5h:// fails fast.
		p, _ := parseProxyURL("socks5h://127.0.0.1:1080")
		d := newSOCKS5Dialer(p, nil)
		if _, err := d.DialContext(context.Background(), "tcp", strings.Repeat("a", 256)+":80"); err == nil {
			t.Fatal("expected error for >255B socks5h hostname")
		}
	})

	// Mid-handshake cancellation & deadline timeout against stalling SOCKS5 server.
	t.Run("MidHandshakeCancelAndTimeout", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen stalling socks5: %v", err)
		}
		defer ln.Close()
		stallDone := make(chan struct{})
		defer close(stallDone)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					<-stallDone
				}(c)
			}
		}()

		p, _ := parseProxyURL("socks5://" + ln.Addr().String())
		d := newSOCKS5Dialer(p, nil)

		// Cancel mid-handshake.
		ctxCancel, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(40 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		_, err = d.DialContext(ctxCancel, "tcp", "127.0.0.1:80")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("cancel took too long: %v", time.Since(start))
		}

		// Deadline timeout mid-handshake.
		ctxTimeout, cancelT := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancelT()
		_, err = d.DialContext(ctxTimeout, "tcp", "127.0.0.1:80")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})
}

func TestSOCKS5MultiIPFallbackAndNonRetry(t *testing.T) {
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ipv4 echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	_, echoPort, _ := net.SplitHostPort(echoLn.Addr().String())

	type attempt struct {
		atyp byte
		addr string
	}

	// 1. Mock lookupNetIP returning [::1, ::1, 127.0.0.1] to an IPv4-only server via socks5://
	// verifies deduplication, order preservation (ATYP=0x04 ::1 first -> REP=0x05), and fallback
	// to ATYP=0x01 127.0.0.1. Also verifies fallback on REP=0x08 (address type not supported).
	for _, tc := range []struct {
		name     string
		v6RepErr byte
	}{
		{"FallbackOnREP05_ConnectionRefused", 0x05},
		{"FallbackOnREP08_AddrTypeUnsupported", 0x08},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var attempts []attempt
			proxyAddr, hits := startMockSOCKS5Server(t, mockSOCKS5Opts{
				onConnect: func(atyp byte, addr string, port uint16) {
					mu.Lock()
					attempts = append(attempts, attempt{atyp: atyp, addr: addr})
					mu.Unlock()
				},
				replyOverride: func(atyp byte, addr string, port uint16) byte {
					if atyp == socks5ATYPIPv6 {
						return tc.v6RepErr
					}
					return 0
				},
			})

			p, err := parseProxyURL("socks5://" + proxyAddr)
			if err != nil {
				t.Fatalf("parseProxyURL: %v", err)
			}
			d := newSOCKS5Dialer(p, nil)
			d.lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{
					netip.MustParseAddr("::1"),
					netip.MustParseAddr("::1"), // duplicate must be deduplicated
					netip.MustParseAddr("127.0.0.1"),
				}, nil
			}

			conn, err := d.DialContext(context.Background(), "tcp", "dualstack.example:"+echoPort)
			if err != nil {
				t.Fatalf("DialContext multi-IP fallback failed: %v", err)
			}
			defer conn.Close()

			const payload = "multi-ip-fallback-ok"
			if _, err := conn.Write([]byte(payload)); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if string(got) != payload {
				t.Fatalf("echo=%q, want %q", string(got), payload)
			}

			mu.Lock()
			defer mu.Unlock()
			if len(attempts) != 2 ||
				attempts[0].atyp != socks5ATYPIPv6 || attempts[0].addr != "::1" ||
				attempts[1].atyp != socks5ATYPIPv4 || attempts[1].addr != "127.0.0.1" {
				t.Fatalf("unexpected CONNECT attempt sequence: %+v (want ::1 then 127.0.0.1)", attempts)
			}
			if hits.Load() != 2 {
				t.Fatalf("proxy hits=%d, want 2", hits.Load())
			}
		})
	}

	// 2. Live http://localhost:<ipv4-port>/report through real socks5:// proxy succeeds
	// even on dual-stack hosts where /etc/hosts resolves localhost to [::1, 127.0.0.1].
	t.Run("LiveLocalhostIPv4ViaSOCKS5", func(t *testing.T) {
		var serverHits atomic.Int64
		httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			serverHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer httpTarget.Close()
		u, _ := url.Parse(httpTarget.URL)
		_, targetPort, _ := net.SplitHostPort(u.Host)

		proxyAddr, proxyHits := startMockSOCKS5Server(t, mockSOCKS5Opts{})
		rep, err := NewReporter(&config.Config{
			Addr:  "http://localhost:" + targetPort + "/report",
			User:  "h1",
			Pass:  "p1",
			Proxy: "socks5://" + proxyAddr,
		}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter localhost socks5: %v", err)
		}
		defer rep.Close()

		if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			t.Fatalf("live http://localhost:<ipv4-port>/report via socks5:// failed: %v", err)
		}
		if proxyHits.Load() < 1 || serverHits.Load() < 1 {
			t.Fatalf("expected proxyHits>=1 and serverHits>=1, got proxy=%d server=%d", proxyHits.Load(), serverHits.Load())
		}
	})

	// 3. Proxy-level RFC 1929 auth failure with multi-IP [::1, 127.0.0.1] MUST stop after
	// exactly 1 proxy dial attempt (must NOT retry proxy auth for every resolved IP).
	t.Run("AuthFailureStopsAfterOneAttempt", func(t *testing.T) {
		proxyAddr, hits := startMockSOCKS5Server(t, mockSOCKS5Opts{
			requireUser: "alice",
			requirePass: "secret",
		})
		p, err := parseProxyURL("socks5://alice:wrong@" + proxyAddr)
		if err != nil {
			t.Fatalf("parseProxyURL: %v", err)
		}
		d := newSOCKS5Dialer(p, nil)
		d.lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("::1"),
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("127.0.0.2"),
			}, nil
		}

		_, err = d.DialContext(context.Background(), "tcp", "dualstack.example:"+echoPort)
		if err == nil || !strings.Contains(err.Error(), "authentication failed") {
			t.Fatalf("expected RFC 1929 auth failure, got %v", err)
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("auth failure triggered %d proxy dial attempts, want exactly 1", got)
		}
	})

	// 4. Proxy-level 0xFF (no acceptable methods) and proxy TCP dial failure stop after 1 attempt.
	t.Run("ProxyErrorsStopAfterOneAttempt", func(t *testing.T) {
		proxyAddr, hits := startMockSOCKS5Server(t, mockSOCKS5Opts{
			requireUser: "alice",
			requirePass: "secret",
		})
		pNoAuth, _ := parseProxyURL("socks5://" + proxyAddr)
		dNoAuth := newSOCKS5Dialer(pNoAuth, nil)
		dNoAuth.lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
		}
		_, err := dNoAuth.DialContext(context.Background(), "tcp", "dualstack.example:"+echoPort)
		if err == nil || !strings.Contains(err.Error(), "no acceptable authentication") {
			t.Fatalf("expected 0xFF error, got %v", err)
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("0xFF error triggered %d proxy dial attempts, want exactly 1", got)
		}

		// Proxy TCP dial failure also stops after 1 attempt.
		var dialCalls atomic.Int32
		dBadProxy := newSOCKS5Dialer(pNoAuth, func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls.Add(1)
			return nil, errors.New("proxy unreachable")
		})
		dBadProxy.lookupNetIP = dNoAuth.lookupNetIP
		if _, err := dBadProxy.DialContext(context.Background(), "tcp", "dualstack.example:"+echoPort); err == nil {
			t.Fatal("expected proxy dial error")
		}
		if got := dialCalls.Load(); got != 1 {
			t.Fatalf("proxy dial failure triggered %d attempts, want exactly 1", got)
		}
	})

	// 5. When all resolved IPs fail with target REP != 0x00, returns the final *socks5ReplyError.
	t.Run("AllResolvedIPsRefused", func(t *testing.T) {
		proxyAddr, hits := startMockSOCKS5Server(t, mockSOCKS5Opts{
			replyOverride: func(atyp byte, addr string, port uint16) byte {
				return 0x05
			},
		})
		p, _ := parseProxyURL("socks5://" + proxyAddr)
		d := newSOCKS5Dialer(p, nil)
		d.lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
		}
		_, err := d.DialContext(context.Background(), "tcp", "dualstack.example:"+echoPort)
		var repErr *socks5ReplyError
		if !errors.As(err, &repErr) || repErr.code != 0x05 {
			t.Fatalf("expected *socks5ReplyError(0x05), got %v", err)
		}
		if hits.Load() != 2 {
			t.Fatalf("expected 2 proxy attempts across both resolved IPs, got %d", hits.Load())
		}
	})
}

// --- 5. Proxy Routing (HTTP Forward, HTTPS CONNECT, HTTPS Proxy, SOCKS5/SOCKS5H, --no-proxy) ---

func startMockHTTPProxy(t *testing.T, expectedAuth string, tlsCert *tls.Certificate) (string, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	var forwardHits atomic.Int64
	var connectHits atomic.Int64

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedAuth != "" && r.Header.Get("Proxy-Authorization") != expectedAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		if r.Method == http.MethodConnect {
			connectHits.Add(1)
			up, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = up.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, rw, err := hj.Hijack()
			if err != nil {
				_ = up.Close()
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = rw.Flush()
			go func() {
				defer clientConn.Close()
				defer up.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, rw)
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(clientConn, up)
				}()
				wg.Wait()
			}()
			return
		}

		forwardHits.Add(1)
		outReq := r.Clone(r.Context())
		outReq.RequestURI = ""
		outReq.Header.Del("Proxy-Authorization")
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})

	srv := httptest.NewUnstartedServer(handler)
	if tlsCert != nil {
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{*tlsCert}}
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv.URL, &forwardHits, &connectHits
}

func TestProxyRoutingAndNoProxyIntegration(t *testing.T) {
	pki := generateTestPKI(t, "proxy")

	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer httpTarget.Close()

	httpsTarget := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	httpsTarget.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLSCert}}
	httpsTarget.StartTLS()
	defer httpsTarget.Close()

	wantProxyAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("puser:ppass"))
	httpProxyURL, fwdHits, connHits := startMockHTTPProxy(t, wantProxyAuth, nil)
	parsedHTTPProxy, _ := url.Parse(httpProxyURL)
	authHTTPProxy := fmt.Sprintf("http://puser:ppass@%s", parsedHTTPProxy.Host)

	// 1. Loopback target 127.0.0.1 MUST route through explicit HTTP proxy when --no-proxy is empty!
	repFwd, err := NewReporter(&config.Config{
		Addr:  httpTarget.URL + "/report",
		User:  "h1",
		Pass:  "p1",
		Proxy: authHTTPProxy,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter HTTP forward proxy: %v", err)
	}
	defer repFwd.Close()
	if err := repFwd.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("HTTP forward proxy report failed: %v", err)
	}
	if fwdHits.Load() < 1 {
		t.Fatalf("expected loopback target to hit HTTP forward proxy, got %d hits", fwdHits.Load())
	}

	// Verify http://localhost:<port> ALSO routes through explicit HTTP proxy (no hardcoded localhost bypass!).
	httpTargetParsed, _ := url.Parse(httpTarget.URL)
	_, targetPort, _ := net.SplitHostPort(httpTargetParsed.Host)
	beforeLocalhost := fwdHits.Load()
	repLocalhost, err := NewReporter(&config.Config{
		Addr:  "http://localhost:" + targetPort + "/report",
		User:  "h1",
		Pass:  "p1",
		Proxy: authHTTPProxy,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter localhost proxy: %v", err)
	}
	defer repLocalhost.Close()
	if err := repLocalhost.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("localhost proxy report failed: %v", err)
	}
	if fwdHits.Load() <= beforeLocalhost {
		t.Fatal("expected localhost target to route through explicit HTTP proxy when --no-proxy is empty")
	}

	// 2. HTTPS target through HTTP proxy uses CONNECT + Proxy-Authorization!
	repConn, err := NewReporter(&config.Config{
		Addr:   httpsTarget.URL + "/report",
		User:   "h1",
		Pass:   "p1",
		Proxy:  authHTTPProxy,
		CACert: pki.caPath,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter HTTPS CONNECT proxy: %v", err)
	}
	defer repConn.Close()
	if err := repConn.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("HTTPS CONNECT proxy report failed: %v", err)
	}
	if connHits.Load() < 1 {
		t.Fatalf("expected HTTPS CONNECT hits >= 1, got %d", connHits.Load())
	}

	// 3. --no-proxy bypasses HTTP proxy for 127.0.0.1!
	beforeFwd := fwdHits.Load()
	repBypass, err := NewReporter(&config.Config{
		Addr:    httpTarget.URL + "/report",
		User:    "h1",
		Pass:    "p1",
		Proxy:   authHTTPProxy,
		NoProxy: "127.0.0.0/8",
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter no-proxy: %v", err)
	}
	defer repBypass.Close()
	if err := repBypass.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("no-proxy report failed: %v", err)
	}
	if fwdHits.Load() != beforeFwd {
		t.Fatal("expected --no-proxy 127.0.0.0/8 to bypass HTTP proxy")
	}

	// 4. HTTPS proxy (using same CA) forwarding to BOTH http:// and https:// targets
	// (verifies per-hop ServerName works because HTTPReporter passes serverName="").
	httpsProxyURL, httpsProxyFwd, httpsProxyConn := startMockHTTPProxy(t, "", &pki.serverTLSCert)
	for _, target := range []string{httpTarget.URL + "/report", httpsTarget.URL + "/report"} {
		rep, err := NewReporter(&config.Config{
			Addr:   target,
			User:   "h1",
			Pass:   "p1",
			Proxy:  httpsProxyURL,
			CACert: pki.caPath,
		}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter HTTPS proxy -> %s: %v", target, err)
		}
		if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			_ = rep.Close()
			t.Fatalf("HTTPS proxy -> %s failed: %v", target, err)
		}
		_ = rep.Close()
	}
	if httpsProxyFwd.Load() < 1 || httpsProxyConn.Load() < 1 {
		t.Fatalf("expected https proxy fwd>=1 and conn>=1, got fwd=%d conn=%d", httpsProxyFwd.Load(), httpsProxyConn.Load())
	}

	// 5. SOCKS5 & SOCKS5H tunneling BOTH http:// and https:// targets + --no-proxy bypass.
	s5Addr, s5Hits := startMockSOCKS5Server(t, mockSOCKS5Opts{requireUser: "su", requirePass: "sp"})
	for _, scheme := range []string{"socks5", "socks5h"} {
		for _, target := range []string{httpTarget.URL + "/report", httpsTarget.URL + "/report"} {
			before := s5Hits.Load()
			rep, err := NewReporter(&config.Config{
				Addr:   target,
				User:   "h1",
				Pass:   "p1",
				Proxy:  fmt.Sprintf("%s://su:sp@%s", scheme, s5Addr),
				CACert: pki.caPath,
			}, "1.0")
			if err != nil {
				t.Fatalf("NewReporter %s -> %s: %v", scheme, target, err)
			}
			if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
				_ = rep.Close()
				t.Fatalf("%s -> %s failed: %v", scheme, target, err)
			}
			_ = rep.Close()
			if s5Hits.Load() <= before {
				t.Fatalf("%s -> %s did not traverse SOCKS5 proxy", scheme, target)
			}
		}
	}

	// Bypass SOCKS5 via --no-proxy 127.0.0.1.
	beforeS5 := s5Hits.Load()
	repS5Bypass, err := NewReporter(&config.Config{
		Addr:    httpTarget.URL + "/report",
		User:    "h1",
		Pass:    "p1",
		Proxy:   "socks5://su:sp@" + s5Addr,
		NoProxy: "127.0.0.1",
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter socks5 bypass: %v", err)
	}
	defer repS5Bypass.Close()
	if err := repS5Bypass.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("socks5 bypass report failed: %v", err)
	}
	if s5Hits.Load() != beforeS5 {
		t.Fatal("expected --no-proxy 127.0.0.1 to bypass SOCKS5 proxy")
	}
}

func generateCustomSANPKI(t *testing.T, cnPrefix string, dnsNames []string, ips []net.IP) *testPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cnPrefix + "-ca"},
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
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cnPrefix + "-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER})
	pair, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("append CA failed")
	}
	return &testPKI{
		dir:           dir,
		caPath:        caPath,
		caPool:        pool,
		serverTLSCert: pair,
		caPEM:         caPEM,
	}
}

func TestHTTPSProxyH2CapableAndDisjointCAs(t *testing.T) {
	// CA-A signs ONLY the HTTPS proxy cert (SAN: localhost).
	// CA-B signs ONLY the HTTPS target cert (SAN: target.internal).
	pkiProxy := generateCustomSANPKI(t, "proxy-h2", []string{"localhost"}, nil)
	pkiTarget := generateCustomSANPKI(t, "target-h2", []string{"target.internal"}, nil)

	combinedCAPath := filepath.Join(t.TempDir(), "combined-ca.pem")
	combinedPEM := append(append([]byte(nil), pkiProxy.caPEM...), pkiTarget.caPEM...)
	if err := os.WriteFile(combinedCAPath, combinedPEM, 0o600); err != nil {
		t.Fatalf("write combined CA bundle: %v", err)
	}

	var httpTargetHits atomic.Int64
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if _, err := proto.DecodeStatRequest(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		httpTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer httpTarget.Close()

	var (
		targetMu        sync.Mutex
		targetSNI       string
		httpsTargetHits atomic.Int64
	)
	httpsTarget := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if _, err := proto.DecodeStatRequest(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.TLS != nil {
			targetMu.Lock()
			targetSNI = r.TLS.ServerName
			targetMu.Unlock()
		}
		httpsTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	httpsTarget.EnableHTTP2 = true
	httpsTarget.TLS = &tls.Config{
		Certificates: []tls.Certificate{pkiTarget.serverTLSCert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	httpsTarget.StartTLS()
	defer httpsTarget.Close()

	_, httpsTargetPort, _ := net.SplitHostPort(httpsTarget.Listener.Addr().String())
	targetVirtualHostPort := net.JoinHostPort("target.internal", httpsTargetPort)

	// Start a real HTTP/2-capable https:// proxy advertising ALPN ["h2", "http/1.1"]
	// (matching vanilla Go http.Server.ServeTLS, Caddy, Nginx, Envoy).
	var (
		proxyMu       sync.Mutex
		proxySNI      string
		proxyALPN     string
		proxyFwdHits  atomic.Int64
		proxyConnHits atomic.Int64
	)
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			proxyMu.Lock()
			proxySNI = r.TLS.ServerName
			proxyALPN = r.TLS.NegotiatedProtocol
			proxyMu.Unlock()
		}
		if r.Method == http.MethodConnect {
			proxyConnHits.Add(1)
			dialAddr := r.Host
			if dialAddr == targetVirtualHostPort {
				dialAddr = httpsTarget.Listener.Addr().String()
			}
			up, err := net.DialTimeout("tcp", dialAddr, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = up.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, rw, err := hj.Hijack()
			if err != nil {
				_ = up.Close()
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = rw.Flush()
			go func() {
				defer clientConn.Close()
				defer up.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, rw)
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(clientConn, up)
				}()
				wg.Wait()
			}()
			return
		}

		proxyFwdHits.Add(1)
		outReq := r.Clone(r.Context())
		outReq.RequestURI = ""
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})

	h2Proxy := httptest.NewUnstartedServer(proxyHandler)
	h2Proxy.EnableHTTP2 = true
	h2Proxy.TLS = &tls.Config{
		Certificates: []tls.Certificate{pkiProxy.serverTLSCert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	h2Proxy.StartTLS()
	defer h2Proxy.Close()

	_, proxyPort, _ := net.SplitHostPort(h2Proxy.Listener.Addr().String())
	httpsProxyAddr := "https://localhost:" + proxyPort

	// 1. http:// target through H2-capable https:// proxy succeeds (no h2 negotiated on proxy hop).
	repHTTP, err := NewReporter(&config.Config{
		Addr:   httpTarget.URL + "/report",
		User:   "h1",
		Pass:   "p1",
		Proxy:  httpsProxyAddr,
		CACert: pkiProxy.caPath,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter H2-capable https proxy -> http target: %v", err)
	}
	defer repHTTP.Close()
	if err := repHTTP.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("H2-capable https:// proxy -> http:// target failed: %v", err)
	}
	if proxyFwdHits.Load() < 1 || httpTargetHits.Load() < 1 {
		t.Fatalf("expected proxyFwd>=1 and httpTarget>=1, got fwd=%d target=%d", proxyFwdHits.Load(), httpTargetHits.Load())
	}
	proxyMu.Lock()
	if proxySNI != "localhost" || proxyALPN == "h2" {
		t.Fatalf("unexpected proxy TLS state for http target: sni=%q alpn=%q", proxySNI, proxyALPN)
	}
	proxyMu.Unlock()

	// 2. https:// target (disjoint CA-B, SAN target.internal) through H2-capable https:// proxy
	// (disjoint CA-A, SAN localhost) succeeds via HTTP/1.1 CONNECT with per-hop SNI!
	repHTTPS, err := NewReporter(&config.Config{
		Addr:   "https://" + targetVirtualHostPort + "/report",
		User:   "h1",
		Pass:   "p1",
		Proxy:  httpsProxyAddr,
		CACert: combinedCAPath,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter H2-capable https proxy -> https target: %v", err)
	}
	defer repHTTPS.Close()
	if err := repHTTPS.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("H2-capable https:// proxy -> https:// target failed: %v", err)
	}
	if proxyConnHits.Load() < 1 || httpsTargetHits.Load() < 1 {
		t.Fatalf("expected proxyConn>=1 and httpsTarget>=1, got conn=%d target=%d", proxyConnHits.Load(), httpsTargetHits.Load())
	}
	proxyMu.Lock()
	gotProxySNI, gotProxyALPN := proxySNI, proxyALPN
	proxyMu.Unlock()
	targetMu.Lock()
	gotTargetSNI := targetSNI
	targetMu.Unlock()
	if gotProxySNI != "localhost" || gotProxyALPN == "h2" {
		t.Fatalf("unexpected proxy TLS state for https target: sni=%q alpn=%q", gotProxySNI, gotProxyALPN)
	}
	if gotTargetSNI != "target.internal" {
		t.Fatalf("target SNI=%q, want %q", gotTargetSNI, "target.internal")
	}

	// 3. Disjoint CA negative controls: CA-A alone fails target verification; CA-B alone fails proxy verification.
	for _, tc := range []struct {
		name   string
		caPath string
	}{
		{"ProxyCAOnlyRejectsTarget", pkiProxy.caPath},
		{"TargetCAOnlyRejectsProxy", pkiTarget.caPath},
	} {
		repNeg, err := NewReporter(&config.Config{
			Addr:   "https://" + targetVirtualHostPort + "/report",
			User:   "h1",
			Pass:   "p1",
			Proxy:  httpsProxyAddr,
			CACert: tc.caPath,
		}, "1.0")
		if err != nil {
			t.Fatalf("%s NewReporter: %v", tc.name, err)
		}
		if err := repNeg.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
			_ = repNeg.Close()
			t.Fatalf("%s: expected TLS failure with single disjoint CA", tc.name)
		}
		_ = repNeg.Close()
	}

	// 4. Caller *tls.Config pre-populated with NextProtos ["h2", "http/1.1"] is safely downgraded
	// on the transport clone without mutating caller's config.
	callerTLS, err := BuildTLSConfig(combinedCAPath, false, false, "", "")
	if err != nil {
		t.Fatalf("BuildTLSConfig combined: %v", err)
	}
	callerTLS.NextProtos = []string{"h2", "http/1.1"}
	hc, err := BuildHTTPClient(httpsProxyAddr, "", callerTLS, 3*time.Second)
	if err != nil {
		t.Fatalf("BuildHTTPClient H2 caller TLS: %v", err)
	}
	defer hc.CloseIdleConnections()
	if len(callerTLS.NextProtos) != 2 || callerTLS.NextProtos[0] != "h2" {
		t.Fatalf("BuildHTTPClient mutated caller tlsCfg.NextProtos: %v", callerTLS.NextProtos)
	}
	payload := proto.EncodeStatRequest(sampleStatRequest("h1", "", ""))
	for _, targetURL := range []string{httpTarget.URL + "/report", "https://" + targetVirtualHostPort + "/report"} {
		resp, err := hc.Post(targetURL, "application/octet-stream", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("BuildHTTPClient POST %s via H2-capable https proxy failed: %v", targetURL, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("BuildHTTPClient POST %s status=%d, want 200", targetURL, resp.StatusCode)
		}
	}

	// 5. When tlsCfg == nil on an https:// proxy, TLSClientConfig remains nil (preserving
	// OS roots and Router Edition x509roots/fallback) while Protocols restricts to HTTP/1.1.
	hcNilTLS, err := BuildHTTPClient(httpsProxyAddr, "", nil, 3*time.Second)
	if err != nil {
		t.Fatalf("BuildHTTPClient nil tlsCfg https proxy: %v", err)
	}
	defer hcNilTLS.CloseIdleConnections()
	trNil := hcNilTLS.Transport.(*http.Transport)
	if trNil.TLSClientConfig != nil {
		t.Fatal("expected nil TLSClientConfig when caller passes tlsCfg == nil")
	}
	if trNil.ForceAttemptHTTP2 || trNil.Protocols == nil || !trNil.Protocols.HTTP1() || trNil.Protocols.HTTP2() {
		t.Fatalf("expected HTTP/1.1-only transport for https:// proxy with nil tlsCfg, got ForceAttemptHTTP2=%v Protocols=%v", trNil.ForceAttemptHTTP2, trNil.Protocols)
	}
}

// --- 6. HTTPReporter Wire Parity, Keep-Alive, Error Hygiene & Concurrency ---

func TestHTTPReporterWireKeepAliveAndConcurrency(t *testing.T) {
	type captured struct {
		auth, ssrAuth, ua, ct, enc string
		body                       []byte
	}
	var (
		mu      sync.Mutex
		last    captured
		conns   = make(map[string]struct{})
		respSt  = http.StatusOK
		respMsg = "ok"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		conns[r.RemoteAddr] = struct{}{}
		last = captured{
			auth:    r.Header.Get("Authorization"),
			ssrAuth: r.Header.Get("ssr-auth"),
			ua:      r.Header.Get("User-Agent"),
			ct:      r.Header.Get("Content-Type"),
			enc:     r.Header.Get("Content-Encoding"),
			body:    b,
		}
		st := respSt
		msg := respMsg
		mu.Unlock()
		w.WriteHeader(st)
		_, _ = io.WriteString(w, msg)
	}))
	defer srv.Close()

	// Protobuf single mode.
	repProto, err := NewReporter(&config.Config{
		Addr: srv.URL + "/report",
		User: "h1",
		Pass: "secret-pass",
	}, "v2.0.0\r\n")
	if err != nil {
		t.Fatalf("NewReporter proto: %v", err)
	}
	defer repProto.Close()

	if repProto.LastPeerIP() != nil {
		t.Fatal("expected nil LastPeerIP before first report")
	}
	if err := repProto.Report(context.Background(), nil); !errors.Is(err, proto.ErrNilStatRequest) {
		t.Fatalf("nil req err=%v, want proto.ErrNilStatRequest", err)
	}

	req := sampleStatRequest("h1", "", "")
	if err := repProto.Report(context.Background(), req); err != nil {
		t.Fatalf("Report proto #1: %v", err)
	}
	if err := repProto.Report(context.Background(), req); err != nil {
		t.Fatalf("Report proto #2: %v", err)
	}

	mu.Lock()
	if len(conns) != 1 {
		t.Errorf("expected HTTP/1.1 keep-alive reuse (1 conn), got %d", len(conns))
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("h1:secret-pass"))
	if last.auth != wantAuth || last.ssrAuth != "single" || last.ua != "stat_client/v2.0.0" || last.ct != "application/octet-stream" || last.enc != "" {
		t.Errorf("unexpected proto headers: %+v", last)
	}
	decoded, decErr := proto.DecodeStatRequest(last.body)
	mu.Unlock()
	if decErr != nil {
		t.Fatalf("DecodeStatRequest failed: %v", decErr)
	}
	if decoded.Name != "h1" || decoded.SysInfo == nil || decoded.SysInfo.CPUVenderID != "MediaTek MT7620A" {
		t.Fatalf("decoded proto mismatch: %+v", decoded)
	}

	// Defensive copy on LastPeerIP().
	ip1 := repProto.LastPeerIP()
	if !ip1.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("LastPeerIP=%v, want 127.0.0.1", ip1)
	}
	ip1[0] = 99
	if ip2 := repProto.LastPeerIP(); !ip2.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("LastPeerIP was mutated externally: %v", ip2)
	}

	// JSON group mode + empty version default ("stat_client/dev").
	repJSON, err := NewReporter(&config.Config{
		Addr: srv.URL + "/report",
		User: "h1",
		GID:  " g1 ",
		Pass: "gpass",
		JSON: true,
	}, "")
	if err != nil {
		t.Fatalf("NewReporter json: %v", err)
	}
	defer repJSON.Close()

	if err := repJSON.Report(context.Background(), sampleStatRequest("node-id", "g1", "my-router")); err != nil {
		t.Fatalf("Report json: %v", err)
	}
	mu.Lock()
	wantGroupAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("g1:gpass"))
	if last.auth != wantGroupAuth || last.ssrAuth != "group" || last.ua != "stat_client/dev" || last.ct != "application/json" || last.enc != "" {
		t.Errorf("unexpected json headers: %+v", last)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(last.body, &rawMap); err != nil {
		t.Fatalf("unmarshal json payload: %v", err)
	}
	mu.Unlock()
	sysMap, ok := rawMap["sys_info"].(map[string]any)
	if !ok || sysMap["cpu_vender_id"] != "MediaTek MT7620A" {
		t.Fatalf("expected cpu_vender_id in JSON sys_info, got %#v", rawMap["sys_info"])
	}

	// Non-2xx returns structured *HTTPStatusError, never commits LastPeerIP, and never leaks password.
	mu.Lock()
	respSt = http.StatusUnauthorized
	respMsg = "bad\nauth\ttoken"
	mu.Unlock()
	repErr, _ := NewReporter(&config.Config{Addr: srv.URL + "/report", User: "h1", Pass: "TOPSECRET99"}, "1.0")
	defer repErr.Close()
	err = repErr.Report(context.Background(), req)
	var httpErr *HTTPStatusError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected *HTTPStatusError 401, got %v", err)
	}
	if strings.Contains(err.Error(), "TOPSECRET99") {
		t.Fatalf("error leaked password: %v", err)
	}
	if repErr.LastPeerIP() != nil {
		t.Fatalf("expected nil LastPeerIP after 401, got %v", repErr.LastPeerIP())
	}

	// Oversized 2xx response body is capped cleanly.
	mu.Lock()
	respSt = http.StatusOK
	respMsg = strings.Repeat("x", 128*1024)
	mu.Unlock()
	if err := repProto.Report(context.Background(), req); err != nil {
		t.Fatalf("oversized 2xx body failed: %v", err)
	}

	// Concurrent Report + LastPeerIP + Close under -race (including canceled contexts).
	mu.Lock()
	respMsg = "ok"
	mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				ctx := context.Background()
				if (idx+j)%3 == 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, time.Microsecond)
					_ = repProto.Report(ctx, req)
					cancel()
				} else {
					_ = repProto.Report(ctx, req)
				}
				_ = repProto.LastPeerIP()
			}
		}(i)
	}
	wg.Wait()
	_ = repProto.Close()
	_ = repProto.Close() // idempotent

	// extractPeerIP edge cases: IPv4-mapped IPv6, zoned IPv6, non-IP net.Pipe().
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	if ip := extractPeerIP(p1); ip != nil {
		t.Fatalf("expected nil from net.Pipe, got %v", ip)
	}
	if ip := normalizePeerIP(net.ParseIP("::ffff:127.0.0.1")); len(ip) != 4 || ip.String() != "127.0.0.1" {
		t.Fatalf("unmap failed: %v (len=%d)", ip, len(ip))
	}
}

func TestHTTPReporterHTTP2Early200ConcurrentRace(t *testing.T) {
	pki := generateTestPKI(t, "h2-early200")

	var h2Hits atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, fmt.Sprintf("expected HTTP/2, got HTTP/%d", r.ProtoMajor), http.StatusHTTPVersionNotSupported)
			return
		}
		h2Hits.Add(1)
		// Immediately send 200 OK on HEADERS without reading r.Body so Go's HTTP/2 client
		// RoundTrip returns while writeRequestBody may still be reading payload bytes.
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverTLSCert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	defer srv.Close()

	// Build a StatRequest whose encoded Protobuf payload exceeds 24 KiB so it spans
	// multiple HTTP/2 DATA frames (> 16 KiB default max frame size).
	largeReq := sampleStatRequest("h2-early200-node", "", "")
	largeReq.Disks = make([]proto.DiskInfo, 320)
	for i := range largeReq.Disks {
		largeReq.Disks[i] = proto.DiskInfo{
			Name:       fmt.Sprintf("/dev/mapper/vg_router_storage-lv_partition_%03d_extra_padding_data", i),
			MountPoint: fmt.Sprintf("/mnt/overlay/volume_%03d/subvolume/data", i),
			FileSystem: "overlay",
			Total:      64 * 1024 * 1024,
			Used:       16 * 1024 * 1024,
			Free:       48 * 1024 * 1024,
		}
	}
	if n := len(proto.EncodeStatRequest(largeReq)); n <= 24*1024 {
		t.Fatalf("expected largeReq wire payload > 24 KiB, got %d bytes", n)
	}

	rep, err := NewReporter(&config.Config{
		Addr:   srv.URL + "/report",
		User:   "h1",
		Pass:   "p1",
		CACert: pki.caPath,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter HTTP/2 early-200: %v", err)
	}
	defer rep.Close()

	const (
		workers = 8
		iters   = 25
	)
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iters; j++ {
				if err := rep.Report(context.Background(), largeReq); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent HTTP/2 early-200 Report failed: %v", err)
	}
	if got := h2Hits.Load(); got != workers*iters {
		t.Fatalf("h2Hits=%d, want %d", got, workers*iters)
	}
	if ip := rep.LastPeerIP(); !ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("LastPeerIP=%v, want 127.0.0.1", ip)
	}
}

// --- 7. GRPCReporter Mock h2c / TLS / mTLS, Framing, Fault Injection & Concurrency ---

func startMockH2CServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = &p
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestGRPCReporterMockH2CAndFaultMatrix(t *testing.T) {
	// Allocation check on frame encoder (typical ~580B StatRequest fits in single 1024B alloc).
	reqSample := sampleStatRequest("h1", "", "")
	allocs := testing.AllocsPerRun(20, func() {
		f, err := encodeGRPCRequestFrame(reqSample)
		if err != nil || len(f) < 5 {
			t.Fatalf("encodeGRPCRequestFrame: len=%d err=%v", len(f), err)
		}
	})
	if allocs > 1 {
		t.Errorf("encodeGRPCRequestFrame allocs=%.1f, want <= 1", allocs)
	}

	// Happy path + exact wire headers + URL path normalization + single & group + zero-struct frame.
	var (
		mu       sync.Mutex
		gotPath  string
		gotCT    string
		gotTE    string
		gotAuth  string
		gotMode  string
		gotUA    string
		gotAE    string
		gotProto int
		gotBody  []byte
	)
	srv := startMockH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		gotTE = r.Header.Get("TE")
		gotAuth = r.Header.Get("Authorization")
		gotMode = r.Header.Get("Ssr-Auth")
		gotUA = r.Header.Get("User-Agent")
		gotAE = r.Header.Get("Accept-Encoding")
		gotProto = r.ProtoMajor
		gotBody = b
		mu.Unlock()

		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(makeGRPCResponseFrame(0, "ok"))
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	}))

	hostPort := strings.TrimPrefix(srv.URL, "http://")
	rep, err := NewReporter(&config.Config{
		Addr: "grpc://" + hostPort + "/ignored/path?foo=bar#frag",
		User: "h1",
		Pass: "p1",
	}, "v1.2.3")
	if err != nil {
		t.Fatalf("NewReporter grpc: %v", err)
	}
	defer rep.Close()

	if err := rep.Report(context.Background(), nil); !errors.Is(err, proto.ErrNilStatRequest) {
		t.Fatalf("nil req err=%v, want proto.ErrNilStatRequest", err)
	}
	if err := rep.Report(context.Background(), reqSample); err != nil {
		t.Fatalf("gRPC Report failed: %v", err)
	}

	mu.Lock()
	if gotProto != 2 || gotPath != "/server_status.ServerStatus/Report" ||
		gotCT != "application/grpc" || gotTE != "trailers" ||
		gotAuth != "h1@_@p1" || gotMode != "single" ||
		gotUA != "stat_client/v1.2.3" || gotAE != "" {
		t.Fatalf("unexpected gRPC headers: proto=%d path=%q ct=%q te=%q auth=%q mode=%q ua=%q ae=%q",
			gotProto, gotPath, gotCT, gotTE, gotAuth, gotMode, gotUA, gotAE)
	}
	if len(gotBody) < 5 || gotBody[0] != 0x00 || int(binary.BigEndian.Uint32(gotBody[1:5])) != len(gotBody)-5 {
		t.Fatalf("invalid 5-byte LPM frame: len=%d", len(gotBody))
	}
	dec, err := proto.DecodeStatRequest(gotBody[5:])
	mu.Unlock()
	if err != nil || dec.Name != "h1" || dec.SysInfo == nil || dec.SysInfo.CPUVenderID != "MediaTek MT7620A" {
		t.Fatalf("decoded gRPC StatRequest mismatch: dec=%+v err=%v", dec, err)
	}
	if got := rep.LastPeerIP(); !got.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("LastPeerIP=%v, want 127.0.0.1", got)
	}

	// All-zero StatRequest sends exact 5-byte empty frame 00 00 00 00 00.
	repGrp, err := NewReporter(&config.Config{
		Addr: "GRPC://" + hostPort,
		GID:  " g1 ",
		Pass: "gpass",
	}, "")
	if err != nil {
		t.Fatalf("NewReporter group grpc: %v", err)
	}
	defer repGrp.Close()
	if err := repGrp.Report(context.Background(), &proto.StatRequest{}); err != nil {
		t.Fatalf("all-zero StatRequest failed: %v", err)
	}
	mu.Lock()
	if gotAuth != "g1@_@gpass" || gotMode != "group" || !bytes.Equal(gotBody, []byte{0, 0, 0, 0, 0}) {
		t.Fatalf("group/zero-frame mismatch: auth=%q mode=%q body=%x", gotAuth, gotMode, gotBody)
	}
	mu.Unlock()

	// Response error & fault injection matrix.
	errCases := []struct {
		name     string
		handler  http.HandlerFunc
		wantSub  string
		wantCode int // > 0 expects *GRPCStatusError with Code == wantCode
		wantMsg  string
	}{
		{
			name: "TrailersOnly_Unauthenticated",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Grpc-Status", "16")
				w.Header().Set("Grpc-Message", "invalid%20user/group%20&&%20pass")
				w.WriteHeader(http.StatusOK)
			},
			wantCode: 16,
			wantMsg:  "invalid user/group && pass",
		},
		{
			name: "Trailing_PlusSignPreserved",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(makeGRPCResponseFrame(0, "ok"))
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "13")
				w.Header().Set(http.TrailerPrefix+"Grpc-Message", "err+with%20plus%2Bsign")
			},
			wantCode: 13,
			wantMsg:  "err+with plus+sign",
		},
		{
			name: "MalformedPercentEscapeFallback",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Grpc-Status", "2")
				w.Header().Set("Grpc-Message", "bad%ZZescape")
				w.WriteHeader(http.StatusOK)
			},
			wantCode: 2,
			wantMsg:  "bad%ZZescape",
		},
		{
			name: "MissingGRPCStatus",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(makeGRPCResponseFrame(0, "ok"))
			},
			wantSub: "missing grpc-status",
		},
		{
			name: "NonNumericGRPCStatus",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Grpc-Status", "notanumber")
				w.WriteHeader(http.StatusOK)
			},
			wantSub: "invalid grpc-status",
		},
		{
			name: "HTTP404",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
			wantSub: "unexpected HTTP status 404",
		},
		{
			name: "HTTP302_NotFollowed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "http://127.0.0.1:1/never")
				w.WriteHeader(http.StatusFound)
			},
			wantSub: "unexpected HTTP status 302",
		},
		{
			name: "TruncatedBody_0B",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			},
			wantSub: "truncated response frame",
		},
		{
			name: "TruncatedBody_4B",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte{0, 0, 0, 1})
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			},
			wantSub: "truncated response frame",
		},
		{
			name: "CompressedFlag",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte{0x01, 0, 0, 0, 0})
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			},
			wantSub: "unsupported compressed response frame",
		},
		{
			name: "OverflowBomb_0xFFFFFFFF",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x12, 0x00})
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			},
			wantSub: "truncated response payload",
		},
		{
			name: "TrailingBytes",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				f := append(makeGRPCResponseFrame(0, "ok"), 0xAA, 0xBB)
				_, _ = w.Write(f)
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			},
			wantSub: "unexpected trailing bytes",
		},
		{
			name: "CorruptProtobuf",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte{0x00, 0, 0, 0, 2, 0x12, 0x7F}) // truncated length-delimited field
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			},
			wantSub: "decode response",
		},
		{
			name: "ApplicationErrorCode500",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(makeGRPCResponseFrame(500, "denied"))
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			},
			wantSub: "server returned error code 500: denied",
		},
		{
			name: "OversizedResponseBody",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				chunk := bytes.Repeat([]byte{'A'}, 64*1024)
				for i := 0; i < 18; i++ { // > 1 MiB
					_, _ = w.Write(chunk)
				}
				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			},
			wantSub: "exceeds limit",
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			esrv := startMockH2CServer(t, tc.handler)
			r, err := NewReporter(&config.Config{
				Addr: "grpc://" + strings.TrimPrefix(esrv.URL, "http://"),
				User: "h1",
				Pass: "p1",
			}, "1.0")
			if err != nil {
				t.Fatalf("NewReporter: %v", err)
			}
			defer r.Close()

			err = r.Report(context.Background(), reqSample)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.wantCode > 0 {
				var gerr *GRPCStatusError
				if !errors.As(err, &gerr) || gerr.Code != tc.wantCode || gerr.Message != tc.wantMsg {
					t.Fatalf("got %#v, want GRPCStatusError{Code:%d, Message:%q}", err, tc.wantCode, tc.wantMsg)
				}
			} else if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("got err=%q, want substring %q", err.Error(), tc.wantSub)
			}
			if r.LastPeerIP() != nil {
				t.Fatalf("failed gRPC call MUST NOT commit LastPeerIP, got %v", r.LastPeerIP())
			}
		})
	}

	// Concurrent Report + LastPeerIP + idempotent Close under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				if err := rep.Report(context.Background(), reqSample); err != nil {
					t.Errorf("concurrent gRPC Report: %v", err)
				}
				_ = rep.LastPeerIP()
			}
		}()
	}
	wg.Wait()
	_ = rep.Close()
	_ = rep.Close()
}

func TestGRPCReporterMockTLSAndMTLSAndRestartRecovery(t *testing.T) {
	pki := generateTestPKI(t, "grpc-mock")
	pkiBad := generateTestPKI(t, "grpc-bad")

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(makeGRPCResponseFrame(0, "ok"))
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	})

	// 1. Mock TLS HTTP/2 server.
	tlsSrv := httptest.NewUnstartedServer(okHandler)
	tlsSrv.EnableHTTP2 = true
	tlsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLSCert}}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	tlsHostPort := strings.TrimPrefix(tlsSrv.URL, "https://")
	_, tlsPort, _ := net.SplitHostPort(tlsHostPort)

	for _, addr := range []string{"grpcs://" + tlsHostPort, "grpcs://localhost:" + tlsPort} {
		rep, err := NewReporter(&config.Config{Addr: addr, User: "h1", Pass: "p1", CACert: pki.caPath}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter(%s): %v", addr, err)
		}
		if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			_ = rep.Close()
			t.Fatalf("Report(%s): %v", addr, err)
		}
		if rep.LastPeerIP() == nil {
			_ = rep.Close()
			t.Fatalf("expected non-nil LastPeerIP for %s", addr)
		}
		_ = rep.Close()
	}

	// --insecure succeeds; no CA fails cleanly.
	repInsec, _ := NewReporter(&config.Config{Addr: "grpcs://" + tlsHostPort, User: "h1", Pass: "p1", Insecure: true}, "1.0")
	if err := repInsec.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("grpcs --insecure failed: %v", err)
	}
	_ = repInsec.Close()

	repNoCA, _ := NewReporter(&config.Config{Addr: "grpcs://" + tlsHostPort, User: "h1", Pass: "p1"}, "1.0")
	if err := repNoCA.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
		t.Fatal("expected grpcs without CA to fail")
	}
	if repNoCA.LastPeerIP() != nil {
		t.Fatal("expected nil LastPeerIP after TLS failure")
	}
	_ = repNoCA.Close()

	// 2. HTTP/1.1-only TLS server MUST be rejected by grpcs:// (ALPN h2).
	h1Srv := httptest.NewUnstartedServer(okHandler)
	h1Srv.EnableHTTP2 = false
	h1Srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLSCert}}
	h1Srv.StartTLS()
	defer h1Srv.Close()
	repH1, _ := NewReporter(&config.Config{
		Addr:   "grpcs://" + strings.TrimPrefix(h1Srv.URL, "https://"),
		User:   "h1",
		Pass:   "p1",
		CACert: pki.caPath,
	}, "1.0")
	if err := repH1.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
		t.Fatal("expected grpcs:// against HTTP/1.1-only TLS server to fail")
	}
	_ = repH1.Close()

	// 3. Mock mTLS HTTP/2 server: valid passes, missing/untrusted fails AND LastPeerIP stays nil!
	mtlsSrv := httptest.NewUnstartedServer(okHandler)
	mtlsSrv.EnableHTTP2 = true
	mtlsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverTLSCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	mtlsSrv.StartTLS()
	defer mtlsSrv.Close()
	mtlsHostPort := strings.TrimPrefix(mtlsSrv.URL, "https://")

	repValidMTLS, err := NewReporter(&config.Config{
		Addr:   "grpcs://" + mtlsHostPort,
		User:   "h1",
		Pass:   "p1",
		MTLS:   true,
		TLSDir: pki.dir,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter valid mTLS: %v", err)
	}
	if err := repValidMTLS.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("valid mTLS gRPC Report failed: %v", err)
	}
	_ = repValidMTLS.Close()

	repMissingCert, _ := NewReporter(&config.Config{
		Addr:   "grpcs://" + mtlsHostPort,
		User:   "h1",
		Pass:   "p1",
		CACert: pki.caPath,
	}, "1.0")
	if err := repMissingCert.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
		t.Fatal("expected mTLS failure without client cert")
	}
	if repMissingCert.LastPeerIP() != nil {
		t.Fatalf("TLS 1.3 mTLS alert regression: LastPeerIP polluted with %v", repMissingCert.LastPeerIP())
	}
	_ = repMissingCert.Close()

	repBadCert, _ := NewReporter(&config.Config{
		Addr:   "grpcs://" + mtlsHostPort,
		User:   "h1",
		Pass:   "p1",
		MTLS:   true,
		TLSDir: pkiBad.dir,
		CACert: pki.caPath,
	}, "1.0")
	if err := repBadCert.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
		t.Fatal("expected mTLS failure with untrusted client cert")
	}
	if repBadCert.LastPeerIP() != nil {
		t.Fatalf("TLS 1.3 mTLS bad-cert regression: LastPeerIP polluted with %v", repBadCert.LastPeerIP())
	}
	_ = repBadCert.Close()

	// 4. Server stop & restart on same address recovers cleanly on same GRPCReporter.
	port := reserveTCPPort(t, "tcp4", "127.0.0.1:0")
	bindAddr := fmt.Sprintf("127.0.0.1:%d", port)
	startH2COn := func() *http.Server {
		ln, err := net.Listen("tcp4", bindAddr)
		if err != nil {
			t.Fatalf("listen %s: %v", bindAddr, err)
		}
		var p http.Protocols
		p.SetUnencryptedHTTP2(true)
		s := &http.Server{Handler: okHandler, Protocols: &p}
		go func() { _ = s.Serve(ln) }()
		return s
	}

	s1 := startH2COn()
	repRec, err := NewReporter(&config.Config{Addr: "grpc://" + bindAddr, User: "h1", Pass: "p1"}, "1.0")
	if err != nil {
		_ = s1.Close()
		t.Fatalf("NewReporter recovery: %v", err)
	}
	defer repRec.Close()

	if err := repRec.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		_ = s1.Close()
		t.Fatalf("pre-restart report failed: %v", err)
	}
	_ = s1.Close()

	s2 := startH2COn()
	// After an abrupt server Close() (no HTTP/2 GOAWAY), the first POST may race with
	// client readLoop EOF detection and evict the dead socket; the next call MUST succeed.
	if err := repRec.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		if err2 := repRec.Report(context.Background(), sampleStatRequest("h1", "", "")); err2 != nil {
			_ = s2.Close()
			t.Fatalf("post-restart recovery failed after stale eviction: first=%v second=%v", err, err2)
		}
	}
	// Subsequent call on the recovered connection MUST succeed on the first attempt.
	if err := repRec.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		_ = s2.Close()
		t.Fatalf("subsequent post-restart report failed: %v", err)
	}

	// Graceful HTTP/2 Shutdown (GOAWAY) followed by restart on same address.
	_ = s2.Shutdown(context.Background())
	s3 := startH2COn()
	defer s3.Close()
	if err := repRec.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		// Allow one retry only if GOAWAY frame was still in kernel buffer on loopback.
		if err2 := repRec.Report(context.Background(), sampleStatRequest("h1", "", "")); err2 != nil {
			t.Fatalf("post-graceful-shutdown recovery failed: first=%v second=%v", err, err2)
		}
	}

	// 5. Scheme strictly governs h2c vs TLS: grpc:// with valid --mtls validates cert files
	// fail-fast and still speaks native h2c (TLSClientConfig == nil).
	repH2CWithMTLS, err := NewReporter(&config.Config{
		Addr:   "grpc://" + bindAddr,
		User:   "h1",
		Pass:   "p1",
		MTLS:   true,
		TLSDir: pki.dir,
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter grpc:// with valid mTLS dir: %v", err)
	}
	defer repH2CWithMTLS.Close()
	if err := repH2CWithMTLS.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
		t.Fatalf("grpc:// h2c report with --mtls failed: %v", err)
	}
}

// --- 8. Live Real Upstream v1.8.1 stat_server End-to-End Integration Tests ---

const upstreamStatServerBin = "/home/antigravity/upstream_ref/bin/stat_server"

type liveStatServer struct {
	httpAddr  string
	grpcAddr  string
	adminUser string
	adminPass string
	cmd       *exec.Cmd
	logBuf    *bytes.Buffer
	logMu     sync.Mutex
}

func startLiveStatServer(t *testing.T, grpcTLS int, tlsDir string, grpcBindHost string) *liveStatServer {
	t.Helper()
	if _, err := os.Stat(upstreamStatServerBin); err != nil {
		t.Skipf("real upstream stat_server not found at %s: %v", upstreamStatServerBin, err)
	}

	workDir := t.TempDir()
	httpPort := reserveTCPPort(t, "tcp4", "127.0.0.1:0")
	if grpcBindHost == "" {
		grpcBindHost = "127.0.0.1"
	}
	netFam := "tcp4"
	if strings.Contains(grpcBindHost, ":") {
		netFam = "tcp6"
	}
	grpcPort := reserveTCPPort(t, netFam, net.JoinHostPort(grpcBindHost, "0"))

	httpAddr := fmt.Sprintf("127.0.0.1:%d", httpPort)
	grpcAddr := net.JoinHostPort(grpcBindHost, fmt.Sprintf("%d", grpcPort))
	if tlsDir == "" {
		tlsDir = workDir
	}

	const adminUser = "admin"
	const adminPass = "m3-test-pass"
	cfgContent := fmt.Sprintf(`http_addr = %q
grpc_addr = %q
offline_threshold = 30
notify_interval = 30
group_gc = 30
grpc_tls = %d
tls_dir = %q
admin_user = %q
admin_pass = %q
jwt_secret = "m3-transport-jwt-secret-0123456789abcdef"

hosts = [
  { name = "h1", password = "p1", alias = "node-h1", location = "CN", type = "kvm" },
  { name = "h2", password = "p2", alias = "node-h2", location = "US", type = "router" },
]

hosts_group = [
  { gid = "g1", password = "gp1", location = "JP", type = "openwrt" },
]
`, httpAddr, grpcAddr, grpcTLS, tlsDir, adminUser, adminPass)

	cfgPath := filepath.Join(workDir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write stat_server config.toml: %v", err)
	}

	ls := &liveStatServer{
		httpAddr:  httpAddr,
		grpcAddr:  grpcAddr,
		adminUser: adminUser,
		adminPass: adminPass,
		logBuf:    &bytes.Buffer{},
	}

	cmd := exec.Command(upstreamStatServerBin, "-c", cfgPath)
	// CRITICAL: isolated temp working directory so stat_server NEVER writes /home/antigravity/stats.json.
	cmd.Dir = workDir
	var outWriter io.Writer = &lockedBufWriter{mu: &ls.logMu, buf: ls.logBuf}
	cmd.Stdout = outWriter
	cmd.Stderr = outWriter
	if err := cmd.Start(); err != nil {
		t.Fatalf("start stat_server: %v", err)
	}
	ls.cmd = cmd

	t.Cleanup(func() {
		ls.stop()
	})

	// Wait for HTTP /json/stats.json AND gRPC TCP listener readiness.
	deadline := time.Now().Add(8 * time.Second)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	httpReady := false
	grpcReady := false
	for time.Now().Before(deadline) {
		if !httpReady {
			resp, err := client.Get("http://" + httpAddr + "/json/stats.json")
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					httpReady = true
				}
			}
		}
		if !grpcReady {
			c, err := net.DialTimeout("tcp", grpcAddr, 300*time.Millisecond)
			if err == nil {
				_ = c.Close()
				grpcReady = true
			}
		}
		if httpReady && grpcReady {
			return ls
		}
		time.Sleep(50 * time.Millisecond)
	}

	ls.logMu.Lock()
	logs := ls.logBuf.String()
	ls.logMu.Unlock()
	t.Fatalf("stat_server failed to become ready (http=%v grpc=%v): logs:\n%s", httpReady, grpcReady, logs)
	return nil
}

func (ls *liveStatServer) stop() {
	if ls == nil || ls.cmd == nil || ls.cmd.Process == nil {
		return
	}
	_ = ls.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_ = ls.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = ls.cmd.Process.Kill()
		<-done
	}
	ls.cmd = nil
}

type lockedBufWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedBufWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (ls *liveStatServer) fetchStats(t *testing.T) (publicServers, adminServers []map[string]any) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}

	// 1. Public GET /json/stats.json
	resp, err := client.Get("http://" + ls.httpAddr + "/json/stats.json")
	if err != nil {
		t.Fatalf("GET /json/stats.json: %v", err)
	}
	var pub struct {
		Servers []map[string]any `json:"servers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&pub); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode /json/stats.json: %v", err)
	}
	_ = resp.Body.Close()

	// 2. JWT Authorize POST /api/admin/authorize
	authBody := fmt.Sprintf(`{"username":%q,"password":%q}`, ls.adminUser, ls.adminPass)
	authResp, err := client.Post("http://"+ls.httpAddr+"/api/admin/authorize", "application/json", strings.NewReader(authBody))
	if err != nil {
		t.Fatalf("POST /api/admin/authorize: %v", err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(authResp.Body).Decode(&tok); err != nil {
		_ = authResp.Body.Close()
		t.Fatalf("decode JWT response: %v", err)
	}
	_ = authResp.Body.Close()
	if tok.AccessToken == "" {
		t.Fatal("empty JWT access_token from stat_server")
	}

	// 3. Authenticated GET /api/admin/stats.json
	admReq, _ := http.NewRequest(http.MethodGet, "http://"+ls.httpAddr+"/api/admin/stats.json", nil)
	admReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	admResp, err := client.Do(admReq)
	if err != nil {
		t.Fatalf("GET /api/admin/stats.json: %v", err)
	}
	var adm struct {
		Servers []map[string]any `json:"servers"`
	}
	if err := json.NewDecoder(admResp.Body).Decode(&adm); err != nil {
		_ = admResp.Body.Close()
		t.Fatalf("decode /api/admin/stats.json: %v", err)
	}
	_ = admResp.Body.Close()

	return pub.Servers, adm.Servers
}

func waitForServerNode(t *testing.T, ls *liveStatServer, nodeName string) (pubNode, admNode map[string]any) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pub, adm := ls.fetchStats(t)
		var pMatch, aMatch map[string]any
		for _, s := range pub {
			if s["name"] == nodeName && s["online4"] == true {
				pMatch = s
			}
		}
		for _, s := range adm {
			if s["name"] == nodeName && s["online4"] == true {
				aMatch = s
			}
		}
		if pMatch != nil && aMatch != nil {
			return pMatch, aMatch
		}
		time.Sleep(100 * time.Millisecond)
	}
	pub, adm := ls.fetchStats(t)
	t.Fatalf("timed out waiting for node %q online4=true in /json/stats.json (%v) and /api/admin/stats.json (%v)", nodeName, pub, adm)
	return nil, nil
}

func TestLiveStatServerHTTPAndGRPCAllModes(t *testing.T) {
	if _, err := os.Stat(upstreamStatServerBin); err != nil {
		t.Skipf("real upstream stat_server not found at %s", upstreamStatServerBin)
	}

	t.Run("HTTP_Protobuf_JSON_And_GRPC_H2C", func(t *testing.T) {
		ls := startLiveStatServer(t, 0, "", "127.0.0.1")

		// HTTP Protobuf single mode (h1/p1).
		repProto, err := NewReporter(&config.Config{
			Addr: "http://" + ls.httpAddr + "/report",
			User: "h1",
			Pass: "p1",
		}, "v1.0.0-live")
		if err != nil {
			t.Fatalf("NewReporter HTTP proto: %v", err)
		}
		defer repProto.Close()
		if err := repProto.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			t.Fatalf("HTTP Protobuf live report failed: %v", err)
		}
		pub1, adm1 := waitForServerNode(t, ls, "h1")
		if pub1["tcp_count"] != float64(12) {
			t.Errorf("h1 tcp_count=%v, want 12", pub1["tcp_count"])
		}
		sys1, _ := adm1["sys_info"].(map[string]any)
		if sys1 == nil || sys1["cpu_vender_id"] != "MediaTek MT7620A" {
			t.Errorf("h1 admin sys_info=%#v, want cpu_vender_id=MediaTek MT7620A", adm1["sys_info"])
		}

		// HTTP JSON single mode (h2/p2).
		repJSON, err := NewReporter(&config.Config{
			Addr: "http://" + ls.httpAddr + "/report",
			User: "h2",
			Pass: "p2",
			JSON: true,
		}, "v1.0.0-live")
		if err != nil {
			t.Fatalf("NewReporter HTTP json: %v", err)
		}
		defer repJSON.Close()
		if err := repJSON.Report(context.Background(), sampleStatRequest("h2", "", "")); err != nil {
			t.Fatalf("HTTP JSON live report failed: %v", err)
		}
		_, adm2 := waitForServerNode(t, ls, "h2")
		sys2, _ := adm2["sys_info"].(map[string]any)
		if sys2 == nil || sys2["os_release"] != "OpenWrt 23.05" {
			t.Errorf("h2 admin sys_info=%#v", adm2["sys_info"])
		}

		// gRPC h2c Group mode (g1/gp1).
		repGRPC, err := NewReporter(&config.Config{
			Addr: "grpc://" + ls.grpcAddr,
			GID:  "g1",
			Pass: "gp1",
		}, "v1.0.0-live")
		if err != nil {
			t.Fatalf("NewReporter gRPC h2c: %v", err)
		}
		defer repGRPC.Close()
		if err := repGRPC.Report(context.Background(), sampleStatRequest("grp-h2c-node", "g1", "MT7620-H2C")); err != nil {
			t.Fatalf("gRPC h2c group report failed: %v", err)
		}
		pubG, admG := waitForServerNode(t, ls, "grp-h2c-node")
		if pubG["gid"] != "g1" || pubG["alias"] != "MT7620-H2C" {
			t.Errorf("group node mismatch: %+v", pubG)
		}
		sysG, _ := admG["sys_info"].(map[string]any)
		if sysG == nil || sysG["cpu_vender_id"] != "MediaTek MT7620A" {
			t.Errorf("group admin sys_info=%#v", admG["sys_info"])
		}

		// gRPC h2c wrong password -> UNAUTHENTICATED (code 16).
		repBadAuth, _ := NewReporter(&config.Config{
			Addr: "grpc://" + ls.grpcAddr,
			User: "h1",
			Pass: "wrong-password",
		}, "v1.0.0-live")
		defer repBadAuth.Close()
		err = repBadAuth.Report(context.Background(), sampleStatRequest("h1", "", ""))
		var gerr *GRPCStatusError
		if !errors.As(err, &gerr) || gerr.Code != 16 {
			t.Fatalf("expected GRPCStatusError code=16, got %v", err)
		}
		if repBadAuth.LastPeerIP() != nil {
			t.Fatalf("failed gRPC auth must not commit LastPeerIP, got %v", repBadAuth.LastPeerIP())
		}
	})

	t.Run("GRPC_TLS_Mode1", func(t *testing.T) {
		pki := generateTestPKI(t, "live-tls1")
		ls := startLiveStatServer(t, 1, pki.dir, "127.0.0.1")
		_, grpcPort, _ := net.SplitHostPort(ls.grpcAddr)

		// Valid --ca-cert on 127.0.0.1 and localhost.
		for _, host := range []string{"127.0.0.1", "localhost"} {
			rep, err := NewReporter(&config.Config{
				Addr:   fmt.Sprintf("grpcs://%s:%s", host, grpcPort),
				User:   "h1",
				Pass:   "p1",
				CACert: pki.caPath,
			}, "v1.0.0-tls")
			if err != nil {
				t.Fatalf("NewReporter grpcs %s: %v", host, err)
			}
			if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
				_ = rep.Close()
				t.Fatalf("grpcs %s report failed: %v", host, err)
			}
			_ = rep.Close()
		}
		waitForServerNode(t, ls, "h1")

		// --insecure succeeds.
		repInsec, _ := NewReporter(&config.Config{
			Addr:     "grpcs://" + ls.grpcAddr,
			User:     "h2",
			Pass:     "p2",
			Insecure: true,
		}, "v1.0.0-tls")
		if err := repInsec.Report(context.Background(), sampleStatRequest("h2", "", "")); err != nil {
			t.Fatalf("grpcs --insecure failed: %v", err)
		}
		_ = repInsec.Close()
		waitForServerNode(t, ls, "h2")

		// Without CA fails cleanly.
		repNoCA, _ := NewReporter(&config.Config{
			Addr: "grpcs://" + ls.grpcAddr,
			User: "h1",
			Pass: "p1",
		}, "v1.0.0-tls")
		if err := repNoCA.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
			t.Fatal("expected grpcs without CA to fail")
		}
		_ = repNoCA.Close()
	})

	t.Run("GRPC_MTLS_Mode2", func(t *testing.T) {
		pki := generateTestPKI(t, "live-mtls")
		pkiOther := generateTestPKI(t, "live-other")
		ls := startLiveStatServer(t, 2, pki.dir, "127.0.0.1")
		_, grpcPort, _ := net.SplitHostPort(ls.grpcAddr)

		// Valid mTLS on 127.0.0.1 & localhost.
		for _, host := range []string{"127.0.0.1", "localhost"} {
			rep, err := NewReporter(&config.Config{
				Addr:   fmt.Sprintf("grpcs://%s:%s", host, grpcPort),
				User:   "h1",
				Pass:   "p1",
				MTLS:   true,
				TLSDir: pki.dir,
			}, "v1.0.0-mtls")
			if err != nil {
				t.Fatalf("NewReporter mTLS %s: %v", host, err)
			}
			if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
				_ = rep.Close()
				t.Fatalf("mTLS %s report failed: %v", host, err)
			}
			if rep.LastPeerIP() == nil {
				_ = rep.Close()
				t.Fatalf("expected non-nil LastPeerIP on mTLS success")
			}
			_ = rep.Close()
		}
		_, adm := waitForServerNode(t, ls, "h1")
		if sys, _ := adm["sys_info"].(map[string]any); sys == nil || sys["cpu_vender_id"] != "MediaTek MT7620A" {
			t.Fatalf("mTLS admin sys_info=%#v", adm["sys_info"])
		}

		// Missing client cert fails AND LastPeerIP stays nil.
		repNoCert, _ := NewReporter(&config.Config{
			Addr:   "grpcs://" + ls.grpcAddr,
			User:   "h1",
			Pass:   "p1",
			CACert: pki.caPath,
		}, "v1.0.0-mtls")
		if err := repNoCert.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
			t.Fatal("expected mTLS failure without client cert")
		}
		if repNoCert.LastPeerIP() != nil {
			t.Fatalf("LastPeerIP polluted on mTLS failure: %v", repNoCert.LastPeerIP())
		}
		_ = repNoCert.Close()

		// Untrusted client cert fails AND LastPeerIP stays nil.
		repUntrusted, _ := NewReporter(&config.Config{
			Addr:   "grpcs://" + ls.grpcAddr,
			User:   "h1",
			Pass:   "p1",
			MTLS:   true,
			TLSDir: pkiOther.dir,
			CACert: pki.caPath,
		}, "v1.0.0-mtls")
		if err := repUntrusted.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
			t.Fatal("expected mTLS failure with untrusted client cert")
		}
		if repUntrusted.LastPeerIP() != nil {
			t.Fatalf("LastPeerIP polluted on untrusted client cert: %v", repUntrusted.LastPeerIP())
		}
		_ = repUntrusted.Close()
	})

	// Optional IPv6 [::1] live gRPC TLS check when IPv6 loopback is available.
	t.Run("GRPC_TLS_IPv6_Loopback", func(t *testing.T) {
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		_ = ln.Close()

		pki := generateTestPKI(t, "live-v6")
		ls := startLiveStatServer(t, 1, pki.dir, "::1")

		rep, err := NewReporter(&config.Config{
			Addr:   "grpcs://" + ls.grpcAddr,
			User:   "h1",
			Pass:   "p1",
			CACert: pki.caPath,
		}, "v1.0.0-v6")
		if err != nil {
			t.Fatalf("NewReporter IPv6 grpcs: %v", err)
		}
		defer rep.Close()

		if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			t.Fatalf("IPv6 grpcs report failed: %v", err)
		}
		if got := rep.LastPeerIP(); !got.Equal(net.IPv6loopback) {
			t.Fatalf("IPv6 LastPeerIP=%v, want ::1", got)
		}
		waitForServerNode(t, ls, "h1")
	})

	// Quick bufio check to ensure unused imports never sneak in: test live HTTP proxy forwarding to real stat_server.
	t.Run("LiveStatServerViaHTTPProxy", func(t *testing.T) {
		ls := startLiveStatServer(t, 0, "", "127.0.0.1")
		proxyURL, fwdHits, _ := startMockHTTPProxy(t, "", nil)
		rep, err := NewReporter(&config.Config{
			Addr:  "http://" + ls.httpAddr + "/report",
			User:  "h1",
			Pass:  "p1",
			Proxy: proxyURL,
		}, "v1.0.0-proxied")
		if err != nil {
			t.Fatalf("NewReporter proxied live: %v", err)
		}
		defer rep.Close()
		if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			t.Fatalf("proxied live report failed: %v", err)
		}
		if fwdHits.Load() < 1 {
			t.Fatal("expected live report to go through explicit HTTP proxy")
		}
		waitForServerNode(t, ls, "h1")
	})
}

// ============================================================================
// Tier-5 Adversarial Remediation & Coverage Hardening Tests (C2-01, C2-03, C2-04, C2-06, C2-07)
// ============================================================================

func TestHTTPReporterRejectsAllRedirectsAndPreventsLeaks(t *testing.T) {
	t.Parallel()

	pki := generateTestPKI(t, "redir-https")

	var targetHits atomic.Int32
	var leakedAuth atomic.Value
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		leakedAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	for _, code := range []int{301, 302, 303, 307, 308} {
		code := code
		t.Run(fmt.Sprintf("HTTPS_to_HTTP_downgrade_%d", code), func(t *testing.T) {
			beforeHits := targetHits.Load()
			redirSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", targetSrv.URL+"/steal")
				w.WriteHeader(code)
				_, _ = w.Write([]byte("redirecting to login portal"))
			}))
			redirSrv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLSCert}}
			redirSrv.StartTLS()
			defer redirSrv.Close()

			rep, err := NewReporter(&config.Config{
				Addr:   redirSrv.URL + "/report",
				User:   "h1",
				Pass:   "SUPERSECRET_REDIR_PW",
				CACert: pki.caPath,
			}, "1.8.2")
			if err != nil {
				t.Fatalf("NewReporter: %v", err)
			}
			defer rep.Close()

			err = rep.Report(context.Background(), sampleStatRequest("h1", "", ""))
			if err == nil {
				t.Fatalf("expected HTTPStatusError on %d redirect, got nil", code)
			}
			var statusErr *HTTPStatusError
			if !errors.As(err, &statusErr) || statusErr.StatusCode != code {
				t.Fatalf("expected *HTTPStatusError{%d}, got %T (%v)", code, err, err)
			}
			if targetHits.Load() != beforeHits {
				t.Fatalf("redirect target received request on HTTP %d (leakedAuth=%v)", code, leakedAuth.Load())
			}
			if rep.LastPeerIP() != nil {
				t.Fatalf("LastPeerIP must stay nil after rejected %d redirect, got %v", code, rep.LastPeerIP())
			}
		})
	}
}

func TestMTLSRootCAPinningRejectsSystemCA(t *testing.T) {
	// Not parallel because t.Setenv mutates SSL_CERT_FILE.
	pkiPrivate := generateTestPKI(t, "mtls-private")
	pkiRogue := generateTestPKI(t, "mtls-rogue-system")

	// Inject rogue CA into OS trust store via SSL_CERT_FILE.
	t.Setenv("SSL_CERT_FILE", pkiRogue.caPath)
	t.Setenv("SSL_CERT_DIR", t.TempDir())

	// Rogue HTTPS/HTTP2 server signed by rogue CA (trusted by SystemCertPool, NOT by pkiPrivate/ca.pem).
	var rogueHits atomic.Int32
	rogueSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rogueHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	rogueSrv.EnableHTTP2 = true
	rogueSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pkiRogue.serverTLSCert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	rogueSrv.StartTLS()
	defer rogueSrv.Close()

	// 1. mTLS HTTP reporter pinned strictly to pkiPrivate MUST reject rogueSrv.
	repHTTP, err := NewReporter(&config.Config{
		Addr:   rogueSrv.URL + "/report",
		User:   "h1",
		Pass:   "MTLS_SECRET",
		MTLS:   true,
		TLSDir: pkiPrivate.dir,
	}, "1.8.2")
	if err != nil {
		t.Fatalf("NewReporter HTTP mTLS: %v", err)
	}
	defer repHTTP.Close()
	if err := repHTTP.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
		t.Fatal("mTLS HTTP reporter unexpectedly trusted rogue CA from SSL_CERT_FILE")
	}

	// 2. mTLS gRPC reporter pinned strictly to pkiPrivate MUST reject rogueSrv.
	rogueHostPort := strings.TrimPrefix(rogueSrv.URL, "https://")
	repGRPC, err := NewReporter(&config.Config{
		Addr:   "grpcs://" + rogueHostPort,
		User:   "h1",
		Pass:   "MTLS_SECRET",
		MTLS:   true,
		TLSDir: pkiPrivate.dir,
	}, "1.8.2")
	if err != nil {
		t.Fatalf("NewReporter gRPC mTLS: %v", err)
	}
	defer repGRPC.Close()
	if err := repGRPC.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
		t.Fatal("mTLS gRPC reporter unexpectedly trusted rogue CA from SSL_CERT_FILE")
	}

	if rogueHits.Load() != 0 {
		t.Fatalf("rogue server received %d requests; mTLS pinning failed", rogueHits.Load())
	}

	// 3. Bare router env: BuildTLSConfig(..., mtls=true, ...) pins ONLY ca.pem (zero embedded Mozilla CAs).
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "nonexistent.pem"))
	t.Setenv("SSL_CERT_DIR", filepath.Join(t.TempDir(), "nonexistent_dir"))
	tlsCfg, err := BuildTLSConfig("", false, true, pkiPrivate.dir, "")
	if err != nil {
		t.Fatalf("BuildTLSConfig bare router mTLS: %v", err)
	}
	if tlsCfg.RootCAs == nil || tlsCfg.RootCAs.Equal(pkiRogue.caPool) {
		t.Fatal("BuildTLSConfig mTLS RootCAs invalid")
	}
	if !tlsCfg.RootCAs.Equal(pkiPrivate.caPool) {
		t.Fatal("BuildTLSConfig mTLS RootCAs must equal pinned pkiPrivate.caPool with zero extra system/Mozilla CAs")
	}
}

func TestProxyAndTargetURLValidationRedactsPasswords(t *testing.T) {
	t.Parallel()

	const secret = "MY_SUPER_SECRET_URL_PASS_42"
	longPass := strings.Repeat("S", 256)

	badProxies := []string{
		"socks5://alice:" + secret + "@127.0.0.1:0",
		"http://alice:" + secret + "@127.0.0.1:8080/unexpected",
		"http://alice:" + secret + "@127.0.0.1:8080?q=1",
		"ftp://alice:" + secret + "@127.0.0.1:21",
		"socks5://alice:" + secret + "\n@127.0.0.1:1080",
		"socks5://alice:" + secret + "@[::1/bad",
		"socks5://:" + secret + "@127.0.0.1:1080",
		"socks5://alice:" + longPass + "@127.0.0.1:1080",
	}
	for _, raw := range badProxies {
		_, err := parseProxyURL(raw)
		if err == nil {
			t.Fatalf("parseProxyURL(%q) unexpectedly succeeded", raw)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), longPass) {
			t.Fatalf("parseProxyURL error leaked cleartext password: %q", err.Error())
		}
	}

	badTargets := []string{
		"http://alice:" + secret + "@127.0.0.1:0/report",
		"ftp://alice:" + secret + "@127.0.0.1:8080/report",
		"http://alice:" + secret + "@[::1/report",
		"http://alice:" + secret + "\x07@127.0.0.1:8080/report",
		"http://alice:" + secret + "@bad$host/report",
	}
	for _, raw := range badTargets {
		_, _, err := validateTargetAddr(raw)
		if err == nil {
			t.Fatalf("validateTargetAddr(%q) unexpectedly succeeded", raw)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("validateTargetAddr error leaked cleartext password: %q", err.Error())
		}
	}
}

func TestNoProxyIPv4MappedIPv6CIDRAndEnvProxyDelegation(t *testing.T) {
	t.Run("ipv4_mapped_ipv6_cidr_matching", func(t *testing.T) {
		m := newNoProxyMatcher("::ffff:127.0.0.0/104,::ffff:192.168.1.5/128")
		for _, tc := range []struct {
			addr string
			want bool
		}{
			{"127.0.0.1:8080", true},
			{"[::ffff:127.0.0.1]:8080", true},
			{"127.255.0.1", true}, // portless matchesAddr fallback
			{"192.168.1.5:443", true},
			{"[::ffff:192.168.1.5]:443", true},
			{"192.168.1.6:443", false},
			{"10.0.0.1:80", false},
		} {
			if got := m.matchesAddr(tc.addr); got != tc.want {
				t.Errorf("matchesAddr(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		}
	})

	t.Run("BuildHTTPClient_empty_proxy_with_no_proxy_delegates_to_env", func(t *testing.T) {
		c, err := BuildHTTPClient("", "bypass.example.com", nil, 2*time.Second)
		if err != nil {
			t.Fatalf("BuildHTTPClient: %v", err)
		}
		defer c.CloseIdleConnections()
		tr := c.Transport.(*http.Transport)

		reqBypass, _ := http.NewRequest(http.MethodGet, "http://bypass.example.com/test", nil)
		if p, err := tr.Proxy(reqBypass); err != nil || p != nil {
			t.Fatalf("expected nil proxy for bypassed host, got (%v, %v)", p, err)
		}
		reqProxied, _ := http.NewRequest(http.MethodGet, "http://other.example.com/test", nil)
		wantP, wantErr := http.ProxyFromEnvironment(reqProxied)
		gotP, gotErr := tr.Proxy(reqProxied)
		if (gotErr != nil) != (wantErr != nil) || fmt.Sprint(gotP) != fmt.Sprint(wantP) {
			t.Fatalf("env proxy delegation mismatch: got (%v, %v), want (%v, %v)", gotP, gotErr, wantP, wantErr)
		}
	})
}

type fakeStringAddr string

func (a fakeStringAddr) Network() string { return "custom" }
func (a fakeStringAddr) String() string  { return string(a) }

type fakeAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c fakeAddrConn) RemoteAddr() net.Addr { return c.remote }

type errShortWriter struct {
	err   error
	short bool
}

func (w errShortWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.short {
		return 0, nil
	}
	return len(p), nil
}

type staticRoundTripper func(*http.Request) (*http.Response, error)

func (f staticRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type brokenReadCloser struct{ err error }

func (b brokenReadCloser) Read([]byte) (int, error) { return 0, b.err }
func (b brokenReadCloser) Close() error             { return nil }

func TestTransportCoverageHardening(t *testing.T) {
	t.Parallel()

	t.Run("GRPCStatusError_and_all_17_status_codes_plus_unknown", func(t *testing.T) {
		wantNames := []string{
			"OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED",
			"NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED",
			"FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED",
			"INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED",
		}
		for code, want := range wantNames {
			if got := grpcStatusName(code); got != want {
				t.Errorf("grpcStatusName(%d) = %q, want %q", code, got, want)
			}
		}
		if got := grpcStatusName(99); got != "CODE_99" {
			t.Errorf("grpcStatusName(99) = %q, want CODE_99", got)
		}
		eWithMsg := &GRPCStatusError{Code: 16, Message: "bad token"}
		if got := eWithMsg.Error(); got != "grpc status 16 (UNAUTHENTICATED): bad token" {
			t.Errorf("GRPCStatusError with msg = %q", got)
		}
		eNoMsg := &GRPCStatusError{Code: 14}
		if got := eNoMsg.Error(); got != "grpc status 14 (UNAVAILABLE)" {
			t.Errorf("GRPCStatusError without msg = %q", got)
		}
	})

	t.Run("GRPCReporter_non200_with_grpc_status_and_midbody_read_error", func(t *testing.T) {
		// HTTP 401 carrying grpc-status: 16
		r1 := &GRPCReporter{
			targetURL: "http://127.0.0.1:9394/server_status.ServerStatus/Report",
			client: &http.Client{
				Transport: staticRoundTripper(func(*http.Request) (*http.Response, error) {
					hdr := make(http.Header)
					hdr.Set("Grpc-Status", "16")
					hdr.Set("Grpc-Message", "denied%20now")
					return &http.Response{
						Proto:      "HTTP/2.0",
						ProtoMajor: 2,
						StatusCode: http.StatusUnauthorized,
						Header:     hdr,
						Body:       io.NopCloser(strings.NewReader("")),
					}, nil
				}),
			},
		}
		err := r1.Report(context.Background(), sampleStatRequest("h1", "", ""))
		var gErr *GRPCStatusError
		if !errors.As(err, &gErr) || gErr.Code != 16 || gErr.Message != "denied now" {
			t.Fatalf("HTTP 401 + grpc-status err = %v", err)
		}

		// Mid-body read error
		r2 := &GRPCReporter{
			targetURL: "http://127.0.0.1:9394/server_status.ServerStatus/Report",
			client: &http.Client{
				Transport: staticRoundTripper(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						Proto:      "HTTP/2.0",
						ProtoMajor: 2,
						StatusCode: http.StatusOK,
						Body:       brokenReadCloser{err: io.ErrUnexpectedEOF},
					}, nil
				}),
			},
		}
		if err := r2.Report(context.Background(), sampleStatRequest("h1", "", "")); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("mid-body read err = %v, want ErrUnexpectedEOF", err)
		}
	})

	t.Run("HTTPStatusError_and_sanitizeBodySnippet_and_extractPeerIP", func(t *testing.T) {
		eEmpty := &HTTPStatusError{StatusCode: 502}
		if got := eEmpty.Error(); !strings.Contains(got, "502 Bad Gateway") {
			t.Errorf("HTTPStatusError empty status/body = %q", got)
		}
		if got := sanitizeBodySnippet(nil); got != "" {
			t.Errorf("sanitizeBodySnippet(nil) = %q", got)
		}
		// 200-byte boundary with multi-byte UTF-8 runes
		longASCII := bytes.Repeat([]byte("a"), 250)
		if got := sanitizeBodySnippet(longASCII); len(got) != maxHTTPErrorSnippetCleaned {
			t.Errorf("sanitizeBodySnippet(250 ASCII) len=%d, want %d", len(got), maxHTTPErrorSnippetCleaned)
		}
		prefix199 := append(bytes.Repeat([]byte("a"), 199), []byte("中")...)
		if got := sanitizeBodySnippet(prefix199); len(got) != 199 {
			t.Errorf("sanitizeBodySnippet(199+3B UTF-8) len=%d, want 199", len(got))
		}

		// extractPeerIP non-*net.TCPAddr fallbacks
		if ip := extractPeerIP(fakeAddrConn{remote: fakeStringAddr("[2001:db8::1]:443")}); !ip.Equal(net.ParseIP("2001:db8::1")) {
			t.Errorf("extractPeerIP string IPv6:port = %v", ip)
		}
		if ip := extractPeerIP(fakeAddrConn{remote: fakeStringAddr("[::ffff:192.0.2.7]")}); !ip.Equal(net.ParseIP("192.0.2.7")) {
			t.Errorf("extractPeerIP bracketed IPv4-mapped = %v", ip)
		}
		if ip := extractPeerIP(fakeAddrConn{remote: fakeStringAddr("not-an-ip")}); ip != nil {
			t.Errorf("extractPeerIP non-IP = %v, want nil", ip)
		}
		if ip := normalizePeerIP(net.IP{1, 2, 3}); ip != nil {
			t.Errorf("normalizePeerIP(3B) = %v, want nil", ip)
		}
	})

	t.Run("SOCKS5_default_ports_validation_family_handshake_errors_and_writeAll", func(t *testing.T) {
		// Default ports 80 / 443 / 1080
		for _, tc := range []struct {
			raw, want string
		}{
			{"http://proxy.example", "proxy.example:80"},
			{"https://proxy.example", "proxy.example:443"},
			{"socks5://proxy.example", "proxy.example:1080"},
		} {
			p, err := parseProxyURL(tc.raw)
			if err != nil || p.hostPort != tc.want {
				t.Fatalf("parseProxyURL(%q) = (%v, %v), want %q", tc.raw, p, err, tc.want)
			}
		}

		// ipNetForTCP & encodeSOCKS5IP family errors
		if ipNetForTCP("tcp4") != "ip4" || ipNetForTCP("tcp6") != "ip6" || ipNetForTCP("tcp") != "ip" {
			t.Error("ipNetForTCP mismatch")
		}
		if _, _, err := encodeSOCKS5IP("tcp6", netip.MustParseAddr("127.0.0.1")); err == nil {
			t.Error("expected tcp6+IPv4 error")
		}
		if _, _, err := encodeSOCKS5IP("tcp4", netip.MustParseAddr("::1")); err == nil {
			t.Error("expected tcp4+IPv6 error")
		}
		if _, _, err := encodeSOCKS5IP("tcp", netip.Addr{}); err == nil {
			t.Error("expected invalid netip.Addr error")
		}

		// writeAll error and short-write
		if err := writeAll(errShortWriter{err: errors.New("broken pipe")}, []byte("hi")); err == nil {
			t.Error("writeAll expected write error")
		}
		if err := writeAll(errShortWriter{short: true}, []byte("hi")); !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("writeAll short write err = %v, want ErrShortWrite", err)
		}

		// DialContext pre-canceled ctx, unsupported network, bad host/port
		p, _ := parseProxyURL("socks5://127.0.0.1:1080")
		d := newSOCKS5Dialer(p, nil)
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := d.DialContext(canceledCtx, "tcp", "127.0.0.1:80"); !errors.Is(err, context.Canceled) {
			t.Errorf("pre-canceled DialContext err = %v", err)
		}
		for _, tc := range []struct {
			net, addr string
		}{
			{"udp", "127.0.0.1:80"},
			{"tcp", "missing-port"},
			{"tcp", ":80"},
			{"tcp", "127.0.0.1:0"},
			{"tcp", "127.0.0.1:70000"},
			{"tcp", "127.0.0.1:http"},
		} {
			if _, err := d.DialContext(context.Background(), tc.net, tc.addr); err == nil {
				t.Errorf("DialContext(%q, %q) unexpectedly succeeded", tc.net, tc.addr)
			}
		}

		// Handshake protocol errors & truncated EOF at every reply stage using net.Pipe.
		handshakeErrorCases := []struct {
			name    string
			hasAuth bool
			reply   []byte
		}{
			{"unsupported_auth_method_0x01", false, []byte{0x05, 0x01}},
			{"truncated_auth_reply", true, []byte{0x05, 0x02, 0x01}}, // stops after auth method, truncated RFC1929 reply
			{"truncated_connect_header", false, []byte{0x05, 0x00, 0x05, 0x00}},
			{"bad_connect_reply_ver", false, []byte{0x05, 0x00, 0x04, 0x00, 0x00, 0x01}},
			{"truncated_ipv4_bnd", false, []byte{0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0}},
			{"truncated_ipv6_bnd", false, []byte{0x05, 0x00, 0x05, 0x00, 0x00, 0x04, 0, 1, 2}},
			{"truncated_domain_len", false, []byte{0x05, 0x00, 0x05, 0x00, 0x00, 0x03}},
			{"truncated_domain_body", false, []byte{0x05, 0x00, 0x05, 0x00, 0x00, 0x03, 0x05, 'a', 'b'}},
		}
		for _, tc := range handshakeErrorCases {
			tc := tc
			t.Run("handshake_"+tc.name, func(t *testing.T) {
				c1, c2 := net.Pipe()
				defer c1.Close()
				go func() {
					defer c2.Close()
					// Drain greeting
					buf := make([]byte, 4)
					_, _ = c2.Read(buf)
					// Write method reply (first 2 bytes)
					_, _ = c2.Write(tc.reply[:2])
					if len(tc.reply) > 2 {
						// Drain auth or connect request
						req := make([]byte, 64)
						_, _ = c2.Read(req)
						_, _ = c2.Write(tc.reply[2:])
					}
				}()
				sd := &socks5Dialer{hasAuth: tc.hasAuth, username: "u", password: "p"}
				if err := sd.handshake(c1, socks5ATYPIPv4, []byte{127, 0, 0, 1}, 80); err == nil {
					t.Errorf("%s: expected handshake error, got nil", tc.name)
				}
			})
		}
	})
}

func TestRound2ProxyAndTargetURLRedactionEdgeCases(t *testing.T) {
	t.Parallel()

	const secret = "SECRET_PW_9876"
	const pre = "PRE_SECRET_FRAG"

	proxyCases := []struct {
		name      string
		raw       string
		forbidden []string
	}{
		{"opaque_socks5", "socks5:alice:" + secret + "@127.0.0.1:1080", []string{secret}},
		{"opaque_socks5_ctrl", "socks5:alice:" + secret + "\n@127.0.0.1:1080", []string{secret}},
		{"single_slash_http", "http:/alice:" + secret + "@127.0.0.1:8080", []string{secret}},
		{"single_slash_https", "https:/alice:" + secret + "@127.0.0.1:8443", []string{secret}},
		{"no_scheme", "alice:" + secret + "@127.0.0.1:1080", []string{secret}},
		{"no_scheme_colon_in_pw", "alice:" + pre + ":" + secret + "@127.0.0.1:1080", []string{pre, secret}},
		{"slash_in_pass", "socks5://alice:" + pre + "/" + secret + "@127.0.0.1:1080", []string{pre, secret}},
		{"num_slash_in_pass", "socks5://alice:1234/" + secret + "@127.0.0.1:1080", []string{"1234", secret}},
		{"bad_port_num_slash_in_pass", "socks5://alice:123456/" + secret + "@127.0.0.1:1080", []string{"123456", secret}},
		{"qmark_in_pass", "socks5://alice:" + pre + "?" + secret + "@127.0.0.1:1080", []string{pre, secret}},
		{"hash_in_pass", "socks5://alice:" + pre + "#" + secret + "@127.0.0.1:1080", []string{pre, secret}},
		{"num_qmark_in_pass", "socks5://alice:1234?" + secret + "@127.0.0.1:1080", []string{"1234", secret}},
		{"num_hash_in_pass", "socks5://alice:1234#" + secret + "@127.0.0.1:1080", []string{"1234", secret}},
		{"at_and_slash_in_pass", "socks5://alice:" + pre + "@mid/" + secret + "@127.0.0.1:1080", []string{pre, secret}},
		{"triple_slash_socks5", "socks5:///alice:" + secret + "@127.0.0.1:1080", []string{secret}},
		{"scheme_relative", "//alice:" + secret + "@127.0.0.1:1080", []string{secret}},
		{"bad_escape_in_pass", "socks5://alice:" + secret + "%ZZ@127.0.0.1:1080", []string{secret, "%ZZ"}},
		{"user_named_http_opaque", "http:" + secret + "@127.0.0.1:8080", []string{secret}},
		{"num_slash_qmark_in_pass", "socks5://alice:1234/" + secret + "?tail@127.0.0.1:1080", []string{"1234", secret, "tail"}},
		{"num_slash_hash_in_pass", "socks5://alice:1234/" + secret + "#frag@127.0.0.1:1080", []string{"1234", secret, "frag"}},
		{"at_slash_qmark_in_pass", "socks5://alice:" + pre + "@mid/" + secret + "?tail@127.0.0.1:1080", []string{pre, secret, "tail"}},
		{"at_slash_hash_in_pass", "socks5://alice:" + pre + "@mid/" + secret + "#frag@127.0.0.1:1080", []string{pre, secret, "frag"}},
		{"at_then_bad_ipv6_slash_at", "socks5://alice:" + pre + "@[bad:" + secret + "]/x@127.0.0.1:1080", []string{pre, secret}},
		{"at_then_bad_zone_slash_at", "socks5://alice:" + pre + "@[fe80::1%25MY!SECRET]/x@127.0.0.1:1080", []string{pre, "MY!SECRET"}},
		{"at_then_bad_port_slash_at", "socks5://alice:" + pre + "@mid:99999/" + secret + "@127.0.0.1:1080", []string{pre, "99999", secret}},
		{"at_then_multi_colon_slash_at", "socks5://alice:" + pre + "@a:b:1234/" + secret + "@127.0.0.1:1080", []string{pre, "a:b:1234", secret}},
		{"at_then_nonnum_port_slash_at", "socks5://alice:" + pre + "@mid:abc/" + secret + "@127.0.0.1:1080", []string{pre, "abc", secret}},
		{"at_then_invalid_host_char_at", "socks5://alice:" + pre + "@mid!" + secret + "/x@127.0.0.1:1080", []string{pre, secret, "'!'"}},
		{"bracket_ipv6_user_slash_at", "socks5://[::1]:1234/" + secret + "@127.0.0.1:1080", []string{"1234", secret}},
	}
	for _, tc := range proxyCases {
		t.Run("proxy_"+tc.name, func(t *testing.T) {
			_, err := parseProxyURL(tc.raw)
			if err == nil {
				t.Fatalf("parseProxyURL(%q) unexpectedly succeeded", tc.raw)
			}
			msg := err.Error()
			for _, f := range tc.forbidden {
				if strings.Contains(msg, f) {
					t.Fatalf("parseProxyURL error leaked %q: %q", f, msg)
				}
			}
		})
	}

	targetCases := []struct {
		name      string
		raw       string
		forbidden []string
	}{
		{"qmark_in_pw", "http://u:" + secret + "?tail@127.0.0.1:8080/report", []string{secret, "tail"}},
		{"hash_in_pw", "https://u:" + secret + "#frag@127.0.0.1:8443/report", []string{secret, "frag"}},
		{"slash_in_pw", "grpcs://u:" + secret + "/path@127.0.0.1:9394", []string{secret, "/path"}},
		{"bad_port_num_slash", "http://u:123456/" + secret + "@127.0.0.1:8080/report", []string{"123456", secret}},
		{"opaque_http", "http:alice:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"single_slash_https", "https:/alice:" + secret + "@127.0.0.1:8443/report", []string{secret}},
		{"no_scheme", "alice:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"no_scheme_ctrl", "u:" + secret + "\nTAIL@127.0.0.1:8080/report", []string{secret, "TAIL"}},
		{"triple_slash", "http:///alice:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"bad_escape", "http://alice:" + secret + "%ZZ@127.0.0.1:8080/report", []string{secret, "%ZZ"}},
		{"bad_ipv6_with_at", "http://[alice:" + secret + "]/x@127.0.0.1:8080", []string{secret}},
		{"at_then_bad_ipv6_slash_at", "http://alice:" + pre + "@[bad:" + secret + "]/x@127.0.0.1:8080/report", []string{pre, secret}},
		{"at_then_bad_zone_slash_at", "http://alice:" + pre + "@[fe80::1%25MY!SECRET]/x@127.0.0.1:8080/report", []string{pre, "MY!SECRET"}},
		{"at_then_bad_port_slash_at", "http://alice:" + pre + "@mid:99999/" + secret + "@127.0.0.1:8080/report", []string{pre, "99999", secret}},
		{"at_then_multi_colon_slash_at", "http://alice:" + pre + "@a:b:1234/" + secret + "@127.0.0.1:8080/report", []string{pre, "a:b:1234", secret}},
		{"at_then_bad_ipv6_slash_qmark_at", "http://alice:" + pre + "@[bad:" + secret + "]/x?tail@127.0.0.1:8080/report", []string{pre, secret, "tail"}},
		{"at_then_bad_zone_slash_hash_at", "http://alice:" + pre + "@[fe80::1%25MY!SECRET]/x#frag@127.0.0.1:8080/report", []string{pre, "MY!SECRET", "frag"}},
		{"at_then_invalid_host_char_at", "http://alice:" + pre + "@mid!" + secret + "/x@127.0.0.1:8080/report", []string{pre, secret, "'!'"}},
	}
	for _, tc := range targetCases {
		t.Run("target_"+tc.name, func(t *testing.T) {
			_, _, err := validateTargetAddr(tc.raw)
			if err == nil {
				t.Fatalf("validateTargetAddr(%q) unexpectedly succeeded", tc.raw)
			}
			msg := err.Error()
			for _, f := range tc.forbidden {
				if strings.Contains(msg, f) {
					t.Fatalf("validateTargetAddr error leaked %q: %q", f, msg)
				}
			}
		})
	}

	t.Run("normal_non_credentialed_errors_preserved", func(t *testing.T) {
		for _, validRaw := range []string{
			"http://127.0.0.1:8080/report?email=a@b",
			"http://[::1]:8080/report?email=a@b",
			"http://127.0.0.1/report?email=a@b",
		} {
			if got := config.RedactURL(validRaw, false); got != validRaw {
				t.Errorf("config.RedactURL(%q, false) = %q, want unchanged", validRaw, got)
			}
			if _, _, err := validateTargetAddr(validRaw); err != nil {
				t.Errorf("validateTargetAddr(%q) error = %v, want nil", validRaw, err)
			}
		}
		if _, err := parseProxyURL("socks5://127.0.0.1:1080/badpath"); err == nil || !strings.Contains(err.Error(), `"/badpath"`) {
			t.Errorf("expected normal proxy unexpected path error, got %v", err)
		}
		if _, err := parseProxyURL("socks5://alice:pw@127.0.0.1:1080/badpath"); err == nil || !strings.Contains(err.Error(), `"/badpath"`) || strings.Contains(err.Error(), "pw") {
			t.Errorf("expected credentialed proxy unexpected path error preserving /badpath without leaking pw, got %v", err)
		}
		if _, _, err := validateTargetAddr("http://127.0.0.1:99999/report"); err == nil || !strings.Contains(err.Error(), `"99999"`) {
			t.Errorf("expected normal target port range error, got %v", err)
		}
		if _, _, err := validateTargetAddr("http://127.0.0.1:abc/report"); err == nil || !strings.Contains(err.Error(), `":abc"`) {
			t.Errorf("expected normal target invalid port error, got %v", err)
		}
		if _, _, err := validateTargetAddr("http://bad!host:8080/report"); err == nil || !strings.Contains(err.Error(), `'!'`) {
			t.Errorf("expected normal target invalid hostname char error, got %v", err)
		}
		if got := config.RedactURLError(url.InvalidHostError("!"), "http://u:p@host"); got.Error() != "invalid character in host name" {
			t.Errorf("config.RedactURLError(InvalidHostError) = %v", got)
		}
	})
}

func TestCombinatorialProxyAndTargetURLCanaryOracle(t *testing.T) {
	t.Parallel()

	const primaryCanary = "CANARY_PW_987654"

	prefixes := []string{
		"http://", "https://", "grpc://", "grpcs://",
		"socks5://", "socks5h://", "ftp://", "HTTP://",
		"http:///", "//", "http:", "http:/", "socks5:", "socks5:/", "",
	}
	users := []struct {
		val       string
		forbidden []string
	}{
		{"alice", nil},
		{"", nil},
		{"DOMAIN/alice", nil},
		{"alice?x", nil},
		{"alice#x", nil},
		{"alice+1", nil},
		{"alice!1", nil},
		{"alice@mid/foo", nil},
		{"[::1]", nil},
		{"[fe80::1%25MY!SECRET]", []string{"MY!SECRET"}},
		{"[bad:CANARY]", []string{"CANARY"}},
		{"alice bob", nil},
	}
	passwords := []struct {
		val       string
		forbidden []string
	}{
		{primaryCanary, []string{primaryCanary}},
		{"1234/" + primaryCanary, []string{primaryCanary, "1234/"}},
		{"1234/" + primaryCanary + "?tail", []string{primaryCanary, "1234/", "?tail"}},
		{"1234/" + primaryCanary + "#frag", []string{primaryCanary, "1234/", "#frag"}},
		{primaryCanary + "?tail", []string{primaryCanary, "?tail"}},
		{primaryCanary + "#frag", []string{primaryCanary, "#frag"}},
		{primaryCanary + "/path", []string{primaryCanary, "/path"}},
		{"PRE@mid/" + primaryCanary + "?tail", []string{"PRE@", primaryCanary, "?tail"}},
		{"PRE@[bad:" + primaryCanary + "]/x", []string{"PRE@", primaryCanary}},
		{"PRE@[fe80::1%25CANARY!PW]/x", []string{"PRE@", "CANARY!PW"}},
		{"99999/" + primaryCanary, []string{"99999", primaryCanary}},
		{"MY " + primaryCanary, []string{"MY CANARY", primaryCanary}},
		{primaryCanary + "\u00a0", []string{primaryCanary}},
		{primaryCanary + "\t", []string{primaryCanary}},
		{primaryCanary + "%ZZ", []string{primaryCanary, "%ZZ"}},
		{"a:b:" + primaryCanary, []string{"a:b:", primaryCanary}},
	}
	suffixes := []string{
		"@127.0.0.1:8080/report",
		"@127.0.0.1:1080",
		"@[::1]:8080/report",
		"@[::1]:1080",
		"@127.0.0.1:8080/report?email=a@b",
		"@",
	}

	t.Run("parseProxyURL_17280_zero_leaks", func(t *testing.T) {
		total := 0
		rejected := 0
		leaks := 0
		for _, p := range prefixes {
			for _, u := range users {
				for _, pw := range passwords {
					for _, s := range suffixes {
						total++
						raw := p + u.val + ":" + pw.val + s
						_, err := parseProxyURL(raw)
						if err == nil {
							continue
						}
						rejected++
						msg := err.Error()
						for _, tok := range pw.forbidden {
							if strings.Contains(msg, tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("parseProxyURL(%q) leaked %q -> %q", raw, tok, msg)
								}
							}
						}
						for _, tok := range u.forbidden {
							if strings.Contains(msg, tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("parseProxyURL(%q) leaked user secret %q -> %q", raw, tok, msg)
								}
							}
						}
					}
				}
			}
		}
		if total != 17280 {
			t.Fatalf("checked %d tuples, want 17280", total)
		}
		if rejected == 0 {
			t.Fatal("expected rejected proxy URLs in matrix")
		}
		if leaks > 20 {
			t.Fatalf("total parseProxyURL leaks = %d (first 20 reported)", leaks)
		}
	})

	t.Run("validateTargetAddr_17280_oracle", func(t *testing.T) {
		total := 0
		leaks := 0
		ambiguousAccepted := 0
		ambiguousFTP := 0
		for _, p := range prefixes {
			for _, u := range users {
				for _, pw := range passwords {
					for _, s := range suffixes {
						total++
						raw := p + u.val + ":" + pw.val + s

						isAmbiguousValidScheme := (p == "http://" || p == "https://" || p == "grpc://" || p == "grpcs://" || p == "HTTP://") &&
							(u.val == "alice" || u.val == "[::1]") &&
							(pw.val == "1234/"+primaryCanary+"?tail" || pw.val == "1234/"+primaryCanary+"#frag")
						isAmbiguousFTP := p == "ftp://" &&
							(u.val == "alice" || u.val == "[::1]") &&
							(pw.val == "1234/"+primaryCanary+"?tail" || pw.val == "1234/"+primaryCanary+"#frag")

						_, _, err := validateTargetAddr(raw)
						if isAmbiguousValidScheme {
							if err != nil {
								t.Errorf("expected RFC 3986 valid target %q accepted, got %v", raw, err)
							}
							ambiguousAccepted++
							continue
						}
						if isAmbiguousFTP {
							if err == nil {
								t.Errorf("expected ftp:// target %q rejected", raw)
							}
							ambiguousFTP++
							continue
						}
						if err == nil {
							continue
						}
						msg := err.Error()
						for _, tok := range pw.forbidden {
							if strings.Contains(msg, tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("validateTargetAddr(%q) leaked %q -> %q", raw, tok, msg)
								}
							}
						}
						for _, tok := range u.forbidden {
							if strings.Contains(msg, tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("validateTargetAddr(%q) leaked user secret %q -> %q", raw, tok, msg)
								}
							}
						}
					}
				}
			}
		}
		if total != 17280 || ambiguousAccepted != 120 || ambiguousFTP != 24 {
			t.Fatalf("accounting mismatch: total=%d ambiguousAccepted=%d ambiguousFTP=%d", total, ambiguousAccepted, ambiguousFTP)
		}
		if leaks > 20 {
			t.Fatalf("total validateTargetAddr leaks = %d (first 20 reported)", leaks)
		}
	})

	t.Run("proxy_l2_l6_and_newreporter_vectors", func(t *testing.T) {
		const sec = "PROXY_R2C_SEC_8844"
		const tok = "MY-SECRET-TOKEN"

		proxyVectors := []struct {
			name      string
			raw       string
			forbidden []string
		}{
			{"r2b_domain_slash_socks5", "socks5://DOMAIN/alice:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"r2b_domain_slash_http", "http://DOMAIN/alice:" + sec + "@127.0.0.1:8080", []string{sec}},
			{"r2b_user_qmark", "socks5://alice?x:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"r2b_user_hash", "socks5://alice#x:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"r2b_user_at_slash", "socks5://alice@mid/foo:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"r2b_opaque_http_slash", "http:alice/bob:" + sec + "@127.0.0.1:8080", []string{sec}},
			{"r2b_schemeless_domain", "DOMAIN/alice:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l2_qmark_prefix_socks5", "socks5://?alice:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l2_hash_prefix_socks5", "socks5://#alice:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l2_qmark_prefix_http", "http://?alice:" + sec + "@127.0.0.1:8080", []string{sec}},
			{"l2_slash_qmark_socks5", "socks5:///?alice:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l2_leading_space_slash", " /socks5://alice:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l2_missing_colon_socks5", "socks5//alice:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l2_slash_user_no_scheme", "a/b:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l2_at_slash_colon", "socks5://alice@127.0.0.1/foo:" + sec + "@realhost:1080", []string{sec}},
			{"l2_at_qmark_colon", "socks5://alice@127.0.0.1?foo:" + sec + "@realhost:1080", []string{sec}},
			{"l2_opaque_socks5_qmark", "socks5:alice?x:" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l5_unknown_scheme_extra", "alice://" + sec + ":EXTRA@127.0.0.1:1080", []string{sec, "EXTRA"}},
			{"l5_unknown_scheme_single", "alice://" + sec + "@127.0.0.1:1080", []string{sec}},
			{"l6_schemeless_token_pw", tok + ":" + sec + "@127.0.0.1:1080", []string{tok, sec}},
			{"l6_schemeless_token_empty_pw", tok + ":@127.0.0.1:1080", []string{tok}},
			{"l6_unknown_scheme_token", tok + "://" + sec + "@127.0.0.1:1080", []string{tok, sec}},
			{"opaque_socks5_colon_extra", "socks5:" + sec + ":EXTRA@127.0.0.1:1080", []string{sec, "EXTRA"}},
			{"colonless_token_port_zero", "socks5://" + tok + "@127.0.0.1:0", []string{tok}},
			{"colonless_token_path", "socks5://" + tok + "/x@127.0.0.1:1080", []string{tok}},
			{"colonless_token_query_at", "http://" + tok + "@127.0.0.1:8080/report?email=a@b", []string{tok}},
		}
		for _, tc := range proxyVectors {
			_, err := NewReporter(&config.Config{
				Addr:  "http://127.0.0.1:8080/report",
				User:  "h1",
				Pass:  "p1",
				Proxy: tc.raw,
			}, "1.0")
			if err == nil {
				t.Errorf("proxy case %s: NewReporter unexpectedly accepted %q", tc.name, tc.raw)
				continue
			}
			msgLower := strings.ToLower(err.Error())
			for _, f := range tc.forbidden {
				if strings.Contains(msgLower, strings.ToLower(f)) {
					t.Errorf("proxy case %s: error leaked %q in %q", tc.name, f, err.Error())
				}
			}
		}

		// Verify custom scheme without '@' still reports unsupported scheme "custom".
		if _, err := parseProxyURL("custom://127.0.0.1:1080"); err == nil || !strings.Contains(err.Error(), `unsupported scheme "custom"`) {
			t.Errorf("expected custom proxy scheme diagnostic without @, got %v", err)
		}
		// Verify schemeless credentialed proxy reports missing scheme without echoing token.
		if _, err := parseProxyURL(tok + ":" + sec + "@127.0.0.1:1080"); err == nil || !strings.Contains(err.Error(), "missing scheme") || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tok)) {
			t.Errorf("expected missing scheme without token echo, got %v", err)
		}
	})
}

func TestHTTPReporterDefenseInDepthD2(t *testing.T) {
	t.Parallel()

	// 1. NewReporter must strip u.User from stored HTTPReporter.addr just like GRPCReporter.
	const embeddedSecret = "EMBEDDED_URL_SECRET_D2"
	rep, err := NewReporter(&config.Config{
		Addr: "http://alice:" + embeddedSecret + "@127.0.0.1:8080/report?k=v",
		User: "h1",
		Pass: "p1",
	}, "1.0")
	if err != nil {
		t.Fatalf("NewReporter failed: %v", err)
	}
	defer rep.Close()
	httpRep, ok := rep.(*HTTPReporter)
	if !ok {
		t.Fatalf("expected *HTTPReporter, got %T", rep)
	}
	if strings.Contains(httpRep.addr, embeddedSecret) || strings.Contains(httpRep.addr, "alice") {
		t.Fatalf("HTTPReporter.addr retained embedded credentials: %q", httpRep.addr)
	}
	if httpRep.addr != "http://127.0.0.1:8080/report?k=v" {
		t.Errorf("HTTPReporter.addr = %q, want %q", httpRep.addr, "http://127.0.0.1:8080/report?k=v")
	}

	// 2. Direct struct caller with malformed credentialed addr must redact NewRequestWithContext error.
	directRep := &HTTPReporter{
		addr:   "http://alice:" + embeddedSecret + "@127.0.0.1:8080\x7f/report",
		client: &http.Client{},
	}
	err = directRep.Report(context.Background(), &proto.StatRequest{Name: "n1"})
	if err == nil {
		t.Fatal("expected build request error for control byte in addr")
	}
	if strings.Contains(err.Error(), embeddedSecret) {
		t.Fatalf("HTTPReporter.Report leaked secret on build request error: %q", err.Error())
	}

	errMockDial := errors.New("mock dial failure")
	failingRT := staticRoundTripper(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errMockDial}
	})

	// 3. Runtime Report() errors across all 9 R2C-REV2-01 accepted RFC 3986 misconfigured URLs.
	t.Run("RuntimeClientDoRedactsAllR2CREV201Vectors", func(t *testing.T) {
		t.Parallel()
		vectors := []struct {
			name    string
			addr    string
			secrets []string
		}{
			{
				name:    "slash_in_username",
				addr:    "http://nonexistent.invalid/alice:SECRET_1@127.0.0.1:8080/report",
				secrets: []string{"SECRET_1"},
			},
			{
				name:    "numeric_prefix_slash_in_password",
				addr:    "http://nonexistent.invalid:1234/SECRET_2@127.0.0.1:8080/report",
				secrets: []string{"1234", "SECRET_2"},
			},
			{
				name:    "bracketed_ipv6_slash_in_password",
				addr:    "http://[::1]:1/SECRET_3@127.0.0.1:8080/report",
				secrets: []string{"SECRET_3"},
			},
			{
				name:    "query_in_username",
				addr:    "http://nonexistent.invalid?x:SECRET_4@127.0.0.1:8080/report",
				secrets: []string{"SECRET_4"},
			},
			{
				name:    "fragment_in_username",
				addr:    "http://nonexistent.invalid#x:SECRET_5@127.0.0.1:8080/report",
				secrets: []string{"SECRET_5"},
			},
			{
				name:    "at_and_slash_in_password",
				addr:    "http://alice:PRE_6@nonexistent.invalid/POST_6@127.0.0.1:8080/report",
				secrets: []string{"PRE_6", "POST_6"},
			},
			{
				name:    "at_and_query_in_password",
				addr:    "http://alice:PRE_7@nonexistent.invalid?POST_7@127.0.0.1:8080/report",
				secrets: []string{"PRE_7", "POST_7"},
			},
			{
				name:    "at_and_fragment_in_password",
				addr:    "http://alice:PRE_8@nonexistent.invalid#POST_8@127.0.0.1:8080/report",
				secrets: []string{"PRE_8", "POST_8"},
			},
			{
				name:    "embedded_credentialed_url_in_query",
				addr:    "http://127.0.0.1:1/foo?x=http://alice:SECRET_9@127.0.0.1:8080/report",
				secrets: []string{"SECRET_9"},
			},
		}

		for _, tc := range vectors {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				r, err := NewReporter(&config.Config{
					Addr: tc.addr,
					User: "h1",
					Pass: "p1",
				}, "1.0")
				if err != nil {
					t.Fatalf("NewReporter(%q) unexpected error: %v", tc.addr, err)
				}
				defer r.Close()
				hr := r.(*HTTPReporter)
				hr.client.Transport = failingRT

				err = hr.Report(context.Background(), &proto.StatRequest{Name: "n1"})
				if err == nil {
					t.Fatalf("Report(%q) expected error, got nil", tc.addr)
				}
				msgLower := strings.ToLower(err.Error())
				for _, sec := range tc.secrets {
					if strings.Contains(msgLower, strings.ToLower(sec)) {
						t.Fatalf("Report(%q) leaked secret %q in error: %q", tc.addr, sec, err.Error())
					}
				}
				if !strings.Contains(err.Error(), "xxxxx") {
					t.Errorf("Report(%q) expected active xxxxx redaction in error: %q", tc.addr, err.Error())
				}
				if !errors.Is(err, errMockDial) {
					t.Errorf("Report(%q) lost errors.Is(errMockDial): %v", tc.addr, err)
				}
				var ue *url.Error
				if !errors.As(err, &ue) || ue == nil {
					t.Fatalf("Report(%q) lost *url.Error via errors.As: %v", tc.addr, err)
				}
				if ue.Op != "Post" {
					t.Errorf("ue.Op = %q, want %q", ue.Op, "Post")
				}
				if ue.URL != hr.safeAddr {
					t.Errorf("ue.URL = %q, want safeAddr %q", ue.URL, hr.safeAddr)
				}
				var opErr *net.OpError
				if !errors.As(err, &opErr) || opErr == nil || opErr.Op != "dial" {
					t.Errorf("Report(%q) lost *net.OpError via errors.As: %v", tc.addr, err)
				}
			})
		}
	})

	// 4. Direct-struct caller with colon-less bearer token (safeAddr == "") must redact client.Do *url.Error.URL.
	t.Run("DirectStructBearerTokenClientDoRedaction", func(t *testing.T) {
		t.Parallel()
		const bearer = "BEARER_TOKEN_D2"
		hr := &HTTPReporter{
			addr:   "http://" + bearer + "@127.0.0.1:1/report",
			client: &http.Client{Transport: failingRT},
		}
		err := hr.Report(context.Background(), &proto.StatRequest{Name: "n1"})
		if err == nil {
			t.Fatal("expected error from failing RoundTripper")
		}
		if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(bearer)) {
			t.Fatalf("direct-struct Report leaked bearer token: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "http://xxxxx@127.0.0.1:1/report") {
			t.Errorf("expected redacted bearer URL in error, got: %q", err.Error())
		}
		if !errors.Is(err, errMockDial) {
			t.Errorf("lost errors.Is(errMockDial): %v", err)
		}
		var ue *url.Error
		if !errors.As(err, &ue) || ue == nil || ue.URL != "http://xxxxx@127.0.0.1:1/report" {
			t.Errorf("unexpected *url.Error: %#v", ue)
		}
	})

	// 5. Redirect or different ue.URL != r.addr must fall back to config.RedactURL(ue.URL, false).
	t.Run("DifferentURLErrorFallbackRedaction", func(t *testing.T) {
		t.Parallel()
		const redirSecret = "REDIR_SECRET_D2"
		const redirTarget = "http://other.invalid/bob:" + redirSecret + "@127.0.0.1:8080/report"
		r, err := NewReporter(&config.Config{
			Addr: "http://127.0.0.1:8080/report",
			User: "h1",
			Pass: "p1",
		}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter failed: %v", err)
		}
		defer r.Close()
		hr := r.(*HTTPReporter)
		hr.client.CheckRedirect = nil
		var attempts atomic.Int32
		hr.client.Transport = staticRoundTripper(func(req *http.Request) (*http.Response, error) {
			if attempts.Add(1) == 1 {
				return &http.Response{
					StatusCode: http.StatusTemporaryRedirect,
					Status:     "307 Temporary Redirect",
					Header:     http.Header{"Location": []string{redirTarget}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    req,
				}, nil
			}
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errMockDial}
		})

		err = hr.Report(context.Background(), &proto.StatRequest{Name: "n1"})
		if err == nil {
			t.Fatal("expected error from redirected RoundTripper")
		}
		if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(redirSecret)) {
			t.Fatalf("Report leaked secret from redirected *url.Error.URL: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "http://other.invalid/bob:xxxxx@127.0.0.1:8080/report") {
			t.Errorf("expected redacted fallback URL in error, got: %q", err.Error())
		}
		if !errors.Is(err, errMockDial) {
			t.Errorf("lost errors.Is(errMockDial): %v", err)
		}
		var opErr *net.OpError
		if !errors.As(err, &opErr) || opErr == nil || opErr.Op != "dial" {
			t.Errorf("lost *net.OpError via errors.As: %v", err)
		}
	})

	// 6. Non-credentialed query-'@' target URL must be preserved verbatim on client.Do error.
	t.Run("PreservesNonCredentialedQueryAtURL", func(t *testing.T) {
		t.Parallel()
		const target = "http://127.0.0.1:8080/report?email=a@b"
		r, err := NewReporter(&config.Config{
			Addr: target,
			User: "h1",
			Pass: "p1",
		}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter(%q) failed: %v", target, err)
		}
		defer r.Close()
		hr := r.(*HTTPReporter)
		hr.client.Transport = failingRT

		err = hr.Report(context.Background(), &proto.StatRequest{Name: "n1"})
		if err == nil {
			t.Fatal("expected error from failing RoundTripper")
		}
		if !strings.Contains(err.Error(), target) {
			t.Errorf("expected verbatim non-credentialed URL %q in error, got: %q", target, err.Error())
		}
		if strings.Contains(err.Error(), "xxxxx") {
			t.Errorf("non-credentialed query-'@' URL should not be masked: %q", err.Error())
		}
		if !errors.Is(err, errMockDial) {
			t.Errorf("lost errors.Is(errMockDial): %v", err)
		}
		var ue *url.Error
		if !errors.As(err, &ue) || ue == nil || ue.URL != target {
			t.Errorf("unexpected *url.Error: %#v (want URL %q)", ue, target)
		}
	})
}

func loopbackZoneName() string {
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 && iface.Name != "" {
				return iface.Name
			}
		}
	}
	return "lo"
}

func generateIPOnlyPKIWithClient(t *testing.T, cnPrefix string, ips []net.IP) *testPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cnPrefix + "-ca"},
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
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	writePair := func(serial int64, cn string, eku x509.ExtKeyUsage, certIPs []net.IP, certFile, keyFile string) (tls.Certificate, string, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate %s key: %v", cn, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  certIPs,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create %s cert: %v", cn, err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("marshal %s key: %v", cn, err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		cp := filepath.Join(dir, certFile)
		kp := filepath.Join(dir, keyFile)
		if err := os.WriteFile(cp, certPEM, 0o600); err != nil {
			t.Fatalf("write %s: %v", cp, err)
		}
		if err := os.WriteFile(kp, keyPEM, 0o600); err != nil {
			t.Fatalf("write %s: %v", kp, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("load %s keypair: %v", cn, err)
		}
		return pair, cp, kp
	}

	srvPair, srvCertPath, srvKeyPath := writePair(2, cnPrefix+"-server", x509.ExtKeyUsageServerAuth, ips, "server.pem", "server.key")
	cliPair, cliCertPath, cliKeyPath := writePair(3, cnPrefix+"-client", x509.ExtKeyUsageClientAuth, ips, "client.pem", "client.key")

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("append CA cert failed")
	}
	return &testPKI{
		dir:           dir,
		caPath:        caPath,
		serverCert:    srvCertPath,
		serverKey:     srvKeyPath,
		clientCert:    cliCertPath,
		clientKey:     cliKeyPath,
		caPool:        pool,
		serverTLSCert: srvPair,
		clientTLSCert: cliPair,
		caPEM:         caPEM,
	}
}

func TestZonedIPv6HTTPSTLSAndProxy(t *testing.T) {
	t.Run("NormalizeTLSServerNameUnit", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{"", ""},
			{"   ", ""},
			{"::1%lo", "::1"},
			{"[::1%lo]", "::1"},
			{"0:0:0:0:0:0:0:1%eth0", "::1"},
			{"FE80::1%br-lan", "fe80::1"},
			{"::1", "::1"},
			{"[::1]", "::1"},
			{"127.0.0.1", "127.0.0.1"},
			{"localhost", "localhost"},
			{"target.internal", "target.internal"},
		}
		for _, tc := range cases {
			if got := normalizeTLSServerName(tc.in); got != tc.want {
				t.Errorf("normalizeTLSServerName(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})

	lnCheck, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = lnCheck.Close()

	zone := loopbackZoneName()
	zonedHost := "[::1%25" + zone + "]"

	// PKI with IPv6 ::1 IP SAN ONLY (no DNSNames) + client cert for mTLS.
	pkiV6 := generateIPOnlyPKIWithClient(t, "zoned-v6", []net.IP{net.ParseIP("::1")})
	// Untrusted CA with valid ::1 IP SAN.
	pkiUntrusted := generateIPOnlyPKIWithClient(t, "untrusted-v6", []net.IP{net.ParseIP("::1")})
	// Wrong-SAN certs signed by pkiV6's OWN CA (::2 and 127.0.0.1) to prove strict IP SAN enforcement.
	pkiWrongV6 := generateCustomSANPKI(t, "wrong-v6", nil, []net.IP{net.ParseIP("::2")})
	pkiWrongV4 := generateCustomSANPKI(t, "wrong-v4", nil, []net.IP{net.ParseIP("127.0.0.1")})

	startIPv6HTTPSServer := func(t *testing.T, cert tls.Certificate, clientCAs *x509.CertPool) (port string, stateFn func() (helloSNI, connSNI string, protoMajor int, verifiedClient bool, hits int64)) {
		t.Helper()
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatalf("listen tcp6 [::1]:0: %v", err)
		}
		var (
			mu             sync.Mutex
			gotHelloSNI    string
			gotConnSNI     string
			gotProtoMajor  int
			gotClientChain bool
			hits           atomic.Int64
		)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if _, err := proto.DecodeStatRequest(body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotProtoMajor = r.ProtoMajor
			if r.TLS != nil {
				gotConnSNI = r.TLS.ServerName
				gotClientChain = len(r.TLS.VerifiedChains) > 0
			}
			mu.Unlock()
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		srv.Listener = ln
		srv.EnableHTTP2 = true
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
			GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				gotHelloSNI = chi.ServerName
				mu.Unlock()
				return nil, nil
			},
		}
		if clientCAs != nil {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
			tlsCfg.ClientCAs = clientCAs
		}
		srv.TLS = tlsCfg
		srv.StartTLS()
		t.Cleanup(srv.Close)

		_, p, _ := net.SplitHostPort(ln.Addr().String())
		return p, func() (string, string, int, bool, int64) {
			mu.Lock()
			defer mu.Unlock()
			return gotHelloSNI, gotConnSNI, gotProtoMajor, gotClientChain, hits.Load()
		}
	}

	// Case A: Direct https://[::1%25lo]:<port>/report with --ca-cert.
	t.Run("CaseA_DirectCACert", func(t *testing.T) {
		port, state := startIPv6HTTPSServer(t, pkiV6.serverTLSCert, nil)
		rep, err := NewReporter(&config.Config{
			Addr:   "https://" + zonedHost + ":" + port + "/report",
			User:   "h1",
			Pass:   "p1",
			CACert: pkiV6.caPath,
		}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter CaseA: %v", err)
		}
		defer rep.Close()

		if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			t.Fatalf("CaseA Report failed: %v", err)
		}
		helloSNI, connSNI, protoMajor, _, hits := state()
		if hits < 1 {
			t.Fatalf("CaseA expected hits>=1, got %d", hits)
		}
		if helloSNI != "" || connSNI != "" {
			t.Fatalf("CaseA RFC 6066 SNI violation: helloSNI=%q connSNI=%q (want empty)", helloSNI, connSNI)
		}
		if protoMajor != 2 {
			t.Fatalf("CaseA expected HTTP/2 negotiation, got ProtoMajor=%d", protoMajor)
		}
		if ip := rep.LastPeerIP(); !ip.Equal(net.ParseIP("::1")) {
			t.Fatalf("CaseA LastPeerIP() = %v, want ::1", ip)
		}
	})

	// Case B: Direct https://[::1%25lo]:<port>/report with --mtls --tls-dir.
	t.Run("CaseB_DirectMTLS", func(t *testing.T) {
		port, state := startIPv6HTTPSServer(t, pkiV6.serverTLSCert, pkiV6.caPool)
		rep, err := NewReporter(&config.Config{
			Addr:   "https://" + zonedHost + ":" + port + "/report",
			User:   "h1",
			Pass:   "p1",
			MTLS:   true,
			TLSDir: pkiV6.dir,
		}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter CaseB: %v", err)
		}
		defer rep.Close()

		if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			t.Fatalf("CaseB mTLS Report failed: %v", err)
		}
		helloSNI, connSNI, protoMajor, verifiedClient, hits := state()
		if hits < 1 || !verifiedClient {
			t.Fatalf("CaseB expected hits>=1 and verifiedClient=true, got hits=%d verifiedClient=%v", hits, verifiedClient)
		}
		if helloSNI != "" || connSNI != "" {
			t.Fatalf("CaseB RFC 6066 SNI violation: helloSNI=%q connSNI=%q (want empty)", helloSNI, connSNI)
		}
		if protoMajor != 2 {
			t.Fatalf("CaseB expected HTTP/2 negotiation, got ProtoMajor=%d", protoMajor)
		}
		if ip := rep.LastPeerIP(); !ip.Equal(net.ParseIP("::1")) {
			t.Fatalf("CaseB LastPeerIP() = %v, want ::1", ip)
		}
	})

	// Case C: socks5:// and socks5h:// -> https://[::1%25lo]:<port>/report with --ca-cert and --mtls.
	t.Run("CaseC_SOCKS5ToZonedIPv6HTTPS", func(t *testing.T) {
		port, state := startIPv6HTTPSServer(t, pkiV6.serverTLSCert, pkiV6.caPool)
		s5Addr, s5Hits := startMockSOCKS5Server(t, mockSOCKS5Opts{
			requireUser: "s5u",
			requirePass: "s5p",
		})

		for _, scheme := range []string{"socks5", "socks5h"} {
			t.Run(scheme, func(t *testing.T) {
				before := s5Hits.Load()
				rep, err := NewReporter(&config.Config{
					Addr:   "https://" + zonedHost + ":" + port + "/report",
					User:   "h1",
					Pass:   "p1",
					Proxy:  scheme + "://s5u:s5p@" + s5Addr,
					MTLS:   true,
					TLSDir: pkiV6.dir,
				}, "1.0")
				if err != nil {
					t.Fatalf("NewReporter CaseC (%s): %v", scheme, err)
				}
				defer rep.Close()

				if err := rep.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
					t.Fatalf("CaseC (%s) Report failed: %v", scheme, err)
				}
				if s5Hits.Load() <= before {
					t.Fatalf("CaseC (%s) expected SOCKS5 proxy hits to increase", scheme)
				}
				helloSNI, connSNI, protoMajor, verifiedClient, _ := state()
				if helloSNI != "" || connSNI != "" {
					t.Fatalf("CaseC (%s) RFC 6066 SNI violation: helloSNI=%q connSNI=%q", scheme, helloSNI, connSNI)
				}
				if protoMajor != 2 {
					t.Fatalf("CaseC (%s) expected HTTP/2 over SOCKS5, got ProtoMajor=%d", scheme, protoMajor)
				}
				if !verifiedClient {
					t.Fatalf("CaseC (%s) expected verified mTLS client cert", scheme)
				}
			})
		}
	})

	// Cases D & E: --proxy https://[::1%25lo]:<port> (H2-capable, auth-enforcing) ->
	// http:// target, https:// DNS SAN target, https:// 127.0.0.1 target, and https:// [::1] target
	// with disjoint CAs + negative disjoint-CA controls.
	t.Run("CaseDE_ZonedHTTPSProxyToHTTPAndHTTPSTargets", func(t *testing.T) {
		pkiTarget := generateCustomSANPKI(
			t,
			"zoned-px-target",
			[]string{"target.internal", "localhost"},
			[]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		)
		combinedCAPath := filepath.Join(t.TempDir(), "combined-zoned-ca.pem")
		combinedPEM := append(append([]byte(nil), pkiV6.caPEM...), pkiTarget.caPEM...)
		if err := os.WriteFile(combinedCAPath, combinedPEM, 0o600); err != nil {
			t.Fatalf("write combined CA: %v", err)
		}

		var httpTargetHits atomic.Int64
		httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if _, err := proto.DecodeStatRequest(body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			httpTargetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer httpTarget.Close()

		var (
			targetMu        sync.Mutex
			targetHelloSNI  string
			targetConnSNI   string
			httpsTargetHits atomic.Int64
		)
		httpsTargetHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if _, err := proto.DecodeStatRequest(body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			targetMu.Lock()
			if r.TLS != nil {
				targetConnSNI = r.TLS.ServerName
			}
			targetMu.Unlock()
			httpsTargetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		})
		makeTargetTLS := func() *tls.Config {
			return &tls.Config{
				Certificates: []tls.Certificate{pkiTarget.serverTLSCert},
				NextProtos:   []string{"h2", "http/1.1"},
				GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
					targetMu.Lock()
					targetHelloSNI = chi.ServerName
					targetMu.Unlock()
					return nil, nil
				},
			}
		}

		httpsTargetV4 := httptest.NewUnstartedServer(httpsTargetHandler)
		httpsTargetV4.EnableHTTP2 = true
		httpsTargetV4.TLS = makeTargetTLS()
		httpsTargetV4.StartTLS()
		defer httpsTargetV4.Close()
		_, targetV4Port, _ := net.SplitHostPort(httpsTargetV4.Listener.Addr().String())
		dnsVirtualHostPort := net.JoinHostPort("target.internal", targetV4Port)

		lnTargetV6, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatalf("listen target v6: %v", err)
		}
		httpsTargetV6 := httptest.NewUnstartedServer(httpsTargetHandler)
		httpsTargetV6.Listener = lnTargetV6
		httpsTargetV6.EnableHTTP2 = true
		httpsTargetV6.TLS = makeTargetTLS()
		httpsTargetV6.StartTLS()
		defer httpsTargetV6.Close()
		_, targetV6Port, _ := net.SplitHostPort(lnTargetV6.Addr().String())

		const wantProxyAuth = "Basic cHh1OnB4cA==" // pxu:pxp
		var (
			proxyMu       sync.Mutex
			proxyHelloSNI string
			proxyConnSNI  string
			proxyALPN     string
			proxyFwdHits  atomic.Int64
			proxyConnHits atomic.Int64
		)
		lnProxy, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatalf("listen zoned https proxy: %v", err)
		}
		proxySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Proxy-Authorization") != wantProxyAuth {
				w.Header().Set("Proxy-Authenticate", `Basic realm="zoned-proxy"`)
				http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
				return
			}
			proxyMu.Lock()
			if r.TLS != nil {
				proxyConnSNI = r.TLS.ServerName
				proxyALPN = r.TLS.NegotiatedProtocol
			}
			proxyMu.Unlock()
			if r.Method == http.MethodConnect {
				proxyConnHits.Add(1)
				dialAddr := r.Host
				if dialAddr == dnsVirtualHostPort {
					dialAddr = httpsTargetV4.Listener.Addr().String()
				}
				up, err := net.DialTimeout("tcp", dialAddr, 3*time.Second)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				hj, ok := w.(http.Hijacker)
				if !ok {
					_ = up.Close()
					http.Error(w, "hijack unsupported", http.StatusInternalServerError)
					return
				}
				clientConn, rw, err := hj.Hijack()
				if err != nil {
					_ = up.Close()
					return
				}
				_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
				_ = rw.Flush()
				go func() {
					defer clientConn.Close()
					defer up.Close()
					var wg sync.WaitGroup
					wg.Add(2)
					go func() { defer wg.Done(); _, _ = io.Copy(up, rw) }()
					go func() { defer wg.Done(); _, _ = io.Copy(clientConn, up) }()
					wg.Wait()
				}()
				return
			}
			proxyFwdHits.Add(1)
			outReq := r.Clone(r.Context())
			outReq.RequestURI = ""
			outReq.Header.Del("Proxy-Authorization")
			resp, err := http.DefaultTransport.RoundTrip(outReq)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		}))
		proxySrv.Listener = lnProxy
		proxySrv.EnableHTTP2 = true
		proxySrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pkiV6.serverTLSCert},
			NextProtos:   []string{"h2", "http/1.1"},
			GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				proxyMu.Lock()
				proxyHelloSNI = chi.ServerName
				proxyMu.Unlock()
				return nil, nil
			},
		}
		proxySrv.StartTLS()
		defer proxySrv.Close()

		_, proxyPort, _ := net.SplitHostPort(lnProxy.Addr().String())
		zonedProxyURL := "https://pxu:pxp@" + zonedHost + ":" + proxyPort

		// Case D: Zoned HTTPS proxy -> HTTP target.
		repD, err := NewReporter(&config.Config{
			Addr:   httpTarget.URL + "/report",
			User:   "h1",
			Pass:   "p1",
			Proxy:  zonedProxyURL,
			CACert: pkiV6.caPath,
		}, "1.0")
		if err != nil {
			t.Fatalf("NewReporter CaseD: %v", err)
		}
		defer repD.Close()
		if err := repD.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
			t.Fatalf("CaseD zoned HTTPS proxy -> HTTP target failed: %v", err)
		}
		if proxyFwdHits.Load() < 1 || httpTargetHits.Load() < 1 {
			t.Fatalf("CaseD expected proxyFwd>=1 and httpTarget>=1, got fwd=%d target=%d", proxyFwdHits.Load(), httpTargetHits.Load())
		}
		proxyMu.Lock()
		if proxyHelloSNI != "" || proxyConnSNI != "" || proxyALPN == "h2" {
			t.Fatalf("CaseD unexpected proxy TLS state: helloSNI=%q connSNI=%q alpn=%q", proxyHelloSNI, proxyConnSNI, proxyALPN)
		}
		proxyMu.Unlock()

		// Case E: Zoned HTTPS proxy -> HTTPS targets (DNS SAN, IPv4 SAN, IPv6 SAN) with disjoint CAs.
		eCases := []struct {
			name          string
			addr          string
			wantTargetSNI string
		}{
			{"DNS_SAN_target_internal", "https://" + dnsVirtualHostPort + "/report", "target.internal"},
			{"DNS_SAN_localhost", "https://localhost:" + targetV4Port + "/report", "localhost"},
			{"IPv4_SAN_127_0_0_1", "https://127.0.0.1:" + targetV4Port + "/report", ""},
			{"IPv6_SAN_loopback", "https://[::1]:" + targetV6Port + "/report", ""},
		}
		for _, tc := range eCases {
			t.Run(tc.name, func(t *testing.T) {
				beforeConn := proxyConnHits.Load()
				beforeTarget := httpsTargetHits.Load()
				repE, err := NewReporter(&config.Config{
					Addr:   tc.addr,
					User:   "h1",
					Pass:   "p1",
					Proxy:  zonedProxyURL,
					CACert: combinedCAPath,
				}, "1.0")
				if err != nil {
					t.Fatalf("NewReporter CaseE (%s): %v", tc.name, err)
				}
				defer repE.Close()
				if err := repE.Report(context.Background(), sampleStatRequest("h1", "", "")); err != nil {
					t.Fatalf("CaseE (%s) Report failed: %v", tc.name, err)
				}
				if proxyConnHits.Load() <= beforeConn || httpsTargetHits.Load() <= beforeTarget {
					t.Fatalf("CaseE (%s) expected CONNECT and target hits to increase", tc.name)
				}
				proxyMu.Lock()
				pHello, pConn, pALPN := proxyHelloSNI, proxyConnSNI, proxyALPN
				proxyMu.Unlock()
				targetMu.Lock()
				tHello, tConn := targetHelloSNI, targetConnSNI
				targetMu.Unlock()
				if pHello != "" || pConn != "" || pALPN == "h2" {
					t.Fatalf("CaseE (%s) unexpected proxy TLS: helloSNI=%q connSNI=%q alpn=%q", tc.name, pHello, pConn, pALPN)
				}
				if tHello != tc.wantTargetSNI || tConn != tc.wantTargetSNI {
					t.Fatalf("CaseE (%s) target SNI=(%q,%q), want %q", tc.name, tHello, tConn, tc.wantTargetSNI)
				}
			})
		}

		// Disjoint-CA negative checks on zoned HTTPS proxy.
		for _, neg := range []struct {
			name   string
			caPath string
		}{
			{"ProxyCAOnlyRejectsTarget", pkiV6.caPath},
			{"TargetCAOnlyRejectsProxy", pkiTarget.caPath},
		} {
			repNeg, err := NewReporter(&config.Config{
				Addr:   "https://" + dnsVirtualHostPort + "/report",
				User:   "h1",
				Pass:   "p1",
				Proxy:  zonedProxyURL,
				CACert: neg.caPath,
			}, "1.0")
			if err != nil {
				t.Fatalf("%s NewReporter: %v", neg.name, err)
			}
			if err := repNeg.Report(context.Background(), sampleStatRequest("h1", "", "")); err == nil {
				_ = repNeg.Close()
				t.Fatalf("%s: expected TLS failure with single disjoint CA", neg.name)
			}
			_ = repNeg.Close()
		}
	})

	// Negative security tests: wrong IP SAN (::2 or 127.0.0.1) or untrusted CA MUST BE REJECTED
	// on both direct https://[::1%25lo] and --proxy https://[::1%25lo] (proving zero TLS weakening).
	t.Run("NegativeStrictX509Verification", func(t *testing.T) {
		wrongV6Port, _ := startIPv6HTTPSServer(t, pkiWrongV6.serverTLSCert, nil)
		wrongV4Port, _ := startIPv6HTTPSServer(t, pkiWrongV4.serverTLSCert, nil)
		untrustedPort, _ := startIPv6HTTPSServer(t, pkiUntrusted.serverTLSCert, nil)

		directNegs := []struct {
			name   string
			port   string
			caPath string
		}{
			{"DirectWrongIPv6SAN_::2", wrongV6Port, pkiWrongV6.caPath},
			{"DirectWrongIPv4SAN_127.0.0.1", wrongV4Port, pkiWrongV4.caPath},
			{"DirectUntrustedCA", untrustedPort, pkiV6.caPath},
		}
		for _, tc := range directNegs {
			t.Run(tc.name, func(t *testing.T) {
				rep, err := NewReporter(&config.Config{
					Addr:   "https://" + zonedHost + ":" + tc.port + "/report",
					User:   "h1",
					Pass:   "p1",
					CACert: tc.caPath,
				}, "1.0")
				if err != nil {
					t.Fatalf("NewReporter %s: %v", tc.name, err)
				}
				defer rep.Close()
				err = rep.Report(context.Background(), sampleStatRequest("h1", "", ""))
				if err == nil {
					t.Fatalf("%s: expected strict x509 rejection, got nil", tc.name)
				}
				if !strings.Contains(err.Error(), "x509:") && !strings.Contains(err.Error(), "certificate") {
					t.Fatalf("%s: expected x509 certificate error, got: %v", tc.name, err)
				}
			})
		}

		// Proxy wrong-IP-SAN (::2) MUST be rejected with proxyconnect + x509 error.
		t.Run("ProxyWrongIPv6SAN_::2", func(t *testing.T) {
			rep, err := NewReporter(&config.Config{
				Addr:   "http://127.0.0.1:8080/report",
				User:   "h1",
				Pass:   "p1",
				Proxy:  "https://" + zonedHost + ":" + wrongV6Port,
				CACert: pkiWrongV6.caPath,
			}, "1.0")
			if err != nil {
				t.Fatalf("NewReporter ProxyWrongIPv6SAN: %v", err)
			}
			defer rep.Close()
			err = rep.Report(context.Background(), sampleStatRequest("h1", "", ""))
			if err == nil {
				t.Fatal("ProxyWrongIPv6SAN: expected strict x509 rejection, got nil")
			}
			if !strings.Contains(err.Error(), "proxyconnect") || (!strings.Contains(err.Error(), "x509:") && !strings.Contains(err.Error(), "certificate")) {
				t.Fatalf("ProxyWrongIPv6SAN: expected proxyconnect + x509 error, got: %v", err)
			}
		})
	})

	// Dialer unit edge cases: explicit zoned ServerName on caller tlsCfg, nil tlsCfg on H1-only proxy,
	// and malformed host:port fail-fast.
	t.Run("NormalizedTLSDialerEdgeCases", func(t *testing.T) {
		port, state := startIPv6HTTPSServer(t, pkiV6.serverTLSCert, nil)
		explicitTLS, err := BuildTLSConfig(pkiV6.caPath, false, false, "", "")
		if err != nil {
			t.Fatalf("BuildTLSConfig: %v", err)
		}
		explicitTLS.ServerName = "::1%" + zone
		hc, err := BuildHTTPClient("", "", explicitTLS, 3*time.Second)
		if err != nil {
			t.Fatalf("BuildHTTPClient explicit zoned ServerName: %v", err)
		}
		defer hc.CloseIdleConnections()
		resp, err := hc.Post("https://"+zonedHost+":"+port+"/report", "application/octet-stream", bytes.NewReader(proto.EncodeStatRequest(sampleStatRequest("h1", "", ""))))
		if err != nil {
			t.Fatalf("POST with explicit zoned ServerName failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d, want 200", resp.StatusCode)
		}
		helloSNI, connSNI, _, _, _ := state()
		if helloSNI != "" || connSNI != "" {
			t.Fatalf("explicit zoned ServerName emitted SNI: hello=%q conn=%q", helloSNI, connSNI)
		}

		// Malformed address without port must fail fast before TCP dial.
		tr := hc.Transport.(*http.Transport)
		if _, err := tr.DialTLSContext(context.Background(), "tcp", "missing-port"); err == nil {
			t.Fatal("expected SplitHostPort error on missing-port")
		}

		// Nil tlsCfg on H1-only https:// proxy keeps tr.TLSClientConfig == nil and exercises nil-cfg branch.
		hcNil, err := BuildHTTPClient("https://"+zonedHost+":"+port, "", nil, 2*time.Second)
		if err != nil {
			t.Fatalf("BuildHTTPClient nil tlsCfg: %v", err)
		}
		defer hcNil.CloseIdleConnections()
		trNil := hcNil.Transport.(*http.Transport)
		if trNil.TLSClientConfig != nil {
			t.Fatal("expected nil TLSClientConfig")
		}
		// Handshake against self-signed CA with nil tlsCfg fails strictly with x509 unknown authority (no panic).
		if _, err := trNil.DialTLSContext(context.Background(), "tcp", "[::1%"+zone+"]:"+port); err == nil {
			t.Fatal("expected x509 error with nil tlsCfg against private CA")
		}
	})
}
