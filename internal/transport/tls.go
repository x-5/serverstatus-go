package transport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// BuildTLSConfig builds a TLS 1.2+ configuration with optional custom CA bundle,
// optional InsecureSkipVerify, optional mutual TLS client credentials (<tlsDir>/{ca.pem,client.pem,client.key}),
// and optional ServerName normalization.
//
// When caCertPath == "" and mtls == false, RootCAs is intentionally left nil so Go's crypto/x509
// uses OS system roots and (in Router Edition / -tags fallbackca) the embedded Mozilla fallback roots.
// When mtls == true, RootCAs is strictly pinned to <tlsDir>/ca.pem (plus caCertPath if explicitly
// supplied) and never inherits OS system roots or embedded Mozilla fallback CAs.
func BuildTLSConfig(caCertPath string, insecure bool, mtls bool, tlsDir string, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	}

	if sn := normalizeTLSServerName(serverName); sn != "" {
		cfg.ServerName = sn
	}

	var pool *x509.CertPool
	ensurePool := func() *x509.CertPool {
		if pool != nil {
			return pool
		}
		if mtls {
			pool = x509.NewCertPool()
			return pool
		}
		p, err := x509.SystemCertPool()
		if err != nil || p == nil {
			p = x509.NewCertPool()
		}
		pool = p
		return pool
	}

	if caCertPath != "" {
		if strings.TrimSpace(caCertPath) == "" {
			return nil, errors.New("tls: ca-cert path must not be whitespace-only")
		}
		if err := appendCAFile(ensurePool(), caCertPath); err != nil {
			return nil, err
		}
	}

	if mtls {
		if strings.TrimSpace(tlsDir) == "" {
			return nil, errors.New("tls: mTLS enabled but tls-dir is empty")
		}

		caPath := filepath.Join(tlsDir, "ca.pem")
		certPath := filepath.Join(tlsDir, "client.pem")
		keyPath := filepath.Join(tlsDir, "client.key")

		if err := appendCAFile(ensurePool(), caPath); err != nil {
			return nil, fmt.Errorf("tls: load mTLS CA: %w", err)
		}

		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("tls: read client cert %q: %w", certPath, err)
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("tls: read client key %q: %w", keyPath, err)
		}

		clientCert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("tls: load client keypair (%q, %q): %w", certPath, keyPath, err)
		}
		cfg.Certificates = []tls.Certificate{clientCert}
	}

	if pool != nil {
		cfg.RootCAs = pool
	}

	return cfg, nil
}

// normalizeTLSServerName strips surrounding IPv6 brackets and any RFC 6874 IPv6 %zone
// identifier so crypto/x509 matches IP SANs cleanly and crypto/tls never emits an IP
// literal in the RFC 6066 SNI extension.
func normalizeTLSServerName(serverName string) string {
	sn := strings.TrimSpace(serverName)
	if sn == "" {
		return ""
	}
	if strings.HasPrefix(sn, "[") && strings.HasSuffix(sn, "]") && len(sn) >= 2 {
		sn = sn[1 : len(sn)-1]
	}
	if addr, err := netip.ParseAddr(sn); err == nil {
		// Strip any IPv6 %zone so x509.Certificate.VerifyHostname matches IP SANs cleanly.
		return addr.WithZone("").String()
	}
	return sn
}

func appendCAFile(pool *x509.CertPool, path string) error {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("tls: read CA cert %q: %w", path, err)
	}
	if len(bytes.TrimSpace(pemBytes)) == 0 {
		return fmt.Errorf("tls: CA cert %q is empty", path)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return fmt.Errorf("tls: no valid PEM certificates found in %q", path)
	}
	return nil
}
