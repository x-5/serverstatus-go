package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// HasWhitespaceOrControl reports whether s contains any Unicode whitespace or control rune.
func HasWhitespaceOrControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0
}

// IsKnownURLScheme reports whether s (case-insensitive) is a recognized URL scheme
// used for target, proxy, or standard network URLs. Unknown prefixes before "://"
// (such as "alice://SECRET@host") are intentionally rejected so schemeless
// credentials whose password begins with "//" fail closed.
func IsKnownURLScheme(s string) bool {
	switch strings.ToLower(s) {
	case "http", "https", "grpc", "grpcs", "socks5", "socks5h", "socks4", "socks4a", "ftp", "ftps", "ws", "wss":
		return true
	default:
		return false
	}
}

func isAllowedTargetScheme(scheme string) bool {
	switch scheme {
	case "http", "https", "grpc", "grpcs":
		return true
	default:
		return false
	}
}

func isProxyOnlyScheme(scheme string) bool {
	switch scheme {
	case "socks5", "socks5h", "socks4", "socks4a":
		return true
	default:
		return false
	}
}

// isValidIPv6Zone reports whether zone consists solely of ASCII RFC 6874
// unreserved characters [A-Za-z0-9._~-].
func isValidIPv6Zone(zone string) bool {
	for i := 0; i < len(zone); i++ {
		b := zone[i]
		valid := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '.' || b == '-' || b == '_' || b == '~'
		if !valid {
			return false
		}
	}
	return true
}

// splitRedactionPrefix strips only an unambiguous known "scheme:///*" or "//*" prefix.
// Malformed opaque ("http:user:pass@host"), single-slash ("http:/user:pass@host"),
// and unknown-scheme ("alice://SECRET:EXTRA@host") forms intentionally return an empty
// prefix so fail-closed redaction masks the entire pre-'@' portion.
func splitRedactionPrefix(raw string) (prefix, rest string) {
	if schemeEnd := strings.Index(raw, "://"); schemeEnd > 0 && IsKnownURLScheme(raw[:schemeEnd]) {
		i := schemeEnd + 3
		for i < len(raw) && raw[i] == '/' {
			i++
		}
		return raw[:i], raw[i:]
	}
	if strings.HasPrefix(raw, "//") {
		i := 2
		for i < len(raw) && raw[i] == '/' {
			i++
		}
		return raw[:i], raw[i:]
	}
	return "", raw
}

func hasTrailingAtAfterAuthority(raw string, u *url.URL) bool {
	if u != nil && (strings.Contains(u.Path, "@") || strings.Contains(u.RawQuery, "@") || strings.Contains(u.Fragment, "@")) {
		return true
	}
	if u != nil && u.Scheme != "" && strings.HasPrefix(strings.ToLower(raw), u.Scheme+"://") {
		afterScheme := raw[len(u.Scheme)+3:]
		if pathStart := strings.IndexAny(afterScheme, "/?#"); pathStart >= 0 {
			return strings.Contains(afterScheme[pathStart:], "@")
		}
	}
	return false
}

// IsSuspiciousCredentialURL reports whether a parsed URL containing '@' may have
// misparsed unencoded credential delimiters ('/', '?', '#', '@') into host, path,
// query, or fragment fields. When true, validation errors must omit echoing raw
// host, zone, port, or path substrings.
func IsSuspiciousCredentialURL(raw string, u *url.URL) bool {
	if !strings.Contains(raw, "@") {
		return false
	}
	if u == nil || u.User == nil {
		return true
	}
	return hasTrailingAtAfterAuthority(raw, u)
}

// ValidateURLHost validates the host, optional bracketed IPv6 literal/RFC 6874 zone,
// ASCII hostname charset, and optional port (1..65535) of a parsed URL.
// It returns only the detail error so callers can wrap with their own prefix/label.
func ValidateURLHost(u *url.URL, suspiciousCreds bool) error {
	if u == nil || u.Host == "" {
		return errors.New("missing host")
	}
	host := u.Host
	if strings.HasSuffix(host, ":") {
		return errors.New("empty port")
	}
	hostname := u.Hostname()
	if hostname == "" {
		return errors.New("empty hostname")
	}

	if strings.HasPrefix(host, "[") {
		closeIdx := strings.IndexByte(host, ']')
		if closeIdx < 0 {
			return errors.New("unclosed IPv6 bracket")
		}
		if after := host[closeIdx+1:]; after != "" && !strings.HasPrefix(after, ":") {
			return errors.New("invalid characters after IPv6 literal")
		}
		ip, err := netip.ParseAddr(hostname)
		if err != nil || !ip.Is6() {
			if suspiciousCreds {
				return errors.New("invalid IPv6 literal")
			}
			return fmt.Errorf("invalid IPv6 literal %q", hostname)
		}
		if zone := ip.Zone(); zone != "" && !isValidIPv6Zone(zone) {
			if suspiciousCreds {
				return errors.New("invalid IPv6 zone")
			}
			return fmt.Errorf("invalid IPv6 zone %q", zone)
		}
	} else {
		if strings.ContainsAny(host, "[]") {
			return errors.New("unexpected bracket in host")
		}
		if strings.Count(host, ":") > 1 {
			if suspiciousCreds {
				return errors.New("invalid host (IPv6 literals must use brackets)")
			}
			return fmt.Errorf("invalid host %q (IPv6 literals must use brackets)", host)
		}
		for i := 0; i < len(hostname); i++ {
			b := hostname[i]
			valid := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
				(b >= '0' && b <= '9') || b == '.' || b == '-' || b == '_'
			if !valid {
				if suspiciousCreds {
					return errors.New("invalid character in hostname")
				}
				return fmt.Errorf("invalid character %q in hostname", b)
			}
		}
	}

	if portStr := u.Port(); portStr != "" {
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port < 1 || port > 65535 {
			if suspiciousCreds {
				return errors.New("port out of range 1..65535")
			}
			return fmt.Errorf("port %q out of range 1..65535", portStr)
		}
	}
	return nil
}

// isSafeTargetURLWithTrailingAt proves that raw (evaluated in non-proxy mode) is a
// strictly valid RFC 3986 non-credentialed URL whose post-authority '@' is not a
// broken credential delimiter. It reuses HasWhitespaceOrControl and ValidateURLHost
// directly so redactor/validator drift is structurally impossible.
func isSafeTargetURLWithTrailingAt(raw string, u *url.URL) bool {
	if HasWhitespaceOrControl(raw) {
		return false
	}
	if u == nil || u.User != nil || u.Opaque != "" || !IsKnownURLScheme(u.Scheme) || isProxyOnlyScheme(u.Scheme) {
		return false
	}
	if !strings.HasPrefix(strings.ToLower(raw), u.Scheme+"://") {
		return false
	}
	if ValidateURLHost(u, false) != nil {
		return false
	}
	if u.Path == "" {
		return false
	}
	afterScheme := raw[len(u.Scheme)+3:]
	pathStart := strings.IndexAny(afterScheme, "/?#")
	if pathStart < 0 {
		return false
	}
	tail := afterScheme[pathStart:]
	if lastAt := strings.LastIndexByte(tail, '@'); lastAt >= 0 {
		if strings.IndexByte(tail[:lastAt], ':') >= 0 {
			return false
		}
	}

	if !strings.Contains(u.Path, "@") {
		return true
	}
	return isAllowedTargetScheme(u.Scheme) && u.Port() == ""
}

// RedactURL masks embedded credentials in a raw target (forProxy=false) or proxy
// (forProxy=true) URL string using a strictly fail-closed invariant.
func RedactURL(raw string, forProxy bool) string {
	if !strings.Contains(raw, "@") {
		return raw
	}

	if u, err := url.Parse(raw); err == nil && u.Opaque == "" && IsKnownURLScheme(u.Scheme) &&
		strings.HasPrefix(strings.ToLower(raw), u.Scheme+"://") {
		trailingAt := hasTrailingAtAfterAuthority(raw, u)
		if u.User != nil {
			if _, hasPass := u.User.Password(); hasPass && !trailingAt {
				return u.Redacted()
			}
		}
		if !forProxy && isSafeTargetURLWithTrailingAt(raw, u) {
			return raw
		}
	}

	prefix, rest := splitRedactionPrefix(raw)
	firstAt := strings.IndexByte(rest, '@')
	lastAt := strings.LastIndexByte(rest, '@')
	if lastAt <= 0 {
		return raw
	}
	if prefix == "" || rest[0] == '[' || rest[0] == '?' || rest[0] == '#' {
		return prefix + "xxxxx" + rest[lastAt:]
	}
	if colonIdx := strings.IndexByte(rest[:firstAt], ':'); colonIdx >= 0 {
		return prefix + rest[:colonIdx+1] + "xxxxx" + rest[lastAt:]
	}
	return prefix + "xxxxx" + rest[lastAt:]
}

// RedactURLError unwraps *url.Error and scrubs any raw URL substrings from net/url
// parse errors whenever raw contains '@', failing closed on unknown dynamic errors.
func RedactURLError(err error, raw string) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue != nil && ue.Err != nil {
		err = ue.Err
	}
	if strings.Contains(raw, "@") {
		var escErr url.EscapeError
		var hostErr url.InvalidHostError
		switch {
		case errors.As(err, &escErr):
			return errors.New("invalid URL escape")
		case errors.As(err, &hostErr):
			return errors.New("invalid character in host name")
		case strings.Contains(err.Error(), "invalid port "):
			return errors.New("invalid port after host (percent-encode special characters in URL credentials)")
		}
		switch err.Error() {
		case "missing protocol scheme",
			"net/url: invalid control character in URL",
			"empty url",
			"invalid URI for request",
			"first path segment in URL cannot contain colon",
			"net/url: invalid userinfo",
			"missing ']' in host":
			return err
		default:
			return errors.New("malformed URL (percent-encode special characters in URL credentials)")
		}
	}
	return err
}

// ValidateTargetAddr strictly validates a ServerStatus report target URL
// (http, https, grpc, or grpcs) and returns its scheme-lowercased string and *url.URL.
func ValidateTargetAddr(raw string) (string, *url.URL, error) {
	if raw == "" {
		return "", nil, errors.New("addr must not be empty")
	}
	safe := RedactURL(raw, false)
	if HasWhitespaceOrControl(raw) {
		return "", nil, fmt.Errorf("invalid addr %q: contains whitespace or control character", safe)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", nil, fmt.Errorf("invalid addr %q: %w", safe, RedactURLError(err, raw))
	}
	scheme := strings.ToLower(u.Scheme)
	if !isAllowedTargetScheme(scheme) {
		if strings.Contains(raw, "@") && u.Scheme != "" {
			if u.Opaque != "" || !strings.HasPrefix(strings.ToLower(raw), scheme+"://") {
				return "", nil, fmt.Errorf("invalid addr %q: missing scheme (must be http, https, grpc, or grpcs)", safe)
			}
			if !IsKnownURLScheme(scheme) {
				return "", nil, fmt.Errorf("invalid addr %q: unsupported scheme (must be http, https, grpc, or grpcs)", safe)
			}
		}
		return "", nil, fmt.Errorf("invalid addr %q: unsupported scheme %q (must be http, https, grpc, or grpcs)", safe, u.Scheme)
	}
	u.Scheme = scheme
	if u.Opaque != "" || !strings.HasPrefix(strings.ToLower(raw), scheme+"://") {
		return "", nil, fmt.Errorf("invalid addr %q: missing authority (expected %s://host)", safe, scheme)
	}
	suspiciousCreds := IsSuspiciousCredentialURL(raw, u)
	if err := ValidateURLHost(u, suspiciousCreds); err != nil {
		return "", nil, fmt.Errorf("invalid addr %q: %w", safe, err)
	}
	normalized := scheme + raw[len(scheme):]
	return normalized, u, nil
}
