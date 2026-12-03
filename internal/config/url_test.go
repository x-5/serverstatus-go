package config

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

const testPrimaryCanary = "CANARY_PW_987654"

var testCanaryPrefixes = []string{
	"http://", "https://", "grpc://", "grpcs://",
	"socks5://", "socks5h://", "ftp://", "HTTP://",
	"http:///", "//", "http:", "http:/", "socks5:", "socks5:/", "",
}

var testCanaryUsers = []struct {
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

var testCanaryPasswords = []struct {
	val       string
	forbidden []string
}{
	{testPrimaryCanary, []string{testPrimaryCanary}},
	{"1234/" + testPrimaryCanary, []string{testPrimaryCanary, "1234/"}},
	{"1234/" + testPrimaryCanary + "?tail", []string{testPrimaryCanary, "1234/", "?tail"}},
	{"1234/" + testPrimaryCanary + "#frag", []string{testPrimaryCanary, "1234/", "#frag"}},
	{testPrimaryCanary + "?tail", []string{testPrimaryCanary, "?tail"}},
	{testPrimaryCanary + "#frag", []string{testPrimaryCanary, "#frag"}},
	{testPrimaryCanary + "/path", []string{testPrimaryCanary, "/path"}},
	{"PRE@mid/" + testPrimaryCanary + "?tail", []string{"PRE@", testPrimaryCanary, "?tail"}},
	{"PRE@[bad:" + testPrimaryCanary + "]/x", []string{"PRE@", testPrimaryCanary}},
	{"PRE@[fe80::1%25CANARY!PW]/x", []string{"PRE@", "CANARY!PW"}},
	{"99999/" + testPrimaryCanary, []string{"99999", testPrimaryCanary}},
	{"MY " + testPrimaryCanary, []string{"MY CANARY", testPrimaryCanary}},
	{testPrimaryCanary + "\u00a0", []string{testPrimaryCanary}},
	{testPrimaryCanary + "\t", []string{testPrimaryCanary}},
	{testPrimaryCanary + "%ZZ", []string{testPrimaryCanary, "%ZZ"}},
	{"a:b:" + testPrimaryCanary, []string{"a:b:", testPrimaryCanary}},
}

var testCanarySuffixes = []string{
	"@127.0.0.1:8080/report",
	"@127.0.0.1:1080",
	"@[::1]:8080/report",
	"@[::1]:1080",
	"@127.0.0.1:8080/report?email=a@b",
	"@",
}

func TestCombinatorialURLRedactionCanaryOracle(t *testing.T) {
	t.Parallel()

	t.Run("redact_for_proxy_17280_zero_leaks", func(t *testing.T) {
		total := 0
		leaks := 0
		for _, p := range testCanaryPrefixes {
			for _, u := range testCanaryUsers {
				for _, pw := range testCanaryPasswords {
					for _, s := range testCanarySuffixes {
						total++
						raw := p + u.val + ":" + pw.val + s
						out := RedactURL(raw, true)
						for _, tok := range pw.forbidden {
							if strings.Contains(out, tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("RedactURL(%q, true) leaked %q -> %q", raw, tok, out)
								}
							}
						}
						for _, tok := range u.forbidden {
							if strings.Contains(out, tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("RedactURL(%q, true) leaked user secret %q -> %q", raw, tok, out)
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
		if leaks > 20 {
			t.Fatalf("total proxy redaction leaks = %d (first 20 reported)", leaks)
		}
	})

	t.Run("redact_and_validate_target_17280_oracle", func(t *testing.T) {
		total := 0
		leaks := 0
		ambiguousAccepted := 0
		ambiguousFTP := 0

		for _, p := range testCanaryPrefixes {
			for _, u := range testCanaryUsers {
				for _, pw := range testCanaryPasswords {
					for _, s := range testCanarySuffixes {
						total++
						raw := p + u.val + ":" + pw.val + s

						isAmbiguousValidScheme := (p == "http://" || p == "https://" || p == "grpc://" || p == "grpcs://" || p == "HTTP://") &&
							(u.val == "alice" || u.val == "[::1]") &&
							(pw.val == "1234/"+testPrimaryCanary+"?tail" || pw.val == "1234/"+testPrimaryCanary+"#frag")
						isAmbiguousFTP := p == "ftp://" &&
							(u.val == "alice" || u.val == "[::1]") &&
							(pw.val == "1234/"+testPrimaryCanary+"?tail" || pw.val == "1234/"+testPrimaryCanary+"#frag")

						redacted := RedactURL(raw, false)
						_, _, err := ValidateTargetAddr(raw)

						if isAmbiguousValidScheme {
							if err != nil {
								t.Errorf("expected RFC 3986 valid URL %q to be accepted, got err=%v", raw, err)
							}
							ambiguousAccepted++
							continue
						}
						if isAmbiguousFTP {
							if err == nil {
								t.Errorf("expected ftp:// URL %q to be rejected", raw)
							}
							ambiguousFTP++
							continue
						}

						for _, tok := range pw.forbidden {
							if strings.Contains(redacted, tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("RedactURL(%q, false) leaked %q -> %q", raw, tok, redacted)
								}
							}
							if err != nil && strings.Contains(err.Error(), tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("ValidateTargetAddr(%q) leaked %q -> %q", raw, tok, err.Error())
								}
							}
						}
						for _, tok := range u.forbidden {
							if strings.Contains(redacted, tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("RedactURL(%q, false) leaked user secret %q -> %q", raw, tok, redacted)
								}
							}
							if err != nil && strings.Contains(err.Error(), tok) {
								leaks++
								if leaks <= 20 {
									t.Errorf("ValidateTargetAddr(%q) leaked user secret %q -> %q", raw, tok, err.Error())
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
		if ambiguousAccepted != 120 {
			t.Fatalf("ambiguousAccepted = %d, want 120", ambiguousAccepted)
		}
		if ambiguousFTP != 24 {
			t.Fatalf("ambiguousFTP = %d, want 24", ambiguousFTP)
		}
		if leaks > 20 {
			t.Fatalf("total target leaks = %d (first 20 reported)", leaks)
		}
	})

	t.Run("r2b_and_explorer_l2_l6_vectors_cli_and_env", func(t *testing.T) {
		const sec = "R2C_SECRET_9911"
		const tok = "MY-SECRET-TOKEN"

		cases := []struct {
			name      string
			raw       string
			forbidden []string
		}{
			// R2B-REV1-01 target vectors
			{"rev1_ftp_domain_slash", "ftp://DOMAIN/alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"rev1_bad_host_slash", "http://DOM!AIN/alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"rev1_opaque_http_slash", "http:alice/bob:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"rev1_single_slash_http_slash", "http:/alice/bob:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"rev1_schemeless_domain_slash", "DOMAIN/alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"rev1_ipv6_nonnum_port", "http://[::1]:" + sec + "/x@127.0.0.1:8080/report", []string{sec}},
			// R2B-REV2-01 target vectors
			{"rev2_empty_user_qmark", "http://:1234/" + sec + "?TAIL@127.0.0.1:8080/report", []string{"1234", sec, "TAIL"}},
			{"rev2_empty_user_hash", "http://:1234/" + sec + "#FRAG@127.0.0.1:8080/report", []string{"1234", sec, "FRAG"}},
			{"rev2_grpc_empty_user", "grpc://:1234/" + sec + "?TAIL@127.0.0.1:9394", []string{"1234", sec, "TAIL"}},
			{"rev2_empty_user_slash_qmark", "http://:1234/?" + sec + "@127.0.0.1:8080/report", []string{"1234", sec}},
			{"rev2_plus_user", "http://alice+1:1234/" + sec + "?TAIL@127.0.0.1:8080/report", []string{"1234", sec, "TAIL"}},
			{"rev2_bang_user", "grpcs://alice!1:1234/" + sec + "#FRAG@127.0.0.1:9394", []string{"1234", sec, "FRAG"}},
			{"rev2_space_in_path", "http://alice:1234/MY " + sec + "?TAIL@127.0.0.1:8080/report", []string{"1234", sec, "TAIL"}},
			{"rev2_space_in_query", "http://alice:1234/" + sec + "?A B@127.0.0.1:8080/report", []string{"1234", sec, "A B"}},
			{"rev2_nbsp_in_path", "http://alice:1234/" + sec + "\u00a0?TAIL@127.0.0.1:8080/report", []string{"1234", sec, "TAIL"}},
			{"rev2_ipv6_port_99999", "http://[::1]:99999/" + sec + "@127.0.0.1:8080/report", []string{"99999", sec}},
			{"rev2_ipv6_trailing_chars", "http://[::1]extra:1234/" + sec + "@127.0.0.1:8080/report", []string{"1234", sec}},
			{"rev2_ipv6_bad_zone", "http://[fe80::1%25MY!SECRET]:8080/" + sec + "@127.0.0.1:8080/report", []string{"MY!SECRET", sec}},
			{"rev2_ipv6_space", "http://[::1]:8080/MY " + sec + "@127.0.0.1:8080/report", []string{sec}},
			// Explorer 2 L2-L6 vectors
			{"l2_qmark_prefix", "http://?alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l2_hash_prefix", "http://#alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l2_slash_qmark_prefix", "http:///?alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l2_leading_space_slash", " /http://alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l2_leading_space_qmark", " ?http://alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l2_missing_colon_http", "http//alice:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l2_missing_colon_grpc", "grpc//alice:" + sec + "@127.0.0.1:9394", []string{sec}},
			{"l2_slash_user_no_scheme", "a/b:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l2_at_bad_host_colon", "http://alice@bad!host/foo:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l2_opaque_hash", "http:alice#x:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l3_ipv6_empty_port", "http://[::1]:/" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l3_ipv6_port_zero", "http://[::1]:0/" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l3_ftp_ipv6_colon_in_path", "ftp://[::1]/foo:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l3_ftp_ipv6_slash_at", "ftp://[::1]:8080/" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l3_ipv6_zone_port_99999", "http://[fe80::1%25eth0]:99999/" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l3_ipv6_zone_nonnum_port", "http://[fe80::1%25eth0]:" + sec + "/x@127.0.0.1:8080/report", []string{sec}},
			{"l3_ipv6_bad_escape", "http://[::1]:8080/" + sec + "%ZZ@127.0.0.1:8080/report", []string{sec, "%ZZ"}},
			{"l3_ipv6_tab", "http://[::1]:8080/" + sec + "\t@127.0.0.1:8080/report", []string{sec}},
			{"l3_bad_bracket_nocolon_secret", "http://[bad!" + sec + "]:8080/EXTRA@127.0.0.1:8080/report", []string{sec, "EXTRA"}},
			{"l4_multi_colon_host", "http://a:b:1234/" + sec + "?x@127.0.0.1:8080/report", []string{sec}},
			{"l4_close_bracket_host", "http://alice]1:1234/" + sec + "?x@127.0.0.1:8080/report", []string{sec}},
			{"l4_open_bracket_host", "http://alice[1:1234/" + sec + "?x@127.0.0.1:8080/report", []string{sec}},
			{"l4_non_ascii_host", "http://ä:1234/" + sec + "?x@127.0.0.1:8080/report", []string{sec}},
			{"l4_trailing_space", "http://alice:1234/" + sec + "?x@127.0.0.1:8080/report ", []string{sec}},
			{"l5_unknown_scheme_extra_colon", "alice://" + sec + ":EXTRA@127.0.0.1:8080/report", []string{sec, "EXTRA"}},
			{"l5_unknown_scheme_single", "alice://" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"l6_schemeless_token_pw", tok + ":" + sec + "@127.0.0.1:8080/report", []string{tok, sec}},
			{"l6_schemeless_token_empty_pw", tok + ":@127.0.0.1:8080/report", []string{tok}},
			{"l6_unknown_scheme_token_pw", tok + "://" + sec + "@127.0.0.1:8080/report", []string{tok, sec}},
			// Explorer 1 & 3 bonus vectors
			{"opaque_http_colon_extra", "http:" + sec + ":EXTRA@127.0.0.1:8080/report", []string{sec, "EXTRA"}},
			{"opaque_http_slash_colon_extra", "http:/" + sec + ":EXTRA@127.0.0.1:8080/report", []string{sec, "EXTRA"}},
			{"opaque_http_scheme_in_pw", "http:" + sec + "://host@127.0.0.1:8080/report", []string{sec}},
			{"ftp_ipv6_colon_in_query", "ftp://[::1]:8080/alice?foo:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"ftp_domain_colon_in_query", "ftp://DOMAIN:8080/alice?foo:" + sec + "@127.0.0.1:8080/report", []string{sec}},
			{"proxy_scheme_passed_to_addr", "socks5://alice:1234/" + sec + "?TAIL@127.0.0.1:1080", []string{"1234", sec, "TAIL"}},
			{"colonless_token_port_zero", "http://" + tok + "@127.0.0.1:0/report", []string{tok}},
			{"colonless_token_ftp", "ftp://" + tok + "@127.0.0.1:8080/report", []string{tok}},
			{"colonless_token_no_scheme", tok + "@127.0.0.1:8080/report", []string{tok}},
			{"eof_at_password", "http://alice:" + sec + "@", []string{sec}},
			{"valid_creds_query_at_bad_port", "http://alice:" + sec + "@127.0.0.1:99999/report?email=a@b", []string{sec}},
			{"ftp_creds_query_at", "ftp://alice:PRE@mid:8080/x?" + sec + "@127.0.0.1:8080/report", []string{"PRE", sec}},
		}

		for _, tc := range cases {
			for _, viaEnv := range []bool{false, true} {
				var err error
				if viaEnv {
					_, err = Parse(nil, func(k string) string {
						if k == "SSR_ADDR" {
							return tc.raw
						}
						return ""
					})
				} else {
					_, err = Parse([]string{"-a", tc.raw}, nil)
				}
				if err == nil {
					t.Errorf("case %s (env=%v): Parse(%q) unexpectedly succeeded", tc.name, viaEnv, tc.raw)
					continue
				}
				msgLower := strings.ToLower(err.Error())
				for _, f := range tc.forbidden {
					if strings.Contains(msgLower, strings.ToLower(f)) {
						t.Errorf("case %s (env=%v): error leaked %q in %q", tc.name, viaEnv, f, err.Error())
					}
				}
			}
		}
	})

	t.Run("colonless_tokens_valid_creds_and_preservation", func(t *testing.T) {
		if got := RedactURL("http://alice:pw@127.0.0.1:8080/report?email=a@b", false); strings.Contains(got, "pw") || !strings.Contains(got, "xxxxx") {
			t.Errorf("valid creds with query @ must redact password fail-closed, got %q", got)
		}
		if _, _, err := ValidateTargetAddr("http://alice:pw@127.0.0.1:8080/report?email=a@b"); err != nil {
			t.Errorf("valid creds with query @ should still be accepted by ValidateTargetAddr, got %v", err)
		}
		if got := RedactURL("http://TOKEN_SECRET@127.0.0.1:8080/report", false); got != "http://xxxxx@127.0.0.1:8080/report" {
			t.Errorf("colonless token target = %q", got)
		}
		if got := RedactURL("http://TOKEN_SECRET@127.0.0.1:8080/report?email=a@b", true); got != "http://xxxxx@b" {
			t.Errorf("colonless token+query @ proxy = %q", got)
		}
		if got := RedactURL("socks5://TOKEN_SECRET@127.0.0.1:0", true); got != "socks5://xxxxx@127.0.0.1:0" {
			t.Errorf("colonless token proxy = %q", got)
		}
		if got := RedactURL("socks5://@127.0.0.1:1080", true); got != "socks5://@127.0.0.1:1080" {
			t.Errorf("empty userinfo @ proxy = %q", got)
		}
		if got := RedactURL("socks5://@mid:SECRET@127.0.0.1:1080", true); strings.Contains(got, "SECRET") || !strings.Contains(got, "xxxxx") {
			t.Errorf("leading @ then secret = %q", got)
		}
		if got := RedactURL("socks5://@midSECRET@127.0.0.1:1080", true); got != "socks5://xxxxx@127.0.0.1:1080" {
			t.Errorf("leading @ then colonless secret = %q", got)
		}
		if got := RedactURL("http://alice:SECRET_PW@127.0.0.1:8080/bad space", false); strings.Contains(got, "SECRET_PW") || !strings.Contains(got, "xxxxx") {
			t.Errorf("space in path with creds = %q", got)
		}
		if got := RedactURL("ftp://alice:SECRET_PW@127.0.0.1:8080/report", false); got != "ftp://alice:xxxxx@127.0.0.1:8080/report" {
			t.Errorf("ftp creds = %q", got)
		}
		if _, _, err := ValidateTargetAddr("custom://127.0.0.1:8080/report"); err == nil || !strings.Contains(err.Error(), `unsupported scheme "custom"`) {
			t.Errorf("expected custom scheme diagnostic without @, got %v", err)
		}
		if _, _, err := ValidateTargetAddr("MY-SECRET-TOKEN:pw@127.0.0.1:8080/report"); err == nil || !strings.Contains(err.Error(), "missing scheme") || strings.Contains(strings.ToLower(err.Error()), "my-secret-token") {
			t.Errorf("expected missing scheme without echoing token, got %v", err)
		}
		if _, _, err := ValidateTargetAddr("alice://MY_SECRET:EXTRA@127.0.0.1:8080/report"); err == nil || !strings.Contains(err.Error(), "unsupported scheme (must be") || strings.Contains(err.Error(), "MY_SECRET") || strings.Contains(err.Error(), "EXTRA") {
			t.Errorf("expected unsupported scheme without echoing secret, got %v", err)
		}
	})
}

func TestURLHelpersBranchCoverage(t *testing.T) {
	t.Parallel()

	t.Run("RedactURLError_all_branches", func(t *testing.T) {
		if got := RedactURLError(nil, "http://u:p@host"); got != nil {
			t.Errorf("RedactURLError(nil) = %v, want nil", got)
		}
		plainErr := errors.New("custom error")
		if got := RedactURLError(plainErr, "http://127.0.0.1:8080/report"); got != plainErr {
			t.Errorf("non-@ error should pass through, got %v", got)
		}
		wrapped := &url.Error{Op: "parse", URL: "http://u:SECRET@host", Err: url.EscapeError("%ZZ")}
		if got := RedactURLError(wrapped, "http://u:SECRET@host"); got.Error() != "invalid URL escape" {
			t.Errorf("EscapeError = %v", got)
		}
		if got := RedactURLError(url.InvalidHostError("!"), "http://u:p@host"); got.Error() != "invalid character in host name" {
			t.Errorf("InvalidHostError = %v", got)
		}
		if got := RedactURLError(errors.New(`invalid port ":bad" after host`), "http://u:p@host"); !strings.Contains(got.Error(), "invalid port after host") {
			t.Errorf("invalid port = %v", got)
		}
		for _, staticMsg := range []string{
			"missing protocol scheme",
			"net/url: invalid control character in URL",
			"empty url",
			"invalid URI for request",
			"first path segment in URL cannot contain colon",
			"net/url: invalid userinfo",
			"missing ']' in host",
		} {
			e := errors.New(staticMsg)
			if got := RedactURLError(e, "http://u:p@host"); got != e {
				t.Errorf("static allowlisted error %q was altered to %v", staticMsg, got)
			}
		}
		if got := RedactURLError(errors.New("future stdlib error leaking SECRET_123"), "http://u:SECRET_123@host"); strings.Contains(got.Error(), "SECRET_123") || !strings.Contains(got.Error(), "malformed URL") {
			t.Errorf("unknown dynamic error fallback failed: %v", got)
		}
	})

	t.Run("ValidateURLHost_and_predicates_all_branches", func(t *testing.T) {
		if err := ValidateURLHost(nil, false); err == nil || !strings.Contains(err.Error(), "missing host") {
			t.Errorf("nil url = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "[::1"}, false); err == nil || !strings.Contains(err.Error(), "unclosed IPv6 bracket") {
			t.Errorf("unclosed ipv6 = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "[::1]junk"}, false); err == nil || !strings.Contains(err.Error(), "invalid characters after IPv6 literal") {
			t.Errorf("trailing ipv6 = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "[badipv6]"}, false); err == nil || !strings.Contains(err.Error(), `"badipv6"`) {
			t.Errorf("bad ipv6 unsuspicious = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "[badipv6]"}, true); err == nil || strings.Contains(err.Error(), "badipv6") {
			t.Errorf("bad ipv6 suspicious = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "[fe80::1%eth!0]"}, false); err == nil || !strings.Contains(err.Error(), `"eth!0"`) {
			t.Errorf("bad ipv6 zone unsuspicious = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "[fe80::1%eth!0]"}, true); err == nil || strings.Contains(err.Error(), "eth!0") {
			t.Errorf("bad ipv6 zone suspicious = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "a:b:c"}, false); err == nil || !strings.Contains(err.Error(), `"a:b:c"`) {
			t.Errorf("multi-colon unsuspicious = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "a:b:c"}, true); err == nil || strings.Contains(err.Error(), "a:b:c") {
			t.Errorf("multi-colon suspicious = %v", err)
		}
		if err := ValidateURLHost(&url.URL{Host: "127.0.0.1:0"}, true); err == nil || strings.Contains(err.Error(), `"0"`) {
			t.Errorf("port 0 suspicious = %v", err)
		}

		if IsSuspiciousCredentialURL("http://127.0.0.1:8080/report", nil) {
			t.Error("non-@ URL should not be suspicious")
		}
		if !IsSuspiciousCredentialURL("http://alice:pw@host", nil) {
			t.Error("nil parsed URL with @ must be suspicious")
		}
		uGood, _ := url.Parse("http://alice:pw@127.0.0.1:8080/report")
		if IsSuspiciousCredentialURL("http://alice:pw@127.0.0.1:8080/report", uGood) {
			t.Error("clean credentialed URL without trailing @ should not be suspicious")
		}
		uNoTrailing := &url.URL{Scheme: "http", Host: "127.0.0.1:8080", Path: "/report"}
		if hasTrailingAtAfterAuthority("http://127.0.0.1:8080/report", uNoTrailing) {
			t.Error("expected false for no trailing @")
		}
		if isSafeTargetURLWithTrailingAt("http://127.0.0.1:8080", &url.URL{Scheme: "http", Host: "127.0.0.1:8080"}) {
			t.Error("empty path should not be safe target URL with trailing @")
		}
		if isSafeTargetURLWithTrailingAt("http://127.0.0.1:8080", nil) {
			t.Error("nil URL should not be safe")
		}
		if isSafeTargetURLWithTrailingAt("http:127.0.0.1/report?a@b", &url.URL{Scheme: "http", Host: "127.0.0.1", Path: "/report"}) {
			t.Error("missing :// should not be safe")
		}
		if isSafeTargetURLWithTrailingAt("http://127.0.0.1", &url.URL{Scheme: "http", Host: "127.0.0.1", Path: "/report"}) {
			t.Error("raw without /?# should not be safe")
		}
		if prefix, rest := splitRedactionPrefix("///alice:pw@host"); prefix != "///" || rest != "alice:pw@host" {
			t.Errorf("splitRedactionPrefix(///) = (%q, %q)", prefix, rest)
		}
	})
}
