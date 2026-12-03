package geoip

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stat_client_go/internal/proto"
)

func TestDefaultEndpointSelection(t *testing.T) {
	t.Parallel()

	cases := []struct {
		source   string
		ipv6Only bool
		wantURL  string
	}{
		{"ip-api.com", false, urlIPAPICom},
		{"ip-api.com", true, "https://ip.zdz.workers.dev"},
		{"ipapi.co", false, "https://ipapi.co/json"},
		{"ipapi.co", true, "https://ipapi.co/json"},
		{"myip.la", false, "https://api.myip.la/en?json"},
		{"myip.la", true, "https://api.myip.la/en?json"},
		{"internetdata.io", false, "https://api.internetdata.io/myip"},
		{"internetdata.io", true, "https://api.internetdata.io/myip"},
		{"ip.sb", false, "https://api.ip.sb/geoip"},
		{"ip.sb", true, "https://api.ip.sb/geoip"},
		{"unknown-provider", false, "https://api.ip.sb/geoip"},
		{"", false, "https://api.ip.sb/geoip"},
	}

	for _, tc := range cases {
		m := NewManager(tc.source, tc.ipv6Only, nil, false)
		if got := m.EndpointURL(); got != tc.wantURL {
			t.Errorf("NewManager(%q, ipv6=%v).EndpointURL() = %q, want %q", tc.source, tc.ipv6Only, got, tc.wantURL)
		}
	}
}

func TestAllFiveProvidersFieldMappingAndProtoJSON(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		source   string
		ipv6Only bool
		body     string
		want     proto.IpInfo
	}{
		{
			name:   "ip_api_com_with_status_success",
			source: "ip-api.com",
			body: `{
				"status": "success",
				"continent": "North America",
				"continentCode": "NA",
				"country": "United States",
				"countryCode": "US",
				"region": "CA",
				"regionName": "California",
				"city": "Los Angeles",
				"isp": "Cloudflare, Inc.",
				"org": "Cloudflare",
				"as": "AS13335 Cloudflare, Inc.",
				"asname": "CLOUDFLARENET",
				"lat": 34.0522,
				"lon": -118.2437,
				"timezone": "America/Los_Angeles",
				"query": "1.1.1.1"
			}`,
			want: proto.IpInfo{
				Query:      "1.1.1.1",
				Source:     "ip-api.com",
				Continent:  "North America",
				Country:    "United States",
				RegionName: "California",
				City:       "Los Angeles",
				ISP:        "Cloudflare, Inc.",
				Org:        "Cloudflare",
				AS:         "AS13335 Cloudflare, Inc.",
				ASName:     "CLOUDFLARENET",
				Lat:        34.0522,
				Lon:        -118.2437,
				Timezone:   "America/Los_Angeles",
			},
		},
		{
			name:     "ip_api_com_ipv6_without_status_field",
			source:   "ip-api.com",
			ipv6Only: true,
			body: `{
				"continent": "Asia",
				"country": "Japan",
				"regionName": "Tokyo",
				"city": "Tokyo",
				"isp": "IIJ",
				"org": "IIJ",
				"as": "AS2497",
				"asname": "IIJ",
				"lat": 35.6895,
				"lon": 139.6917,
				"timezone": "Asia/Tokyo",
				"query": "2001:db8::1"
			}`,
			want: proto.IpInfo{
				Query:      "2001:db8::1",
				Source:     "ip-api.com",
				Continent:  "Asia",
				Country:    "Japan",
				RegionName: "Tokyo",
				City:       "Tokyo",
				ISP:        "IIJ",
				Org:        "IIJ",
				AS:         "AS2497",
				ASName:     "IIJ",
				Lat:        35.6895,
				Lon:        139.6917,
				Timezone:   "Asia/Tokyo",
			},
		},
		{
			name:   "ipapi_co",
			source: "ipapi.co",
			body: `{
				"ip": "8.8.4.4",
				"continent_code": "NA",
				"country_name": "United States",
				"region": "California",
				"city": "Mountain View",
				"org": "GOOGLE",
				"asn": "AS15169",
				"latitude": 37.386,
				"longitude": -122.0838,
				"timezone": "America/Los_Angeles"
			}`,
			want: proto.IpInfo{
				Query:      "8.8.4.4",
				Source:     "ipapi.co",
				Continent:  "NA",
				Country:    "United States",
				RegionName: "California",
				City:       "Mountain View",
				ISP:        "",
				Org:        "GOOGLE",
				AS:         "AS15169",
				ASName:     "",
				Lat:        37.386,
				Lon:        -122.0838,
				Timezone:   "America/Los_Angeles",
			},
		},
		{
			name:   "myip_la_string_coords",
			source: "myip.la",
			body: `{
				"ip": "203.0.113.5",
				"location": {
					"city": "San Jose",
					"country_code": "US",
					"country_name": "United States",
					"latitude": "37.3382",
					"longitude": "-121.8863",
					"province": "California"
				}
			}`,
			want: proto.IpInfo{
				Query:      "203.0.113.5",
				Source:     "myip.la",
				Country:    "United States",
				RegionName: "California",
				City:       "San Jose",
				Lat:        37.3382,
				Lon:        -121.8863,
			},
		},
		{
			name:   "myip_la_invalid_string_coords_fallback_zero",
			source: "myip.la",
			body: `{
				"ip": "203.0.113.6",
				"location": {
					"city": "Unknown",
					"country_name": "Japan",
					"latitude": "N/A",
					"longitude": "",
					"province": "Tokyo"
				}
			}`,
			want: proto.IpInfo{
				Query:      "203.0.113.6",
				Source:     "myip.la",
				Country:    "Japan",
				RegionName: "Tokyo",
				City:       "Unknown",
				Lat:        0,
				Lon:        0,
			},
		},
		{
			name:   "internetdata_io_verbatim_keyless",
			source: "internetdata.io",
			body:   `{"ip":"8.8.8.8","is_anycast":true,"location":{"continent":"NA","continent_name":"North America","country":"US","country_name":"United States","timezone":"America/Los_Angeles"},"asn":{"asn":15169,"name":"Google LLC","domain":"google.com","type":"hosting","prefix":"8.8.8.0/24"},"company":{"name":"Google LLC","domain":"google.com"},"hostname":"dns.google"}`,
			want: proto.IpInfo{
				Query:     "8.8.8.8",
				Source:    "internetdata.io",
				Continent: "North America",
				Country:   "United States",
				Org:       "Google LLC",
				AS:        "15169", // plain decimal, NO "AS" prefix
				ASName:    "Google LLC",
				Timezone:  "America/Los_Angeles",
			},
		},
		{
			name:   "internetdata_io_full_keyed",
			source: "internetdata.io",
			body: `{
				"ip": "1.0.0.1",
				"location": {
					"continent_name": "Oceania",
					"country_name": "Australia",
					"region": "Queensland",
					"city": "Brisbane",
					"latitude": -27.4705,
					"longitude": 153.026,
					"timezone": "Australia/Brisbane"
				},
				"asn": {"asn": 13335, "name": "Cloudflare, Inc."},
				"company": {"name": "APNIC"}
			}`,
			want: proto.IpInfo{
				Query:      "1.0.0.1",
				Source:     "internetdata.io",
				Continent:  "Oceania",
				Country:    "Australia",
				RegionName: "Queensland",
				City:       "Brisbane",
				Org:        "APNIC",
				AS:         "13335",
				ASName:     "Cloudflare, Inc.",
				Lat:        -27.4705,
				Lon:        153.026,
				Timezone:   "Australia/Brisbane",
			},
		},
		{
			name:   "ip_sb_and_unknown_fallback",
			source: "not-a-known-source",
			body: `{
				"ip": "9.9.9.9",
				"continent_code": "NA",
				"country": "United States",
				"region": "California",
				"city": "Berkeley",
				"isp": "Quad9",
				"organization": "Quad9 Org",
				"asn": 19281,
				"asn_organization": "QUAD9-AS-1",
				"latitude": 37.8715,
				"longitude": -122.273,
				"timezone": "America/Los_Angeles"
			}`,
			want: proto.IpInfo{
				Query:      "9.9.9.9",
				Source:     "ip.sb",
				Continent:  "NA",
				Country:    "United States",
				RegionName: "California",
				City:       "Berkeley",
				ISP:        "Quad9",
				Org:        "Quad9 Org",
				AS:         "19281", // plain decimal, NO "AS" prefix
				ASName:     "QUAD9-AS-1",
				Lat:        37.8715,
				Lon:        -122.273,
				Timezone:   "America/Los_Angeles",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var gotUA string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotUA = r.Header.Get("User-Agent")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			m := NewManager(tc.source, tc.ipv6Only, srv.Client(), false)
			m.SetEndpointURL(srv.URL)

			got, err := m.FetchOnce(context.Background())
			if err != nil {
				t.Fatalf("FetchOnce: %v", err)
			}
			if *got != tc.want {
				t.Fatalf("IpInfo mismatch:\n got: %+v\nwant: %+v", *got, tc.want)
			}
			if !slices.Contains(staticUserAgents[:], gotUA) {
				t.Fatalf("User-Agent %q not from upstream 10-entry browser pool", gotUA)
			}

			// Verify M1 proto.MarshalStatRequestJSON emits all 13 IpInfo keys cleanly.
			req := proto.StatRequest{Name: "test", IpInfo: got}
			jb, err := proto.MarshalStatRequestJSON(&req)
			if err != nil {
				t.Fatalf("MarshalStatRequestJSON: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(jb, &decoded); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			ipMap, ok := decoded["ip_info"].(map[string]any)
			if !ok || len(ipMap) != 13 {
				t.Fatalf("expected 13 ip_info JSON keys, got %d: %v", len(ipMap), ipMap)
			}
		})
	}
}

func TestGeoIPHardeningAndClientNonMutation(t *testing.T) {
	t.Parallel()

	// Caller client must NOT be mutated by NewManager or FetchOnce.
	origTimeout := 42 * time.Second
	callerClient := &http.Client{Timeout: origTimeout}
	mCheck := NewManager("ip.sb", false, callerClient, false)
	if callerClient.Timeout != origTimeout {
		t.Fatalf("callerClient.Timeout mutated to %v", callerClient.Timeout)
	}
	_ = mCheck

	errorCases := []struct {
		name   string
		source string
		status int
		body   string
	}{
		{"http_429", "ip.sb", http.StatusTooManyRequests, `{"ip":"1.1.1.1"}`},
		{"http_500", "ip-api.com", http.StatusInternalServerError, `error`},
		{"html_captive_portal", "ip.sb", http.StatusOK, `<html><body>Captive Portal</body></html>`},
		{"json_null", "ip.sb", http.StatusOK, `null`},
		{"empty_object", "ip.sb", http.StatusOK, `{}`},
		{"ip_api_com_fail", "ip-api.com", http.StatusOK, `{"status":"fail","message":"reserved range","query":"127.0.0.1"}`},
		{"ipapi_co_error", "ipapi.co", http.StatusOK, `{"error":true,"reason":"RateLimited","ip":"1.2.3.4"}`},
		{"oversized_64kib_plus", "ip.sb", http.StatusOK, `{"ip":"1.1.1.1","city":"` + strings.Repeat("a", maxResponseBytes+1024) + `"}`},
	}

	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			m := NewManager(tc.source, false, srv.Client(), false)
			m.SetEndpointURL(srv.URL)
			if info, err := m.FetchOnce(context.Background()); err == nil || info != nil {
				t.Fatalf("expected error for %s, got info=%+v err=%v", tc.name, info, err)
			}
		})
	}

	// Timeout cancels hanging server cleanly.
	t.Run("hanging_server_timeout", func(t *testing.T) {
		t.Parallel()
		unblock := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-unblock:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(unblock)
			srv.Close()
		}()

		m := NewManager("ip.sb", false, srv.Client(), false)
		m.timeout = 80 * time.Millisecond
		m.SetEndpointURL(srv.URL)

		start := time.Now()
		if _, err := m.FetchOnce(context.Background()); err == nil {
			t.Fatal("expected timeout error")
		}
		if elapsed := time.Since(start); elapsed > 4*time.Second {
			t.Fatalf("timeout took too long: %v", elapsed)
		}
	})
}

func TestGeoIPAsyncRefreshBootRecoveryStalePreservationAndDeepCopy(t *testing.T) {
	t.Parallel()

	var attempt atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempt.Add(1)
		switch {
		case n <= 2:
			// Simulate router booting without WAN/API availability.
			w.WriteHeader(http.StatusServiceUnavailable)
		case n == 3:
			_, _ = w.Write([]byte(`{"ip":"198.51.100.1","country":"Japan","city":"Tokyo","asn":2497}`))
		case n == 4:
			// Transient outage after initial success MUST preserve stale Latest()!
			w.WriteHeader(http.StatusBadGateway)
		default:
			_, _ = w.Write([]byte(`{"ip":"198.51.100.2","country":"Singapore","city":"Singapore","asn":13335}`))
		}
	}))
	defer srv.Close()

	m := NewManager("ip.sb", false, srv.Client(), false)
	m.SetEndpointURL(srv.URL)
	m.refreshInterval = 20 * time.Millisecond
	m.initialRetryMin = 5 * time.Millisecond

	if m.Latest() != nil {
		t.Fatal("expected nil Latest() before Start")
	}

	ctx, cancel := context.WithCancel(context.Background())
	// Duplicate Start must be idempotent.
	m.Start(ctx)
	m.Start(ctx)

	// Wait for recovery onto attempt 3 ("198.51.100.1"), then attempt 5 ("198.51.100.2")
	// while verifying Latest() NEVER reverts to nil once populated!
	var sawFirst atomic.Bool
	var sawSecond atomic.Bool
	var revertedToNil atomic.Bool

	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			info := m.Latest()
			if info != nil {
				// Mutate returned copy to verify deep-copy isolation.
				if info.Query == "198.51.100.1" {
					sawFirst.Store(true)
				}
				if info.Query == "198.51.100.2" {
					sawSecond.Store(true)
				}
				// Verify JSON marshal works cleanly concurrently under -race.
				_, _ = proto.MarshalStatRequestJSON(&proto.StatRequest{Name: "r", IpInfo: info})
				info.Query = "MUTATED"
				info.City = "MUTATED"
				if sawSecond.Load() && attempt.Load() >= 5 {
					return
				}
			} else if sawFirst.Load() {
				revertedToNil.Store(true)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	readerWG.Wait()
	cancel()
	m.wait()

	if revertedToNil.Load() {
		t.Fatal("Latest() cleared to nil during transient refresh failure!")
	}
	if !sawSecond.Load() {
		t.Fatalf("did not observe updated GeoIP after recovery (attempts=%d, latest=%+v)", attempt.Load(), m.Latest())
	}

	// Verify final cached value was NOT corrupted by reader mutations.
	finalInfo := m.Latest()
	if finalInfo == nil || finalInfo.Query != "198.51.100.2" || finalInfo.City != "Singapore" {
		t.Fatalf("deep-copy isolation violated: %+v", finalInfo)
	}
}

func TestFetchOnceHonorsCallerDeadlineAndBoundsUndeadlined(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(120 * time.Millisecond):
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"203.0.113.55","country":"SG","city":"Singapore"}`))
	}))
	defer srv.Close()

	client := &http.Client{Timeout: 500 * time.Millisecond}
	m := NewManager("ip.sb", false, client, false)
	m.SetEndpointURL(srv.URL)
	m.timeout = 40 * time.Millisecond // models internal 5s < caller 10s

	// 1. Caller context WITH longer deadline (400ms) must NOT be clamped to m.timeout (40ms).
	longCtx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	info, err := m.FetchOnce(longCtx)
	if err != nil {
		t.Fatalf("FetchOnce with 400ms caller deadline failed: %v", err)
	}
	if info.Query != "203.0.113.55" {
		t.Fatalf("unexpected Query=%q", info.Query)
	}

	// 2. Caller context WITHOUT deadline must still be bounded by m.timeout (40ms).
	if _, err := m.FetchOnce(context.Background()); err == nil {
		t.Fatal("expected deadline error for deadline-less context when server exceeds m.timeout")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
func (e errReader) Close() error             { return nil }

func TestGeoIPCoverageHardening(t *testing.T) {
	t.Parallel()

	t.Run("flexFloat64_all_tokens", func(t *testing.T) {
		var f flexFloat64
		for _, tc := range []struct {
			raw     string
			want    float64
			wantErr bool
		}{
			{`null`, 0, false},
			{`""`, 0, false},
			{`"31.2304"`, 31.2304, false},
			{`"NaN"`, 0, false},
			{`"+Inf"`, 0, false},
			{`"not-a-num"`, 0, false},
			{`-33.8688`, -33.8688, false},
			{`0`, 0, false},
			{`true`, 0, true},
			{`{}`, 0, true},
			{`"unterminated`, 0, true},
		} {
			f = 99
			err := f.UnmarshalJSON([]byte(tc.raw))
			if tc.wantErr {
				if err == nil {
					t.Errorf("flexFloat64(%s): expected error, got nil (%v)", tc.raw, f)
				}
				continue
			}
			if err != nil {
				t.Errorf("flexFloat64(%s): unexpected error %v", tc.raw, err)
			}
			if float64(f) != tc.want {
				t.Errorf("flexFloat64(%s) = %v, want %v", tc.raw, f, tc.want)
			}
		}
	})

	t.Run("all_providers_malformed_json_and_empty_error_fallbacks", func(t *testing.T) {
		for _, id := range []providerID{providerIPAPICom, providerIPAPICo, providerMyIPLa, providerInternetData, providerIPSB} {
			if _, err := parseProviderResponse(id, []byte("{bad json")); err == nil {
				t.Errorf("provider %d accepted malformed JSON", id)
			}
		}
		if _, err := parseProviderResponse(providerIPAPICom, []byte(`{"status":"fail","message":""}`)); err == nil || !strings.Contains(err.Error(), "fail") {
			t.Errorf("ip-api.com empty fail msg err=%v", err)
		}
		if _, err := parseProviderResponse(providerIPAPICo, []byte(`{"error":true,"message":"quota exceeded"}`)); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
			t.Errorf("ipapi.co message fallback err=%v", err)
		}
		if _, err := parseProviderResponse(providerIPAPICo, []byte(`{"error":true}`)); err == nil || !strings.Contains(err.Error(), "api error") {
			t.Errorf("ipapi.co empty error fallback err=%v", err)
		}
		// Numeric coords in myip.la JSON.
		info, err := parseProviderResponse(providerMyIPLa, []byte(`{"ip":"203.0.113.9","location":{"country_name":"JP","latitude":35.6762,"longitude":null}}`))
		if err != nil || info.Lat != 35.6762 || info.Lon != 0 {
			t.Fatalf("myip.la numeric+null coords: info=%+v err=%v", info, err)
		}
	})

	t.Run("fetchOnce_url_read_error_and_debug_branches", func(t *testing.T) {
		m := NewManager("ip.sb", false, nil, true)
		m.SetEndpointURL("")
		if _, err := m.FetchOnce(context.Background()); err == nil {
			t.Fatal("expected error for empty endpoint URL")
		}
		m.SetEndpointURL("://bad url")
		if _, err := m.FetchOnce(context.Background()); err == nil {
			t.Fatal("expected error for invalid endpoint URL")
		}

		// Mid-body read error.
		errClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       errReader{err: io.ErrUnexpectedEOF},
				}, nil
			}),
		}
		mReadErr := NewManager("ip.sb", false, errClient, true)
		mReadErr.SetEndpointURL("http://127.0.0.1/geoip")
		if _, err := mReadErr.FetchOnce(context.Background()); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrUnexpectedEOF, got %v", err)
		}

		// Network error with debug=true.
		netErrClient := &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial refused")
			}),
		}
		mNetErr := NewManager("ip.sb", false, netErrClient, true)
		mNetErr.SetEndpointURL("http://127.0.0.1/geoip")
		if _, err := mNetErr.FetchOnce(context.Background()); err == nil {
			t.Fatal("expected network error")
		}

		// Non-200, oversized >64KiB, parse error, and success with debug=true.
		var mode atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch mode.Load() {
			case 0:
				w.WriteHeader(http.StatusBadGateway)
			case 1:
				_, _ = w.Write([]byte(strings.Repeat("x", maxResponseBytes+16)))
			case 2:
				_, _ = w.Write([]byte(`{"ip":""}`))
			default:
				_, _ = w.Write([]byte(`{"ip":"203.0.113.88","country":"US","city":"LA"}`))
			}
		}))
		defer srv.Close()

		mDbg := NewManager("ip.sb", false, srv.Client(), true)
		mDbg.SetEndpointURL(srv.URL)
		for _, stMode := range []int32{0, 1, 2} {
			mode.Store(stMode)
			if _, err := mDbg.FetchOnce(context.Background()); err == nil {
				t.Errorf("mode %d expected error", stMode)
			}
		}
		mode.Store(3)
		if info, err := mDbg.FetchOnce(context.Background()); err != nil || info.Query != "203.0.113.88" {
			t.Fatalf("debug success failed: info=%+v err=%v", info, err)
		}
	})

	t.Run("start_guards_and_backoff_cap_saturation", func(t *testing.T) {
		var nilMgr *Manager
		nilMgr.Start(context.Background())
		nilMgr.wait()

		preCanceled, cancelNow := context.WithCancel(context.Background())
		cancelNow()
		mPre := NewManager("ip.sb", false, nil, false)
		mPre.Start(preCanceled)
		mPre.wait()

		var hits atomic.Int32
		failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer failSrv.Close()

		mBackoff := NewManager("ip.sb", false, failSrv.Client(), false)
		mBackoff.SetEndpointURL(failSrv.URL)
		mBackoff.initialRetryMin = 5 * time.Millisecond
		mBackoff.refreshInterval = 12 * time.Millisecond

		ctx, cancel := context.WithCancel(context.Background())
		mBackoff.Start(ctx)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && hits.Load() < 4 {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		mBackoff.wait()
		if hits.Load() < 4 {
			t.Fatalf("expected >=4 retry attempts hitting backoff cap, got %d", hits.Load())
		}
	})
}

func TestGeoIPCredentialRedaction(t *testing.T) {
	const secret = "GEOIP_D3_SECRET_PW_7741"
	const token = "GEOIP_D3_BEARER_TOKEN"

	// 1. Malformed credentialed SetEndpointURL must redact build-request error.
	mBad := NewManager("ip.sb", false, nil, false)
	mBad.SetEndpointURL("http://alice:" + secret + "@127.0.0.1:8080\x7f/geoip")
	_, err := mBad.FetchOnce(context.Background())
	if err == nil {
		t.Fatal("expected build request error for control char in endpoint URL")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("FetchOnce build request error leaked secret: %q", err.Error())
	}

	// 2. Debug stderr logging must redact both user:pass and colon-less token URLs.
	captureStderr := func(fn func()) string {
		orig := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		os.Stderr = w
		defer func() {
			os.Stderr = orig
		}()

		fn()

		_ = w.Close()
		out, _ := io.ReadAll(r)
		_ = r.Close()
		return string(out)
	}

	var mode atomic.Int32
	client := &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			switch mode.Load() {
			case 0:
				return nil, errors.New("dial refused")
			case 1:
				return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader(""))}, nil
			case 2:
				return &http.Response{StatusCode: http.StatusOK, Body: errReader{err: io.ErrUnexpectedEOF}}, nil
			case 3:
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxResponseBytes+8)))}, nil
			case 4:
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ip":""}`))}, nil
			default:
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ip":"203.0.113.42","country":"US","city":"NY"}`))}, nil
			}
		}),
	}

	stderrOut := captureStderr(func() {
		for _, ep := range []string{
			"http://alice:" + secret + "@127.0.0.1:8080/geoip",
			"http://" + token + "@127.0.0.1:8080/geoip",
		} {
			m := NewManager("ip.sb", false, client, true)
			m.SetEndpointURL(ep)
			for st := int32(0); st <= 5; st++ {
				mode.Store(st)
				_, _ = m.FetchOnce(context.Background())
			}
		}
	})

	if strings.Contains(stderrOut, secret) {
		t.Fatalf("geoip debug stderr leaked password: %q", stderrOut)
	}
	if strings.Contains(stderrOut, token) {
		t.Fatalf("geoip debug stderr leaked bearer token: %q", stderrOut)
	}
	if !strings.Contains(stderrOut, "xxxxx@127.0.0.1:8080/geoip") {
		t.Fatalf("expected redacted URL in geoip debug stderr, got %q", stderrOut)
	}
}
