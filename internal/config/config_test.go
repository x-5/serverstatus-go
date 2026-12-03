package config

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"stat_client_go/internal/edition"
)

func envFromMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestRegistryIntegrity(t *testing.T) {
	if len(flagSpecs) != 40 {
		t.Fatalf("len(flagSpecs) = %d, want 40", len(flagSpecs))
	}

	seenID := make(map[flagID]bool, len(flagSpecs))
	seenLong := make(map[string]bool, len(flagSpecs))
	seenShort := make(map[byte]bool, 16)
	seenEnv := make(map[string]bool, 34)

	usage := Usage()
	for _, spec := range flagSpecs {
		if seenID[spec.id] {
			t.Errorf("duplicate flagID %d (--%s)", spec.id, spec.long)
		}
		seenID[spec.id] = true

		if spec.long == "" {
			t.Errorf("flagID %d has empty long name", spec.id)
		}
		if seenLong[spec.long] {
			t.Errorf("duplicate long flag --%s", spec.long)
		}
		seenLong[spec.long] = true

		if !strings.Contains(usage, "--"+spec.long) {
			t.Errorf("Usage() missing long flag --%s", spec.long)
		}

		if spec.short != 0 {
			if seenShort[spec.short] {
				t.Errorf("duplicate short flag -%c", spec.short)
			}
			seenShort[spec.short] = true
			if !strings.Contains(usage, "-"+string(spec.short)+",") {
				t.Errorf("Usage() missing short flag -%c", spec.short)
			}
		}

		if spec.env != "" {
			if seenEnv[spec.env] {
				t.Errorf("duplicate env var %s", spec.env)
			}
			seenEnv[spec.env] = true
			if !strings.Contains(usage, "[env: "+spec.env+"]") {
				t.Errorf("Usage() missing env var %s", spec.env)
			}
		}
	}

	if len(seenShort) != 15 {
		t.Errorf("short flag count = %d, want 15", len(seenShort))
	}
	if len(seenEnv) != 34 {
		t.Errorf("env var count = %d, want 34", len(seenEnv))
	}
}

func TestDefaultsAndNilInputsIsolation(t *testing.T) {
	wantExcl := []string{"lo", "docker", "vnet", "veth", "vmbr", "kube", "br-"}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "nil_args", args: nil},
		{name: "empty_args", args: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(tc.args, nil)
			if err != nil {
				t.Fatalf("Parse() unexpected error: %v", err)
			}
			if cfg.Addr != DefaultAddr {
				t.Errorf("Addr = %q, want %q", cfg.Addr, DefaultAddr)
			}
			if cfg.User != DefaultUser {
				t.Errorf("User = %q, want %q", cfg.User, DefaultUser)
			}
			if cfg.Pass != DefaultPass {
				t.Errorf("Pass = %q, want %q", cfg.Pass, DefaultPass)
			}
			if cfg.VnstatMR != 1 {
				t.Errorf("VnstatMR = %d, want 1", cfg.VnstatMR)
			}
			if cfg.Interval != 1 {
				t.Errorf("Interval = %d, want 1", cfg.Interval)
			}
			if cfg.CTAddr != DefaultCTAddr || cfg.CMAddr != DefaultCMAddr || cfg.CUAddr != DefaultCUAddr {
				t.Errorf("carrier addrs = (%q, %q, %q)", cfg.CTAddr, cfg.CMAddr, cfg.CUAddr)
			}
			if cfg.IPSource != DefaultIPSource {
				t.Errorf("IPSource = %q, want %q", cfg.IPSource, DefaultIPSource)
			}
			if cfg.IPv4Addr != DefaultIPv4Addr || cfg.IPv6Addr != DefaultIPv6Addr {
				t.Errorf("online probe addrs = (%q, %q)", cfg.IPv4Addr, cfg.IPv6Addr)
			}
			if cfg.Online != 0 {
				t.Errorf("Online = %d, want 0", cfg.Online)
			}
			if cfg.GID != "" {
				t.Errorf("GID = %q, want empty", cfg.GID)
			}
			if cfg.Alias != DefaultAlias {
				t.Errorf("Alias = %q, want %q", cfg.Alias, DefaultAlias)
			}
			if cfg.Weight != 0 {
				t.Errorf("Weight = %d, want 0", cfg.Weight)
			}
			if cfg.HostType != "" || cfg.Location != "" || cfg.Proxy != "" || cfg.NoProxy != "" {
				t.Errorf("unexpected non-empty optional string defaults: %+v", cfg)
			}
			if cfg.TLSDir != DefaultTLSDir {
				t.Errorf("TLSDir = %q, want %q", cfg.TLSDir, DefaultTLSDir)
			}
			if cfg.CACert != "" || cfg.SysIDFile != "" || cfg.MemLimit != "" {
				t.Errorf("unexpected non-empty router defaults: %+v", cfg)
			}
			if cfg.MemLimitBytes != -1 {
				t.Errorf("MemLimitBytes = %d, want -1", cfg.MemLimitBytes)
			}
			if len(cfg.Ifaces) != 0 || len(cfg.IncludeFS) != 0 {
				t.Errorf("expected empty Ifaces/IncludeFS, got %v / %v", cfg.Ifaces, cfg.IncludeFS)
			}
			if !slices.Equal(cfg.ExcludeIfaces, wantExcl) {
				t.Errorf("ExcludeIfaces = %v, want %v", cfg.ExcludeIfaces, wantExcl)
			}
			if cfg.Vnstat || cfg.DisableTUPD || cfg.DisablePing || cfg.DisableExtra ||
				cfg.SysInfo || cfg.IPInfo || cfg.JSON || cfg.IPv6 ||
				cfg.DisableNotify || cfg.MTLS || cfg.Debug || cfg.Insecure || cfg.Version {
				t.Errorf("expected all default bools false, got %+v", cfg)
			}
		})
	}

	// Verify isolation of ExcludeIfaces default backing array.
	cfg1, err := Parse(nil, nil)
	if err != nil {
		t.Fatalf("Parse(nil, nil) error: %v", err)
	}
	cfg1.ExcludeIfaces[0] = "mutated"
	cfg2, err := Parse(nil, nil)
	if err != nil {
		t.Fatalf("second Parse(nil, nil) error: %v", err)
	}
	if !slices.Equal(cfg2.ExcludeIfaces, wantExcl) {
		t.Fatalf("default ExcludeIfaces mutated across calls: got %v, want %v", cfg2.ExcludeIfaces, wantExcl)
	}
}

func TestAllUpstreamAndEnhancementFlagsLongAndShort(t *testing.T) {
	t.Run("all_long_flags_space_and_equals", func(t *testing.T) {
		args := []string{
			"--addr", "grpcs://status.example.com:9394",
			"--user=node-a",
			"--pass", "s3cr3t=pass",
			"--vnstat",
			"--vnstat-mr=15",
			"--interval", "5",
			"--disable-tupd",
			"--disable-ping=true",
			"--disable-extra",
			"--ct", "1.1.1.1:80",
			"--cm=2.2.2.2:80",
			"--cu", "3.3.3.3:80",
			"--sys-info",
			"--ip-info=true",
			"--ip-source=ip.sb",
			"--ipv4-addr", "4.4.4.4:80",
			"--ipv6-addr=[2606:4700:4700::1111]:80",
			"--online", "3",
			"--json",
			"--ipv6",
			"--gid=grp-east",
			"--alias", "router-mt7620",
			"--weight=99",
			"--disable-notify",
			"--type=openwrt",
			"--mtls",
			"--tls-dir", "/etc/ssr/tls",
			"--location=CN",
			"--debug",
			"--iface", "eth0",
			"--iface=pppoe-wan",
			"--exclude-iface=wg0,tun0",
			"--proxy", "socks5://127.0.0.1:1080",
			"--no-proxy=localhost,127.0.0.1",
			"--insecure",
			"--ca-cert", "/etc/ssl/custom.pem",
			"--sys-id-file=/etc/stat_client_sys_id",
			"--mem-limit", "8MiB",
			"--include-fs", "+overlay,+jffs2",
			"--",
		}
		cfg, err := Parse(args, nil)
		if err != nil {
			t.Fatalf("Parse() error: %v", err)
		}

		if cfg.Addr != "grpcs://status.example.com:9394" ||
			cfg.User != "node-a" ||
			cfg.Pass != "s3cr3t=pass" ||
			!cfg.Vnstat ||
			cfg.VnstatMR != 15 ||
			cfg.Interval != 5 ||
			!cfg.DisableTUPD ||
			!cfg.DisablePing ||
			!cfg.DisableExtra ||
			cfg.CTAddr != "1.1.1.1:80" ||
			cfg.CMAddr != "2.2.2.2:80" ||
			cfg.CUAddr != "3.3.3.3:80" ||
			!cfg.SysInfo ||
			!cfg.IPInfo ||
			cfg.IPSource != "ip.sb" ||
			cfg.IPv4Addr != "4.4.4.4:80" ||
			cfg.IPv6Addr != "[2606:4700:4700::1111]:80" ||
			cfg.Online != 3 ||
			!cfg.JSON ||
			!cfg.IPv6 ||
			cfg.GID != "grp-east" ||
			cfg.Alias != "router-mt7620" ||
			cfg.Weight != 99 ||
			!cfg.DisableNotify ||
			cfg.HostType != "openwrt" ||
			!cfg.MTLS ||
			cfg.TLSDir != "/etc/ssr/tls" ||
			cfg.Location != "CN" ||
			!cfg.Debug ||
			!slices.Equal(cfg.Ifaces, []string{"eth0", "pppoe-wan"}) ||
			!slices.Equal(cfg.ExcludeIfaces, []string{"wg0", "tun0"}) ||
			cfg.Proxy != "socks5://127.0.0.1:1080" ||
			cfg.NoProxy != "localhost,127.0.0.1" ||
			!cfg.Insecure ||
			cfg.CACert != "/etc/ssl/custom.pem" ||
			cfg.SysIDFile != "/etc/stat_client_sys_id" ||
			cfg.MemLimit != "8MiB" ||
			cfg.MemLimitBytes != 8*1024*1024 ||
			!slices.Equal(cfg.IncludeFS, []string{"+overlay", "+jffs2"}) {
			t.Fatalf("unexpected parsed Config: %+v", cfg)
		}
	})

	t.Run("short_flags_attached_equals_and_clusters", func(t *testing.T) {
		args := []string{
			"-ahttp://10.0.0.1:8080/report",
			"-uh1-attached",
			"-p=sec=ret",
			"-o2",
			"-w42",
			"-tkvm",
			"-ggrp1",
			"-ieth0",
			"-elo",
			"-nd",
			"-k6",
		}
		cfg, err := Parse(args, nil)
		if err != nil {
			t.Fatalf("Parse() error: %v", err)
		}
		if cfg.Addr != "http://10.0.0.1:8080/report" ||
			cfg.User != "h1-attached" ||
			cfg.Pass != "sec=ret" ||
			cfg.Online != 2 ||
			cfg.Weight != 42 ||
			cfg.HostType != "kvm" ||
			cfg.GID != "grp1" ||
			!slices.Equal(cfg.Ifaces, []string{"eth0"}) ||
			!slices.Equal(cfg.ExcludeIfaces, []string{"lo"}) ||
			!cfg.Vnstat || !cfg.Debug || !cfg.Insecure || !cfg.IPv6 {
			t.Fatalf("unexpected short-flag Config: %+v", cfg)
		}
	})

	t.Run("short_bool_cluster_trailing_value_and_equals_false", func(t *testing.T) {
		cfg, err := Parse([]string{"-nuh2", "-d=false"}, nil)
		if err != nil {
			t.Fatalf("Parse() error: %v", err)
		}
		if !cfg.Vnstat || cfg.User != "h2" || cfg.Debug {
			t.Fatalf("got Vnstat=%v User=%q Debug=%v", cfg.Vnstat, cfg.User, cfg.Debug)
		}

		cfg2, err := Parse([]string{"-nu", "h3", "--debug=false"}, nil)
		if err != nil {
			t.Fatalf("Parse() error: %v", err)
		}
		if !cfg2.Vnstat || cfg2.User != "h3" || cfg2.Debug {
			t.Fatalf("got Vnstat=%v User=%q Debug=%v", cfg2.Vnstat, cfg2.User, cfg2.Debug)
		}

		cfg3, err := Parse([]string{"-dkV"}, nil)
		if err != nil {
			t.Fatalf("Parse(-dkV) error: %v", err)
		}
		if !cfg3.Debug || !cfg3.Insecure || !cfg3.Version {
			t.Fatalf("got Debug=%v Insecure=%v Version=%v", cfg3.Debug, cfg3.Insecure, cfg3.Version)
		}
	})

	t.Run("hyphen_leading_passwords_and_help_as_value", func(t *testing.T) {
		cfg, err := Parse([]string{"-p", "-secret"}, nil)
		if err != nil {
			t.Fatalf("Parse(-p -secret) error: %v", err)
		}
		if cfg.Pass != "-secret" {
			t.Errorf("Pass = %q, want %q", cfg.Pass, "-secret")
		}

		cfg2, err := Parse([]string{"--pass", "--help"}, nil)
		if err != nil {
			t.Fatalf("Parse(--pass --help) should not trigger ErrHelp, got err: %v", err)
		}
		if cfg2.Pass != "--help" {
			t.Errorf("Pass = %q, want %q", cfg2.Pass, "--help")
		}
	})

	t.Run("end_of_flags_and_positionals", func(t *testing.T) {
		if _, err := Parse([]string{"-u", "h1", "--"}, nil); err != nil {
			t.Errorf("trailing -- should be valid, got: %v", err)
		}
		if _, err := Parse([]string{"--", "extra"}, nil); err == nil {
			t.Error("expected error for positional argument after --")
		}
		if _, err := Parse([]string{"-"}, nil); err == nil {
			t.Error("expected error for bare -")
		}
		if _, err := Parse([]string{"positional"}, nil); err == nil {
			t.Error("expected error for bare positional arg")
		}
	})
}

func TestHelpAndVersionShortCircuit(t *testing.T) {
	poisonEnv := func(string) string { return "INVALID" }

	for _, args := range [][]string{
		{"-h"},
		{"--help"},
		{"-dh"},
		{"--help=true"},
		{"-h=true"},
		{"-a", "bad://url", "--help"},
	} {
		cfg, err := Parse(args, poisonEnv)
		if !errors.Is(err, ErrHelp) || cfg != nil {
			t.Errorf("Parse(%v) = (%v, %v), want (nil, ErrHelp)", args, cfg, err)
		}
	}

	if cfg, err := Parse([]string{"--help=false"}, nil); err != nil || cfg == nil {
		t.Errorf("Parse(--help=false) = (%v, %v), want valid Config", cfg, err)
	}
	if cfg, err := Parse([]string{"-h=false"}, nil); err != nil || cfg == nil {
		t.Errorf("Parse(-h=false) = (%v, %v), want valid Config", cfg, err)
	}

	for _, args := range [][]string{
		{"-V"},
		{"--version"},
		{"--version=true"},
		{"-a", "bad://url", "-V"},
	} {
		cfg, err := Parse(args, poisonEnv)
		if err != nil || cfg == nil || !cfg.Version {
			t.Errorf("Parse(%v) = (%v, %v), want Version=true, err=nil", args, cfg, err)
		}
	}

	u1 := Usage()
	var nilCfg *Config
	u2 := nilCfg.Usage()
	if u1 == "" || u1 != u2 {
		t.Fatalf("Usage() and (*Config)(nil).Usage() mismatch or empty")
	}
	for _, spec := range flagSpecs {
		if !strings.Contains(u1, "--"+spec.long) {
			t.Errorf("Usage() missing --%s", spec.long)
		}
	}
}

func TestEnvVarsAndPrecedence(t *testing.T) {
	t.Run("all_34_ssr_env_vars", func(t *testing.T) {
		env := map[string]string{
			"SSR_ADDR":           "https://env.example.com/report",
			"SSR_USER":           "env-user",
			"SSR_PASS":           "env-pass",
			"SSR_VNSTAT":         "yes",
			"SSR_VNSTAT_MR":      "28",
			"SSR_INTERVAL":       "10",
			"SSR_DISABLE_TUPD":   "1",
			"SSR_DISABLE_PING":   "t",
			"SSR_DISABLE_EXTRA":  "on",
			"SSR_CT_ADDR":        "ct.env:80",
			"SSR_CM_ADDR":        "cm.env:80",
			"SSR_CU_ADDR":        "cu.env:80",
			"SSR_IP_SOURCE":      "myip.la",
			"SSR_IPV4_ADDR":      "v4.env:80",
			"SSR_IPV6_ADDR":      "v6.env:80",
			"SSR_ONLINE":         "2",
			"SSR_GID":            "env-gid",
			"SSR_ALIAS":          "env-alias",
			"SSR_WEIGHT":         "77",
			"SSR_DISABLE_NOTIFY": "y",
			"SSR_TYPE":           "router",
			"SSR_MTLS":           "TRUE",
			"SSR_TLS_DIR":        "/opt/tls",
			"SSR_LOC":            "US",
			"SSR_DEBUG":          "true",
			"SSR_IFACE":          "eth0, br-lan",
			"SSR_EXCLUDE_IFACE":  "docker, veth",
			"SSR_PROXY":          "http://127.0.0.1:8118",
			"SSR_NO_PROXY":       "10.0.0.0/8",
			"SSR_INSECURE":       "1",
			"SSR_CA_CERT":        "/etc/ca.pem",
			"SSR_SYS_ID_FILE":    "/tmp/sys_id",
			"SSR_MEM_LIMIT":      "12MiB",
			"SSR_INCLUDE_FS":     "+overlay, +jffs2",
		}
		if len(env) != 34 {
			t.Fatalf("test map has %d env vars, want 34", len(env))
		}

		cfg, err := Parse(nil, envFromMap(env))
		if err != nil {
			t.Fatalf("Parse() error: %v", err)
		}

		if cfg.Addr != "https://env.example.com/report" ||
			cfg.User != "env-user" ||
			cfg.Pass != "env-pass" ||
			!cfg.Vnstat ||
			cfg.VnstatMR != 28 ||
			cfg.Interval != 10 ||
			!cfg.DisableTUPD ||
			!cfg.DisablePing ||
			!cfg.DisableExtra ||
			cfg.CTAddr != "ct.env:80" ||
			cfg.CMAddr != "cm.env:80" ||
			cfg.CUAddr != "cu.env:80" ||
			cfg.IPSource != "myip.la" ||
			cfg.IPv4Addr != "v4.env:80" ||
			cfg.IPv6Addr != "v6.env:80" ||
			cfg.Online != 2 ||
			cfg.GID != "env-gid" ||
			cfg.Alias != "env-alias" ||
			cfg.Weight != 77 ||
			!cfg.DisableNotify ||
			cfg.HostType != "router" ||
			!cfg.MTLS ||
			cfg.TLSDir != "/opt/tls" ||
			cfg.Location != "US" ||
			!cfg.Debug ||
			!slices.Equal(cfg.Ifaces, []string{"eth0", "br-lan"}) ||
			!slices.Equal(cfg.ExcludeIfaces, []string{"docker", "veth"}) ||
			cfg.Proxy != "http://127.0.0.1:8118" ||
			cfg.NoProxy != "10.0.0.0/8" ||
			!cfg.Insecure ||
			cfg.CACert != "/etc/ca.pem" ||
			cfg.SysIDFile != "/tmp/sys_id" ||
			cfg.MemLimit != "12MiB" ||
			cfg.MemLimitBytes != 12*1024*1024 ||
			!slices.Equal(cfg.IncludeFS, []string{"+overlay", "+jffs2"}) {
			t.Fatalf("unexpected env-parsed Config: %+v", cfg)
		}
	})

	t.Run("bool_env_values_and_errors", func(t *testing.T) {
		for _, v := range []string{"true", "t", "yes", "y", "on", "1", "TRUE", " Yes "} {
			cfg, err := Parse(nil, envFromMap(map[string]string{"SSR_DEBUG": v}))
			if err != nil || !cfg.Debug {
				t.Errorf("SSR_DEBUG=%q -> (%v, %v), want Debug=true", v, cfg, err)
			}
		}
		for _, v := range []string{"false", "f", "no", "n", "off", "0", "FALSE", " Off "} {
			cfg, err := Parse(nil, envFromMap(map[string]string{"SSR_DEBUG": v}))
			if err != nil || cfg.Debug {
				t.Errorf("SSR_DEBUG=%q -> (%v, %v), want Debug=false", v, cfg, err)
			}
		}
		_, err := Parse(nil, envFromMap(map[string]string{"SSR_DEBUG": "invalid"}))
		if err == nil || !strings.Contains(err.Error(), "SSR_DEBUG") {
			t.Errorf("SSR_DEBUG=invalid err = %v, want error mentioning SSR_DEBUG", err)
		}
	})

	t.Run("cli_overrides_env_including_broken_env", func(t *testing.T) {
		env := map[string]string{
			"SSR_USER":          "env-user",
			"SSR_DEBUG":         "true",
			"SSR_INTERVAL":      "notnum",
			"SSR_EXCLUDE_IFACE": "eth9",
			"SSR_MEM_LIMIT":     "16MiB",
		}
		args := []string{
			"-u", "cli-user",
			"--debug=false",
			"--interval", "5",
			"-e", "",
			"--mem-limit", "",
		}
		cfg, err := Parse(args, envFromMap(env))
		if err != nil {
			t.Fatalf("Parse() error: %v", err)
		}
		if cfg.User != "cli-user" {
			t.Errorf("User = %q, want cli-user", cfg.User)
		}
		if cfg.Debug {
			t.Error("Debug = true, want false (CLI --debug=false must override SSR_DEBUG=true)")
		}
		if cfg.Interval != 5 {
			t.Errorf("Interval = %d, want 5", cfg.Interval)
		}
		if len(cfg.ExcludeIfaces) != 0 {
			t.Errorf("ExcludeIfaces = %v, want empty", cfg.ExcludeIfaces)
		}
		if cfg.MemLimit != "" || cfg.MemLimitBytes != -1 {
			t.Errorf("MemLimit=%q MemLimitBytes=%d, want \"\" and -1", cfg.MemLimit, cfg.MemLimitBytes)
		}
	})
}

func TestRepeatableAndCSVLists(t *testing.T) {
	defaultExcl := []string{"lo", "docker", "vnet", "veth", "vmbr", "kube", "br-"}

	excludeCases := []struct {
		name string
		args []string
		env  string
		want []string
	}{
		{name: "omitted_uses_default", want: defaultExcl},
		{name: "env_replaces_default", env: "wg0,docker", want: []string{"wg0", "docker"}},
		{name: "env_whitespace_clears", env: " ", want: []string{}},
		{name: "env_comma_clears", env: ",", want: []string{}},
		{name: "cli_empty_clears_and_overrides_env", args: []string{"-e", ""}, env: "lo", want: []string{}},
		{name: "cli_long_equals_empty_clears", args: []string{"--exclude-iface="}, env: "lo", want: []string{}},
		{name: "cli_repeated", args: []string{"-e", "eth1", "-e", "eth2"}, env: "lo", want: []string{"eth1", "eth2"}},
		{name: "cli_csv_spaces", args: []string{"-e", "eth1, eth2"}, want: []string{"eth1", "eth2"}},
		{name: "cli_mixed_csv_and_repeated", args: []string{"-e", "eth1,eth2", "-e", "eth3"}, want: []string{"eth1", "eth2", "eth3"}},
		{name: "cli_empty_csv_tokens", args: []string{"-e", ",eth1,,eth2,"}, want: []string{"eth1", "eth2"}},
		{name: "cli_empty_then_value", args: []string{"-e", "", "-e", "eth1"}, want: []string{"eth1"}},
	}

	for _, tc := range excludeCases {
		t.Run("exclude_"+tc.name, func(t *testing.T) {
			cfg, err := Parse(tc.args, envFromMap(map[string]string{"SSR_EXCLUDE_IFACE": tc.env}))
			if err != nil {
				t.Fatalf("Parse() error: %v", err)
			}
			if !slices.Equal(cfg.ExcludeIfaces, tc.want) {
				t.Errorf("ExcludeIfaces = %v, want %v", cfg.ExcludeIfaces, tc.want)
			}
		})
	}

	t.Run("iface_and_include_fs_repeatable_csv", func(t *testing.T) {
		cfg, err := Parse([]string{
			"-i", ",eth0, ,eth1,",
			"--iface=pppoe-wan",
			"--include-fs", "+overlay, +jffs2",
			"--include-fs=+ubifs",
		}, envFromMap(map[string]string{
			"SSR_IFACE":      "ignored",
			"SSR_INCLUDE_FS": "ignored",
		}))
		if err != nil {
			t.Fatalf("Parse() error: %v", err)
		}
		if !slices.Equal(cfg.Ifaces, []string{"eth0", "eth1", "pppoe-wan"}) {
			t.Errorf("Ifaces = %v", cfg.Ifaces)
		}
		if !slices.Equal(cfg.IncludeFS, []string{"+overlay", "+jffs2", "+ubifs"}) {
			t.Errorf("IncludeFS = %v", cfg.IncludeFS)
		}
	})
}

func TestAddrValidationGoldenVectors(t *testing.T) {
	valid := []struct {
		in       string
		wantAddr string
		wantGRPC bool
	}{
		{"http://127.0.0.1:8080/report", "http://127.0.0.1:8080/report", false},
		{"https://status.example.com/report", "https://status.example.com/report", false},
		{"grpc://127.0.0.1:9394", "grpc://127.0.0.1:9394", true},
		{"grpcs://status.example.com:9394", "grpcs://status.example.com:9394", true},
		{"http://[::1]:8080/report", "http://[::1]:8080/report", false},
		{"http://[::1]/report", "http://[::1]/report", false},
		{"grpcs://[2001:db8::1]:9394", "grpcs://[2001:db8::1]:9394", true},
		{"http://[fe80::1%25eth0]:8080/report", "http://[fe80::1%25eth0]:8080/report", false},
		{"http://[fe80::1%25eth0.2]:8080/report", "http://[fe80::1%25eth0.2]:8080/report", false},
		{"http://[fe80::1%25br-lan]:8080/report", "http://[fe80::1%25br-lan]:8080/report", false},
		{"http://[fe80::1%25pppoe-wan]:8080/report", "http://[fe80::1%25pppoe-wan]:8080/report", false},
		{"http://[fe80::1%25wlan0_1]:8080/report", "http://[fe80::1%25wlan0_1]:8080/report", false},
		{"http://[fe80::1%25eth0~1]:8080/report", "http://[fe80::1%25eth0~1]:8080/report", false},
		{"http://127.0.0.1:8080/report?a=1%202", "http://127.0.0.1:8080/report?a=1%202", false},
		{"http://stat_server:8080/report", "http://stat_server:8080/report", false},
		{"HTTP://127.0.0.1:8080/report", "http://127.0.0.1:8080/report", false},
		{"GRPCS://[::1]:9394", "grpcs://[::1]:9394", true},
	}
	for _, tc := range valid {
		t.Run("valid_"+tc.in, func(t *testing.T) {
			cfg, err := Parse([]string{"-a", tc.in}, nil)
			if err != nil {
				t.Fatalf("Parse(-a %q) unexpected error: %v", tc.in, err)
			}
			if cfg.Addr != tc.wantAddr {
				t.Errorf("Addr = %q, want %q", cfg.Addr, tc.wantAddr)
			}
			if cfg.IsGRPC() != tc.wantGRPC {
				t.Errorf("IsGRPC() = %v, want %v", cfg.IsGRPC(), tc.wantGRPC)
			}
			if !cfg.IsGRPC() {
				req, err := http.NewRequest(http.MethodPost, cfg.Addr, nil)
				if err != nil {
					t.Fatalf("http.NewRequest(%q) error: %v", cfg.Addr, err)
				}
				var wire bytes.Buffer
				if err := req.Write(&wire); err != nil {
					t.Fatalf("req.Write(%q) error: %v", cfg.Addr, err)
				}
				lines := strings.Split(wire.String(), "\r\n")
				if len(lines) < 2 {
					t.Fatalf("unexpected wire request %q", wire.String())
				}
				if parts := strings.Split(lines[0], " "); len(parts) != 3 || parts[0] != "POST" || parts[2] != "HTTP/1.1" {
					t.Errorf("malformed HTTP/1.1 request line %q for addr %q", lines[0], cfg.Addr)
				}
				hostLine := ""
				for _, line := range lines[1:] {
					if strings.HasPrefix(line, "Host:") {
						hostLine = strings.TrimSpace(strings.TrimPrefix(line, "Host:"))
						break
					}
				}
				if hostLine == "" {
					t.Errorf("empty Host header emitted for valid addr %q (wire=%q)", cfg.Addr, wire.String())
				}
			}
		})
	}

	invalid := []string{
		"",
		" http://127.0.0.1:8080/report",
		"http://127.0.0.1:8080/report ",
		"ftp://127.0.0.1/report",
		"ws://127.0.0.1/report",
		"http:127.0.0.1/report",
		"http:/report",
		"http:///report",
		"http://:8080/report",
		"http://[]/report",
		"http://[not-an-ip]:8080/report",
		"http://[127.0.0.1]:8080/report",
		"http://::1/report",
		"http://example.com:8080:9090/report",
		"http://example.com:/report",
		"http://[::1]:/report",
		"http://example.com:0/report",
		"http://example.com:65536/report",
		"http://example.com:abc/report",
		"http://bad host/report",
		"http://bad!host/report",
		// Regression: embedded ASCII & Unicode whitespace / control characters (Defect 1)
		"http://127.0.0.1:8080/report -u h1",
		"http://127.0.0.1:8080/re port",
		"http://127.0.0.1:8080/report?a=1 2",
		"http://127.0.0.1:8080/report?a=1 HTTP/1.1",
		"http://127.0.0.1:8080/report#a b",
		"http://127.0.0.1:8080/re\u00a0port",
		"http://127.0.0.1:8080/re\u2028port",
		"http://127.0.0.1:8080/re\u0085port",
		"http://127.0.0.1:8080/re\tport",
		"http://127.0.0.1:8080/re\r\nport",
		"http://127.0.0.1:8080/re\x00port",
		"http://127.0.0.1:8080/re\x7fport",
		// Regression: invalid IPv6 zone IDs (Defect 2)
		"http://[fe80::1%25eth0%20bad]:8080/report",
		"http://[fe80::1%25eth0%22]:8080/report",
		"http://[fe80::1%25eth0%3c]:8080/report",
		"http://[fe80::1%25eth0%5b]:8080/report",
		"http://[fe80::1%25eth0%5d]:8080/report",
		"http://[fe80::1%25eth0%5d:80]:8080/report",
		"http://[fe80::1%25]:8080/report",
		"http://[fe80::1%25eth0%c3%a9]:8080/report",
		"http://[fe80::1%25eth0é]:8080/report",
		"http://[fe80::1%25eth0%09]:8080/report",
		"http://[fe80::1%25eth0%251]:8080/report",
	}
	for _, raw := range invalid {
		t.Run("invalid_"+strconv.Quote(raw), func(t *testing.T) {
			if cfg, err := Parse([]string{"--addr", raw}, nil); err == nil {
				t.Errorf("Parse(--addr %q) succeeded (%q), want error", raw, cfg.Addr)
			}
		})
	}
}

func TestRangeValidations(t *testing.T) {
	t.Run("vnstat_mr", func(t *testing.T) {
		for _, v := range []string{"1", "15", "28"} {
			if _, err := Parse([]string{"--vnstat-mr", v}, nil); err != nil {
				t.Errorf("--vnstat-mr %s failed: %v", v, err)
			}
		}
		for _, v := range []string{"0", "29", "-1", "abc", "4294967296"} {
			if _, err := Parse([]string{"--vnstat-mr", v}, nil); err == nil {
				t.Errorf("--vnstat-mr %s unexpectedly succeeded", v)
			}
		}
	})

	t.Run("online", func(t *testing.T) {
		for _, v := range []string{"0", "1", "2", "3"} {
			if _, err := Parse([]string{"-o", v}, nil); err != nil {
				t.Errorf("-o %s failed: %v", v, err)
			}
		}
		for _, v := range []string{"4", "255", "256", "-1", "abc"} {
			if _, err := Parse([]string{"-o", v}, nil); err == nil {
				t.Errorf("-o %s unexpectedly succeeded", v)
			}
		}
	})

	t.Run("interval", func(t *testing.T) {
		for _, v := range []string{"1", "60", "86400"} {
			if _, err := Parse([]string{"--interval", v}, nil); err != nil {
				t.Errorf("--interval %s failed: %v", v, err)
			}
		}
		for _, v := range []string{"0", "-1", "abc", "9223372037"} {
			if _, err := Parse([]string{"--interval", v}, nil); err == nil {
				t.Errorf("--interval %s unexpectedly succeeded", v)
			}
		}
	})

	t.Run("weight", func(t *testing.T) {
		for _, v := range []string{"0", "100", "18446744073709551615"} {
			if _, err := Parse([]string{"-w", v}, nil); err != nil {
				t.Errorf("-w %s failed: %v", v, err)
			}
		}
		for _, v := range []string{"-1", "abc"} {
			if _, err := Parse([]string{"-w", v}, nil); err == nil {
				t.Errorf("-w %s unexpectedly succeeded", v)
			}
		}
	})
}

func TestMemLimitGoldenVectors(t *testing.T) {
	valid := []struct {
		in   string
		want int64
	}{
		{"", -1},
		{"0", 0},
		{"off", 0},
		{"OFF", 0},
		{"unlimited", 0},
		{"Unlimited", 0},
		{"1048576", 1048576},
		{"1048576B", 1048576},
		{"1048576b", 1048576},
		{"512K", 524288},
		{"512k", 524288},
		{"512KiB", 524288},
		{"512KB", 524288},
		{"8M", 8388608},
		{"8MiB", 8388608},
		{"8MB", 8388608},
		{"8 mib", 8388608},
		{"2G", 2147483648},
		{"2GiB", 2147483648},
		{"2GB", 2147483648},
	}
	for _, tc := range valid {
		t.Run("valid_"+tc.in, func(t *testing.T) {
			cfg, err := Parse([]string{"--mem-limit", tc.in}, nil)
			if err != nil {
				t.Fatalf("Parse(--mem-limit %q) error: %v", tc.in, err)
			}
			if cfg.MemLimitBytes != tc.want {
				t.Errorf("MemLimitBytes = %d, want %d", cfg.MemLimitBytes, tc.want)
			}
		})
	}

	invalid := []string{
		"   ",
		"-1",
		"-8MiB",
		"+8MiB",
		"-0",
		"0B",
		"0K",
		"0KiB",
		"0KB",
		"0M",
		"0MiB",
		"0MB",
		"0G",
		"0GiB",
		"0GB",
		"00",
		"MiB",
		"M",
		"B",
		"8.5MiB",
		"8TiB",
		"8XB",
		"8MiB extra",
		"8 8MiB",
		"abc",
		"9223372036854775808",
		"8589934592G",
		"99999999999999999999",
	}
	for _, raw := range invalid {
		t.Run("invalid_"+raw, func(t *testing.T) {
			if cfg, err := Parse([]string{"--mem-limit", raw}, nil); err == nil {
				t.Errorf("Parse(--mem-limit %q) succeeded (%d), want error", raw, cfg.MemLimitBytes)
			}
		})
	}
}

func TestParserErrorCases(t *testing.T) {
	badArgs := [][]string{
		{"--nope"},
		{"-z"},
		{"-dz"},
		{"-中"},
		{"--=foo"},
		{"-u"},
		{"--addr"},
		{"-du"},
		{"--debug=maybe"},
		{"-d=2"},
		{"--help=maybe"},
		{"-h=2"},
		{"foo"},
		{"--debug", "false"},
		{"--", "-u"},
		{"-"},
	}
	for _, args := range badArgs {
		if cfg, err := Parse(args, nil); err == nil {
			t.Errorf("Parse(%v) succeeded (%+v), want error", args, cfg)
		}
	}
}

func TestAuthAndTransportMethods(t *testing.T) {
	single := &Config{User: "node1", GID: "", Addr: "http://127.0.0.1:8080/report"}
	if single.IsGroupMode() || single.AuthMode() != "single" || single.AuthUser() != "node1" || single.IsGRPC() {
		t.Errorf("unexpected single-mode results: group=%v mode=%q user=%q grpc=%v",
			single.IsGroupMode(), single.AuthMode(), single.AuthUser(), single.IsGRPC())
	}

	wsGID := &Config{User: "node1", GID: "   ", Addr: "https://example.com/report"}
	if wsGID.IsGroupMode() || wsGID.AuthMode() != "single" || wsGID.AuthUser() != "node1" || wsGID.IsGRPC() {
		t.Errorf("whitespace GID should behave as single mode: %+v", wsGID)
	}

	group := &Config{User: "h1", GID: " grp1 ", Addr: "grpcs://example.com:9394"}
	if !group.IsGroupMode() || group.AuthMode() != "group" || group.AuthUser() != "grp1" || !group.IsGRPC() {
		t.Errorf("unexpected group-mode results: group=%v mode=%q user=%q grpc=%v",
			group.IsGroupMode(), group.AuthMode(), group.AuthUser(), group.IsGRPC())
	}

	grpcUpper := &Config{Addr: "GRPC://127.0.0.1:9394"}
	if !grpcUpper.IsGRPC() {
		t.Error("expected IsGRPC()=true for GRPC://")
	}
}

func TestSkipIface(t *testing.T) {
	cfg, err := Parse(nil, nil)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}

	for _, skipped := range []string{"lo", "docker0", "vnet0", "veth123", "vmbr0", "kube-ipvs0", "br-lan", "  lo  "} {
		if !cfg.SkipIface(skipped) {
			t.Errorf("default SkipIface(%q) = false, want true", skipped)
		}
	}
	for _, kept := range []string{"eth0", "ens3", "pppoe-wan", "ra0", "  eth0 "} {
		if cfg.SkipIface(kept) {
			t.Errorf("default SkipIface(%q) = true, want false", kept)
		}
	}

	allowCfg, err := Parse([]string{"-i", "br-lan,lo"}, nil)
	if err != nil {
		t.Fatalf("Parse(-i) error: %v", err)
	}
	if allowCfg.SkipIface("br-lan") || allowCfg.SkipIface("lo") || allowCfg.SkipIface("  br-lan ") {
		t.Error("allowlisted interfaces should not be skipped")
	}
	if !allowCfg.SkipIface("br-lan0") || !allowCfg.SkipIface("eth0") {
		t.Error("non-allowlisted interfaces should be skipped when Ifaces is non-empty")
	}

	clearedCfg, err := Parse([]string{"-e", ""}, nil)
	if err != nil {
		t.Fatalf("Parse(-e \"\") error: %v", err)
	}
	if clearedCfg.SkipIface("lo") || clearedCfg.SkipIface("br-lan") {
		t.Error("cleared ExcludeIfaces should not skip any interface")
	}

	manualEmpty := &Config{ExcludeIfaces: []string{""}}
	if manualEmpty.SkipIface("eth0") {
		t.Error("empty string in ExcludeIfaces must not match all interfaces")
	}
}

func TestEffectiveFilesystems(t *testing.T) {
	generalProfile := edition.Profile{
		Name:               "general",
		DefaultFilesystems: []string{"ext4", "xfs", "btrfs"},
	}
	routerProfile := edition.Profile{
		Name:               "router",
		DefaultFilesystems: []string{"ext4", "xfs", "overlay", "jffs2"},
	}

	t.Run("empty_include_fs_returns_defensive_copy", func(t *testing.T) {
		cfg := &Config{}
		got := cfg.EffectiveFilesystems(generalProfile)
		if !slices.Equal(got, []string{"ext4", "xfs", "btrfs"}) {
			t.Fatalf("got %v", got)
		}
		got[0] = "MUTATED"
		if generalProfile.DefaultFilesystems[0] != "ext4" {
			t.Fatal("profile.DefaultFilesystems was mutated")
		}

		cur := edition.Current()
		curGot := cfg.EffectiveFilesystems(cur)
		if !slices.Equal(curGot, cur.DefaultFilesystems) {
			t.Fatalf("EffectiveFilesystems(edition.Current()) = %v, want %v", curGot, cur.DefaultFilesystems)
		}
	})

	t.Run("all_plus_appends_and_dedups", func(t *testing.T) {
		cfg := &Config{IncludeFS: []string{"+tmpfs", "+NFS", "+overlay"}}
		gotGen := cfg.EffectiveFilesystems(generalProfile)
		wantGen := []string{"ext4", "xfs", "btrfs", "tmpfs", "nfs", "overlay"}
		if !slices.Equal(gotGen, wantGen) {
			t.Errorf("general additive = %v, want %v", gotGen, wantGen)
		}

		gotRouter := cfg.EffectiveFilesystems(routerProfile)
		wantRouter := []string{"ext4", "xfs", "overlay", "jffs2", "tmpfs", "nfs"}
		if !slices.Equal(gotRouter, wantRouter) {
			t.Errorf("router additive = %v, want %v", gotRouter, wantRouter)
		}
	})

	t.Run("override_replaces_defaults_lowercased_and_deduped", func(t *testing.T) {
		cfg := &Config{IncludeFS: []string{"EXT4", "ext4", "Overlay"}}
		got := cfg.EffectiveFilesystems(routerProfile)
		want := []string{"ext4", "overlay"}
		if !slices.Equal(got, want) {
			t.Errorf("override = %v, want %v", got, want)
		}
	})

	t.Run("mixed_override_strips_leading_plus", func(t *testing.T) {
		cfg := &Config{IncludeFS: []string{"ext4", "+overlay"}}
		got := cfg.EffectiveFilesystems(routerProfile)
		want := []string{"ext4", "overlay"}
		if !slices.Equal(got, want) {
			t.Errorf("mixed = %v, want %v", got, want)
		}
	})

	t.Run("whitespace_and_bare_plus_fallback_to_defaults", func(t *testing.T) {
		cfg := &Config{IncludeFS: []string{" ", "+", "+ "}}
		got := cfg.EffectiveFilesystems(routerProfile)
		if !slices.Equal(got, routerProfile.DefaultFilesystems) {
			t.Errorf("fallback = %v, want %v", got, routerProfile.DefaultFilesystems)
		}
	})
}

func TestValidateAddrRedactsCredentials(t *testing.T) {
	const secret = "SUPERSECRET_ADDR_PW_98765"
	badAddrs := []struct {
		name string
		raw  string
	}{
		{"unsupported_scheme", "ftp://alice:" + secret + "@127.0.0.1:8080/report"},
		{"port_zero", "http://alice:" + secret + "@127.0.0.1:0/report"},
		{"port_overflow", "https://alice:" + secret + "@127.0.0.1:70000/report"},
		{"control_char", "http://alice:" + secret + "@127.0.0.1:8080/report\n"},
		{"control_in_password", "http://alice:" + secret + "\x07@127.0.0.1:8080/report"},
		{"unclosed_ipv6_parse_error", "http://alice:" + secret + "@[::1/report"},
		{"invalid_host_char", "http://alice:" + secret + "@bad$host:8080/report"},
		{"missing_host", "http://alice:" + secret + "@/report"},
		{"empty_port", "grpc://alice:" + secret + "@127.0.0.1:"},
		{"bad_ipv6_literal", "grpcs://alice:" + secret + "@[not-ipv6]:9394"},
	}

	for _, tc := range badAddrs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]string{"-a", tc.raw}, nil)
			if err == nil {
				t.Fatalf("Parse(-a %q) unexpectedly succeeded", tc.raw)
			}
			msg := err.Error()
			if strings.Contains(msg, secret) {
				t.Fatalf("error message leaked cleartext password: %q", msg)
			}
			if !strings.Contains(msg, "xxxxx") {
				t.Errorf("expected redacted placeholder in error message, got %q", msg)
			}
		})
	}
}

func TestValidateAddrRound2CredentialRedactionAndPreservation(t *testing.T) {
	const secret = "MY_SUPER_SECRET_PW_999"
	const prefix = "PRE_SECRET_TOK"
	const numPrefix = "123456"

	leakCases := []struct {
		name      string
		raw       string
		forbidden []string
	}{
		{"qmark_in_pw", "http://u:" + secret + "?tail@127.0.0.1:8080/report", []string{secret, "tail"}},
		{"hash_in_pw", "https://u:" + secret + "#frag@127.0.0.1:8443/report", []string{secret, "frag"}},
		{"slash_in_pw", "grpcs://u:" + secret + "/path@127.0.0.1:9394", []string{secret, "/path"}},
		{"upper_scheme_qmark_in_pw", "HTTP://u:" + secret + "?tail@127.0.0.1:8080/report", []string{secret, "tail"}},
		{"num_prefix_slash_bad_port", "http://u:" + numPrefix + "/" + secret + "@127.0.0.1:8080/report", []string{numPrefix, secret}},
		{"bad_scheme_num_qmark", "ftp://u:1234?" + secret + "@127.0.0.1:8080/report", []string{"1234", secret}},
		{"missing_scheme", "u:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"missing_scheme_colon_in_pw", "alice:" + prefix + ":" + secret + "@127.0.0.1:8080/report", []string{prefix, secret}},
		{"missing_scheme_ctrl_newline", "u:" + secret + "\nTAIL@127.0.0.1:8080/report", []string{secret, "TAIL"}},
		{"missing_scheme_space", "u:foo " + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"opaque_http", "http:u:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"opaque_https", "https:u:" + secret + "@127.0.0.1:8443/report", []string{secret}},
		{"opaque_grpc", "grpc:u:" + secret + "@127.0.0.1:9394", []string{secret}},
		{"single_slash_http", "http:/alice:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"single_slash_https", "https:/alice:" + secret + "@127.0.0.1:8443/report", []string{secret}},
		{"triple_slash_http", "http:///alice:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"scheme_relative", "//alice:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"user_named_http_opaque", "http:" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"user_named_http_single_slash", "http:/" + secret + "@127.0.0.1:8080/report", []string{secret}},
		{"bad_escape_in_pw", "http://alice:" + secret + "%ZZ@127.0.0.1:8080/report", []string{secret, "%ZZ"}},
		{"pw_with_at_and_slash", "http://alice:" + prefix + "@mid:0/" + secret + "@127.0.0.1:8080/report", []string{prefix, secret}},
		{"pw_with_query_at_and_bad_port", "http://alice:" + secret + "@127.0.0.1:0/report?email=a@b", []string{secret}},
		{"invalid_host_byte_with_at", "http://alice:" + secret + "@127.0.0.1:8080\x00/report", []string{secret}},
		{"bad_ipv6_with_at", "http://[alice:" + secret + "]/x@127.0.0.1:8080", []string{secret}},
		{"at_then_bad_ipv6_slash_at", "http://alice:" + prefix + "@[bad:" + secret + "]/x@127.0.0.1:8080/report", []string{prefix, secret}},
		{"at_then_bad_zone_slash_at", "http://alice:" + prefix + "@[fe80::1%25MY!SECRET]/x@127.0.0.1:8080/report", []string{prefix, "MY!SECRET"}},
		{"at_then_bad_port_slash_at", "http://alice:" + prefix + "@mid:99999/" + secret + "@127.0.0.1:8080/report", []string{prefix, "99999", secret}},
		{"at_then_multi_colon_slash_at", "http://alice:" + prefix + "@a:b:1234/" + secret + "@127.0.0.1:8080/report", []string{prefix, "a:b:1234", secret}},
		{"at_then_bad_ipv6_slash_qmark_at", "http://alice:" + prefix + "@[bad:" + secret + "]/x?tail@127.0.0.1:8080/report", []string{prefix, secret, "tail"}},
		{"at_then_bad_zone_slash_hash_at", "http://alice:" + prefix + "@[fe80::1%25MY!SECRET]/x#frag@127.0.0.1:8080/report", []string{prefix, "MY!SECRET", "frag"}},
		{"at_then_invalid_host_char_at", "http://alice:" + prefix + "@mid!" + secret + "/x@127.0.0.1:8080/report", []string{prefix, secret, "'!'"}},
	}

	for _, tc := range leakCases {
		t.Run("flag_"+tc.name, func(t *testing.T) {
			_, err := Parse([]string{"-a", tc.raw}, nil)
			if err == nil {
				t.Fatalf("Parse(-a %q) unexpectedly succeeded", tc.raw)
			}
			msg := err.Error()
			for _, f := range tc.forbidden {
				if strings.Contains(msg, f) {
					t.Fatalf("flag error leaked %q in %q", f, msg)
				}
			}
		})
		t.Run("env_"+tc.name, func(t *testing.T) {
			_, err := Parse(nil, func(k string) string {
				if k == "SSR_ADDR" {
					return tc.raw
				}
				return ""
			})
			if err == nil {
				t.Fatalf("Parse(SSR_ADDR=%q) unexpectedly succeeded", tc.raw)
			}
			msg := err.Error()
			for _, f := range tc.forbidden {
				if strings.Contains(msg, f) {
					t.Fatalf("env error leaked %q in %q", f, msg)
				}
			}
		})
	}

	t.Run("non_credentialed_urls_and_normal_errors_preserved", func(t *testing.T) {
		for _, validRaw := range []string{
			"http://127.0.0.1:8080/report?email=a@b",
			"http://[::1]:8080/report?email=a@b",
			"http://127.0.0.1/report?email=a@b",
		} {
			if got := RedactURL(validRaw, false); got != validRaw {
				t.Errorf("RedactURL(%q, false) = %q, want unchanged", validRaw, got)
			}
			if _, err := Parse([]string{"-a", validRaw}, nil); err != nil {
				t.Errorf("Parse(-a %q) error = %v, want nil", validRaw, err)
			}
		}

		if _, err := Parse([]string{"-a", "http://127.0.0.1:99999/report"}, nil); err == nil || !strings.Contains(err.Error(), `"99999"`) {
			t.Errorf("expected normal port range error preserving 99999, got %v", err)
		}
		if _, err := Parse([]string{"-a", "http://127.0.0.1:abc/report"}, nil); err == nil || !strings.Contains(err.Error(), `":abc"`) {
			t.Errorf("expected normal invalid port error preserving :abc, got %v", err)
		}
		if _, err := Parse([]string{"-a", "http://bad!host:8080/report"}, nil); err == nil || !strings.Contains(err.Error(), `'!'`) {
			t.Errorf("expected normal invalid hostname char error preserving '!', got %v", err)
		}
		if _, err := Parse([]string{"-a", "ftp://127.0.0.1:8080/report?email=a@b"}, nil); err == nil || !strings.Contains(err.Error(), "ftp://127.0.0.1:8080/report?email=a@b") {
			t.Errorf("expected non-credentialed query-@ error preserved, got %v", err)
		}
		if _, err := Parse([]string{"-a", "http://alice@127.0.0.1:0/report"}, nil); err == nil || !strings.Contains(err.Error(), "port") {
			t.Errorf("expected username-only bad port error, got %v", err)
		}
		if got := RedactURL("http://127.0.0.1/path@host", false); got != "http://127.0.0.1/path@host" {
			t.Errorf("RedactURL without colon in authority = %q", got)
		}
		if got := RedactURLError(url.InvalidHostError("!"), "http://u:p@host"); got.Error() != "invalid character in host name" {
			t.Errorf("RedactURLError(InvalidHostError) = %v", got)
		}
		if IsKnownURLScheme("") || IsKnownURLScheme("1http") || IsKnownURLScheme("ht!tp") || IsKnownURLScheme("alice") ||
			!IsKnownURLScheme("http") || !IsKnownURLScheme("HTTPS") || !IsKnownURLScheme("socks5h") || !IsKnownURLScheme("ftp") || !IsKnownURLScheme("wss") {
			t.Error("IsKnownURLScheme edge case mismatch")
		}
	})
}
