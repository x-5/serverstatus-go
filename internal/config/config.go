package config

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"stat_client_go/internal/edition"
)

// ErrHelp is returned by Parse when -h or --help is requested.
var ErrHelp = errors.New("help requested")

// Upstream-compatible default values.
const (
	DefaultAddr     = "http://127.0.0.1:8080/report"
	DefaultUser     = "h1"
	DefaultPass     = "p1"
	DefaultVnstatMR = uint32(1)
	DefaultInterval = uint64(1)
	DefaultCTAddr   = "ct.tz.cloudcpp.com:80"
	DefaultCMAddr   = "cm.tz.cloudcpp.com:80"
	DefaultCUAddr   = "cu.tz.cloudcpp.com:80"
	DefaultIPSource = "ip-api.com"
	DefaultIPv4Addr = "ipv4.google.com:80"
	DefaultIPv6Addr = "ipv6.google.com:80"
	DefaultAlias    = "unknown"
	DefaultTLSDir   = "tls"
)

// defaultExcludeIfaces is an unexported fixed array so callers/tests can never mutate defaults.
var defaultExcludeIfaces = [...]string{
	"lo", "docker", "vnet", "veth", "vmbr", "kube", "br-",
}

const maxIntervalSeconds = uint64(math.MaxInt64 / int64(time.Second))

// Config holds all parsed and validated client configuration options.
type Config struct {
	// Server & Authentication
	Addr     string
	User     string
	Pass     string
	GID      string
	Alias    string
	Weight   uint64
	HostType string
	Location string

	// Reporting & Collector Controls
	Interval      uint64
	JSON          bool
	Vnstat        bool
	VnstatMR      uint32
	DisableTUPD   bool
	DisablePing   bool
	DisableExtra  bool
	DisableNotify bool
	Ifaces        []string
	ExcludeIfaces []string

	// Connectivity & Probe Targets
	CTAddr   string
	CMAddr   string
	CUAddr   string
	IPv4Addr string
	IPv6Addr string
	Online   uint8
	IPv6     bool
	IPSource string

	// TLS & Proxy
	MTLS     bool
	TLSDir   string
	Insecure bool
	CACert   string
	Proxy    string
	NoProxy  string

	// Router & General Enhancements
	SysIDFile     string
	MemLimit      string
	MemLimitBytes int64
	IncludeFS     []string

	// Diagnostics & One-Shot Modes
	SysInfo bool
	IPInfo  bool
	Debug   bool
	Version bool
}

type flagID uint8

const (
	flagAddr flagID = iota
	flagUser
	flagPass
	flagVnstat
	flagVnstatMR
	flagInterval
	flagDisableTUPD
	flagDisablePing
	flagDisableExtra
	flagCT
	flagCM
	flagCU
	flagSysInfo
	flagIPInfo
	flagIPSource
	flagIPv4Addr
	flagIPv6Addr
	flagOnline
	flagJSON
	flagIPv6
	flagGID
	flagAlias
	flagWeight
	flagDisableNotify
	flagType
	flagMTLS
	flagTLSDir
	flagLocation
	flagDebug
	flagIface
	flagExcludeIface
	flagProxy
	flagNoProxy
	flagInsecure
	flagCACert
	flagSysIDFile
	flagMemLimit
	flagIncludeFS
	flagVersion
	flagHelp
)

type flagKind uint8

const (
	kindString flagKind = iota
	kindBool
	kindUint8
	kindUint32
	kindUint64
	kindStringSlice
	kindHelp
)

type flagSpec struct {
	id         flagID
	short      byte
	long       string
	env        string
	kind       flagKind
	valueHint  string
	defaultStr string
	help       string
}

var flagSpecs = []flagSpec{
	{id: flagAddr, short: 'a', long: "addr", env: "SSR_ADDR", kind: kindString, valueHint: "ADDR", defaultStr: DefaultAddr, help: "Server report endpoint URL (http/https/grpc/grpcs)"},
	{id: flagUser, short: 'u', long: "user", env: "SSR_USER", kind: kindString, valueHint: "USER", defaultStr: DefaultUser, help: "Host username (or h1 in group mode to auto-generate sys_id)"},
	{id: flagPass, short: 'p', long: "pass", env: "SSR_PASS", kind: kindString, valueHint: "PASS", defaultStr: DefaultPass, help: "Host or group password"},
	{id: flagVnstat, short: 'n', long: "vnstat", env: "SSR_VNSTAT", kind: kindBool, help: "Enable vnstat traffic collection"},
	{id: flagVnstatMR, long: "vnstat-mr", env: "SSR_VNSTAT_MR", kind: kindUint32, valueHint: "DAY", defaultStr: "1", help: "vnstat monthly reset day (1..28)"},
	{id: flagInterval, long: "interval", env: "SSR_INTERVAL", kind: kindUint64, valueHint: "SEC", defaultStr: "1", help: "Report interval in seconds (>= 1)"},
	{id: flagDisableTUPD, long: "disable-tupd", env: "SSR_DISABLE_TUPD", kind: kindBool, help: "Disable TCP/UDP/process/thread count collection"},
	{id: flagDisablePing, long: "disable-ping", env: "SSR_DISABLE_PING", kind: kindBool, help: "Disable CU/CT/CM TCPing probes"},
	{id: flagDisableExtra, long: "disable-extra", env: "SSR_DISABLE_EXTRA", kind: kindBool, help: "Disable sys_info and ip_info reporting"},
	{id: flagCT, long: "ct", env: "SSR_CT_ADDR", kind: kindString, valueHint: "HOST:PORT", defaultStr: DefaultCTAddr, help: "China Telecom TCPing probe address"},
	{id: flagCM, long: "cm", env: "SSR_CM_ADDR", kind: kindString, valueHint: "HOST:PORT", defaultStr: DefaultCMAddr, help: "China Mobile TCPing probe address"},
	{id: flagCU, long: "cu", env: "SSR_CU_ADDR", kind: kindString, valueHint: "HOST:PORT", defaultStr: DefaultCUAddr, help: "China Unicom TCPing probe address"},
	{id: flagSysInfo, long: "sys-info", kind: kindBool, help: "Print local system information table and exit"},
	{id: flagIPInfo, long: "ip-info", kind: kindBool, help: "Fetch and print public IP/GeoIP info and exit"},
	{id: flagIPSource, long: "ip-source", env: "SSR_IP_SOURCE", kind: kindString, valueHint: "SOURCE", defaultStr: DefaultIPSource, help: "GeoIP source (ip-api.com, ipapi.co, myip.la, internetdata.io, ip.sb)"},
	{id: flagIPv4Addr, long: "ipv4-addr", env: "SSR_IPV4_ADDR", kind: kindString, valueHint: "HOST:PORT", defaultStr: DefaultIPv4Addr, help: "IPv4 connectivity probe host:port"},
	{id: flagIPv6Addr, long: "ipv6-addr", env: "SSR_IPV6_ADDR", kind: kindString, valueHint: "HOST:PORT", defaultStr: DefaultIPv6Addr, help: "IPv6 connectivity probe host:port"},
	{id: flagOnline, short: 'o', long: "online", env: "SSR_ONLINE", kind: kindUint8, valueHint: "MODE", defaultStr: "0", help: "Online4/6 override (0=auto, 1=v4, 2=v6, 3=both)"},
	{id: flagJSON, long: "json", kind: kindBool, help: "Send HTTP reports as JSON instead of protobuf"},
	{id: flagIPv6, short: '6', long: "ipv6", kind: kindBool, help: "IPv6-only mode (uses IPv6-compatible GeoIP endpoint)"},
	{id: flagGID, short: 'g', long: "gid", env: "SSR_GID", kind: kindString, valueHint: "GID", help: "Group ID for dynamic group authentication"},
	{id: flagAlias, long: "alias", env: "SSR_ALIAS", kind: kindString, valueHint: "ALIAS", defaultStr: DefaultAlias, help: "Display alias in group mode"},
	{id: flagWeight, short: 'w', long: "weight", env: "SSR_WEIGHT", kind: kindUint64, valueHint: "WEIGHT", defaultStr: "0", help: "Host display weight boost"},
	{id: flagDisableNotify, long: "disable-notify", env: "SSR_DISABLE_NOTIFY", kind: kindBool, help: "Disable offline/alert notifications for this host"},
	{id: flagType, short: 't', long: "type", env: "SSR_TYPE", kind: kindString, valueHint: "TYPE", help: "Host virtualization/type label"},
	{id: flagMTLS, long: "mtls", env: "SSR_MTLS", kind: kindBool, help: "Enable mutual TLS authentication (gRPC/HTTPS)"},
	{id: flagTLSDir, long: "tls-dir", env: "SSR_TLS_DIR", kind: kindString, valueHint: "DIR", defaultStr: DefaultTLSDir, help: "Directory containing ca.pem, client.pem, and client.key"},
	{id: flagLocation, long: "location", env: "SSR_LOC", kind: kindString, valueHint: "LOC", help: "Host location or country flag code"},
	{id: flagDebug, short: 'd', long: "debug", env: "SSR_DEBUG", kind: kindBool, help: "Enable verbose debug logging"},
	{id: flagIface, short: 'i', long: "iface", env: "SSR_IFACE", kind: kindStringSlice, valueHint: "IFACE[,...]", help: "Exact network interface allowlist (repeatable/comma-separated)"},
	{id: flagExcludeIface, short: 'e', long: "exclude-iface", env: "SSR_EXCLUDE_IFACE", kind: kindStringSlice, valueHint: "IFACE[,...]", defaultStr: "lo,docker,vnet,veth,vmbr,kube,br-", help: "Network interface substring blocklist (repeatable/comma-separated)"},
	{id: flagProxy, long: "proxy", env: "SSR_PROXY", kind: kindString, valueHint: "URL", help: "HTTP, HTTPS, or SOCKS5 proxy URL"},
	{id: flagNoProxy, long: "no-proxy", env: "SSR_NO_PROXY", kind: kindString, valueHint: "LIST", help: "Comma-separated proxy bypass rules"},
	{id: flagInsecure, short: 'k', long: "insecure", env: "SSR_INSECURE", kind: kindBool, help: "Skip TLS server certificate verification"},
	{id: flagCACert, long: "ca-cert", env: "SSR_CA_CERT", kind: kindString, valueHint: "PATH", help: "Path to custom PEM CA certificate bundle"},
	{id: flagSysIDFile, long: "sys-id-file", env: "SSR_SYS_ID_FILE", kind: kindString, valueHint: "PATH", help: "Explicit file path for persistent sys_id storage"},
	{id: flagMemLimit, long: "mem-limit", env: "SSR_MEM_LIMIT", kind: kindString, valueHint: "SIZE", help: "Go soft memory limit (e.g. 8MiB, 16M, 0/off/unlimited)"},
	{id: flagIncludeFS, long: "include-fs", env: "SSR_INCLUDE_FS", kind: kindStringSlice, valueHint: "FS[,...]", help: "Disk filesystem allowlist or +fs additive entries (repeatable/CSV)"},
	{id: flagVersion, short: 'V', long: "version", kind: kindBool, help: "Print version and edition details and exit"},
	{id: flagHelp, short: 'h', long: "help", kind: kindHelp, help: "Show this help message and exit"},
}

var (
	longFlagMap  map[string]flagSpec
	shortFlagMap map[byte]flagSpec
)

func init() {
	longFlagMap = make(map[string]flagSpec, len(flagSpecs))
	shortFlagMap = make(map[byte]flagSpec, 16)
	for _, spec := range flagSpecs {
		longFlagMap[spec.long] = spec
		if spec.short != 0 {
			shortFlagMap[spec.short] = spec
		}
	}
}

func defaultConfig() *Config {
	excl := make([]string, len(defaultExcludeIfaces))
	copy(excl, defaultExcludeIfaces[:])
	return &Config{
		Addr:          DefaultAddr,
		User:          DefaultUser,
		Pass:          DefaultPass,
		VnstatMR:      DefaultVnstatMR,
		Interval:      DefaultInterval,
		CTAddr:        DefaultCTAddr,
		CMAddr:        DefaultCMAddr,
		CUAddr:        DefaultCUAddr,
		IPSource:      DefaultIPSource,
		IPv4Addr:      DefaultIPv4Addr,
		IPv6Addr:      DefaultIPv6Addr,
		Alias:         DefaultAlias,
		TLSDir:        DefaultTLSDir,
		ExcludeIfaces: excl,
		MemLimitBytes: -1,
	}
}

// Parse parses CLI arguments (excluding argv[0]) and SSR_* environment variables
// with strict precedence: CLI > env > defaults.
// Passing nil for getenv treats all environment variables as unset.
// Returns (nil, ErrHelp) immediately when -h or --help is supplied.
func Parse(args []string, getenv func(string) string) (*Config, error) {
	cfg := defaultConfig()
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	cliSet := make(map[flagID]bool, len(args))

	// Phase 1: Parse CLI arguments left-to-right.
	for i := 0; i < len(args); i++ {
		arg := args[i]

		if arg == "--" {
			if i+1 < len(args) {
				return nil, fmt.Errorf("unexpected positional argument %q", args[i+1])
			}
			break
		}

		if strings.HasPrefix(arg, "--") && len(arg) > 2 {
			name, rawVal, hasEq := strings.Cut(arg[2:], "=")
			spec, ok := longFlagMap[name]
			if !ok {
				return nil, fmt.Errorf("unknown flag \"--%s\"", name)
			}

			switch spec.kind {
			case kindHelp:
				if !hasEq {
					return nil, ErrHelp
				}
				b, err := parseBool(rawVal)
				if err != nil {
					return nil, fmt.Errorf("invalid value for \"--%s\": %w", name, err)
				}
				if b {
					return nil, ErrHelp
				}
				continue
			case kindBool:
				val := "true"
				if hasEq {
					val = rawVal
				}
				if err := applyFlagValue(cfg, spec, val, cliSet[spec.id]); err != nil {
					return nil, fmt.Errorf("invalid value for \"--%s\": %w", name, err)
				}
				cliSet[spec.id] = true
			default:
				var val string
				if hasEq {
					val = rawVal
				} else {
					if i+1 >= len(args) {
						return nil, fmt.Errorf("flag \"--%s\" requires a value", name)
					}
					i++
					val = args[i]
				}
				if err := applyFlagValue(cfg, spec, val, cliSet[spec.id]); err != nil {
					return nil, fmt.Errorf("invalid value for \"--%s\": %w", name, err)
				}
				cliSet[spec.id] = true
			}
			continue
		}

		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			cluster := arg[1:]
			for pos := 0; pos < len(cluster); {
				r, size := utf8.DecodeRuneInString(cluster[pos:])
				if r > 0x7f {
					return nil, fmt.Errorf("unknown flag \"-%c\"", r)
				}
				spec, ok := shortFlagMap[byte(r)]
				if !ok {
					return nil, fmt.Errorf("unknown flag \"-%c\"", r)
				}
				rest := cluster[pos+size:]

				switch spec.kind {
				case kindHelp:
					if strings.HasPrefix(rest, "=") {
						b, err := parseBool(rest[1:])
						if err != nil {
							return nil, fmt.Errorf("invalid value for \"-%c\": %w", spec.short, err)
						}
						if b {
							return nil, ErrHelp
						}
						pos = len(cluster)
					} else {
						return nil, ErrHelp
					}
				case kindBool:
					if strings.HasPrefix(rest, "=") {
						if err := applyFlagValue(cfg, spec, rest[1:], cliSet[spec.id]); err != nil {
							return nil, fmt.Errorf("invalid value for \"-%c\": %w", spec.short, err)
						}
						cliSet[spec.id] = true
						pos = len(cluster)
					} else {
						if err := applyFlagValue(cfg, spec, "true", cliSet[spec.id]); err != nil {
							return nil, fmt.Errorf("invalid value for \"-%c\": %w", spec.short, err)
						}
						cliSet[spec.id] = true
						pos += size
					}
				default:
					var val string
					if len(rest) > 0 {
						if rest[0] == '=' {
							val = rest[1:]
						} else {
							val = rest
						}
					} else {
						if i+1 >= len(args) {
							return nil, fmt.Errorf("flag \"-%c\" requires a value", spec.short)
						}
						i++
						val = args[i]
					}
					if err := applyFlagValue(cfg, spec, val, cliSet[spec.id]); err != nil {
						return nil, fmt.Errorf("invalid value for \"-%c\": %w", spec.short, err)
					}
					cliSet[spec.id] = true
					pos = len(cluster)
				}
			}
			continue
		}

		return nil, fmt.Errorf("unexpected positional argument %q", arg)
	}

	// Short-circuit --version / -V before evaluating env vars or validating other fields.
	if cfg.Version {
		return cfg, nil
	}

	// Phase 2: Apply SSR_* environment variables for flags not explicitly passed via CLI.
	for _, spec := range flagSpecs {
		if spec.env == "" || cliSet[spec.id] {
			continue
		}
		raw := getenv(spec.env)
		if raw == "" {
			continue
		}
		if err := applyFlagValue(cfg, spec, raw, false); err != nil {
			return nil, fmt.Errorf("invalid %s=%q: %w", spec.env, raw, err)
		}
	}

	// Phase 3: Validate and compute derived fields.
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

func applyFlagValue(cfg *Config, spec flagSpec, raw string, alreadySet bool) error {
	switch spec.kind {
	case kindString:
		switch spec.id {
		case flagAddr:
			cfg.Addr = raw
		case flagUser:
			cfg.User = raw
		case flagPass:
			cfg.Pass = raw
		case flagCT:
			cfg.CTAddr = raw
		case flagCM:
			cfg.CMAddr = raw
		case flagCU:
			cfg.CUAddr = raw
		case flagIPSource:
			cfg.IPSource = raw
		case flagIPv4Addr:
			cfg.IPv4Addr = raw
		case flagIPv6Addr:
			cfg.IPv6Addr = raw
		case flagGID:
			cfg.GID = raw
		case flagAlias:
			cfg.Alias = raw
		case flagType:
			cfg.HostType = raw
		case flagTLSDir:
			cfg.TLSDir = raw
		case flagLocation:
			cfg.Location = raw
		case flagProxy:
			cfg.Proxy = raw
		case flagNoProxy:
			cfg.NoProxy = raw
		case flagCACert:
			cfg.CACert = raw
		case flagSysIDFile:
			cfg.SysIDFile = raw
		case flagMemLimit:
			cfg.MemLimit = raw
		}
		return nil

	case kindBool:
		b, err := parseBool(raw)
		if err != nil {
			return err
		}
		switch spec.id {
		case flagVnstat:
			cfg.Vnstat = b
		case flagDisableTUPD:
			cfg.DisableTUPD = b
		case flagDisablePing:
			cfg.DisablePing = b
		case flagDisableExtra:
			cfg.DisableExtra = b
		case flagSysInfo:
			cfg.SysInfo = b
		case flagIPInfo:
			cfg.IPInfo = b
		case flagJSON:
			cfg.JSON = b
		case flagIPv6:
			cfg.IPv6 = b
		case flagDisableNotify:
			cfg.DisableNotify = b
		case flagMTLS:
			cfg.MTLS = b
		case flagDebug:
			cfg.Debug = b
		case flagInsecure:
			cfg.Insecure = b
		case flagVersion:
			cfg.Version = b
		}
		return nil

	case kindUint8:
		v, err := strconv.ParseUint(raw, 10, 8)
		if err != nil {
			return err
		}
		if spec.id == flagOnline {
			cfg.Online = uint8(v)
		}
		return nil

	case kindUint32:
		v, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return err
		}
		if spec.id == flagVnstatMR {
			cfg.VnstatMR = uint32(v)
		}
		return nil

	case kindUint64:
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return err
		}
		switch spec.id {
		case flagInterval:
			cfg.Interval = v
		case flagWeight:
			cfg.Weight = v
		}
		return nil

	case kindStringSlice:
		items := parseCSVList(raw)
		switch spec.id {
		case flagIface:
			if !alreadySet {
				cfg.Ifaces = []string{}
			}
			cfg.Ifaces = append(cfg.Ifaces, items...)
		case flagExcludeIface:
			if !alreadySet {
				cfg.ExcludeIfaces = []string{}
			}
			cfg.ExcludeIfaces = append(cfg.ExcludeIfaces, items...)
		case flagIncludeFS:
			if !alreadySet {
				cfg.IncludeFS = []string{}
			}
			cfg.IncludeFS = append(cfg.IncludeFS, items...)
		}
		return nil

	default:
		return fmt.Errorf("unsupported flag kind %d", spec.kind)
	}
}

func parseCSVList(val string) []string {
	if val == "" {
		return nil
	}
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "t", "yes", "y", "on", "1":
		return true, nil
	case "false", "f", "no", "n", "off", "0":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q", raw)
	}
}

func (c *Config) validate() error {
	normalizedAddr, _, err := ValidateTargetAddr(c.Addr)
	if err != nil {
		return err
	}
	c.Addr = normalizedAddr

	if c.VnstatMR < 1 || c.VnstatMR > 28 {
		return fmt.Errorf("invalid --vnstat-mr %d: must be between 1 and 28", c.VnstatMR)
	}
	if c.Online > 3 {
		return fmt.Errorf("invalid --online %d: must be between 0 and 3", c.Online)
	}
	if c.Interval < 1 || c.Interval > maxIntervalSeconds {
		return fmt.Errorf("invalid --interval %d: must be >= 1 and <= %d", c.Interval, maxIntervalSeconds)
	}

	memLimitBytes, err := parseMemLimit(c.MemLimit)
	if err != nil {
		return err
	}
	c.MemLimitBytes = memLimitBytes
	return nil
}

func parseMemLimit(raw string) (int64, error) {
	if raw == "" {
		return -1, nil
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("invalid --mem-limit %q: whitespace only", raw)
	}
	switch strings.ToLower(s) {
	case "0", "off", "unlimited":
		return 0, nil
	}

	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("invalid --mem-limit %q: expected positive integer with optional unit (B, K/KiB/KB, M/MiB/MB, G/GiB/GB) or 0/off/unlimited", raw)
	}
	numStr := s[:i]
	unitStr := strings.ToLower(strings.TrimSpace(s[i:]))

	var mult uint64
	switch unitStr {
	case "", "b":
		mult = 1
	case "k", "kib", "kb":
		mult = 1 << 10
	case "m", "mib", "mb":
		mult = 1 << 20
	case "g", "gib", "gb":
		mult = 1 << 30
	default:
		return 0, fmt.Errorf("invalid --mem-limit %q: unknown unit %q", raw, strings.TrimSpace(s[i:]))
	}

	n, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid --mem-limit %q: %w", raw, err)
	}
	if n == 0 {
		return 0, fmt.Errorf("invalid --mem-limit %q: must be positive (use \"0\", \"off\", or \"unlimited\" to disable)", raw)
	}
	if n > uint64(math.MaxInt64)/mult {
		return 0, fmt.Errorf("invalid --mem-limit %q: byte size overflows int64", raw)
	}
	return int64(n * mult), nil
}

// IsGroupMode reports whether dynamic group authentication (-g/--gid) is enabled.
func (c *Config) IsGroupMode() bool {
	return strings.TrimSpace(c.GID) != ""
}

// IsGRPC reports whether Addr uses the grpc:// or grpcs:// transport scheme.
func (c *Config) IsGRPC() bool {
	lower := strings.ToLower(c.Addr)
	return strings.HasPrefix(lower, "grpc://") || strings.HasPrefix(lower, "grpcs://")
}

// AuthMode returns "group" when IsGroupMode() is true, otherwise "single".
func (c *Config) AuthMode() string {
	if c.IsGroupMode() {
		return "group"
	}
	return "single"
}

// AuthUser returns the trimmed GID in group mode, or User in single-host mode.
func (c *Config) AuthUser() string {
	if c.IsGroupMode() {
		return strings.TrimSpace(c.GID)
	}
	return c.User
}

// SkipIface reports whether the named network interface should be excluded from traffic stats.
// When Ifaces is non-empty, exact match against Ifaces overrides ExcludeIfaces.
// Otherwise, any non-empty substring entry in ExcludeIfaces excludes the interface.
func (c *Config) SkipIface(name string) bool {
	name = strings.TrimSpace(name)
	if len(c.Ifaces) > 0 {
		for _, allow := range c.Ifaces {
			if name == allow {
				return false
			}
		}
		return true
	}
	for _, excl := range c.ExcludeIfaces {
		if excl != "" && strings.Contains(name, excl) {
			return true
		}
	}
	return false
}

// EffectiveFilesystems returns the effective lowercased, deduplicated filesystem allowlist
// derived from profile.DefaultFilesystems and c.IncludeFS.
//   - If IncludeFS has no valid entries, returns a defensive copy of profile.DefaultFilesystems.
//   - If every valid entry in IncludeFS starts with "+", appends the stripped names to defaults.
//   - Otherwise, uses IncludeFS (with any leading "+" stripped) to override defaults.
func (c *Config) EffectiveFilesystems(profile edition.Profile) []string {
	var cleaned []string
	allPlus := true
	for _, raw := range c.IncludeFS {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "+") {
			name := strings.ToLower(strings.TrimSpace(s[1:]))
			if name == "" {
				continue
			}
			cleaned = append(cleaned, name)
		} else {
			allPlus = false
			cleaned = append(cleaned, strings.ToLower(s))
		}
	}

	seen := make(map[string]struct{}, len(profile.DefaultFilesystems)+len(cleaned))
	out := make([]string, 0, len(profile.DefaultFilesystems)+len(cleaned))
	appendUnique := func(items []string) {
		for _, item := range items {
			norm := strings.ToLower(strings.TrimSpace(item))
			if norm == "" {
				continue
			}
			if _, ok := seen[norm]; ok {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}

	if len(cleaned) == 0 {
		appendUnique(profile.DefaultFilesystems)
		return out
	}
	if allPlus {
		appendUnique(profile.DefaultFilesystems)
		appendUnique(cleaned)
		return out
	}
	appendUnique(cleaned)
	return out
}

// Usage returns formatted CLI usage help covering all supported flags, environment variables, and defaults.
func Usage() string {
	var b strings.Builder
	b.WriteString("Usage: stat_client [OPTIONS]\n\nOptions:\n")
	for _, spec := range flagSpecs {
		var left strings.Builder
		left.WriteString("  ")
		if spec.short != 0 {
			left.WriteByte('-')
			left.WriteByte(spec.short)
			left.WriteString(", ")
		} else {
			left.WriteString("    ")
		}
		left.WriteString("--")
		left.WriteString(spec.long)
		if spec.valueHint != "" {
			left.WriteByte(' ')
			left.WriteByte('<')
			left.WriteString(spec.valueHint)
			left.WriteByte('>')
		}

		leftStr := left.String()
		b.WriteString(leftStr)
		if len(leftStr) < 34 {
			b.WriteString(strings.Repeat(" ", 34-len(leftStr)))
		} else {
			b.WriteString("  ")
		}
		b.WriteString(spec.help)
		if spec.env != "" {
			b.WriteString(" [env: ")
			b.WriteString(spec.env)
			b.WriteByte(']')
		}
		if spec.defaultStr != "" {
			b.WriteString(" [default: ")
			b.WriteString(spec.defaultStr)
			b.WriteByte(']')
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// Usage returns formatted CLI usage help. Safe to call on a nil *Config receiver.
func (*Config) Usage() string {
	return Usage()
}
