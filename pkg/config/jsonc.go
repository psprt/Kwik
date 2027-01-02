package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"github.com/psprt/kwik/pkg/dlp"
	"github.com/psprt/kwik/pkg/llm"
	"github.com/psprt/kwik/pkg/mitm"
)

// Config represents the top-level JSONC configuration for Kwik.
type Config struct {
	Schema        string               `json:"$schema,omitempty"`
	Includes      []string             `json:"includes,omitempty"`      // relative JSONC files or globs (e.g. "conf.d/*.jsonc")
	Mode          string               `json:"mode"`                    // "client" or "server"
	LogLevel      string               `json:"log_level"`               // "debug", "info", "warn", "error"
	APIListen     string                     `json:"api_listen,omitempty"`    // optional control/test/MCP HTTP API (e.g. "127.0.0.1:10811")
	APIAuthSecret string                     `json:"api_secret,omitempty"`    // optional bearer/header secret protecting control API
	CacheFile     *CacheFileConfig           `json:"cache_file,omitempty"`    // optional state persistence (FakeIP, DNS cache, selected groups)
	Controller    *ControllerConfig          `json:"controller,omitempty"`    // optional external controller API & Web UI
	Profiles      map[string]json.RawMessage `json:"profiles,omitempty"`      // named per-platform overrides applied via --profile <name>
	SubnetRules   []SubnetRule               `json:"subnet_rules,omitempty"`  // subnet/interface automatic outbound_mode rules
	LowMemory     bool                       `json:"low_memory,omitempty"`    // compact caches/buffers for 512MB OpenWrt routers
	Gateway       *GatewayConfig             `json:"gateway,omitempty"`       // optional LAN gateway mode (DNS + routed proxy)
	AgentSandbox  *AgentSandboxConfig  `json:"agent_sandbox,omitempty"` // isolated proxy inbound for local AI agents
	DLP           *dlp.Config          `json:"dlp,omitempty"`           // pure-Go egress secret & PII scanner
	LLM           *llm.Config          `json:"llm,omitempty"`           // pure-Go semantic LLM API observer & failover
	EBPF          *EBPFConfig          `json:"ebpf,omitempty"`          // optional Linux eBPF tc/cgroup fast-path probe/config
	MITM          *MITMConfig          `json:"mitm,omitempty"`          // optional pure-Go HTTP/HTTPS MITM & rewrite engine
	DNS           *DNSConfig           `json:"dns,omitempty"`
	Subscriptions []SubscriptionConfig `json:"subscriptions,omitempty"` // optional auto-refreshing subscription feeds
	Kwikr         *KwikrConfig         `json:"kwikr,omitempty"`
	Inbounds      []Inbound            `json:"inbounds"`
	Outbounds     []Outbound           `json:"outbounds"`
	Route         Route                `json:"route"`
}

// MITMConfig configures the pure-Go HTTP/HTTPS MITM, Header/Body rewrite, mock, and capture engine.
type MITMConfig struct {
	Enabled            bool        `json:"enabled"`
	CACert             string      `json:"ca_cert,omitempty"`
	CAKey              string      `json:"ca_key,omitempty"`
	AutoGenerateCA     *bool       `json:"auto_generate_ca,omitempty"`
	Hostnames          []string    `json:"hostnames,omitempty"`
	SkipVerifyUpstream bool        `json:"skip_verify_upstream,omitempty"`
	CaptureEnabled     bool        `json:"capture_enabled,omitempty"`
	CaptureSensitive   bool        `json:"capture_sensitive,omitempty"`
	CaptureLimit       int         `json:"capture_limit,omitempty"`
	MaxBodyBytes       int64       `json:"max_body_bytes,omitempty"`
	Rules              []mitm.Rule `json:"rules,omitempty"`
}

// ShouldAutoGenerateCA returns whether a missing CA should be generated automatically (default true).
func (m *MITMConfig) ShouldAutoGenerateCA() bool {
	if m == nil || m.AutoGenerateCA == nil {
		return true
	}
	return *m.AutoGenerateCA
}

// SubscriptionConfig configures an auto-refreshing remote node subscription with rollback cache.
type SubscriptionConfig struct {
	Tag         string `json:"tag"`
	URL         string `json:"url"`
	IntervalSec int    `json:"interval_sec,omitempty"` // defaults to 21600 (6h)
	CachePath   string `json:"cache_path,omitempty"`
	GroupTag    string `json:"group_tag,omitempty"`
	GroupType   string `json:"group_type,omitempty"` // "selector" | "fallback" | "urltest"
}

// DHCPConfig configures an optional pure-Go DHCPv4 server for Desktop Gateway Mode.
type DHCPConfig struct {
	Enabled    bool   `json:"enabled"`
	Interface  string `json:"interface,omitempty"`
	Listen     string `json:"listen,omitempty"`      // defaults to ":67"
	RangeStart string `json:"range_start,omitempty"` // e.g. "192.168.100.100"
	RangeEnd   string `json:"range_end,omitempty"`   // e.g. "192.168.100.200"
	SubnetMask string `json:"subnet_mask,omitempty"` // defaults to "255.255.255.0"
	GatewayIP  string `json:"gateway_ip,omitempty"`  // router option (opt 3)
	DNSIP      string `json:"dns_ip,omitempty"`      // DNS option (opt 6)
	LeaseSec   uint32 `json:"lease_sec,omitempty"`   // defaults to 3600
}

// EBPFConfig configures optional Linux eBPF tc/cgroup direct-bypass fast path (kernel 5.8+ with BTF).
// On older kernels (e.g. OpenWrt 21 kernel 5.4), Kwik gracefully falls back to iptables/nftables.
type EBPFConfig struct {
	Enabled      bool   `json:"enabled"`
	Interface    string `json:"interface,omitempty"`
	BypassDirect bool   `json:"bypass_direct,omitempty"`
}

// GatewayConfig enables LAN Gateway Mode (serving DNS on the LAN + forwarding routed traffic).
type GatewayConfig struct {
	Enabled      bool        `json:"enabled"`
	DNSListen    string      `json:"dns_listen,omitempty"` // defaults to ":1053" when enabled
	AllowLAN     bool        `json:"allow_lan,omitempty"`
	HijackDNS    bool        `json:"hijack_dns,omitempty"`
	LANInterface string      `json:"lan_interface,omitempty"`
	DHCP         *DHCPConfig `json:"dhcp,omitempty"`
}

// AgentSandboxConfig runs an isolated mixed proxy inbound for local AI agents (e.g. Claude Code / MCP).
type AgentSandboxConfig struct {
	Enabled        bool     `json:"enabled"`
	Listen         string   `json:"listen,omitempty"`          // defaults to "127.0.0.1:10815"
	BlockPrivate   *bool    `json:"block_private,omitempty"`   // defaults to true when enabled
	AllowedDomains []string `json:"allowed_domains,omitempty"` // optional suffix allowlist
	AllowedPresets []string `json:"allowed_presets,omitempty"` // e.g. ["openai", "anthropic", "github"]
	Outbound       string   `json:"outbound,omitempty"`        // defaults to route.final
	MaxReqPerMin   int      `json:"max_req_per_min,omitempty"` // optional sliding-window rate limit (0 = unlimited)
	HITLEnabled    bool     `json:"hitl_enabled,omitempty"`    // pause unknown domains pending live human approval
	HITLTimeoutSec int      `json:"hitl_timeout_sec,omitempty"` // approval wait timeout (default 30s)
}

// ShouldBlockPrivate returns whether private/loopback/metadata IPs are blocked (defaults true).
func (a *AgentSandboxConfig) ShouldBlockPrivate() bool {
	if a == nil || a.BlockPrivate == nil {
		return true
	}
	return *a.BlockPrivate
}

// DNSServerConfig configures a named DNS upstream (udp://, tcp://, tls:// DoT, https:// DoH, quic:// DoQ, fakeip, local).
type DNSServerConfig struct {
	Tag        string `json:"tag"`
	Type       string `json:"type,omitempty"`
	Address    string `json:"address,omitempty"`
	Server     string `json:"server,omitempty"`
	ServerPort int    `json:"server_port,omitempty"`
	Path       string `json:"path,omitempty"`
	Detour     string `json:"detour,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
}

// EffectiveAddress returns the dialable DNS upstream string for DNSServerConfig.
func (s DNSServerConfig) EffectiveAddress() string {
	if strings.TrimSpace(s.Address) != "" {
		return strings.TrimSpace(s.Address)
	}
	t := strings.ToLower(strings.TrimSpace(s.Type))
	host := strings.TrimSpace(s.Server)
	if host == "" {
		return t
	}
	switch t {
	case "fakeip", "local":
		return t
	case "https", "doh":
		p := s.Path
		if p == "" {
			p = "/dns-query"
		}
		if s.ServerPort > 0 && s.ServerPort != 443 {
			return fmt.Sprintf("https://%s:%d%s", host, s.ServerPort, p)
		}
		return fmt.Sprintf("https://%s%s", host, p)
	case "tls", "dot":
		port := s.ServerPort
		if port == 0 {
			port = 853
		}
		return fmt.Sprintf("tls://%s:%d", host, port)
	case "quic", "doq":
		port := s.ServerPort
		if port == 0 {
			port = 853
		}
		return fmt.Sprintf("quic://%s:%d", host, port)
	case "tcp":
		port := s.ServerPort
		if port == 0 {
			port = 53
		}
		return fmt.Sprintf("tcp://%s:%d", host, port)
	default:
		port := s.ServerPort
		if port == 0 {
			port = 53
		}
		return fmt.Sprintf("udp://%s:%d", host, port)
	}
}

// DNSRuleConfig routes matching DNS queries (or evaluates responses) to a named server tag or action.
type DNSRuleConfig struct {
	Type          string          `json:"type,omitempty"`
	Mode          string          `json:"mode,omitempty"`
	Rules         []DNSRuleConfig `json:"rules,omitempty"`
	Domain        []string        `json:"domain,omitempty"`
	DomainSuffix  []string        `json:"domain_suffix,omitempty"`
	DomainKeyword []string        `json:"domain_keyword,omitempty"`
	DomainRegex   []string        `json:"domain_regex,omitempty"`
	RuleSet       []string        `json:"rule_set,omitempty"`
	QueryType     []string        `json:"query_type,omitempty"`
	OutboundMode  []string        `json:"outbound_mode,omitempty"`
	Inbound       []string        `json:"inbound,omitempty"`
	Invert        bool            `json:"invert,omitempty"`
	Action        string          `json:"action,omitempty"` // "", "route", "predefined", "reject", "evaluate", "respond"
	RCode         string          `json:"rcode,omitempty"`  // "NOERROR", "NXDOMAIN", "REFUSED"
	MatchResponse bool            `json:"match_response,omitempty"`
	ResponseRCode []string        `json:"response_rcode,omitempty"`
	IPCIDR        []string        `json:"ip_cidr,omitempty"`
	IPIsPrivate   bool            `json:"ip_is_private,omitempty"`
	Timeout       string          `json:"timeout,omitempty"`
	Server        string          `json:"server,omitempty"`
}

// DNSConfig configures the pure-Go Fake-IP (IPv4/IPv6), split, optimistic, and encrypted DNS resolver.
type DNSConfig struct {
	FakeIPEnabled    bool              `json:"fakeip_enabled"`
	FakeIPCIDR       string            `json:"fakeip_cidr,omitempty"`       // defaults to "198.18.0.0/15"
	FakeIP6CIDR      string            `json:"fakeip6_cidr,omitempty"`      // optional IPv6 Fake-IP pool (e.g. "fc00::/18")
	Upstream         string            `json:"upstream,omitempty"`          // plain host:port or udp://, tcp://, tls://, https://, quic://
	DirectDomains    []string          `json:"direct_domains,omitempty"`    // never Fake-IP these suffixes
	Hosts            map[string]string `json:"hosts,omitempty"`             // static domain or "*.suffix" -> IPv4/IPv6
	CacheSize        int               `json:"cache_size,omitempty"`        // TTL DNS response cache entries (default 2048)
	Optimistic       bool              `json:"optimistic,omitempty"`        // serve stale DNS cache while refreshing in background
	AutoAAAAReject   bool              `json:"auto_aaaa_reject,omitempty"`  // suppress non-private AAAA when host lacks global IPv6
	IndependentCache bool              `json:"independent_cache,omitempty"` // partition cache per upstream server
	Final            string            `json:"final,omitempty"`             // fallback DNS server tag
	Servers          []DNSServerConfig `json:"servers,omitempty"`           // named encrypted/plain DNS upstreams
	Rules            []DNSRuleConfig   `json:"rules,omitempty"`             // ordered split/action DNS routing
}

// WOLHost configures a Wake-on-LAN target on the embedded Kwikr edge node.
type WOLHost struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	Broadcast string `json:"broadcast,omitempty"`
	Port      int    `json:"port,omitempty"`
	IP        string `json:"ip,omitempty"`
}

// KwikrExitNodeConfig enables KTP Egress on the embedded KTP/1 server.
type KwikrExitNodeConfig struct {
	Enabled         bool     `json:"enabled"`
	AllowLAN        bool     `json:"allow_lan,omitempty"`
	AllowLoopback   bool     `json:"allow_loopback,omitempty"`
	AllowedCIDRs    []string `json:"allowed_cidrs,omitempty"`
	MaxStreams      int      `json:"max_streams,omitempty"`
	IdleTimeoutSec  int      `json:"idle_timeout_sec,omitempty"`
	DirectEnabled   bool     `json:"direct_enabled,omitempty"`
	DirectUDPListen string   `json:"direct_udp_listen,omitempty"`
}

// KwikrGrantConfig configures a scoped, optionally expiring KTP Grants token.
type KwikrGrantConfig struct {
	ID           string   `json:"id"`
	Secret       string   `json:"secret"`
	Scopes       []string `json:"scopes"`
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	AllowedPorts []uint16 `json:"allowed_ports,omitempty"`
	ExpiresAt    string   `json:"expires_at,omitempty"`
}

// KwikrFunnelConfig exposes a named local HTTP/WS service via /ktp-funnel/<name>/...
type KwikrFunnelConfig struct {
	Name        string `json:"name"`
	Target      string `json:"target"`
	RequireAuth *bool  `json:"require_auth,omitempty"`
	StripPrefix *bool  `json:"strip_prefix,omitempty"`
}

// KwikrSSHTargetConfig exposes a named SSH/TCP target via /ktp-ssh (KTP Shell).
type KwikrSSHTargetConfig struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
}

// KwikrConfig embeds a zero-dependency Kwikr (KTP/1) Hub + headless EdgePeer + KTP suite inside Kwik.
type KwikrConfig struct {
	Enabled          bool                   `json:"enabled"`
	Listen           string                 `json:"listen,omitempty"` // defaults to "127.0.0.1:8787"
	AuthToken        string                 `json:"auth_token,omitempty"`
	Name             string                 `json:"name,omitempty"`
	DeviceID         string                 `json:"device_id,omitempty"`
	JoinLAN          bool                   `json:"join_lan"`
	Spaces           []string               `json:"spaces,omitempty"`
	DriveDir         string                 `json:"drive_dir,omitempty"`
	DriveName        string                 `json:"drive_name,omitempty"`
	DriveWritable    bool                   `json:"drive_writable"`
	InboxDir         string                 `json:"inbox_dir,omitempty"`
	AutoAcceptInbox  bool                   `json:"auto_accept_inbox"`
	AllowLoopbackTCP bool                   `json:"allow_loopback_tcp,omitempty"`
	AllowedTCPCIDRs  []string               `json:"allowed_tcp_cidrs,omitempty"`
	RouteViaKwik     bool                   `json:"route_via_kwik,omitempty"` // dial /tcp & /ktp-exit targets via Kwik router
	MCPEnabled       bool                   `json:"mcp_enabled,omitempty"`    // expose /ktp-mcp federated MCP bridge
	ExitNode         *KwikrExitNodeConfig   `json:"exit_node,omitempty"`
	Grants           []KwikrGrantConfig     `json:"grants,omitempty"`
	Funnels          []KwikrFunnelConfig    `json:"funnels,omitempty"`
	SSHTargets       []KwikrSSHTargetConfig `json:"ssh_targets,omitempty"`
	WOLHosts         []WOLHost              `json:"wol_hosts,omitempty"`
}

// RealityConfig configures REALITY-style raw-TLS authentication and decoy passthrough.
type RealityConfig struct {
	Enabled     bool     `json:"enabled"`
	PrivateKey  string   `json:"private_key,omitempty"`  // server X25519 private key (hex)
	PublicKey   string   `json:"public_key,omitempty"`   // client X25519 server public key (hex)
	ShortIDs    []string `json:"short_ids,omitempty"`    // server allowed 8-byte short IDs (hex)
	ShortID     string   `json:"short_id,omitempty"`     // client 8-byte short ID (hex)
	Dest        string   `json:"dest,omitempty"`         // server decoy TLS host:port
	ServerNames []string `json:"server_names,omitempty"` // server allowed SNIs
	ServerName  string   `json:"server_name,omitempty"`  // client decoy SNI
}

// Inbound configures a listening socket on client ("mixed", "tun") or server ("kpp").
type Inbound struct {
	Tag       string        `json:"tag"`
	Type      string        `json:"type"`                // "mixed", "tun", or "kpp"
	Transport string        `json:"transport,omitempty"` // "tls", "reality", "quic", "dual", "xhttp", "xhttp+tls"
	Listen    string        `json:"listen,omitempty"`
	PSK       string        `json:"psk,omitempty"`
	TLSCert   string        `json:"tls_cert,omitempty"`
	TLSKey    string        `json:"tls_key,omitempty"`
	AutoTLS   bool          `json:"auto_tls,omitempty"` // dev self-signed cert when cert/key omitted
	Fallback  string        `json:"fallback,omitempty"`
	XHTTPPath string        `json:"xhttp_path,omitempty"`
	Reality   RealityConfig `json:"reality,omitempty"`
	Users     []UserPass    `json:"users,omitempty"`
	TLS       *InboundTLS   `json:"tls,omitempty"`

	// TUN-specific options (type == "tun")
	InterfaceName          string   `json:"interface_name,omitempty"` // defaults to "kwik0"
	Inet4Address           string   `json:"inet4_address,omitempty"`  // defaults to "172.24.0.1/30"
	Inet6Address           string   `json:"inet6_address,omitempty"`  // optional IPv6 TUN address (e.g. "fdfe:dcba:9876::1/126")
	MTU                    int      `json:"mtu,omitempty"`            // defaults to 1500
	AutoRoute              bool     `json:"auto_route,omitempty"`
	StrictRoute            bool     `json:"strict_route,omitempty"`
	Sniff                  bool     `json:"sniff,omitempty"`
	VNetHdr                bool     `json:"vnet_hdr,omitempty"`                 // Linux IFF_VNET_HDR (GSO/GRO framing)
	RouteTable             int      `json:"route_table,omitempty"`              // Linux policy-routing table ID (e.g. 200)
	ExcludeCIDRs           []string `json:"exclude_cidrs,omitempty"`            // CIDRs excluded from auto_route/auto_firewall
	RouteExcludeAddressSet []string `json:"route_exclude_address_set,omitempty"` // rule_set tags excluded from auto_route/firewall

	// Transparent proxy options (type == "redirect" | "tproxy")
	Network      string `json:"network,omitempty"`       // "tcp", "udp", or "both"
	AutoFirewall string `json:"auto_firewall,omitempty"` // "", "auto", "nftables", "iptables", "none"
	TProxyMark   uint32 `json:"tproxy_mark,omitempty"`   // Linux fwmark for TPROXY policy routing
	EnableIPv6   *bool  `json:"enable_ipv6,omitempty"`   // Enable IPv6 firewall rules (defaults true)
}

// ShouldEnableIPv6 returns whether IPv6 firewall rules should be generated (defaults true).
func (in Inbound) ShouldEnableIPv6() bool {
	if in.EnableIPv6 == nil {
		return true
	}
	return *in.EnableIPv6
}

// Outbound configures an upstream dialer or routing group:
// "kpp", "ss"/"shadowsocks", "anytls", "tuic", "hysteria2"/"hy2", "vless", "trojan",
// "wireguard"/"wg", "masque", "naive", "ssh", "socks"/"socks5", "http"/"https",
// "ktp"/"ktp-exit", "selector", "fallback", "urltest", "smart", "load-balance", "direct", or "block".
type Outbound struct {
	Tag                string        `json:"tag"`
	Type               string        `json:"type"`
	Detour             string        `json:"detour,omitempty"` // chained dial through another outbound tag
	Transport          string        `json:"transport,omitempty"`
	Fingerprint        string        `json:"fingerprint,omitempty"` // "chrome", "firefox", "safari", "ios", "random", "go"
	ALPN               []string      `json:"alpn,omitempty"`
	Server             string        `json:"server,omitempty"`
	ServerName         string        `json:"server_name,omitempty"`
	PSK                string        `json:"psk,omitempty"`
	Method             string        `json:"method,omitempty"` // Shadowsocks cipher
	Username           string        `json:"username,omitempty"`
	Password           string        `json:"password,omitempty"`
	UUID               string        `json:"uuid,omitempty"`
	Flow               string        `json:"flow,omitempty"`            // VLESS flow (e.g. "xtls-rprx-vision")
	PacketEncoding     string        `json:"packet_encoding,omitempty"` // VLESS packet encoding
	UDPRelayMode       string        `json:"udp_relay_mode,omitempty"`  // TUIC v5: "native" | "quic"
	ZeroRTTHandshake   bool          `json:"zero_rtt_handshake,omitempty"`
	CongestionControl  string        `json:"congestion_control,omitempty"` // "bbr" | "cubic" | "new_reno"
	HeartbeatSec       int           `json:"heartbeat_sec,omitempty"`
	PaddingScheme      string        `json:"padding_scheme,omitempty"` // AnyTLS padding scheme
	MinIdleSession     int           `json:"min_idle_session,omitempty"`
	IdleSessionCheck   int           `json:"idle_session_check_sec,omitempty"`
	IdleSessionTimeout int           `json:"idle_session_timeout_sec,omitempty"`
	ObfsType           string        `json:"obfs_type,omitempty"` // Hy2: "salamander"
	ObfsPassword       string        `json:"obfs_password,omitempty"`
	UpMbps             int           `json:"up_mbps,omitempty"`
	DownMbps           int           `json:"down_mbps,omitempty"`
	TLSFragment        bool          `json:"tls_fragment,omitempty"`
	TLSFragmentSize    int           `json:"tls_fragment_size,omitempty"`
	TLSFragmentDelayMS int           `json:"tls_fragment_delay_ms,omitempty"`
	ShadowTLSPassword  string        `json:"shadowtls_password,omitempty"`
	ShadowTLSVersion   int           `json:"shadowtls_version,omitempty"`
	ShadowTLSSNI       string        `json:"shadowtls_sni,omitempty"`
	// WireGuard
	PrivateKey           string   `json:"private_key,omitempty"`
	PrivateKeyPath       string   `json:"private_key_path,omitempty"`
	PrivateKeyPassphrase string   `json:"private_key_passphrase,omitempty"`
	PeerPublicKey        string   `json:"peer_public_key,omitempty"`
	PreSharedKey         string   `json:"pre_shared_key,omitempty"`
	LocalAddress         []string `json:"local_address,omitempty"`
	MTU                  int      `json:"mtu,omitempty"`
	Reserved             []uint8  `json:"reserved,omitempty"`
	KeepaliveSec         int      `json:"keepalive_sec,omitempty"`
	// MASQUE / Naive
	URI                 string            `json:"uri,omitempty"`
	Headers             map[string]string `json:"headers,omitempty"`
	ExtraHeaders        map[string]string `json:"extra_headers,omitempty"`
	InsecureConcurrency int               `json:"insecure_concurrency,omitempty"`
	UDPOverTCP          bool              `json:"udp_over_tcp,omitempty"`
	QUIC                bool              `json:"quic,omitempty"`
	// SSH
	HostKey         string        `json:"host_key,omitempty"`
	WSPath          string        `json:"ws_path,omitempty"`
	WSHost          string        `json:"ws_host,omitempty"`
	GRPCServiceName string        `json:"grpc_service_name,omitempty"`
	XHTTPMode           string        `json:"xhttp_mode,omitempty"`
	XHTTPPath           string        `json:"xhttp_path,omitempty"`
	XHTTPMaxConns       int           `json:"xhttp_max_conns,omitempty"`
	XHTTPMaxReuse       int           `json:"xhttp_max_reuse,omitempty"`
	XHTTPIdleTimeoutSec int           `json:"xhttp_idle_timeout_sec,omitempty"`
	Insecure bool          `json:"insecure,omitempty"`
	Reality  RealityConfig `json:"reality,omitempty"`

	// Group fields (type == "selector" | "fallback" | "urltest" | "smart" | "load-balance")
	Outbounds                 []string `json:"outbounds,omitempty"`
	Default                   string   `json:"default,omitempty"`
	URL                       string   `json:"url,omitempty"`
	IntervalSec               int      `json:"interval_sec,omitempty"`
	StickyTTLSec              int      `json:"sticky_ttl_sec,omitempty"`
	Filter                    string   `json:"filter,omitempty"`
	ExcludeFilter             string   `json:"exclude_filter,omitempty"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections,omitempty"`
	Strategy                  string   `json:"strategy,omitempty"` // load-balance: "round-robin" | "consistent-hashing"
	ToleranceMS               int      `json:"tolerance_ms,omitempty"`
}

// Route configures rule-based traffic dispatch and optional external rule-sets.
type Route struct {
	OutboundMode     string          `json:"outbound_mode,omitempty"`       // initial global mode: "rule" (default), "global", "direct", or custom
	OutboundModes    []string        `json:"outbound_modes,omitempty"`      // optional extra custom modes shown in control plane
	RoutingMark      uint32          `json:"routing_mark,omitempty"`        // Linux SO_MARK applied to outbound sockets to prevent routing loops
	RuleSets         []RuleSetConfig `json:"rule_set,omitempty"`
	Rules            []Rule          `json:"rules"`
	Final            string          `json:"final"`
	RuleSetUpdateSec int             `json:"rule_set_update_sec,omitempty"` // periodic remote rule-set refresh interval (seconds)
	WatchConfig      bool            `json:"watch_config,omitempty"`        // poll config file mtime for live rule reload
}

// RuleSetConfig declares a local or remote rule-set (binary .srs, .list, or JSONC source).
type RuleSetConfig struct {
	Tag            string   `json:"tag"`
	Tags           []string `json:"-"`
	Type           string   `json:"type"`             // "local" or "remote"
	Format         string   `json:"format,omitempty"` // "binary" (.srs), "source" (json/jsonc), "list"
	Path           string   `json:"path,omitempty"`
	URL            string   `json:"url,omitempty"`
	CachePath      string   `json:"cache_path,omitempty"`
	DownloadDetour string   `json:"download_detour,omitempty"`
}

// Rule matches target addresses/ports/metadata and selects an outbound tag or declarative action.
type Rule struct {
	Type          string   `json:"type,omitempty"` // "" (default) or "logical"
	Mode          string   `json:"mode,omitempty"` // "and" or "or" (for logical rules)
	Rules         []Rule   `json:"rules,omitempty"`
	Action        string   `json:"action,omitempty"`        // "", "route", "sniff", "hijack-dns", "resolve", "reject", "bypass"
	RejectMethod  string   `json:"reject_method,omitempty"` // "default" | "drop"
	RuleSet       []string `json:"rule_set,omitempty"`
	Network       []string `json:"network,omitempty"`       // "tcp", "udp", "icmp"
	Protocol      []string `json:"protocol,omitempty"`      // "tls", "http", "quic", "dns"
	OutboundMode  []string `json:"outbound_mode,omitempty"` // match active runtime outbound mode
	Inbound       []string `json:"inbound,omitempty"`       // match inbound tag
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
	IPIsPrivate   bool     `json:"ip_is_private,omitempty"`
	SrcIPCIDR     []string `json:"src_ip_cidr,omitempty"`  // match client source IP/CIDR
	InInterface   []string `json:"in_interface,omitempty"` // match inbound interface name
	ProcessName   []string `json:"process_name,omitempty"` // match local process name (Linux /proc best-effort)
	Port          []uint16 `json:"port,omitempty"`
	PortRange     []string `json:"port_range,omitempty"`
	Invert        bool     `json:"invert,omitempty"`
	Outbound      string   `json:"outbound,omitempty"`
}

// StripJSONC removes // line comments, /* ... */ block comments, and trailing
// commas before '}' or ']' while preserving string literals and escape sequences.
func StripJSONC(src []byte) ([]byte, error) {
	out := make([]byte, 0, len(src))
	n := len(src)
	i := 0
	inStr := false

	for i < n {
		c := src[i]
		if inStr {
			out = append(out, c)
			if c == '\\' && i+1 < n {
				i++
				out = append(out, src[i])
			} else if c == '"' {
				inStr = false
			}
			i++
			continue
		}

		if c == '"' {
			inStr = true
			out = append(out, c)
			i++
			continue
		}

		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < n {
				if src[i] == '*' && src[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				if src[i] == '\n' {
					out = append(out, '\n')
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated block comment in JSONC")
			}
			continue
		}

		out = append(out, c)
		i++
	}

	if inStr {
		return nil, errors.New("unterminated string literal in JSONC")
	}

	res := make([]byte, 0, len(out))
	inStr = false
	for j := 0; j < len(out); j++ {
		c := out[j]
		if inStr {
			res = append(res, c)
			if c == '\\' && j+1 < len(out) {
				j++
				res = append(res, out[j])
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			res = append(res, c)
			continue
		}
		if c == ',' {
			k := j + 1
			for k < len(out) && (out[k] == ' ' || out[k] == '\t' || out[k] == '\r' || out[k] == '\n') {
				k++
			}
			if k < len(out) && (out[k] == '}' || out[k] == ']') {
				continue
			}
		}
		res = append(res, c)
	}
	return res, nil
}

func (cfg *Config) applyDefaults() {
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	cfg.ExpandRuleSets()
	for i := range cfg.Inbounds {
		switch cfg.Inbounds[i].Type {
		case "kpp":
			if cfg.Inbounds[i].Transport == "" {
				if cfg.Inbounds[i].Reality.Enabled {
					cfg.Inbounds[i].Transport = "reality"
				} else {
					cfg.Inbounds[i].Transport = "tls"
				}
			}
		case "tun":
			if cfg.Inbounds[i].InterfaceName == "" {
				cfg.Inbounds[i].InterfaceName = "kwik0"
			}
			if cfg.Inbounds[i].Inet4Address == "" {
				cfg.Inbounds[i].Inet4Address = "172.24.0.1/30"
			}
			if cfg.Inbounds[i].MTU <= 0 {
				cfg.Inbounds[i].MTU = 1500
			}
		}
		cfg.Inbounds[i].Transport = strings.ToLower(cfg.Inbounds[i].Transport)
	}
	for i := range cfg.Outbounds {
		if cfg.Outbounds[i].Type == "kpp" && cfg.Outbounds[i].Transport == "" {
			if cfg.Outbounds[i].Reality.Enabled {
				cfg.Outbounds[i].Transport = "reality"
			} else {
				cfg.Outbounds[i].Transport = "tls"
			}
		}
		cfg.Outbounds[i].Transport = strings.ToLower(cfg.Outbounds[i].Transport)
	}
}

func parseUnvalidated(data []byte) (*Config, error) {
	clean, err := StripJSONC(data)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(clean, &cfg); err != nil {
		return nil, fmt.Errorf("invalid JSONC config: %w", err)
	}
	return &cfg, nil
}

// Parse parses JSONC bytes into a validated Config.
func Parse(data []byte) (*Config, error) {
	cfg, err := parseUnvalidated(data)
	if err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadFile reads a JSONC config file, expands any modular `includes` globs cleanly,
// merges partial fragments (main file tags win on duplicates), and validates the result.
func LoadFile(path string) (*Config, error) {
	visited := make(map[string]bool)
	cfg, err := loadFileRecursive(path, visited)
	if err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func loadFileRecursive(path string, visited map[string]bool) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if visited[abs] {
		return nil, fmt.Errorf("config include cycle detected at %s", abs)
	}
	visited[abs] = true
	defer delete(visited, abs)

	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	mainCfg, err := parseUnvalidated(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(mainCfg.Includes) == 0 {
		return mainCfg, nil
	}
	baseDir := filepath.Dir(abs)
	for _, pat := range mainCfg.Includes {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if !filepath.IsAbs(pat) {
			pat = filepath.Join(baseDir, pat)
		}
		matches, gerr := filepath.Glob(pat)
		if gerr != nil {
			return nil, fmt.Errorf("include glob %q: %w", pat, gerr)
		}
		sort.Strings(matches)
		for _, m := range matches {
			frag, ferr := loadFileRecursive(m, visited)
			if ferr != nil {
				return nil, ferr
			}
			mergeConfigFragment(mainCfg, frag)
		}
	}
	return mainCfg, nil
}

func mergeConfigFragment(dst, src *Config) {
	seenIn := make(map[string]bool, len(dst.Inbounds))
	for _, in := range dst.Inbounds {
		seenIn[in.Tag] = true
	}
	for _, in := range src.Inbounds {
		if in.Tag != "" && seenIn[in.Tag] {
			continue
		}
		dst.Inbounds = append(dst.Inbounds, in)
		seenIn[in.Tag] = true
	}

	seenOut := make(map[string]bool, len(dst.Outbounds))
	for _, ob := range dst.Outbounds {
		seenOut[ob.Tag] = true
	}
	for _, ob := range src.Outbounds {
		if ob.Tag != "" && seenOut[ob.Tag] {
			continue
		}
		dst.Outbounds = append(dst.Outbounds, ob)
		seenOut[ob.Tag] = true
	}

	seenRS := make(map[string]bool, len(dst.Route.RuleSets))
	for _, rs := range dst.Route.RuleSets {
		seenRS[rs.Tag] = true
	}
	for _, rs := range src.Route.RuleSets {
		if rs.Tag != "" && seenRS[rs.Tag] {
			continue
		}
		dst.Route.RuleSets = append(dst.Route.RuleSets, rs)
		seenRS[rs.Tag] = true
	}

	dst.Route.Rules = append(dst.Route.Rules, src.Route.Rules...)
	dst.Route.OutboundModes = append(dst.Route.OutboundModes, src.Route.OutboundModes...)
	if dst.Route.Final == "" && src.Route.Final != "" {
		dst.Route.Final = src.Route.Final
	}

	if src.DNS != nil {
		if dst.DNS == nil {
			dst.DNS = &DNSConfig{}
		}
		if len(src.DNS.Hosts) > 0 {
			if dst.DNS.Hosts == nil {
				dst.DNS.Hosts = make(map[string]string, len(src.DNS.Hosts))
			}
			for k, v := range src.DNS.Hosts {
				if _, exists := dst.DNS.Hosts[k]; !exists {
					dst.DNS.Hosts[k] = v
				}
			}
		}
		dst.DNS.Servers = append(dst.DNS.Servers, src.DNS.Servers...)
		dst.DNS.Rules = append(dst.DNS.Rules, src.DNS.Rules...)
	}
}

// Validate checks schema consistency and required fields.
func (c *Config) Validate() error {
	if c.Mode != "client" && c.Mode != "server" {
		return fmt.Errorf("mode must be \"client\" or \"server\", got %q", c.Mode)
	}
	if len(c.Inbounds) == 0 && (c.Kwikr == nil || !c.Kwikr.Enabled) && (c.AgentSandbox == nil || !c.AgentSandbox.Enabled) {
		return errors.New("at least one inbound (or enabled kwikr / agent_sandbox section) is required")
	}
	if c.DNS != nil {
		if c.DNS.FakeIPCIDR != "" {
			if _, err := netip.ParsePrefix(c.DNS.FakeIPCIDR); err != nil {
				return fmt.Errorf("dns.fakeip_cidr invalid %q: %w", c.DNS.FakeIPCIDR, err)
			}
		}
		if c.DNS.FakeIP6CIDR != "" {
			if p, err := netip.ParsePrefix(c.DNS.FakeIP6CIDR); err != nil || !p.Addr().Is6() {
				return fmt.Errorf("dns.fakeip6_cidr invalid IPv6 CIDR %q", c.DNS.FakeIP6CIDR)
			}
		}
		dnsSrvTags := make(map[string]bool, len(c.DNS.Servers))
		for i, s := range c.DNS.Servers {
			if strings.TrimSpace(s.Tag) == "" || strings.TrimSpace(s.EffectiveAddress()) == "" {
				return fmt.Errorf("dns.servers[%d]: tag and address (or type/server) are required", i)
			}
			dnsSrvTags[s.Tag] = true
		}
		for i, dr := range c.DNS.Rules {
			if dr.Action == "" && dr.Server == "" {
				return fmt.Errorf("dns.rules[%d].server or action is required", i)
			}
			if dr.Server != "" && len(dnsSrvTags) > 0 && !dnsSrvTags[dr.Server] && !strings.EqualFold(dr.Server, "fakeip") && !strings.EqualFold(dr.Server, "local") {
				return fmt.Errorf("dns.rules[%d].server %q not found in dns.servers", i, dr.Server)
			}
		}
		for host, ipStr := range c.DNS.Hosts {
			if strings.TrimSpace(host) == "" {
				return errors.New("dns.hosts key cannot be empty")
			}
			if _, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err != nil {
				return fmt.Errorf("dns.hosts[%q] invalid IP %q: %w", host, ipStr, err)
			}
		}
	}
	if c.Gateway != nil && c.Gateway.Enabled && c.Gateway.DNSListen != "" {
		if !strings.Contains(c.Gateway.DNSListen, ":") {
			return fmt.Errorf("gateway.dns_listen invalid %q: expected host:port or :port", c.Gateway.DNSListen)
		}
	}
	if c.Gateway != nil && c.Gateway.DHCP != nil && c.Gateway.DHCP.Enabled {
		d := c.Gateway.DHCP
		for _, pair := range []struct{ name, val string }{
			{"range_start", d.RangeStart},
			{"range_end", d.RangeEnd},
			{"subnet_mask", d.SubnetMask},
			{"gateway_ip", d.GatewayIP},
			{"dns_ip", d.DNSIP},
		} {
			if pair.val != "" {
				if addr, err := netip.ParseAddr(pair.val); err != nil || !addr.Is4() {
					return fmt.Errorf("gateway.dhcp.%s invalid IPv4 %q", pair.name, pair.val)
				}
			}
		}
	}

	outTags := make(map[string]bool)
	for i, o := range c.Outbounds {
		if o.Tag == "" {
			return fmt.Errorf("outbounds[%d].tag is required", i)
		}
		if outTags[o.Tag] {
			return fmt.Errorf("duplicate outbound tag %q", o.Tag)
		}
		outTags[o.Tag] = true
		oType := strings.ToLower(o.Type)
		switch oType {
		case "kpp":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (kpp): server is required", o.Tag)
			}
			if o.PSK == "" {
				return fmt.Errorf("outbound %q (kpp): psk is required", o.Tag)
			}
			switch o.Transport {
			case "", "tcp", "tls", "utls", "reality", "quic", "auto":
			default:
				return fmt.Errorf("outbound %q: unsupported transport %q", o.Tag, o.Transport)
			}
			if o.Reality.Enabled || o.Transport == "reality" {
				if o.Reality.PublicKey == "" {
					return fmt.Errorf("outbound %q (reality): reality.public_key is required", o.Tag)
				}
			}
		case "ss", "shadowsocks":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (ss): server is required", o.Tag)
			}
			if o.Method == "" {
				return fmt.Errorf("outbound %q (ss): method is required", o.Tag)
			}
			if o.Password == "" {
				return fmt.Errorf("outbound %q (ss): password is required", o.Tag)
			}
			switch o.Transport {
			case "", "tcp", "tls", "utls", "reality", "ws", "ws+tls", "ws+utls", "ws+reality", "shadowtls":
			default:
				return fmt.Errorf("outbound %q (ss): unsupported transport %q", o.Tag, o.Transport)
			}
		case "anytls":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (anytls): server is required", o.Tag)
			}
			if o.Password == "" {
				return fmt.Errorf("outbound %q (anytls): password is required", o.Tag)
			}
			switch o.Transport {
			case "", "tcp", "tls", "utls", "reality", "ws", "ws+tls", "ws+utls", "ws+reality", "shadowtls":
			default:
				return fmt.Errorf("outbound %q (anytls): unsupported transport %q", o.Tag, o.Transport)
			}
		case "vless":
			if o.Server == "" || o.UUID == "" {
				return fmt.Errorf("outbound %q (vless): server and uuid are required", o.Tag)
			}
		case "trojan":
			if o.Server == "" || o.Password == "" {
				return fmt.Errorf("outbound %q (trojan): server and password are required", o.Tag)
			}
		case "wireguard", "wg":
			if o.Server == "" || o.PrivateKey == "" || o.PeerPublicKey == "" {
				return fmt.Errorf("outbound %q (wireguard): server, private_key, and peer_public_key are required", o.Tag)
			}
		case "masque":
			if o.Server == "" && o.URI == "" {
				return fmt.Errorf("outbound %q (masque): server or uri is required", o.Tag)
			}
		case "naive":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (naive): server is required", o.Tag)
			}
		case "ssh":
			if o.Server == "" || o.Username == "" {
				return fmt.Errorf("outbound %q (ssh): server and username are required", o.Tag)
			}
		case "socks", "socks5", "http", "https":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (%s): server is required", o.Tag, oType)
			}
		case "tuic":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (tuic): server is required", o.Tag)
			}
			if o.UUID == "" {
				return fmt.Errorf("outbound %q (tuic): uuid is required", o.Tag)
			}
		case "hysteria2", "hy2":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (hysteria2): server is required", o.Tag)
			}
		case "ktp", "ktp-exit":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (ktp): server is required", o.Tag)
			}
			switch strings.ToLower(o.Transport) {
			case "", "ws", "ws+tls", "ws+utls", "ws+reality", "tcp", "tls", "utls", "reality":
			default:
				return fmt.Errorf("outbound %q (ktp): unsupported transport %q", o.Tag, o.Transport)
			}
		case "selector", "fallback", "urltest", "smart", "load-balance", "loadbalance":
			if len(o.Outbounds) == 0 && o.Filter == "" {
				return fmt.Errorf("outbound %q (%s): outbounds list (or filter) cannot be empty", o.Tag, oType)
			}
		case "direct", "block":
		default:
			return fmt.Errorf("outbound %q: unsupported type %q", o.Tag, o.Type)
		}
	}

	// Validate outbound group member references after all tags are collected.
	for _, o := range c.Outbounds {
		switch strings.ToLower(o.Type) {
		case "selector", "fallback", "urltest", "smart", "load-balance", "loadbalance":
			for _, m := range o.Outbounds {
				if !outTags[m] {
					return fmt.Errorf("outbound %q (%s): member %q not found", o.Tag, o.Type, m)
				}
			}
			if o.Default != "" && !outTags[o.Default] {
				return fmt.Errorf("outbound %q (%s): default %q not found", o.Tag, o.Type, o.Default)
			}
		}
		if o.Detour != "" && !outTags[o.Detour] {
			return fmt.Errorf("outbound %q: detour %q not found", o.Tag, o.Detour)
		}
	}
	if c.AgentSandbox != nil && c.AgentSandbox.Enabled && c.AgentSandbox.Outbound != "" && len(outTags) > 0 && !outTags[c.AgentSandbox.Outbound] {
		return fmt.Errorf("agent_sandbox.outbound %q not found", c.AgentSandbox.Outbound)
	}

	inTags := make(map[string]bool)
	for i, in := range c.Inbounds {
		if in.Tag == "" {
			return fmt.Errorf("inbounds[%d].tag is required", i)
		}
		if inTags[in.Tag] {
			return fmt.Errorf("duplicate inbound tag %q", in.Tag)
		}
		inTags[in.Tag] = true
		if in.Type != "tun" && in.Listen == "" {
			return fmt.Errorf("inbound %q: listen address is required", in.Tag)
		}
		switch in.Type {
		case "mixed", "http", "socks":
		case "redirect", "tproxy":
			switch strings.ToLower(in.Network) {
			case "", "tcp", "udp", "both":
			default:
				return fmt.Errorf("inbound %q (%s): invalid network %q (expected tcp, udp, or both)", in.Tag, in.Type, in.Network)
			}
			switch strings.ToLower(in.AutoFirewall) {
			case "", "auto", "nftables", "iptables", "none":
			default:
				return fmt.Errorf("inbound %q (%s): invalid auto_firewall %q", in.Tag, in.Type, in.AutoFirewall)
			}
			for _, cidr := range in.ExcludeCIDRs {
				if _, err := netip.ParsePrefix(cidr); err != nil {
					return fmt.Errorf("inbound %q (%s): invalid exclude_cidr %q: %w", in.Tag, in.Type, cidr, err)
				}
			}
		case "tun":
			if in.Inet4Address != "" {
				if _, err := netip.ParsePrefix(in.Inet4Address); err != nil {
					return fmt.Errorf("inbound %q (tun): invalid inet4_address %q: %w", in.Tag, in.Inet4Address, err)
				}
			}
			if in.Inet6Address != "" {
				pfx, err := netip.ParsePrefix(in.Inet6Address)
				if err != nil || !pfx.Addr().Is6() {
					return fmt.Errorf("inbound %q (tun): invalid inet6_address %q", in.Tag, in.Inet6Address)
				}
			}
			if in.MTU < 0 || in.MTU > 65535 {
				return fmt.Errorf("inbound %q (tun): invalid mtu %d", in.Tag, in.MTU)
			}
			for _, cidr := range in.ExcludeCIDRs {
				if _, err := netip.ParsePrefix(cidr); err != nil {
					return fmt.Errorf("inbound %q (tun): invalid exclude_cidr %q: %w", in.Tag, cidr, err)
				}
			}
		case "kpp":
			if in.PSK == "" {
				return fmt.Errorf("inbound %q (kpp): psk is required", in.Tag)
			}
			switch in.Transport {
			case "", "tls", "reality", "quic", "dual", "xhttp", "xhttp+tls":
			default:
				return fmt.Errorf("inbound %q: unsupported transport %q", in.Tag, in.Transport)
			}
			if in.Reality.Enabled || in.Transport == "reality" {
				if in.Reality.PrivateKey == "" {
					return fmt.Errorf("inbound %q (reality): reality.private_key is required", in.Tag)
				}
				if in.Reality.Dest == "" && in.Fallback == "" {
					return fmt.Errorf("inbound %q (reality): reality.dest (or fallback) is required", in.Tag)
				}
			}
			if in.Transport != "reality" && in.Transport != "xhttp" && !in.AutoTLS && (in.TLSCert == "" || in.TLSKey == "") {
				return fmt.Errorf("inbound %q (kpp): tls_cert and tls_key are required (or set auto_tls: true for dev)", in.Tag)
			}
		default:
			return fmt.Errorf("inbound %q: unsupported type %q", in.Tag, in.Type)
		}
	}

	rsTags := make(map[string]bool, len(c.Route.RuleSets))
	for i, rs := range c.Route.RuleSets {
		if rs.Tag == "" {
			return fmt.Errorf("route.rule_set[%d].tag is required", i)
		}
		if rsTags[rs.Tag] {
			return fmt.Errorf("duplicate rule_set tag %q", rs.Tag)
		}
		rsTags[rs.Tag] = true
		switch strings.ToLower(rs.Type) {
		case "local", "":
			if rs.Path == "" {
				return fmt.Errorf("rule_set %q: path is required for local type", rs.Tag)
			}
		case "remote":
			if rs.URL == "" {
				return fmt.Errorf("rule_set %q: url is required for remote type", rs.Tag)
			}
		default:
			return fmt.Errorf("rule_set %q: unsupported type %q", rs.Tag, rs.Type)
		}
	}

	for i, r := range c.Route.Rules {
		if r.Action == "" || r.Action == "route" {
			if r.Outbound == "" {
				return fmt.Errorf("route.rules[%d].outbound is required", i)
			}
			if len(outTags) > 0 && !outTags[r.Outbound] {
				return fmt.Errorf("route.rules[%d].outbound %q not found", i, r.Outbound)
			}
		}
		if err := validateRuleTree(r, rsTags, fmt.Sprintf("route.rules[%d]", i)); err != nil {
			return err
		}
	}
	if c.Route.Final != "" && len(outTags) > 0 && !outTags[c.Route.Final] {
		return fmt.Errorf("route.final outbound %q not found", c.Route.Final)
	}
	if c.MITM != nil {
		for i := range c.MITM.Rules {
			if err := c.MITM.Rules[i].Compile(); err != nil {
				return fmt.Errorf("mitm.rules[%d]: %w", i, err)
			}
		}
	}
	return nil
}

func validateRuleTree(r Rule, rsTags map[string]bool, path string) error {
	for _, tag := range r.RuleSet {
		if !rsTags[tag] {
			return fmt.Errorf("%s: unknown rule_set %q", path, tag)
		}
	}
	for _, cidr := range r.IPCIDR {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("%s: invalid ip_cidr %q: %w", path, cidr, err)
		}
	}
	for _, cidr := range r.SrcIPCIDR {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("%s: invalid src_ip_cidr %q: %w", path, cidr, err)
		}
	}
	if strings.EqualFold(r.Type, "logical") {
		mode := strings.ToLower(r.Mode)
		if mode != "and" && mode != "or" {
			return fmt.Errorf("%s: logical rule mode must be \"and\" or \"or\", got %q", path, r.Mode)
		}
		for i, child := range r.Rules {
			if err := validateRuleTree(child, rsTags, fmt.Sprintf("%s.rules[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}
