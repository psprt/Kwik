package engine

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/bench"
	"github.com/psprt/kwik/pkg/cachefile"
	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/dlp"
	"github.com/psprt/kwik/pkg/dns"
	"github.com/psprt/kwik/pkg/ebpf"
	"github.com/psprt/kwik/pkg/fw"
	"github.com/psprt/kwik/pkg/gateway"
	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/kpp"
	"github.com/psprt/kwik/pkg/ktp"
	"github.com/psprt/kwik/pkg/llm"
	"github.com/psprt/kwik/pkg/mcp"
	"github.com/psprt/kwik/pkg/mitm"
	"github.com/psprt/kwik/pkg/nlrule"
	"github.com/psprt/kwik/pkg/outbound"
	"github.com/psprt/kwik/pkg/router"
	"github.com/psprt/kwik/pkg/ruleset"
	"github.com/psprt/kwik/pkg/sub"
	"github.com/psprt/kwik/pkg/transport"
	"github.com/psprt/kwik/pkg/tun"
	"github.com/quic-go/quic-go"
	"golang.org/x/net/http2"
)

const kwikVersion = "1.0.0-beta.2"

type tunnelSession interface {
	OpenTCP(targetAddr string) (io.ReadWriteCloser, error)
	OpenUDP() (inbound.UDPHandler, error)
	Done() <-chan struct{}
	Close() error
}

type tcpMuxAdapter struct {
	ms *kpp.MuxSession
}

func (a *tcpMuxAdapter) OpenTCP(target string) (io.ReadWriteCloser, error) {
	return a.ms.OpenTCP(target)
}

func (a *tcpMuxAdapter) OpenUDP() (inbound.UDPHandler, error) {
	u, err := a.ms.OpenUDP()
	if err != nil {
		return nil, err
	}
	return &udpBridge{u: u}, nil
}

func (a *tcpMuxAdapter) Done() <-chan struct{} { return a.ms.Done() }
func (a *tcpMuxAdapter) Close() error          { return a.ms.Close() }

type quicAdapter struct {
	qs *transport.QUICSession
}

func (a *quicAdapter) OpenTCP(target string) (io.ReadWriteCloser, error) {
	return a.qs.OpenTCP(target)
}

func (a *quicAdapter) OpenUDP() (inbound.UDPHandler, error) {
	u, err := a.qs.OpenUDP()
	if err != nil {
		return nil, err
	}
	return &quicUDPBridge{u: u}, nil
}

func (a *quicAdapter) Done() <-chan struct{} { return a.qs.Done() }
func (a *quicAdapter) Close() error          { return a.qs.Close() }

// Engine runs a Kwik client or server instance with dual-transport support
// (TLS 1.3 / uTLS / REALITY over TCP + QUIC/H3 over UDP with auto fallback),
// pure-Go TUN + Fake-IP DNS, binary .srs rule-sets, embedded Kwikr (KTP/1),
// sticky outbound groups, AI Agent Sandbox, and native MCP control plane.
type Engine struct {
	cfg           *config.Config
	cfgPath       string
	cfgProfile    string
	cfgSets       []string
	rt            atomic.Pointer[router.Router]
	ruleSets      map[string]*ruleset.RuleSet
	fakeIP        *dns.FakeIPPool
	fakeIP6       *dns.FakeIP6Pool
	dnsSrv        *dns.Server
	tracker       *ConnTracker
	ktpSrv        *ktp.Server
	gatewayDNS         net.PacketConn
	gatewayActive      atomic.Bool
	dhcpSrv            *gateway.DHCPServer
	ebpfMgr            *ebpf.Manager
	fwManagers         []*fw.Manager
	subMgr             *sub.Manager
	cacheStore         *cachefile.Store
	activeOutboundMode atomic.Value // string ("rule", "global", "direct", or custom)
	startedAt          time.Time
	reloadCount   atomic.Uint64
	lastReloadAt  atomic.Value
	lastReloadErr atomic.Value
	stopCh        chan struct{}
	mu            sync.Mutex
	benchMu       sync.Mutex
	benchHistory  []bench.Report
	closers       []io.Closer
	sessions      map[string]tunnelSession
	outbounds     map[string]outbound.Outbound
	groups        map[string]*OutboundGroup
	tunStacks     []*tun.Stack
	sandbox       *AgentSandbox
	mitm          *mitm.Interceptor
	dlp           *dlp.Scanner
	llm           *llm.Observer
	closed        bool
}

func loadRuleSets(rcs []config.RuleSetConfig) (map[string]*ruleset.RuleSet, error) {
	if len(rcs) == 0 {
		return nil, nil
	}
	sets := make(map[string]*ruleset.RuleSet, len(rcs))
	for _, rc := range rcs {
		var rs *ruleset.RuleSet
		var err error
		switch strings.ToLower(rc.Type) {
		case "remote":
			rs, err = ruleset.LoadRemote(rc.URL, rc.Format, rc.CachePath, 15*time.Second)
		default:
			rs, err = ruleset.LoadFile(rc.Path, rc.Format)
		}
		if err != nil {
			return nil, fmt.Errorf("load rule_set %q: %w", rc.Tag, err)
		}
		sets[rc.Tag] = rs
	}
	return sets, nil
}

func New(cfg *config.Config) (*Engine, error) {
	if cfg.Route.RoutingMark > 0 {
		outbound.SetDefaultRoutingMark(cfg.Route.RoutingMark)
	}
	transport.ListenPacketFunc = outbound.ListenConfig().ListenPacket
	transport.DefaultDialContext = outbound.NewDialer(8 * time.Second).DialContext
	sets, err := loadRuleSets(cfg.Route.RuleSets)
	if err != nil {
		return nil, err
	}
	rt, err := router.NewWithRuleSets(cfg.Route, sets)
	if err != nil {
		return nil, err
	}

	hasTUN := false
	for _, in := range cfg.Inbounds {
		if in.Type == "tun" {
			hasTUN = true
			break
		}
	}
	needDNS := (cfg.DNS != nil && (cfg.DNS.FakeIPEnabled || len(cfg.DNS.Hosts) > 0 || cfg.DNS.FakeIP6CIDR != "" || len(cfg.DNS.Servers) > 0)) || hasTUN || (cfg.Gateway != nil && cfg.Gateway.Enabled)

	allOutTags := make([]string, 0, len(cfg.Outbounds))
	for _, o := range cfg.Outbounds {
		allOutTags = append(allOutTags, o.Tag)
	}
	outs := make(map[string]outbound.Outbound)
	groups := make(map[string]*OutboundGroup)
	eng := &Engine{
		cfg:       cfg,
		tracker:   NewConnTracker(),
		ruleSets:  sets,
		startedAt: time.Now(),
		stopCh:    make(chan struct{}),
		sessions:  make(map[string]tunnelSession),
		outbounds: outs,
		groups:    groups,
	}
	if cfg.LowMemory {
		eng.tracker.SetTraceCap(150)
	}
	if cfg.CacheFile != nil && cfg.CacheFile.Enabled {
		cPath := cfg.CacheFile.Path
		if cPath == "" {
			cPath = "kwik-cache.json"
		}
		eng.cacheStore = cachefile.Open(cPath)
		if rawHist := eng.cacheStore.GetBenchHistory(); len(rawHist) > 0 {
			for _, item := range rawHist {
				var rep bench.Report
				if json.Unmarshal(item, &rep) == nil && len(rep.Results) > 0 {
					eng.benchHistory = append(eng.benchHistory, rep)
				}
			}
			if len(eng.benchHistory) > 20 {
				eng.benchHistory = eng.benchHistory[len(eng.benchHistory)-20:]
			}
		}
	}

	makeDetourDialer := func(detourTag string) func(ctx context.Context, network, addr string) (net.Conn, error) {
		if detourTag == "" {
			return nil
		}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			rwc, err := eng.dialOutboundTagDepth(ctx, detourTag, addr, 1)
			if err != nil {
				return nil, err
			}
			if nc, ok := rwc.(net.Conn); ok {
				return nc, nil
			}
			return &rwcNetConnAdapter{ReadWriteCloser: rwc}, nil
		}
	}

	for _, o := range cfg.Outbounds {
		switch strings.ToLower(o.Type) {
		case "selector", "fallback", "urltest", "smart", "load-balance", "loadbalance":
			g := newOutboundGroupWithAll(o, allOutTags)
			if eng.cacheStore != nil && cfg.CacheFile.ShouldStoreSelected() {
				if saved, ok := eng.cacheStore.GetSelected(g.Tag); ok {
					_ = g.Select(saved)
				}
			}
			groups[o.Tag] = g
			continue
		}
		outer := transport.OuterOptions{
			Transport:          o.Transport,
			ServerName:         o.ServerName,
			Fingerprint:        o.Fingerprint,
			ALPN:               o.ALPN,
			Insecure:           o.Insecure,
			RealityPub:         o.Reality.PublicKey,
			ShortID:            o.Reality.ShortID,
			WSPath:             o.WSPath,
			WSHost:             o.WSHost,
			GRPCServiceName:    o.GRPCServiceName,
			XHTTPMode:          o.XHTTPMode,
			XHTTPPath:          o.XHTTPPath,
			XHTTPMaxConns:       o.XHTTPMaxConns,
			XHTTPMaxReuse:       o.XHTTPMaxReuse,
			XHTTPIdleTimeoutSec: o.XHTTPIdleTimeoutSec,
			TLSFragment:        o.TLSFragment,
			TLSFragmentSize:    o.TLSFragmentSize,
			TLSFragmentDelayMS: o.TLSFragmentDelayMS,
			ShadowTLSPassword:  o.ShadowTLSPassword,
			ShadowTLSVersion:   o.ShadowTLSVersion,
			ShadowTLSSNI:       o.ShadowTLSSNI,
			DialContext:        makeDetourDialer(o.Detour),
		}
		if o.Reality.ServerName != "" {
			outer.ServerName = o.Reality.ServerName
		}
		switch strings.ToLower(o.Type) {
		case "ss", "shadowsocks":
			ob, err := outbound.NewShadowsocksOutbound(outbound.ShadowsocksOptions{
				Tag:      o.Tag,
				Server:   o.Server,
				Method:   o.Method,
				Password: o.Password,
				Outer:    outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "anytls":
			ob, err := outbound.NewAnyTLSOutbound(outbound.AnyTLSOptions{
				Tag:                o.Tag,
				Server:             o.Server,
				Password:           o.Password,
				PaddingScheme:      o.PaddingScheme,
				MinIdleSession:     o.MinIdleSession,
				IdleSessionCheck:   o.IdleSessionCheck,
				IdleSessionTimeout: o.IdleSessionTimeout,
				Outer:              outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "vless":
			ob, err := outbound.NewVLESSOutbound(outbound.VLESSOptions{
				Tag:            o.Tag,
				Server:         o.Server,
				UUID:           o.UUID,
				Flow:           o.Flow,
				PacketEncoding: o.PacketEncoding,
				Outer:          outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "trojan":
			ob, err := outbound.NewTrojanOutbound(outbound.TrojanOptions{
				Tag:      o.Tag,
				Server:   o.Server,
				Password: o.Password,
				Outer:    outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "wireguard", "wg":
			ob, err := outbound.NewWireGuardOutbound(outbound.WireGuardOptions{
				Tag:           o.Tag,
				Server:        o.Server,
				PrivateKey:    o.PrivateKey,
				PeerPublicKey: o.PeerPublicKey,
				PreSharedKey:  o.PreSharedKey,
				LocalAddress:  o.LocalAddress,
				MTU:           o.MTU,
				Reserved:      o.Reserved,
				KeepaliveSec:  o.KeepaliveSec,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "masque":
			ob, err := outbound.NewMASQUEOutbound(outbound.MASQUEOptions{
				Tag:        o.Tag,
				Server:     o.Server,
				URI:        o.URI,
				ServerName: o.ServerName,
				ALPN:       o.ALPN,
				Insecure:   o.Insecure,
				Headers:    o.Headers,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "naive":
			ob, err := outbound.NewNaiveOutbound(outbound.NaiveOptions{
				Tag:                 o.Tag,
				Server:              o.Server,
				ServerName:          o.ServerName,
				Username:            o.Username,
				Password:            o.Password,
				Fingerprint:         o.Fingerprint,
				Insecure:            o.Insecure,
				QUIC:                o.QUIC,
				ExtraHeaders:        o.ExtraHeaders,
				InsecureConcurrency: o.InsecureConcurrency,
				UDPOverTCP:          o.UDPOverTCP,
				Outer:               outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "ssh":
			ob, err := outbound.NewSSHOutbound(outbound.SSHOptions{
				Tag:                  o.Tag,
				Server:               o.Server,
				Username:             o.Username,
				Password:             o.Password,
				PrivateKey:           o.PrivateKey,
				PrivateKeyPath:       o.PrivateKeyPath,
				PrivateKeyPassphrase: o.PrivateKeyPassphrase,
				HostKey:              o.HostKey,
				Outer:                outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "socks", "socks5":
			ob, err := outbound.NewSOCKS5Outbound(outbound.SOCKS5Options{
				Tag:      o.Tag,
				Server:   o.Server,
				Username: o.Username,
				Password: o.Password,
				Outer:    outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "http", "https":
			if strings.EqualFold(o.Type, "https") && outer.Transport == "" {
				outer.Transport = "tls"
			}
			ob, err := outbound.NewHTTPOutbound(outbound.HTTPOptions{
				Tag:      o.Tag,
				Server:   o.Server,
				Username: o.Username,
				Password: o.Password,
				Outer:    outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "tuic":
			ob, err := outbound.NewTUICOutbound(outbound.TUICOptions{
				Tag:               o.Tag,
				Server:            o.Server,
				UUID:              o.UUID,
				Password:          o.Password,
				ServerName:        o.ServerName,
				ALPN:              o.ALPN,
				Insecure:          o.Insecure,
				UDPRelayMode:      o.UDPRelayMode,
				ZeroRTTHandshake:  o.ZeroRTTHandshake,
				CongestionControl: o.CongestionControl,
				HeartbeatSec:      o.HeartbeatSec,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "hysteria2", "hy2":
			ob, err := outbound.NewHysteria2Outbound(outbound.Hysteria2Options{
				Tag:          o.Tag,
				Server:       o.Server,
				Password:     o.Password,
				ServerName:   o.ServerName,
				ALPN:         o.ALPN,
				Insecure:     o.Insecure,
				ObfsType:     o.ObfsType,
				ObfsPassword: o.ObfsPassword,
				UpMbps:       o.UpMbps,
				DownMbps:     o.DownMbps,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "ktp", "ktp-exit":
			ob, err := outbound.NewKTPExitOutbound(outbound.KTPExitOptions{
				Tag:    o.Tag,
				Server: o.Server,
				Token:  o.Password,
				Outer:  outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		}
	}
	if len(cfg.Subscriptions) > 0 {
		eng.subMgr = sub.NewManager(cfg.Subscriptions)
	}
	initMode := strings.TrimSpace(cfg.Route.OutboundMode)
	if m := router.EvaluateSubnetRules(cfg.SubnetRules); m != "" {
		initMode = m
	}
	if initMode == "" && cfg.Controller != nil && cfg.Controller.DefaultMode != "" {
		initMode = cfg.Controller.DefaultMode
	}
	if initMode == "" {
		initMode = "rule"
	}
	eng.activeOutboundMode.Store(initMode)
	if cfg.EBPF != nil && cfg.EBPF.Enabled {
		eng.ebpfMgr = ebpf.NewManager(ebpf.Config{
			Enabled:      cfg.EBPF.Enabled,
			Interface:    cfg.EBPF.Interface,
			BypassDirect: cfg.EBPF.BypassDirect,
		})
	}
	if cfg.MITM != nil {
		it, merr := mitm.NewInterceptor(mitm.Options{
			Enabled:            cfg.MITM.Enabled,
			CACertPath:         cfg.MITM.CACert,
			CAKeyPath:          cfg.MITM.CAKey,
			AutoGenerateCA:     cfg.MITM.ShouldAutoGenerateCA(),
			Hostnames:          cfg.MITM.Hostnames,
			SkipVerifyUpstream: cfg.MITM.SkipVerifyUpstream,
			CaptureEnabled:     cfg.MITM.CaptureEnabled,
			CaptureSensitive:   cfg.MITM.CaptureSensitive,
			CaptureLimit:       cfg.MITM.CaptureLimit,
			MaxBodyBytes:       cfg.MITM.MaxBodyBytes,
			Rules:              cfg.MITM.Rules,
		})
		if merr != nil {
			return nil, fmt.Errorf("init mitm: %w", merr)
		}
		it.SetOnCapture(func(ce mitm.CaptureEntry) {
			eng.tracker.Publish(TrackerEvent{Type: "mitm", Data: ce})
		})
		eng.mitm = it
	}
	if cfg.DLP != nil {
		eng.dlp = dlp.New(*cfg.DLP)
	}
	if cfg.LLM != nil {
		eng.llm = llm.New(*cfg.LLM)
	}
	if eng.mitm != nil {
		if eng.dlp != nil {
			eng.mitm.SetDLP(eng.dlp)
		}
		if eng.llm != nil {
			eng.mitm.SetLLM(eng.llm)
		}
	}
	eng.rt.Store(rt)
	if needDNS {
		if err := eng.ensureDNSServer(); err != nil {
			return nil, err
		}
	}
	return eng, nil
}

// Start launches all configured inbounds and optional embedded Kwikr (KTP/1) server.
func (e *Engine) Start() (map[string]string, error) {
	bound := make(map[string]string)
	for _, in := range e.cfg.Inbounds {
		switch in.Type {
		case "kpp":
			addr, err := e.startKPPServer(in)
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			bound[in.Tag] = addr
		case "mixed", "http", "socks":
			addr, err := e.startMixedInbound(in)
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			bound[in.Tag] = addr
		case "redirect":
			srv := inbound.NewRedirectServer(in.Listen, e.dialTCPTarget)
			srv.SetSniff(in.Sniff)
			addr, err := srv.Listen()
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			e.mu.Lock()
			e.closers = append(e.closers, srv)
			e.mu.Unlock()
			log.Printf("[kwik] redirect inbound %q listening on %s", in.Tag, addr)
			bound[in.Tag] = addr
			if err := e.maybeApplyFirewall(in, addr, fw.ModeRedirect); err != nil {
				log.Printf("[kwik] warning: redirect auto_firewall skipped: %v", err)
			}
		case "tproxy":
			srv := inbound.NewTProxyServer(in.Listen, in.Network, e.dialTCPTarget, e.openUDP)
			srv.SetSniff(in.Sniff)
			addr, err := srv.Listen()
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			e.mu.Lock()
			e.closers = append(e.closers, srv)
			e.mu.Unlock()
			log.Printf("[kwik] tproxy inbound %q (%s) listening on %s", in.Tag, in.Network, addr)
			bound[in.Tag] = addr
			if err := e.maybeApplyFirewall(in, addr, fw.ModeTProxy); err != nil {
				log.Printf("[kwik] warning: tproxy auto_firewall skipped: %v", err)
			}
		case "tun":
			dev, err := tun.OpenTUNWithOptions(tun.TUNOptions{
				Name:    in.InterfaceName,
				MTU:     in.MTU,
				VNetHdr: in.VNetHdr,
			})
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			if in.Inet4Address != "" || in.Inet6Address != "" {
				if err := tun.ConfigureInterfaceWithOptions(tun.RouteOptions{
					Name:         dev.Name(),
					CIDR:         in.Inet4Address,
					CIDR6:        in.Inet6Address,
					MTU:          in.MTU,
					AutoRoute:    in.AutoRoute,
					RoutingMark:  e.cfg.Route.RoutingMark,
					RouteTable:   in.RouteTable,
					ExcludeCIDRs: in.ExcludeCIDRs,
				}); err != nil {
					_ = dev.Close()
					_ = e.Close()
					return nil, err
				}
			}
			addr, err := e.StartTUNWithDevice(in, dev)
			if err != nil {
				_ = dev.Close()
				_ = e.Close()
				return nil, err
			}
			bound[in.Tag] = addr
		default:
			_ = e.Close()
			return nil, fmt.Errorf("unsupported inbound type %q", in.Type)
		}
	}
	if e.cfg.AgentSandbox != nil && e.cfg.AgentSandbox.Enabled {
		sb := newAgentSandbox(e.cfg.AgentSandbox, e)
		addr, err := sb.Start()
		if err != nil {
			_ = e.Close()
			return nil, fmt.Errorf("agent_sandbox: %w", err)
		}
		e.mu.Lock()
		e.sandbox = sb
		e.closers = append(e.closers, sb)
		e.mu.Unlock()
		log.Printf("[kwik] AI agent sandbox listening on %s (block_private=%v)", addr, e.cfg.AgentSandbox.ShouldBlockPrivate())
		bound["sandbox"] = addr
	}
	if e.cfg.Kwikr != nil && e.cfg.Kwikr.Enabled {
		addr, err := e.startKwikr(e.cfg.Kwikr)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		bound["kwikr"] = addr
	}
	if e.cfg.Gateway != nil && e.cfg.Gateway.Enabled {
		addr, err := e.startGateway(e.cfg.Gateway)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		bound["gateway_dns"] = addr
	}
	e.startReloadLoops()
	if e.cfg.APIListen != "" {
		addr, err := e.startControlAPI(e.cfg.APIListen)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		bound["api"] = addr
	}
	if e.cfg.Controller != nil && e.cfg.Controller.ExternalController != "" && e.cfg.Controller.ExternalController != e.cfg.APIListen {
		addr, err := e.startControlAPIWithSecret(e.cfg.Controller.ExternalController, e.cfg.Controller.Secret)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		bound["controller"] = addr
	}
	return bound, nil
}

// ProbeResult reports latency, HTTP status, and an optional body snippet from an outbound probe.
type ProbeResult struct {
	OK        bool   `json:"ok"`
	Outbound  string `json:"outbound"`
	URL       string `json:"url"`
	Status    int    `json:"status,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Body      string `json:"body,omitempty"`
	Error     string `json:"error,omitempty"`
}

// MatchRoute exposes route evaluation for CLI testing and the control API.
func (e *Engine) MatchRoute(host string, port uint16, network, protocol string) string {
	return e.rt.Load().MatchMeta(ruleset.MatchMeta{
		Host:     host,
		Port:     port,
		Network:  network,
		Protocol: protocol,
	})
}

// OutboundMode returns the active runtime global outbound mode ("rule", "global", "direct", or custom).
func (e *Engine) OutboundMode() string {
	if v, ok := e.activeOutboundMode.Load().(string); ok && v != "" {
		return v
	}
	return "rule"
}

// OutboundModes returns the ordered list of available outbound modes (built-in + configured + rule-referenced).
func (e *Engine) OutboundModes() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(m string) {
		m = strings.TrimSpace(m)
		if m == "" {
			return
		}
		k := strings.ToLower(m)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, m)
	}
	for _, b := range []string{"rule", "global", "direct"} {
		add(b)
	}
	for _, m := range e.cfg.Route.OutboundModes {
		add(m)
	}
	for _, r := range e.cfg.Route.Rules {
		for _, m := range r.OutboundMode {
			add(m)
		}
	}
	add(e.OutboundMode())
	return out
}

// SetOutboundMode switches the active runtime outbound mode and broadcasts an SSE event.
func (e *Engine) SetOutboundMode(mode string) error {
	m := strings.TrimSpace(mode)
	if m == "" {
		return errors.New("outbound mode cannot be empty")
	}
	for _, cand := range e.OutboundModes() {
		if strings.EqualFold(cand, m) {
			m = cand
			break
		}
	}
	e.activeOutboundMode.Store(m)
	if e.tracker != nil {
		e.tracker.Publish(TrackerEvent{Type: "mode", Data: map[string]any{"mode": m, "modes": e.OutboundModes()}})
	}
	return nil
}

func (e *Engine) resolveRoute(meta ruleset.MatchMeta) router.ExplainResult {
	mode := e.OutboundMode()
	meta.OutboundMode = mode
	rt := e.rt.Load()
	exp := rt.ExplainMeta(meta)
	low := strings.ToLower(mode)
	switch low {
	case "rule":
		return exp
	case "direct":
		if exp.Matched && strings.Contains(exp.RuleSummary, "outbound_mode=") {
			return exp
		}
		return router.ExplainResult{Outbound: "direct", Matched: true, RuleIndex: -1, RuleSummary: "mode:direct"}
	case "global":
		if exp.Matched && strings.Contains(exp.RuleSummary, "outbound_mode=") {
			return exp
		}
		target := e.cfg.Route.Final
		if target == "" {
			target = "direct"
		}
		return router.ExplainResult{Outbound: target, Matched: true, RuleIndex: -1, RuleSummary: "mode:global"}
	default:
		if exp.Matched {
			return exp
		}
		for _, o := range e.cfg.Outbounds {
			if strings.EqualFold(o.Tag, mode) {
				return router.ExplainResult{Outbound: o.Tag, Matched: true, RuleIndex: -1, RuleSummary: "mode:" + mode}
			}
		}
		return exp
	}
}

func (e *Engine) maybeApplyFirewall(in config.Inbound, boundAddr string, mode fw.Mode) error {
	af := strings.ToLower(strings.TrimSpace(in.AutoFirewall))
	if af == "none" {
		return nil
	}
	_, portStr, err := net.SplitHostPort(boundAddr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return fmt.Errorf("invalid bound port in %q", boundAddr)
	}
	be := fw.BackendAuto
	if af != "" {
		be = fw.Backend(af)
	}
	mgr, err := fw.Apply(fw.Options{
		Backend:      be,
		Mode:         mode,
		Port:         port,
		Network:      in.Network,
		RoutingMark:  e.cfg.Route.RoutingMark,
		TProxyMark:   in.TProxyMark,
		RouteTable:   in.RouteTable,
		ExcludeCIDRs: in.ExcludeCIDRs,
		EnableIPv6:   in.ShouldEnableIPv6(),
	})
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.fwManagers = append(e.fwManagers, mgr)
	e.closers = append(e.closers, mgr)
	e.mu.Unlock()
	return nil
}

// ExplainRoute implements mcp.Backend and returns structured routing match details.
func (e *Engine) ExplainRoute(host string, port uint16, network, protocol string) any {
	exp := e.resolveRoute(ruleset.MatchMeta{
		Host:     host,
		Port:     port,
		Network:  network,
		Protocol: protocol,
	})
	return map[string]any{
		"host":         host,
		"port":         port,
		"network":      network,
		"protocol":     protocol,
		"outbound":     exp.Outbound,
		"matched":      exp.Matched,
		"rule_index":   exp.RuleIndex,
		"rule_summary": exp.RuleSummary,
		"rule_set":     exp.RuleSet,
	}
}

// ConnectionsJSON implements mcp.Backend.
func (e *Engine) ConnectionsJSON() any {
	return e.tracker.Snapshot()
}

// ReloadRulesJSON implements mcp.Backend.
func (e *Engine) ReloadRulesJSON(ctx context.Context) (any, error) {
	return e.ReloadRules(ctx)
}

// HealthJSON implements mcp.Backend and returns runtime status, groups, sandbox, and TUN stats.
func (e *Engine) HealthJSON() any {
	ins := make([]string, 0, len(e.cfg.Inbounds))
	for _, in := range e.cfg.Inbounds {
		ins = append(ins, in.Tag)
	}
	outs := make([]string, 0, len(e.cfg.Outbounds))
	for _, o := range e.cfg.Outbounds {
		outs = append(outs, o.Tag)
	}
	groupStats := make([]GroupStatus, 0, len(e.groups))
	for _, g := range e.groups {
		groupStats = append(groupStats, g.Snapshot())
	}
	e.mu.Lock()
	var tunStats []tun.TUNStats
	for _, st := range e.tunStacks {
		tunStats = append(tunStats, st.Stats())
	}
	sbActive := e.sandbox != nil
	kwikrEnabled := e.ktpSrv != nil
	kwikrListen := ""
	if e.cfg.Kwikr != nil && e.cfg.Kwikr.Enabled {
		kwikrListen = e.cfg.Kwikr.Listen
	}
	var fwStatuses []fw.Status
	for _, fm := range e.fwManagers {
		fwStatuses = append(fwStatuses, fm.Status())
	}
	ebpfSt := e.ebpfMgr.Status()
	dhcpActive := e.dhcpSrv != nil
	e.mu.Unlock()
	activeConns, totalConns, upBytes, downBytes := e.tracker.Totals()
	return map[string]any{
		"ok":                 true,
		"version":            kwikVersion,
		"mode":               e.cfg.Mode,
		"outbound_mode":      e.OutboundMode(),
		"outbound_modes":     e.OutboundModes(),
		"uptime_sec":         int64(time.Since(e.startedAt).Seconds()),
		"inbounds":           ins,
		"outbounds":          outs,
		"groups":             groupStats,
		"tun_stats":          tunStats,
		"sandbox_active":     sbActive,
		"gateway_active":     e.gatewayActive.Load(),
		"dhcp_active":        dhcpActive,
		"firewall":           fwStatuses,
		"ebpf":               ebpfSt,
		"reload_count":       e.reloadCount.Load(),
		"reload":             e.reloadStatusMap(),
		"active_connections": activeConns,
		"total_connections":  totalConns,
		"total_up_bytes":     upBytes,
		"total_down_bytes":   downBytes,
		"mitm_enabled":       e.mitm != nil && e.mitm.Enabled(),
		"mitm_captures":      func() int { if e.mitm == nil { return 0 }; return len(e.mitm.Captures(0)) }(),
		"dlp_enabled":        e.dlp != nil && e.dlp.Enabled(),
		"llm_enabled":        e.llm != nil && e.llm.Enabled(),
		"kwikr_enabled":      kwikrEnabled,
		"kwikr_listen":       kwikrListen,
	}
}

// LLMStatsJSON implements mcp.Backend and summarizes LLM, DLP, and Cassette state.
func (e *Engine) LLMStatsJSON() any {
	var cas mitm.CassetteStatus
	if e.mitm != nil {
		cas = e.mitm.Cassette().Status()
	} else {
		cas = mitm.CassetteStatus{Mode: mitm.CassetteOff}
	}
	var pendingCount int
	e.mu.Lock()
	if e.sandbox != nil {
		pendingCount = len(e.sandbox.PendingApprovals())
	}
	e.mu.Unlock()
	return map[string]any{
		"ok":               true,
		"llm":              e.llm.Stats(),
		"dlp":              e.dlp.Stats(),
		"cassette":         cas,
		"pending_approvals": pendingCount,
	}
}

// ProbeJSON implements mcp.Backend.
func (e *Engine) ProbeJSON(ctx context.Context, outbound, probeURL string) any {
	return e.ProbeOutbound(ctx, outbound, probeURL)
}

// SelectOutbound switches the active member of an outbound group.
func (e *Engine) SelectOutbound(groupTag, member string) error {
	g, ok := e.groups[groupTag]
	if !ok {
		return fmt.Errorf("outbound group %q not found", groupTag)
	}
	if err := g.Select(member); err != nil {
		return err
	}
	if g.InterruptExistConnections {
		e.tracker.KillByOutbound(groupTag)
		e.tracker.KillByOutbound(member)
	}
	if e.cacheStore != nil && e.cfg.CacheFile != nil && e.cfg.CacheFile.ShouldStoreSelected() {
		e.cacheStore.SetSelected(groupTag, member)
		go func() { _ = e.cacheStore.Flush(false) }()
	}
	return nil
}

// CompileNLRule implements mcp.Backend.
func (e *Engine) CompileNLRule(intent string) (any, error) {
	return nlrule.Compile(intent)
}

// SandboxAuditJSON implements mcp.Backend.
func (e *Engine) SandboxAuditJSON(limit int) any {
	e.mu.Lock()
	sb := e.sandbox
	e.mu.Unlock()
	if sb == nil {
		return []SandboxAuditEvent{}
	}
	res := sb.Audit(limit)
	if res == nil {
		return []SandboxAuditEvent{}
	}
	return res
}

// DoctorJSON implements mcp.Backend and runs end-to-end diagnostics for host:port
// (route match, DNS lookup latency, sandbox verdict, and outbound TCP dial probe).
func (e *Engine) DoctorJSON(ctx context.Context, host string, port uint16) any {
	host = strings.TrimSpace(host)
	if port == 0 {
		port = 443
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	exp := e.resolveRoute(ruleset.MatchMeta{
		Host:    host,
		Port:    port,
		Network: "tcp",
	})
	route := map[string]any{
		"outbound":     exp.Outbound,
		"matched":      exp.Matched,
		"rule_index":   exp.RuleIndex,
		"rule_summary": exp.RuleSummary,
		"rule_set":     exp.RuleSet,
	}

	var ips []string
	var dnsMS int64
	if host != "" {
		if addr, err := netip.ParseAddr(host); err == nil {
			ips = []string{addr.String()}
		} else {
			dCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			dnsStart := time.Now()
			resolved, lerr := net.DefaultResolver.LookupNetIP(dCtx, "ip", host)
			dnsMS = time.Since(dnsStart).Milliseconds()
			cancel()
			if lerr == nil {
				for _, ip := range resolved {
					ips = append(ips, ip.String())
				}
			}
		}
	}

	e.mu.Lock()
	sb := e.sandbox
	e.mu.Unlock()
	sbInfo := map[string]any{"enabled": false}
	if sb != nil {
		allowed, reason := sb.CheckTarget(ctx, target)
		sbInfo = map[string]any{
			"enabled": true,
			"allowed": allowed,
			"reason":  reason,
		}
	}

	var dialMS int64
	dialOK := false
	diagnosis := "ok"
	if exp.Outbound == "block" {
		diagnosis = "blocked_by_route"
	} else if sb != nil && sbInfo["allowed"] == false {
		diagnosis = fmt.Sprintf("blocked_by_sandbox: %v", sbInfo["reason"])
	} else if host != "" {
		pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		dialStart := time.Now()
		conn, err := e.dialOutboundTag(pCtx, exp.Outbound, target)
		dialMS = time.Since(dialStart).Milliseconds()
		cancel()
		if err != nil {
			diagnosis = "dial_failed: " + err.Error()
		} else {
			dialOK = true
			_ = conn.Close()
		}
	}

	out := map[string]any{
		"ok":                dialOK,
		"host":              host,
		"port":              port,
		"outbound_mode":     e.OutboundMode(),
		"route":             route,
		"dns_ms":            dnsMS,
		"ips":               ips,
		"sandbox":           sbInfo,
		"dial_ms":           dialMS,
		"dial_ok":           dialOK,
		"diagnosis":         diagnosis,
		"security_warnings": e.securityWarnings(),
	}
	if e.dnsSrv != nil {
		out["dns_stats"] = e.dnsSrv.Stats()
	}
	return out
}

func (e *Engine) dialOutboundTag(ctx context.Context, tag, target string) (io.ReadWriteCloser, error) {
	return e.dialOutboundTagDepth(ctx, tag, target, 0)
}

func (e *Engine) dialOutboundTagDepth(ctx context.Context, tag, target string, depth int) (io.ReadWriteCloser, error) {
	if depth > 4 {
		return nil, fmt.Errorf("outbound group recursion limit exceeded at %q", tag)
	}
	if g, ok := e.groups[tag]; ok {
		host := target
		var port uint16
		if h, pStr, err := net.SplitHostPort(target); err == nil {
			host = h
			if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 && p <= 65535 {
				port = uint16(p)
			}
		}
		profile := ClassifyProfile(host, port)
		cands := g.SelectForProfile(host, profile)
		var lastErr error
		for _, member := range cands {
			start := time.Now()
			conn, err := e.dialOutboundTagDepth(ctx, member, target, depth+1)
			if err == nil {
				g.RecordResultForProfile(member, profile, true, time.Since(start).Milliseconds())
				g.PinHost(host, member)
				return conn, nil
			}
			g.RecordResultForProfile(member, profile, false, 0)
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("group %q has no healthy members", tag)
		}
		return nil, lastErr
	}
	out, ok := e.findOutbound(tag)
	if !ok {
		if tag == "block" {
			return nil, fmt.Errorf("blocked by rule: %s", target)
		}
		return outbound.NewDialer(8*time.Second).DialContext(ctx, "tcp", target)
	}
	switch out.Type {
	case "block":
		return nil, fmt.Errorf("blocked by outbound %q: %s", out.Tag, target)
	case "direct":
		return outbound.NewDialer(8*time.Second).DialContext(ctx, "tcp", target)
	case "kpp":
		sess, err := e.getOrDialKPP(out)
		if err != nil {
			return nil, err
		}
		return sess.OpenTCP(target)
	case "ss", "shadowsocks", "anytls", "tuic", "hysteria2", "hy2", "ktp", "ktp-exit",
		"vless", "trojan", "wireguard", "wg", "masque", "naive", "ssh", "socks", "socks5", "http", "https":
		ob, ok := e.outbounds[out.Tag]
		if !ok {
			return nil, fmt.Errorf("outbound %q not initialized", out.Tag)
		}
		return ob.DialTCP(ctx, target)
	default:
		return nil, fmt.Errorf("unsupported outbound type %q", out.Type)
	}
}

// ProbeOutbound performs an end-to-end HTTP(S) GET through the named outbound and measures latency.
func (e *Engine) ProbeOutbound(ctx context.Context, tag, probeURL string) ProbeResult {
	if probeURL == "" {
		probeURL = "http://cp.cloudflare.com/generate_204"
	}
	if tag == "" {
		tag = e.cfg.Route.Final
		if tag == "" {
			for _, o := range e.cfg.Outbounds {
				if o.Type != "direct" && o.Type != "block" {
					tag = o.Tag
					break
				}
			}
		}
	}
	res := ProbeResult{Outbound: tag, URL: probeURL}
	u, err := url.Parse(probeURL)
	if err != nil || u.Host == "" {
		res.Error = fmt.Sprintf("invalid probe url %q", probeURL)
		return res
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		res.Error = "probe url must be http or https"
		return res
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	target := net.JoinHostPort(host, port)
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	start := time.Now()
	raw, err := e.dialOutboundTag(ctx, tag, target)
	if err != nil {
		res.LatencyMS = time.Since(start).Milliseconds()
		res.Error = err.Error()
		return res
	}
	defer raw.Close()

	var rw io.ReadWriter = raw
	if scheme == "https" {
		nc, ok := raw.(net.Conn)
		if !ok {
			nc = &rwcNetConnAdapter{ReadWriteCloser: raw}
		}
		tc := tls.Client(nc, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
		if err := tc.HandshakeContext(ctx); err != nil {
			res.LatencyMS = time.Since(start).Milliseconds()
			res.Error = "tls handshake: " + err.Error()
			return res
		}
		rw = tc
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: kwik-probe/0.4\r\nConnection: close\r\n\r\n", path, u.Host)
	if _, err := io.WriteString(rw, req); err != nil {
		res.LatencyMS = time.Since(start).Milliseconds()
		res.Error = err.Error()
		return res
	}
	data, err := io.ReadAll(io.LimitReader(rw, 16384))
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil && len(data) == 0 {
		res.Error = err.Error()
		return res
	}
	rawStr := string(data)
	head, body, hasBody := strings.Cut(rawStr, "\r\n\r\n")
	if !hasBody {
		head = rawStr
	}
	if nl := strings.IndexByte(head, '\n'); nl >= 0 {
		head = head[:nl]
	}
	parts := strings.Fields(head)
	if len(parts) >= 2 {
		if code, cerr := strconv.Atoi(parts[1]); cerr == nil {
			res.Status = code
		}
	}
	res.Body = strings.TrimSpace(body)
	if len(res.Body) > 256 {
		res.Body = res.Body[:256]
	}
	res.OK = res.Status >= 200 && res.Status < 400
	if !res.OK && res.Error == "" {
		res.Error = fmt.Sprintf("unexpected HTTP status line: %q", strings.TrimSpace(head))
	}
	return res
}

type apiServerCloser struct {
	srv *http.Server
}

func (a apiServerCloser) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return a.srv.Shutdown(ctx)
}

func (e *Engine) startControlAPI(listen string) (string, error) {
	return e.startControlAPIWithSecret(listen, e.cfg.APIAuthSecret)
}

func (e *Engine) startControlAPIWithSecret(listen, secret string) (string, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return "", fmt.Errorf("api listen %s: %w", listen, err)
	}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, e.HealthJSON())
	})
	mux.HandleFunc("/match", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		host := strings.TrimSpace(q.Get("host"))
		var port uint16
		if p, perr := strconv.Atoi(q.Get("port")); perr == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		netw := q.Get("net")
		if netw == "" {
			netw = "tcp"
		}
		proto := q.Get("proto")
		writeJSON(w, http.StatusOK, e.ExplainRoute(host, port, netw, proto))
	})
	mux.HandleFunc("/explain", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		host := strings.TrimSpace(q.Get("host"))
		var port uint16
		if p, perr := strconv.Atoi(q.Get("port")); perr == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		netw := q.Get("net")
		if netw == "" {
			netw = "tcp"
		}
		proto := q.Get("proto")
		writeJSON(w, http.StatusOK, e.ExplainRoute(host, port, netw, proto))
	})
	mux.HandleFunc("/select", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		var req struct {
			Group    string `json:"group"`
			Outbound string `json:"outbound"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if err := e.SelectOutbound(req.Group, req.Outbound); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "group": req.Group, "outbound": req.Outbound})
	})
	mux.HandleFunc("/nl-rule", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		var req struct {
			Intent string `json:"intent"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		res, err := nlrule.Compile(req.Intent)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/sandbox/audit", func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if lStr := r.URL.Query().Get("limit"); lStr != "" {
			if v, err := strconv.Atoi(lStr); err == nil && v > 0 {
				limit = v
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": e.SandboxAuditJSON(limit)})
	})
	mux.HandleFunc("/sandbox/grants", func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		sb := e.sandbox
		e.mu.Unlock()
		if sb == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": false, "grants": []SandboxGrant{}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": true, "grants": sb.ActiveGrants()})
	})
	mux.HandleFunc("/sandbox/grant", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		e.mu.Lock()
		sb := e.sandbox
		e.mu.Unlock()
		if sb == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "agent_sandbox is not enabled"})
			return
		}
		var req struct {
			Domain string `json:"domain"`
			TTLSec int    `json:"ttl_sec"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.Domain) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "domain required"})
			return
		}
		ttl := time.Duration(req.TTLSec) * time.Second
		g := sb.GrantDomain(req.Domain, ttl)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "grant": g, "grants": sb.ActiveGrants()})
	})
	mux.HandleFunc("/sandbox/approvals", func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		sb := e.sandbox
		e.mu.Unlock()
		if sb == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": false, "approvals": []ApprovalTicket{}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": true, "hitl_enabled": sb.cfg.HITLEnabled, "approvals": sb.PendingApprovals()})
	})
	mux.HandleFunc("/sandbox/decide", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		e.mu.Lock()
		sb := e.sandbox
		e.mu.Unlock()
		if sb == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "agent_sandbox is not enabled"})
			return
		}
		var req struct {
			ID       string `json:"id"`
			Decision string `json:"decision"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "id and decision required"})
			return
		}
		t, err := sb.DecideApproval(req.ID, req.Decision)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": t})
	})
	mux.HandleFunc("/sandbox/approvals/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		e.mu.Lock()
		sb := e.sandbox
		e.mu.Unlock()
		if sb == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "agent_sandbox is not enabled"})
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/sandbox/approvals/")
		id, _, _ := strings.Cut(rest, "/")
		var req struct {
			Decision string `json:"decision"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "id and decision required"})
			return
		}
		t, err := sb.DecideApproval(id, req.Decision)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": t})
	})
	mux.HandleFunc("/dlp/stats", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stats": e.dlp.Stats(), "top_rules": e.dlp.TopRules(10)})
	})
	mux.HandleFunc("/dlp/events", func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if lStr := r.URL.Query().Get("limit"); lStr != "" {
			if v, err := strconv.Atoi(lStr); err == nil && v > 0 {
				limit = v
			}
		}
		evs := e.dlp.Events(limit)
		if evs == nil {
			evs = []dlp.Event{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": evs})
	})
	mux.HandleFunc("/llm/stats", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stats": e.llm.Stats()})
	})
	mux.HandleFunc("/llm/calls", func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if lStr := r.URL.Query().Get("limit"); lStr != "" {
			if v, err := strconv.Atoi(lStr); err == nil && v > 0 {
				limit = v
			}
		}
		calls := e.llm.Calls(limit)
		if calls == nil {
			calls = []llm.Call{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "calls": calls})
	})
	mux.HandleFunc("/config/evolve", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		var req EvolveRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		res, err := e.EvolveConfig(r.Context(), req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, res)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/config/format", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		var req struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		formatted, err := config.FormatJSONC([]byte(req.Content))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "content": string(formatted)})
	})
	mux.HandleFunc("/config/validate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		var req struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		res := config.ValidateJSONCWithDiag([]byte(req.Content))
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/doctor/system", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		writeJSON(w, http.StatusOK, e.SystemDoctorJSON(ctx))
	})
	mux.HandleFunc("/doctor", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("system") == "1" || strings.EqualFold(q.Get("system"), "true") {
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			writeJSON(w, http.StatusOK, e.SystemDoctorJSON(ctx))
			return
		}
		host := strings.TrimSpace(q.Get("host"))
		var port uint16 = 443
		if p, perr := strconv.Atoi(q.Get("port")); perr == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		writeJSON(w, http.StatusOK, e.DoctorJSON(ctx, host, port))
	})
	mux.HandleFunc("/subscriptions", func(w http.ResponseWriter, _ *http.Request) {
		if e.subMgr == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subscriptions": []sub.FeedStatus{}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subscriptions": e.subMgr.Status()})
	})
	mux.HandleFunc("/subscriptions/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		if e.subMgr == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subscriptions": []sub.FeedStatus{}})
			return
		}
		targetTag := strings.TrimSpace(r.URL.Query().Get("tag"))
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		var errs []string
		refreshed := 0
		appliedNodes := 0
		for _, f := range e.subMgr.Status() {
			if targetTag != "" && f.Tag != targetTag {
				continue
			}
			refreshed++
			obs, err := e.subMgr.Refresh(ctx, f.Tag)
			if err != nil {
				errs = append(errs, f.Tag+": "+err.Error())
				continue
			}
			appliedNodes += e.applySubscriptionNodes(f.GroupTag, obs)
		}
		if targetTag != "" && refreshed == 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "subscription not found: " + targetTag})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            len(errs) == 0,
			"refreshed":     refreshed,
			"applied_nodes": appliedNodes,
			"errors":        errs,
			"subscriptions": e.subMgr.Status(),
		})
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, e.tracker.Snapshot())
	})
	mux.HandleFunc("/connections/kill", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.ID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "id required"})
			return
		}
		n := e.tracker.Kill(req.ID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "killed": n, "id": req.ID})
	})
	mux.HandleFunc("/connections/", func(w http.ResponseWriter, r *http.Request) {
		if e.handleConnSubpath(w, r, writeJSON) {
			return
		}
		if r.Method != http.MethodDelete && r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "DELETE required"})
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/connections/")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "connection id required"})
			return
		}
		n := e.tracker.Kill(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "killed": n, "id": id})
	})
	mux.HandleFunc("/requests", func(w http.ResponseWriter, r *http.Request) {
		limit := 100
		if lStr := r.URL.Query().Get("limit"); lStr != "" {
			if v, err := strconv.Atoi(lStr); err == nil && v > 0 {
				limit = v
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "requests": e.tracker.RecentRequests(limit)})
	})
	mux.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		res, err := e.ReloadRules(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, res)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/gateway", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, e.GatewayStatus())
			return
		}
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		st, err := e.SetGatewayEnabled(req.Enabled)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("/mode", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": e.OutboundMode(), "modes": e.OutboundModes()})
			return
		}
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
			return
		}
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if err := e.SetOutboundMode(req.Mode); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": e.OutboundMode(), "modes": e.OutboundModes()})
	})
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			var patch struct {
				Mode     string `json:"mode"`
				LogLevel string `json:"log-level"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&patch); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
				return
			}
			if strings.TrimSpace(patch.Mode) != "" {
				if err := e.SetOutboundMode(patch.Mode); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
					return
				}
			}
			if strings.TrimSpace(patch.LogLevel) != "" {
				e.mu.Lock()
				e.cfg.LogLevel = strings.ToLower(strings.TrimSpace(patch.LogLevel))
				e.mu.Unlock()
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":      e.OutboundMode(),
			"mode-list": e.OutboundModes(),
			"allow-lan": e.cfg.Gateway != nil && e.cfg.Gateway.AllowLAN,
			"log-level": e.cfg.LogLevel,
			"gateway":   e.gatewayActive.Load(),
		})
	})
	mux.HandleFunc("/ebpf/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, e.ebpfMgr.Status())
	})
	mux.HandleFunc("/firewall/status", func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		fwStatuses := make([]fw.Status, 0, len(e.fwManagers))
		for _, fm := range e.fwManagers {
			fwStatuses = append(fwStatuses, fm.Status())
		}
		e.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "managers": fwStatuses})
	})
	mux.HandleFunc("/ktp/status", func(w http.ResponseWriter, _ *http.Request) {
		e.mu.Lock()
		srv := e.ktpSrv
		e.mu.Unlock()
		if srv == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": false})
			return
		}
		snap := srv.StatusSnapshot()
		snap["enabled"] = true
		writeJSON(w, http.StatusOK, snap)
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		activeConns, totalConns, upBytes, downBytes := e.tracker.Totals()
		var tunTCP, tunUDP int
		var tunDNS, tunIPv6, tunDropIPv6 uint64
		e.mu.Lock()
		for _, st := range e.tunStacks {
			ts := st.Stats()
			tunTCP += ts.ActiveTCP
			tunUDP += ts.ActiveUDP
			tunDNS += ts.DNSQueries
			tunIPv6 += ts.IPv6Packets
			tunDropIPv6 += ts.DroppedIPv6
		}
		sb := e.sandbox
		e.mu.Unlock()
		sbCount := 0
		if sb != nil {
			sbCount = len(sb.Audit(200))
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		dlpSt := e.dlp.Stats()
		llmSt := e.llm.Stats()
		_, _ = fmt.Fprintf(w,
			"# HELP kwik_connections_active Current active proxied connections.\n# TYPE kwik_connections_active gauge\nkwik_connections_active %d\n"+
				"# HELP kwik_connections_total Total connections observed since start.\n# TYPE kwik_connections_total counter\nkwik_connections_total %d\n"+
				"# HELP kwik_bytes_tx_total Total upstream bytes written.\n# TYPE kwik_bytes_tx_total counter\nkwik_bytes_tx_total %d\n"+
				"# HELP kwik_bytes_rx_total Total downstream bytes read.\n# TYPE kwik_bytes_rx_total counter\nkwik_bytes_rx_total %d\n"+
				"# HELP kwik_tun_active_tcp Active userspace TUN TCP flows.\n# TYPE kwik_tun_active_tcp gauge\nkwik_tun_active_tcp %d\n"+
				"# HELP kwik_tun_active_udp Active userspace TUN UDP NAT sessions.\n# TYPE kwik_tun_active_udp gauge\nkwik_tun_active_udp %d\n"+
				"# HELP kwik_tun_dns_queries_total DNS queries intercepted by TUN stack.\n# TYPE kwik_tun_dns_queries_total counter\nkwik_tun_dns_queries_total %d\n"+
				"# HELP kwik_tun_ipv6_packets_total IPv6 packets handled by TUN stack.\n# TYPE kwik_tun_ipv6_packets_total counter\nkwik_tun_ipv6_packets_total %d\n"+
				"# HELP kwik_tun_dropped_ipv6_total Non-TCP/UDP or malformed IPv6 packets dropped.\n# TYPE kwik_tun_dropped_ipv6_total counter\nkwik_tun_dropped_ipv6_total %d\n"+
				"# HELP kwik_sandbox_events_total Recent AI Agent Sandbox audit events retained.\n# TYPE kwik_sandbox_events_total gauge\nkwik_sandbox_events_total %d\n"+
				"# HELP kwik_dlp_hits_total Total DLP secret/PII matches observed.\n# TYPE kwik_dlp_hits_total counter\nkwik_dlp_hits_total %d\n"+
				"# HELP kwik_llm_requests_total Total LLM API requests observed.\n# TYPE kwik_llm_requests_total counter\nkwik_llm_requests_total %d\n"+
				"# HELP kwik_llm_tokens_total Total LLM prompt and completion tokens observed.\n# TYPE kwik_llm_tokens_total counter\nkwik_llm_tokens_total %d\n"+
				"# HELP kwik_llm_cost_usd_total Estimated cumulative LLM API cost in USD.\n# TYPE kwik_llm_cost_usd_total counter\nkwik_llm_cost_usd_total %.6f\n"+
				"# HELP kwik_rule_reloads_total Total atomic rule reloads executed.\n# TYPE kwik_rule_reloads_total counter\nkwik_rule_reloads_total %d\n"+
				"# HELP kwik_uptime_seconds Engine uptime in seconds.\n# TYPE kwik_uptime_seconds gauge\nkwik_uptime_seconds %d\n",
			activeConns, totalConns, upBytes, downBytes,
			tunTCP, tunUDP, tunDNS, tunIPv6, tunDropIPv6,
			sbCount, dlpSt.Hits, llmSt.Requests, llmSt.TotalTokens, llmSt.EstimatedCostUSD,
			e.reloadCount.Load(), int64(time.Since(e.startedAt).Seconds()),
		)
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		emit := func(evt TrackerEvent) {
			b, err := json.Marshal(evt.Data)
			if err != nil {
				return
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", evt.Type, b)
			flusher.Flush()
		}
		emit(TrackerEvent{Type: "metrics", Data: e.HealthJSON()})

		ch, unsub := e.tracker.Subscribe()
		defer unsub()
		tk := time.NewTicker(1 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-e.stopCh:
				return
			case evt, ok := <-ch:
				if !ok {
					return
				}
				emit(evt)
			case <-tk.C:
				emit(TrackerEvent{Type: "metrics", Data: e.HealthJSON()})
			}
		}
	})
	mux.HandleFunc("/mcp", mcp.NewServer(e).ServeHTTP)
	mux.HandleFunc("/mitm/status", func(w http.ResponseWriter, _ *http.Request) {
		if e.mitm == nil {
			writeJSON(w, http.StatusOK, map[string]any{"configured": false, "enabled": false})
			return
		}
		st := e.mitm.Status()
		st["configured"] = true
		writeJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("/mitm/ca.crt", func(w http.ResponseWriter, _ *http.Request) {
		if e.mitm == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "mitm not configured"})
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="kwik-ca.crt"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(e.mitm.CertPEM())
	})
	mux.HandleFunc("/mitm/captures", func(w http.ResponseWriter, r *http.Request) {
		if e.mitm == nil {
			writeJSON(w, http.StatusOK, map[string]any{"captures": []any{}})
			return
		}
		if r.Method == http.MethodDelete {
			e.mitm.ClearCaptures()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		limit := 100
		if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
			limit = l
		}
		writeJSON(w, http.StatusOK, map[string]any{"captures": e.mitm.Captures(limit)})
	})
	mux.HandleFunc("/mitm/toggle", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		if e.mitm == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "mitm not configured"})
			return
		}
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		e.mitm.SetEnabled(body.Enabled)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": e.mitm.Enabled()})
	})
	mux.HandleFunc("/mitm/cassette", func(w http.ResponseWriter, _ *http.Request) {
		if e.mitm == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "configured": false, "cassette": mitm.CassetteStatus{Mode: mitm.CassetteOff}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "configured": true, "cassette": e.mitm.Cassette().Status()})
	})
	mux.HandleFunc("/mitm/cassette/record", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		if e.mitm == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "mitm not configured"})
			return
		}
		var req struct {
			Path string `json:"path"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "path required"})
			return
		}
		if err := e.mitm.Cassette().StartRecord(req.Path); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cassette": e.mitm.Cassette().Status()})
	})
	mux.HandleFunc("/mitm/cassette/replay", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		if e.mitm == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "mitm not configured"})
			return
		}
		var req struct {
			Path string `json:"path"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "path required"})
			return
		}
		n, err := e.mitm.Cassette().StartReplay(req.Path)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "loaded": n, "cassette": e.mitm.Cassette().Status()})
	})
	mux.HandleFunc("/mitm/cassette/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		if e.mitm == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "mitm not configured"})
			return
		}
		st, err := e.mitm.Cassette().Stop()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error(), "cassette": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cassette": st})
	})
	mux.HandleFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		res := e.ProbeOutbound(ctx, q.Get("outbound"), q.Get("url"))
		code := http.StatusOK
		if !res.OK {
			code = http.StatusBadGateway
		}
		writeJSON(w, code, res)
	})
	e.registerControllerAPI(mux, writeJSON)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Kwik-Secret")
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		isUIPath := (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			(r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/"))
		if secret != "" && !isUIPath {
			got := r.Header.Get("X-Kwik-Secret")
			if got == "" {
				if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
					got = strings.TrimSpace(auth[7:])
				}
			}
			if got == "" {
				got = r.URL.Query().Get("secret")
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(secret)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	e.mu.Lock()
	e.closers = append(e.closers, apiServerCloser{srv: srv})
	e.mu.Unlock()
	log.Printf("[kwik] control API listening on http://%s", ln.Addr().String())
	return "http://" + ln.Addr().String(), nil
}

// FakeIP returns the Engine's IPv4 Fake-IP pool (if enabled or TUN is configured).
func (e *Engine) FakeIP() *dns.FakeIPPool { return e.fakeIP }

// FakeIP6 returns the Engine's IPv6 Fake-IP pool (if fakeip6_cidr is configured).
func (e *Engine) FakeIP6() *dns.FakeIP6Pool { return e.fakeIP6 }

// StartTUNWithDevice attaches a pure-Go userspace TUN stack to dev (real or PipeDevice).
func (e *Engine) StartTUNWithDevice(in config.Inbound, dev tun.PacketDevice) (string, error) {
	if e.fakeIP == nil {
		pool, err := dns.NewFakeIPPool("198.18.0.0/15")
		if err != nil {
			return "", err
		}
		srv, err := dns.NewServer(dns.Options{
			FakeIP: pool,
			ShouldFake: func(d string) bool {
				tag := e.rt.Load().MatchMeta(ruleset.MatchMeta{Host: d, OutboundMode: e.OutboundMode()})
				return !strings.EqualFold(tag, "direct") && !strings.EqualFold(tag, "block")
			},
		})
		if err != nil {
			return "", err
		}
		e.fakeIP = pool
		e.dnsSrv = srv
	}
	st := tun.NewStack(tun.StackOptions{
		Device:  dev,
		DNS:     e.dnsSrv,
		FakeIP:  e.fakeIP,
		FakeIP6: e.fakeIP6,
		Sniff:   in.Sniff,
		DialTCP: e.dialTCPMeta,
		OpenUDP: e.openUDP,
	})
	st.Start()
	e.mu.Lock()
	e.tunStacks = append(e.tunStacks, st)
	e.closers = append(e.closers, st)
	e.mu.Unlock()
	log.Printf("[kwik] tun inbound %q attached to %s (mtu=%d sniff=%v)", in.Tag, dev.Name(), dev.MTU(), in.Sniff)
	return "tun://" + dev.Name(), nil
}

func (e *Engine) startKwikr(kc *config.KwikrConfig) (string, error) {
	kcfg := ktp.DefaultConfig()
	if kc.Listen != "" {
		kcfg.Listen = kc.Listen
	}
	kcfg.AuthToken = kc.AuthToken
	kcfg.AllowLoopbackTCP = kc.AllowLoopbackTCP
	kcfg.RouteViaKwik = kc.RouteViaKwik
	if len(kc.AllowedTCPCIDRs) > 0 {
		kcfg.AllowedTCPCIDRs = kc.AllowedTCPCIDRs
	}
	kcfg.EdgePeer.Enabled = true
	if kc.Name != "" {
		kcfg.EdgePeer.Name = kc.Name
	}
	if kc.DeviceID != "" {
		kcfg.EdgePeer.DeviceID = kc.DeviceID
	}
	kcfg.EdgePeer.JoinLAN = kc.JoinLAN
	kcfg.EdgePeer.Spaces = kc.Spaces
	kcfg.EdgePeer.DriveDir = kc.DriveDir
	if kc.DriveName != "" {
		kcfg.EdgePeer.DriveName = kc.DriveName
	}
	kcfg.EdgePeer.DriveWritable = kc.DriveWritable
	kcfg.EdgePeer.InboxDir = kc.InboxDir
	kcfg.EdgePeer.AutoAcceptInbox = kc.AutoAcceptInbox
	if kc.ExitNode != nil {
		kcfg.ExitNode = ktp.ExitNodeConfig{
			Enabled:         kc.ExitNode.Enabled,
			AllowLAN:        kc.ExitNode.AllowLAN,
			AllowLoopback:   kc.ExitNode.AllowLoopback,
			AllowedCIDRs:    kc.ExitNode.AllowedCIDRs,
			MaxStreams:      kc.ExitNode.MaxStreams,
			IdleTimeoutSec:  kc.ExitNode.IdleTimeoutSec,
			DirectEnabled:   kc.ExitNode.DirectEnabled,
			DirectUDPListen: kc.ExitNode.DirectUDPListen,
		}
	}
	for _, g := range kc.Grants {
		kcfg.Grants = append(kcfg.Grants, ktp.Grant{
			ID:           g.ID,
			Secret:       g.Secret,
			Scopes:       g.Scopes,
			AllowedCIDRs: g.AllowedCIDRs,
			AllowedPorts: g.AllowedPorts,
			ExpiresAt:    g.ExpiresAt,
		})
	}
	for _, f := range kc.Funnels {
		kcfg.Funnels = append(kcfg.Funnels, ktp.FunnelRule{
			Name:        f.Name,
			Target:      f.Target,
			RequireAuth: f.RequireAuth,
			StripPrefix: f.StripPrefix,
		})
	}
	for _, st := range kc.SSHTargets {
		kcfg.SSHTargets = append(kcfg.SSHTargets, ktp.SSHTarget{
			Name: st.Name,
			Addr: st.Addr,
		})
	}
	for _, wh := range kc.WOLHosts {
		kcfg.WOLHosts = append(kcfg.WOLHosts, ktp.WOLHost{
			Name:      wh.Name,
			MAC:       wh.MAC,
			Broadcast: wh.Broadcast,
			Port:      wh.Port,
			IP:        wh.IP,
		})
	}
	var opts []ktp.Option
	if kc.RouteViaKwik {
		opts = append(opts, ktp.WithDialTCP(func(_ context.Context, addr string) (io.ReadWriteCloser, error) {
			return e.dialTCPTarget(addr)
		}))
	}
	if kc.MCPEnabled {
		opts = append(opts, ktp.WithMCPHandler(mcp.NewServer(e)))
	}
	srv, err := ktp.NewServer(kcfg, opts...)
	if err != nil {
		return "", fmt.Errorf("kwikr init: %w", err)
	}
	addr, err := srv.Start()
	if err != nil {
		_ = srv.Close()
		return "", fmt.Errorf("kwikr listen: %w", err)
	}
	e.mu.Lock()
	e.ktpSrv = srv
	e.closers = append(e.closers, srv)
	e.mu.Unlock()
	log.Printf("[kwik] embedded kwikr (KTP/1) listening on http://%s (node=%q)", addr, kcfg.EdgePeer.Name)
	return "http://" + addr, nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	if e.stopCh != nil {
		close(e.stopCh)
	}
	closers := e.closers
	sessions := make([]tunnelSession, 0, len(e.sessions))
	for _, s := range e.sessions {
		sessions = append(sessions, s)
	}
	e.sessions = make(map[string]tunnelSession)
	outs := make([]outbound.Outbound, 0, len(e.outbounds))
	for _, ob := range e.outbounds {
		outs = append(outs, ob)
	}
	e.outbounds = make(map[string]outbound.Outbound)
	e.mu.Unlock()

	if e.cacheStore != nil {
		if e.cfg.CacheFile != nil && e.cfg.CacheFile.ShouldStoreFakeIP() {
			if e.fakeIP != nil {
				e.cacheStore.SetFakeIP4(e.fakeIP.Export())
			}
			if e.fakeIP6 != nil {
				e.cacheStore.SetFakeIP6(e.fakeIP6.Export())
			}
		}
		_ = e.cacheStore.Flush(true)
	}
	for _, ob := range outs {
		_ = ob.Close()
	}
	for _, s := range sessions {
		_ = s.Close()
	}
	for _, c := range closers {
		_ = c.Close()
	}
	return nil
}

func loadServerCert(in config.Inbound) (tls.Certificate, error) {
	if in.TLSCert != "" && in.TLSKey != "" {
		return tls.LoadX509KeyPair(in.TLSCert, in.TLSKey)
	}
	cn := "kwik.local"
	if len(in.Reality.ServerNames) > 0 {
		cn = in.Reality.ServerNames[0]
	}
	return transport.GenerateEphemeralCert(cn)
}

func (e *Engine) startKPPServer(in config.Inbound) (string, error) {
	psk, err := kpp.ParsePSK(in.PSK)
	if err != nil {
		return "", fmt.Errorf("inbound %q: %w", in.Tag, err)
	}
	cert, err := loadServerCert(in)
	if err != nil {
		return "", fmt.Errorf("inbound %q: load cert: %w", in.Tag, err)
	}
	replay := kpp.NewReplayCache(2 * kpp.ReplayWindow)
	mode := in.Transport
	if mode == "" {
		mode = "tls"
	}

	var boundAddr string

	// Start TCP listener (TLS / REALITY / DUAL)
	if mode == "tls" || mode == "reality" || mode == "dual" {
		if in.Reality.Enabled || mode == "reality" {
			privBytes, err := hex.DecodeString(in.Reality.PrivateKey)
			if err != nil || len(privBytes) != 32 {
				return "", fmt.Errorf("inbound %q: invalid reality.private_key", in.Tag)
			}
			dest := in.Reality.Dest
			if dest == "" {
				dest = in.Fallback
			}
			allowedSIDs := transport.ParseShortIDs(in.Reality.ShortIDs)
			ln, err := net.Listen("tcp", in.Listen)
			if err != nil {
				return "", err
			}
			boundAddr = ln.Addr().String()
			e.mu.Lock()
			e.closers = append(e.closers, ln)
			e.mu.Unlock()
			go func() {
				for {
					raw, err := ln.Accept()
					if err != nil {
						if e.isClosed() {
							return
						}
						continue
					}
					go func(c net.Conn) {
						tlsConn, ok, err := transport.RealityAccept(c, privBytes, allowedSIDs, replay, cert, dest)
						if !ok || err != nil {
							return
						}
						e.handleKPPClient(tlsConn, psk, replay, dest)
					}(raw)
				}
			}()
		} else {
			tlsCfg := &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS13,
				NextProtos:   []string{"h2", "http/1.1"},
			}
			ln, err := tls.Listen("tcp", in.Listen, tlsCfg)
			if err != nil {
				return "", err
			}
			boundAddr = ln.Addr().String()
			e.mu.Lock()
			e.closers = append(e.closers, ln)
			e.mu.Unlock()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						if e.isClosed() {
							return
						}
						continue
					}
					go e.handleKPPClient(conn, psk, replay, in.Fallback)
				}
			}()
		}
	}

	// Start XHTTP (SplitHTTP) HTTP/2 server listener (xhttp / xhttp+tls)
	if mode == "xhttp" || mode == "xhttp+tls" {
		xPath := in.XHTTPPath
		if xPath == "" {
			xPath = "/xhttp"
		}
		handler := transport.NewXHTTPHandler(xPath, func(c net.Conn) {
			done := make(chan struct{})
			nc := &waitCloseConn{Conn: c, done: done}
			go func() {
				e.handleKPPClient(nc, psk, replay, in.Fallback)
			}()
			<-done
		})
		srv := &http.Server{Handler: handler}
		_ = http2.ConfigureServer(srv, &http2.Server{})
		var ln net.Listener
		if mode == "xhttp+tls" {
			tlsCfg := &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS13,
				NextProtos:   []string{"h2"},
			}
			ln, err = tls.Listen("tcp", in.Listen, tlsCfg)
		} else {
			ln, err = net.Listen("tcp", in.Listen)
		}
		if err != nil {
			return "", fmt.Errorf("inbound %q: xhttp listen %s: %w", in.Tag, in.Listen, err)
		}
		boundAddr = ln.Addr().String()
		e.mu.Lock()
		e.closers = append(e.closers, srv, ln)
		e.mu.Unlock()
		go func() {
			_ = srv.Serve(ln)
		}()
	}

	// Start UDP QUIC/H3 listener (QUIC / DUAL)
	if mode == "quic" || mode == "dual" {
		qAddr := in.Listen
		if boundAddr != "" {
			qAddr = boundAddr
		}
		qLn, err := transport.ListenQUIC(qAddr, cert, []string{"h3"})
		if err != nil {
			return "", fmt.Errorf("inbound %q: quic listen %s: %w", in.Tag, qAddr, err)
		}
		if boundAddr == "" {
			boundAddr = qLn.Addr().String()
		}
		e.mu.Lock()
		e.closers = append(e.closers, qLn)
		e.mu.Unlock()
		go func() {
			for {
				qConn, err := qLn.Accept(context.Background())
				if err != nil {
					if e.isClosed() {
						return
					}
					continue
				}
				go e.handleQUICClient(qConn, psk, replay)
			}
		}()
	}

	return boundAddr, nil
}

func (e *Engine) isClosed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}

func (e *Engine) handleQUICClient(qConn quic.Connection, psk []byte, replay *kpp.ReplayCache) {
	qs, err := transport.AcceptQUICSession(context.Background(), qConn, psk, replay)
	if err != nil {
		return
	}
	qs.OnOpenTCP = func(target string, st io.ReadWriteCloser) {
		e.dialTargetTCP(target, st)
	}
	qs.OnOpenUDP = func(u *transport.QUICUDPSession) {
		defer u.Close()
		pc, err := outbound.ListenConfig().ListenPacket(context.Background(), "udp", ":0")
		if err != nil {
			return
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, rAddr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if err := u.SendTo(rAddr.String(), buf[:n]); err != nil {
					return
				}
			}
		}()
		for {
			pkt, err := u.RecvFrom()
			if err != nil {
				return
			}
			ua, err := net.ResolveUDPAddr("udp", pkt.Addr)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(pkt.Data, ua)
		}
	}
	qs.Serve()
}

func (e *Engine) dialTargetTCP(target string, st io.ReadWriteCloser) {
	defer st.Close()
	if e.cfg.Route.Final != "" || len(e.cfg.Route.Rules) > 0 {
		if e.rt.Load().Match(target) == "block" {
			return
		}
	}
	up, err := outbound.NewDialer(8*time.Second).Dial("tcp", target)
	if err != nil {
		return
	}
	defer up.Close()
	pipeBidirectional(st, up)
}

func (e *Engine) handleKPPClient(conn net.Conn, psk []byte, replay *kpp.ReplayCache, fallback string) {
	if tc, ok := conn.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return
		}
		_ = tc.SetDeadline(time.Time{})
	}
	peek, keys, err := kpp.ServerHandshake(conn, psk, replay)
	if err != nil {
		if errors.Is(err, kpp.ErrFallback) {
			kpp.SpliceFallback(peek, fallback)
			return
		}
		_ = conn.Close()
		return
	}

	ms := kpp.NewMuxSession(peek, keys, false)
	ms.OnOpenTCP = func(_ uint32, target string, st *kpp.MuxStream) {
		e.dialTargetTCP(target, st)
	}
	ms.OnOpenUDP = func(_ uint32, u *kpp.MuxUDPSession) {
		defer u.Close()
		pc, err := outbound.ListenConfig().ListenPacket(context.Background(), "udp", ":0")
		if err != nil {
			return
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, rAddr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if err := u.SendTo(rAddr.String(), buf[:n]); err != nil {
					return
				}
			}
		}()
		for {
			pkt, err := u.RecvFrom()
			if err != nil {
				return
			}
			ua, err := net.ResolveUDPAddr("udp", pkt.Addr)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(pkt.Data, ua)
		}
	}
	ms.Start()
	<-ms.Done()
}

func (e *Engine) findOutbound(tag string) (config.Outbound, bool) {
	for _, o := range e.cfg.Outbounds {
		if o.Tag == tag {
			return o, true
		}
	}
	return config.Outbound{}, false
}

func (e *Engine) getOrDialKPP(out config.Outbound) (tunnelSession, error) {
	e.mu.Lock()
	if existing, ok := e.sessions[out.Tag]; ok {
		select {
		case <-existing.Done():
			delete(e.sessions, out.Tag)
		default:
			e.mu.Unlock()
			return existing, nil
		}
	}
	e.mu.Unlock()

	psk, err := kpp.ParsePSK(out.PSK)
	if err != nil {
		return nil, err
	}
	mode := out.Transport
	if mode == "" {
		if out.Reality.Enabled {
			mode = "reality"
		} else {
			mode = "tls"
		}
	}

	var sess tunnelSession
	if mode == "quic" || mode == "auto" {
		qs, qErr := transport.DialQUICSession(context.Background(), out.Server, psk, transport.QUICOptions{
			ServerName: out.ServerName,
			ALPN:       out.ALPN,
			Insecure:   out.Insecure,
			Timeout:    2 * time.Second,
		})
		if qErr == nil {
			sess = &quicAdapter{qs: qs}
		} else if mode == "quic" {
			return nil, qErr
		}
		// mode == "auto" falls through cleanly to uTLS/REALITY TCP!
	}

	if sess == nil {
		sni := out.ServerName
		if out.Reality.ServerName != "" {
			sni = out.Reality.ServerName
		}
		var conn net.Conn
		if strings.HasPrefix(strings.ToLower(mode), "xhttp") {
			conn, err = transport.DialOuterStream(context.Background(), out.Server, transport.OuterOptions{
				Transport:           mode,
				ServerName:          sni,
				Fingerprint:         out.Fingerprint,
				ALPN:                out.ALPN,
				Insecure:            out.Insecure,
				RealityPub:          out.Reality.PublicKey,
				ShortID:             out.Reality.ShortID,
				WSHost:              out.WSHost,
				WSPath:              out.WSPath,
				XHTTPMode:           out.XHTTPMode,
				XHTTPPath:           out.XHTTPPath,
				XHTTPMaxConns:       out.XHTTPMaxConns,
				XHTTPMaxReuse:       out.XHTTPMaxReuse,
				XHTTPIdleTimeoutSec: out.XHTTPIdleTimeoutSec,
			})
		} else if out.Fingerprint != "" && out.Fingerprint != "go" || out.Reality.Enabled || mode == "reality" {
			conn, err = transport.DialUTLS(context.Background(), out.Server, transport.UTLSOptions{
				ServerName:  sni,
				Fingerprint: out.Fingerprint,
				ALPN:        out.ALPN,
				Insecure:    out.Insecure,
				RealityPub:  out.Reality.PublicKey,
				ShortID:     out.Reality.ShortID,
			})
		} else {
			if sni == "" {
				if h, _, serr := net.SplitHostPort(out.Server); serr == nil {
					sni = h
				}
			}
			conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", out.Server, &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: out.Insecure,
				MinVersion:         tls.VersionTLS13,
				NextProtos:         []string{"h2", "http/1.1"},
			})
		}
		if err != nil {
			return nil, err
		}
		keys, err := kpp.ClientHandshake(conn, psk)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		ms := kpp.NewMuxSession(conn, keys, true)
		ms.Start()
		sess = &tcpMuxAdapter{ms: ms}
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = sess.Close()
		return nil, errors.New("engine closed")
	}
	e.sessions[out.Tag] = sess
	e.mu.Unlock()
	return sess, nil
}

func (e *Engine) dialTCPTarget(target string) (io.ReadWriteCloser, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	var port uint16
	if portStr != "" {
		_, _ = fmt.Sscanf(portStr, "%d", &port)
	}
	return e.dialTCPMeta(ruleset.MatchMeta{Host: host, Port: port, Network: "tcp"})
}

func (e *Engine) dialTCPMeta(meta ruleset.MatchMeta) (io.ReadWriteCloser, error) {
	if meta.Network == "" {
		meta.Network = "tcp"
	}
	if addr, err := netip.ParseAddr(meta.Host); err == nil {
		unmapped := addr.Unmap()
		if unmapped.Is4() && e.fakeIP != nil {
			if dom, ok := e.fakeIP.Lookup(unmapped); ok {
				meta.Host = dom
				if !meta.IP.IsValid() {
					meta.IP = unmapped
				}
			}
		} else if unmapped.Is6() && e.fakeIP6 != nil {
			if dom, ok := e.fakeIP6.Lookup(unmapped); ok {
				meta.Host = dom
				if !meta.IP.IsValid() {
					meta.IP = unmapped
				}
			}
		}
	}
	target := meta.Host
	if meta.Port > 0 {
		target = net.JoinHostPort(meta.Host, fmt.Sprintf("%d", meta.Port))
	}
	exp := e.resolveRoute(meta)
	tag := exp.Outbound
	dialStart := time.Now()
	raw, err := e.dialOutboundTag(context.Background(), tag, target)
	dialMS := time.Since(dialStart).Milliseconds()
	if err != nil {
		e.tracker.RecordError(meta.Network, meta.Host, meta.Port, meta.Protocol, tag, exp.RuleSummary, "inbound", err)
		return nil, err
	}
	return e.tracker.WrapConnWithTiming(raw, meta.Network, meta.Host, meta.Port, meta.Protocol, tag, exp.RuleSummary, "inbound", 0, dialMS), nil
}

func (e *Engine) openUDP() (inbound.UDPHandler, error) {
	tag := e.cfg.Route.Final
	out, ok := e.findOutbound(tag)
	if !ok || out.Type == "direct" || out.Type == "block" {
		if g, gok := e.groups[tag]; gok {
			for _, m := range g.Candidates("") {
				if cand, cok := e.findOutbound(m); cok && cand.Type != "direct" && cand.Type != "block" && cand.Type != "selector" && cand.Type != "fallback" && cand.Type != "urltest" {
					out = cand
					ok = true
					break
				}
			}
		}
	}
	if !ok || out.Type == "direct" || out.Type == "block" {
		for _, cand := range e.cfg.Outbounds {
			if cand.Type != "direct" && cand.Type != "block" && cand.Type != "selector" && cand.Type != "fallback" && cand.Type != "urltest" {
				out = cand
				ok = true
				break
			}
		}
	}
	if !ok {
		return nil, errors.New("no proxy outbound configured for UDP relay")
	}
	if out.Type == "kpp" {
		sess, err := e.getOrDialKPP(out)
		if err != nil {
			return nil, err
		}
		return sess.OpenUDP()
	}
	ob, ok := e.outbounds[out.Tag]
	if !ok {
		return nil, fmt.Errorf("outbound %q not initialized for UDP", out.Tag)
	}
	return ob.OpenUDP(context.Background())
}

func (e *Engine) startMixedInbound(in config.Inbound) (string, error) {
	srv := inbound.NewMixedServer(in.Listen, e.dialTCPTarget, e.openUDP)
	if e.mitm != nil {
		srv.SetMITM(e.mitm)
	}
	if len(in.Users) > 0 {
		um := make(map[string]string, len(in.Users))
		for _, u := range in.Users {
			um[u.Username] = u.Password
		}
		srv.SetUsers(um)
	}
	if (in.TLS != nil && in.TLS.Enabled) || in.TLSCert != "" || in.AutoTLS {
		var cert tls.Certificate
		var err error
		cp, kp := in.TLSCert, in.TLSKey
		if in.TLS != nil {
			if in.TLS.CertPath != "" {
				cp = in.TLS.CertPath
			}
			if in.TLS.KeyPath != "" {
				kp = in.TLS.KeyPath
			}
		}
		if cp != "" && kp != "" {
			cert, err = tls.LoadX509KeyPair(cp, kp)
		} else {
			cert, err = transport.GenerateEphemeralCert("kwik.proxy")
		}
		if err != nil {
			return "", fmt.Errorf("inbound %q tls: %w", in.Tag, err)
		}
		srv.SetTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	addr, err := srv.Listen()
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	e.closers = append(e.closers, srv)
	e.mu.Unlock()
	log.Printf("[kwik] %s inbound %q listening on %s", in.Type, in.Tag, addr)
	return addr, nil
}

type rwcNetConnAdapter struct{ io.ReadWriteCloser }

func (a *rwcNetConnAdapter) LocalAddr() net.Addr                { return dummyEngineAddr{} }
func (a *rwcNetConnAdapter) RemoteAddr() net.Addr               { return dummyEngineAddr{} }
func (a *rwcNetConnAdapter) SetDeadline(t time.Time) error      { return nil }
func (a *rwcNetConnAdapter) SetReadDeadline(t time.Time) error  { return nil }
func (a *rwcNetConnAdapter) SetWriteDeadline(t time.Time) error { return nil }

type dummyEngineAddr struct{}

func (dummyEngineAddr) Network() string { return "kwik" }
func (dummyEngineAddr) String() string  { return "kwik" }

type udpBridge struct{ u *kpp.MuxUDPSession }

func (b *udpBridge) SendTo(addr string, data []byte) error { return b.u.SendTo(addr, data) }
func (b *udpBridge) RecvFrom() (string, []byte, error) {
	pkt, err := b.u.RecvFrom()
	if err != nil {
		return "", nil, err
	}
	return pkt.Addr, pkt.Data, nil
}
func (b *udpBridge) Close() error { return b.u.Close() }

type quicUDPBridge struct{ u *transport.QUICUDPSession }

func (b *quicUDPBridge) SendTo(addr string, data []byte) error { return b.u.SendTo(addr, data) }
func (b *quicUDPBridge) RecvFrom() (string, []byte, error) {
	pkt, err := b.u.RecvFrom()
	if err != nil {
		return "", nil, err
	}
	return pkt.Addr, pkt.Data, nil
}
func (b *quicUDPBridge) Close() error { return b.u.Close() }

func pipeBidirectional(a, b io.ReadWriteCloser) {
	inbound.RelayBidirectional(a, b)
}
