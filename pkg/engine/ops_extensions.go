package engine

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/outbound"
	"github.com/psprt/kwik/pkg/transport"
)

type waitCloseConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *waitCloseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// SystemCheck describes one structured diagnostic check from /doctor/system.
type SystemCheck struct {
	Component string `json:"component"`
	Status    string `json:"status"` // "ok" | "warn" | "error"
	Summary   string `json:"summary"`
	Detail    string `json:"detail,omitempty"`
	Fix       string `json:"fix,omitempty"`
}

func (e *Engine) buildDynamicOutbound(o config.Outbound) (outbound.Outbound, error) {
	outer := transport.OuterOptions{
		Transport:           o.Transport,
		ServerName:          o.ServerName,
		Fingerprint:         o.Fingerprint,
		ALPN:                o.ALPN,
		Insecure:            o.Insecure,
		RealityPub:          o.Reality.PublicKey,
		ShortID:             o.Reality.ShortID,
		WSPath:              o.WSPath,
		WSHost:              o.WSHost,
		GRPCServiceName:     o.GRPCServiceName,
		XHTTPMode:           o.XHTTPMode,
		XHTTPPath:           o.XHTTPPath,
		XHTTPMaxConns:       o.XHTTPMaxConns,
		XHTTPMaxReuse:       o.XHTTPMaxReuse,
		XHTTPIdleTimeoutSec: o.XHTTPIdleTimeoutSec,
		TLSFragment:         o.TLSFragment,
		TLSFragmentSize:     o.TLSFragmentSize,
		TLSFragmentDelayMS:  o.TLSFragmentDelayMS,
		ShadowTLSPassword:   o.ShadowTLSPassword,
		ShadowTLSVersion:    o.ShadowTLSVersion,
		ShadowTLSSNI:        o.ShadowTLSSNI,
	}
	if o.Detour != "" {
		detourTag := o.Detour
		outer.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			rwc, err := e.dialOutboundTagDepth(ctx, detourTag, addr, 1)
			if err != nil {
				return nil, err
			}
			if nc, ok := rwc.(net.Conn); ok {
				return nc, nil
			}
			return &rwcNetConnAdapter{ReadWriteCloser: rwc}, nil
		}
	}
	if o.Reality.ServerName != "" {
		outer.ServerName = o.Reality.ServerName
	}

	switch strings.ToLower(o.Type) {
	case "ss", "shadowsocks":
		return outbound.NewShadowsocksOutbound(outbound.ShadowsocksOptions{
			Tag: o.Tag, Server: o.Server, Method: o.Method, Password: o.Password, Outer: outer,
		})
	case "anytls":
		return outbound.NewAnyTLSOutbound(outbound.AnyTLSOptions{
			Tag: o.Tag, Server: o.Server, Password: o.Password, PaddingScheme: o.PaddingScheme,
			MinIdleSession: o.MinIdleSession, IdleSessionCheck: o.IdleSessionCheck, IdleSessionTimeout: o.IdleSessionTimeout, Outer: outer,
		})
	case "vless":
		return outbound.NewVLESSOutbound(outbound.VLESSOptions{
			Tag: o.Tag, Server: o.Server, UUID: o.UUID, Flow: o.Flow, PacketEncoding: o.PacketEncoding, Outer: outer,
		})
	case "trojan":
		return outbound.NewTrojanOutbound(outbound.TrojanOptions{
			Tag: o.Tag, Server: o.Server, Password: o.Password, Outer: outer,
		})
	case "wireguard", "wg":
		return outbound.NewWireGuardOutbound(outbound.WireGuardOptions{
			Tag: o.Tag, Server: o.Server, PrivateKey: o.PrivateKey, PeerPublicKey: o.PeerPublicKey,
			PreSharedKey: o.PreSharedKey, LocalAddress: o.LocalAddress, MTU: o.MTU, Reserved: o.Reserved, KeepaliveSec: o.KeepaliveSec,
		})
	case "masque":
		return outbound.NewMASQUEOutbound(outbound.MASQUEOptions{
			Tag: o.Tag, Server: o.Server, URI: o.URI, ServerName: o.ServerName, ALPN: o.ALPN, Insecure: o.Insecure, Headers: o.Headers,
		})
	case "naive":
		return outbound.NewNaiveOutbound(outbound.NaiveOptions{
			Tag: o.Tag, Server: o.Server, ServerName: o.ServerName, Username: o.Username, Password: o.Password,
			Fingerprint: o.Fingerprint, Insecure: o.Insecure, QUIC: o.QUIC, ExtraHeaders: o.ExtraHeaders,
			InsecureConcurrency: o.InsecureConcurrency, UDPOverTCP: o.UDPOverTCP, Outer: outer,
		})
	case "ssh":
		return outbound.NewSSHOutbound(outbound.SSHOptions{
			Tag: o.Tag, Server: o.Server, Username: o.Username, Password: o.Password, PrivateKey: o.PrivateKey,
			PrivateKeyPath: o.PrivateKeyPath, PrivateKeyPassphrase: o.PrivateKeyPassphrase, HostKey: o.HostKey, Outer: outer,
		})
	case "socks", "socks5":
		return outbound.NewSOCKS5Outbound(outbound.SOCKS5Options{
			Tag: o.Tag, Server: o.Server, Username: o.Username, Password: o.Password, Outer: outer,
		})
	case "http", "https":
		if strings.EqualFold(o.Type, "https") && outer.Transport == "" {
			outer.Transport = "tls"
		}
		return outbound.NewHTTPOutbound(outbound.HTTPOptions{
			Tag: o.Tag, Server: o.Server, Username: o.Username, Password: o.Password, Outer: outer,
		})
	case "tuic":
		return outbound.NewTUICOutbound(outbound.TUICOptions{
			Tag: o.Tag, Server: o.Server, UUID: o.UUID, Password: o.Password, ServerName: o.ServerName, ALPN: o.ALPN,
			Insecure: o.Insecure, UDPRelayMode: o.UDPRelayMode, ZeroRTTHandshake: o.ZeroRTTHandshake,
			CongestionControl: o.CongestionControl, HeartbeatSec: o.HeartbeatSec,
		})
	case "hysteria2", "hy2":
		return outbound.NewHysteria2Outbound(outbound.Hysteria2Options{
			Tag: o.Tag, Server: o.Server, Password: o.Password, ServerName: o.ServerName, ALPN: o.ALPN,
			Insecure: o.Insecure, ObfsType: o.ObfsType, ObfsPassword: o.ObfsPassword, UpMbps: o.UpMbps, DownMbps: o.DownMbps,
		})
	case "ktp", "ktp-exit":
		return outbound.NewKTPExitOutbound(outbound.KTPExitOptions{
			Tag: o.Tag, Server: o.Server, Token: o.Password, Outer: outer,
		})
	case "kpp", "direct", "block":
		// Config-only / built-in outbound types handled directly via e.cfg.Outbounds.
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported outbound type %q", o.Type)
	}
}

// applySubscriptionNodes hot-instantiates refreshed subscription outbounds, updates e.cfg.Outbounds
// and e.outbounds, and updates target group membership without restarting the engine.
func (e *Engine) applySubscriptionNodes(groupTag string, nodes []config.Outbound) int {
	if len(nodes) == 0 {
		return 0
	}
	applied := make([]config.Outbound, 0, len(nodes))
	newTags := make([]string, 0, len(nodes))
	var oldToClose []outbound.Outbound

	for _, o := range nodes {
		if o.Tag == "" {
			continue
		}
		ob, err := e.buildDynamicOutbound(o)
		if err != nil {
			continue
		}
		applied = append(applied, o)
		newTags = append(newTags, o.Tag)

		e.mu.Lock()
		if ob != nil {
			if prev, ok := e.outbounds[o.Tag]; ok && prev != nil {
				oldToClose = append(oldToClose, prev)
			}
			e.outbounds[o.Tag] = ob
		}
		replaced := false
		for i := range e.cfg.Outbounds {
			if e.cfg.Outbounds[i].Tag == o.Tag {
				e.cfg.Outbounds[i] = o
				replaced = true
				break
			}
		}
		if !replaced {
			e.cfg.Outbounds = append(e.cfg.Outbounds, o)
		}
		e.mu.Unlock()
	}

	for _, prev := range oldToClose {
		_ = prev.Close()
	}

	if groupTag != "" && len(newTags) > 0 {
		e.mu.Lock()
		g, ok := e.groups[groupTag]
		e.mu.Unlock()
		if ok {
			g.UpdateMembers(newTags)
		}
	}
	return len(applied)
}

// SystemDoctorJSON implements mcp.Backend and produces a structured health snapshot
// across reload, subscriptions, cache, eBPF, dual-stack Fake-IP, and security posture
// with actionable remediation recommendations.
func (e *Engine) SystemDoctorJSON(_ context.Context) any {
	checks := make([]SystemCheck, 0, 6)
	recs := make([]string, 0)
	seenRec := make(map[string]bool)
	addRec := func(fix string) {
		fix = strings.TrimSpace(fix)
		if fix == "" || seenRec[fix] {
			return
		}
		seenRec[fix] = true
		recs = append(recs, fix)
	}

	// 1. Hot-reload status
	lastReloadErr, _ := e.lastReloadErr.Load().(string)
	if lastReloadErr != "" {
		fix := "Run `kwik check -c <config>` and `kwik diff` to verify syntax & live outbound references, then run `kwik ctl reload`."
		checks = append(checks, SystemCheck{
			Component: "reload",
			Status:    "error",
			Summary:   "Last hot-reload failed (active router preserved)",
			Detail:    lastReloadErr,
			Fix:       fix,
		})
		addRec(fix)
	} else {
		checks = append(checks, SystemCheck{
			Component: "reload",
			Status:    "ok",
			Summary:   fmt.Sprintf("Healthy (%d successful reloads)", e.reloadCount.Load()),
		})
	}

	// 2. Subscriptions status
	if e.subMgr != nil {
		feeds := e.subMgr.Status()
		rolled := 0
		errored := 0
		for _, f := range feeds {
			if f.RolledBack {
				rolled++
			}
			if f.LastError != "" {
				errored++
			}
		}
		if rolled > 0 || errored > 0 {
			fix := "Run `kwik ctl subscriptions refresh` and check upstream subscription URLs or outbound connectivity."
			checks = append(checks, SystemCheck{
				Component: "subscriptions",
				Status:    "warn",
				Summary:   fmt.Sprintf("%d feed(s): %d rolled back, %d with errors", len(feeds), rolled, errored),
				Fix:       fix,
			})
			addRec(fix)
		} else {
			checks = append(checks, SystemCheck{
				Component: "subscriptions",
				Status:    "ok",
				Summary:   fmt.Sprintf("%d feed(s) healthy", len(feeds)),
			})
		}
	} else {
		checks = append(checks, SystemCheck{
			Component: "subscriptions",
			Status:    "ok",
			Summary:   "No remote subscription feeds configured",
		})
	}

	// 3. Cache persistence status
	cacheSt := e.cacheStore.Stats()
	if enabled, _ := cacheSt["enabled"].(bool); enabled {
		checks = append(checks, SystemCheck{
			Component: "cache",
			Status:    "ok",
			Summary:   fmt.Sprintf("Active (%v FakeIP4, %v FakeIP6, %v bench runs)", cacheSt["fakeip4_entries"], cacheSt["fakeip6_entries"], cacheSt["bench_runs"]),
			Detail:    fmt.Sprintf("%v", cacheSt["path"]),
		})
	} else if e.fakeIP != nil || e.fakeIP6 != nil {
		fix := "Enable `cache_file` (e.g. /tmp/kwik-cache.json on OpenWrt) to persist FakeIP mappings, selected groups, and bench history."
		checks = append(checks, SystemCheck{
			Component: "cache",
			Status:    "warn",
			Summary:   "Fake-IP is enabled without cache_file persistence",
			Fix:       fix,
		})
		addRec(fix)
	} else {
		checks = append(checks, SystemCheck{
			Component: "cache",
			Status:    "ok",
			Summary:   "cache_file disabled",
		})
	}

	// 4. eBPF fast-path status
	ebpfSt := e.ebpfMgr.Status()
	if ebpfSt.Enabled && !ebpfSt.Active {
		fix := "Kernel lacks eBPF/BTF fast-path support; keep Linux tproxy + splice(2) enabled for zero-copy forwarding."
		checks = append(checks, SystemCheck{
			Component: "ebpf",
			Status:    "warn",
			Summary:   "eBPF enabled but fell back: " + ebpfSt.Reason,
			Detail:    ebpfSt.Kernel,
			Fix:       fix,
		})
		addRec(fix)
	} else if ebpfSt.Active {
		checks = append(checks, SystemCheck{
			Component: "ebpf",
			Status:    "ok",
			Summary:   "eBPF fast-path active (" + ebpfSt.Kernel + ")",
		})
	} else {
		checks = append(checks, SystemCheck{
			Component: "ebpf",
			Status:    "ok",
			Summary:   "eBPF disabled (using standard splice/TUN path)",
			Detail:    ebpfSt.Reason,
		})
	}

	// 5. Dual-stack Fake-IP readiness
	switch {
	case e.fakeIP != nil && e.fakeIP6 != nil:
		checks = append(checks, SystemCheck{Component: "dns_fakeip", Status: "ok", Summary: "Dual-stack Fake-IPv4 + Fake-IPv6 active"})
	case e.fakeIP != nil:
		checks = append(checks, SystemCheck{Component: "dns_fakeip", Status: "ok", Summary: "Fake-IPv4 active (set dns.fakeip6_cidr to enable IPv6 pool)"})
	default:
		checks = append(checks, SystemCheck{Component: "dns_fakeip", Status: "ok", Summary: "Fake-IP disabled"})
	}

	// 6. Security exposure warnings
	secWarns := e.securityWarnings()
	if len(secWarns) > 0 {
		fix := "Bind control API and inbounds to 127.0.0.1, or set `api_secret` / controller `secret` and inbound `users` + TLS."
		checks = append(checks, SystemCheck{
			Component: "security",
			Status:    "warn",
			Summary:   fmt.Sprintf("%d exposure warning(s)", len(secWarns)),
			Detail:    strings.Join(secWarns, "; "),
			Fix:       fix,
		})
		addRec(fix)
	} else {
		checks = append(checks, SystemCheck{Component: "security", Status: "ok", Summary: "No exposure warnings"})
	}

	overall := "ok"
	for _, c := range checks {
		if c.Status == "error" {
			overall = "error"
			break
		}
		if c.Status == "warn" {
			overall = "warn"
		}
	}
	return map[string]any{
		"ok":                overall != "error",
		"overall_status":    overall,
		"version":           kwikVersion,
		"uptime_sec":        int64(time.Since(e.startedAt).Seconds()),
		"checks":            checks,
		"security_warnings": secWarns,
		"recommendations":   recs,
	}
}
