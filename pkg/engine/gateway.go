package engine

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/dns"
	"github.com/psprt/kwik/pkg/gateway"
	"github.com/psprt/kwik/pkg/ruleset"
)

func (e *Engine) ensureDNSServer() error {
	if e.dnsSrv != nil {
		return nil
	}
	cidr := "198.18.0.0/15"
	upstream := "223.5.5.5:53"
	var directDomains []string
	var hosts map[string]netip.Addr
	var fakeIP6 *dns.FakeIP6Pool
	var servers map[string]string
	var serverDetours map[string]string
	var rules []dns.SplitRule
	var fullRules []config.DNSRuleConfig
	var cacheSize int
	var optimistic, autoAAAAReject bool
	if e.cfg.DNS != nil {
		if e.cfg.DNS.FakeIPCIDR != "" {
			cidr = e.cfg.DNS.FakeIPCIDR
		}
		if e.cfg.DNS.FakeIP6CIDR != "" {
			p6, err := dns.NewFakeIP6Pool(e.cfg.DNS.FakeIP6CIDR)
			if err != nil {
				return err
			}
			fakeIP6 = p6
		}
		if e.cfg.DNS.Upstream != "" {
			upstream = e.cfg.DNS.Upstream
		}
		directDomains = e.cfg.DNS.DirectDomains
		cacheSize = e.cfg.DNS.CacheSize
		optimistic = e.cfg.DNS.Optimistic
		autoAAAAReject = e.cfg.DNS.AutoAAAAReject
		if e.cfg.LowMemory && (cacheSize == 0 || cacheSize > 512) {
			cacheSize = 512
		}
		if len(e.cfg.DNS.Hosts) > 0 {
			hosts = make(map[string]netip.Addr, len(e.cfg.DNS.Hosts))
			for k, v := range e.cfg.DNS.Hosts {
				if addr, err := netip.ParseAddr(v); err == nil {
					hosts[k] = addr
				}
			}
		}
		if len(e.cfg.DNS.Servers) > 0 {
			servers = make(map[string]string, len(e.cfg.DNS.Servers))
			serverDetours = make(map[string]string)
			for _, s := range e.cfg.DNS.Servers {
				eff := s.EffectiveAddress()
				if s.Tag != "" && eff != "" {
					servers[s.Tag] = eff
					if s.Detour != "" {
						serverDetours[s.Tag] = s.Detour
					}
				}
			}
		}
		fullRules = e.cfg.DNS.Rules
		for _, r := range e.cfg.DNS.Rules {
			if len(r.DomainSuffix) > 0 && r.Server != "" {
				rules = append(rules, dns.SplitRule{
					DomainSuffix: r.DomainSuffix,
					Server:       r.Server,
				})
			}
		}
	}
	pool, err := dns.NewFakeIPPool(cidr)
	if err != nil {
		return err
	}
	if e.cacheStore != nil && e.cfg.CacheFile != nil && e.cfg.CacheFile.ShouldStoreFakeIP() {
		pool.Import(e.cacheStore.GetFakeIP4())
		if fakeIP6 != nil {
			fakeIP6.Import(e.cacheStore.GetFakeIP6())
		}
	}
	srv, err := dns.NewServer(dns.Options{
		FakeIP:         pool,
		FakeIP6:        fakeIP6,
		Upstream:       upstream,
		Servers:        servers,
		ServerDetours:  serverDetours,
		DialForDetour: func(detour string) dns.DialContextFunc {
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				rwc, derr := e.dialOutboundTagDepth(ctx, detour, addr, 1)
				if derr != nil {
					return nil, derr
				}
				if nc, ok := rwc.(net.Conn); ok {
					return nc, nil
				}
				return &rwcNetConnAdapter{ReadWriteCloser: rwc}, nil
			}
		},
		RuleSets:       e.ruleSets,
		Rules:          rules,
		FullRules:      fullRules,
		Hosts:          hosts,
		CacheSize:      cacheSize,
		Optimistic:     optimistic,
		AutoAAAAReject: autoAAAAReject,
		ModeFunc:       e.OutboundMode,
		ShouldFake: func(domain string) bool {
			rt := e.rt.Load()
			if rt == nil {
				return false
			}
			for _, suf := range directDomains {
				if suf != "" && matchSuffixSimple(domain, suf) {
					return false
				}
			}
			tag := rt.MatchMeta(ruleset.MatchMeta{Host: domain, OutboundMode: e.OutboundMode()})
			return !strings.EqualFold(tag, "direct") && !strings.EqualFold(tag, "block")
		},
	})
	if err != nil {
		return err
	}
	e.fakeIP = pool
	e.fakeIP6 = fakeIP6
	e.dnsSrv = srv
	return nil
}

func matchSuffixSimple(domain, suf string) bool {
	if len(suf) > 0 && suf[0] == '.' {
		suf = suf[1:]
	}
	if domain == suf {
		return true
	}
	if len(domain) > len(suf)+1 && domain[len(domain)-len(suf)-1] == '.' && domain[len(domain)-len(suf):] == suf {
		return true
	}
	return false
}

func (e *Engine) startGateway(gc *config.GatewayConfig) (string, error) {
	if err := e.ensureDNSServer(); err != nil {
		return "", err
	}
	listen := gc.DNSListen
	if listen == "" {
		listen = ":1053"
	}
	pc, err := e.dnsSrv.ServeUDP(listen)
	if err != nil {
		return "", fmt.Errorf("gateway dns listen %s: %w", listen, err)
	}
	e.mu.Lock()
	e.gatewayDNS = pc
	e.closers = append(e.closers, pc)
	e.mu.Unlock()
	e.gatewayActive.Store(true)
	if gc.DHCP != nil && gc.DHCP.Enabled {
		var opts gateway.DHCPOptions
		opts.Listen = gc.DHCP.Listen
		opts.LeaseSec = gc.DHCP.LeaseSec
		if gc.DHCP.RangeStart != "" {
			opts.RangeStart, _ = netip.ParseAddr(gc.DHCP.RangeStart)
		}
		if gc.DHCP.RangeEnd != "" {
			opts.RangeEnd, _ = netip.ParseAddr(gc.DHCP.RangeEnd)
		}
		if gc.DHCP.SubnetMask != "" {
			opts.SubnetMask, _ = netip.ParseAddr(gc.DHCP.SubnetMask)
		}
		if gc.DHCP.GatewayIP != "" {
			opts.GatewayIP, _ = netip.ParseAddr(gc.DHCP.GatewayIP)
		}
		if gc.DHCP.DNSIP != "" {
			opts.DNSIP, _ = netip.ParseAddr(gc.DHCP.DNSIP)
		}
		ds, derr := gateway.NewDHCPServer(opts)
		if derr != nil {
			log.Printf("[kwik] warning: gateway dhcp init failed: %v", derr)
		} else if daddr, serr := ds.Start(); serr != nil {
			log.Printf("[kwik] warning: gateway dhcp listen failed: %v", serr)
		} else {
			e.mu.Lock()
			e.dhcpSrv = ds
			e.closers = append(e.closers, ds)
			e.mu.Unlock()
			log.Printf("[kwik] gateway mode DHCPv4 listening on udp://%s", daddr)
		}
	}
	log.Printf("[kwik] gateway mode DNS listening on udp://%s (allow_lan=%v hijack_dns=%v)", pc.LocalAddr().String(), gc.AllowLAN, gc.HijackDNS)
	return "udp://" + pc.LocalAddr().String(), nil
}

// GatewayStatus returns the current LAN Gateway Mode configuration and live state.
func (e *Engine) GatewayStatus() map[string]any {
	e.mu.Lock()
	dnsAddr := ""
	if e.gatewayDNS != nil {
		dnsAddr = e.gatewayDNS.LocalAddr().String()
	}
	gc := e.cfg.Gateway
	e.mu.Unlock()
	configured := gc != nil && gc.Enabled
	allowLAN := gc != nil && gc.AllowLAN
	hijackDNS := gc != nil && gc.HijackDNS
	lanIface := ""
	if gc != nil {
		lanIface = gc.LANInterface
	}
	return map[string]any{
		"ok":            true,
		"enabled":       e.gatewayActive.Load(),
		"configured":    configured,
		"dns_listen":    dnsAddr,
		"allow_lan":     allowLAN,
		"hijack_dns":    hijackDNS,
		"lan_interface": lanIface,
	}
}

// SetGatewayEnabled toggles Gateway Mode dynamically (starting/stopping the LAN DNS socket if needed).
func (e *Engine) SetGatewayEnabled(enabled bool) (map[string]any, error) {
	if enabled {
		e.mu.Lock()
		already := e.gatewayDNS != nil
		gc := e.cfg.Gateway
		e.mu.Unlock()
		if !already {
			if gc == nil {
				gc = &config.GatewayConfig{Enabled: true, DNSListen: "127.0.0.1:0", AllowLAN: true}
			}
			if _, err := e.startGateway(gc); err != nil {
				return nil, err
			}
		} else {
			e.gatewayActive.Store(true)
		}
	} else {
		e.gatewayActive.Store(false)
	}
	st := e.GatewayStatus()
	if e.tracker != nil {
		e.tracker.Publish(TrackerEvent{Type: "gateway", Data: st})
	}
	return st, nil
}
