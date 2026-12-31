package engine

import (
	"fmt"
	"log"
	"net/netip"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/dns"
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
	if e.cfg.DNS != nil {
		if e.cfg.DNS.FakeIPCIDR != "" {
			cidr = e.cfg.DNS.FakeIPCIDR
		}
		if e.cfg.DNS.Upstream != "" {
			upstream = e.cfg.DNS.Upstream
		}
		directDomains = e.cfg.DNS.DirectDomains
		if len(e.cfg.DNS.Hosts) > 0 {
			hosts = make(map[string]netip.Addr, len(e.cfg.DNS.Hosts))
			for k, v := range e.cfg.DNS.Hosts {
				if addr, err := netip.ParseAddr(v); err == nil {
					hosts[k] = addr
				}
			}
		}
	}
	pool, err := dns.NewFakeIPPool(cidr)
	if err != nil {
		return err
	}
	srv, err := dns.NewServer(dns.Options{
		FakeIP:   pool,
		Upstream: upstream,
		Hosts:    hosts,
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
			tag := rt.MatchMeta(ruleset.MatchMeta{Host: domain})
			return tag != "direct" && tag != "block"
		},
	})
	if err != nil {
		return err
	}
	e.fakeIP = pool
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
