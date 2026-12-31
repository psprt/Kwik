package ktp

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

// WOLHost configures a Wake-on-LAN target on the local network.
type WOLHost struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	Broadcast string `json:"broadcast,omitempty"`
	Port      int    `json:"port,omitempty"`
	IP        string `json:"ip,omitempty"`
}

// EdgePeerConfig configures the in-process always-on headless KTP/1 peer.
type EdgePeerConfig struct {
	Enabled         bool     `json:"enabled"`
	Name            string   `json:"name"`
	DeviceID        string   `json:"deviceId"`
	JoinLAN         bool     `json:"joinLan"`
	Spaces          []string `json:"spaces,omitempty"`
	DriveDir        string   `json:"driveDir,omitempty"`
	DriveName       string   `json:"driveName"`
	DriveWritable   bool     `json:"driveWritable"`
	InboxDir        string   `json:"inboxDir,omitempty"`
	AutoAcceptInbox bool     `json:"autoAcceptInbox"`
	MaxUploadBytes  int64    `json:"maxUploadBytes"`
}

// ExitNodeConfig configures KTP Egress — an authenticated, E2EE
// multi-stream egress proxy exposed at /ktp-exit.
type ExitNodeConfig struct {
	Enabled         bool     `json:"enabled"`
	AllowLAN        bool     `json:"allowLan"`
	AllowLoopback   bool     `json:"allowLoopback"`
	AllowedCIDRs    []string `json:"allowedCidrs,omitempty"`
	MaxStreams      int      `json:"maxStreams"`
	IdleTimeoutSec  int      `json:"idleTimeoutSec"`
	DirectEnabled   bool     `json:"directEnabled"`
	DirectUDPListen string   `json:"directUdpListen,omitempty"`
}

// Config configures the embedded Kwikr (KTP/1) Hub, EdgePeer, WOL, /tcp gateway, and KTP Egress.
type Config struct {
	Listen            string         `json:"listen"`
	AuthToken         string         `json:"authToken,omitempty"`
	TrustProxyHeaders bool           `json:"trustProxyHeaders"`
	LANGroupCIDRs     []string       `json:"lanGroupCidrs"`
	AllowedTCPCIDRs   []string       `json:"allowedTcpCidrs"`
	AllowLoopbackTCP  bool           `json:"allowLoopbackTcp"`
	RouteViaKwik      bool           `json:"routeViaKwik"`
	EdgePeer          EdgePeerConfig `json:"edgePeer"`
	ExitNode          ExitNodeConfig `json:"exitNode"`
	Grants            []Grant        `json:"grants,omitempty"`
	Funnels           []FunnelRule   `json:"funnels,omitempty"`
	SSHTargets        []SSHTarget    `json:"sshTargets,omitempty"`
	WOLHosts          []WOLHost      `json:"wolHosts,omitempty"`

	lanPrefixes         []netip.Prefix
	allowedTCPPrefixes  []netip.Prefix
	allowedExitPrefixes []netip.Prefix
}

// DefaultConfig returns secure, zero-disk-write defaults for embedding inside Kwik.
func DefaultConfig() *Config {
	return &Config{
		Listen:            "127.0.0.1:8787",
		TrustProxyHeaders: true,
		LANGroupCIDRs: []string{
			"192.168.0.0/16",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"100.64.0.0/10",
			"fc00::/7",
		},
		AllowedTCPCIDRs: []string{
			"192.168.0.0/16",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"100.64.0.0/10",
		},
		AllowLoopbackTCP: false,
		EdgePeer: EdgePeerConfig{
			Enabled:         true,
			Name:            "Kwik Edge",
			DeviceID:        "kwik-ktp-edge",
			JoinLAN:         true,
			DriveName:       "Home Drive",
			DriveWritable:   true,
			AutoAcceptInbox: true,
			MaxUploadBytes:  2 << 30,
		},
	}
}

// Normalize validates CIDRs and populates derived defaults without creating directories
// unless DriveDir or InboxDir is explicitly set.
func (c *Config) Normalize() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8787"
	}
	if len(c.LANGroupCIDRs) == 0 {
		c.LANGroupCIDRs = DefaultConfig().LANGroupCIDRs
	}
	if len(c.AllowedTCPCIDRs) == 0 {
		c.AllowedTCPCIDRs = DefaultConfig().AllowedTCPCIDRs
	}
	if c.EdgePeer.Name == "" {
		c.EdgePeer.Name = "Kwik Edge"
	}
	if c.EdgePeer.DeviceID == "" {
		c.EdgePeer.DeviceID = "kwik-ktp-edge"
	}
	if c.EdgePeer.DriveName == "" {
		c.EdgePeer.DriveName = "Home Drive"
	}
	if c.EdgePeer.MaxUploadBytes <= 0 {
		c.EdgePeer.MaxUploadBytes = 2 << 30
	}
	if c.EdgePeer.DriveDir != "" {
		if abs, err := filepath.Abs(c.EdgePeer.DriveDir); err == nil {
			c.EdgePeer.DriveDir = abs
		}
	}
	if c.EdgePeer.InboxDir != "" {
		if abs, err := filepath.Abs(c.EdgePeer.InboxDir); err == nil {
			c.EdgePeer.InboxDir = abs
		}
	}

	c.lanPrefixes = nil
	for _, s := range c.LANGroupCIDRs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("ktp: invalid lanGroupCidrs entry %q: %w", s, err)
		}
		c.lanPrefixes = append(c.lanPrefixes, p)
	}

	c.allowedTCPPrefixes = nil
	for _, s := range c.AllowedTCPCIDRs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("ktp: invalid allowedTcpCidrs entry %q: %w", s, err)
		}
		c.allowedTCPPrefixes = append(c.allowedTCPPrefixes, p)
	}

	if c.ExitNode.MaxStreams <= 0 {
		c.ExitNode.MaxStreams = 128
	}
	if c.ExitNode.IdleTimeoutSec <= 0 {
		c.ExitNode.IdleTimeoutSec = 300
	}
	c.allowedExitPrefixes = nil
	for _, s := range c.ExitNode.AllowedCIDRs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("ktp: invalid exitNode.allowedCidrs entry %q: %w", s, err)
		}
		c.allowedExitPrefixes = append(c.allowedExitPrefixes, p)
	}

	for i := range c.WOLHosts {
		if c.WOLHosts[i].Broadcast == "" {
			c.WOLHosts[i].Broadcast = "255.255.255.255"
		}
		if c.WOLHosts[i].Port <= 0 || c.WOLHosts[i].Port > 65535 {
			c.WOLHosts[i].Port = 9
		}
	}
	for i := range c.Grants {
		if err := c.Grants[i].normalize(); err != nil {
			return err
		}
	}
	for i := range c.Funnels {
		if err := c.Funnels[i].normalize(); err != nil {
			return err
		}
	}
	for i := range c.SSHTargets {
		if err := c.SSHTargets[i].normalize(); err != nil {
			return err
		}
	}
	return nil
}

// IsLANIP reports whether addr belongs to the configured unified LAN group.
func (c *Config) IsLANIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range c.lanPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsBlockedMetadataOrLoopback blocks loopback, unspecified, multicast, and cloud metadata IPs.
func IsBlockedMetadataOrLoopback(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	return addr == netip.MustParseAddr("100.100.100.200")
}

// IsAllowedTCP reports whether addr is permitted for the /tcp WebSocket bridge.
func (c *Config) IsAllowedTCP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if c.AllowLoopbackTCP && addr.IsLoopback() {
		return true
	}
	if IsBlockedMetadataOrLoopback(addr) {
		return false
	}
	for _, p := range c.allowedTCPPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsAllowedExitIP checks whether addr is permitted as a KTP Egress destination.
// Loopback, unspecified, multicast, link-local, and cloud metadata IPs are always blocked
// unless ExitNode.AllowLoopback is explicitly enabled (loopback only).
// RFC1918/ULA/CGNAT private ranges are blocked unless ExitNode.AllowLAN is enabled or matched by AllowedCIDRs.
func (c *Config) IsAllowedExitIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return c.ExitNode.AllowLoopback
	}
	if IsBlockedMetadataOrLoopback(addr) {
		return false
	}
	if len(c.allowedExitPrefixes) > 0 {
		for _, p := range c.allowedExitPrefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	if addr.IsPrivate() || cgnatPrefix.Contains(addr) {
		return c.ExitNode.AllowLAN
	}
	return true
}
