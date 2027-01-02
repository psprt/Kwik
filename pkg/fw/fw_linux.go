//go:build linux

package fw

import (
	"bytes"
	"fmt"
	"log"
	"os/exec"
	"strconv"
)

// Manager tracks installed firewall rules and cleans them up on Close.
type Manager struct {
	opts    Options
	backend Backend
	active  bool
}

func hasIP6Tables() bool {
	_, err := exec.LookPath("ip6tables")
	return err == nil
}

func tproxyPolicyRouteSetup(o Options) [][]string {
	markHex := fmt.Sprintf("0x%x", o.TProxyMark)
	tableStr := strconv.Itoa(o.RouteTable)
	cmds := [][]string{
		{"ip", "rule", "add", "fwmark", markHex, "table", tableStr},
		{"ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", tableStr},
	}
	if o.EnableIPv6 {
		cmds = append(cmds,
			[]string{"ip", "-6", "rule", "add", "fwmark", markHex, "table", tableStr},
			[]string{"ip", "-6", "route", "replace", "local", "::/0", "dev", "lo", "table", tableStr},
		)
	}
	return cmds
}

func tproxyPolicyRouteTeardown(o Options) [][]string {
	markHex := fmt.Sprintf("0x%x", o.TProxyMark)
	tableStr := strconv.Itoa(o.RouteTable)
	cmds := [][]string{
		{"ip", "rule", "del", "fwmark", markHex, "table", tableStr},
		{"ip", "route", "flush", "table", tableStr},
	}
	if o.EnableIPv6 {
		cmds = append(cmds,
			[]string{"ip", "-6", "rule", "del", "fwmark", markHex, "table", tableStr},
			[]string{"ip", "-6", "route", "flush", "table", tableStr},
		)
	}
	return cmds
}

func applyNFTables(o Options) error {
	if o.Mode == ModeTProxy {
		for _, c := range tproxyPolicyRouteTeardown(o) {
			_ = exec.Command(c[0], c[1:]...).Run()
		}
		for _, c := range tproxyPolicyRouteSetup(o) {
			if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
				teardownNFTables(o)
				return fmt.Errorf("%v failed: %w (%s)", c, err, string(out))
			}
		}
	}
	script := RenderNFTables(o)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = bytes.NewBufferString(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		teardownNFTables(o)
		return fmt.Errorf("nft apply failed: %w (%s)", err, string(out))
	}
	return nil
}

func teardownNFTables(o Options) {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = bytes.NewBufferString(RenderNFTablesTeardown())
	_ = cmd.Run()
	if o.Mode == ModeTProxy {
		for _, c := range tproxyPolicyRouteTeardown(o) {
			_ = exec.Command(c[0], c[1:]...).Run()
		}
	}
}

func applyIPTables(o Options) error {
	teardownIPTables(o)
	for _, c := range RenderIPTablesSetup(o) {
		cmd := exec.Command(c[0], c[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			teardownIPTables(o)
			return fmt.Errorf("%v failed: %w (%s)", c, err, string(out))
		}
	}
	if o.EnableIPv6 && hasIP6Tables() {
		for _, c := range RenderIP6TablesSetup(o) {
			cmd := exec.Command(c[0], c[1:]...)
			if out, err := cmd.CombinedOutput(); err != nil {
				teardownIPTables(o)
				return fmt.Errorf("%v failed: %w (%s)", c, err, string(out))
			}
		}
	}
	return nil
}

func teardownIPTables(o Options) {
	for _, c := range RenderIPTablesTeardown(o) {
		_ = exec.Command(c[0], c[1:]...).Run()
	}
	if o.EnableIPv6 && hasIP6Tables() {
		for _, c := range RenderIP6TablesTeardown(o) {
			_ = exec.Command(c[0], c[1:]...).Run()
		}
	}
}

// DetectBackend selects nftables on modern Linux/OpenWrt 22+ (fw4) and falls back
// to iptables on OpenWrt 21 (fw3 / kernel 5.4, e.g. GL.iNet Brume 3).
func DetectBackend() Backend {
	if _, err := exec.LookPath("nft"); err == nil {
		if err := exec.Command("nft", "list", "tables").Run(); err == nil {
			return BackendNFTables
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		return BackendIPTables
	}
	return BackendNone
}

// Apply installs transparent redirection rules using the selected (or auto-detected) backend.
func Apply(opts Options) (*Manager, error) {
	o := opts.normalized()
	if o.Backend == BackendNone {
		return &Manager{opts: o, backend: BackendNone}, nil
	}
	if err := validateOptions(o); err != nil {
		return nil, err
	}
	be := o.Backend
	if be == BackendAuto {
		be = DetectBackend()
	}
	m := &Manager{opts: o, backend: be}
	switch be {
	case BackendNFTables:
		if err := applyNFTables(o); err != nil {
			// On OpenWrt 21 (kernel 5.4), `nft list tables` can succeed even though
			// nft_tproxy.ko is missing. Fall back automatically to iptables/ip6tables.
			if o.Backend == BackendAuto {
				if _, ipErr := exec.LookPath("iptables"); ipErr == nil {
					log.Printf("[kwik/fw] nftables apply failed (%v); falling back to iptables", err)
					if fbErr := applyIPTables(o); fbErr != nil {
						return nil, fmt.Errorf("nft failed (%v) and iptables fallback failed (%w)", err, fbErr)
					}
					m.backend = BackendIPTables
					m.active = true
					return m, nil
				}
			}
			return nil, err
		}
		m.active = true
	case BackendIPTables:
		if err := applyIPTables(o); err != nil {
			return nil, err
		}
		m.active = true
	default:
		return m, fmt.Errorf("no supported firewall backend (nft/iptables) available")
	}
	return m, nil
}

// Status returns the active firewall state snapshot.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{Active: false, Backend: string(BackendNone)}
	}
	return Status{
		Active:  m.active,
		Backend: string(m.backend),
		Mode:    string(m.opts.Mode),
		Port:    m.opts.Port,
		Table:   m.opts.RouteTable,
		Mark:    m.opts.TProxyMark,
		Exclude: m.opts.ExcludeCIDRs,
	}
}

// Close removes installed rules idempotently.
func (m *Manager) Close() error {
	if m == nil || !m.active {
		return nil
	}
	m.active = false
	switch m.backend {
	case BackendNFTables:
		teardownNFTables(m.opts)
	case BackendIPTables:
		teardownIPTables(m.opts)
	}
	return nil
}
