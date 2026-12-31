//go:build linux

package fw

import (
	"bytes"
	"fmt"
	"os/exec"
)

// Manager tracks installed firewall rules and cleans them up on Close.
type Manager struct {
	opts    Options
	backend Backend
	active  bool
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
		script := RenderNFTables(o)
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = bytes.NewBufferString(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("nft apply failed: %w (%s)", err, string(out))
		}
		m.active = true
	case BackendIPTables:
		// Best-effort cleanup of stale rules before re-applying.
		for _, c := range RenderIPTablesTeardown(o) {
			_ = exec.Command(c[0], c[1:]...).Run()
		}
		for _, c := range RenderIPTablesSetup(o) {
			cmd := exec.Command(c[0], c[1:]...)
			if out, err := cmd.CombinedOutput(); err != nil {
				_ = m.Close()
				return nil, fmt.Errorf("%v failed: %w (%s)", c, err, string(out))
			}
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
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = bytes.NewBufferString(RenderNFTablesTeardown())
		_ = cmd.Run()
	case BackendIPTables:
		for _, c := range RenderIPTablesTeardown(m.opts) {
			_ = exec.Command(c[0], c[1:]...).Run()
		}
	}
	return nil
}
