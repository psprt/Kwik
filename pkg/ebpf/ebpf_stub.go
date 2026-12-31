//go:build !linux

package ebpf

// Probe reports unsupported status on non-Linux operating systems.
func Probe() Status {
	return Status{
		Supported: false,
		Fallback:  "userspace-tun",
		Reason:    "eBPF fast path is only available on Linux 5.8+ with BTF and cgroup v2",
	}
}

// NewManager returns a graceful no-op manager on non-Linux operating systems.
func NewManager(cfg Config) *Manager {
	st := Probe()
	st.Enabled = cfg.Enabled
	st.Interface = cfg.Interface
	st.BypassDirect = cfg.BypassDirect
	return &Manager{status: st}
}
