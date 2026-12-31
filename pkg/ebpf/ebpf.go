package ebpf

import (
	"fmt"
	"strconv"
	"strings"
)

// Status describes host eBPF fast-path capabilities and runtime manager state.
type Status struct {
	Enabled      bool   `json:"enabled"`
	Supported    bool   `json:"supported"`
	Active       bool   `json:"active"`
	Kernel       string `json:"kernel,omitempty"`
	BTFAvailable bool   `json:"btf_available"`
	CgroupV2     bool   `json:"cgroup_v2"`
	Interface    string `json:"interface,omitempty"`
	BypassDirect bool   `json:"bypass_direct"`
	Fallback     string `json:"fallback,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// Config configures optional Linux eBPF tc/cgroup direct-bypass probing.
type Config struct {
	Enabled      bool
	Interface    string
	BypassDirect bool
}

// Manager tracks optional eBPF fast-path state and gracefully degrades on older kernels
// (e.g. OpenWrt 21 kernel 5.4).
type Manager struct {
	status Status
}

// Status returns the current eBPF probe/fast-path snapshot.
func (m *Manager) Status() Status {
	if m == nil {
		return Probe()
	}
	return m.status
}

// Close releases any attached eBPF hooks.
func (m *Manager) Close() error {
	if m != nil {
		m.status.Active = false
	}
	return nil
}

// ParseKernelVersion extracts (major, minor) from a Linux uname release string like "5.15.0-generic".
func ParseKernelVersion(rel string) (major, minor int, ok bool) {
	rel = strings.TrimSpace(rel)
	parts := strings.Split(rel, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(digitsPrefix(parts[0]))
	min, err2 := strconv.Atoi(digitsPrefix(parts[1]))
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, min, true
}

func digitsPrefix(s string) string {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	return s[:end]
}

func kernelSupportsFastPath(major, minor int) bool {
	return major > 5 || (major == 5 && minor >= 8)
}

func formatFallbackReason(st Status) string {
	if st.Supported {
		return ""
	}
	return fmt.Sprintf("kernel %s lacks eBPF BTF/tc requirements; falling back to %s", st.Kernel, st.Fallback)
}
