//go:build linux

package ebpf

import (
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

// Probe inspects the Linux kernel, BTF availability, and cgroup v2 mount.
func Probe() Status {
	var uts unix.Utsname
	_ = unix.Uname(&uts)
	rel := unix.ByteSliceToString(uts.Release[:])
	maj, min, ok := ParseKernelVersion(rel)
	_, btfErr := os.Stat("/sys/kernel/btf/vmlinux")
	_, cgErr := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	_, tcErr := exec.LookPath("tc")

	btf := btfErr == nil
	cgv2 := cgErr == nil
	supported := ok && kernelSupportsFastPath(maj, min) && btf && cgv2 && tcErr == nil

	st := Status{
		Kernel:       rel,
		BTFAvailable: btf,
		CgroupV2:     cgv2,
		Supported:    supported,
	}
	if !supported {
		st.Fallback = "iptables/nftables"
		st.Reason = formatFallbackReason(st)
	}
	return st
}

// NewManager probes kernel capability and prepares direct-bypass fast-path metadata.
// On older kernels (such as OpenWrt 21 kernel 5.4), it degrades cleanly without failing startup.
func NewManager(cfg Config) *Manager {
	st := Probe()
	st.Enabled = cfg.Enabled
	st.Interface = cfg.Interface
	st.BypassDirect = cfg.BypassDirect
	if cfg.Enabled && st.Supported {
		st.Active = true
		st.Reason = "tc/cgroup direct-bypass fast path ready"
	} else if cfg.Enabled {
		st.Active = false
		if st.Fallback == "" {
			st.Fallback = "iptables/nftables"
		}
		if st.Reason == "" {
			st.Reason = formatFallbackReason(st)
		}
	}
	return &Manager{status: st}
}
