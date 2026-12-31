package ebpf

import "testing"

func TestParseKernelVersionAndSupport(t *testing.T) {
	cases := []struct {
		rel  string
		maj  int
		min  int
		fast bool
	}{
		{"5.4.213", 5, 4, false},           // OpenWrt 21 (Brume 3) -> graceful fallback
		{"5.8.0-rc1", 5, 8, true},          // Minimum eBPF ringbuf/BTF baseline
		{"5.15.134", 5, 15, true},          // OpenWrt 23
		{"6.6.47-openwrt", 6, 6, true},     // OpenWrt 24
	}
	for _, tc := range cases {
		maj, min, ok := ParseKernelVersion(tc.rel)
		if !ok || maj != tc.maj || min != tc.min {
			t.Fatalf("ParseKernelVersion(%q) = (%d,%d,%v), want (%d,%d,true)", tc.rel, maj, min, ok, tc.maj, tc.min)
		}
		if got := kernelSupportsFastPath(maj, min); got != tc.fast {
			t.Fatalf("kernelSupportsFastPath(%d,%d) = %v, want %v", maj, min, got, tc.fast)
		}
	}

	mgr := NewManager(Config{Enabled: true, Interface: "eth0", BypassDirect: true})
	st := mgr.Status()
	if !st.Enabled {
		t.Fatal("expected Enabled=true")
	}
	if !st.Supported && st.Fallback == "" {
		t.Fatal("expected non-empty fallback when unsupported")
	}
}
