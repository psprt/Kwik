package cachefile

import (
	"path/filepath"
	"testing"
)

func TestCacheFileRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kwik-cache.json")
	st := Open(p)
	st.SetSelected("Proxy", "Singapore 01")
	st.SetFakeIP4(map[string]string{"example.com": "198.18.0.10"})
	st.SetFakeIP6(map[string]string{"example.com": "fc00::1"})
	if err := st.Flush(true); err != nil {
		t.Fatalf("flush: %v", err)
	}

	st2 := Open(p)
	got, ok := st2.GetSelected("Proxy")
	if !ok || got != "Singapore 01" {
		t.Fatalf("expected Singapore 01, got %q (ok=%v)", got, ok)
	}
	f4 := st2.GetFakeIP4()
	if f4["example.com"] != "198.18.0.10" {
		t.Fatalf("unexpected fakeip4: %v", f4)
	}
	f6 := st2.GetFakeIP6()
	if f6["example.com"] != "fc00::1" {
		t.Fatalf("unexpected fakeip6: %v", f6)
	}
}
