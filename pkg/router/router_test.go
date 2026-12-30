package router

import (
	"testing"

	"github.com/psprt/kwik/pkg/config"
)

func TestRouterMatch(t *testing.T) {
	rt, err := New(config.Route{
		Rules: []config.Rule{
			{Domain: []string{"api.local"}, Outbound: "direct"},
			{DomainSuffix: []string{".lan", "cn"}, Outbound: "direct"},
			{DomainKeyword: []string{"tracker"}, Outbound: "block"},
			{IPCIDR: []string{"127.0.0.0/8", "10.0.0.0/8"}, Outbound: "direct"},
			{Port: []uint16{25}, Outbound: "block"},
		},
		Final: "proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"api.local:80":           "direct",
		"nas.home.lan:443":       "direct",
		"example.cn:443":         "direct",
		"mytracker.com:443":      "block",
		"127.0.0.1:8080":         "direct",
		"10.2.3.4:22":            "direct",
		"mail.example.com:25":    "block",
		"www.google.com:443":     "proxy",
	}
	for target, want := range cases {
		if got := rt.Match(target); got != want {
			t.Errorf("Match(%q) = %q, want %q", target, got, want)
		}
	}
}
