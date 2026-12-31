package sub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/psprt/kwik/pkg/config"
)

var reSafeTag = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// FetchSubscription downloads a subscription URL (up to 4 MiB) and parses share URIs.
func FetchSubscription(ctx context.Context, rawURL string, timeout time.Duration) ([]*Node, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(rawURL), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kwik/0.6.0-alpha.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subscription HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	nodes, err := ParseSubscription(string(body))
	if err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, errors.New("subscription contained no supported nodes")
	}
	return nodes, nil
}

// BuildClientConfigFromNodes converts parsed subscription nodes into a full client JSONC Config
// with a sticky "auto" urltest group (sticky_ttl_sec=600) and default Kwik native ports.
func BuildClientConfigFromNodes(nodes []*Node, mixedListen string) (*config.Config, error) {
	if mixedListen == "" {
		mixedListen = "127.0.0.1:10810"
	}
	var outbounds []config.Outbound
	var members []string
	seen := make(map[string]int)

	for i, n := range nodes {
		base := sanitizeTag(n.Name)
		if base == "" {
			base = fmt.Sprintf("node-%d", i+1)
		}
		cnt := seen[base]
		seen[base]++
		tag := base
		if cnt > 0 {
			tag = fmt.Sprintf("%s-%d", base, cnt+1)
		}
		ob, err := n.ToOutbound(tag)
		if err != nil {
			continue
		}
		outbounds = append(outbounds, ob)
		members = append(members, tag)
	}
	if len(members) == 0 {
		return nil, errors.New("no Route A-Lite compatible outbounds found in subscription")
	}

	outbounds = append(outbounds,
		config.Outbound{
			Tag:          "auto",
			Type:         "urltest",
			Outbounds:    members,
			URL:          "http://cp.cloudflare.com/generate_204",
			IntervalSec:  300,
			StickyTTLSec: 600,
		},
		config.Outbound{Tag: "direct", Type: "direct"},
		config.Outbound{Tag: "block", Type: "block"},
	)

	cfg := &config.Config{
		Mode:      "client",
		LogLevel:  "info",
		APIListen: "127.0.0.1:10811",
		Inbounds: []config.Inbound{
			{Tag: "mixed-in", Type: "mixed", Listen: mixedListen},
		},
		Outbounds: outbounds,
		Route: config.Route{
			Rules: []config.Rule{
				{IPCIDR: []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, Outbound: "direct"},
			},
			Final: "auto",
		},
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func sanitizeTag(name string) string {
	s := strings.TrimSpace(strings.ToLower(name))
	s = reSafeTag.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 28 {
		s = strings.Trim(s[:28], "-")
	}
	if s == "auto" || s == "direct" || s == "block" {
		s += "-node"
	}
	return s
}
