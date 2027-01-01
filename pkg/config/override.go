package config

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// StringList unmarshals either a single JSON string ("foo") or an array (["foo","bar"]).
type StringList []string

func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*s = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var single string
		if err := json.Unmarshal(data, &single); err != nil {
			return err
		}
		if single == "" {
			*s = nil
		} else {
			*s = StringList{single}
		}
		return nil
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err != nil {
		return err
	}
	*s = StringList(arr)
	return nil
}

// CacheFileConfig persists FakeIP mappings, DNS cache, and selected group states across restarts.
// Set path to "/tmp/kwik-cache.json" on OpenWrt routers to avoid flash wear.
type CacheFileConfig struct {
	Enabled       bool   `json:"enabled"`
	Path          string `json:"path,omitempty"`
	StoreFakeIP   *bool  `json:"store_fakeip,omitempty"`
	StoreDNS      *bool  `json:"store_dns,omitempty"`
	StoreSelected *bool  `json:"store_selected,omitempty"`
}

func (c *CacheFileConfig) ShouldStoreFakeIP() bool {
	return c != nil && (c.StoreFakeIP == nil || *c.StoreFakeIP)
}
func (c *CacheFileConfig) ShouldStoreDNS() bool {
	return c != nil && (c.StoreDNS == nil || *c.StoreDNS)
}
func (c *CacheFileConfig) ShouldStoreSelected() bool {
	return c != nil && (c.StoreSelected == nil || *c.StoreSelected)
}

// ClashAPIConfig configures the Clash/Mihomo-compatible external controller API and optional Web UI.
type ClashAPIConfig struct {
	ExternalController string `json:"external_controller,omitempty"`
	Secret             string `json:"secret,omitempty"`
	ExternalUI         string `json:"external_ui,omitempty"` // "builtin" or local filesystem path
	DefaultMode        string `json:"default_mode,omitempty"`
}

// SubnetRule implements Surge-style automatic outbound mode switching by local subnet or interface.
type SubnetRule struct {
	CIDR         string `json:"cidr,omitempty"`
	Interface    string `json:"interface,omitempty"`
	OutboundMode string `json:"outbound_mode"`
}

// UserPass configures username/password authentication for mixed/http/socks inbounds.
type UserPass struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// InboundTLS configures TLS termination on mixed/http/socks inbounds.
type InboundTLS struct {
	Enabled  bool   `json:"enabled"`
	CertPath string `json:"cert_path,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
	AutoTLS  bool   `json:"auto_tls,omitempty"`
}

// UnmarshalJSON allows RuleSetConfig.tag to be either a single string or an array of tags.
func (rs *RuleSetConfig) UnmarshalJSON(data []byte) error {
	type rawRS struct {
		Tag            StringList `json:"tag"`
		Type           string     `json:"type"`
		Format         string     `json:"format,omitempty"`
		Path           string     `json:"path,omitempty"`
		URL            string     `json:"url,omitempty"`
		CachePath      string     `json:"cache_path,omitempty"`
		DownloadDetour string     `json:"download_detour,omitempty"`
	}
	var r rawRS
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	rs.Type = r.Type
	rs.Format = r.Format
	rs.Path = r.Path
	rs.URL = r.URL
	rs.CachePath = r.CachePath
	rs.DownloadDetour = r.DownloadDetour
	if len(r.Tag) == 1 {
		rs.Tag = r.Tag[0]
	} else if len(r.Tag) > 1 {
		rs.Tags = []string(r.Tag)
		rs.Tag = r.Tag[0]
	}
	return nil
}

// UnmarshalJSON allows scalar-or-array fields and clash_mode alias on Rule.
func (r *Rule) UnmarshalJSON(data []byte) error {
	type rawRule struct {
		Type          string     `json:"type,omitempty"`
		Mode          string     `json:"mode,omitempty"`
		Rules         []Rule     `json:"rules,omitempty"`
		Action        string     `json:"action,omitempty"`
		RejectMethod  string     `json:"reject_method,omitempty"`
		RuleSet       StringList `json:"rule_set,omitempty"`
		Network       StringList `json:"network,omitempty"`
		Protocol      StringList `json:"protocol,omitempty"`
		OutboundMode  StringList `json:"outbound_mode,omitempty"`
		ClashMode     StringList `json:"clash_mode,omitempty"`
		Inbound       StringList `json:"inbound,omitempty"`
		Domain        StringList `json:"domain,omitempty"`
		DomainSuffix  StringList `json:"domain_suffix,omitempty"`
		DomainKeyword StringList `json:"domain_keyword,omitempty"`
		DomainRegex   StringList `json:"domain_regex,omitempty"`
		IPCIDR        StringList `json:"ip_cidr,omitempty"`
		IPIsPrivate   bool       `json:"ip_is_private,omitempty"`
		SrcIPCIDR     StringList `json:"src_ip_cidr,omitempty"`
		InInterface   StringList `json:"in_interface,omitempty"`
		ProcessName   StringList `json:"process_name,omitempty"`
		Port          []uint16   `json:"port,omitempty"`
		PortRange     StringList `json:"port_range,omitempty"`
		Invert        bool       `json:"invert,omitempty"`
		Outbound      string     `json:"outbound,omitempty"`
	}
	var rr rawRule
	if err := json.Unmarshal(data, &rr); err != nil {
		return err
	}
	r.Type = rr.Type
	r.Mode = rr.Mode
	r.Rules = rr.Rules
	r.Action = strings.ToLower(strings.TrimSpace(rr.Action))
	r.RejectMethod = strings.ToLower(strings.TrimSpace(rr.RejectMethod))
	r.RuleSet = []string(rr.RuleSet)
	r.Network = []string(rr.Network)
	r.Protocol = []string(rr.Protocol)
	modes := append([]string(nil), rr.OutboundMode...)
	modes = append(modes, rr.ClashMode...)
	r.OutboundMode = modes
	r.Inbound = []string(rr.Inbound)
	r.Domain = []string(rr.Domain)
	r.DomainSuffix = []string(rr.DomainSuffix)
	r.DomainKeyword = []string(rr.DomainKeyword)
	r.DomainRegex = []string(rr.DomainRegex)
	r.IPCIDR = []string(rr.IPCIDR)
	r.IPIsPrivate = rr.IPIsPrivate
	r.SrcIPCIDR = []string(rr.SrcIPCIDR)
	r.InInterface = []string(rr.InInterface)
	r.ProcessName = []string(rr.ProcessName)
	r.Port = rr.Port
	r.PortRange = []string(rr.PortRange)
	r.Invert = rr.Invert
	r.Outbound = rr.Outbound
	return nil
}

// UnmarshalJSON allows scalar-or-array fields and clash_mode alias on DNSRuleConfig.
func (d *DNSRuleConfig) UnmarshalJSON(data []byte) error {
	type rawDR struct {
		Type          string          `json:"type,omitempty"`
		Mode          string          `json:"mode,omitempty"`
		Rules         []DNSRuleConfig `json:"rules,omitempty"`
		Domain        StringList      `json:"domain,omitempty"`
		DomainSuffix  StringList      `json:"domain_suffix,omitempty"`
		DomainKeyword StringList      `json:"domain_keyword,omitempty"`
		DomainRegex   StringList      `json:"domain_regex,omitempty"`
		RuleSet       StringList      `json:"rule_set,omitempty"`
		QueryType     StringList      `json:"query_type,omitempty"`
		OutboundMode  StringList      `json:"outbound_mode,omitempty"`
		ClashMode     StringList      `json:"clash_mode,omitempty"`
		Inbound       StringList      `json:"inbound,omitempty"`
		Invert        bool            `json:"invert,omitempty"`
		Action        string          `json:"action,omitempty"`
		RCode         string          `json:"rcode,omitempty"`
		MatchResponse bool            `json:"match_response,omitempty"`
		ResponseRCode StringList      `json:"response_rcode,omitempty"`
		IPCIDR        StringList      `json:"ip_cidr,omitempty"`
		IPIsPrivate   bool            `json:"ip_is_private,omitempty"`
		Timeout       string          `json:"timeout,omitempty"`
		Server        string          `json:"server,omitempty"`
	}
	var rr rawDR
	if err := json.Unmarshal(data, &rr); err != nil {
		return err
	}
	d.Type = rr.Type
	d.Mode = rr.Mode
	d.Rules = rr.Rules
	d.Domain = []string(rr.Domain)
	d.DomainSuffix = []string(rr.DomainSuffix)
	d.DomainKeyword = []string(rr.DomainKeyword)
	d.DomainRegex = []string(rr.DomainRegex)
	d.RuleSet = []string(rr.RuleSet)
	d.QueryType = []string(rr.QueryType)
	modes := append([]string(nil), rr.OutboundMode...)
	modes = append(modes, rr.ClashMode...)
	d.OutboundMode = modes
	d.Inbound = []string(rr.Inbound)
	d.Invert = rr.Invert
	d.Action = strings.ToLower(strings.TrimSpace(rr.Action))
	d.RCode = strings.ToUpper(strings.TrimSpace(rr.RCode))
	d.MatchResponse = rr.MatchResponse
	d.ResponseRCode = []string(rr.ResponseRCode)
	d.IPCIDR = []string(rr.IPCIDR)
	d.IPIsPrivate = rr.IPIsPrivate
	d.Timeout = rr.Timeout
	d.Server = rr.Server
	return nil
}

// ExpandRuleSets expands batch rule_set entries (where tag is an array with {tag} placeholder in URL).
func (c *Config) ExpandRuleSets() {
	if len(c.Route.RuleSets) == 0 {
		return
	}
	out := make([]RuleSetConfig, 0, len(c.Route.RuleSets))
	for _, rs := range c.Route.RuleSets {
		if len(rs.Tags) <= 1 {
			rs.Tags = nil
			out = append(out, rs)
			continue
		}
		for _, tag := range rs.Tags {
			item := rs
			item.Tags = nil
			item.Tag = tag
			if strings.Contains(item.URL, "{tag}") {
				item.URL = strings.ReplaceAll(item.URL, "{tag}", tag)
			}
			if item.CachePath != "" && strings.Contains(item.CachePath, "{tag}") {
				item.CachePath = strings.ReplaceAll(item.CachePath, "{tag}", tag)
			}
			out = append(out, item)
		}
	}
	c.Route.RuleSets = out
}

// ApplyProfile deep-merges a named override from top-level `profiles` onto the base JSONC document.
func ApplyProfile(raw []byte, profileName string) ([]byte, error) {
	if strings.TrimSpace(profileName) == "" {
		return raw, nil
	}
	clean, err := StripJSONC(raw)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := json.Unmarshal(clean, &root); err != nil {
		return nil, err
	}
	profilesRaw, ok := root["profiles"]
	if !ok {
		return nil, fmt.Errorf("profile %q requested, but config has no \"profiles\" section", profileName)
	}
	profilesMap, ok := profilesRaw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("config \"profiles\" must be an object")
	}
	ovRaw, ok := profilesMap[profileName]
	if !ok {
		return nil, fmt.Errorf("profile %q not found in config", profileName)
	}
	ovMap, ok := ovRaw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("profile %q must be an object", profileName)
	}
	deepMergeMap(root, ovMap)
	return json.MarshalIndent(root, "", "  ")
}

// ApplyOverrides applies dot-path key=value overrides (e.g. "api_listen=127.0.0.1:9090", "low_memory=true").
func ApplyOverrides(raw []byte, pairs []string) ([]byte, error) {
	if len(pairs) == 0 {
		return raw, nil
	}
	clean, err := StripJSONC(raw)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := json.Unmarshal(clean, &root); err != nil {
		return nil, err
	}
	for _, kv := range pairs {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			return nil, fmt.Errorf("invalid override %q (expected key=value)", kv)
		}
		path := strings.TrimSpace(kv[:idx])
		valStr := strings.TrimSpace(kv[idx+1:])
		var val any = valStr
		if valStr == "true" {
			val = true
		} else if valStr == "false" {
			val = false
		} else if valStr == "null" {
			val = nil
		} else if n, err := strconv.ParseInt(valStr, 10, 64); err == nil {
			val = n
		} else if strings.HasPrefix(valStr, "{") || strings.HasPrefix(valStr, "[") || strings.HasPrefix(valStr, "\"") {
			var parsed any
			if err := json.Unmarshal([]byte(valStr), &parsed); err == nil {
				val = parsed
			}
		}
		setDotPath(root, strings.Split(path, "."), val)
	}
	return json.MarshalIndent(root, "", "  ")
}

func deepMergeMap(dst, src map[string]any) {
	for k, sv := range src {
		if sm, ok := sv.(map[string]any); ok {
			if dm, ok2 := dst[k].(map[string]any); ok2 {
				deepMergeMap(dm, sm)
				continue
			}
		}
		dst[k] = sv
	}
}

func setDotPath(m map[string]any, parts []string, val any) {
	cur := m
	for i := 0; i < len(parts)-1; i++ {
		p := parts[i]
		if next, ok := cur[p].(map[string]any); ok {
			cur = next
		} else {
			next := map[string]any{}
			cur[p] = next
			cur = next
		}
	}
	cur[parts[len(parts)-1]] = val
}
