package sub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Node represents a normalized proxy node parsed from an airport URI or subscription.
type Node struct {
	Protocol   string            `json:"protocol"` // kpp, vless, trojan, ss, vmess, hysteria2
	Name       string            `json:"name"`
	Server     string            `json:"server"`
	Port       int               `json:"port"`
	Password   string            `json:"password,omitempty"` // UUID / password / PSK
	Method     string            `json:"method,omitempty"`   // SS cipher
	ServerName string            `json:"server_name,omitempty"`
	Security   string            `json:"security,omitempty"` // tls, reality, none
	PublicKey  string            `json:"public_key,omitempty"`
	ShortID    string            `json:"short_id,omitempty"`
	Network    string            `json:"network,omitempty"` // tcp, ws, grpc, quic
	Extra      map[string]string `json:"extra,omitempty"`
}

// ParseURI parses a single share URI (kpp://, vless://, trojan://, ss://, vmess://, hysteria2:// / hy2://).
func ParseURI(raw string) (*Node, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty URI")
	}
	if strings.HasPrefix(raw, "vmess://") {
		return parseVMess(strings.TrimPrefix(raw, "vmess://"))
	}
	if strings.HasPrefix(raw, "ss://") {
		return parseSS(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URI: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "hy2" {
		scheme = "hysteria2"
	}
	switch scheme {
	case "kpp", "vless", "trojan", "hysteria2":
	default:
		return nil, fmt.Errorf("unsupported URI scheme %q", scheme)
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 443
	}
	q := u.Query()
	n := &Node{
		Protocol:   scheme,
		Name:       u.Fragment,
		Server:     u.Hostname(),
		Port:       port,
		Password:   u.User.Username(),
		ServerName: firstNonEmpty(q.Get("sni"), q.Get("peer"), u.Hostname()),
		Security:   firstNonEmpty(q.Get("security"), "tls"),
		PublicKey:  q.Get("pbk"),
		ShortID:    q.Get("sid"),
		Network:    firstNonEmpty(q.Get("type"), q.Get("transport"), "tcp"),
		Extra:      map[string]string{},
	}
	if scheme == "kpp" && n.Password == "" {
		n.Password = q.Get("psk")
	}
	if fp := q.Get("fp"); fp != "" {
		n.Extra["fp"] = fp
	}
	if flow := q.Get("flow"); flow != "" {
		n.Extra["flow"] = flow
	}
	if path := q.Get("path"); path != "" {
		n.Extra["path"] = path
	}
	return n, nil
}

func parseSS(raw string) (*Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	name := u.Fragment
	var method, password, host string
	var port int
	if u.Host != "" && u.User != nil {
		host = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
		userInfo := u.User.Username()
		if pw, ok := u.User.Password(); ok {
			method = userInfo
			password = pw
		} else {
			dec, err := decodeBase64Flex(userInfo)
			if err != nil {
				return nil, fmt.Errorf("invalid ss userinfo: %w", err)
			}
			parts := strings.SplitN(string(dec), ":", 2)
			if len(parts) != 2 {
				return nil, errors.New("invalid ss method:password")
			}
			method, password = parts[0], parts[1]
		}
	} else {
		body := strings.TrimPrefix(raw, "ss://")
		if idx := strings.IndexByte(body, '#'); idx >= 0 {
			name, _ = url.QueryUnescape(body[idx+1:])
			body = body[:idx]
		}
		dec, err := decodeBase64Flex(body)
		if err != nil {
			return nil, fmt.Errorf("invalid legacy ss URI: %w", err)
		}
		parts := strings.SplitN(string(dec), "@", 2)
		if len(parts) != 2 {
			return nil, errors.New("invalid legacy ss format")
		}
		mp := strings.SplitN(parts[0], ":", 2)
		if len(mp) != 2 {
			return nil, errors.New("invalid legacy ss method:password")
		}
		method, password = mp[0], mp[1]
		hp, err := url.Parse("tcp://" + parts[1])
		if err != nil {
			return nil, err
		}
		host = hp.Hostname()
		port, _ = strconv.Atoi(hp.Port())
	}
	return &Node{
		Protocol: "ss",
		Name:     name,
		Server:   host,
		Port:     port,
		Method:   method,
		Password: password,
		Network:  "tcp",
	}, nil
}

func parseVMess(payload string) (*Node, error) {
	dec, err := decodeBase64Flex(payload)
	if err != nil {
		return nil, fmt.Errorf("invalid vmess base64: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(dec, &m); err != nil {
		return nil, fmt.Errorf("invalid vmess json: %w", err)
	}
	getStr := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	port, _ := strconv.Atoi(getStr("port"))
	return &Node{
		Protocol:   "vmess",
		Name:       getStr("ps"),
		Server:     getStr("add"),
		Port:       port,
		Password:   getStr("id"),
		ServerName: firstNonEmpty(getStr("sni"), getStr("host"), getStr("add")),
		Security:   firstNonEmpty(getStr("tls"), "none"),
		Network:    firstNonEmpty(getStr("net"), "tcp"),
	}, nil
}

// ParseSubscription parses either plain newline-delimited URIs or a Base64-encoded subscription blob.
func ParseSubscription(data string) ([]*Node, error) {
	s := strings.TrimSpace(data)
	if !strings.Contains(s, "://") {
		if dec, err := decodeBase64Flex(s); err == nil {
			s = string(dec)
		}
	}
	var nodes []*Node
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n, err := ParseURI(line)
		if err != nil {
			continue
		}
		nodes = append(nodes, n)
	}
	return nodes, nil
}

func decodeBase64Flex(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
