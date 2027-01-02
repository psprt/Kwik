package sub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/psprt/kwik/pkg/config"
)

// Node represents a normalized proxy node parsed from a share URI or subscription.
type Node struct {
	Protocol   string            `json:"protocol"` // kpp, vless, trojan, ss, vmess, anytls, tuic, hysteria2
	Name       string            `json:"name"`
	Server     string            `json:"server"`
	Port       int               `json:"port"`
	Password   string            `json:"password,omitempty"` // UUID / password / PSK
	UUID       string            `json:"uuid,omitempty"`     // TUIC v5 UUID
	Method     string            `json:"method,omitempty"`   // SS cipher
	ServerName string            `json:"server_name,omitempty"`
	Security   string            `json:"security,omitempty"` // tls, reality, none
	PublicKey  string            `json:"public_key,omitempty"`
	ShortID    string            `json:"short_id,omitempty"`
	Network    string            `json:"network,omitempty"` // tcp, ws, grpc, quic
	ALPN       []string          `json:"alpn,omitempty"`
	Insecure   bool              `json:"insecure,omitempty"`
	Extra      map[string]string `json:"extra,omitempty"`
}

// ParseURI parses a single share URI (kpp://, ss://, anytls://, tuic://, hysteria2:// / hy2://, vless://, trojan://, vmess://).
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
	case "kpp", "vless", "trojan", "hysteria2", "anytls", "tuic", "socks5", "socks", "http", "https", "ssh", "wg", "wireguard", "naive+https", "naive+quic":
	default:
		return nil, fmt.Errorf("unsupported URI scheme %q", scheme)
	}
	if scheme == "socks" {
		scheme = "socks5"
	} else if scheme == "wg" {
		scheme = "wireguard"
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
		Insecure:   q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") || q.Get("allow_insecure") == "1" || q.Get("allowInsecure") == "1",
		Extra:      map[string]string{},
	}
	if scheme == "tuic" || scheme == "socks5" || scheme == "http" || scheme == "https" || scheme == "ssh" {
		n.UUID = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			n.Password = pw
		} else if scheme == "tuic" {
			n.Password = ""
		}
		if scheme == "tuic" {
			n.Network = "quic"
			if m := q.Get("udp_relay_mode"); m != "" {
				n.Extra["udp_relay_mode"] = m
			}
			if cc := q.Get("congestion_control"); cc != "" {
				n.Extra["cc"] = cc
			}
		}
	}
	if scheme == "hysteria2" {
		n.Network = "quic"
	}
	if scheme == "kpp" && n.Password == "" {
		n.Password = q.Get("psk")
	}
	if alpn := q.Get("alpn"); alpn != "" {
		for _, a := range strings.Split(alpn, ",") {
			if a = strings.TrimSpace(a); a != "" {
				n.ALPN = append(n.ALPN, a)
			}
		}
	}
	for _, k := range []string{"fp", "flow", "path", "host", "serviceName", "mode", "max_conns", "max_reuse", "padding_scheme", "plugin", "obfs", "obfs-password"} {
		if v := q.Get(k); v != "" {
			n.Extra[k] = v
		}
	}
	return n, nil
}

func parseSS(raw string) (*Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	name := u.Fragment
	q := u.Query()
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
		if idx := strings.IndexByte(body, '?'); idx >= 0 {
			q, _ = url.ParseQuery(body[idx+1:])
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
	n := &Node{
		Protocol:   "ss",
		Name:       name,
		Server:     host,
		Port:       port,
		Method:     method,
		Password:   password,
		ServerName: firstNonEmpty(q.Get("sni"), q.Get("peer"), host),
		Security:   firstNonEmpty(q.Get("security"), "none"),
		PublicKey:  q.Get("pbk"),
		ShortID:    q.Get("sid"),
		Network:    firstNonEmpty(q.Get("type"), q.Get("transport"), "tcp"),
		Insecure:   q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true"),
		Extra:      map[string]string{},
	}
	for _, k := range []string{"fp", "path", "host", "plugin"} {
		if v := q.Get(k); v != "" {
			n.Extra[k] = v
		}
	}
	if alpn := q.Get("alpn"); alpn != "" {
		for _, a := range strings.Split(alpn, ",") {
			if a = strings.TrimSpace(a); a != "" {
				n.ALPN = append(n.ALPN, a)
			}
		}
	}
	return n, nil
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
		Extra:      map[string]string{},
	}, nil
}

// ToOutbound converts a parsed share URI node into a runnable Kwik config.Outbound.
func (n *Node) ToOutbound(tag string) (config.Outbound, error) {
	if tag == "" {
		tag = "proxy"
	}
	addr := net.JoinHostPort(n.Server, strconv.Itoa(n.Port))
	fp := ""
	if n.Extra != nil {
		fp = n.Extra["fp"]
	}
	composeTransport := func(defaultSec string) string {
		sec := strings.ToLower(strings.TrimSpace(n.Security))
		if sec == "" {
			sec = defaultSec
		}
		netKind := strings.ToLower(strings.TrimSpace(n.Network))
		prefix := ""
		switch netKind {
		case "splithttp":
			netKind = "xhttp"
			prefix = "xhttp+"
		case "ws", "httpupgrade", "grpc", "xhttp":
			prefix = netKind + "+"
		}
		switch sec {
		case "reality":
			return prefix + "reality"
		case "tls":
			if fp != "" {
				return prefix + "utls"
			}
			return prefix + "tls"
		default:
			if prefix != "" {
				return netKind
			}
			return "tcp"
		}
	}

	out := config.Outbound{
		Tag:         tag,
		Server:      addr,
		ServerName:  n.ServerName,
		Fingerprint: fp,
		ALPN:        n.ALPN,
		Insecure:    n.Insecure,
	}
	if n.Extra != nil {
		out.WSPath = n.Extra["path"]
		out.WSHost = n.Extra["host"]
		out.GRPCServiceName = n.Extra["serviceName"]
		if strings.EqualFold(n.Network, "xhttp") || strings.EqualFold(n.Network, "splithttp") {
			out.XHTTPPath = n.Extra["path"]
			out.XHTTPMode = n.Extra["mode"]
			if v, err := strconv.Atoi(n.Extra["max_conns"]); err == nil && v > 0 {
				out.XHTTPMaxConns = v
			}
			if v, err := strconv.Atoi(n.Extra["max_reuse"]); err == nil && v > 0 {
				out.XHTTPMaxReuse = v
			}
		}
		out.PaddingScheme = n.Extra["padding_scheme"]
		out.UDPRelayMode = n.Extra["udp_relay_mode"]
	}
	if n.PublicKey != "" || strings.EqualFold(n.Security, "reality") {
		out.Reality = config.RealityConfig{
			Enabled:    true,
			PublicKey:  n.PublicKey,
			ShortID:    n.ShortID,
			ServerName: n.ServerName,
		}
	}

	switch strings.ToLower(n.Protocol) {
	case "kpp":
		out.Type = "kpp"
		out.PSK = n.Password
		if strings.EqualFold(n.Network, "quic") {
			out.Transport = "quic"
		} else if strings.EqualFold(n.Security, "reality") {
			out.Transport = "reality"
		} else {
			out.Transport = "tls"
		}
	case "ss", "shadowsocks":
		out.Type = "ss"
		out.Method = n.Method
		out.Password = n.Password
		out.Transport = composeTransport("none")
	case "anytls":
		out.Type = "anytls"
		out.Password = n.Password
		out.Transport = composeTransport("tls")
	case "tuic":
		out.Type = "tuic"
		out.UUID = n.UUID
		out.Password = n.Password
		out.Transport = "quic"
	case "hysteria2", "hy2":
		out.Type = "hysteria2"
		out.Password = n.Password
		out.Transport = "quic"
	case "vless":
		out.Type = "vless"
		out.UUID = n.Password
		out.Transport = composeTransport("tls")
		if n.Extra != nil {
			out.Flow = n.Extra["flow"]
		}
	case "trojan":
		out.Type = "trojan"
		out.Password = n.Password
		out.Transport = composeTransport("tls")
	case "socks5", "socks":
		out.Type = "socks5"
		out.Username = n.UUID
		out.Password = n.Password
		out.Transport = "tcp"
	case "http", "https":
		out.Type = n.Protocol
		out.Username = n.UUID
		out.Password = n.Password
		if n.Protocol == "https" {
			out.Transport = "tls"
		} else {
			out.Transport = "tcp"
		}
	case "naive+https", "naive+quic":
		out.Type = "naive"
		out.Password = n.Password
		out.QUIC = n.Protocol == "naive+quic"
		out.Transport = "tls"
	case "ssh":
		out.Type = "ssh"
		out.Username = n.UUID
		out.Password = n.Password
		out.Transport = "tcp"
	default:
		return config.Outbound{}, fmt.Errorf("protocol %q is parsed but not yet wired in outbound", n.Protocol)
	}
	return out, nil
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
