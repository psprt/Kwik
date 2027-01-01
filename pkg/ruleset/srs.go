package ruleset

import (
	"bufio"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// SRSMagicBytes is the 3-byte binary .srs rule-set header magic.
var SRSMagicBytes = [3]byte{0x53, 0x52, 0x53} // "SRS"

const (
	SRSVersion1 uint8 = 1
	SRSVersion2 uint8 = 2
	SRSVersion3 uint8 = 3

	srsMaxLogicalDepth = 100

	ruleItemQueryType               uint8 = 0
	ruleItemNetwork                 uint8 = 1
	ruleItemDomain                  uint8 = 2
	ruleItemDomainKeyword           uint8 = 3
	ruleItemDomainRegex             uint8 = 4
	ruleItemSourceIPCIDR            uint8 = 5
	ruleItemIPCIDR                  uint8 = 6
	ruleItemSourcePort              uint8 = 7
	ruleItemSourcePortRange         uint8 = 8
	ruleItemPort                    uint8 = 9
	ruleItemPortRange               uint8 = 10
	ruleItemProcessName             uint8 = 11
	ruleItemProcessPath             uint8 = 12
	ruleItemPackageName             uint8 = 13
	ruleItemWIFISSID                uint8 = 14
	ruleItemWIFIBSSID               uint8 = 15
	ruleItemAdGuardDomain           uint8 = 16
	ruleItemProcessPathRegex        uint8 = 17
	ruleItemNetworkType             uint8 = 18
	ruleItemNetworkIsExpensive      uint8 = 19
	ruleItemNetworkIsConstrained    uint8 = 20
	ruleItemNetworkInterfaceAddress uint8 = 21
	ruleItemDefaultInterfaceAddress uint8 = 22
	ruleItemPackageNameRegex        uint8 = 23
	ruleItemFinal                   uint8 = 0xFF
)

// MatchMeta describes a connection/packet to match against rules and rule-sets.
type MatchMeta struct {
	Host         string
	IP           netip.Addr
	SrcIP        netip.Addr // client source IP for src_ip_cidr rules
	Port         uint16
	Network      string // "tcp" or "udp"
	Protocol     string // "tls", "http", "quic", etc.
	InInterface  string // inbound network interface name
	ProcessName  string // local process name (Linux /proc best-effort)
	Inbound      string // inbound tag (e.g. "tun", "mixed-in", "ktp-exit")
	OutboundMode string // active global outbound mode (e.g. "rule", "global", "direct", custom)
}

// Stats summarizes the compiled contents of a RuleSet.
type Stats struct {
	Version  uint8
	Format   string
	Rules    int
	Domains  int
	IPRanges int
	Keywords int
	Regexes  int
}

// PortRange represents an inclusive port range [Start, End].
type PortRange struct {
	Start uint16
	End   uint16
}

// CompiledRule represents either a default headless rule or a logical AND/OR rule.
type CompiledRule struct {
	IsLogical bool
	ModeOr    bool // false=AND, true=OR
	Children  []CompiledRule
	Invert    bool

	Networks      map[string]bool
	DomainMatcher *SuccinctDomainMatcher
	AdGuard       *AdGuardMatcher
	Keywords      []string
	Regexes       []*regexp.Regexp
	IPSet         *IPRangeSet
	SourceIPSet   *IPRangeSet
	Ports         map[uint16]bool
	PortRanges    []PortRange
	SourcePorts   map[uint16]bool
	SrcPortRanges []PortRange

	// Retained for optional serialization/export in SRS Writer tests.
	rawDomains  []string
	rawSuffixes []string
	rawAdGuard  []string
	rawNetList  []string
	rawPortList []uint16
	rawPortRStr []string
	rawRegexStr []string
	rawQueryTyp []uint16
}

// RuleSet is a compiled collection of rules loaded from .srs, .list, or JSONC source.
type RuleSet struct {
	Version uint8
	Format  string
	Rules   []CompiledRule
}

// Match returns true if any top-level rule in the RuleSet matches meta.
func (rs *RuleSet) Match(meta MatchMeta) bool {
	if rs == nil {
		return false
	}
	meta.Host = strings.ToLower(strings.TrimSuffix(meta.Host, "."))
	meta.Network = strings.ToLower(meta.Network)
	meta.Protocol = strings.ToLower(meta.Protocol)
	for i := range rs.Rules {
		if rs.Rules[i].Match(meta) {
			return true
		}
	}
	return false
}

// Match evaluates a single rule against meta.
func (r *CompiledRule) Match(meta MatchMeta) bool {
	var matched bool
	if r.IsLogical {
		if len(r.Children) == 0 {
			matched = false
		} else if r.ModeOr {
			matched = false
			for i := range r.Children {
				if r.Children[i].Match(meta) {
					matched = true
					break
				}
			}
		} else {
			matched = true
			for i := range r.Children {
				if !r.Children[i].Match(meta) {
					matched = false
					break
				}
			}
		}
	} else {
		matched = r.matchDefault(meta)
	}
	if r.Invert {
		return !matched
	}
	return matched
}

func (r *CompiledRule) matchDefault(meta MatchMeta) bool {
	hasAny := false
	// Within a default rule, different item categories are ANDed,
	// while domain/domain_suffix/domain_keyword/domain_regex/adguard are ORed together
	// (domain conditions form one group).
	if len(r.Networks) > 0 {
		hasAny = true
		if meta.Network == "" || !r.Networks[meta.Network] {
			return false
		}
	}

	hasDomainCond := r.DomainMatcher != nil || r.AdGuard != nil || len(r.Keywords) > 0 || len(r.Regexes) > 0
	if hasDomainCond {
		hasAny = true
		domOK := false
		if meta.Host != "" {
			if r.DomainMatcher != nil && r.DomainMatcher.Match(meta.Host) {
				domOK = true
			}
			if !domOK && r.AdGuard != nil && r.AdGuard.Match(meta.Host) {
				domOK = true
			}
			if !domOK && len(r.Keywords) > 0 {
				for _, kw := range r.Keywords {
					if strings.Contains(meta.Host, kw) {
						domOK = true
						break
					}
				}
			}
			if !domOK && len(r.Regexes) > 0 {
				for _, re := range r.Regexes {
					if re.MatchString(meta.Host) {
						domOK = true
						break
					}
				}
			}
		}
		if !domOK {
			return false
		}
	}

	if r.IPSet != nil {
		hasAny = true
		if !meta.IP.IsValid() || !r.IPSet.Contains(meta.IP) {
			return false
		}
	}

	if len(r.Ports) > 0 || len(r.PortRanges) > 0 {
		hasAny = true
		portOK := false
		if meta.Port > 0 {
			if r.Ports[meta.Port] {
				portOK = true
			}
			if !portOK {
				for _, pr := range r.PortRanges {
					if meta.Port >= pr.Start && meta.Port <= pr.End {
						portOK = true
						break
					}
				}
			}
		}
		if !portOK {
			return false
		}
	}

	return hasAny
}

// Stats computes aggregate counts across all rules (including nested logical rules).
func (rs *RuleSet) Stats() Stats {
	st := Stats{}
	if rs == nil {
		return st
	}
	st.Version = rs.Version
	st.Format = rs.Format
	st.Rules = len(rs.Rules)
	var walk func(r *CompiledRule)
	walk = func(r *CompiledRule) {
		if r.IsLogical {
			for i := range r.Children {
				walk(&r.Children[i])
			}
			return
		}
		st.Domains += r.DomainMatcher.Count() + r.AdGuard.Count()
		st.IPRanges += r.IPSet.Count() + r.SourceIPSet.Count()
		st.Keywords += len(r.Keywords)
		st.Regexes += len(r.Regexes)
	}
	for i := range rs.Rules {
		walk(&rs.Rules[i])
	}
	return st
}

// ReadSRS parses a binary .srs rule-set (version 1..3).
func ReadSRS(r io.Reader) (*RuleSet, error) {
	var magic [3]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, fmt.Errorf("read SRS magic: %w", err)
	}
	if magic != SRSMagicBytes {
		return nil, errors.New("ruleset: invalid SRS magic header")
	}
	var version uint8
	if err := binary.Read(r, binary.BigEndian, &version); err != nil {
		return nil, fmt.Errorf("read SRS version: %w", err)
	}
	if version < SRSVersion1 || version > SRSVersion3 {
		return nil, fmt.Errorf("ruleset: unsupported SRS version %d", version)
	}
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("open SRS zlib stream: %w", err)
	}
	defer zr.Close()

	br := bufio.NewReader(zr)
	count, err := binary.ReadUvarint(br)
	if err != nil {
		return nil, fmt.Errorf("read SRS rule count: %w", err)
	}
	if count > 1<<20 {
		return nil, errors.New("ruleset: SRS rule count too large")
	}
	rs := &RuleSet{
		Version: version,
		Format:  "binary",
		Rules:   make([]CompiledRule, 0, count),
	}
	for i := range count {
		rule, err := readSRSRule(br, 0)
		if err != nil {
			return nil, fmt.Errorf("read SRS rule[%d]: %w", i, err)
		}
		rs.Rules = append(rs.Rules, rule)
	}
	return rs, nil
}

func readSRSRule(r *bufio.Reader, depth int) (CompiledRule, error) {
	if depth > srsMaxLogicalDepth {
		return CompiledRule{}, errors.New("logical rule nested too deep")
	}
	rt, err := r.ReadByte()
	if err != nil {
		return CompiledRule{}, err
	}
	switch rt {
	case 0:
		return readSRSDefaultRule(r)
	case 1:
		return readSRSLogicalRule(r, depth+1)
	default:
		return CompiledRule{}, fmt.Errorf("unknown SRS rule type %d", rt)
	}
}

func readSRSDefaultRule(r *bufio.Reader) (CompiledRule, error) {
	var cr CompiledRule
	var lastItem uint8
	for {
		itemType, err := r.ReadByte()
		if err != nil {
			return CompiledRule{}, err
		}
		switch itemType {
		case ruleItemQueryType:
			qt, err := readUint16Slice(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.rawQueryTyp = qt
		case ruleItemNetwork:
			nets, err := readStringSlice(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.rawNetList = nets
			cr.Networks = make(map[string]bool, len(nets))
			for _, n := range nets {
				cr.Networks[strings.ToLower(n)] = true
			}
		case ruleItemDomain:
			m, err := ReadSuccinctDomainMatcher(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.DomainMatcher = m
		case ruleItemDomainKeyword:
			kws, err := readStringSlice(r)
			if err != nil {
				return CompiledRule{}, err
			}
			for _, kw := range kws {
				cr.Keywords = append(cr.Keywords, strings.ToLower(kw))
			}
		case ruleItemDomainRegex:
			res, err := readStringSlice(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.rawRegexStr = res
			for _, expr := range res {
				re, err := regexp.Compile(expr)
				if err != nil {
					return CompiledRule{}, fmt.Errorf("invalid domain_regex %q: %w", expr, err)
				}
				cr.Regexes = append(cr.Regexes, re)
			}
		case ruleItemSourceIPCIDR:
			set, err := ReadSRSIPSet(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.SourceIPSet = set
		case ruleItemIPCIDR:
			set, err := ReadSRSIPSet(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.IPSet = set
		case ruleItemSourcePort:
			ports, err := readUint16Slice(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.SourcePorts = make(map[uint16]bool, len(ports))
			for _, p := range ports {
				cr.SourcePorts[p] = true
			}
		case ruleItemSourcePortRange:
			rs, err := readStringSlice(r)
			if err != nil {
				return CompiledRule{}, err
			}
			for _, s := range rs {
				pr, err := ParsePortRange(s)
				if err != nil {
					return CompiledRule{}, err
				}
				cr.SrcPortRanges = append(cr.SrcPortRanges, pr)
			}
		case ruleItemPort:
			ports, err := readUint16Slice(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.rawPortList = ports
			cr.Ports = make(map[uint16]bool, len(ports))
			for _, p := range ports {
				cr.Ports[p] = true
			}
		case ruleItemPortRange:
			rs, err := readStringSlice(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.rawPortRStr = rs
			for _, s := range rs {
				pr, err := ParsePortRange(s)
				if err != nil {
					return CompiledRule{}, err
				}
				cr.PortRanges = append(cr.PortRanges, pr)
			}
		case ruleItemProcessName, ruleItemProcessPath, ruleItemPackageName,
			ruleItemWIFISSID, ruleItemWIFIBSSID, ruleItemProcessPathRegex, ruleItemPackageNameRegex:
			if _, err := readStringSlice(r); err != nil {
				return CompiledRule{}, err
			}
		case ruleItemAdGuardDomain:
			ag, err := ReadAdGuardMatcher(r)
			if err != nil {
				return CompiledRule{}, err
			}
			cr.AdGuard = ag
		case ruleItemNetworkType:
			if _, err := readByteSlice(r); err != nil {
				return CompiledRule{}, err
			}
		case ruleItemNetworkIsExpensive, ruleItemNetworkIsConstrained:
			// Boolean presence flags carry 0 extra bytes.
		case ruleItemNetworkInterfaceAddress:
			size, err := binary.ReadUvarint(r)
			if err != nil {
				return CompiledRule{}, err
			}
			for range size {
				if _, err := r.ReadByte(); err != nil {
					return CompiledRule{}, err
				}
				pCount, err := binary.ReadUvarint(r)
				if err != nil {
					return CompiledRule{}, err
				}
				for range pCount {
					if _, err := readPrefix(r); err != nil {
						return CompiledRule{}, err
					}
				}
			}
		case ruleItemDefaultInterfaceAddress:
			pCount, err := binary.ReadUvarint(r)
			if err != nil {
				return CompiledRule{}, err
			}
			for range pCount {
				if _, err := readPrefix(r); err != nil {
					return CompiledRule{}, err
				}
			}
		case ruleItemFinal:
			inv, err := r.ReadByte()
			if err != nil {
				return CompiledRule{}, err
			}
			cr.Invert = inv != 0
			return cr, nil
		default:
			return CompiledRule{}, fmt.Errorf("unknown SRS rule item type %d (last=%d)", itemType, lastItem)
		}
		lastItem = itemType
	}
}

func readSRSLogicalRule(r *bufio.Reader, depth int) (CompiledRule, error) {
	mode, err := r.ReadByte()
	if err != nil {
		return CompiledRule{}, err
	}
	if mode != 0 && mode != 1 {
		return CompiledRule{}, fmt.Errorf("unknown SRS logical mode %d", mode)
	}
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return CompiledRule{}, err
	}
	if n > 1<<16 {
		return CompiledRule{}, errors.New("ruleset: logical rule too large")
	}
	cr := CompiledRule{
		IsLogical: true,
		ModeOr:    mode == 1,
		Children:  make([]CompiledRule, 0, n),
	}
	for i := range n {
		child, err := readSRSRule(r, depth)
		if err != nil {
			return CompiledRule{}, fmt.Errorf("logical child[%d]: %w", i, err)
		}
		cr.Children = append(cr.Children, child)
	}
	inv, err := r.ReadByte()
	if err != nil {
		return CompiledRule{}, err
	}
	cr.Invert = inv != 0
	return cr, nil
}

// ParsePortRange parses port range syntax "start:end", ":end", "start:", or "port".
func ParsePortRange(s string) (PortRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PortRange{}, errors.New("empty port range")
	}
	if !strings.Contains(s, ":") {
		p, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return PortRange{}, fmt.Errorf("invalid port %q: %w", s, err)
		}
		return PortRange{Start: uint16(p), End: uint16(p)}, nil
	}
	parts := strings.SplitN(s, ":", 2)
	var start uint16 = 0
	var end uint16 = 65535
	if parts[0] != "" {
		v, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil {
			return PortRange{}, fmt.Errorf("invalid port range start %q: %w", s, err)
		}
		start = uint16(v)
	}
	if parts[1] != "" {
		v, err := strconv.ParseUint(parts[1], 10, 16)
		if err != nil {
			return PortRange{}, fmt.Errorf("invalid port range end %q: %w", s, err)
		}
		end = uint16(v)
	}
	if start > end {
		return PortRange{}, fmt.Errorf("invalid port range %q: start > end", s)
	}
	return PortRange{Start: start, End: end}, nil
}

// WriteSRS encodes a RuleSet into standard binary .srs format (useful for testing & tooling).
func WriteSRS(w io.Writer, rs *RuleSet, version uint8) error {
	if version == 0 {
		version = SRSVersion2
	}
	if version > SRSVersion3 {
		return fmt.Errorf("unsupported SRS write version %d", version)
	}
	if _, err := w.Write(SRSMagicBytes[:]); err != nil {
		return err
	}
	if err := binary.Write(w, binary.BigEndian, version); err != nil {
		return err
	}
	zw, err := zlib.NewWriterLevel(w, zlib.BestCompression)
	if err != nil {
		return err
	}
	bw := bufio.NewWriter(zw)
	if err := writeUvarint(bw, uint64(len(rs.Rules))); err != nil {
		return err
	}
	for i := range rs.Rules {
		if err := writeSRSRule(bw, &rs.Rules[i], version); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return zw.Close()
}

func writeSRSRule(w *bufio.Writer, r *CompiledRule, version uint8) error {
	if r.IsLogical {
		if err := w.WriteByte(1); err != nil {
			return err
		}
		mode := byte(0)
		if r.ModeOr {
			mode = 1
		}
		if err := w.WriteByte(mode); err != nil {
			return err
		}
		if err := writeUvarint(w, uint64(len(r.Children))); err != nil {
			return err
		}
		for i := range r.Children {
			if err := writeSRSRule(w, &r.Children[i], version); err != nil {
				return err
			}
		}
		return writeBool(w, r.Invert)
	}
	if err := w.WriteByte(0); err != nil {
		return err
	}
	if len(r.rawQueryTyp) > 0 {
		if err := writeItemUint16(w, ruleItemQueryType, r.rawQueryTyp); err != nil {
			return err
		}
	}
	if len(r.rawNetList) > 0 {
		if err := writeItemStrings(w, ruleItemNetwork, r.rawNetList); err != nil {
			return err
		}
	} else if len(r.Networks) > 0 {
		nets := make([]string, 0, len(r.Networks))
		for k := range r.Networks {
			nets = append(nets, k)
		}
		if err := writeItemStrings(w, ruleItemNetwork, nets); err != nil {
			return err
		}
	}
	if r.DomainMatcher != nil {
		if err := w.WriteByte(ruleItemDomain); err != nil {
			return err
		}
		if err := r.DomainMatcher.Write(w); err != nil {
			return err
		}
	} else if len(r.rawDomains) > 0 || len(r.rawSuffixes) > 0 {
		m := NewSuccinctDomainMatcher(r.rawDomains, r.rawSuffixes)
		if err := w.WriteByte(ruleItemDomain); err != nil {
			return err
		}
		if err := m.Write(w); err != nil {
			return err
		}
	}
	if len(r.Keywords) > 0 {
		if err := writeItemStrings(w, ruleItemDomainKeyword, r.Keywords); err != nil {
			return err
		}
	}
	if len(r.rawRegexStr) > 0 {
		if err := writeItemStrings(w, ruleItemDomainRegex, r.rawRegexStr); err != nil {
			return err
		}
	}
	if r.SourceIPSet != nil {
		if err := w.WriteByte(ruleItemSourceIPCIDR); err != nil {
			return err
		}
		if err := WriteSRSIPSet(w, r.SourceIPSet); err != nil {
			return err
		}
	}
	if r.IPSet != nil {
		if err := w.WriteByte(ruleItemIPCIDR); err != nil {
			return err
		}
		if err := WriteSRSIPSet(w, r.IPSet); err != nil {
			return err
		}
	}
	if len(r.rawPortList) > 0 {
		if err := writeItemUint16(w, ruleItemPort, r.rawPortList); err != nil {
			return err
		}
	}
	if len(r.rawPortRStr) > 0 {
		if err := writeItemStrings(w, ruleItemPortRange, r.rawPortRStr); err != nil {
			return err
		}
	}
	if r.AdGuard != nil || len(r.rawAdGuard) > 0 {
		if version < SRSVersion2 {
			return errors.New("AdGuard rules require SRS version >= 2")
		}
		ag := r.AdGuard
		if ag == nil {
			ag = NewAdGuardMatcher(r.rawAdGuard)
		}
		if err := w.WriteByte(ruleItemAdGuardDomain); err != nil {
			return err
		}
		if err := ag.Write(w); err != nil {
			return err
		}
	}
	if err := w.WriteByte(ruleItemFinal); err != nil {
		return err
	}
	return writeBool(w, r.Invert)
}

func readUint16Slice(r *bufio.Reader) ([]uint16, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > 1<<20 {
		return nil, errors.New("ruleset: uint16 slice too large")
	}
	out := make([]uint16, n)
	if n == 0 {
		return out, nil
	}
	if err := binary.Read(r, binary.BigEndian, out); err != nil {
		return nil, err
	}
	return out, nil
}

func readStringSlice(r *bufio.Reader) ([]string, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > 1<<20 {
		return nil, errors.New("ruleset: string slice too large")
	}
	out := make([]string, 0, n)
	for range n {
		b, err := readByteSlice(r)
		if err != nil {
			return nil, err
		}
		out = append(out, string(b))
	}
	return out, nil
}

func writeUvarint(w io.Writer, v uint64) error {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	_, err := w.Write(buf[:n])
	return err
}

func writeBool(w *bufio.Writer, b bool) error {
	if b {
		return w.WriteByte(1)
	}
	return w.WriteByte(0)
}

func writeItemUint16(w *bufio.Writer, itemType uint8, vals []uint16) error {
	if err := w.WriteByte(itemType); err != nil {
		return err
	}
	if err := writeUvarint(w, uint64(len(vals))); err != nil {
		return err
	}
	return binary.Write(w, binary.BigEndian, vals)
}

func writeItemStrings(w *bufio.Writer, itemType uint8, vals []string) error {
	if err := w.WriteByte(itemType); err != nil {
		return err
	}
	if err := writeUvarint(w, uint64(len(vals))); err != nil {
		return err
	}
	for _, s := range vals {
		if err := writeByteSlice(w, []byte(s)); err != nil {
			return err
		}
	}
	return nil
}
