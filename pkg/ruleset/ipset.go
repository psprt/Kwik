package ruleset

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sort"
)

// Range4 represents an inclusive IPv4 address interval [From, To].
type Range4 struct {
	From uint32
	To   uint32
}

// Range6 represents an inclusive IPv6 address interval [From, To].
type Range6 struct {
	From [16]byte
	To   [16]byte
}

// IPRangeSet stores sorted, merged non-overlapping IPv4 and IPv6 intervals
// supporting O(log N) binary-search membership lookup.
type IPRangeSet struct {
	ranges4 []Range4
	ranges6 []Range6
}

// AddPrefix inserts a CIDR prefix into the set. Call Finalize before Contains.
func (s *IPRangeSet) AddPrefix(p netip.Prefix) {
	if !p.IsValid() {
		return
	}
	p = p.Masked()
	addr := p.Addr()
	if addr.Is4In6() {
		addr = addr.Unmap()
		bits := p.Bits() - 96
		if bits < 0 {
			bits = 0
		}
		p = netip.PrefixFrom(addr, bits)
	}
	if addr.Is4() {
		a4 := addr.As4()
		from := binary.BigEndian.Uint32(a4[:])
		var to uint32
		if p.Bits() == 0 {
			to = 0xFFFFFFFF
		} else {
			mask := uint32(0xFFFFFFFF) << uint(32-p.Bits())
			from &= mask
			to = from | ^mask
		}
		s.ranges4 = append(s.ranges4, Range4{From: from, To: to})
		return
	}
	from := addr.As16()
	var to [16]byte
	bits := p.Bits()
	for i := range 16 {
		rem := bits - i*8
		switch {
		case rem >= 8:
			to[i] = from[i]
		case rem <= 0:
			from[i] = 0
			to[i] = 0xFF
		default:
			mask := byte(0xFF) << uint(8-rem)
			from[i] &= mask
			to[i] = from[i] | ^mask
		}
	}
	s.ranges6 = append(s.ranges6, Range6{From: from, To: to})
}

// Finalize sorts and merges overlapping or adjacent IP ranges.
func (s *IPRangeSet) Finalize() {
	if len(s.ranges4) > 1 {
		slices.SortFunc(s.ranges4, func(a, b Range4) int {
			if a.From != b.From {
				if a.From < b.From {
					return -1
				}
				return 1
			}
			if a.To < b.To {
				return -1
			}
			if a.To > b.To {
				return 1
			}
			return 0
		})
		merged := s.ranges4[:1]
		for _, r := range s.ranges4[1:] {
			last := &merged[len(merged)-1]
			if last.To == 0xFFFFFFFF || r.From <= last.To+1 {
				if r.To > last.To {
					last.To = r.To
				}
			} else {
				merged = append(merged, r)
			}
		}
		s.ranges4 = slices.Clip(merged)
	}

	if len(s.ranges6) > 1 {
		slices.SortFunc(s.ranges6, func(a, b Range6) int {
			if c := bytes.Compare(a.From[:], b.From[:]); c != 0 {
				return c
			}
			return bytes.Compare(a.To[:], b.To[:])
		})
		merged := s.ranges6[:1]
		for _, r := range s.ranges6[1:] {
			last := &merged[len(merged)-1]
			next := inc16(last.To)
			if isMax16(last.To) || bytes.Compare(r.From[:], next[:]) <= 0 {
				if bytes.Compare(r.To[:], last.To[:]) > 0 {
					last.To = r.To
				}
			} else {
				merged = append(merged, r)
			}
		}
		s.ranges6 = slices.Clip(merged)
	}
}

// Count returns total merged IPv4 + IPv6 interval count.
func (s *IPRangeSet) Count() int {
	if s == nil {
		return 0
	}
	return len(s.ranges4) + len(s.ranges6)
}

// Contains reports whether addr falls inside any stored interval (O(log N)).
func (s *IPRangeSet) Contains(addr netip.Addr) bool {
	if s == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		if len(s.ranges4) == 0 {
			return false
		}
		a4 := addr.As4()
		v := binary.BigEndian.Uint32(a4[:])
		idx := sort.Search(len(s.ranges4), func(i int) bool {
			return s.ranges4[i].To >= v
		})
		return idx < len(s.ranges4) && s.ranges4[idx].From <= v
	}
	if len(s.ranges6) == 0 {
		return false
	}
	a16 := addr.As16()
	idx := sort.Search(len(s.ranges6), func(i int) bool {
		return bytes.Compare(s.ranges6[i].To[:], a16[:]) >= 0
	})
	return idx < len(s.ranges6) && bytes.Compare(s.ranges6[idx].From[:], a16[:]) <= 0
}

// ReadSRSIPSet decodes a transparent proxy SRS binary IP set:
// uint8 version (1) + big-endian uint64 count + pairs of (uvarint addrLen, addrBytes).
func ReadSRSIPSet(r *bufio.Reader) (*IPRangeSet, error) {
	ver, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if ver != 1 {
		return nil, errors.New("ruleset: unsupported SRS ipset version")
	}
	var length uint64
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length > 1<<22 {
		return nil, errors.New("ruleset: SRS ipset too large")
	}
	set := &IPRangeSet{}
	for range length {
		var from, to [16]byte
		fromLen, err := readIPSetAddr(r, &from)
		if err != nil {
			return nil, err
		}
		toLen, err := readIPSetAddr(r, &to)
		if err != nil {
			return nil, err
		}
		if fromLen != toLen {
			return nil, errors.New("ruleset: mismatched IP range lengths")
		}
		if fromLen == 4 {
			set.ranges4 = append(set.ranges4, Range4{
				From: binary.BigEndian.Uint32(from[:4]),
				To:   binary.BigEndian.Uint32(to[:4]),
			})
		} else {
			set.ranges6 = append(set.ranges6, Range6{From: from, To: to})
		}
	}
	set.Finalize()
	return set, nil
}

// WriteSRSIPSet encodes s in exact transparent proxy SRS binary IP set wire format.
func WriteSRSIPSet(w io.Writer, s *IPRangeSet) error {
	if _, err := w.Write([]byte{1}); err != nil {
		return err
	}
	var n uint64
	if s != nil {
		n = uint64(len(s.ranges4) + len(s.ranges6))
	}
	if err := binary.Write(w, binary.BigEndian, n); err != nil {
		return err
	}
	if s == nil {
		return nil
	}
	for _, r := range s.ranges4 {
		var from, to [4]byte
		binary.BigEndian.PutUint32(from[:], r.From)
		binary.BigEndian.PutUint32(to[:], r.To)
		if err := writeIPSetAddr(w, from[:]); err != nil {
			return err
		}
		if err := writeIPSetAddr(w, to[:]); err != nil {
			return err
		}
	}
	for _, r := range s.ranges6 {
		if err := writeIPSetAddr(w, r.From[:]); err != nil {
			return err
		}
		if err := writeIPSetAddr(w, r.To[:]); err != nil {
			return err
		}
	}
	return nil
}

func readIPSetAddr(r *bufio.Reader, dst *[16]byte) (int, error) {
	addrLen, err := binary.ReadUvarint(r)
	if err != nil {
		return 0, err
	}
	if addrLen != 4 && addrLen != 16 {
		return 0, errors.New("ruleset: invalid IP address length in SRS ipset")
	}
	if _, err := io.ReadFull(r, dst[:addrLen]); err != nil {
		return 0, err
	}
	return int(addrLen), nil
}

func writeIPSetAddr(w io.Writer, addr []byte) error {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], uint64(len(addr)))
	if _, err := w.Write(buf[:n]); err != nil {
		return err
	}
	_, err := w.Write(addr)
	return err
}

func readPrefix(r *bufio.Reader) (netip.Prefix, error) {
	var buf [16]byte
	n, err := readIPSetAddr(r, &buf)
	if err != nil {
		return netip.Prefix{}, err
	}
	bits, err := r.ReadByte()
	if err != nil {
		return netip.Prefix{}, err
	}
	var addr netip.Addr
	if n == 4 {
		addr = netip.AddrFrom4([4]byte(buf[:4]))
	} else {
		addr = netip.AddrFrom16(buf)
	}
	return netip.PrefixFrom(addr, int(bits)), nil
}

func isMax16(b [16]byte) bool {
	for _, x := range b {
		if x != 0xFF {
			return false
		}
	}
	return true
}

func inc16(b [16]byte) [16]byte {
	for i := 15; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			break
		}
	}
	return b
}
