package ruleset

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	prefixLabel = '\r'
	rootLabel   = '\n'
	anyLabel    = '*'
	suffixLabel = '\b'
)

var (
	succinctMask      [65]uint64
	succinctRMaskUpto [64]uint64
	select8Lookup     [256 * 8]uint8
)

func init() {
	for i := range 65 {
		succinctMask[i] = (1 << uint(i)) - 1
	}
	for i := range 64 {
		maskUpto := (uint64(1) << uint(i+1)) - 1
		succinctRMaskUpto[i] = ^maskUpto
	}
	for i := range 256 {
		w := uint8(i)
		for j := range 8 {
			x := bits.TrailingZeros8(w)
			w &= w - 1
			select8Lookup[i*8+j] = uint8(x)
		}
	}
}

type succinctSet struct {
	leaves      []uint64
	labelBitmap []uint64
	labels      []byte
	ranks       []int32
	selects     []int32
}

func newSuccinctSet(keys []string) *succinctSet {
	ss := &succinctSet{}
	if len(keys) == 0 {
		setBit(&ss.labelBitmap, 0, 1)
		ss.init()
		return ss
	}
	lIdx := 0
	type qElt struct{ s, e, col int }
	queue := []qElt{{0, len(keys), 0}}
	for i := 0; i < len(queue); i++ {
		elt := queue[i]
		if elt.col == len(keys[elt.s]) {
			elt.s++
			setBit(&ss.leaves, i, 1)
		}
		for j := elt.s; j < elt.e; {
			frm := j
			for ; j < elt.e && keys[j][elt.col] == keys[frm][elt.col]; j++ {
			}
			queue = append(queue, qElt{frm, j, elt.col + 1})
			ss.labels = append(ss.labels, keys[frm][elt.col])
			setBit(&ss.labelBitmap, lIdx, 0)
			lIdx++
		}
		setBit(&ss.labelBitmap, lIdx, 1)
		lIdx++
	}
	ss.init()
	return ss
}

func (ss *succinctSet) init() {
	ss.selects, ss.ranks = indexSelect32R64(ss.labelBitmap)
}

func (ss *succinctSet) Write(w io.Writer) error {
	if _, err := w.Write([]byte{0}); err != nil {
		return err
	}
	if err := writeUint64Slice(w, ss.leaves); err != nil {
		return err
	}
	if err := writeUint64Slice(w, ss.labelBitmap); err != nil {
		return err
	}
	return writeByteSlice(w, ss.labels)
}

func readSuccinctSet(r *bufio.Reader) (*succinctSet, error) {
	if _, err := r.ReadByte(); err != nil {
		return nil, err
	}
	leaves, err := readUint64Slice(r)
	if err != nil {
		return nil, err
	}
	labelBitmap, err := readUint64Slice(r)
	if err != nil {
		return nil, err
	}
	labels, err := readByteSlice(r)
	if err != nil {
		return nil, err
	}
	onesCount := 0
	lastOneIndex := -1
	for wordIndex, word := range labelBitmap {
		onesCount += bits.OnesCount64(word)
		if word != 0 {
			lastOneIndex = wordIndex<<6 | (63 - bits.LeadingZeros64(word))
		}
	}
	zerosCount := lastOneIndex + 1 - onesCount
	if onesCount != zerosCount+1 || len(labels) != zerosCount {
		return nil, errors.New("ruleset: malformed succinct domain set")
	}
	leavesWordCount := (onesCount + 63) >> 6
	if len(leaves) < leavesWordCount {
		leaves = append(leaves, make([]uint64, leavesWordCount-len(leaves))...)
	}
	ss := &succinctSet{
		leaves:      leaves,
		labelBitmap: labelBitmap,
		labels:      labels,
	}
	ss.init()
	return ss, nil
}

func (ss *succinctSet) keys() []string {
	var result []string
	var currentKey []byte
	type frame struct {
		nodeID, bmIdx int
	}
	if getBit(ss.leaves, 0) != 0 {
		result = append(result, "")
	}
	stack := []frame{{0, 0}}
	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.bmIdx>>6 >= len(ss.labelBitmap) || getBit(ss.labelBitmap, top.bmIdx) != 0 {
			stack = stack[:len(stack)-1]
			if len(stack) > 0 {
				currentKey = currentKey[:len(currentKey)-1]
				stack[len(stack)-1].bmIdx++
			}
			continue
		}
		currentKey = append(currentKey, ss.labels[top.bmIdx-top.nodeID])
		nextNodeID := countZeros(ss.labelBitmap, ss.ranks, top.bmIdx+1)
		nextBmIdx := selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nextNodeID-1) + 1
		if getBit(ss.leaves, nextNodeID) != 0 {
			result = append(result, string(currentKey))
		}
		stack = append(stack, frame{nextNodeID, nextBmIdx})
	}
	return result
}

// SuccinctDomainMatcher implements a compact succinct reversed-label domain matcher.
type SuccinctDomainMatcher struct {
	set   *succinctSet
	count int
}

// NewSuccinctDomainMatcher builds a compact succinct trie from exact domains and domain suffixes.
func NewSuccinctDomainMatcher(domains, domainSuffix []string) *SuccinctDomainMatcher {
	domainList := make([]string, 0, len(domains)+2*len(domainSuffix))
	seen := make(map[string]bool, len(domains)+2*len(domainSuffix))
	for _, raw := range domainSuffix {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		if d[0] == '.' {
			domainList = append(domainList, reverseDomain(string(prefixLabel)+d))
		} else {
			domainList = append(domainList, reverseDomain(string(rootLabel)+d))
		}
	}
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		domainList = append(domainList, reverseDomain(d))
	}
	sort.Strings(domainList)
	domainList = slices.Compact(domainList)
	return &SuccinctDomainMatcher{
		set:   newSuccinctSet(domainList),
		count: len(domainList),
	}
}

// ReadSuccinctDomainMatcher decodes a binary .srs succinct domain matcher from r.
func ReadSuccinctDomainMatcher(r *bufio.Reader) (*SuccinctDomainMatcher, error) {
	ss, err := readSuccinctSet(r)
	if err != nil {
		return nil, err
	}
	count := 0
	for _, w := range ss.leaves {
		count += bits.OnesCount64(w)
	}
	return &SuccinctDomainMatcher{set: ss, count: count}, nil
}

// Write encodes the matcher in standard binary .srs wire format.
func (m *SuccinctDomainMatcher) Write(w io.Writer) error {
	return m.set.Write(w)
}

// Count returns the approximate number of distinct domain entries stored.
func (m *SuccinctDomainMatcher) Count() int {
	if m == nil {
		return 0
	}
	return m.count
}

// Match returns true if domain matches any exact domain or domain suffix rule.
func (m *SuccinctDomainMatcher) Match(domain string) bool {
	if m == nil || m.set == nil || len(m.set.labelBitmap) == 0 {
		return false
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return false
	}
	return m.has(reverseDomain(domain))
}

func (m *SuccinctDomainMatcher) has(key string) bool {
	ss := m.set
	var nodeID, bmIdx int
	for i := 0; i < len(key); i++ {
		currentChar := key[i]
		for ; ; bmIdx++ {
			if bmIdx>>6 >= len(ss.labelBitmap) || getBit(ss.labelBitmap, bmIdx) != 0 {
				return false
			}
			labelIdx := bmIdx - nodeID
			if labelIdx < 0 || labelIdx >= len(ss.labels) {
				return false
			}
			nextLabel := ss.labels[labelIdx]
			if nextLabel == prefixLabel {
				return true
			}
			if nextLabel == rootLabel {
				nextNodeID := countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
				hasNext := nextNodeID>>6 < len(ss.leaves) && getBit(ss.leaves, nextNodeID) != 0
				if currentChar == '.' && hasNext {
					return true
				}
			}
			if nextLabel == currentChar {
				break
			}
		}
		nodeID = countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
		bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeID-1) + 1
	}
	if nodeID>>6 < len(ss.leaves) && getBit(ss.leaves, nodeID) != 0 {
		return true
	}
	for ; ; bmIdx++ {
		if bmIdx>>6 >= len(ss.labelBitmap) || getBit(ss.labelBitmap, bmIdx) != 0 {
			return false
		}
		labelIdx := bmIdx - nodeID
		if labelIdx < 0 || labelIdx >= len(ss.labels) {
			return false
		}
		nextLabel := ss.labels[labelIdx]
		if nextLabel == prefixLabel || nextLabel == rootLabel {
			return true
		}
	}
}

// Dump extracts the exact domains and domain suffixes stored in the matcher.
func (m *SuccinctDomainMatcher) Dump() (domains, suffixes []string) {
	if m == nil || m.set == nil {
		return nil, nil
	}
	domainMap := make(map[string]bool)
	prefixMap := make(map[string]bool)
	for _, key := range m.set.keys() {
		key = reverseDomain(key)
		if key == "" {
			continue
		}
		switch key[0] {
		case prefixLabel:
			prefixMap[key[1:]] = true
		case rootLabel:
			suffixes = append(suffixes, key[1:])
		default:
			domainMap[key] = true
		}
	}
	for rawPrefix := range prefixMap {
		if len(rawPrefix) > 0 && rawPrefix[0] == '.' {
			if root := rawPrefix[1:]; domainMap[root] {
				delete(domainMap, root)
				suffixes = append(suffixes, root)
				continue
			}
		}
		suffixes = append(suffixes, rawPrefix)
	}
	for d := range domainMap {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	sort.Strings(suffixes)
	return domains, suffixes
}

// AdGuardMatcher implements a compact succinct AdGuard domain rule matcher.
type AdGuardMatcher struct {
	set   *succinctSet
	count int
}

// NewAdGuardMatcher compiles AdGuard domain rules (e.g. "||example.com^", "|sub.example.com^").
func NewAdGuardMatcher(ruleLines []string) *AdGuardMatcher {
	ruleList := make([]string, 0, len(ruleLines))
	for _, line := range ruleLines {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" {
			continue
		}
		var isSuffix, hasStart, hasEnd bool
		if strings.HasPrefix(line, "||") {
			line = line[2:]
			isSuffix = true
		} else if strings.HasPrefix(line, "|") {
			line = line[1:]
			hasStart = true
		}
		if strings.HasSuffix(line, "^") {
			line = line[:len(line)-1]
			hasEnd = true
		}
		if isSuffix {
			line = string(rootLabel) + line
		} else if !hasStart {
			line = string(prefixLabel) + line
		}
		if !hasEnd {
			line = strings.TrimSuffix(line, ".")
			line += string(suffixLabel)
		}
		ruleList = append(ruleList, reverseDomain(line))
	}
	sort.Strings(ruleList)
	ruleList = slices.Compact(ruleList)
	return &AdGuardMatcher{
		set:   newSuccinctSet(ruleList),
		count: len(ruleList),
	}
}

// ReadAdGuardMatcher decodes a binary .srs AdGuardMatcher from r.
func ReadAdGuardMatcher(r *bufio.Reader) (*AdGuardMatcher, error) {
	ss, err := readSuccinctSet(r)
	if err != nil {
		return nil, err
	}
	count := 0
	for _, w := range ss.leaves {
		count += bits.OnesCount64(w)
	}
	return &AdGuardMatcher{set: ss, count: count}, nil
}

// Write encodes the AdGuardMatcher in standard binary .srs wire format.
func (m *AdGuardMatcher) Write(w io.Writer) error {
	return m.set.Write(w)
}

// Count returns the approximate number of rules stored.
func (m *AdGuardMatcher) Count() int {
	if m == nil {
		return 0
	}
	return m.count
}

// Match returns true if domain matches any AdGuard rule in the set.
func (m *AdGuardMatcher) Match(domain string) bool {
	if m == nil || m.set == nil || len(m.set.labelBitmap) == 0 {
		return false
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return false
	}
	key := reverseDomain(domain)
	if m.has([]byte(key), 0, 0, 0) {
		return true
	}
	for {
		if m.has([]byte(string(suffixLabel)+key), 0, 0, 0) {
			return true
		}
		idx := strings.IndexByte(key, '.')
		if idx == -1 {
			return false
		}
		key = key[idx+1:]
	}
}

func (m *AdGuardMatcher) has(key []byte, nodeID, bmIdx, depth int) bool {
	if depth > 100 || m.set == nil {
		return false
	}
	ss := m.set
	for i := 0; i < len(key); i++ {
		currentChar := key[i]
		found := false
		for ; ; bmIdx++ {
			if bmIdx>>6 >= len(ss.labelBitmap) || getBit(ss.labelBitmap, bmIdx) != 0 {
				break
			}
			labelIdx := bmIdx - nodeID
			if labelIdx < 0 || labelIdx >= len(ss.labels) {
				return false
			}
			nextLabel := ss.labels[labelIdx]
			if nextLabel == prefixLabel {
				return true
			}
			if nextLabel == rootLabel {
				nextNodeID := countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
				if currentChar == '.' && nextNodeID>>6 < len(ss.leaves) && getBit(ss.leaves, nextNodeID) != 0 {
					return true
				}
			}
			if nextLabel == anyLabel {
				nextNodeID := countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
				nextBmIdx := selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nextNodeID-1) + 1
				for j := i; j <= len(key); j++ {
					if m.has(key[j:], nextNodeID, nextBmIdx, depth+1) {
						return true
					}
				}
			}
			if nextLabel == currentChar {
				found = true
				break
			}
		}
		if !found {
			return false
		}
		nodeID = countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
		bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeID-1) + 1
	}
	if nodeID>>6 < len(ss.leaves) && getBit(ss.leaves, nodeID) != 0 {
		return true
	}
	for ; ; bmIdx++ {
		if bmIdx>>6 >= len(ss.labelBitmap) || getBit(ss.labelBitmap, bmIdx) != 0 {
			return false
		}
		labelIdx := bmIdx - nodeID
		if labelIdx < 0 || labelIdx >= len(ss.labels) {
			return false
		}
		nextLabel := ss.labels[labelIdx]
		if nextLabel == prefixLabel || nextLabel == rootLabel {
			return true
		}
	}
}

func reverseDomain(domain string) string {
	l := len(domain)
	b := make([]byte, l)
	for i := 0; i < l; {
		r, n := utf8.DecodeRuneInString(domain[i:])
		i += n
		utf8.EncodeRune(b[l-i:], r)
	}
	return string(b)
}

func setBit(bm *[]uint64, i int, v int) {
	for i>>6 >= len(*bm) {
		*bm = append(*bm, 0)
	}
	(*bm)[i>>6] |= uint64(v) << uint(i&63)
}

func getBit(bm []uint64, i int) uint64 {
	if i>>6 >= len(bm) {
		return 0
	}
	return bm[i>>6] & (1 << uint(i&63))
}

func countZeros(bm []uint64, ranks []int32, i int) int {
	a, _ := rank64(bm, ranks, int32(i))
	return i - int(a)
}

func selectIthOne(bm []uint64, ranks, selects []int32, i int) int {
	if i < 0 || len(selects) == 0 {
		return len(bm) << 6
	}
	a, _ := select32R64(bm, selects, ranks, int32(i))
	return int(a)
}

func rank64(words []uint64, rindex []int32, i int32) (int32, int32) {
	wordI := i >> 6
	if int(wordI) >= len(words) {
		return rindex[len(words)], 0
	}
	j := uint32(i & 63)
	n := rindex[wordI]
	w := words[wordI]
	c1 := n + int32(bits.OnesCount64(w&succinctMask[j]))
	return c1, int32(w>>uint(j)) & 1
}

func indexRank64(words []uint64) []int32 {
	idx := make([]int32, len(words)+1)
	n := int32(0)
	for i := range len(words) {
		idx[i] = n
		n += int32(bits.OnesCount64(words[i]))
	}
	idx[len(words)] = n
	return idx
}

func select32R64(words []uint64, selectIndex, rankIndex []int32, i int32) (int32, int32) {
	l := int32(len(words))
	si := i >> 5
	if int(si) >= len(selectIndex) {
		return l << 6, l << 6
	}
	wordI := selectIndex[si] >> 6
	for wordI+1 < int32(len(rankIndex)) && rankIndex[wordI+1] <= i {
		wordI++
	}
	if wordI >= l {
		return l << 6, l << 6
	}
	w := words[wordI]
	ww := w
	base := wordI << 6
	findIth := int(i - rankIndex[wordI])
	offset := int32(0)
	ones := bits.OnesCount32(uint32(ww))
	if ones <= findIth {
		findIth -= ones
		offset |= 32
		ww >>= 32
	}
	ones = bits.OnesCount16(uint16(ww))
	if ones <= findIth {
		findIth -= ones
		offset |= 16
		ww >>= 16
	}
	ones = bits.OnesCount8(uint8(ww))
	var a int32
	if ones <= findIth {
		a = int32(select8Lookup[(ww>>5)&0x7f8|uint64(findIth-ones)]) + offset + 8
	} else {
		a = int32(select8Lookup[(ww&0xff)<<3|uint64(findIth)]) + offset
	}
	a += base
	w &= succinctRMaskUpto[a&63]
	if w != 0 {
		return a, base + int32(bits.TrailingZeros64(w))
	}
	wordI++
	for ; wordI < l; wordI++ {
		w = words[wordI]
		if w != 0 {
			return a, wordI<<6 + int32(bits.TrailingZeros64(w))
		}
	}
	return a, l << 6
}

func indexSelect32R64(words []uint64) ([]int32, []int32) {
	l := len(words) << 6
	sidx := make([]int32, 0, len(words)+1)
	ith := -1
	for i := range l {
		if words[i>>6]&(1<<uint(i&63)) != 0 {
			ith++
			if ith&31 == 0 {
				sidx = append(sidx, int32(i))
			}
		}
	}
	sidx = append(sidx[:0:0], sidx...)
	return sidx, indexRank64(words)
}

func readUint64Slice(r *bufio.Reader) ([]uint64, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > 1<<24 {
		return nil, errors.New("ruleset: uint64 slice too large")
	}
	out := make([]uint64, n)
	if n == 0 {
		return out, nil
	}
	if err := binary.Read(r, binary.BigEndian, out); err != nil {
		return nil, err
	}
	return out, nil
}

func writeUint64Slice(w io.Writer, value []uint64) error {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], uint64(len(value)))
	if _, err := w.Write(buf[:n]); err != nil {
		return err
	}
	if len(value) == 0 {
		return nil
	}
	return binary.Write(w, binary.BigEndian, value)
}

func readByteSlice(r *bufio.Reader) ([]byte, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > 64<<20 {
		return nil, errors.New("ruleset: byte slice too large")
	}
	out := make([]byte, n)
	if n == 0 {
		return out, nil
	}
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func writeByteSlice(w io.Writer, value []byte) error {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], uint64(len(value)))
	if _, err := w.Write(buf[:n]); err != nil {
		return err
	}
	if len(value) == 0 {
		return nil
	}
	_, err := w.Write(value)
	return err
}
