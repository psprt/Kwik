package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ValidationResult reports structured JSONC/config validation diagnostics with 1-based line & column.
type ValidationResult struct {
	Valid  bool   `json:"valid"`
	Error  string `json:"error,omitempty"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
}

func offsetToLineCol(src []byte, offset int64) (line, col int) {
	if offset < 0 {
		return 0, 0
	}
	if int(offset) > len(src) {
		offset = int64(len(src))
	}
	line, col = 1, 1
	for i := 0; i < int(offset); i++ {
		if src[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

// ValidateJSONCWithDiag parses and validates JSONC content, returning exact 1-based line/column on syntax error.
func ValidateJSONCWithDiag(src []byte) ValidationResult {
	clean, err := StripJSONC(src)
	if err != nil {
		return ValidationResult{Valid: false, Error: err.Error(), Line: 1, Column: 1}
	}
	var cfg Config
	if err := json.Unmarshal(clean, &cfg); err != nil {
		var se *json.SyntaxError
		if errors.As(err, &se) {
			line, col := offsetToLineCol(clean, se.Offset)
			return ValidationResult{Valid: false, Error: se.Error(), Line: line, Column: col}
		}
		var ute *json.UnmarshalTypeError
		if errors.As(err, &ute) {
			line, col := offsetToLineCol(clean, ute.Offset)
			return ValidationResult{Valid: false, Error: ute.Error(), Line: line, Column: col}
		}
		return ValidationResult{Valid: false, Error: err.Error()}
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return ValidationResult{Valid: false, Error: err.Error()}
	}
	return ValidationResult{Valid: true}
}

type jsoncTokKind int

const (
	tokLBrace jsoncTokKind = iota
	tokRBrace
	tokLBracket
	tokRBracket
	tokColon
	tokComma
	tokString
	tokAtom
	tokLineComment
	tokBlockComment
	tokNewline
)

type jsoncTok struct {
	kind jsoncTokKind
	val  string
}

func lexJSONC(src []byte) ([]jsoncTok, error) {
	var toks []jsoncTok
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		switch {
		case c == '\r':
			i++
		case c == '\n':
			toks = append(toks, jsoncTok{kind: tokNewline, val: "\n"})
			i++
		case c == ' ' || c == '\t':
			i++
		case c == '{':
			toks = append(toks, jsoncTok{kind: tokLBrace, val: "{"})
			i++
		case c == '}':
			toks = append(toks, jsoncTok{kind: tokRBrace, val: "}"})
			i++
		case c == '[':
			toks = append(toks, jsoncTok{kind: tokLBracket, val: "["})
			i++
		case c == ']':
			toks = append(toks, jsoncTok{kind: tokRBracket, val: "]"})
			i++
		case c == ':':
			toks = append(toks, jsoncTok{kind: tokColon, val: ":"})
			i++
		case c == ',':
			toks = append(toks, jsoncTok{kind: tokComma, val: ","})
			i++
		case c == '/' && i+1 < n && src[i+1] == '/':
			start := i
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			toks = append(toks, jsoncTok{kind: tokLineComment, val: strings.TrimRight(string(src[start:i]), " \t\r")})
		case c == '/' && i+1 < n && src[i+1] == '*':
			start := i
			i += 2
			closed := false
			for i+1 < n {
				if src[i] == '*' && src[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated block comment in JSONC")
			}
			toks = append(toks, jsoncTok{kind: tokBlockComment, val: string(src[start:i])})
		case c == '"':
			start := i
			i++
			closed := false
			for i < n {
				ch := src[i]
				if ch == '\\' && i+1 < n {
					i += 2
					continue
				}
				if ch == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated string literal in JSONC")
			}
			toks = append(toks, jsoncTok{kind: tokString, val: string(src[start:i])})
		default:
			start := i
			for i < n {
				ch := src[i]
				if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
					ch == '{' || ch == '}' || ch == '[' || ch == ']' ||
					ch == ':' || ch == ',' || ch == '"' ||
					(ch == '/' && i+1 < n && (src[i+1] == '/' || src[i+1] == '*')) {
					break
				}
				i++
			}
			toks = append(toks, jsoncTok{kind: tokAtom, val: string(src[start:i])})
		}
	}
	return toks, nil
}

// FormatJSONC pretty-prints JSONC with 2-space indentation while preserving all
// // line comments, /* ... */ block comments, and intentional blank lines.
func FormatJSONC(src []byte) ([]byte, error) {
	// Ensure stripped JSON is syntactically valid before formatting.
	clean, err := StripJSONC(src)
	if err != nil {
		return nil, err
	}
	var dummy any
	if err := json.Unmarshal(clean, &dummy); err != nil {
		return nil, fmt.Errorf("json syntax error: %w", err)
	}
	toks, err := lexJSONC(src)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	depth := 0
	atLineStart := true
	nlCount := 0
	var inlineStack []bool
	inInline := func() bool {
		return len(inlineStack) > 0 && inlineStack[len(inlineStack)-1]
	}
	writeIndent := func() {
		for k := 0; k < depth; k++ {
			out.WriteString("  ")
		}
		atLineStart = false
	}
	ensureNewline := func() {
		if !atLineStart {
			out.WriteByte('\n')
			atLineStart = true
		}
	}
	nextSig := func(idx int) jsoncTokKind {
		for j := idx + 1; j < len(toks); j++ {
			if toks[j].kind != tokNewline && toks[j].kind != tokLineComment && toks[j].kind != tokBlockComment {
				return toks[j].kind
			}
		}
		return tokNewline
	}
	hasTrailingComment := func(idx int) bool {
		for j := idx + 1; j < len(toks); j++ {
			if toks[j].kind == tokNewline {
				return false
			}
			if toks[j].kind == tokLineComment || toks[j].kind == tokBlockComment {
				return true
			}
		}
		return false
	}
	// isInlineContainer reports whether the { or [ at idx closes on the same
	// source line with no embedded comments and a reasonable inline width.
	isInlineContainer := func(idx int) bool {
		if depth == 0 {
			return false
		}
		sub := 0
		width := 0
		for j := idx; j < len(toks); j++ {
			k := toks[j].kind
			if k == tokNewline || k == tokLineComment || k == tokBlockComment {
				return false
			}
			width += len(toks[j].val)
			if k == tokComma || k == tokColon {
				width++
			}
			if width > 120 {
				return false
			}
			switch k {
			case tokLBrace, tokLBracket:
				sub++
			case tokRBrace, tokRBracket:
				sub--
				if sub == 0 {
					return true
				}
			}
		}
		return false
	}

	for i := 0; i < len(toks); i++ {
		tk := toks[i]
		switch tk.kind {
		case tokNewline:
			nlCount++
			if !atLineStart {
				out.WriteByte('\n')
				atLineStart = true
			} else if nlCount >= 2 && out.Len() > 0 {
				// Preserve at most one intentional blank line between sections.
				b := out.Bytes()
				if len(b) < 2 || !(b[len(b)-1] == '\n' && b[len(b)-2] == '\n') {
					out.WriteByte('\n')
				}
			}
		case tokLineComment, tokBlockComment:
			nlCount = 0
			if atLineStart {
				writeIndent()
			} else {
				out.WriteByte(' ')
			}
			out.WriteString(tk.val)
			if tk.kind == tokLineComment {
				out.WriteByte('\n')
				atLineStart = true
			}
		case tokLBrace, tokLBracket:
			nlCount = 0
			if atLineStart {
				writeIndent()
			}
			out.WriteString(tk.val)
			closeKind := tokRBrace
			if tk.kind == tokLBracket {
				closeKind = tokRBracket
			}
			empty := nextSig(i) == closeKind && !hasTrailingComment(i)
			inline := !empty && isInlineContainer(i)
			inlineStack = append(inlineStack, inline)
			depth++
			if empty {
				// Keep empty {} or [] compact.
			} else if inline {
				if tk.kind == tokLBrace {
					out.WriteByte(' ')
				}
			} else if !hasTrailingComment(i) {
				out.WriteByte('\n')
				atLineStart = true
			}
		case tokRBrace, tokRBracket:
			nlCount = 0
			wasInline := false
			if len(inlineStack) > 0 {
				wasInline = inlineStack[len(inlineStack)-1]
				inlineStack = inlineStack[:len(inlineStack)-1]
			}
			if depth > 0 {
				depth--
			}
			// If immediately closing an empty container on same line, keep compact.
			prevOpen := false
			for j := i - 1; j >= 0; j-- {
				if toks[j].kind == tokNewline {
					break
				}
				if (tk.kind == tokRBrace && toks[j].kind == tokLBrace) ||
					(tk.kind == tokRBracket && toks[j].kind == tokLBracket) {
					prevOpen = true
				}
				break
			}
			if wasInline {
				if tk.kind == tokRBrace {
					out.WriteByte(' ')
				}
			} else if !prevOpen {
				ensureNewline()
				writeIndent()
			}
			out.WriteString(tk.val)
		case tokColon:
			nlCount = 0
			out.WriteString(": ")
		case tokComma:
			nlCount = 0
			out.WriteByte(',')
			if !hasTrailingComment(i) {
				if inInline() {
					out.WriteByte(' ')
				} else {
					out.WriteByte('\n')
					atLineStart = true
				}
			}
		case tokString, tokAtom:
			nlCount = 0
			if atLineStart {
				writeIndent()
			}
			out.WriteString(tk.val)
		}
	}
	res := bytes.TrimRight(out.Bytes(), " \t\r\n")
	res = append(res, '\n')
	return res, nil
}
