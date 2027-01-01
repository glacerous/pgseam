// Package sqllex provides a lightweight PostgreSQL lexical scanner.
// It handles line comments, nested block comments, standard and E'' strings,
// double-quoted identifiers, dollar-quoted strings, and $N parameters.
package sqllex

import (
	"strings"
)

type TokenKind int

const (
	TokIdent TokenKind = iota
	TokQuotedIdent
	TokString
	TokNumber
	TokLParen
	TokRParen
	TokComma
	TokSemi
	TokDot
	TokParam
	TokOther
)

type Token struct {
	Kind  TokenKind
	Raw   string
	Lower string
	Start int
	End   int
}

type Statement struct {
	Tokens []Token
	SQL    string
	Start  int
	End    int
}

// Lex tokenizes a PostgreSQL SQL string, skipping whitespace and comments.
func Lex(sql string) []Token {
	var toks []Token
	n := len(sql)
	i := 0

	for i < n {
		c := sql[i]

		// Whitespace
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' {
			i++
			continue
		}

		// Line comment: -- ...\n
		if c == '-' && i+1 < n && sql[i+1] == '-' {
			i += 2
			for i < n && sql[i] != '\n' {
				i++
			}
			continue
		}

		// Nested block comment: /* /* ... */ */
		if c == '/' && i+1 < n && sql[i+1] == '*' {
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if sql[i] == '/' && i+1 < n && sql[i+1] == '*' {
					depth++
					i += 2
				} else if sql[i] == '*' && i+1 < n && sql[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			continue
		}

		// Escape string literal: E'...' or e'...'
		if (c == 'E' || c == 'e') && i+1 < n && sql[i+1] == '\'' {
			start := i
			i = scanEscapeString(sql, i+2)
			raw := sql[start:i]
			toks = append(toks, Token{Kind: TokString, Raw: raw, Lower: strings.ToLower(raw), Start: start, End: i})
			continue
		}

		// Standard single-quoted string: '...'
		if c == '\'' {
			start := i
			i = scanStdString(sql, i+1)
			raw := sql[start:i]
			toks = append(toks, Token{Kind: TokString, Raw: raw, Lower: strings.ToLower(raw), Start: start, End: i})
			continue
		}

		// Double-quoted identifier: "..."
		if c == '"' {
			start := i
			end, unesc := scanQuotedIdent(sql, i+1)
			toks = append(toks, Token{Kind: TokQuotedIdent, Raw: sql[start:end], Lower: strings.ToLower(unesc), Start: start, End: end})
			i = end
			continue
		}

		// Dollar-quoted string ($tag$...$tag$) or positional parameter ($1)
		if c == '$' {
			if end, ok := matchDollarQuote(sql, i); ok {
				raw := sql[i:end]
				toks = append(toks, Token{Kind: TokString, Raw: raw, Lower: raw, Start: i, End: end})
				i = end
				continue
			}
			if i+1 < n && isDigit(sql[i+1]) {
				start := i
				i++
				for i < n && isDigit(sql[i]) {
					i++
				}
				raw := sql[start:i]
				toks = append(toks, Token{Kind: TokParam, Raw: raw, Lower: raw, Start: start, End: i})
				continue
			}
			toks = append(toks, Token{Kind: TokOther, Raw: "$", Lower: "$", Start: i, End: i + 1})
			i++
			continue
		}

		// Single-character delimiters
		switch c {
		case '(':
			toks = append(toks, Token{Kind: TokLParen, Raw: "(", Lower: "(", Start: i, End: i + 1})
			i++
			continue
		case ')':
			toks = append(toks, Token{Kind: TokRParen, Raw: ")", Lower: ")", Start: i, End: i + 1})
			i++
			continue
		case ',':
			toks = append(toks, Token{Kind: TokComma, Raw: ",", Lower: ",", Start: i, End: i + 1})
			i++
			continue
		case ';':
			toks = append(toks, Token{Kind: TokSemi, Raw: ";", Lower: ";", Start: i, End: i + 1})
			i++
			continue
		case '.':
			toks = append(toks, Token{Kind: TokDot, Raw: ".", Lower: ".", Start: i, End: i + 1})
			i++
			continue
		}

		// Numbers
		if isDigit(c) {
			start := i
			i++
			hasDot := false
			for i < n {
				if isDigit(sql[i]) {
					i++
					continue
				}
				if sql[i] == '.' && !hasDot && i+1 < n && isDigit(sql[i+1]) {
					hasDot = true
					i++
					continue
				}
				break
			}
			raw := sql[start:i]
			toks = append(toks, Token{Kind: TokNumber, Raw: raw, Lower: raw, Start: start, End: i})
			continue
		}

		// Unquoted identifier / keyword
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentCont(sql[i]) {
				i++
			}
			raw := sql[start:i]
			toks = append(toks, Token{Kind: TokIdent, Raw: raw, Lower: strings.ToLower(raw), Start: start, End: i})
			continue
		}

		// Any other character
		toks = append(toks, Token{Kind: TokOther, Raw: sql[i : i+1], Lower: sql[i : i+1], Start: i, End: i + 1})
		i++
	}

	return toks
}

// SplitStatements splits SQL on top-level semicolons outside strings and comments.
// Empty statements are omitted.
func SplitStatements(sql string) []Statement {
	toks := Lex(sql)
	var stmts []Statement
	var cur []Token

	flush := func() {
		if len(cur) == 0 {
			return
		}
		start := cur[0].Start
		end := cur[len(cur)-1].End
		stmts = append(stmts, Statement{
			Tokens: cur,
			SQL:    strings.TrimSpace(sql[start:end]),
			Start:  start,
			End:    end,
		})
		cur = nil
	}

	for _, tok := range toks {
		if tok.Kind == TokSemi {
			flush()
			continue
		}
		cur = append(cur, tok)
	}
	flush()
	return stmts
}

// RedactLiterals replaces string literal contents (including E'' and dollar-quoted
// strings) with '?' while preserving SQL structure and comments.
func RedactLiterals(sql string) string {
	toks := Lex(sql)
	if len(toks) == 0 {
		return sql
	}
	var b strings.Builder
	b.Grow(len(sql))
	pos := 0
	replaced := false
	for _, tok := range toks {
		if tok.Kind != TokString {
			continue
		}
		b.WriteString(sql[pos:tok.Start])
		b.WriteString("'?'")
		pos = tok.End
		replaced = true
	}
	if !replaced {
		return sql
	}
	b.WriteString(sql[pos:])
	return b.String()
}

func scanStdString(sql string, i int) int {
	n := len(sql)
	for i < n {
		if sql[i] == '\'' {
			if i+1 < n && sql[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func scanEscapeString(sql string, i int) int {
	n := len(sql)
	for i < n {
		if sql[i] == '\\' {
			if i+1 < n {
				i += 2
				continue
			}
			return n
		}
		if sql[i] == '\'' {
			if i+1 < n && sql[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func scanQuotedIdent(sql string, i int) (int, string) {
	n := len(sql)
	var b strings.Builder
	for i < n {
		if sql[i] == '"' {
			if i+1 < n && sql[i+1] == '"' {
				b.WriteByte('"')
				i += 2
				continue
			}
			return i + 1, b.String()
		}
		b.WriteByte(sql[i])
		i++
	}
	return n, b.String()
}

// matchDollarQuote checks for $$...$$ or $tag$...$tag$ starting at index start.
// Tags must be empty or match [A-Za-z_][A-Za-z0-9_]* so $1 parameters are excluded.
func matchDollarQuote(sql string, start int) (int, bool) {
	n := len(sql)
	i := start + 1
	if i >= n {
		return 0, false
	}
	if sql[i] == '$' {
		// Empty tag: $$
		i++
	} else if isTagStart(sql[i]) {
		i++
		for i < n && isTagCont(sql[i]) {
			i++
		}
		if i >= n || sql[i] != '$' {
			return 0, false
		}
		i++
	} else {
		return 0, false
	}

	tag := sql[start:i]
	closeIdx := strings.Index(sql[i:], tag)
	if closeIdx < 0 {
		return n, true
	}
	return i + closeIdx + len(tag), true
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isIdentStart(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c >= 0x80
}

func isIdentCont(c byte) bool {
	return isIdentStart(c) || isDigit(c) || c == '$'
}

func isTagStart(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
}

func isTagCont(c byte) bool {
	return isTagStart(c) || isDigit(c)
}
