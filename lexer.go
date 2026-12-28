package whois

import (
	"strings"
	"unicode"
)

// TokenType represents the type of token
type TokenType int

const (
	TOKEN_EOF TokenType = iota
	TOKEN_NEWLINE
	TOKEN_SECTION_BREAK
	TOKEN_WHITESPACE
	TOKEN_COMMENT
	TOKEN_BRACKET_OPEN
	TOKEN_BRACKET_CLOSE
	TOKEN_COLON
	TOKEN_TAB
	TOKEN_DOT
	TOKEN_IDENTIFIER
	TOKEN_TEXT
	TOKEN_URL
)

// Token represents a lexical token from the WHOIS data
type Token struct {
	Type   TokenType
	Lexeme string // The actual text
	Line   int
	Column int
}

// Lexer performs lexical analysis on WHOIS data
type Lexer struct {
	raw    string
	runes  []rune
	pos    int
	line   int
	column int
	// inLine is set once the current line has content, i.e. anything but
	// indentation. Comment markers only count before that.
	inLine bool
	tokens []Token
}

// NewLexer creates a new lexer
func NewLexer(raw string) *Lexer {
	raw = normalizeText(raw)
	return &Lexer{
		raw:    raw,
		runes:  []rune(raw),
		pos:    0,
		line:   1,
		column: 1,
		tokens: make([]Token, 0),
	}
}

// normalizeText drops a leading byte order mark and converts CRLF and bare CR
// line endings to LF, so neither ends up inside a key or value.
func normalizeText(s string) string {
	s = strings.TrimPrefix(s, "\uFEFF")
	if strings.Contains(s, "\r") {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
	}
	return s
}

// Tokenize performs lexical analysis and returns a list of tokens
func (l *Lexer) Tokenize() []Token {
	for l.pos < len(l.runes) {
		l.scanToken()
	}

	// Add EOF token
	l.tokens = append(l.tokens, Token{
		Type:   TOKEN_EOF,
		Lexeme: "",
		Line:   l.line,
		Column: l.column,
	})

	// Post-process: convert consecutive newlines to section breaks
	l.tokens = l.processSectionBreaks(l.tokens)

	return l.tokens
}

// processSectionBreaks converts consecutive newlines into section break tokens
func (l *Lexer) processSectionBreaks(tokens []Token) []Token {
	result := make([]Token, 0, len(tokens))
	i := 0

	for i < len(tokens) {
		// Skip comments and whitespace at the beginning
		if tokens[i].Type == TOKEN_COMMENT || tokens[i].Type == TOKEN_WHITESPACE {
			result = append(result, tokens[i])
			i++
			continue
		}

		// Check if we have a newline
		if tokens[i].Type == TOKEN_NEWLINE {
			newlineStart := i
			newlineCount := 0

			// Count consecutive newlines (allowing whitespace and comments between them)
			for i < len(tokens) {
				if tokens[i].Type == TOKEN_NEWLINE {
					newlineCount++
					i++
				} else if tokens[i].Type == TOKEN_WHITESPACE || tokens[i].Type == TOKEN_COMMENT {
					// Skip whitespace and comments between newlines
					i++
				} else {
					break
				}
			}

			// If we found 2+ newlines, emit a section break
			if newlineCount >= 2 {
				result = append(result, Token{
					Type:   TOKEN_SECTION_BREAK,
					Lexeme: "",
					Line:   tokens[newlineStart].Line,
					Column: tokens[newlineStart].Column,
				})
			} else {
				// Emit the single newline
				result = append(result, tokens[newlineStart])
			}
		} else {
			result = append(result, tokens[i])
			i++
		}
	}

	return result
}

// scanToken scans the next token
func (l *Lexer) scanToken() {
	ch := l.current()

	if l.atCommentMarker() && (!l.inLine || l.restIsDashes()) {
		l.scanComment()
		return
	}
	if !unicode.IsSpace(ch) {
		l.inLine = true
	}

	switch ch {
	case '\n':
		l.addToken(TOKEN_NEWLINE, string(ch))
		l.advance()
		l.line++
		l.column = 1
		l.inLine = false

	case '\t':
		l.addToken(TOKEN_TAB, string(ch))
		l.advance()

	case '[':
		l.addToken(TOKEN_BRACKET_OPEN, string(ch))
		l.advance()

	case ']':
		l.addToken(TOKEN_BRACKET_CLOSE, string(ch))
		l.advance()

	case ':':
		l.addToken(TOKEN_COLON, string(ch))
		l.advance()

	case '.':
		l.addToken(TOKEN_DOT, string(ch))
		l.advance()

	case ' ':
		l.scanWhitespace()

	case 'h':
		if l.matchString("http://") || l.matchString("https://") {
			l.scanURL()
		} else {
			l.scanText()
		}

	default:
		if unicode.IsSpace(ch) {
			l.scanWhitespace()
		} else {
			l.scanText()
		}
	}
}

// atCommentMarker reports whether the input at the current position starts
// with a comment marker. Only meaningful at the start of a line: elsewhere the
// same characters are data ("Street: #5 Main St").
func (l *Lexer) atCommentMarker() bool {
	switch l.current() {
	case '%', '#', ';':
		return true
	case '/':
		return l.peek() == '/'
	case '-':
		return l.peek() == '-'
	case '>':
		return l.peek() == '>' && l.peekNext() == '>'
	}
	return false
}

// restIsDashes reports whether only dashes remain on the line. That is a ruler
// or a blank value ("Fax: --"), not data.
func (l *Lexer) restIsDashes() bool {
	for _, r := range l.runes[l.pos:] {
		if r == '\n' {
			break
		}
		if r != '-' && !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// scanWhitespace scans consecutive whitespace characters
func (l *Lexer) scanWhitespace() {
	for l.pos < len(l.runes) && l.current() != '\n' && unicode.IsSpace(l.current()) {
		l.advance()
	}
}

// scanComment scans a comment line. If the comment looks like a .ua-style
// "% Administrative Contacts:" / "% Technical Contacts:" / "% Billing
// Contacts:" / "% Registrant:" section marker, emit a synthetic TEXT+COLON
// pair so the parser sees it as a real section header. Other comments are
// discarded as before.
func (l *Lexer) scanComment() {
	start := l.pos
	for l.pos < len(l.runes) && l.current() != '\n' {
		l.advance()
	}
	body := strings.TrimSpace(string(l.runes[start:l.pos]))
	// Strip leading comment marker chars (%, #, ;, --, //, >>>)
	body = strings.TrimLeft(body, "%#;-/> ")
	body = strings.TrimSpace(body)
	body = strings.TrimSuffix(body, ":")
	body = strings.TrimSpace(body)
	switch strings.ToLower(body) {
	case "registrant", "registrant contact", "registrant contacts":
		l.addToken(TOKEN_TEXT, "Registrant")
		l.addToken(TOKEN_COLON, ":")
	case "administrative", "administrative contact", "administrative contacts", "admin", "admin contact", "admin contacts":
		l.addToken(TOKEN_TEXT, "Administrative Contact")
		l.addToken(TOKEN_COLON, ":")
	case "technical", "technical contact", "technical contacts", "tech", "tech contact", "tech contacts":
		l.addToken(TOKEN_TEXT, "Technical Contact")
		l.addToken(TOKEN_COLON, ":")
	case "billing", "billing contact", "billing contacts":
		l.addToken(TOKEN_TEXT, "Billing Contact")
		l.addToken(TOKEN_COLON, ":")
	}
}

// scanURL scans a URL
func (l *Lexer) scanURL() {
	start, column := l.pos, l.column
	for l.pos < len(l.runes) && l.current() != '\n' && !unicode.IsSpace(l.current()) {
		l.advance()
	}
	lexeme := string(l.runes[start:l.pos])
	l.addTokenAt(TOKEN_URL, lexeme, column)
}

// scanText scans general text
func (l *Lexer) scanText() {
	start, column := l.pos, l.column
	for l.pos < len(l.runes) {
		ch := l.current()
		if ch == '\n' || ch == '\t' || ch == '[' || ch == ']' {
			break
		}

		// Special handling for colons - check if it's part of a URL
		if ch == ':' {
			// Check if this is a URL scheme (http:// or https://)
			if l.peek() == '/' && l.peekNext() == '/' {
				// It's a URL, keep scanning
				l.advance() // skip ':'
				l.advance() // skip first '/'
				l.advance() // skip second '/'
				continue
			}
			// Otherwise, it's a field separator, so stop
			break
		}

		l.advance()
	}
	lexeme := string(l.runes[start:l.pos])
	l.addTokenAt(TOKEN_TEXT, lexeme, column)
}

// Helper methods

func (l *Lexer) current() rune {
	if l.pos >= len(l.runes) {
		return 0
	}
	return l.runes[l.pos]
}

func (l *Lexer) peek() rune {
	if l.pos+1 >= len(l.runes) {
		return 0
	}
	return l.runes[l.pos+1]
}

func (l *Lexer) peekNext() rune {
	if l.pos+2 >= len(l.runes) {
		return 0
	}
	return l.runes[l.pos+2]
}

func (l *Lexer) advance() {
	if l.pos < len(l.runes) {
		l.pos++
		l.column++
	}
}

func (l *Lexer) matchString(s string) bool {
	runes := []rune(s)
	if l.pos+len(runes) > len(l.runes) {
		return false
	}
	for i, r := range runes {
		if l.runes[l.pos+i] != r {
			return false
		}
	}
	return true
}

// addToken records a token that starts at the current position.
func (l *Lexer) addToken(tokenType TokenType, lexeme string) {
	l.addTokenAt(tokenType, lexeme, l.column)
}

// addTokenAt records a token that starts at the given column of this line.
func (l *Lexer) addTokenAt(tokenType TokenType, lexeme string, column int) {
	l.tokens = append(l.tokens, Token{
		Type:   tokenType,
		Lexeme: lexeme,
		Line:   l.line,
		Column: column,
	})
}

// Parse is a convenience method that lexes and parses in one step
func (l *Lexer) Parse() *AST {
	tokens := l.Tokenize()
	parser := NewParser(tokens)
	return parser.Parse()
}

// ParseToWhoisInfo is a convenience method that lexes, parses, and extracts
// to WhoisInfo. Before tokenizing, it classifies the raw response: if the
// body is a not-found / available / throttle / empty notice, it returns a
// WhoisInfo with only Status populated and skips the (futile) extraction
// pass. Callers can branch on info.Status to distinguish "no record"
// responses from real records that happen to have most fields blank.
func (l *Lexer) ParseToWhoisInfo() *WhoisInfo {
	status, info := classify(l.raw)
	if status != StatusOK {
		return &WhoisInfo{Status: status}
	}
	if info == nil {
		info = Extract(l.Parse())
	}
	if info == nil {
		info = &WhoisInfo{}
	}
	info.Status = status
	return info
}

// tokenTypeName returns the string name of a token type
func tokenTypeName(t TokenType) string {
	switch t {
	case TOKEN_EOF:
		return "EOF"
	case TOKEN_NEWLINE:
		return "NEWLINE"
	case TOKEN_SECTION_BREAK:
		return "SECTION_BREAK"
	case TOKEN_WHITESPACE:
		return "WHITESPACE"
	case TOKEN_COMMENT:
		return "COMMENT"
	case TOKEN_BRACKET_OPEN:
		return "BRACKET_OPEN"
	case TOKEN_BRACKET_CLOSE:
		return "BRACKET_CLOSE"
	case TOKEN_COLON:
		return "COLON"
	case TOKEN_TAB:
		return "TAB"
	case TOKEN_DOT:
		return "DOT"
	case TOKEN_IDENTIFIER:
		return "IDENTIFIER"
	case TOKEN_TEXT:
		return "TEXT"
	case TOKEN_URL:
		return "URL"
	default:
		return "UNKNOWN"
	}
}
