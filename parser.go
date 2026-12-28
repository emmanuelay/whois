package whois

import (
	"regexp"
	"strings"
)

// ASTNode represents a node in the abstract syntax tree.
// FieldCategory, ContactType: see whois.go for the typed const sets.
type ASTNode struct {
	Type          string // "KeyValue", "Comment", "Header", etc.
	Key           string
	Value         string
	Line          int
	FieldCategory FieldCategory // see CategoryDomain, CategoryContact, ...
	FieldName     string        // "name", "email", "status", "nameserver", etc.
	ContactType   ContactRole   // see RoleRegistrant, RoleAdmin, ...
}

// Section represents a logical section in WHOIS data.
type Section struct {
	Type   SectionType // see SectionDomain, SectionRegistrant, ...
	Nodes  []ASTNode   // Key-value pairs in this section
	Handle string      // nic-hdl or other handle identifier for this section
}

// AST represents the abstract syntax tree of WHOIS data
type AST struct {
	Nodes    []ASTNode // Flat list of all nodes (backwards compatibility)
	Sections []Section // Grouped by sections
}

// Parser builds an AST from tokens
type Parser struct {
	tokens            []Token
	current           int
	nodes             []ASTNode
	sections          []Section
	currentSection    []ASTNode
	lastHeaderKey     string
	contactLineNumber int // Tracks which line we're on within a contact section (for .edu format)
}

// NewParser creates a new parser
func NewParser(tokens []Token) *Parser {
	return &Parser{
		tokens:         tokens,
		current:        0,
		nodes:          make([]ASTNode, 0),
		sections:       make([]Section, 0),
		currentSection: make([]ASTNode, 0),
	}
}

// Parse builds an AST from the tokens
func (p *Parser) Parse() *AST {
	for !p.isAtEnd() {
		// Check for section break
		if p.peek().Type == TOKEN_SECTION_BREAK {
			// Special handling for contact headers: only finish section if we have data
			// This allows: "Registrant:" → blank line → data (tw_google.com.tw)
			// And also: "Technical:" → data → blank line → new section (tw_google.tw)
			if isEduFormatContactHeader(p.lastHeaderKey) {
				// .tw format: a contact header like "Registrant:" can sit at the end
				// of a section (right after the domain fields) followed by a blank line
				// and then the contact data. Finish any prior section but KEEP the
				// header active so the upcoming data lands in a new section labelled
				// by this contact role.
				if len(p.currentSection) > 0 {
					p.finishSection()
				}
				// else: keep lastHeaderKey active, allow data after blank line
			} else {
				// Normal section break handling
				p.finishSection()
				// Only reset lastHeaderKey if it's not a multi-line header
				// Multi-line headers like "Name Servers Information:" may have blank lines (SECTION_BREAK) before values
				if p.lastHeaderKey != "" && !isMultiLineHeader(p.lastHeaderKey) {
					p.lastHeaderKey = ""
				}
				// "Domain status" is in multiLineHeaders for continuation
				// purposes but should NOT survive a blank line — otherwise
				// .name's footer text gets swallowed as status continuation.
				if strings.EqualFold(strings.TrimSpace(p.lastHeaderKey), "domain status") {
					p.lastHeaderKey = ""
				}
			}
			p.advance()
			continue
		}

		p.parseLine()
	}

	// Finish the last section
	p.finishSection()

	// Build the raw AST.
	ast := &AST{
		Nodes:    p.nodes,
		Sections: p.sections,
	}

	// Post-pass 1: Classify every node. Until this runs, FieldCategory /
	// FieldName / ContactType are zero on every node — the parser is now
	// purely format-recognition + tokenisation.
	ClassifyAST(ast)
	// Keep p.sections in sync with the now-classified copies in the AST so
	// the section-management passes below see the same data.
	p.sections = ast.Sections

	// Post-pass 2: section pipeline — two phases.
	//   Phase A: reshape  = structural transformations + type assignment
	//   Phase B: dedup    = collapse same type+handle into one section
	// See sections.go for the breakdown.
	p.reshapeSections()
	p.dedupSections()

	ast.Sections = p.sections
	return ast
}

// finishSection completes the current section and starts a new one
func (p *Parser) finishSection() {
	if len(p.currentSection) > 0 {
		p.sections = append(p.sections, Section{
			Type:  "Unknown", // Will be identified later
			Nodes: p.currentSection,
		})
		p.currentSection = make([]ASTNode, 0)
	}
}

var (
	// registeredOnDate matches "Registered on 30th April 2003 at 00:00:00.000"
	// (.gg), whose first colon is part of the time.
	registeredOnDate = regexp.MustCompile(`(?i)^registered on \d`)
	// columnLine matches a hyphenated or underscored key and its value,
	// separated by at least two spaces.
	columnLine = regexp.MustCompile(`^([A-Za-z]+[-_][A-Za-z-]+)  +([^\s:].*)$`)
	// domainLine matches "Domain EXAMPLE.KG (ACTIVE)", or without the status.
	domainLine = regexp.MustCompile(`^Domain ([\w-]+(?:\.[\w-]+)+)(?: \((\w+)\))?$`)
)

// parseLine parses tokens for a single line
func (p *Parser) parseLine() {
	// Skip newlines at the beginning
	for !p.isAtEnd() && p.peek().Type == TOKEN_NEWLINE {
		// Note: Don't reset lastHeaderKey here - it needs to persist for multi-line headers
		// like "Name servers" followed by multiple nameserver lines
		p.advance()
	}

	if p.isAtEnd() {
		return
	}

	// Skip standalone URL lines (e.g., disclaimer URLs)
	if p.peek().Type == TOKEN_URL {
		p.consumeUntilNewline()
		return
	}

	// .tw format: "Record created on 2000-08-29 10:22:50 (UTC+8)" — the timestamp
	// contains colons that would otherwise trick parseColonFormat into producing
	// garbage. Try the no-colon date pattern matcher first, but only when the line
	// clearly starts with the .tw "Record " prefix to avoid stealing lines from
	// other formats whose values legitimately contain colons.
	{
		// peek past leading whitespace for the prefix check
		idx := p.current
		if idx < len(p.tokens) && p.tokens[idx].Type == TOKEN_WHITESPACE {
			idx++
		}
		if idx < len(p.tokens) && p.tokens[idx].Type == TOKEN_TEXT &&
			(strings.HasPrefix(strings.ToLower(p.tokens[idx].Lexeme), "record ") ||
				registeredOnDate.MatchString(p.tokens[idx].Lexeme)) {
			saved := p.current
			// skip whitespace so parseKeyValueWithoutColon sees the text first
			if p.peek().Type == TOKEN_WHITESPACE {
				p.advance()
			}
			if p.parseKeyValueWithoutColon() {
				return
			}
			p.current = saved
		}
	}

	// Try to parse different formats
	if p.peek().Type == TOKEN_TEXT && p.peekAhead(1).Type == TOKEN_DOT {
		// Possibly Japanese format: "a. [Domain Name] VALUE"
		if p.parseJapaneseFormat() {
			return
		}
	}

	// Alternate JP encoding: the lexer's scanText can swallow the dot+space into a
	// single TEXT token like "a. " (because '.' isn't a scanText break char). Detect
	// "<letter>. " followed immediately by BRACKET_OPEN and treat the same way.
	if p.peek().Type == TOKEN_TEXT && p.peekAhead(1).Type == TOKEN_BRACKET_OPEN {
		lex := p.peek().Lexeme
		if len(lex) >= 2 && lex[1] == '.' &&
			((lex[0] >= 'a' && lex[0] <= 'z') || (lex[0] >= 'A' && lex[0] <= 'Z')) &&
			strings.TrimSpace(lex[2:]) == "" {
			p.advance() // consume the "x. " prefix
			if p.parseBracketedFormat() {
				return
			}
		}
	}

	if p.peek().Type == TOKEN_BRACKET_OPEN {
		// Bracketed format: "[Domain Name]" or "[Domain Name] VALUE"
		if p.parseBracketedFormat() {
			return
		}
	}

	// If we have a lastHeaderKey, check for continuation lines
	// Handle TEXT-first, TAB-first, and plain TEXT continuation lines
	for p.lastHeaderKey != "" {
		// Case 1: Line starts with TAB (.edu format: tab-indented continuation)
		if p.peek().Type == TOKEN_TAB {
			p.advance() // skip the tab
			if !p.isAtEnd() && p.peek().Type == TOKEN_TEXT {
				value := p.collectLineText()
				if !shouldSkipValue(value) && value != "" {
					// Increment line counter for positional parsing
					p.contactLineNumber++
					// Use positional logic for .edu format (TAB-indented)
					smartKey := parseEduStyleContinuationValuePositional(p.lastHeaderKey, value, p.contactLineNumber)
					p.addNode("KeyValue", smartKey, value)
				}
				p.consumeUntilNewline()
				return
			}
			// If not TEXT after TAB, restore position and continue
			p.current--
		}

		// Case 2: Line starts with TEXT and has TAB (.ch format: nameserver lines with IPv6)
		if p.peek().Type == TOKEN_TEXT && p.findTokenInLine(TOKEN_TAB) != -1 {
			// But first check whether the text before the TAB is itself a known field name
			// (e.g. .ch: "First registration date\t31 May 1999" appearing right after a
			// "Name servers" multi-line block). If so, don't swallow it as a continuation —
			// clear the multi-line header and fall through to normal tab-format parsing.
			isNewField := false
			if keyText := p.peekKeyBeforeTab(); keyText != "" {
				// Narrow oracle — parser doesn't depend on the full
				// FieldCategory/FieldName/ContactType triple, just "is
				// this a known field key".
				isNewField = isKnownFieldKey(keyText)
			}
			if !isNewField {
				value := p.collectLineText()
				if !shouldSkipValue(value) && value != "" {
					p.addNode("KeyValue", p.lastHeaderKey, value)
				}
				p.consumeUntilNewline()
				return
			}
			p.lastHeaderKey = ""
			continue // re-enter loop with header cleared; loop guard exits, skipping Case 3
		}

		// Case 3: Line starts with TEXT but has no COLON (.hk/.tw format: plain continuation values)
		// Only treat as continuation if there's no colon (otherwise it's a new field)
		if p.peek().Type == TOKEN_TEXT {
			colonIdx := p.findTokenInLine(TOKEN_COLON)
			if colonIdx == -1 {
				// No colon found - this is a continuation line
				value := p.collectLineText()
				if !shouldSkipValue(value) && value != "" {
					// .tw uses positional logic for free-text lines under contact headers.
					// parseTwContactLine falls back to content-based for unambiguous tokens
					// (email/phone/"No.<n>") so the .tw_msn / .tw_google flows still work.
					var smartKey string
					if isEduFormatContactHeader(p.lastHeaderKey) {
						p.contactLineNumber++
						smartKey = parseTwContactLine(p.lastHeaderKey, value, p.contactLineNumber)
					} else {
						smartKey = parseEduStyleContinuationValue(p.lastHeaderKey, value)
					}
					p.addNode("KeyValue", smartKey, value)
				}
				p.consumeUntilNewline()
				return
			}
		}
		break // single-pass loop unless Case 2 explicitly continues
	}

	// Older .sk: "Domain-name         example.sk"
	if m := columnLine.FindStringSubmatch(p.peekLineText()); m != nil && isKnownFieldKey(m[1]) {
		p.collectLineText() // addNode takes the line number from the last token read
		p.addNode("KeyValue", m[1], m[2])
		p.consumeUntilNewline()
		return
	}

	// Check for colon format: "Key: Value"
	colonIdx := p.findTokenInLine(TOKEN_COLON)
	if colonIdx != -1 {
		if p.parseColonFormat() {
			return
		}
	}

	// Check for tab format: "Key\tValue" (only if not handled above)
	if p.findTokenInLine(TOKEN_TAB) != -1 {
		if p.parseTabFormat() {
			return
		}
	}

	// If we have a lastHeaderKey and this line is plain text (no tab, no colon)
	if p.lastHeaderKey != "" && p.peek().Type == TOKEN_TEXT {
		value := p.collectLineText()
		if !shouldSkipValue(value) && value != "" {
			p.addNode("KeyValue", p.lastHeaderKey, value)
		}
		p.consumeUntilNewline()
		return
	}

	// If we have a lastHeaderKey and this line starts with a tab (tab-indented continuation)
	if p.lastHeaderKey != "" && p.peek().Type == TOKEN_TAB {
		p.advance() // consume tab
		value := p.collectLineText()
		if !shouldSkipValue(value) && value != "" {
			p.addNode("KeyValue", p.lastHeaderKey, value)
		}
		p.consumeUntilNewline()
		return
	}

	// Try to parse "KEY VALUE" format without colon (e.g., .tw format)
	// "   Record expires on 2020-05-23 (YYYY-MM-DD)"
	if p.peek().Type == TOKEN_TEXT {
		if p.parseKeyValueWithoutColon() {
			return
		}
	}

	// Check if this is a plain text multi-line header (e.g., "Name servers" in .ch format)
	if p.peek().Type == TOKEN_TEXT {
		text := p.collectLineText()
		if isMultiLineHeader(text) {
			p.lastHeaderKey = text
			p.consumeUntilNewline()
			return
		}
		// .dk / .it-style colon-less section markers ("Registrant",
		// "Administrative", "Technical", "Billing", "Registrar"). Emit a
		// sectionheader so the splitter assigns the right type to the
		// following key/value block. .it uses both the singular form
		// ("Admin Contact") and the plural ("Technical Contacts") and
		// introduces the registrar block with a bare "Registrar" line.
		switch strings.ToLower(strings.TrimSpace(text)) {
		case "registrant", "holder":
			p.addNode("KeyValue", "Registrant", "")
			p.consumeUntilNewline()
			return
		case "administrative", "administrative contact", "admin contact":
			p.addNode("KeyValue", "Administrative Contact", "")
			p.consumeUntilNewline()
			return
		case "technical", "technical contact", "technical contacts", "tech":
			p.addNode("KeyValue", "Technical Contact", "")
			p.consumeUntilNewline()
			return
		case "billing", "billing contact":
			p.addNode("KeyValue", "Billing Contact", "")
			p.consumeUntilNewline()
			return
		case "registrar":
			// .it format: bare "Registrar" header introduces a keyed
			// sub-block (Organization/Name/Web/...). Emit a section
			// header node so the splitter labels the resulting section
			// as SectionRegistrar instead of letting it default to
			// Administrative via inferSectionType's name/org fallback.
			p.addNode("KeyValue", "Registrar", "")
			p.consumeUntilNewline()
			return
		}
		// If not a multi-line header, we've already consumed the line, so just continue
		p.consumeUntilNewline()
		return
	}

	// Otherwise, skip this line
	p.consumeUntilNewline()
}

// parseJapaneseFormat handles "a. [Domain Name] VALUE"
func (p *Parser) parseJapaneseFormat() bool {
	saved := p.current

	// Check pattern: TEXT DOT WHITESPACE BRACKET_OPEN
	if p.peek().Type != TOKEN_TEXT {
		return false
	}
	prefix := p.advance()

	if prefix.Lexeme == "" || len([]rune(prefix.Lexeme)) != 1 {
		p.current = saved
		return false
	}

	if p.isAtEnd() || p.peek().Type != TOKEN_DOT {
		p.current = saved
		return false
	}
	p.advance() // consume dot

	// Skip whitespace
	for !p.isAtEnd() && p.peek().Type == TOKEN_WHITESPACE {
		p.advance()
	}

	if p.isAtEnd() || p.peek().Type != TOKEN_BRACKET_OPEN {
		p.current = saved
		return false
	}

	// Now parse the bracketed part
	p.advance() // consume [
	key := p.collectUntil(TOKEN_BRACKET_CLOSE)
	if p.isAtEnd() || p.peek().Type != TOKEN_BRACKET_CLOSE {
		p.current = saved
		return false
	}
	p.advance() // consume ]

	// Collect value (rest of line)
	value := p.collectLineText()

	if key != "" {
		p.lastHeaderKey = ""
		p.addNode("KeyValue", key, value)
	}

	p.consumeUntilNewline()
	return true
}

// parseBracketedFormat handles "[Domain Name]" or "[Domain Name] VALUE"
func (p *Parser) parseBracketedFormat() bool {
	saved := p.current

	if p.peek().Type != TOKEN_BRACKET_OPEN {
		return false
	}
	p.advance() // consume [

	key := p.collectUntil(TOKEN_BRACKET_CLOSE)
	if p.isAtEnd() || p.peek().Type != TOKEN_BRACKET_CLOSE {
		p.current = saved
		return false
	}
	p.advance() // consume ]

	// Skip empty brackets like "[Signing Key]" with no value
	if shouldSkipBracketedKey(key) {
		p.consumeUntilNewline()
		return true
	}

	// Check if this is a section header OR a multi-line field
	if isSectionHeader(key) || isMultiLineHeader(key) {
		// Collect value on this line
		value := p.collectLineText()
		if value != "" {
			// Has a value on the first line, add it as a node
			p.addNode("KeyValue", key, value)
		}
		// Set lastHeaderKey to collect continuation lines
		p.lastHeaderKey = key
		// Reset contact line counter if this is a contact header
		if isEduFormatContactHeader(key) {
			p.contactLineNumber = 0
		}
		p.consumeUntilNewline()
		return true
	}

	// Check if this is a field that expects value on next line (.uk format)
	// "Domain name:" followed by indented value on next line
	lowerKey := strings.ToLower(strings.TrimSpace(key))
	if lowerKey == "domain name" || lowerKey == "registrar" {
		value := p.collectLineText()
		if value == "" {
			// No value on this line, check next line for continuation
			p.consumeUntilNewline()
			// Peek at next line to see if it's indented continuation
			if !p.isAtEnd() && p.peek().Type == TOKEN_WHITESPACE {
				// Skip leading whitespace and get the value
				p.advance()
				value = p.collectLineText()
			}
		}
		if value != "" {
			p.addNode("KeyValue", key, value)
		}
		p.consumeUntilNewline()
		return true
	}

	// Collect value (rest of line)
	value := p.collectLineText()

	if key != "" {
		// .jp bracketed format: bare "[Registrant] Google Inc." should populate
		// Registrant.Name (not Organization, which is what bare "Registrant:" would do
		// in colon formats like .au). Disambiguate by rewriting the key.
		if strings.EqualFold(strings.TrimSpace(key), "registrant") && value != "" {
			key = "Registrant Name"
		}
		p.lastHeaderKey = ""
		p.addNode("KeyValue", key, value)
	}

	p.consumeUntilNewline()
	return true
}

// parseColonFormat handles "Domain Name: value"
func (p *Parser) parseColonFormat() bool {
	saved := p.current

	// Collect key until colon
	key := p.collectUntil(TOKEN_COLON)
	if p.isAtEnd() || p.peek().Type != TOKEN_COLON {
		p.current = saved
		return false
	}
	p.advance() // consume colon

	key = strings.TrimPrefix(strings.TrimSpace(key), "** ") // .tr format: "** Domain Name: ..."
	key = strings.TrimSpace(key)
	key = strings.TrimRight(key, ".")

	if p.parseSpanishBlock(strings.ToLower(key)) {
		return true
	}

	// For .hk format, field names can have explanatory text in parentheses
	// e.g., "Company English Name (It should be the same as...): VALUE"
	// Truncate at the opening parenthesis to get just the field name
	if strings.Contains(key, "(") {
		key = strings.TrimSpace(strings.Split(key, "(")[0])
	}

	// Check if key looks reasonable
	if key == "" || len(key) > 100 || strings.Count(key, " ") > 5 {
		p.current = saved
		return false
	}

	// Consume any extra colons or whitespace (some formats use "::" like .ai)
	for !p.isAtEnd() && (p.peek().Type == TOKEN_COLON || p.peek().Type == TOKEN_WHITESPACE) {
		p.advance()
	}

	// Collect value (rest of line)
	value := p.collectLineText()

	// Check if this is a .edu/.tw format contact header with empty value BEFORE checking shouldSkipSectionHeader
	// This is important because shouldSkipSectionHeader contains "administrative contact" etc.
	// but we need to handle them specially for .edu/.tw format
	// .edu format has tab-indented lines WITHOUT field names after the header (column 0)
	// .tw format has space-indented headers and further space-indented values (column > 0)
	// .ee format has field names (e.g., "name:", "org id:") so we skip .edu/.tw handling for those
	// .ua format: an "Administrative Contact:" / "Technical Contact:" header
	// generated by the lexer's comment-marker shim is followed by a blank
	// line (SECTION_BREAK) and then a colon-style data block. .tw also uses
	// these headers but follows them with positional (no-colon) data, which
	// must keep the existing .edu/.tw branch. Disambiguate by peeking past
	// the SECTION_BREAK for a colon — if there is one, emit a sectionheader
	// node and let the section pipeline split things up.
	if (value == "" || strings.TrimSpace(value) == "") && isEduFormatContactHeader(key) &&
		!p.isAtEnd() && p.peek().Type == TOKEN_SECTION_BREAK {
		// peek past the SECTION_BREAK to check the next line's shape
		probe := p.current + 1
		for probe < len(p.tokens) && p.tokens[probe].Type == TOKEN_NEWLINE {
			probe++
		}
		hasColonAfterBreak := false
		for j := probe; j < len(p.tokens); j++ {
			if p.tokens[j].Type == TOKEN_NEWLINE || p.tokens[j].Type == TOKEN_SECTION_BREAK {
				break
			}
			if p.tokens[j].Type == TOKEN_COLON {
				hasColonAfterBreak = true
				break
			}
		}
		if hasColonAfterBreak {
			p.addNode("KeyValue", key, "")
			return true
		}
	}
	if (value == "" || strings.TrimSpace(value) == "") && isEduFormatContactHeader(key) {
		// Peek ahead to see if next non-newline line has a colon (field name)
		// If it does, this is NOT .edu format (likely .ee format)
		saved := p.current
		p.consumeUntilNewline()
		// Skip newlines
		for !p.isAtEnd() && p.peek().Type == TOKEN_NEWLINE {
			p.advance()
		}
		// Check if next token sequence has a colon (indicating field names)
		hasColon := false
		if !p.isAtEnd() {
			colonIdx := p.findTokenInLine(TOKEN_COLON)
			if colonIdx != -1 && colonIdx < 10 { // Colon appears early in line (field name)
				hasColon = true
			}
		}
		p.current = saved // Restore position

		// Only treat as .edu format if there's NO colon (pure indented values)
		if !hasColon {
			p.lastHeaderKey = key
			p.contactLineNumber = 0
			p.consumeUntilNewline()
			return true
		}
		// Otherwise, fall through to normal section header handling
	}

	// Check if this is a section header (but not .edu format headers which were handled above)
	if shouldSkipSectionHeader(key) {
		p.lastHeaderKey = "" // or the lines below would continue the block above
		p.consumeUntilNewline()
		return true
	}

	if shouldSkipLegalText(key + ": " + value) {
		p.consumeUntilNewline()
		return true
	}

	if key != "" {
		// Check if this is a header with continuation lines (e.g., "Name Servers:")
		if value == "" || strings.TrimSpace(value) == "" {
			// Empty value - this is likely a section header for continuation lines
			if isMultiLineHeader(key) {
				p.lastHeaderKey = key
				p.consumeUntilNewline()
				return true
			}

			// Check if this is a .uk format field with value on next indented line
			lowerKey := strings.ToLower(strings.TrimSpace(key))
			if p.parseValueOnNextLine(key) {
				return true
			}
			if lowerKey == "domain name" || lowerKey == "registrar" || lowerKey == "registration status" {
				// Consume remaining tokens on current line (consumeUntilNewline also consumes the newline)
				p.consumeUntilNewline()

				// Check if next token is TEXT (the indented value, but lexer strips leading whitespace)
				// The value should not look like a field name (no ":" in the middle)
				if !p.isAtEnd() && p.peek().Type == TOKEN_TEXT {
					// Peek ahead to see if this looks like a value (not a new field)
					// If the next token is followed by a colon, it's a new field, not our value
					saved := p.current
					// The key may span several tokens: .tr aligns its colons
					// with tabs ("NIC Handle\t\t: x").
					for !p.isAtEnd() && (p.peek().Type == TOKEN_TEXT || p.peek().Type == TOKEN_WHITESPACE || p.peek().Type == TOKEN_TAB) {
						p.advance()
					}
					isNewField := false
					if !p.isAtEnd() && p.peek().Type == TOKEN_COLON {
						isNewField = true
					}
					p.current = saved

					if !isNewField {
						// Collect the indented value
						value = p.collectLineText()
						if value != "" {
							// For "Registration status", extract just the first word as the status
							if lowerKey == "registration status" {
								statusParts := strings.Fields(value)
								if len(statusParts) > 0 {
									p.addNode("KeyValue", "Status", statusParts[0])
								}
							} else {
								p.addNode("KeyValue", key, value)
							}
							p.consumeUntilNewline()
							// .nl Registrar block: name on the first indented line
							// followed by 1-3 more indented lines for the address.
							// Reuse the .ch tab-format continuation handler — it
							// already detects phone/email/street by content.
							if lowerKey == "registrar" {
								p.parseRegistrarContinuationLines()
							}
							return true
						}
					}
				}
				// If no indented value found, add the key with empty value (unless it's registration status)
				if lowerKey != "registration status" {
					p.addNode("KeyValue", key, "")
				}
				return true
			}
		}

		// Check if this is a section header (empty value contact header).
		// Set lastHeaderKey so continuation lines find their owner.
		// Narrow oracle — parser stays unaware of the FieldName enum.
		if (value == "" || strings.TrimSpace(value) == "") && isSectionHeaderKey(key, value) {
			p.lastHeaderKey = key
		} else if isMultiLineHeader(key) {
			// .pl format: "nameservers: ns1.google.com." on the first line followed by
			// indented "ns2.google.com." on the next. Keep the header active so the
			// continuation lines join the same field group.
			p.lastHeaderKey = key
		} else {
			p.lastHeaderKey = ""
		}
		p.addNode("KeyValue", key, value)

		// .it format: "Address: <street>" is followed by 1–4 indented
		// continuation lines that hold city / postal / province / country
		// in fixed positional order. Detect and consume them inline so the
		// downstream extractor sees separate City/PostalCode/Province/Country
		// nodes instead of a single street string with everything jammed in.
		if strings.EqualFold(strings.TrimSpace(key), "address") && value != "" {
			p.consumeUntilNewline()
			p.parseItAddressContinuationLines()
			return true
		}
	}

	p.consumeUntilNewline()
	return true
}

// spanishContacts maps the headings of .uy and older .ve contacts to the prefix
// of the equivalent English keys.
var spanishContacts = map[string]string{
	"titular":                 "Registrant ",
	"contacto administrativo": "Admin ",
	"contacto tecnico":        "Tech ",
	"contacto de cobranza":    "Billing ",
}

var (
	// "Jane Doe  (jd1-adnic)		jane@example.com"
	spanishContactName = regexp.MustCompile(`^(.*?)\s*\(([\w.-]+)\)\s*(\S+@\S+)?$`)
	// "1-650-2530000 (FAX) 1-650-6188571"
	spanishContactPhone = regexp.MustCompile(`^(\+?\d[\d x-]*?)(?:\s*\(FAX\)\s*(.*))?$`)
	// "Merida, Merida  VE"
	spanishContactPlace = regexp.MustCompile(`^(.+?)(?:, (.+?))?  ([A-Z]{2})$`)
)

// parseSpanishBlock handles the headings of .uy and older .ve whose values
// have no keys. It is called after the colon, and consumes nothing if it
// reports false. A contact reads:
//
//	Contacto Tecnico:
//	   Jane Doe  (jd1-adnic)		jane@example.com
//	   Example Ltd
//	   1 Main St
//	   Merida, Merida  VE
//	   1-650-2530000 (FAX) 1-650-6188571
func (p *Parser) parseSpanishBlock(heading string) bool {
	prefix, isContact := spanishContacts[heading]
	isServers := heading == "servidor(es) de nombres de dominio"
	if !isContact && !isServers || p.peekLineText() != "" {
		return false
	}
	saved := p.current
	p.consumeUntilNewline()

	if isServers {
		for !p.isAtEnd() && (p.peek().Type == TOKEN_NEWLINE || p.peek().Type == TOKEN_SECTION_BREAK) {
			p.advance()
		}
		for {
			host, ok := strings.CutPrefix(p.peekLineText(), "- ")
			if !ok {
				return true
			}
			p.addNode("KeyValue", "Name Server", host)
			p.consumeUntilNewline()
		}
	}

	name := spanishContactName.FindStringSubmatch(p.peekLineText())
	if name == nil {
		p.current = saved // an empty contact, or .bo, which has the same headings
		return false
	}
	p.addNode("KeyValue", prefix+"Name", strings.Join(strings.Fields(name[1]), " "))
	p.addNode("KeyValue", prefix+"ID", name[2])
	p.addNode("KeyValue", prefix+"Email", name[3])
	p.consumeUntilNewline()

	var lines []string
	for line := p.peekLineText(); line != ""; line = p.peekLineText() {
		p.consumeUntilNewline()
		if m := spanishContactPhone.FindStringSubmatch(line); m != nil {
			p.addNode("KeyValue", prefix+"Phone", m[1])
			p.addNode("KeyValue", prefix+"Fax", m[2])
			break
		}
		if strings.HasPrefix(line, "NOT AVAILABLE") {
			lines = append(lines, "")
			continue
		}
		lines = append(lines, line)
	}

	// The last line is the place. Of the others, the first is the organization
	// if there are at least two.
	if n := len(lines); n > 0 {
		if m := spanishContactPlace.FindStringSubmatch(lines[n-1]); m != nil {
			p.addNode("KeyValue", prefix+"City", m[1])
			p.addNode("KeyValue", prefix+"State", m[2])
			p.addNode("KeyValue", prefix+"Country", m[3])
			lines = lines[:n-1]
		} else if lines[n-1] == "" {
			lines = lines[:n-1]
		}
	}
	if len(lines) > 1 {
		p.addNode("KeyValue", prefix+"Organization", lines[0])
		lines = lines[1:]
	}
	for _, line := range lines {
		p.addNode("KeyValue", prefix+"Street", line)
	}
	return true
}

// parseValueOnNextLine handles a key whose value is alone on the next line, if
// the value has the form the key calls for:
//
//	First registration date:        (.ch)
//	2021-05-18
//
//	Registered By:                  (.ac.uk)
//		University of Oxford
//
// It is called with the parser on the key's line, after the colon. If it
// reports false, nothing has been consumed.
func (p *Parser) parseValueOnNextLine(key string) bool {
	lowerKey := strings.ToLower(strings.TrimSpace(key))
	category, field, _ := classifyField(key, "")

	saved := p.current
	p.consumeUntilNewline()
	indented := !p.isAtEnd() && p.peek().Type == TOKEN_TAB
	if indented {
		p.advance()
	}
	if !p.isAtEnd() && p.peek().Type == TOKEN_TEXT && p.findTokenInLine(TOKEN_COLON) == -1 {
		value := p.collectLineText()
		var fits bool
		switch {
		case category == CategoryDomain && strings.HasSuffix(field, "date"):
			_, fits = parseDate(value, "")
		case lowerKey == "domain", lowerKey == "domain name":
			fits = looksLikeHostname(strings.ToLower(value))
		case lowerKey == "registered for", lowerKey == "registered by":
			fits = indented
		}
		if fits {
			p.lastHeaderKey = ""
			p.addNode("KeyValue", key, value)
			p.consumeUntilNewline()
			return true
		}
	}
	p.current = saved
	return false
}

// parseItAddressContinuationLines reads the indented continuation lines that
// follow an "Address:" key in the .it WHOIS format. The format always emits:
//
//	Address:        <street>
//	                <city>
//	                <postal_code>
//	                <province_code>
//	                <country_code>
//
// Some entries omit one or more of the trailing fields. We stop as soon as a
// line looks like a new key/value (contains a colon) or is blank.
//
// Lines are classified positionally relative to the .it template:
//
//	pos 1 → city
//	pos 2 → postal code
//	pos 3 → province
//	pos 4 → country
//
// If a line is the only continuation and looks like a country code, we treat
// it as country instead of city — small but common in cut-down records.
func (p *Parser) parseItAddressContinuationLines() {
	var lines []string
	for !p.isAtEnd() {
		if p.peek().Type == TOKEN_SECTION_BREAK || p.peek().Type == TOKEN_EOF {
			break
		}
		if p.peek().Type == TOKEN_NEWLINE {
			p.advance()
			continue
		}
		// New key/value line ends the address block.
		if p.findTokenInLine(TOKEN_COLON) != -1 {
			break
		}
		// Tab-format line — also a new field.
		if p.findTokenInLine(TOKEN_TAB) != -1 {
			break
		}
		text := strings.TrimSpace(p.collectLineText())
		if text == "" {
			p.consumeUntilNewline()
			continue
		}
		lines = append(lines, text)
		p.consumeUntilNewline()
		if len(lines) >= 4 {
			break
		}
	}

	// Emit positional fields. The current section is whatever contact role
	// the parent block belongs to — we don't need to know which one, since
	// the unprefixed contact field map already maps "city" / "postal code"
	// / "province" / "country" to the right slots in either prefixed or
	// section-based extraction.
	for i, v := range lines {
		switch i {
		case 0:
			p.addNode("KeyValue", "City", v)
		case 1:
			p.addNode("KeyValue", "Postal Code", v)
		case 2:
			p.addNode("KeyValue", "Province", v)
		case 3:
			p.addNode("KeyValue", "Country", v)
		}
	}
}

// parseTabFormat handles tab-separated format
func (p *Parser) parseTabFormat() bool {
	saved := p.current

	// Collect key until tab
	key := p.collectUntil(TOKEN_TAB)
	if p.isAtEnd() || p.peek().Type != TOKEN_TAB {
		p.current = saved
		return false
	}
	p.advance() // consume tab

	key = strings.TrimSpace(key)

	if key == "" || len(key) > 100 {
		p.current = saved
		return false
	}

	// Collect all tab-separated values
	valueParts := []string{}
	for !p.isAtEnd() && p.peek().Type != TOKEN_NEWLINE && p.peek().Type != TOKEN_SECTION_BREAK {
		if p.peek().Type == TOKEN_TAB {
			p.advance()
			continue
		}

		part := ""
		for !p.isAtEnd() && p.peek().Type != TOKEN_TAB && p.peek().Type != TOKEN_NEWLINE && p.peek().Type != TOKEN_SECTION_BREAK {
			part += p.peek().Lexeme
			p.advance()
		}
		part = strings.TrimSpace(part)
		if part != "" {
			valueParts = append(valueParts, part)
		}
	}

	value := strings.Join(valueParts, " ")

	if key != "" {
		// For .ch format: "Registrar" has continuation lines without keys
		// Check if this is a field that expects unkeyed continuation lines
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		if lowerKey == "registrar" && value != "" {
			// Parse registrar value and continuation lines
			p.addNode("KeyValue", key, value)
			p.consumeUntilNewline()
			p.parseRegistrarContinuationLines()
			return true
		}

		p.lastHeaderKey = ""
		p.addNode("KeyValue", key, value)
	}

	p.consumeUntilNewline()
	return true
}

// parseRegistrarContinuationLines parses unkeyed lines after a "Registrar"
// header for the various ad-hoc registrar block formats:
//
//	.ch (tab format):     name then street/phone/email lines (Phone, @, free)
//	.nl (colon format):   name then 1-3 free-text address lines
//	.pl (free-text block): name, street, then prefixed lines like "tel.+...",
//	                       "fax:+...", "e-mail:foo", "http://..." or bare
//	                       "+1...", "United States", etc.
//
// Classification rules (run per line, in order):
//  1. Stop at section-break, tab/colon-separated field, or known field-name lines
//  2. tel./tel:/phone /+digit  → Phone
//  3. fax./fax:                 → Fax
//  4. e-mail:/email:/contains @ → Email
//  5. http://, https://         → ReferralURL
//  6. matches a known country   → Country
//  7. otherwise — append to a Street accumulator until the FIRST classified
//     line is hit, then stop accepting street additions. This makes .ch
//     multi-line addresses ("2150 S Bonito Way, Suite 150" + "US-ID 83642
//     Meridian") concatenate correctly while .pl street accumulation stops
//     as soon as a "tel." or bare phone line interrupts it.
func (p *Parser) parseRegistrarContinuationLines() {
	streetParts := []string{}
	streetClosed := false // becomes true after we see the first classified field

	for !p.isAtEnd() {
		// Stop at section break, tab-separated field, or colon-separated field
		if p.peek().Type == TOKEN_SECTION_BREAK {
			break
		}
		if p.peek().Type == TOKEN_TAB || p.peek().Type == TOKEN_COLON {
			break
		}
		if p.peek().Type == TOKEN_NEWLINE {
			p.advance()
			continue
		}

		// Collect line text but don't advance yet
		saved := p.current
		lineText := p.collectLineText()

		// Check if this line is a known field name (indicating start of new section)
		lowerLine := strings.ToLower(strings.TrimSpace(lineText))
		if lowerLine == "dnssec" || lowerLine == "name servers" ||
			lowerLine == "first registration date" || lowerLine == "domain" ||
			strings.HasPrefix(lowerLine, "name server") {
			p.current = saved
			break
		}
		// .uk continues with "URL: http://..." inside the Registrar block — that's
		// a real key/value line, not address text. Detect lines that look like
		// "<short_key>: <value>" and let parseLine handle them on the next iteration.
		// Exemptions:
		//   - "tel:"/"fax:"/"e-mail:"/"email:" — .pl inline labels handled here
		//   - URL schemes (http://, https://, ftp://) — not field separators
		if colonIdx := strings.Index(lineText, ":"); colonIdx > 0 && colonIdx < 30 {
			beforeColon := strings.TrimSpace(lineText[:colonIdx])
			lowerPrefix := strings.ToLower(beforeColon)
			isPlInlineLabel := lowerPrefix == "tel" || lowerPrefix == "fax" ||
				lowerPrefix == "e-mail" || lowerPrefix == "email"
			isURLScheme := lowerPrefix == "http" || lowerPrefix == "https" || lowerPrefix == "ftp"
			if !isPlInlineLabel && !isURLScheme && beforeColon != "" && !strings.Contains(beforeColon, " ") {
				p.current = saved
				break
			}
		}

		if lineText == "" {
			p.consumeUntilNewline()
			continue
		}

		// Classify the line by content. Order matters — phone/email/url checks
		// come before the catch-all street assignment.
		classified := true
		switch {
		case strings.HasPrefix(lowerLine, "tel.") || strings.HasPrefix(lowerLine, "tel:"):
			// .pl: "tel.+357.22761649" or "tel:+1234"
			phone := strings.TrimSpace(lineText[4:])
			p.addNode("KeyValue", "Registrar Phone", phone)
		case strings.HasPrefix(lowerLine, "fax.") || strings.HasPrefix(lowerLine, "fax:"):
			fax := strings.TrimSpace(lineText[4:])
			p.addNode("KeyValue", "Registrar Fax", fax)
		case strings.HasPrefix(lowerLine, "phone "):
			// .ch: "Phone +1 8003377520"
			phone := strings.TrimSpace(lineText[6:])
			p.addNode("KeyValue", "Registrar Phone", phone)
		case strings.HasPrefix(lineText, "+") && len(lineText) < 25:
			// .pl: bare phone "+1.2083895740"
			p.addNode("KeyValue", "Registrar Phone", lineText)
		case strings.HasPrefix(lowerLine, "e-mail:") || strings.HasPrefix(lowerLine, "email:"):
			// .pl: "e-mail:domains@dropped.pl"
			idx := strings.Index(lineText, ":")
			email := strings.TrimSpace(lineText[idx+1:])
			p.addNode("KeyValue", "Registrar Email", strings.ToLower(email))
		case strings.HasPrefix(lineText, "http://") || strings.HasPrefix(lineText, "https://"):
			// .pl: "http://www.AfterMarket.pl/contact.php"
			p.addNode("KeyValue", "Registrar URL", lineText)
		case strings.Contains(lineText, "@"):
			// Looks like an email — allow comma-separated lists.
			emailLike := strings.Count(lineText, "@") >= 1 &&
				(strings.Count(lineText, " ") <= strings.Count(lineText, "@")*2)
			if emailLike {
				p.addNode("KeyValue", "Registrar Email", strings.ToLower(lineText))
			} else if !streetClosed {
				streetParts = append(streetParts, lineText)
				classified = false
			}
		case looksLikeCountryName(lineText) || looksLikeBilingualCountryName(lineText):
			// .pl: "United States" appearing on its own line in the registrar block,
			// or the .pl "<Local>/<English>" form (Francja/France, Polska/Poland,
			// Cypr/Cyprus). The bilingual form is preserved verbatim — we
			// detect it so it lands in Country instead of being slurped into
			// Street, but we don't pick one half over the other.
			p.addNode("KeyValue", "Registrar Country", lineText)
		case looksLikePostalCity(lineText) && len(streetParts) > 0:
			// .pl: "59100 Roubaix", "53-613 Wrocław", "8021JB Zwolle". Only
			// promote when we already have at least one street line — a
			// trailing postal+city line should not be the first thing we see.
			postal, city := splitPostalCity(lineText)
			if postal != "" {
				p.addNode("KeyValue", "Registrar Postal Code", postal)
			}
			if city != "" {
				p.addNode("KeyValue", "Registrar City", city)
			}
		default:
			// Free-text line. Append to Street UNTIL we see the first classified
			// line. .ch concatenates "2150 ..." + "US-ID 83642 Meridian" because
			// they're consecutive free-text lines. .pl stops accumulating street
			// at the first "tel." / bare phone line.
			if !streetClosed {
				streetParts = append(streetParts, lineText)
				classified = false
			}
		}
		if classified {
			streetClosed = true
		}

		p.consumeUntilNewline()
	}

	if len(streetParts) > 0 {
		p.addNode("KeyValue", "Registrar Street", strings.Join(streetParts, ", "))
	}
}

// parseKeyValueWithoutColon handles lines like "Record expires on 2020-05-23 (YYYY-MM-DD)"
// Common in .tw format where key and value are separated by whitespace, not colon
func (p *Parser) parseKeyValueWithoutColon() bool {
	saved := p.current

	// Collect all text on this line
	lineText := p.collectLineText()

	// Check if this matches known field patterns
	// Look for patterns like "Record expires on DATE" or "Record created on DATE"
	knownPatterns := []struct {
		prefix string
		key    string
	}{
		{"record expires on", "Record expires on"},
		{"record created on", "Record created on"},
		{"record last updated on", "Record last updated on"}, // .kg format
		{"registered on", "Registered on"},                   // .gg format
		{"domain record activated", "Domain record activated"},
		{"domain record last updated", "Domain record last updated"},
		{"domain expires", "Domain expires"},
		{"registered", "Registered"},
	}

	if m := domainLine.FindStringSubmatch(lineText); m != nil {
		p.addNode("KeyValue", "Domain", m[1])
		if m[2] != "" {
			p.addNode("KeyValue", "Status", m[2])
		}
		p.consumeUntilNewline()
		return true
	}

	lowerLine := strings.ToLower(lineText)
	for _, pattern := range knownPatterns {
		if strings.HasPrefix(lowerLine, pattern.prefix) {
			// Extract the value (everything after the prefix)
			value := strings.TrimSpace(strings.TrimLeft(lineText[len(pattern.prefix):], ".: "))
			if value != "" {
				p.addNode("KeyValue", pattern.key, value)
				p.consumeUntilNewline()
				return true
			}
		}
	}

	// No match found, restore position
	p.current = saved
	return false
}

// Helper methods

func (p *Parser) peek() Token {
	if p.current >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1] // EOF token
	}
	return p.tokens[p.current]
}

func (p *Parser) peekAhead(n int) Token {
	if p.current+n >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1] // EOF token
	}
	return p.tokens[p.current+n]
}

func (p *Parser) advance() Token {
	if !p.isAtEnd() {
		p.current++
	}
	return p.tokens[p.current-1]
}

func (p *Parser) isAtEnd() bool {
	return p.current >= len(p.tokens) || (p.current < len(p.tokens) && p.tokens[p.current].Type == TOKEN_EOF)
}

func (p *Parser) collectUntil(tokenType TokenType) string {
	var result []string
	for !p.isAtEnd() && p.peek().Type != tokenType && p.peek().Type != TOKEN_NEWLINE && p.peek().Type != TOKEN_SECTION_BREAK {
		if p.peek().Type != TOKEN_WHITESPACE {
			result = append(result, p.peek().Lexeme)
		} else {
			result = append(result, " ")
		}
		p.advance()
	}
	return strings.TrimSpace(strings.Join(result, ""))
}

func (p *Parser) collectLineText() string {
	var result []string
	for !p.isAtEnd() && p.peek().Type != TOKEN_NEWLINE && p.peek().Type != TOKEN_SECTION_BREAK {
		if p.peek().Type != TOKEN_WHITESPACE {
			result = append(result, p.peek().Lexeme)
		} else {
			result = append(result, " ")
		}
		p.advance()
	}
	return strings.TrimSpace(strings.Join(result, ""))
}

// peekLineText returns the rest of the line without consuming it.
func (p *Parser) peekLineText() string {
	saved := p.current
	text := p.collectLineText()
	p.current = saved
	return text
}

func (p *Parser) consumeUntilNewline() {
	for !p.isAtEnd() && p.peek().Type != TOKEN_NEWLINE && p.peek().Type != TOKEN_SECTION_BREAK {
		p.advance()
	}
	if !p.isAtEnd() && (p.peek().Type == TOKEN_NEWLINE || p.peek().Type == TOKEN_SECTION_BREAK) {
		if p.peek().Type == TOKEN_NEWLINE {
			p.advance()
		}
		// Don't consume SECTION_BREAK here - let the main parse loop handle it
	}
}

// peekKeyBeforeTab returns the trimmed concatenated TEXT lexemes appearing
// before the first TAB on the current line, without advancing the parser.
// Returns "" if there is no TAB on the line.
func (p *Parser) peekKeyBeforeTab() string {
	saved := p.current
	var key string
	for !p.isAtEnd() && p.peek().Type != TOKEN_NEWLINE && p.peek().Type != TOKEN_SECTION_BREAK {
		if p.peek().Type == TOKEN_TAB {
			p.current = saved
			return strings.TrimSpace(key)
		}
		if p.peek().Type == TOKEN_TEXT {
			key += p.peek().Lexeme
		}
		p.advance()
	}
	p.current = saved
	return ""
}

func (p *Parser) findTokenInLine(tokenType TokenType) int {
	saved := p.current
	count := 0
	result := -1

	for !p.isAtEnd() && p.peek().Type != TOKEN_NEWLINE && p.peek().Type != TOKEN_SECTION_BREAK {
		if p.peek().Type == tokenType {
			result = count
			p.current = saved
			return result
		}
		count++
		p.advance()
	}

	p.current = saved
	return -1
}

// addNode records a parsed (key, value) pair on the AST. The parser stores
// only RAW data here — no classification, no field-category tagging. The
// classification post-pass (ClassifyAST in classify.go) is what populates
// FieldCategory/FieldName/ContactType, and it runs after parseRaw finishes.
//
// Mid-parse code that needs to know "is this a recognised field" or "is
// this a section-header marker" calls the narrow yes/no oracles
// isKnownFieldKey() / isSectionHeaderKey() in classify.go. The parser
// never sees the FieldCategory enum or the full classification triple.
//
// The AST is a faithful record of every key/value the parser saw, including
// unrecognised ones — the downstream extractors filter on FieldCategory.
func (p *Parser) addNode(nodeType, key, value string) {
	node := ASTNode{
		Type:  nodeType,
		Key:   key,
		Value: value,
		Line:  p.tokens[p.current-1].Line,
	}
	p.nodes = append(p.nodes, node)
	p.currentSection = append(p.currentSection, node)
}

// Helper functions for skip detection

func isSectionHeader(text string) bool {
	lowerText := strings.ToLower(strings.TrimSpace(text))
	return lowerText == "name servers" || lowerText == "nameservers"
}

func shouldSkipSectionHeader(text string) bool {
	lowerText := strings.ToLower(strings.TrimSpace(text))
	headers := []string{
		"domain information",
		"contact information",
		"registrant information",
		// "administrative contact", "technical contact", "billing contact" are
		// all used as section markers in .tw / .tk / .edu formats — they must
		// flow through classifyField, which emits a sectionheader node for
		// them. Don't add them here.
		"relevant dates",  // .uk format
		"data validation", // .uk format
		// "registration status" is handled specially to extract its value.
		// .hk "Registrant Contact Information:" headers stay as nodes so
		// inferSectionType can identify them.
	}
	for _, h := range headers {
		if lowerText == h {
			return true
		}
	}
	return false
}

// parseEduStyleContinuationValue intelligently parses a continuation line value
// for .edu/.tw format and returns an appropriate field key
// These formats have unlabeled continuation lines that need content-based classification
func parseEduStyleContinuationValue(headerKey, value string) string {
	value = strings.TrimSpace(value)
	lowerValue := strings.ToLower(value)

	// Check if this is a contact header (registrant, admin, tech)
	lowerHeader := strings.ToLower(headerKey)
	// .tw msn.tw uses a bare "Contact:" header — treat it as Registrant data so the
	// downstream key prefix becomes "Registrant Foo" (otherwise "Contact Foo" maps
	// to nothing in contactMap and gets dropped).
	wasContactHeader := lowerHeader == "contact"
	if wasContactHeader {
		headerKey = "Registrant"
		lowerHeader = "registrant"
	}
	isContactHeader := lowerHeader == "registrant" || lowerHeader == "administrative contact" ||
		lowerHeader == "technical contact" || lowerHeader == "billing contact"

	if !isContactHeader {
		// Not a contact header, use the header key as-is
		return headerKey
	}

	// For contact headers, classify based on content
	// Phone number: starts with + or contains pattern like (xxx) xxx-xxxx
	if strings.HasPrefix(value, "+") || (strings.Contains(value, "(") && strings.Contains(value, ")") && len(value) < 20) {
		// Check if it's the second phone-like value (could be fax)
		// This is a simplified heuristic - in practice we'd need to track state
		return headerKey + " Phone"
	}

	// Email: contains @
	if strings.Contains(value, "@") {
		return headerKey + " Email"
	}

	// Organization: see IsOrganizationName in heuristics.go.
	if IsOrganizationName(value) {
		return headerKey + " Organization"
	}

	// Country code: 2-3 uppercase letters
	if len(value) == 2 || len(value) == 3 {
		if strings.ToUpper(value) == value {
			return headerKey + " Country"
		}
	}

	// City, State pattern: "City, ST" or "City, State"
	if strings.Contains(value, ",") && len(strings.Split(value, ",")) == 2 {
		parts := strings.Split(value, ",")
		secondPart := strings.TrimSpace(parts[1])
		// If second part is 2 letters or a state name, it's likely city/state
		if len(secondPart) <= 15 {
			return headerKey + " City"
		}
	}

	// Street address: contains "Road", "Street", "Avenue", "Parkway", "Suite", etc.
	// .tw addresses commonly use abbreviations: "Rd.", "Ln.", "Aly.", "St.", "Dist.",
	// and start with "No.<number>" — match those too.
	streetIndicators := []string{"road", "street", "avenue", "parkway", "lane", "drive", "boulevard",
		"suite", "floor", "building", "box", "p.o.", "pobox",
		" rd.", " rd,", " ln.", " ln,", " aly.", " aly,", " st.", " st,", " dist.", " dist,",
		" ave.", " ave,", " blvd."}
	for _, indicator := range streetIndicators {
		if strings.Contains(lowerValue, indicator) {
			return headerKey + " Street"
		}
	}
	// "No.12, ..." or "No 12, ..." common .tw address opener
	if strings.HasPrefix(lowerValue, "no.") || strings.HasPrefix(lowerValue, "no ") {
		return headerKey + " Street"
	}

	// .tw bare "Contact:" header convention: a free-text line is a person Name,
	// not an Organization (msn.tw — "Simmy Wang").
	if wasContactHeader {
		return headerKey + " Name"
	}

	// Default: treat as Organization (first continuation line in .tw format often is)
	// This covers cases like "Not displayed due to GDPR" which don't match other patterns
	return headerKey + " Organization"
}

// parseTwContactLine combines content-based and positional classification for .tw
// Registrant/Admin/Tech sections. Content wins for unambiguous patterns (email,
// phone, country code, "No.<n>" street); for free-text lines positional logic
// decides (Registrant: L1=Org, L2+=Street; Admin/Tech: L1=Name, L2=Org, L3+=Street).
func parseTwContactLine(headerKey, value string, lineNumber int) string {
	v := strings.TrimSpace(value)
	lowerHeader := strings.ToLower(strings.TrimSpace(headerKey))
	lowerValue := strings.ToLower(v)

	// .tw bare "Contact:" header (msn.tw): only Name/Email, no positional roles.
	// Rewrite to Registrant so the downstream contact map matches.
	if lowerHeader == "contact" {
		if strings.Contains(v, "@") {
			return "Registrant Email"
		}
		if strings.HasPrefix(v, "+") {
			return "Registrant Phone"
		}
		return "Registrant Name"
	}

	// Email beats everything
	if strings.Contains(v, "@") {
		return headerKey + " Email"
	}
	// Phone beats positional
	if strings.HasPrefix(v, "+") || (strings.Contains(v, "(") && strings.Contains(v, ")") && len(v) < 20) {
		return headerKey + " Phone"
	}
	// "No.12, ..." style address opener
	if strings.HasPrefix(lowerValue, "no.") || strings.HasPrefix(lowerValue, "no ") {
		return headerKey + " Street"
	}

	// Registrant Line 2: positional would say Street, but .tw bilingual records put
	// the Chinese org name on L1 and the English name on L2 (e.g. "Cloud
	// Communication Technology Ltd."). Keep it as Organization so populateContactField
	// joins them with ", ".
	if lineNumber == 2 && (lowerHeader == "registrant" || strings.HasPrefix(lowerHeader, "registrant ")) {
		if IsOrganizationName(value) {
			return headerKey + " Organization"
		}
	}

	// Otherwise: positional layout
	return parseEduStyleContinuationValuePositional(headerKey, value, lineNumber)
}

// parseEduStyleContinuationValuePositional uses positional logic for .edu format
// .edu format has TAB-indented lines with a fixed sequence:
// - Registrant: Line 1 = Organization, Lines 2+ = Street
// - Admin/Tech/Billing: Line 1 = Name, Line 2 = Organization, Lines 3+ = Street
func parseEduStyleContinuationValuePositional(headerKey, value string, lineNumber int) string {
	lowerHeader := strings.ToLower(strings.TrimSpace(headerKey))

	// Content-based overrides (apply across all positional roles): a phone or email
	// line that lands inside the "street" position should still be classified as
	// Phone/Email — .edu records put phone/email after the address block.
	v := strings.TrimSpace(value)
	if strings.Contains(v, "@") {
		return headerKey + " Email"
	}
	if strings.HasPrefix(v, "+") {
		return headerKey + " Phone"
	}

	// For Registrant section
	if lowerHeader == "registrant" || strings.HasPrefix(lowerHeader, "registrant ") {
		if lineNumber == 1 {
			return headerKey + " Organization"
		}
		// Lines 2+ are street address components
		return headerKey + " Street"
	}

	// For Administrative, Technical, Billing sections
	if strings.Contains(lowerHeader, "administrative") || strings.Contains(lowerHeader, "technical") ||
		strings.Contains(lowerHeader, "billing") || lowerHeader == "contact" {
		if lineNumber == 1 {
			return headerKey + " Name"
		}
		if lineNumber == 2 {
			return headerKey + " Organization"
		}
		// Lines 3+ are street address components
		return headerKey + " Street"
	}

	// Fallback to content-based classification
	return parseEduStyleContinuationValue(headerKey, value)
}

// isMultiLineHeader checks if a key is a header that expects continuation lines
// These are headers where multiple indented lines follow (like nameserver lists)
// NOT contact section headers which should be handled as section breaks
func isMultiLineHeader(key string) bool {
	lowerKey := strings.ToLower(strings.TrimSpace(key))
	multiLineHeaders := []string{
		"name servers",
		"name server",
		"nameservers",
		"name servers information",         // .hk format
		"name server information",          // .bg format
		"domain servers",                   // .tr format
		"name servers in the listed order", // .kg format
		"servers",                          // .ac.uk format
		"domain nameservers",               // .nl format
		"domain servers in listed order",
		"postal address", // .jp format
		"domain status",  // .kz format (multi-line status block; cleared on blank line)
	}
	for _, h := range multiLineHeaders {
		if lowerKey == h {
			return true
		}
	}
	return false
}

// isEduFormatContactHeader checks if a key is a .edu format contact header
// These headers (.edu format) have tab-indented continuation lines that need special handling
func isEduFormatContactHeader(key string) bool {
	lowerKey := strings.ToLower(strings.TrimSpace(key))
	eduHeaders := []string{
		"registrant",
		"administrative contact",
		"technical contact",
		"billing contact",
		"contact", // .tw msn.tw format
	}
	for _, h := range eduHeaders {
		if lowerKey == h {
			return true
		}
	}
	return false
}

func shouldSkipBracketedKey(text string) bool {
	trimmed := strings.TrimSpace(text)
	// Skip empty or very generic bracketed keys
	if trimmed == "" || len(trimmed) > 200 {
		return true
	}
	// Skip if it contains legal text markers
	return shouldSkipLegalText("[" + trimmed + "]")
}

func shouldSkipValue(text string) bool {
	return shouldSkipLegalText(text)
}

func shouldSkipLegalText(text string) bool {
	trimmed := strings.TrimSpace(text)
	lowerText := strings.ToLower(trimmed)

	if len(trimmed) < 20 {
		return false
	}

	legalIndicators := []string{
		"copyright",
		"all rights reserved",
		"terms",
		"conditions",
		"you agree",
		"prohibited",
		"restricted",
		"permitted",
		"forbidden",
		"disclaimer",
		"notice",
		"policy",
		"purposes only",
		"information purposes",
		"provided for",
	}

	indicatorCount := 0
	for _, indicator := range legalIndicators {
		if strings.Contains(lowerText, indicator) {
			indicatorCount++
		}
	}

	if indicatorCount >= 2 {
		return true
	}

	strongIndicators := []string{
		"all rights reserved",
		"terms of use",
		"you agree that",
		"under no circumstances",
		"by submitting",
	}

	for _, indicator := range strongIndicators {
		if strings.Contains(lowerText, indicator) {
			return true
		}
	}

	return false
}
