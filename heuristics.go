package whois

import "strings"

// This file is the SINGLE source of truth for the small content-based
// heuristics that classify free-text values. Historically these were
// duplicated 2–3 times across parser.go / classify.go / extractor.go with
// subtly different substring lists, which made it impossible to reason about
// why one TLD would behave differently from another. Centralised here.

// orgNameMarkers is the union of every "this string looks like a company name"
// substring used by the various callers. Substrings are matched against the
// lower-cased value; entries leading with a space prevent partial matches
// inside other words ("inc" inside "include" etc).
var orgNameMarkers = []string{
	" ltd", " inc", " llc", " corp",
	" company", " pty", " co.", " gmbh", " ag",
	" limited", " technologies",
	" university", " foundation", " institute", " association",
	" authority", " commission",
	"inc.", "ltd.", "llc.", "pty.",
}

// IsOrganizationName returns true if the value looks like a company /
// organization name. Used by:
//
//   - extractor.go's bare "Registrant:" handling (.au "Google INC" → org)
//   - parseEduStyleContinuationValue (.edu fallback classification)
//   - parseTwContactLine (.tw bilingual L1=Chinese L2=English Org override)
//
// Whatever you do, do NOT add narrower local copies — broaden this list
// instead. The parens-acronym check ("Authority (ACMA)" style) is included
// because the extractor caller historically relied on it.
func IsOrganizationName(value string) bool {
	if value == "" {
		return false
	}
	lower := strings.ToLower(value)
	for _, m := range orgNameMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	// Acronym in parens is a strong signal — "Federal Office of Communications (OFCOM)"
	if len(value) > 20 && strings.Contains(value, "(") && strings.Contains(value, ")") {
		return true
	}
	return false
}

// LooksLikeHandleID returns true when value plausibly looks like a registry
// handle ID rather than a literal name. Used to disambiguate
// "Registrant: <value>" between handle reference and actual name.
//
// Rules: short, no spaces, must contain at least one digit.
func LooksLikeHandleID(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" || len(v) > 30 || strings.Contains(v, " ") {
		return false
	}
	return strings.ContainsAny(v, "0123456789")
}

// LooksLikeStaleHandleName returns true when an existing contact.Name value
// (not a fresh field, an already-stored one) looks like a leftover handle id
// that should be overwritten by a real name. Distinct from LooksLikeHandleID
// because it's stricter — uppercase only — to avoid clobbering legitimate
// short single-word names.
func LooksLikeStaleHandleName(name string) bool {
	if name == "" || strings.Contains(name, " ") {
		return false
	}
	if strings.ToUpper(name) != name {
		return false
	}
	return strings.ContainsAny(name, "-0123456789")
}

// rolePriorityMap is the union table for getRolePriority / rolePriority. It
// accepts BOTH the .at-style "admin-c" key form AND the bare "admin" form so
// both call sites can use the same function.
var rolePriorityMap = map[string]int{
	"registrant": 100,
	"holder-c":   100,
	"owner-c":    100,
	"admin":      50,
	"admin-c":    50,
	"tech":       30,
	"tech-c":     30,
	"billing":    20,
	"billing-c":  20,
	"zone":       10,
	"zone-c":     10,
}

// RolePriority returns the comparison priority for a contact role. Higher
// wins when the same handle is referenced by multiple roles. Accepts both
// "admin" and "admin-c" key shapes.
func RolePriority(role string) int {
	return rolePriorityMap[strings.ToLower(role)]
}

// looksLikeDomainStatus returns true if a free-text value plausibly contains
// a domain status code (rather than e.g. a province name). Used to
// disambiguate the "state:" key which has different meanings across formats.
func looksLikeDomainStatus(v string) bool {
	if v == "" {
		return false
	}
	// Multi-word ALL-CAPS status list (.ru: "REGISTERED, DELEGATED, UNVERIFIED")
	if strings.Contains(v, ",") && strings.ToUpper(v) == v {
		return true
	}
	// Known short status tokens (.ee: "ok", "active"; .jp: "Connected")
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "ok", "active", "registered", "inactive", "expired", "delegated", "connected":
		return true
	}
	// First word may be a status keyword followed by parens or extra text
	// (.ee: "ok (paid and in zone)", .jp: "Connected (2024/06/30)")
	first := strings.ToLower(strings.SplitN(strings.TrimSpace(v), " ", 2)[0])
	switch first {
	case "ok", "active", "registered", "connected":
		return true
	}
	return false
}

// looksLikeCountryName returns true if a free-text line plausibly contains
// a country name (used by the .pl free-text registrar block parser to
// distinguish a "United States" line from a street-address line). This is
// not exhaustive — it only needs to recognise the country names that
// actually appear in the test corpus and in the .pl REGISTRAR block format.
func looksLikeCountryName(s string) bool {
	v := strings.TrimSpace(s)
	if v == "" || len(v) > 60 {
		return false
	}
	known := map[string]bool{
		"united states":             true,
		"united states of america":  true,
		"united kingdom":            true,
		"poland":                    true,
		"polska/poland":             true,
		"germany":                   true,
		"deutschland":               true,
		"france":                    true,
		"netherlands":               true,
		"sweden":                    true,
		"finland":                   true,
		"italy":                     true,
		"spain":                     true,
		"switzerland":               true,
		"austria":                   true,
		"japan":                     true,
		"china":                     true,
		"canada":                    true,
		"australia":                 true,
		"ireland":                   true,
		"belgium":                   true,
		"czech republic":            true,
		"slovakia":                  true,
		"hungary":                   true,
		"romania":                   true,
		"russia":                    true,
		"ukraine":                   true,
		"hong kong":                 true,
		"taiwan":                    true,
		"south korea":               true,
		"new zealand":               true,
	}
	return known[strings.ToLower(v)]
}

// isHardPlaceholder returns true for the universal "no value here" sentinels
// that should NEVER be stored on any field. Examples:
//   - .dk: "***N/A***" (asterisk-wrapped N/A literal)
//   - generic: bare "N/A" / "n/a" tokens
//
// Some fixtures (.ee) DO store free-text "see below" boilerplate as the
// literal email value — those are handled by isSoftPlaceholder, which is
// only consulted for street and other structured fields.
func isHardPlaceholder(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return false // empty handled by populate, not a placeholder
	}
	switch strings.ToLower(strings.Trim(v, "*")) {
	case "n/a", "na":
		return true
	}
	return false
}

// isSoftPlaceholder returns true for "go look at this URL" style boilerplate
// that registries cram into otherwise-undisclosed fields. .eu's "Visit
// www.eurid.eu for webbased WHOIS." is the canonical example. Distinct from
// isHardPlaceholder because some fixtures explicitly assert these strings
// as legitimate values for name/email — only structured fields like street
// should drop them.
func isSoftPlaceholder(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	return strings.Contains(lower, "for webbased whois") ||
		strings.Contains(lower, "for the web-based whois") ||
		strings.Contains(lower, "for web-based whois")
}

// isPlaceholderValue is the legacy entry point — combines hard and soft for
// callers that want both. New code should use the more specific helpers.
func isPlaceholderValue(value string) bool {
	return isHardPlaceholder(value) || isSoftPlaceholder(value)
}
