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
//
// Recognised shapes: uppercase token containing at least one of digit, dash,
// or colon. The colon form covers .cz handles like "SB:IDOSPOWER" where the
// section identifier is colon-separated. Plain uppercase words ("IGNUM")
// are NOT treated as stale on their own — that would over-trigger on real
// short organisation names — but the populator's prefer-longer-name rule
// elsewhere will still upgrade them when a longer form arrives.
func LooksLikeStaleHandleName(name string) bool {
	if name == "" || strings.Contains(name, " ") {
		return false
	}
	if strings.ToUpper(name) != name {
		return false
	}
	return strings.ContainsAny(name, "-:0123456789")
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

// countryNames is the lookup set used by looksLikeCountryName. It covers
// every ISO 3166-1 country/territory plus a handful of common aliases that
// appear in the WHOIS test corpus (e.g. "russia" for the Russian Federation,
// "polska/poland" for the .pl registrar block format).
var countryNames = map[string]bool{
	"afghanistan":                                    true,
	"albania":                                        true,
	"algeria":                                        true,
	"american samoa":                                 true,
	"andorra":                                        true,
	"angola":                                         true,
	"anguilla":                                       true,
	"antarctica":                                     true,
	"antigua and barbuda":                            true,
	"argentina":                                      true,
	"armenia":                                        true,
	"aruba":                                          true,
	"australia":                                      true,
	"austria":                                        true,
	"azerbaijan":                                     true,
	"bahamas":                                        true,
	"bahrain":                                        true,
	"bangladesh":                                     true,
	"barbados":                                       true,
	"belarus":                                        true,
	"belgium":                                        true,
	"belize":                                         true,
	"benin":                                          true,
	"bermuda":                                        true,
	"bhutan":                                         true,
	"bolivia":                                        true,
	"bonaire, sint eustatius and saba":               true,
	"bonaire sint eustatius and saba":                true,
	"bosnia and herzegovina":                         true,
	"botswana":                                       true,
	"bouvet island":                                  true,
	"brazil":                                         true,
	"british indian ocean territory":                 true,
	"british virgin islands":                         true,
	"brunei darussalam":                              true,
	"brunei":                                         true,
	"bulgaria":                                       true,
	"burkina faso":                                   true,
	"burundi":                                        true,
	"cabo verde":                                     true,
	"cape verde":                                     true,
	"cambodia":                                       true,
	"cameroon":                                       true,
	"canada":                                         true,
	"cayman islands":                                 true,
	"central african republic":                       true,
	"chad":                                           true,
	"chile":                                          true,
	"china":                                          true,
	"christmas island":                               true,
	"cocos":                                          true,
	"cocos islands":                                  true,
	"colombia":                                       true,
	"comoros":                                        true,
	"democratic republic of the congo":               true,
	"congo":                                          true,
	"cook islands":                                   true,
	"costa rica":                                     true,
	"croatia":                                        true,
	"cuba":                                           true,
	"curacao":                                        true,
	"cyprus":                                         true,
	"czechia":                                        true,
	"czech republic":                                 true,
	"cote d'ivoire":                                  true,
	"côte d'ivoire":                                  true,
	"ivory coast":                                    true,
	"denmark":                                        true,
	"djibouti":                                       true,
	"dominica":                                       true,
	"dominican republic":                             true,
	"ecuador":                                        true,
	"egypt":                                          true,
	"el salvador":                                    true,
	"equatorial guinea":                              true,
	"eritrea":                                        true,
	"estonia":                                        true,
	"eswatini":                                       true,
	"swaziland":                                      true,
	"ethiopia":                                       true,
	"falkland islands":                               true,
	"faroe islands":                                  true,
	"fiji":                                           true,
	"finland":                                        true,
	"france":                                         true,
	"french guiana":                                  true,
	"french polynesia":                               true,
	"french southern territories":                    true,
	"gabon":                                          true,
	"gambia":                                         true,
	"georgia":                                        true,
	"germany":                                        true,
	"deutschland":                                    true,
	"ghana":                                          true,
	"gibraltar":                                      true,
	"greece":                                         true,
	"greenland":                                      true,
	"grenada":                                        true,
	"guadeloupe":                                     true,
	"guam":                                           true,
	"guatemala":                                      true,
	"guernsey":                                       true,
	"guinea":                                         true,
	"guinea-bissau":                                  true,
	"guinea bissau":                                  true,
	"guyana":                                         true,
	"haiti":                                          true,
	"heard island and mcdonald islands":              true,
	"holy see":                                       true,
	"vatican city":                                   true,
	"honduras":                                       true,
	"hong kong":                                      true,
	"hungary":                                        true,
	"iceland":                                        true,
	"india":                                          true,
	"indonesia":                                      true,
	"iran":                                           true,
	"iraq":                                           true,
	"ireland":                                        true,
	"isle of man":                                    true,
	"israel":                                         true,
	"italy":                                          true,
	"jamaica":                                        true,
	"japan":                                          true,
	"jersey":                                         true,
	"jordan":                                         true,
	"kazakhstan":                                     true,
	"kenya":                                          true,
	"kiribati":                                       true,
	"north korea":                                    true,
	"south korea":                                    true,
	"korea":                                          true,
	"kuwait":                                         true,
	"kyrgyzstan":                                     true,
	"lao people's democratic republic":               true,
	"laos":                                           true,
	"latvia":                                         true,
	"lebanon":                                        true,
	"lesotho":                                        true,
	"liberia":                                        true,
	"libya":                                          true,
	"liechtenstein":                                  true,
	"lithuania":                                      true,
	"luxembourg":                                     true,
	"macao":                                          true,
	"macau":                                          true,
	"madagascar":                                     true,
	"malawi":                                         true,
	"malaysia":                                       true,
	"maldives":                                       true,
	"mali":                                           true,
	"malta":                                          true,
	"marshall islands":                               true,
	"martinique":                                     true,
	"mauritania":                                     true,
	"mauritius":                                      true,
	"mayotte":                                        true,
	"mexico":                                         true,
	"micronesia":                                     true,
	"moldova":                                        true,
	"monaco":                                         true,
	"mongolia":                                       true,
	"montenegro":                                     true,
	"montserrat":                                     true,
	"morocco":                                        true,
	"mozambique":                                     true,
	"myanmar":                                        true,
	"burma":                                          true,
	"namibia":                                        true,
	"nauru":                                          true,
	"nepal":                                          true,
	"netherlands":                                    true,
	"new caledonia":                                  true,
	"new zealand":                                    true,
	"nicaragua":                                      true,
	"niger":                                          true,
	"nigeria":                                        true,
	"niue":                                           true,
	"norfolk island":                                 true,
	"north macedonia":                                true,
	"macedonia":                                      true,
	"northern mariana islands":                       true,
	"norway":                                         true,
	"oman":                                           true,
	"pakistan":                                       true,
	"palau":                                          true,
	"palestine":                                      true,
	"panama":                                         true,
	"papua new guinea":                               true,
	"paraguay":                                       true,
	"peru":                                           true,
	"philippines":                                    true,
	"pitcairn":                                       true,
	"poland":                                         true,
	"polska/poland":                                  true,
	"portugal":                                       true,
	"puerto rico":                                    true,
	"qatar":                                          true,
	"romania":                                        true,
	"russian federation":                             true,
	"russia":                                         true,
	"rwanda":                                         true,
	"reunion":                                        true,
	"réunion":                                        true,
	"saint barthelemy":                               true,
	"saint barthélemy":                               true,
	"saint helena, ascension and tristan da cunha":   true,
	"saint helena ascension and tristan da cunha":    true,
	"saint helena":                                   true,
	"saint kitts and nevis":                          true,
	"saint lucia":                                    true,
	"saint martin":                                   true,
	"saint pierre and miquelon":                      true,
	"saint vincent and the grenadines":               true,
	"samoa":                                          true,
	"san marino":                                     true,
	"sao tome and principe":                          true,
	"são tomé and príncipe":                          true,
	"saudi arabia":                                   true,
	"senegal":                                        true,
	"serbia":                                         true,
	"seychelles":                                     true,
	"sierra leone":                                   true,
	"singapore":                                      true,
	"sint maarten":                                   true,
	"slovakia":                                       true,
	"slovenia":                                       true,
	"solomon islands":                                true,
	"somalia":                                        true,
	"south africa":                                   true,
	"south georgia and the south sandwich islands":   true,
	"south sudan":                                    true,
	"spain":                                          true,
	"sri lanka":                                      true,
	"sudan":                                          true,
	"suriname":                                       true,
	"svalbard and jan mayen":                         true,
	"sweden":                                         true,
	"switzerland":                                    true,
	"syrian arab republic":                           true,
	"syria":                                          true,
	"taiwan":                                         true,
	"tajikistan":                                     true,
	"tanzania, the united republic of":               true,
	"tanzania":                                       true,
	"thailand":                                       true,
	"timor-leste":                                    true,
	"timor leste":                                    true,
	"east timor":                                     true,
	"togo":                                           true,
	"tokelau":                                        true,
	"tonga":                                          true,
	"trinidad and tobago":                            true,
	"tunisia":                                        true,
	"turkey":                                         true,
	"türkiye":                                        true,
	"turkmenistan":                                   true,
	"turks and caicos islands":                       true,
	"tuvalu":                                         true,
	"uganda":                                         true,
	"ukraine":                                        true,
	"united arab emirates":                           true,
	"united kingdom":                                 true,
	"united kingdom of great britain and northern ireland": true,
	"united states":                                  true,
	"united states of america":                       true,
	"united states minor outlying islands":           true,
	"uruguay":                                        true,
	"uzbekistan":                                     true,
	"vanuatu":                                        true,
	"venezuela":                                      true,
	"viet nam":                                       true,
	"vietnam":                                        true,
	"u.s. virgin islands":                            true,
	"us virgin islands":                              true,
	"virgin islands":                                 true,
	"wallis and futuna":                              true,
	"western sahara":                                 true,
	"yemen":                                          true,
	"zambia":                                         true,
	"zimbabwe":                                       true,
	"aland islands":                                  true,
	"åland islands":                                  true,
}

// looksLikeCountryName returns true if a free-text line plausibly contains
// a country name (used by the .pl free-text registrar block parser to
// distinguish a "United States" line from a street-address line). Falls back
// to a length-scaled Levenshtein match so common typos like "Untied States"
// or "Germnay" are still recognised.
func looksLikeCountryName(s string) bool {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" || len(v) > 60 {
		return false
	}
	if countryNames[v] {
		return true
	}
	return fuzzyCountryMatch(v)
}

// fuzzyCountryMatch walks countryNames and accepts the input if any country
// name is within a length-scaled edit distance. Short names use a tighter
// threshold to avoid false positives ("chad" / "iran" would otherwise match
// any 4-letter token at distance 2).
func fuzzyCountryMatch(v string) bool {
	for name := range countryNames {
		threshold := countryFuzzThreshold(len(name))
		if threshold == 0 {
			continue
		}
		// Quick length-difference prune before the O(n*m) DP.
		if abs(len(name)-len(v)) > threshold {
			continue
		}
		if levenshtein(v, name) <= threshold {
			return true
		}
	}
	return false
}

// looksLikeBilingualCountryName recognises the .pl-style "<Local>/<English>"
// country line (e.g. "Francja/France", "Polska/Poland", "Cypr/Cyprus"). Both
// halves must be plain alphabetic words and the right-hand side must match
// looksLikeCountryName so we don't false-positive on URLs or paths.
func looksLikeBilingualCountryName(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) > 60 || len(t) < 5 {
		return false
	}
	parts := strings.SplitN(t, "/", 2)
	if len(parts) != 2 {
		return false
	}
	left := strings.TrimSpace(parts[0])
	right := strings.TrimSpace(parts[1])
	if left == "" || right == "" {
		return false
	}
	// Both halves must be word-only (no digits, no punctuation other than
	// spaces and unicode letters) — rules out URLs like "http://x" and
	// path-style values.
	if !isWordOnly(left) || !isWordOnly(right) {
		return false
	}
	return looksLikeCountryName(right)
}

// isWordOnly reports whether s consists of only letters and spaces, with
// at least one letter. Used to gate looksLikeBilingualCountryName so it
// only fires on clean "<Local>/<English>" pairs.
func isWordOnly(s string) bool {
	hasLetter := false
	for _, r := range s {
		if r == ' ' || r == '-' {
			continue
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r >= 0x80) {
			return false
		}
		hasLetter = true
	}
	return hasLetter
}

// looksLikePostalCity reports whether a free-text line looks like a postal
// code followed by a city name, in any of the common formats:
//
//	"59100 Roubaix"      — numeric postal + city  (.fr / .pl)
//	"53-613 Wrocław"     — hyphenated numeric postal + city (.pl)
//	"8021JB Zwolle"      — alphanumeric postal + city (.nl)
//	"3032AC Rotterdam"   — alphanumeric postal + city (.nl)
//	"85034 Phoenix"      — US ZIP + city
//
// The discriminator is: the first whitespace-delimited token contains at
// least one digit and is short, the remainder is non-empty, the whole
// line is short, and the line does not look like a phone number, URL, or
// email. False negatives are acceptable — the line will fall through to
// the existing street-accumulation path, which is the safe default.
func looksLikePostalCity(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || len(t) > 60 {
		return false
	}
	if strings.ContainsAny(t, "@:/") || strings.HasPrefix(t, "+") {
		return false
	}
	parts := strings.SplitN(t, " ", 2)
	if len(parts) != 2 {
		return false
	}
	postal := strings.TrimSpace(parts[0])
	city := strings.TrimSpace(parts[1])
	if postal == "" || city == "" || len(postal) > 12 {
		return false
	}
	hasDigit := false
	for _, r := range postal {
		if r >= '0' && r <= '9' {
			hasDigit = true
		} else if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '-') {
			return false
		}
	}
	if !hasDigit {
		return false
	}
	// City part should not itself look like a phone number or URL fragment.
	if strings.ContainsAny(city, "@:") || strings.HasPrefix(city, "+") {
		return false
	}
	return true
}

// splitPostalCity splits a "<postal> <city>" line into its two parts.
// Returns ("", "") for inputs that do not match the expected shape.
func splitPostalCity(s string) (postal, city string) {
	parts := strings.SplitN(strings.TrimSpace(s), " ", 2)
	if len(parts) != 2 {
		return "", ""
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
}

// countryFuzzThreshold returns the maximum edit distance to accept for a
// country name of the given length. Names shorter than 5 chars never get a
// fuzzy match (too prone to false positives); 5–9 chars get distance 1;
// longer names get distance 2.
func countryFuzzThreshold(nameLen int) int {
	switch {
	case nameLen < 5:
		return 0
	case nameLen < 10:
		return 1
	default:
		return 2
	}
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// levenshtein returns the Levenshtein distance between a and b. The
// implementation is byte-indexed (fine for ASCII country names; multi-byte
// UTF-8 country names live in countryNames as exact aliases anyway).
func levenshtein(a, b string) int {
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	row := make([]int, len(a)+1)
	for i := 1; i <= len(b); i++ {
		prev := i
		for j := 1; j <= len(a); j++ {
			var val int
			if b[i-1] == a[j-1] {
				val = row[j-1]
			} else {
				val = min(row[j-1]+1, prev+1, row[j]+1)
			}
			row[j-1] = prev
			prev = val
		}
		row[len(a)] = prev
	}
	return row[len(a)]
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
