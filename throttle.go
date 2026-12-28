package whois

import (
	"errors"
	"slices"
	"strings"
)

// ResponseStatus is the high-level classification of a raw whois response
// body. It distinguishes a real record from the various flavours of
// "no useful data" that whois servers emit in-band: not-found responses,
// available-for-registration notices, throttle messages, and empty bodies.
//
// Callers should branch on the status before treating an empty WhoisInfo
// as a parser failure — the response simply may not have contained any
// record data to extract.
type ResponseStatus int

const (
	// StatusOK means the body looks like a real whois record and should
	// be tokenized and extracted normally.
	StatusOK ResponseStatus = iota
	// StatusNotFound means the server explicitly said the domain has no
	// record (e.g. "No match for ..."). Distinct from StatusAvailable in
	// that some registries answer "available" for any unknown name while
	// others only emit "not found".
	StatusNotFound
	// StatusAvailable means the server reported the domain as free /
	// available for registration.
	StatusAvailable
	// StatusThrottled means the server returned a rate-limit / quota
	// notice instead of a record. Caller can retry after a backoff.
	StatusThrottled
	// StatusRedacted means the body looks like a record envelope but the
	// substantive contact fields are GDPR-redacted. Currently advisory
	// only — the parser still extracts whatever survived redaction.
	StatusRedacted
	// StatusEmpty means the body has no usable content (zero length, or
	// only whitespace / comment lines).
	StatusEmpty
	// StatusReserved means the server said that the name cannot be registered:
	// it is reserved, blocked or not allowed by the registry's rules.
	StatusReserved
)

// String returns a short lowercase name for the status, suitable for logs
// and JSON serialization.
func (s ResponseStatus) String() string {
	switch s {
	case StatusOK:
		return "ok"
	case StatusNotFound:
		return "not_found"
	case StatusAvailable:
		return "available"
	case StatusThrottled:
		return "throttled"
	case StatusRedacted:
		return "redacted"
	case StatusEmpty:
		return "empty"
	case StatusReserved:
		return "reserved"
	}
	return "unknown"
}

// Sentinel errors that pair with the non-OK statuses. Returned by Retrieve
// alongside the body so callers can use errors.Is to branch on cause while
// still inspecting the raw text.
var (
	// ErrInvalidDomain — the input string is not a syntactically valid
	// domain (empty, no dot, trailing dot, etc).
	ErrInvalidDomain = errors.New("whois: invalid domain")
	// ErrNoWhoisServer — no whois server is known for the suffix; usually
	// because IANA returned no referral for the TLD, so we
	// don't know who to ask. May be transient if IANA itself was
	// throttling at the time of the lookup.
	ErrNoWhoisServer = errors.New("whois: no whois server for tld")
	// ErrIANAUnavailable — the IANA root lookup itself failed (network
	// error, reset, timeout). Distinct from ErrNoWhoisServer, which means
	// IANA answered but with no referral.
	ErrIANAUnavailable = errors.New("whois: iana lookup failed")
	// ErrDial — TCP dial to a whois server failed (refused, no route,
	// DNS failure). Usually transient or indicates the server is down.
	ErrDial = errors.New("whois: dial failed")
	// ErrIO — read or write on the whois TCP connection failed mid-stream.
	ErrIO = errors.New("whois: i/o error")
	// ErrTimeout — the whois TCP operation hit the deadline.
	ErrTimeout = errors.New("whois: timeout")
	// ErrThrottled — the body matches a known rate-limit / quota phrase.
	ErrThrottled = errors.New("whois: throttled by server")
	// ErrNotFound — the body explicitly says the domain has no record.
	ErrNotFound = errors.New("whois: domain not found")
	// ErrAvailable — the body says the domain is available / free.
	ErrAvailable = errors.New("whois: domain available")
	// ErrReserved — the server says that the name has no record but cannot be
	// registered: it is reserved, blocked or not allowed. Many registries do not
	// say so and give a plain ErrNotFound instead.
	ErrReserved = errors.New("whois: domain reserved")
	// ErrEmptyResponse — the body is empty or contains no usable content.
	ErrEmptyResponse = errors.New("whois: empty response")
)

// throttlePhrases — substrings that, when present in a response body
// (case-insensitive), indicate the server refused or rate-limited the
// query rather than returning real record data. Collected from registries
// that emit throttle text in-band: Verisign, ICANN gTLDs, ARIN, RIPE,
// .nl SIDN, .uk Nominet, .de DENIC, .fr AFNIC, Amazon Registrar, and
// the .ch retired-server notice.
//
// Keep entries lower-cased and as specific as possible — a phrase that
// appears in normal disclaimers (e.g. bare "limit") would create false
// positives.
var throttlePhrases = []string{
	"rate limit",
	"query rate",
	"queries per",
	"limit exceeded",
	"exceeded the maximum",
	"exceeded the limit",
	"too many requests",
	"too many connections",
	"too many queries",
	"submitted more requests",
	"quota exceeded",
	"daily quota",
	"please try again later",
	"try again after",
	"please wait",
	"temporarily blocked",
	"access denied",
	"throttle",
	"throttled",
	"slow down",
	"requests of this client are not permitted",
	"is being retired",
	"reached rate limit",
	"limit reached",
	"has been exceeded",
	"exceeded your quota",
	"exceed your limit", // .hk.com (sic)
	"request per second",
	"requests per second",
	"excessive querying, grace period", // .be; its terms also mention excessive querying
	"still in grace period",
	"request denied",
	"ip address blocked",
	"allowed queries exceeded",      // GoDaddy Registry
	"server too busy",               // .nl
	"queried interval is too short", // ZDNS
}

// notFoundPhrases — substrings that indicate the server has no record for
// the queried name. These are *explicit* not-found markers, distinct from
// "available for registration" notices, which use availablePhrases.
var notFoundPhrases = []string{
	"no match",
	"not found",
	"no found",
	"no data found",
	"no entries found",
	"no object found",
	"object does not exist",
	"domain not found",
	"nothing found",
	"no information",
	"no such domain",
	"not been registered",
	"not registred", // .ai (sic)
	"not available in our whois database",
	"does not exist in database",
	"could not find the requested domain",
	"no records matching",
	"no domain records were found",
	"object_not_found",
	"is not registered",
	"not known in",
	"returned 0 objects",
	"solo acepta consultas con dominios .bo", // .bo ends every reply with this; alone, it means no record
	"status: free",
	"domain status: free",
}

// availablePhrases — substrings that indicate the queried name is free
// for registration (some ccTLDs use this phrasing instead of "not found").
var availablePhrases = []string{
	"status: available",
	"status: 220 available",
	"available for registration",
	"available for purchase",
}

// availableSuffixes — like availablePhrases, but only matched at the end of a
// line ("example.nl is free"). Mid-sentence they are ordinary legal prose
// ("WHOIS data is available for lawful purposes").
var availableSuffixes = []string{
	"is available",
	"is free",
}

// reservedPhrases — the name has no record but cannot be registered either.
// Checked before availablePhrases, which would otherwise match the tail of
// "not available for registration".
var reservedPhrases = []string{
	"not available for registration",
	"not available for second level registration",
	"cannot be registered",
	"can not be registered",
	"restricted from registration",
	"restricted to specifically qualified registrants", // .kr
	"reserved domain name",
	"domain reserved",
	"domain is reserved",
	"name is reserved",
	"reserved by the registry",
	"reserved by registry",
	"reserved by icm registry",           // .xxx
	"reserved by dotasia",                // .asia
	"in the reserved list",               // .cn
	"domain you requested is prohibited", // .cn
	"domain not available",               // .fi
	"status: reserved",
	"[status] reserved", // .jp
	"[state] reserved",  // .co.jp
	"[状態] reserved",
}

// IsThrottled reports whether a body matches a known throttle phrase.
// Retained for backwards compatibility — new code should use
// ClassifyResponse, which distinguishes throttle from not-found / empty.
func IsThrottled(response string) bool {
	if response == "" {
		return false
	}
	return containsAny(strings.ToLower(response), throttlePhrases)
}

// ClassifyResponse inspects a raw whois response body and returns the
// best-matching ResponseStatus.
//
// Real records often carry legal text that mentions rate limits or
// availability, so a phrase match alone is not proof of a notice: if the body
// also parses to actual registration data it is StatusOK. The parse only runs
// when a phrase matched.
func ClassifyResponse(text string) ResponseStatus {
	status, _ := classify(text)
	return status
}

// classify implements ClassifyResponse. If it had to parse text to decide, it
// also returns the result so the caller need not parse again.
func classify(text string) (ResponseStatus, *WhoisInfo) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return StatusEmpty, nil
	}

	if notice := classifyNotice(trimmed); notice != StatusOK {
		if info := Extract(NewLexer(text).Parse()); hasRegistration(info) {
			return StatusOK, info
		}
		return notice, nil
	}

	// Strip comment lines (#, %) and whitespace; if nothing of substance
	// remains, treat as empty.
	if !hasNonCommentLine(trimmed) {
		return StatusEmpty, nil
	}

	return StatusOK, nil
}

// classifyNotice returns the status signalled by the first line that matches
// a known phrase, or StatusOK if none does. The first match wins because
// servers state the outcome before the terms of use, and those terms may
// mention rate limits even on a plain not-found response.
func classifyNotice(text string) ResponseStatus {
	text = foldText(text)
	for {
		// Jump straight to the next line containing any phrase; most records
		// have none.
		at := noticePhrases.index(text)
		if at < 0 {
			return StatusOK
		}
		start := strings.LastIndexByte(text[:at], '\n') + 1
		line, rest, _ := strings.Cut(text[start:], "\n")
		switch {
		case containsAny(line, throttlePhrases):
			return StatusThrottled
		case containsAny(line, reservedPhrases):
			return StatusReserved
		// "Available" before "not found" because some registries say
		// "Domain not found - is available for registration".
		case containsAny(line, availablePhrases), hasAnySuffix(strings.TrimRight(line, ".!"), availableSuffixes):
			return StatusAvailable
		case containsAny(line, notFoundPhrases):
			return StatusNotFound
		}
		text = rest
	}
}

// phraseSet finds the first occurrence of any of its phrases in one pass over
// the text, by looking up each pair of bytes a phrase could start with.
type phraseSet struct {
	starts  [1 << 16]bool
	phrases map[uint16][]string
}

func newPhraseSet(lists ...[]string) *phraseSet {
	set := &phraseSet{phrases: map[uint16][]string{}}
	for _, p := range slices.Concat(lists...) {
		k := bytePair(p, 0)
		set.starts[k] = true
		set.phrases[k] = append(set.phrases[k], p)
	}
	return set
}

func bytePair(s string, i int) uint16 { return uint16(s[i])<<8 | uint16(s[i+1]) }

func (set *phraseSet) index(text string) int {
	for i := 0; i+1 < len(text); i++ {
		k := bytePair(text, i)
		if !set.starts[k] {
			continue
		}
		for _, p := range set.phrases[k] {
			if strings.HasPrefix(text[i:], p) {
				return i
			}
		}
	}
	return -1
}

// noticePhrases holds every phrase classifyNotice acts on.
var noticePhrases = newPhraseSet(throttlePhrases, reservedPhrases, availablePhrases, availableSuffixes, notFoundPhrases)

// foldText lower-cases text and collapses runs of blanks within each line, so
// that padded values ("Status:      AVAILABLE") match.
func foldText(text string) string {
	text = strings.ToLower(text)
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case ' ', '\t', '\r':
			if n := len(out); n > 0 && out[n-1] != ' ' && out[n-1] != '\n' {
				out = append(out, ' ')
			}
		case '\n':
			if n := len(out); n > 0 && out[n-1] == ' ' {
				out = out[:n-1]
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

// hasRecordData reports whether text parses to data that only a registered
// domain has. The domain name and status are deliberately ignored: not-found
// responses echo the name and use status lines such as "Status: free".
func hasRecordData(text string) bool {
	return hasRegistration(Extract(NewLexer(text).Parse()))
}

// hasRegistration reports whether info holds data that only a registered
// domain has.
func hasRegistration(info *WhoisInfo) bool {
	if info == nil {
		return false
	}
	if d := info.Domain; d != nil &&
		(len(d.NameServers) > 0 || d.CreatedDate != "" || d.ExpirationDate != "") {
		return true
	}
	return info.Registrar != nil && (info.Registrar.Name != "" || info.Registrar.ID != "")
}

// errorForStatus maps a non-OK ResponseStatus to its sentinel error.
// Returns nil for StatusOK.
func errorForStatus(s ResponseStatus) error {
	switch s {
	case StatusNotFound:
		return ErrNotFound
	case StatusAvailable:
		return ErrAvailable
	case StatusThrottled:
		return ErrThrottled
	case StatusReserved:
		return ErrReserved
	case StatusEmpty:
		return ErrEmptyResponse
	}
	return nil
}

func containsAny(lower string, phrases []string) bool {
	for _, p := range phrases {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func hasAnySuffix(line string, suffixes []string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(line, s) {
			return true
		}
	}
	return false
}

// hasNonCommentLine reports whether s contains at least one line that is
// neither blank nor a comment (lines beginning with '#' or '%').
func hasNonCommentLine(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if t[0] == '#' || t[0] == '%' {
			continue
		}
		return true
	}
	return false
}
