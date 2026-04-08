package whois

import (
	"errors"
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
	// ErrNoWhoisServer — IANA returned no referral for the TLD, so we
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
}

// notFoundPhrases — substrings that indicate the server has no record for
// the queried name. These are *explicit* not-found markers, distinct from
// "available for registration" notices, which use availablePhrases.
var notFoundPhrases = []string{
	"no match for",
	"not found",
	"no data found",
	"no entries found",
	"no object found",
	"object does not exist",
	"domain not found",
	"nothing found",
	"no information",
	"no such domain",
	"status: free",
	"domain status: free",
}

// availablePhrases — substrings that indicate the queried name is free
// for registration (some ccTLDs use this phrasing instead of "not found").
var availablePhrases = []string{
	"is available",
	"is free",
	"status: available",
	"available for registration",
	"available for purchase",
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
// best-matching ResponseStatus. The check order matters: throttle phrases
// take precedence over not-found phrases (a throttled response may
// happen to contain "not found" inside its disclaimer text), and empty /
// near-empty bodies are detected last so a body that *only* says
// "rate limit exceeded" still classifies as throttled rather than empty.
func ClassifyResponse(text string) ResponseStatus {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return StatusEmpty
	}

	lower := strings.ToLower(trimmed)

	// Throttle takes priority — some throttle bodies are short and might
	// otherwise look like "not found" or "empty".
	if containsAny(lower, throttlePhrases) {
		return StatusThrottled
	}

	// "Available" before "not found" because some registries say
	// "Domain not found - is available for registration" and we want to
	// classify those as available rather than not-found.
	if containsAny(lower, availablePhrases) {
		return StatusAvailable
	}

	if containsAny(lower, notFoundPhrases) {
		return StatusNotFound
	}

	// Strip comment lines (#, %) and whitespace; if nothing of substance
	// remains, treat as empty.
	if !hasNonCommentLine(trimmed) {
		return StatusEmpty
	}

	return StatusOK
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
