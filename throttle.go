package whois

import (
	"errors"
	"strings"
)

// ErrThrottled indicates the whois server returned a body that matches a
// known rate-limit / quota-exceeded phrase. The response body is still
// returned alongside this error so callers can inspect or log it.
var ErrThrottled = errors.New("whois: throttled by server")

// throttlePhrases is the list of substrings that, when present in a whois
// response body (case-insensitive), indicate the server refused or
// rate-limited the query rather than returning real record data. Collected
// from registries that emit throttle text in-band: Verisign, ICANN gTLDs,
// ARIN, RIPE, .nl SIDN, .uk Nominet, .de DENIC, .fr AFNIC, and others.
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
	"quota exceeded",
	"daily quota",
	"please try again later",
	"please wait",
	"temporarily blocked",
	"access denied",
	"throttle",
	"throttled",
	"slow down",
}

// IsThrottled reports whether a whois response body looks like a throttle /
// rate-limit notice rather than a real record. Match is case-insensitive.
func IsThrottled(response string) bool {
	if response == "" {
		return false
	}
	lower := strings.ToLower(response)
	for _, p := range throttlePhrases {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}
