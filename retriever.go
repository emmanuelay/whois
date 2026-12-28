package whois

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	ianaWhoisServer = "whois.iana.org"
	whoisPort       = "43"
	defaultTimeout  = 10 * time.Second
)

// maxReferralHops bounds how many referral redirects Retrieve will follow
// before returning whatever the last server replied with.
const maxReferralHops = 5

// fallbackServers lists registries that still answer on port 43 although
// IANA no longer publishes a whois referral for their TLD. Only consulted
// when IANA gives no referral.
var fallbackServers = map[string]string{
	"uk": "whois.nic.uk",
}

// queryFunc sends one whois query to server and returns the response body.
type queryFunc func(server, domain string) (string, error)

// Retrieve queries the authoritative whois server for the given domain and
// returns the full, unprocessed whois response from the deepest server in
// the referral chain (typically the registrar) that returned a usable
// record. If a referred server fails, throttles, or has no record, the
// response from the server before it is returned instead.
//
// Errors are typed via the sentinels declared in throttle.go: callers can
// use errors.Is to distinguish ErrInvalidDomain, ErrIANAUnavailable,
// ErrNoWhoisServer, ErrDial, ErrIO, ErrTimeout, ErrThrottled, ErrNotFound,
// ErrAvailable, and ErrEmptyResponse. When the body itself signals a
// non-OK condition (throttle / not-found / available / empty), the body
// is returned alongside the matching sentinel so callers can still
// inspect or log the raw text.
func Retrieve(domain string) (string, error) {
	return retrieve(domain, query)
}

func retrieve(domain string, query queryFunc) (string, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return "", fmt.Errorf("%w: empty", ErrInvalidDomain)
	}
	idx := strings.LastIndex(domain, ".")
	if idx <= 0 || idx == len(domain)-1 {
		return "", fmt.Errorf("%w: %q", ErrInvalidDomain, domain)
	}

	// Step 1: ask IANA which whois server is authoritative for the TLD.
	tld := domain[idx+1:]
	ianaResp, err := query(ianaWhoisServer, tld)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrIANAUnavailable, err)
	}
	server := parseReferral(ianaResp)
	if server == "" {
		server = fallbackServers[tld]
	}
	if server == "" {
		// IANA answered but gave no referral. If the IANA body itself
		// looks like a throttle, surface that — otherwise it's a real
		// "no whois server for this TLD" answer.
		if ClassifyResponse(ianaResp) == StatusThrottled {
			return ianaResp, fmt.Errorf("%w: iana throttled", ErrIANAUnavailable)
		}
		return ianaResp, fmt.Errorf("%w: %q", ErrNoWhoisServer, tld)
	}

	// Step 2: follow referrals (registry → registrar → ...) and return
	// the deepest usable response.
	visited := map[string]bool{}
	var resp string
	for hop := 0; hop < maxReferralHops; hop++ {
		if visited[server] {
			break
		}
		visited[server] = true

		next, err := query(server, domain)
		if err != nil {
			if resp != "" {
				// Keep the last successful response and stop following.
				break
			}
			return "", err
		}
		// A referred server only replaces the response we already have if it
		// returned a record; otherwise its throttle or not-found notice
		// would discard good registry data.
		if resp != "" && (ClassifyResponse(next) != StatusOK || !hasRecordData(next)) {
			break
		}
		resp = next

		refer := parseReferral(resp)
		if refer == "" || refer == server {
			break
		}
		server = refer
	}

	// Body-based classification — convert in-band signals into errors.
	if resp == "" {
		return "", ErrEmptyResponse
	}
	if status := ClassifyResponse(resp); status != StatusOK {
		return resp, errorForStatus(status)
	}
	return resp, nil
}

// query opens a TCP connection to the given whois server, writes the
// query, and returns the full response body. Errors are wrapped in one of
// the typed sentinels (ErrDial / ErrTimeout / ErrIO) so callers can branch
// on cause via errors.Is.
func query(server, domain string) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, whoisPort), defaultTimeout)
	if err != nil {
		if isTimeout(err) {
			return "", fmt.Errorf("%w: dial %s: %v", ErrTimeout, server, err)
		}
		return "", fmt.Errorf("%w: dial %s: %v", ErrDial, server, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(defaultTimeout))

	if _, err := fmt.Fprintf(conn, "%s\r\n", domain); err != nil {
		if isTimeout(err) {
			return "", fmt.Errorf("%w: write %s: %v", ErrTimeout, server, err)
		}
		return "", fmt.Errorf("%w: write %s: %v", ErrIO, server, err)
	}

	data, err := io.ReadAll(conn)
	if err != nil {
		if isTimeout(err) {
			return "", fmt.Errorf("%w: read %s: %v", ErrTimeout, server, err)
		}
		return "", fmt.Errorf("%w: read %s: %v", ErrIO, server, err)
	}
	return string(data), nil
}

// isTimeout reports whether err (or anything it wraps) implements the
// net.Error timeout interface.
func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) {
		return ne.Timeout()
	}
	return false
}

func parseReferral(resp string) string {
	for _, line := range strings.Split(resp, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		for _, prefix := range []string{"refer:", "whois:", "registrar whois server:", "whois server:"} {
			if strings.HasPrefix(lower, prefix) {
				return strings.TrimSpace(line[len(prefix):])
			}
		}
	}
	return ""
}
