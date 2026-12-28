package whois

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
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

// queryFormats lists servers that need more than the bare domain name to
// return a full, parseable record.
var queryFormats = map[string]string{
	"whois.jprs.jp":  "%s/e",         // English field names instead of ISO-2022-JP
	"whois.denic.de": "-T dn,ace %s", // full record instead of just the status
}

// queryFunc sends one whois query to server and returns the response body.
type queryFunc func(ctx context.Context, server, domain string) (string, error)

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
//
// The registry's server comes from the data that Servers uses. IANA is asked
// over the network if that lacks the TLD, or if the server can't be reached
// and may have moved.
//
// Cancelling ctx aborts the lookup. Independently of ctx, each server gets at
// most 10 seconds to connect and 10 to answer.
func Retrieve(ctx context.Context, domain string) (string, error) {
	return retrieve(ctx, domain, query)
}

func retrieve(ctx context.Context, domain string, query queryFunc) (string, error) {
	domain, tld, err := normalizeDomain(domain)
	if err != nil {
		return "", err
	}

	// Step 1: find the registry's server, in the embedded data or, if that
	// lacks the TLD, at IANA.
	reg, known := registryOf(domain)
	server := reg.whois
	if !known {
		var ianaResp string
		if server, ianaResp, err = askIANA(ctx, tld, query); err != nil {
			return ianaResp, err
		}
	} else if server == "" {
		return "", fmt.Errorf("%w: %q", ErrNoWhoisServer, reg.suffix)
	}
	// The embedded data may be outdated, so IANA gets asked if that server
	// can't be reached.
	mayHaveMoved := known && !reg.own

	// Step 2: follow referrals (registry → registrar → ...) and return
	// the deepest usable response.
	visited := map[string]bool{}
	var resp string
	for hop := 0; hop < maxReferralHops; hop++ {
		if visited[server] {
			break
		}
		visited[server] = true

		next, err := query(ctx, server, domain)
		if err != nil {
			if resp != "" {
				// Keep the last successful response and stop following.
				break
			}
			if mayHaveMoved && isUnreachable(err) && ctx.Err() == nil {
				mayHaveMoved = false
				current, _, ianaErr := askIANA(ctx, tld, query)
				if ianaErr == nil && !strings.EqualFold(current, server) {
					server = current
					continue
				}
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

// askIANA asks IANA which whois server is authoritative for tld. It also
// returns IANA's reply.
func askIANA(ctx context.Context, tld string, query queryFunc) (server, resp string, err error) {
	resp, err = query(ctx, ianaWhoisServer, tld)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrIANAUnavailable, err)
	}
	if server = parseReferral(resp); server != "" {
		return server, resp, nil
	}
	// If the body itself looks like a throttle, surface that — otherwise it's
	// a real "no whois server for this TLD" answer.
	if ClassifyResponse(resp) == StatusThrottled {
		return "", resp, fmt.Errorf("%w: iana throttled", ErrIANAUnavailable)
	}
	return "", resp, fmt.Errorf("%w: %q", ErrNoWhoisServer, tld)
}

// query sends domain to the whois server and returns the full response body.
func query(ctx context.Context, server, domain string) (string, error) {
	if format, ok := queryFormats[strings.ToLower(server)]; ok {
		domain = fmt.Sprintf(format, domain)
	}
	return queryAddr(ctx, net.JoinHostPort(server, whoisPort), domain)
}

// queryAddr sends one query line to addr and returns the reply. Errors are wrapped by
// netError so callers can branch on cause via errors.Is.
func queryAddr(ctx context.Context, addr, q string) (string, error) {
	dialer := net.Dialer{Timeout: defaultTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", netError(ctx, ErrDial, "dial "+addr, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(defaultTimeout))
	// Unblock pending reads and writes as soon as ctx is done.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	if _, err := fmt.Fprintf(conn, "%s\r\n", q); err != nil {
		return "", netError(ctx, ErrIO, "write "+addr, err)
	}
	data, err := io.ReadAll(conn)
	// Some servers (.co.pl) reset the connection instead of closing it once
	// they have sent their reply.
	if err != nil && !(len(data) > 0 && errors.Is(err, syscall.ECONNRESET)) {
		return "", netError(ctx, ErrIO, "read "+addr, err)
	}
	return string(data), nil
}

// netError wraps a network error. If ctx ended, the result matches the
// context's error (and ErrTimeout, for a deadline); otherwise it matches
// ErrTimeout or the given fallback sentinel.
func netError(ctx context.Context, fallback error, op string, err error) error {
	ctxErr := ctx.Err()
	// The network stack can notice an expired deadline just before ctx does.
	if deadline, ok := ctx.Deadline(); ctxErr == nil && ok && !time.Now().Before(deadline) {
		ctxErr = context.DeadlineExceeded
	}
	switch {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return fmt.Errorf("%w: %s: %w", ErrTimeout, op, ctxErr)
	case ctxErr != nil:
		return fmt.Errorf("whois: %s: %w", op, ctxErr)
	case isTimeout(err):
		return fmt.Errorf("%w: %s: %v", ErrTimeout, op, err)
	}
	return fmt.Errorf("%w: %s: %v", fallback, op, err)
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
