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
// ErrAvailable, ErrReserved, and ErrEmptyResponse. When the body itself signals a
// non-OK condition (throttle / not-found / available / reserved / empty), the body
// is returned alongside the matching sentinel so callers can still
// inspect or log the raw text.
//
// Cancelling ctx aborts the lookup. Independently of ctx, each server gets at
// most 10 seconds to connect and 10 to answer.
//
// WithForSale has no effect.
func Retrieve(ctx context.Context, domain string, opts ...Option) (string, error) {
	ctx, done, err := applyProxy(ctx, opts)
	if err != nil {
		return "", err
	}
	defer done()
	if o, ok := serverOption(opts); ok {
		return retrieveFrom(ctx, *o.server, domain)
	}
	return retrieve(ctx, domain, query)
}

func retrieve(ctx context.Context, domain string, query queryFunc) (string, error) {
	domain, tld, err := normalizeDomain(domain)
	if err != nil {
		return "", err
	}

	// Step 1: find the registry's whois server.
	server, ianaResp, err := findWhoisServer(ctx, domain, tld, query)
	if err != nil {
		return ianaResp, err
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

		next, err := query(ctx, server, domain)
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

	return checkResponse(resp)
}

// retrieveFrom asks only the given server, and follows no referrals.
func retrieveFrom(ctx context.Context, server, domain string) (string, error) {
	domain, _, err := normalizeDomain(domain)
	if err != nil {
		return "", err
	}
	resp, err := query(ctx, server, domain)
	if err != nil {
		return "", err
	}
	return checkResponse(resp)
}

// checkResponse converts signals in the body, such as "not found", into errors.
func checkResponse(resp string) (string, error) {
	if resp == "" {
		return "", ErrEmptyResponse
	}
	if status := ClassifyResponse(resp); status != StatusOK {
		return resp, errorForStatus(status)
	}
	return resp, nil
}

// findWhoisServer returns the whois server of the registry that domain belongs
// to. It asks IANA, unless the domain is under a suffix with its own registry.
// IANA's reply is returned as well.
func findWhoisServer(ctx context.Context, domain, tld string, query queryFunc) (server, ianaResp string, err error) {
	if suffix, own, ok := ownRegistry(domain); ok {
		if own.whois == "" {
			return "", "", fmt.Errorf("%w: %q", ErrNoWhoisServer, suffix)
		}
		return own.whois, "", nil
	}

	ianaResp, err = query(ctx, ianaWhoisServer, tld)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrIANAUnavailable, err)
	}
	server = parseReferral(ianaResp)
	if server == "" {
		server = unlistedServers[tld].whois
	}
	if server == "" {
		// IANA answered but gave no referral. If the IANA body itself
		// looks like a throttle, surface that — otherwise it's a real
		// "no whois server for this TLD" answer.
		if ClassifyResponse(ianaResp) == StatusThrottled {
			return "", ianaResp, fmt.Errorf("%w: iana throttled", ErrIANAUnavailable)
		}
		return "", ianaResp, fmt.Errorf("%w: %q", ErrNoWhoisServer, tld)
	}
	return server, ianaResp, nil
}

// query sends domain to the whois server, given as host[:port], and returns the full response body.
func query(ctx context.Context, server, domain string) (string, error) {
	host, port, err := splitServer(server)
	if err != nil {
		return "", err
	}
	if format, ok := queryFormats[strings.ToLower(host)]; ok {
		domain = fmt.Sprintf(format, domain)
	}
	return queryAddr(ctx, net.JoinHostPort(host, port), domain)
}

// queryAddr sends one query line to addr and returns the reply. Errors are wrapped by
// netError so callers can branch on cause via errors.Is.
func queryAddr(ctx context.Context, addr, q string) (string, error) {
	dialCtx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	conn, err := networkFrom(ctx).dial(dialCtx, addr)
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
				return cleanReferral(line[len(prefix):])
			}
		}
	}
	return ""
}
