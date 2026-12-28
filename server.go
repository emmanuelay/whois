package whois

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ErrInvalidServer — the server given to WithServer or Query is not of the
// form host[:port].
var ErrInvalidServer = errors.New("whois: invalid server")

// WithServer makes Lookup and Retrieve ask this WHOIS server, given as
// host[:port], instead of finding the one responsible for the domain. The port
// defaults to 43. Only this server is asked: Lookup skips RDAP, and referrals
// to other servers are not followed.
//
// It has no effect on LookupRDAP.
func WithServer(server string) Option {
	return Option{server: &server}
}

// serverOption returns the option made by WithServer, the last one if there are
// several.
func serverOption(opts []Option) (Option, bool) {
	for _, o := range slices.Backward(opts) {
		if o.server != nil {
			return Option{server: o.server}, true
		}
	}
	return Option{}, false
}

// Query sends query to a WHOIS server, given as host[:port], and returns the
// reply. Both are left as they are, so it suits servers with a syntax of their
// own:
//
//	whois.Query(ctx, "whois.radb.net", "-i origin AS15169")
//
// Unlike Retrieve, it does not turn replies such as "not found" into errors.
// The only option that has an effect is WithProxy.
func Query(ctx context.Context, server, query string, opts ...Option) (string, error) {
	host, port, err := splitServer(server)
	if err != nil {
		return "", err
	}
	ctx, done, err := applyProxy(ctx, opts)
	if err != nil {
		return "", err
	}
	defer done()
	return queryAddr(ctx, net.JoinHostPort(host, port), query)
}

var hostPattern = regexp.MustCompile(`^[\w-]+(\.[\w-]+)*\.?$`)

// splitServer splits host[:port], where port defaults to 43.
func splitServer(server string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(server)
	if err != nil { // no port
		host, port = strings.TrimSuffix(strings.TrimPrefix(server, "["), "]"), whoisPort
	}
	if _, err := netip.ParseAddr(host); err != nil && !hostPattern.MatchString(host) {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidServer, server)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidServer, server)
	}
	return host, port, nil
}

// cleanReferral returns the host name in a referral, which some registrars
// write as a URL: "http://whois.example.com/". It returns "" if there is none, as
// in "not defined", or if the referral is to a web page.
func cleanReferral(server string) string {
	server = strings.TrimSpace(server)
	if scheme, rest, ok := strings.Cut(server, "://"); ok {
		switch strings.ToLower(scheme) {
		case "http", "https", "whois":
			server = rest
		}
	}
	server = strings.TrimSuffix(server, "/")
	if !hostPattern.MatchString(server) {
		return ""
	}
	return server
}
