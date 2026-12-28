package whois

import (
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/emmanuelay/whois/internal/serverlist"
)

//go:generate go run ./internal/genservers

//go:embed servers.txt
var serversFile string

// ianaServers holds servers.txt by TLD.
var ianaServers = sync.OnceValue(func() map[string]registry {
	list, err := serverlist.Parse(serversFile)
	if err != nil {
		panic("whois: servers.txt: " + err.Error()) // ruled out by the tests
	}
	servers := make(map[string]registry, len(list.Entries))
	for _, e := range list.Entries {
		servers[e.TLD] = registry{whois: e.WHOIS, rdap: e.RDAP}
	}
	return servers
})

var (
	// ErrUnknownSuffix — the string is not a suffix that Servers knows.
	ErrUnknownSuffix = errors.New("whois: unknown suffix")
	// ErrNoServers — the suffix is valid, but its registry is not known to run
	// a WHOIS or RDAP server.
	ErrNoServers = errors.New("whois: no servers for suffix")
)

// ServerInfo tells where a registry answers queries.
type ServerInfo struct {
	WhoisServer string   // host name without port, empty if there is none
	RDAPURLs    []string // base URLs, empty if there are none
}

// Servers returns the servers that know about names registered directly under
// suffix, such as "com", "co.uk" or "za.com". It uses data embedded in this
// package and needs no network access. Case does not matter, and IDNs may be
// given in Unicode or punycode.
//
// The argument is a suffix, not a domain name. The difference matters for
// names that are both: Servers("za.com") returns the registry of names like
// example.za.com, which knows nothing about za.com itself. That name is
// registered under com, so ask Servers("com") about it. In general, cut the
// first label off a domain before calling Servers:
//
//	_, suffix, _ := strings.Cut(domain, ".")
//
// Valid suffixes are the TLDs on IANA's list, the ICANN section of the Public
// Suffix List, and a few others with a registry of their own. The error matches
// ErrUnknownSuffix for anything else, such as "google.com" or "github.io", and
// ErrNoServers if the suffix is valid but has no known server.
func Servers(suffix string) (ServerInfo, error) {
	ascii, err := idna.ToASCII(strings.ToLower(strings.TrimSpace(suffix)))
	if err != nil {
		return ServerInfo{}, fmt.Errorf("%w: %q: %v", ErrUnknownSuffix, suffix, err)
	}
	found, ok := findRegistry(ascii)
	if !ok {
		return ServerInfo{}, fmt.Errorf("%w: %q", ErrUnknownSuffix, suffix)
	}
	if found.whois == "" && len(found.rdap) == 0 {
		return ServerInfo{}, fmt.Errorf("%w: %q", ErrNoServers, suffix)
	}
	// The clone keeps callers off the shared data.
	return ServerInfo{WhoisServer: found.whois, RDAPURLs: slices.Clone(found.rdap)}, nil
}

// suffixInfo is what the embedded data says about a suffix.
type suffixInfo struct {
	registry
	suffix string
	// own is set if the suffix is not run by its TLD's registry. IANA only
	// knows that one, so it can't be asked for newer servers.
	own bool
}

// findRegistry looks up suffix, which must be lower case and in punycode. It
// reports false if the suffix is unknown.
func findRegistry(suffix string) (suffixInfo, bool) {
	info := suffixInfo{suffix: suffix}
	tld := suffix[strings.LastIndexByte(suffix, '.')+1:]
	listed, known := ianaServers()[tld]
	if !known {
		return info, false
	}

	if suffix != tld {
		if info.registry, info.own = suffixRegistries[suffix]; info.own {
			return info, true
		}
		if s, icann := publicsuffix.PublicSuffix(suffix); !icann || s != suffix {
			return info, false
		}
		// It may be below a suffix with its own registry.
		if _, info.registry, info.own = ownRegistry(suffix); info.own {
			return info, true
		}
	}

	info.registry = listed
	if info.whois == "" {
		info.whois = unlistedServers[tld].whois
	}
	if len(info.rdap) == 0 {
		info.rdap = unlistedServers[tld].rdap
	}
	return info, true
}

// registryOf returns the registry that domain is registered with: that of its
// longest known suffix, but never of the whole domain. So za.com belongs to
// com, and example.za.com to za.com. It reports false if the TLD is unknown.
func registryOf(domain string) (suffixInfo, bool) {
	for {
		_, suffix, found := strings.Cut(domain, ".")
		if !found {
			return suffixInfo{}, false
		}
		if info, ok := findRegistry(suffix); ok {
			return info, true
		}
		domain = suffix
	}
}

// isUnreachable reports whether err means that a server gave no answer, which
// may be because it has moved since the embedded data was generated.
func isUnreachable(err error) bool {
	return errors.Is(err, ErrDial) || errors.Is(err, ErrIO) || errors.Is(err, ErrTimeout)
}
