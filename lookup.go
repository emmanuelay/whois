package whois

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Source identifies the protocol a LookupResult came from.
type Source string

const (
	SourceWHOIS Source = "whois"
	SourceRDAP  Source = "rdap"
)

// LookupResult is the outcome of a successful Lookup or LookupRDAP.
type LookupResult struct {
	Info   *WhoisInfo
	Source Source
	// Raw holds the unprocessed response bodies Info was built from. RDAP
	// lookups have two when the registrar's record was merged in.
	Raw []string
}

// Lookup retrieves and parses the registration data for domain. It asks WHOIS
// first and falls back to RDAP when WHOIS gives no definitive answer: the TLD
// has no WHOIS server (.info), or the server is unreachable or throttling.
//
// Errors match the same sentinels as Retrieve. If both protocols fail, the
// error matches both causes. RDAP is not tried once ctx is done.
func Lookup(ctx context.Context, domain string) (*LookupResult, error) {
	return lookup(ctx, domain, Retrieve, LookupRDAP)
}

func lookup(
	ctx context.Context,
	domain string,
	retrieve func(context.Context, string) (string, error),
	rdap func(context.Context, string) (*LookupResult, error),
) (*LookupResult, error) {
	resp, whoisErr := retrieve(ctx, domain)
	if whoisErr == nil {
		return &LookupResult{
			Info:   NewLexer(resp).ParseToWhoisInfo(),
			Source: SourceWHOIS,
			Raw:    []string{resp},
		}, nil
	}
	if errors.Is(whoisErr, ErrInvalidDomain) || errors.Is(whoisErr, ErrNotFound) || errors.Is(whoisErr, ErrAvailable) || ctx.Err() != nil {
		return nil, whoisErr
	}

	result, rdapErr := rdap(ctx, domain)
	switch {
	case rdapErr == nil:
		return result, nil
	case errors.Is(rdapErr, ErrNotFound):
		return nil, rdapErr
	}
	return nil, fmt.Errorf("%w; %w", whoisErr, rdapErr)
}

// normalizeDomain lower-cases and validates domain and returns its TLD.
func normalizeDomain(s string) (domain, tld string, err error) {
	domain = strings.TrimSpace(strings.ToLower(s))
	if domain == "" {
		return "", "", fmt.Errorf("%w: empty", ErrInvalidDomain)
	}
	idx := strings.LastIndex(domain, ".")
	if idx <= 0 || idx == len(domain)-1 {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidDomain, domain)
	}
	return domain, domain[idx+1:], nil
}
