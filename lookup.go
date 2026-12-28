package whois

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// Source identifies the protocol a LookupResult came from.
type Source string

const (
	SourceWHOIS Source = "whois"
	SourceRDAP  Source = "rdap"
)

// Option changes how a lookup is made. Pass WithForSale, WithProxy or
// WithServer.
type Option struct {
	forSale bool
	proxy   *string
	server  *string
}

// WithForSale also checks whether the domain is advertised for sale (see
// LookupForSale). It costs one DNS query, made alongside the lookup.
var WithForSale = Option{forSale: true}

// LookupResult is the outcome of a successful Lookup or LookupRDAP.
type LookupResult struct {
	Info   *WhoisInfo
	Source Source
	// Raw holds the unprocessed response bodies Info was built from. RDAP
	// lookups have two when the registrar's record was merged in.
	Raw []string

	// ForSale is set if WithForSale was given and the domain is advertised
	// for sale. ForSaleErr is set if that check failed; the registration data
	// is still valid then.
	ForSale    *ForSale
	ForSaleErr error
}

// ErrNoData — the server answered, but not with a registration record or any
// recognised notice (e.g. "please use our website").
var ErrNoData = errors.New("whois: no registration data in response")

// Lookup retrieves and parses the registration data for domain. It asks RDAP
// first, which is structured, and falls back to WHOIS when RDAP gives no
// definitive answer: the TLD has no RDAP server, the server is unreachable or
// throttling, or its reply holds no data.
//
// Errors match the same sentinels as LookupRDAP and Retrieve, plus ErrNoData.
// If both protocols fail, the error matches both causes. WHOIS is not tried
// once ctx is done.
//
// WithServer changes this: only the given WHOIS server is asked.
func Lookup(ctx context.Context, domain string, opts ...Option) (*LookupResult, error) {
	return applyOptions(ctx, opts,
		func(ctx context.Context) (*LookupResult, error) {
			if server, ok := serverOption(opts); ok {
				return lookupWHOIS(ctx, domain,
					func(ctx context.Context, domain string) (string, error) { return Retrieve(ctx, domain, server) })
			}
			return lookup(ctx, domain, defaultRDAP.lookup,
				func(ctx context.Context, domain string) (string, error) { return Retrieve(ctx, domain) })
		},
		func(ctx context.Context) (*ForSale, error) { return LookupForSale(ctx, domain) })
}

// applyOptions runs registration, and forSale concurrently if opts ask for it.
// If registration fails, the for-sale check is abandoned.
func applyOptions(
	ctx context.Context,
	opts []Option,
	registration func(context.Context) (*LookupResult, error),
	forSale func(context.Context) (*ForSale, error),
) (*LookupResult, error) {
	ctx, done, err := applyProxy(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer done()
	if !slices.ContainsFunc(opts, func(o Option) bool { return o.forSale }) {
		return registration(ctx)
	}

	saleCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type sale struct {
		info *ForSale
		err  error
	}
	sales := make(chan sale, 1) // buffered so an abandoned check can finish
	go func() {
		info, err := forSale(saleCtx)
		sales <- sale{info, err}
	}()

	result, err := registration(ctx)
	if err != nil {
		return nil, err
	}
	s := <-sales
	result.ForSale, result.ForSaleErr = s.info, s.err
	return result, nil
}

// applyProxy returns ctx with the proxy that opts ask for, the last one if there
// are several. Call done when the lookup is finished.
func applyProxy(ctx context.Context, opts []Option) (_ context.Context, done func(), err error) {
	for _, o := range slices.Backward(opts) {
		if o.proxy != nil {
			return withProxy(ctx, *o.proxy)
		}
	}
	return ctx, func() {}, nil
}

func lookup(
	ctx context.Context,
	domain string,
	rdap func(context.Context, string) (*LookupResult, error),
	retrieve func(context.Context, string) (string, error),
) (*LookupResult, error) {
	result, rdapErr := rdap(ctx, domain)
	if rdapErr == nil {
		if hasUsableData(result.Info) {
			return result, nil
		}
		rdapErr = fmt.Errorf("rdap: %w", ErrNoData)
	}
	if isDefinitive(rdapErr) || ctx.Err() != nil {
		return nil, rdapErr
	}

	result, whoisErr := lookupWHOIS(ctx, domain, retrieve)
	if whoisErr == nil || isDefinitive(whoisErr) {
		return result, whoisErr
	}
	return nil, fmt.Errorf("%w; %w", rdapErr, whoisErr)
}

func lookupWHOIS(
	ctx context.Context,
	domain string,
	retrieve func(context.Context, string) (string, error),
) (*LookupResult, error) {
	resp, err := retrieve(ctx, domain)
	if err != nil {
		return nil, err
	}
	info := NewLexer(resp).ParseToWhoisInfo()
	if !hasUsableData(info) {
		return nil, ErrNoData
	}
	// .cl does not repeat the name in its reply.
	if info.Domain != nil && info.Domain.Domain == "" {
		info.Domain.setName(domain)
	}
	return &LookupResult{Info: info, Source: SourceWHOIS, Raw: []string{resp}}, nil
}

// isDefinitive reports whether asking over another protocol is pointless.
func isDefinitive(err error) bool {
	return errors.Is(err, ErrInvalidDomain) || errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrAvailable) || errors.Is(err, ErrReserved)
}

// hasUsableData reports whether info is worth returning. A status alone is
// enough because some registries (.gov, .de) publish little else.
func hasUsableData(info *WhoisInfo) bool {
	return hasRegistration(info) || info != nil && info.Domain != nil && len(info.Domain.Status) > 0
}

// normalizeDomain lower-cases and validates domain, converts it to punycode
// (the form servers expect), and returns it with its TLD.
func normalizeDomain(s string) (domain, tld string, err error) {
	domain = strings.TrimSpace(strings.ToLower(s))
	if domain == "" {
		return "", "", fmt.Errorf("%w: empty", ErrInvalidDomain)
	}
	idx := strings.LastIndex(domain, ".")
	if idx <= 0 || idx == len(domain)-1 {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidDomain, domain)
	}
	ascii, err := idna.ToASCII(domain)
	if err != nil {
		return "", "", fmt.Errorf("%w: %q: %v", ErrInvalidDomain, domain, err)
	}
	return ascii, ascii[strings.LastIndex(ascii, ".")+1:], nil
}
