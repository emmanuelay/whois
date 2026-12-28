package whois

// rdap.go: RDAP (RFC 9082/9083) lookups. RDAP is the JSON-over-HTTPS
// successor to WHOIS; several registries (.info, .mobi, .pro, ...) no longer
// run a port-43 server at all. Responses are mapped onto the same WhoisInfo
// the WHOIS parser produces.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	rdapBootstrapURL = "https://data.iana.org/rdap/dns.json"
	// rdapBootstrapTTL matches the max-age IANA serves the file with.
	rdapBootstrapTTL = 24 * time.Hour
	rdapMaxBody      = 4 << 20
)

var (
	// ErrNoRDAPServer — no RDAP server is known for the suffix.
	ErrNoRDAPServer = errors.New("whois: no rdap server for tld")
	// ErrInvalidRDAP — the body is not an RDAP domain object.
	ErrInvalidRDAP = errors.New("whois: invalid rdap response")
)

// LookupRDAP looks up domain over RDAP only. It queries the registry and, if
// the registry links to the registrar's own RDAP record, merges that in: the
// registry is authoritative for domain data, the registrar for contacts. A
// failing registrar server is ignored.
//
// Servers are found as Retrieve does it: in embedded data first, and at IANA if
// that is lacking or outdated.
//
// Errors use the same sentinels as Retrieve, plus ErrNoRDAPServer and
// ErrInvalidRDAP.
func LookupRDAP(ctx context.Context, domain string, opts ...Option) (*LookupResult, error) {
	return applyOptions(ctx, opts,
		func(ctx context.Context) (*LookupResult, error) { return defaultRDAP.lookup(ctx, domain) },
		func(ctx context.Context) (*ForSale, error) { return LookupForSale(ctx, domain) })
}

var defaultRDAP = newRDAPClient(rdapGet)

type rdapGetFunc func(ctx context.Context, url string) (status int, body []byte, err error)

// rdapClient performs lookups and caches the IANA bootstrap file.
type rdapClient struct {
	get rdapGetFunc

	// lock guards the fields below. It is a channel rather than a mutex so
	// that waiting for another caller's bootstrap fetch respects ctx.
	lock    chan struct{}
	servers map[string][]string // TLD → base URLs
	fetched time.Time
}

func newRDAPClient(get rdapGetFunc) *rdapClient {
	return &rdapClient{get: get, lock: make(chan struct{}, 1)}
}

func (c *rdapClient) lookup(ctx context.Context, domain string) (*LookupResult, error) {
	domain, tld, err := normalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	reg, known := registryOf(domain)
	bases := reg.rdap
	if !known {
		if bases, err = c.serversFor(ctx, tld); err != nil {
			return nil, err
		}
	} else if len(bases) == 0 {
		return nil, fmt.Errorf("%w: %q", ErrNoRDAPServer, reg.suffix)
	}

	resp, body, err := c.queryRegistry(ctx, bases, domain)
	if known && !reg.own && isUnreachable(err) && ctx.Err() == nil {
		// The embedded data may be outdated. Try any servers that it lacks.
		current, ianaErr := c.serversFor(ctx, tld)
		if ctx.Err() != nil {
			return nil, ianaErr
		}
		if added := newURLs(bases, current); len(added) > 0 {
			resp, body, err = c.queryRegistry(ctx, added, domain)
		}
	}
	if err != nil {
		return nil, err
	}

	result := &LookupResult{Info: resp.toWhoisInfo(), Source: SourceRDAP, Raw: []string{string(body)}}
	if link := resp.registrarLink(); link != "" {
		// Best effort. The name check guards against a server answering
		// with some other domain's record.
		reg, regBody, err := c.fetchDomain(ctx, link)
		if err == nil && strings.EqualFold(strings.TrimSuffix(reg.LDHName, "."), domain) {
			mergeRegistrarInfo(result.Info, reg.toWhoisInfo())
			result.Raw = append(result.Raw, string(regBody))
		}
	}
	return result, nil
}

// queryRegistry asks the servers at bases, in order, until one of them gives a
// definitive answer. There must be at least one.
func (c *rdapClient) queryRegistry(ctx context.Context, bases []string, domain string) (resp *rdapDomain, body []byte, err error) {
	for _, base := range bases {
		resp, body, err = c.fetchDomain(ctx, strings.TrimSuffix(base, "/")+"/domain/"+url.PathEscape(domain))
		if err == nil || errors.Is(err, ErrNotFound) || ctx.Err() != nil {
			break
		}
	}
	return resp, body, err
}

// newURLs returns the URLs in current that are not in old.
func newURLs(old, current []string) []string {
	var added []string
	for _, u := range current {
		if !slices.ContainsFunc(old, func(o string) bool {
			return strings.EqualFold(strings.TrimSuffix(o, "/"), strings.TrimSuffix(u, "/"))
		}) {
			added = append(added, u)
		}
	}
	return added
}

// serversFor asks IANA for the RDAP base URLs for tld, refreshing the cached
// bootstrap file when needed. An outdated copy is used if the refresh fails.
func (c *rdapClient) serversFor(ctx context.Context, tld string) ([]string, error) {
	select {
	case c.lock <- struct{}{}:
		defer func() { <-c.lock }()
	case <-ctx.Done():
		return nil, netError(ctx, ErrIO, "rdap bootstrap", ctx.Err())
	}
	if c.servers == nil || time.Since(c.fetched) > rdapBootstrapTTL {
		servers, err := c.fetchBootstrap(ctx)
		if err == nil {
			c.servers, c.fetched = servers, time.Now()
		} else if c.servers == nil {
			return nil, fmt.Errorf("%w: rdap bootstrap: %w", ErrIANAUnavailable, err)
		}
	}
	if bases := c.servers[tld]; len(bases) > 0 {
		return bases, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrNoRDAPServer, tld)
}

func (c *rdapClient) fetchBootstrap(ctx context.Context) (map[string][]string, error) {
	status, body, err := c.get(ctx, rdapBootstrapURL)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: http status %d", ErrIO, status)
	}
	// Each service is a pair: [[tld, ...], [baseURL, ...]].
	var file struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIO, err)
	}
	servers := map[string][]string{}
	for _, s := range file.Services {
		if len(s) < 2 {
			continue
		}
		for _, tld := range s[0] {
			servers[strings.ToLower(tld)] = s[1]
		}
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("%w: empty rdap bootstrap file", ErrIO)
	}
	return servers, nil
}

func (c *rdapClient) fetchDomain(ctx context.Context, u string) (*rdapDomain, []byte, error) {
	status, body, err := c.get(ctx, u)
	if err != nil {
		return nil, nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, nil, ErrNotFound
	case http.StatusTooManyRequests:
		return nil, nil, fmt.Errorf("%w: %s", ErrThrottled, u)
	default:
		return nil, nil, fmt.Errorf("%w: %s: http status %d", ErrIO, u, status)
	}
	d, err := decodeRDAP(body)
	return d, body, err
}

var rdapHTTPClient = &http.Client{Timeout: defaultTimeout}

func rdapGet(ctx context.Context, u string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrDial, err)
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := rdapHTTPClient.Do(req)
	if err != nil {
		return 0, nil, netError(ctx, ErrDial, "get "+u, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, rdapMaxBody))
	if err != nil {
		return 0, nil, netError(ctx, ErrIO, "read "+u, err)
	}
	return resp.StatusCode, body, nil
}

// mergeRegistrarInfo folds the registrar's record into the registry's.
func mergeRegistrarInfo(registry, registrar *WhoisInfo) {
	d, r := registry.Domain, registrar.Domain
	fillString(&d.ID, r.ID)
	fillString(&d.WhoisServer, r.WhoisServer)
	fillString(&d.CreatedDate, r.CreatedDate)
	fillString(&d.UpdatedDate, r.UpdatedDate)
	fillString(&d.ExpirationDate, r.ExpirationDate)
	if len(d.Status) == 0 {
		d.Status = r.Status
	}
	if len(d.NameServers) == 0 {
		d.NameServers = r.NameServers
	}

	registry.Registrar = mergeContact(registry.Registrar, registrar.Registrar)
	registry.Registrant = mergeContact(registrar.Registrant, registry.Registrant)
	registry.Administrative = mergeContact(registrar.Administrative, registry.Administrative)
	registry.Technical = mergeContact(registrar.Technical, registry.Technical)
	registry.Billing = mergeContact(registrar.Billing, registry.Billing)
}

// mergeContact returns primary with its blank fields filled from secondary.
func mergeContact(primary, secondary *Contact) *Contact {
	if primary == nil {
		return secondary
	}
	if secondary == nil {
		return primary
	}
	fillString(&primary.ID, secondary.ID)
	fillString(&primary.Name, secondary.Name)
	fillString(&primary.Organization, secondary.Organization)
	fillString(&primary.Street, secondary.Street)
	fillString(&primary.City, secondary.City)
	fillString(&primary.Province, secondary.Province)
	fillString(&primary.PostalCode, secondary.PostalCode)
	fillString(&primary.Country, secondary.Country)
	// An extension only makes sense with the number it came with.
	if primary.Phone == "" {
		primary.Phone, primary.PhoneExt = secondary.Phone, secondary.PhoneExt
	}
	if primary.Fax == "" {
		primary.Fax, primary.FaxExt = secondary.Fax, secondary.FaxExt
	}
	fillString(&primary.Email, secondary.Email)
	fillString(&primary.ReferralURL, secondary.ReferralURL)
	return primary
}

func fillString(dst *string, src string) {
	if *dst == "" {
		*dst = src
	}
}
