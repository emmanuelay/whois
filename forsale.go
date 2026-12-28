package whois

// forsale.go: the "_for-sale" DNS convention (RFC 10023). A holder who wants
// to sell a registered domain publishes TXT records at _for-sale.<domain>.

import (
	"context"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const forSaleVersion = "v=FORSALE1;"

// ForSale describes a domain advertised for sale. All fields may be empty:
// the marker alone means the domain is for sale.
//
// The content is written by the domain holder and is untrusted. Escape it
// before display, do not open URIs without the user's confirmation, and treat
// prices as indicative only.
type ForSale struct {
	Prices []Price  `json:"prices,omitempty"`
	URIs   []string `json:"uris,omitempty"` // http, https, mailto or tel
	Texts  []string `json:"texts,omitempty"`
	Codes  []string `json:"codes,omitempty"` // meaningful only to the parties that agreed on them
}

// Price is an asking price. Amount is kept as a decimal string to avoid
// rounding ("0.000010" BTC).
type Price struct {
	Currency string `json:"currency"`
	Amount   string `json:"amount"`
}

// LookupForSale checks DNS for a for-sale marker on domain. It returns nil
// and no error if there is none.
//
// To get this together with the registration data, pass WithForSale to Lookup.
//
// This is independent of registration data: the marker only exists on
// registered domains, and says nothing about unregistered ones.
func LookupForSale(ctx context.Context, domain string) (*ForSale, error) {
	return lookupForSale(ctx, domain, net.DefaultResolver.LookupTXT)
}

func lookupForSale(ctx context.Context, domain string, lookupTXT func(context.Context, string) ([]string, error)) (*ForSale, error) {
	domain, tld, err := normalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	if tld == "arpa" { // excluded by RFC 10023, section 2.6
		return nil, nil
	}

	queryCtx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	name := "_for-sale." + domain + "." // rooted, so search domains are not tried
	records, err := lookupTXT(queryCtx, name)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, nil
		}
		return nil, netError(ctx, ErrIO, "txt "+name, err)
	}
	return ParseForSale(records), nil
}

var forSalePrice = regexp.MustCompile(`^([A-Z]+)([0-9]+(?:\.[0-9]+)?)$`)

// ParseForSale interprets the TXT records of a _for-sale name. It returns nil
// if none carries the version tag. Invalid or unknown content is ignored, but
// the domain still counts as for sale.
func ParseForSale(records []string) *ForSale {
	var out *ForSale
	for _, record := range records {
		content, ok := strings.CutPrefix(record, forSaleVersion)
		if !ok {
			continue
		}
		if out == nil {
			out = &ForSale{}
		}
		tag, value, _ := strings.Cut(strings.TrimLeft(content, " "), "=")
		if value == "" {
			continue
		}
		switch tag {
		case "fval":
			if m := forSalePrice.FindStringSubmatch(value); m != nil {
				out.Prices = appendUnique(out.Prices, Price{Currency: m[1], Amount: m[2]})
			}
		case "furi":
			if isSafeURI(value) {
				out.URIs = appendUnique(out.URIs, value)
			}
		case "ftxt":
			if s := sanitizeText(value); s != "" {
				out.Texts = appendUnique(out.Texts, s)
			}
		case "fcod":
			if s := sanitizeText(value); s != "" {
				out.Codes = appendUnique(out.Codes, s)
			}
		}
	}
	return out
}

// isSafeURI accepts only the schemes RFC 10023 recommends, which keeps out
// javascript: and the like.
func isSafeURI(s string) bool {
	if s != sanitizeText(s) || strings.ContainsAny(s, " <>\"") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "http", "https":
		return u.Host != ""
	case "mailto", "tel":
		return u.Opaque != ""
	}
	return false
}

// sanitizeText replaces invalid UTF-8 with U+FFFD and control characters with
// spaces, and drops bidirectional overrides, which can disguise text.
func sanitizeText(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r):
			return ' '
		case unicode.Is(unicode.Bidi_Control, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	return strings.TrimSpace(s)
}

func appendUnique[T comparable](list []T, v T) []T {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}
