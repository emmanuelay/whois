package whois

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestParseForSale(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want *ForSale
	}{
		{"no records", nil, nil},
		{"no version tag", []string{"I am for sale", "v=spf1 -all"}, nil},
		{"version is case-sensitive", []string{"V=forsale1;"}, nil},
		{"marker only", []string{"v=FORSALE1;"}, &ForSale{}},
		{"empty and unknown content", []string{"v=FORSALE1;fcod=", "v=FORSALE1;foo=bar"}, &ForSale{}},
		{"combined", []string{
			"v=FORSALE1;furi=https://fs.example.com/?d=eHl6",
			"v=FORSALE1;furi=mailto:hq@example.com?subject=foo",
			"v=FORSALE1;furi=tel:+1-201-555-0123",
			"v=FORSALE1;ftxt=Only $99; ask us",
			"v=FORSALE1;fval=EUR500",
			"v=FORSALE1;fval=BTC0.000010",
			"v=FORSALE1;fcod=EXCO-ZGVh=;ftxt=not_a_tag",
			"not part of the convention",
			"v=FORSALE1;fval=EUR500",
		}, &ForSale{
			Prices: []Price{{"EUR", "500"}, {"BTC", "0.000010"}},
			URIs:   []string{"https://fs.example.com/?d=eHl6", "mailto:hq@example.com?subject=foo", "tel:+1-201-555-0123"},
			Texts:  []string{"Only $99; ask us"},
			Codes:  []string{"EXCO-ZGVh=;ftxt=not_a_tag"},
		}},
		{"space after version tag", []string{"v=FORSALE1; fval=USD750"}, &ForSale{Prices: []Price{{"USD", "750"}}}},
		{"bad prices", []string{"v=FORSALE1;fval=750", "v=FORSALE1;fval=usd750", "v=FORSALE1;fval=USD7.", "v=FORSALE1;fval=USD-7"}, &ForSale{}},
		{"unsafe uris", []string{
			"v=FORSALE1;furi=javascript:alert(1)", "v=FORSALE1;furi=//example.com", "v=FORSALE1;furi=https://",
			"v=FORSALE1;furi=https://a.example https://b.example",
		}, &ForSale{}},
		{"sanitised text", []string{"v=FORSALE1;ftxt=a\tb\u202ec\xff ✨"}, &ForSale{Texts: []string{"a bc\uFFFD ✨"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if diff := cmp.Diff(c.want, ParseForSale(c.in)); diff != "" {
				t.Errorf("mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLookupForSale(t *testing.T) {
	resolver := func(records []string, err error) func(context.Context, string) ([]string, error) {
		return func(_ context.Context, name string) ([]string, error) {
			if name != "_for-sale.xn--j1ay.xn--p1ai." {
				t.Errorf("queried %q", name)
			}
			return records, err
		}
	}
	const domain = "КЦ.рф"

	got, err := lookupForSale(t.Context(), domain, resolver([]string{"v=FORSALE1;"}, nil))
	if err != nil || got == nil {
		t.Errorf("marker: got %v, %v", got, err)
	}
	got, err = lookupForSale(t.Context(), domain, resolver(nil, &net.DNSError{IsNotFound: true}))
	if err != nil || got != nil {
		t.Errorf("no record: got %v, %v; want nil, nil", got, err)
	}
	if _, err = lookupForSale(t.Context(), domain, resolver(nil, &net.DNSError{Err: "server misbehaving"})); !errors.Is(err, ErrIO) {
		t.Errorf("server failure: error = %v, want ErrIO", err)
	}
	if _, err = lookupForSale(t.Context(), domain, resolver(nil, &net.DNSError{IsTimeout: true})); !errors.Is(err, ErrTimeout) {
		t.Errorf("timeout: error = %v, want ErrTimeout", err)
	}
	if _, err = lookupForSale(t.Context(), "nodot", resolver(nil, nil)); !errors.Is(err, ErrInvalidDomain) {
		t.Errorf("invalid: error = %v, want ErrInvalidDomain", err)
	}
	// .arpa must be ignored; the resolver would fail the test on this name.
	if got, err := lookupForSale(t.Context(), "51.198.in-addr.arpa", resolver([]string{"v=FORSALE1;"}, nil)); got != nil || err != nil {
		t.Errorf("arpa: got %v, %v; want nil, nil", got, err)
	}
}
