package whois

import (
	"context"
	"errors"
	"testing"
)

func TestLookupFallback(t *testing.T) {
	const (
		record     = "Domain Name: example.com\nRegistrar: Example Inc\n"
		statusOnly = "Domain Name: EXAMPLE.GOV\nStatus: ACTIVE\n"
		noData     = "Please use the lookup form on our website.\n"
	)
	full := &WhoisInfo{Domain: &Domain{Domain: "example.com", CreatedDate: "2001-01-01T00:00:00Z"}}
	bare := &WhoisInfo{Domain: &Domain{Domain: "example.com"}}

	cases := []struct {
		name       string
		rdap       *WhoisInfo
		rdapErr    error
		whois      string
		whoisErr   error
		wantSource Source
		wantErrs   []error
	}{
		{"rdap answers", full, nil, "", ErrDial, SourceRDAP, nil},
		{"rdap not found is final", nil, ErrNotFound, record, nil, "", []error{ErrNotFound}},
		{"no rdap server", nil, ErrNoRDAPServer, record, nil, SourceWHOIS, nil},
		{"rdap throttled", nil, ErrThrottled, record, nil, SourceWHOIS, nil},
		{"iana unavailable", nil, ErrIANAUnavailable, record, nil, SourceWHOIS, nil},
		{"rdap without data", bare, nil, record, nil, SourceWHOIS, nil},
		{"whois with only a status", nil, ErrNoRDAPServer, statusOnly, nil, SourceWHOIS, nil},
		{"whois not found", nil, ErrNoRDAPServer, "", ErrNotFound, "", []error{ErrNotFound}},
		{"rdap reserved is final", nil, ErrReserved, record, nil, "", []error{ErrReserved}},
		{"whois reserved", nil, ErrNoRDAPServer, "", ErrReserved, "", []error{ErrReserved}},
		{"whois available", nil, ErrNoRDAPServer, "", ErrAvailable, "", []error{ErrAvailable}},
		{"whois without data", nil, ErrNoRDAPServer, noData, nil, "", []error{ErrNoRDAPServer, ErrNoData}},
		{"both without data", bare, nil, noData, nil, "", []error{ErrNoData}},
		{"both fail", nil, ErrNoRDAPServer, "", ErrNoWhoisServer, "", []error{ErrNoRDAPServer, ErrNoWhoisServer}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := lookup(t.Context(), "example.com",
				func(context.Context, string) (*LookupResult, error) {
					if c.rdapErr != nil {
						return nil, c.rdapErr
					}
					return &LookupResult{Info: c.rdap, Source: SourceRDAP}, nil
				},
				func(context.Context, string) (string, error) { return c.whois, c.whoisErr })
			if len(c.wantErrs) == 0 {
				if err != nil || got.Source != c.wantSource {
					t.Errorf("got %+v, %v; want source %s", got, err, c.wantSource)
				}
				return
			}
			for _, want := range c.wantErrs {
				if !errors.Is(err, want) {
					t.Errorf("error = %v, want %v", err, want)
				}
			}
		})
	}
}

func TestLookupFillsInMissingName(t *testing.T) {
	got, err := lookup(t.Context(), "xn--e1afmkfd.cl",
		func(context.Context, string) (*LookupResult, error) { return nil, ErrNoRDAPServer },
		func(context.Context, string) (string, error) {
			return "Registrar name: Example Inc\nCreation date: 2002-10-22 17:48:23 CLST\nName server: ns1.example.com\n", nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if d := got.Info.Domain; d.Domain != "xn--e1afmkfd.cl" || d.Name != "xn--e1afmkfd" || d.Extension != "cl" {
		t.Errorf("domain = %+v", d)
	}
}

func TestLookupStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	_, err := lookup(ctx, "example.com",
		func(ctx context.Context, _ string) (*LookupResult, error) {
			cancel()
			return nil, ctx.Err()
		},
		func(context.Context, string) (string, error) {
			t.Error("WHOIS tried after cancellation")
			return "", ErrDial
		})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestWithForSale(t *testing.T) {
	registered := func(context.Context) (*LookupResult, error) {
		return &LookupResult{Info: &WhoisInfo{}}, nil
	}
	sale := &ForSale{Prices: []Price{{"EUR", "500"}}}
	onSale := func(context.Context) (*ForSale, error) { return sale, nil }

	t.Run("found", func(t *testing.T) {
		got, err := applyOptions(t.Context(), []Option{WithForSale}, registered, onSale)
		if err != nil || got.ForSale != sale || got.ForSaleErr != nil {
			t.Errorf("got %+v, %v", got, err)
		}
	})
	t.Run("not requested", func(t *testing.T) {
		got, err := applyOptions(t.Context(), nil, registered, func(context.Context) (*ForSale, error) {
			t.Error("checked without WithForSale")
			return nil, nil
		})
		if err != nil || got.ForSale != nil {
			t.Errorf("got %+v, %v", got, err)
		}
	})
	t.Run("check fails", func(t *testing.T) {
		got, err := applyOptions(t.Context(), []Option{WithForSale}, registered,
			func(context.Context) (*ForSale, error) { return nil, ErrTimeout })
		if err != nil || got.Info == nil || !errors.Is(got.ForSaleErr, ErrTimeout) {
			t.Errorf("got %+v, %v; want data plus ForSaleErr", got, err)
		}
	})
	t.Run("lookup fails", func(t *testing.T) {
		cancelled := make(chan struct{})
		_, err := applyOptions(t.Context(), []Option{WithForSale},
			func(context.Context) (*LookupResult, error) { return nil, ErrNotFound },
			func(ctx context.Context) (*ForSale, error) {
				<-ctx.Done() // would hang if the lookup waited for the check
				close(cancelled)
				return nil, ctx.Err()
			})
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("error = %v, want ErrNotFound", err)
		}
		<-cancelled
	})
}
