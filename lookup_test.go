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
