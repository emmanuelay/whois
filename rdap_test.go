package whois

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func rdapFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/rdap/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type rdapReply struct {
	status int
	body   []byte
}

const (
	testBootstrap    = `{"services":[[["info"],["https://bad.test/","https://registry.test/rdap/"]],[["xn--p1ai"],["https://idn.test"]]]}`
	githubRegistry   = "https://registry.test/rdap/domain/github.info"
	githubRegistrar  = "https://rdap.godaddy.com/v1/domain/github.info"
	missingInfoURL   = "https://registry.test/rdap/domain/missing.info"
	throttledInfoURL = "https://registry.test/rdap/domain/busy.info"
)

// fakeRDAP serves replies by URL; anything else fails to dial.
func fakeRDAP(replies map[string]rdapReply) *rdapClient {
	return newRDAPClient(func(_ context.Context, u string) (int, []byte, error) {
		if r, ok := replies[u]; ok {
			return r.status, r.body, nil
		}
		return 0, nil, ErrDial
	})
}

func TestLookupRDAPMergesRegistrar(t *testing.T) {
	c := fakeRDAP(map[string]rdapReply{
		rdapBootstrapURL: {200, []byte(testBootstrap)},
		githubRegistry:   {200, rdapFixture(t, "github.info.registry.json")},
		githubRegistrar:  {200, rdapFixture(t, "github.info.registrar.json")},
	})
	got, err := c.lookup(t.Context(), "GitHub.info")
	if err != nil {
		t.Fatal(err)
	}
	proxy := func(id string) *Contact {
		return &Contact{
			ID: id, Name: "Registration Private", Organization: "Domains By Proxy, LLC",
			Street: "DomainsByProxy.com 100 S. Mill Ave, Suite 1600", City: "Tempe", Province: "Arizona",
			PostalCode: "85281", Country: "US", Phone: "+1.4806242599",
		}
	}
	want := &WhoisInfo{
		Domain: &Domain{
			ID: "68ae9a954ce044bfbd10454f7192f4c5-DONUTS", Domain: "github.info", Punycode: "github.info",
			Name: "github", Extension: "info", WhoisServer: "whois.godaddy.com",
			Status:         []string{"clientDeleteProhibited", "clientRenewProhibited", "clientTransferProhibited", "clientUpdateProhibited"},
			NameServers:    []string{"ns.romania-webhosting.com", "ns.clausweb.ro", "ns.registar.ro"},
			CreatedDate:    "2014-01-05T12:18:22.438Z",
			UpdatedDate:    "2026-08-12T09:33:28.804Z",
			ExpirationDate: "2027-01-05T12:18:22.438Z",
		},
		Registrar: &Contact{
			ID: "146", Name: "GoDaddy.com, LLC", Street: "2155 E Godaddy Way", City: "Tempe", Province: "AZ",
			PostalCode: "85284", Country: "US", Phone: "+1.4806242505", Email: "abuse@godaddy.com",
			ReferralURL: "https://www.godaddy.com",
		},
		Registrant: proxy("CR783466756"),
		Technical:  proxy("CR783466759"),
	}
	if diff := cmp.Diff(want, got.Info); diff != "" {
		t.Errorf("mismatch (-want +got):\n%s", diff)
	}
	if got.Source != SourceRDAP || len(got.Raw) != 2 {
		t.Errorf("source = %s with %d bodies, want rdap with 2", got.Source, len(got.Raw))
	}
}

func TestLookupRDAPIgnoresBadRegistrar(t *testing.T) {
	for name, reply := range map[string]rdapReply{
		"not found":    {404, rdapFixture(t, "notfound.json")},
		"throttled":    {429, nil},
		"not json":     {200, []byte("<html>")},
		"other domain": {200, rdapFixture(t, "google.jobs.json")},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := fakeRDAP(map[string]rdapReply{
				rdapBootstrapURL: {200, []byte(testBootstrap)},
				githubRegistry:   {200, rdapFixture(t, "github.info.registry.json")},
				githubRegistrar:  reply,
			}).lookup(t.Context(), "github.info")
			if err != nil {
				t.Fatal(err)
			}
			if got.Info.Domain.Domain != "github.info" || got.Info.Registrant != nil || len(got.Raw) != 1 {
				t.Errorf("expected the registry record alone, got %+v", got.Info)
			}
		})
	}
}

func TestLookupRDAPErrors(t *testing.T) {
	c := fakeRDAP(map[string]rdapReply{
		rdapBootstrapURL: {200, []byte(testBootstrap)},
		missingInfoURL:   {404, rdapFixture(t, "notfound.json")},
		throttledInfoURL: {429, nil},
		"https://registry.test/rdap/domain/html.info": {200, []byte("<html>")},
		"https://idn.test/domain/xn--j1ay.xn--p1ai":   {404, nil},
	})
	for domain, want := range map[string]error{
		"":             ErrInvalidDomain,
		"nodot":        ErrInvalidDomain,
		"example.aq":   ErrNoRDAPServer,
		"missing.info": ErrNotFound,
		"busy.info":    ErrThrottled,
		"html.info":    ErrInvalidRDAP,
		"down.info":    ErrDial,
		"кц.рф":        ErrNotFound, // proves the query is sent in punycode
	} {
		if _, err := c.lookup(t.Context(), domain); !errors.Is(err, want) {
			t.Errorf("%q: error = %v, want %v", domain, err, want)
		}
	}
	if _, err := fakeRDAP(nil).lookup(t.Context(), "github.info"); !errors.Is(err, ErrIANAUnavailable) {
		t.Errorf("bootstrap down: error = %v, want ErrIANAUnavailable", err)
	}
}

func TestParseRDAPRedaction(t *testing.T) {
	jobs, err := ParseRDAP(rdapFixture(t, "google.jobs.json"))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(&Contact{Organization: "Google LLC", Province: "CA", Country: "US"}, jobs.Registrant); diff != "" {
		t.Errorf("registrant (-want +got):\n%s", diff)
	}
	if jobs.Administrative != nil || jobs.Technical != nil {
		t.Errorf("fully redacted contacts should be nil, got %+v, %+v", jobs.Administrative, jobs.Technical)
	}

	nl, err := ParseRDAP(rdapFixture(t, "sidn.nl.json"))
	if err != nil {
		t.Fatal(err)
	}
	if nl.Domain.ID != "" || !nl.Domain.DNSSec {
		t.Errorf("domain = %+v, want blank ID and DNSSEC", nl.Domain)
	}
}

func TestParseRDAPVCardVariants(t *testing.T) {
	info, err := ParseRDAP([]byte(`{"objectClassName":"domain","ldhName":"XN--J1AY.XN--P1AI.","unicodeName":"кц.рф","status":["active"],
		"entities":[{"roles":["registrant","billing"],"vcardArray":["vcard",[
			["fn",{},"text","Jane Doe"],["org",{},"text",["Example","Sales"]],["bad"],
			["adr",{"label":"1 Main St\nSpringfield"},"text",["","","","","","",""]],
			["tel",{"type":["voice","work"]},"uri","tel:+1.555;ext=12"],
			["tel",{"type":"fax"},"text","+1.556"]]]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	contact := &Contact{Name: "Jane Doe", Organization: "Example, Sales", Street: "1 Main St, Springfield",
		Phone: "+1.555", PhoneExt: "12", Fax: "+1.556"}
	want := &WhoisInfo{
		Domain:     &Domain{Domain: "кц.рф", Punycode: "xn--j1ay.xn--p1ai", Name: "xn--j1ay", Extension: "xn--p1ai", Status: []string{"ok"}},
		Registrant: contact, Billing: contact,
	}
	if diff := cmp.Diff(want, info); diff != "" {
		t.Errorf("mismatch (-want +got):\n%s", diff)
	}
}

func TestLookupFallback(t *testing.T) {
	const record = "Domain Name: example.com\nRegistrar: Example Inc\n"
	rdapOK := &LookupResult{Source: SourceRDAP}
	cases := []struct {
		name              string
		whoisErr, rdapErr error
		wantSource        Source
		wantErrs          []error
	}{
		{"whois answers", nil, ErrDial, SourceWHOIS, nil},
		{"no whois server", ErrNoWhoisServer, nil, SourceRDAP, nil},
		{"whois throttled", ErrThrottled, nil, SourceRDAP, nil},
		{"whois not found is final", ErrNotFound, nil, "", []error{ErrNotFound}},
		{"rdap not found", ErrNoWhoisServer, ErrNotFound, "", []error{ErrNotFound}},
		{"both fail", ErrNoWhoisServer, ErrNoRDAPServer, "", []error{ErrNoWhoisServer, ErrNoRDAPServer}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := lookup(t.Context(), "example.com",
				func(context.Context, string) (string, error) { return record, c.whoisErr },
				func(context.Context, string) (*LookupResult, error) {
					if c.rdapErr != nil {
						return nil, c.rdapErr
					}
					return rdapOK, nil
				})
			for _, want := range c.wantErrs {
				if !errors.Is(err, want) {
					t.Errorf("error = %v, want %v", err, want)
				}
			}
			if len(c.wantErrs) == 0 && (err != nil || got.Source != c.wantSource) {
				t.Errorf("got %+v, %v; want source %s", got, err, c.wantSource)
			}
		})
	}
}

func TestLookupSkipsRDAPWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	_, err := lookup(ctx, "example.com",
		func(ctx context.Context, _ string) (string, error) {
			cancel()
			return "", ctx.Err()
		},
		func(context.Context, string) (*LookupResult, error) {
			t.Error("RDAP tried after cancellation")
			return nil, ErrDial
		})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

// A caller waiting on someone else's bootstrap fetch must still be cancellable.
func TestRDAPBootstrapWaitContext(t *testing.T) {
	c := fakeRDAP(nil)
	c.lock <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := c.lookup(ctx, "github.info"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want context.DeadlineExceeded", err)
	}
}

func TestRDAPGetContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, _, err := rdapGet(ctx, "http://"+silentServer(t))
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrTimeout) {
		t.Errorf("error = %v, want DeadlineExceeded and ErrTimeout", err)
	}
}

func TestLookupInfoLive(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in -short mode")
	}
	t.Parallel()
	got, err := Lookup(t.Context(), "wikipedia.info")
	if err != nil {
		t.Fatal(err)
	}
	if got.Info.Domain.Domain != "wikipedia.info" || got.Info.Registrar == nil || len(got.Info.Domain.NameServers) == 0 {
		t.Errorf("incomplete record: %+v", got.Info)
	}
}
