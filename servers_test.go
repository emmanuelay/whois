package whois

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/emmanuelay/whois/internal/serverlist"
)

func TestServers(t *testing.T) {
	tests := []struct {
		suffix, whois, rdap string // the first RDAP URL
		err                 error
	}{
		{suffix: "com", whois: "whois.verisign-grs.com", rdap: "https://rdap.verisign.com/com/v1/"},
		{suffix: " COM ", whois: "whois.verisign-grs.com", rdap: "https://rdap.verisign.com/com/v1/"},
		{suffix: "co.uk", whois: "whois.nic.uk", rdap: "https://rdap.nominet.uk/uk/"},
		{suffix: "com.au", whois: "whois.auda.org.au", rdap: "https://rdap.cctld.au/rdap/"},
		{suffix: "za.com", whois: "whois.centralnic.com", rdap: "https://rdap.centralnic.com/za.com/"},
		{suffix: "ch", whois: "whois.nic.ch", rdap: "https://rdap.nic.ch/"},
		{suffix: "xn--p1ai", whois: "whois.tcinet.ru"},
		{suffix: "РФ", whois: "whois.tcinet.ru"},
		{suffix: "ac.uk", whois: "whois.nic.ac.uk", rdap: "https://rdap.centralnic.com/ac.uk/"},
		{suffix: "gov.uk", rdap: "https://rdap.nominet.uk/gov.uk/"},
		{suffix: "co.za", whois: "whois.registry.net.za"},

		{suffix: "gr", err: ErrNoServers},
		{suffix: "com.gr", err: ErrNoServers},
		{suffix: "nhs.uk", err: ErrNoServers},

		{suffix: "google.com", err: ErrUnknownSuffix},
		{suffix: "github.io", err: ErrUnknownSuffix},
		{suffix: "example.za.com", err: ErrUnknownSuffix},
		{suffix: "example.co.uk", err: ErrUnknownSuffix},
		{suffix: "nosuchtld", err: ErrUnknownSuffix},
		{suffix: "co.nosuchtld", err: ErrUnknownSuffix},
		{suffix: "", err: ErrUnknownSuffix},
		{suffix: ".", err: ErrUnknownSuffix},
		{suffix: ".com", err: ErrUnknownSuffix},
		{suffix: "com.", err: ErrUnknownSuffix},
	}
	for _, tt := range tests {
		got, err := Servers(tt.suffix)
		if !errors.Is(err, tt.err) {
			t.Errorf("Servers(%q): error = %v, want %v", tt.suffix, err, tt.err)
			continue
		}
		rdap := ""
		if len(got.RDAPURLs) > 0 {
			rdap = got.RDAPURLs[0]
		}
		if got.WhoisServer != tt.whois || rdap != tt.rdap {
			t.Errorf("Servers(%q) = %+v, want %q and %q", tt.suffix, got, tt.whois, tt.rdap)
		}
	}
	if errors.Is(ErrNoServers, ErrUnknownSuffix) || errors.Is(ErrUnknownSuffix, ErrNoServers) {
		t.Error("the errors are not distinct")
	}
}

func TestServersReturnsCopy(t *testing.T) {
	for _, suffix := range []string{"com", "co.uk", "za.com", "ch"} {
		first, err := Servers(suffix)
		if err != nil {
			t.Fatal(err)
		}
		want := first.RDAPURLs[0]
		first.RDAPURLs[0] = "changed"
		if second, _ := Servers(suffix); second.RDAPURLs[0] != want {
			t.Errorf("%s: a caller changed the shared data", suffix)
		}
	}
}

func TestRegistryOf(t *testing.T) {
	for domain, want := range map[string]string{
		"example.com":        "com",
		"za.com":             "com",
		"kr.com":             "com",
		"example.za.com":     "za.com",
		"www.example.za.com": "za.com",
		"example.co.uk":      "co.uk",
		"co.uk":              "uk",
		"example.github.io":  "io",
		"example.test":       "",
	} {
		r, ok := registryOf(domain)
		if r.suffix != want || ok != (want != "") {
			t.Errorf("registryOf(%q) = %q, %v; want %q", domain, r.suffix, ok, want)
		}
	}
}

func TestRetrieveRouting(t *testing.T) {
	const record = "Domain Name: example.com\nRegistrar: Example Inc\nCreation Date: 2001-01-01T00:00:00Z\n"
	tests := []struct {
		name, domain string
		iana         string   // IANA's reply; it is unreachable if empty
		down         []string // servers that can't be reached
		want         string   // servers asked, in order
		wantErr      error
	}{
		{name: "name that is also a suffix", domain: "za.com", want: "whois.verisign-grs.com"},
		{name: "name below it", domain: "example.za.com", want: "whois.centralnic.com"},
		{name: "embedded server moved", domain: "example.com", iana: "whois: whois.new.test\n",
			down: []string{"whois.verisign-grs.com"}, want: "whois.verisign-grs.com whois.iana.org whois.new.test"},
		{name: "both servers down", domain: "example.com", iana: "whois: whois.new.test\n",
			down: []string{"whois.verisign-grs.com", "whois.new.test"},
			want: "whois.verisign-grs.com whois.iana.org whois.new.test", wantErr: ErrDial},
		{name: "server is down but has not moved", domain: "example.com", iana: "whois: WHOIS.verisign-grs.com\n",
			down: []string{"whois.verisign-grs.com"}, want: "whois.verisign-grs.com whois.iana.org", wantErr: ErrDial},
		{name: "server and IANA down", domain: "example.com",
			down: []string{"whois.verisign-grs.com"}, want: "whois.verisign-grs.com whois.iana.org", wantErr: ErrDial},
		{name: "exception that IANA does not list", domain: "example.co.uk", iana: "domain: UK\n",
			down: []string{"whois.nic.uk"}, want: "whois.nic.uk whois.iana.org", wantErr: ErrDial},
		{name: "own registry never goes to IANA", domain: "example.za.com", iana: "whois: whois.verisign-grs.com\n",
			down: []string{"whois.centralnic.com"}, want: "whois.centralnic.com", wantErr: ErrDial},
		{name: "missing tld", domain: "example.test", iana: "whois: whois.new.test\n", want: "whois.iana.org whois.new.test"},
		{name: "missing tld and IANA down", domain: "example.test", want: "whois.iana.org", wantErr: ErrIANAUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var asked []string
			_, err := retrieve(t.Context(), tt.domain, func(_ context.Context, server, _ string) (string, error) {
				asked = append(asked, server)
				switch {
				case server == ianaWhoisServer && tt.iana != "":
					return tt.iana, nil
				case server == ianaWhoisServer, slices.Contains(tt.down, server):
					return "", ErrDial
				}
				return record, nil
			})
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
			if got := strings.Join(asked, " "); got != tt.want {
				t.Errorf("asked %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLookupRDAPRouting(t *testing.T) {
	const (
		verisign  = "https://rdap.verisign.com/com/v1/domain/"
		bootstrap = `{"services":[[["com"],["https://rdap.verisign.com/com/v1","https://new.test/"]],[["test"],["https://new.test/"]]]}`
	)
	record := rdapReply{200, []byte(`{"objectClassName":"domain","ldhName":"x","status":["active"]}`)}
	tests := []struct {
		name, domain string
		replies      map[string]rdapReply // anything else fails to dial
		want         []string             // URLs asked, in order
		wantErr      error
	}{
		{"name that is also a suffix", "za.com",
			map[string]rdapReply{verisign + "za.com": record}, []string{verisign + "za.com"}, nil},
		{"name below it", "example.za.com",
			map[string]rdapReply{"https://rdap.centralnic.com/za.com/domain/example.za.com": record},
			[]string{"https://rdap.centralnic.com/za.com/domain/example.za.com"}, nil},
		{"embedded server moved", "example.com",
			map[string]rdapReply{rdapBootstrapURL: {200, []byte(bootstrap)}, "https://new.test/domain/example.com": record},
			[]string{verisign + "example.com", rdapBootstrapURL, "https://new.test/domain/example.com"}, nil},
		{"not found is final", "example.com",
			map[string]rdapReply{rdapBootstrapURL: {200, []byte(bootstrap)}, verisign + "example.com": {404, nil}},
			[]string{verisign + "example.com"}, ErrNotFound},
		{"throttled is final", "example.com",
			map[string]rdapReply{rdapBootstrapURL: {200, []byte(bootstrap)}, verisign + "example.com": {429, nil}},
			[]string{verisign + "example.com"}, ErrThrottled},
		{"server is down but has not moved", "example.com",
			map[string]rdapReply{rdapBootstrapURL: {200, []byte(`{"services":[[["com"],["https://rdap.verisign.com/com/v1"]]]}`)}},
			[]string{verisign + "example.com", rdapBootstrapURL}, ErrDial},
		{"server and IANA down", "example.com", nil,
			[]string{verisign + "example.com", rdapBootstrapURL}, ErrDial},
		{"own registry never goes to IANA", "example.za.com",
			map[string]rdapReply{rdapBootstrapURL: {200, []byte(bootstrap)}},
			[]string{"https://rdap.centralnic.com/za.com/domain/example.za.com"}, ErrDial},
		{"own registry without RDAP", "example.co.ca", nil, nil, ErrNoRDAPServer},
		{"known suffix without RDAP", "example.gr", nil, nil, ErrNoRDAPServer},
		{"server that IANA does not list", "example.ch",
			map[string]rdapReply{"https://rdap.nic.ch/domain/example.ch": record}, []string{"https://rdap.nic.ch/domain/example.ch"}, nil},
		{"missing tld", "example.test",
			map[string]rdapReply{rdapBootstrapURL: {200, []byte(bootstrap)}, "https://new.test/domain/example.test": record},
			[]string{rdapBootstrapURL, "https://new.test/domain/example.test"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var asked []string
			c := newRDAPClient(func(_ context.Context, u string) (int, []byte, error) {
				asked = append(asked, u)
				if r, ok := tt.replies[u]; ok {
					return r.status, r.body, nil
				}
				return 0, nil, ErrDial
			})
			if _, err := c.lookup(t.Context(), tt.domain); !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
			if !slices.Equal(asked, tt.want) {
				t.Errorf("asked %q, want %q", asked, tt.want)
			}
		})
	}
}

// Parse checks the order and every host and URL.
func TestEmbeddedServerList(t *testing.T) {
	list, err := serverlist.Parse(serversFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(list.Format()) != serversFile {
		t.Error("servers.txt is not what the generator writes")
	}
	if list.Generated.After(time.Now()) {
		t.Errorf("generated on %v", list.Generated)
	}
	var whois, rdap int
	for _, e := range list.Entries {
		if e.WHOIS != "" {
			whois++
		}
		if len(e.RDAP) > 0 {
			rdap++
		}
	}
	if len(list.Entries) < 1000 || whois < 500 || rdap < 500 {
		t.Errorf("only %d TLDs, %d whois servers and %d rdap servers", len(list.Entries), whois, rdap)
	}
}

// Every entry in the hand-written tables must still make a difference.
func TestRegistryTables(t *testing.T) {
	valid := func(suffix string, r registry) {
		t.Helper()
		if r.whois != "" && !serverlist.ValidHost(r.whois) {
			t.Errorf("%s: invalid whois server %q", suffix, r.whois)
		}
		for _, u := range r.rdap {
			if !serverlist.ValidRDAPURL(u) {
				t.Errorf("%s: invalid rdap url %q", suffix, u)
			}
		}
	}
	for tld, r := range unlistedServers {
		valid(tld, r)
		iana, ok := ianaServers()[tld]
		if !ok {
			t.Errorf("%s: not in servers.txt", tld)
		}
		if r.whois != "" && iana.whois != "" || len(r.rdap) > 0 && len(iana.rdap) > 0 {
			t.Errorf("%s: IANA lists a server now, so remove this one", tld)
		}
	}
	for suffix, r := range suffixRegistries {
		valid(suffix, r)
		tld := suffix[strings.LastIndexByte(suffix, '.')+1:]
		iana, ok := ianaServers()[tld]
		if !strings.Contains(suffix, ".") || !ok {
			t.Errorf("%s: not a suffix below a known tld", suffix)
			continue
		}
		// An ICANN suffix is known anyway, so its servers must differ.
		if s, icann := publicsuffix.PublicSuffix(suffix); icann && s == suffix &&
			r.whois == iana.whois && slices.Equal(r.rdap, iana.rdap) {
			t.Errorf("%s: same servers as %s", suffix, tld)
		}
	}
}
