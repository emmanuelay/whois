package whois

import (
	"errors"
	"strings"
	"testing"
)

func TestParseReferral(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"refer", "refer:        whois.verisign-grs.com\n", "whois.verisign-grs.com"},
		{"whois", "whois: whois.nic.io\n", "whois.nic.io"},
		{"registrar", "Registrar WHOIS Server: whois.markmonitor.com\n", "whois.markmonitor.com"},
		{"none", "no referral here\n", ""},
		{"case-insensitive", "REFER: whois.example.net\n", "whois.example.net"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseReferral(c.in); got != c.want {
				t.Errorf("parseReferral(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestRetrieveEmptyDomain(t *testing.T) {
	if _, err := Retrieve(""); err == nil {
		t.Error("expected error for empty domain")
	}
}

func TestRetrieveInvalidDomain(t *testing.T) {
	if _, err := Retrieve("nodot"); err == nil {
		t.Error("expected error for domain without TLD")
	}
}

func TestRetrieveGoogleCom(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in -short mode")
	}
	resp, err := Retrieve("google.com")
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	t.Log(resp)
	if !strings.Contains(strings.ToLower(resp), "google.com") {
		t.Errorf("expected response to mention google.com, got: %s", resp)
	}
	if !strings.Contains(strings.ToLower(resp), "registrar") {
		t.Errorf("expected response to include registrar info, got: %s", resp)
	}
}

func TestRetrieveIANAExample(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in -short mode")
	}
	resp, err := Retrieve("iana.org")
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	if !strings.Contains(strings.ToLower(resp), "iana.org") {
		t.Errorf("expected response to mention iana.org, got: %s", resp)
	}
}

func TestRetrieveNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in -short mode")
	}
	// A domain that is extremely unlikely to be registered.
	resp, err := Retrieve("this-domain-should-not-exist-zzzqqq-12345.com")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Retrieve: got error %v, want ErrNotFound", err)
	}
	lower := strings.ToLower(resp)
	if !strings.Contains(lower, "no match") && !strings.Contains(lower, "not found") {
		t.Errorf("expected a not-found indication, got: %s", resp)
	}
}

func TestRetrieveReferrals(t *testing.T) {
	const (
		registry  = "Domain Name: example.com\nRegistrar: Example Inc\nRegistrar WHOIS Server: whois.registrar.test\nCreation Date: 2001-01-01T00:00:00Z\n"
		registrar = "Domain Name: example.com\nRegistrar: Example Inc\nCreation Date: 2001-01-01T00:00:00Z\nRegistrant Name: Jane Doe\n"
		notFound  = "Domain not found.\n"
		referral  = "whois: whois.registry.test\n"
	)
	cases := []struct {
		name    string
		domain  string
		replies map[string]string // servers without an entry fail to dial
		want    string
		wantErr error
	}{
		{"registrar record wins", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": registrar}, registrar, nil},
		{"registrar throttled", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": "Rate limit exceeded\n"}, registry, nil},
		{"registrar not found", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": notFound}, registry, nil},
		{"registrar empty", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": ""}, registry, nil},
		{"registrar unrecognised reply", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": "Invalid request\n"}, registry, nil},
		{"registrar unreachable", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry}, registry, nil},
		{"registry not found", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": notFound}, notFound, ErrNotFound},
		{"registry empty", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": ""}, "", ErrEmptyResponse},
		{"registry unreachable", "example.com",
			map[string]string{ianaWhoisServer: referral}, "", ErrDial},
		{"uk fallback", "example.co.uk",
			map[string]string{ianaWhoisServer: "domain: UK\n", "whois.nic.uk": registrar}, registrar, nil},
		{"no referral or fallback", "example.test",
			map[string]string{ianaWhoisServer: "domain: TEST\n"}, "domain: TEST\n", ErrNoWhoisServer},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := retrieve(c.domain, func(server, _ string) (string, error) {
				if body, ok := c.replies[server]; ok {
					return body, nil
				}
				return "", ErrDial
			})
			if !errors.Is(err, c.wantErr) {
				t.Errorf("error = %v, want %v", err, c.wantErr)
			}
			if got != c.want {
				t.Errorf("body = %q, want %q", got, c.want)
			}
		})
	}
}
