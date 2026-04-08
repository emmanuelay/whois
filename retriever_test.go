package whois

import (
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
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	lower := strings.ToLower(resp)
	if !strings.Contains(lower, "no match") && !strings.Contains(lower, "not found") {
		t.Errorf("expected a not-found indication, got: %s", resp)
	}
}
