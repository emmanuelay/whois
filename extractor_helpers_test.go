package whois

import "testing"

func TestLooksLikeHostname(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		// Valid
		{"ns1.example.com", true},
		{"a-b-c.dns.example.org", true},
		{"d.ns.git.su", true},
		// Invalid
		{"", false},
		{"localhost", false}, // no dot
		{"please", false},
		{"copyright", false},
		{"ns1.example.com [OK]", false}, // contains forbidden chars
		{"NS1.EXAMPLE.COM", false},      // upper case (caller should lowercase first)
	}
	for _, c := range cases {
		if got := looksLikeHostname(c.in); got != c.want {
			t.Errorf("looksLikeHostname(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestIsIPAddress(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"192.0.2.1", true},
		{"2001:db8::1", true},
		{"::1", true},
		{"ns1.example.com", false},
		{"", false},
		{"not.an.ip", false},
	}
	for _, c := range cases {
		if got := isIPAddress(c.in); got != c.want {
			t.Errorf("isIPAddress(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestExtractStatusCode(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"clientUpdateProhibited (https://icann.org/epp#clientUpdateProhibited)", "clientUpdateProhibited"},
		{"clientTransferProhibited - http://example", "clientTransferProhibited"},
		{"OK https://icann.org/epp#ok", "OK"},
		{"clientDeleteProhibited http://example", "clientDeleteProhibited"},
		{"200 Active", "200"},                      // .nz: numeric prefix
		{"REGISTERED, NOT DELEGATED", "registered, not delegated"}, // multi-word lowercased
		{"NOT DELEGATED", "not delegated"},
		{"REGISTERED", "REGISTERED"},
		{"Active", "Active"},
		{"ok", "ok"},
		{"", ""},
	}
	for _, c := range cases {
		if got := extractStatusCode(c.in); got != c.want {
			t.Errorf("extractStatusCode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestParseDate(t *testing.T) {
	// Just spot-check a few common shapes — full coverage isn't the goal here,
	// the goal is "regression in the date parser fails fast and locally".
	cases := []struct {
		in     string
		isNil  bool
		expect string // RFC3339 form for sanity
	}{
		{"2020-01-15", false, "2020-01-15T00:00:00Z"},
		{"2020-01-15T00:00:00Z", false, "2020-01-15T00:00:00Z"},
		{"15-Jan-2020", false, "2020-01-15T00:00:00Z"},
		{"", true, ""},
		{"not a date", true, ""},
	}
	for _, c := range cases {
		got := parseDate(c.in)
		if c.isNil {
			if got != nil {
				t.Errorf("parseDate(%q) = %v, want nil", c.in, got)
			}
			continue
		}
		if got == nil {
			t.Errorf("parseDate(%q) = nil, want %s", c.in, c.expect)
			continue
		}
		if got.UTC().Format("2006-01-02T15:04:05Z") != c.expect {
			t.Errorf("parseDate(%q) = %v, want %s", c.in, got.UTC(), c.expect)
		}
	}
}

func TestPopulateContactField_NameDedupAndOverwrite(t *testing.T) {
	// Existing handle in Name should be overwritten by a real name
	c := &Contact{Name: "ACTI-0024"}
	populateContactField(c, "name", "ACTIVE 24, s.r.o.")
	if c.Name != "ACTIVE 24, s.r.o." {
		t.Errorf("stale-handle overwrite: Name = %q", c.Name)
	}

	// Exact duplicate name should not double up
	c = &Contact{Name: "John Smith"}
	populateContactField(c, "name", "John Smith")
	if c.Name != "John Smith" {
		t.Errorf("dedup: Name = %q", c.Name)
	}

	// Two distinct name fields should concat (.hk given/family)
	c = &Contact{Name: "John"}
	populateContactField(c, "name", "Smith")
	if c.Name != "John Smith" {
		t.Errorf("concat: Name = %q", c.Name)
	}
}

func TestPopulateContactField_OrganizationJoin(t *testing.T) {
	// .tw bilingual: Chinese L1 + English L2 should join with ", "
	c := &Contact{}
	populateContactField(c, "organization", "聯合通科技股份有限公司")
	populateContactField(c, "organization", "Cloud Communication Technology Ltd.")
	want := "聯合通科技股份有限公司, Cloud Communication Technology Ltd."
	if c.Organization != want {
		t.Errorf("Organization = %q, want %q", c.Organization, want)
	}

	// Same value twice should not duplicate
	c = &Contact{Organization: "Foo Inc"}
	populateContactField(c, "organization", "Foo Inc")
	if c.Organization != "Foo Inc" {
		t.Errorf("dedup: Organization = %q", c.Organization)
	}
}

func TestPopulateContactField_StreetConcat(t *testing.T) {
	c := &Contact{}
	populateContactField(c, "street", "1600 Amphitheatre Parkway")
	populateContactField(c, "street", "Mountain View, CA")
	populateContactField(c, "street", "94043")
	want := "1600 Amphitheatre Parkway, Mountain View, CA, 94043"
	if c.Street != want {
		t.Errorf("Street = %q, want %q", c.Street, want)
	}
}

func TestPopulateContactField_Email(t *testing.T) {
	// Comma-separated emails
	c := &Contact{}
	populateContactField(c, "email", "support-en@support.gandi.net, support-fr@support.gandi.net")
	want := "support-en@support.gandi.net, support-fr@support.gandi.net"
	if c.Email != want {
		t.Errorf("Email = %q, want %q", c.Email, want)
	}

	// "Name email@domain" format → extracts both
	c = &Contact{}
	populateContactField(c, "email", "DNS Admin  dns-admin@google.com")
	if c.Email != "dns-admin@google.com" {
		t.Errorf("Email = %q, want dns-admin@google.com", c.Email)
	}
	if c.Name != "DNS Admin" {
		t.Errorf("Name = %q, want 'DNS Admin'", c.Name)
	}

	// No '@' → lowercased boilerplate
	c = &Contact{}
	populateContactField(c, "email", "Please contact the Registrar listed above")
	if c.Email != "please contact the registrar listed above" {
		t.Errorf("Email = %q, want lowercased", c.Email)
	}
}
