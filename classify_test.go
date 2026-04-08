package whois

import "testing"

func TestClassifyField(t *testing.T) {
	cases := []struct {
		name     string
		key      string
		value    string
		category FieldCategory
		field    string
		ctype    ContactRole
	}{
		// Basic domain fields
		{"domain", "Domain Name", "google.com", "domain", "name", ""},
		{"domain alias", "domain", "google.com", "domain", "name", ""},
		{"nz domain_name", "domain_name", "google.nz", "domain", "name", ""},
		{"created", "Creation Date", "2020-01-01", "domain", "createddate", ""},
		{"updated", "Updated Date", "2020-01-01", "domain", "updateddate", ""},
		{"expiration", "Expiration Date", "2020-01-01", "domain", "expirationdate", ""},
		{"status", "Domain Status", "ok", "domain", "status", ""},
		{"nameserver", "Name Server", "ns1.example.com", "domain", "nameserver", ""},
		{"dnssec", "DNSSEC", "signed", "domain", "dnssec", ""},

		// Registrar fields
		{"registrar bare", "Registrar", "GoDaddy", "registrar", "name", ""},
		{"registrar URL", "Registrar URL", "https://godaddy.com", "registrar", "url", ""},
		{"registrar IANA", "Registrar IANA ID", "146", "registrar", "id", ""},

		// Contact fields with prefix
		{"registrant name", "Registrant Name", "John", "contact", "name", "registrant"},
		{"registrant email", "Registrant Email", "john@example.com", "contact", "email", "registrant"},
		{"admin name", "Admin Name", "Jane", "contact", "name", "admin"},
		{"tech name", "Tech Name", "Bob", "contact", "name", "tech"},
		{"billing name", "Billing Name", "Alice", "contact", "name", "billing"},

		// Section markers
		{"sk domain registrant header", "Domain registrant", "A24C-154952", "contact", "sectionheader", "registrant"},
		{"jp tech contact handle", "Technical Contact", "TH53991JP", "handle", "tech", ""},
		{"rs technical contact name", "Technical contact", "Individual", "contact", "name", "tech"},
		{"empty admin contact", "Administrative Contact", "", "contact", "sectionheader", "admin"},
		{"iana contact admin", "contact", "administrative", "contact", "sectionheader", "admin"},
		{"iana contact tech", "contact", "technical", "contact", "sectionheader", "tech"},
		{"eu bare technical", "Technical", "", "contact", "sectionheader", "tech"},
		{"dk bare administrative", "Administrative", "", "contact", "sectionheader", "admin"},

		// Handle fields
		{"at tech-c", "tech-c", "AIG11984868-NICAT", "handle", "tech", ""},
		{"at admin-c", "admin-c", "ABC123-NICAT", "handle", "admin", ""},
		{"ir bill-c", "bill-c", "pa602-irnic", "handle", "billing", ""},

		// Special registrant org cases
		{"se holder", "holder", "tomgen1448-00001", "registrantorg", "organization", ""},
		{"jp network service name", "Network Service Name", "GOO", "registrantorg", "organization", ""},
		{"br owner", "owner", "Acme", "registrantorg", "organization", ""},

		// Section-based contact (no prefix)
		{"name field", "name", "John", "contact", "name", ""},
		{"org field", "organization", "Acme", "contact", "organization", ""},
		{"ee org id", "org id", "12345", "contact", "id", ""},
		{"fi register number", "register number", "2639098-3", "contact", "id", ""},
		{"sk country code", "Country Code", "CZ", "contact", "country", ""},

		// Should be skipped
		{"unknown field", "Some Random Field", "value", "", "", ""},
		{"sk authorised registrar", "Authorised Registrar", "ACTI-0024", "", "", ""},

		// Skipped registrant via prefix when registry-prefixed
		{"registry registrant id", "Registry Registrant ID", "REG-1", "contact", "id", "registrant"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotCat, gotField, gotCtype := classifyField(c.key, c.value)
			if gotCat != c.category || gotField != c.field || gotCtype != c.ctype {
				t.Errorf("classifyField(%q, %q) = (%q, %q, %q), want (%q, %q, %q)",
					c.key, c.value, gotCat, gotField, gotCtype,
					c.category, c.field, c.ctype)
			}
		})
	}
}
