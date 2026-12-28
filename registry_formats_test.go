package whois

import (
	"slices"
	"testing"
)

// The samples below are made up, in the layouts the registries use.

func TestRegistryFormats(t *testing.T) {
	tests := []struct {
		name, raw                 string
		created, updated, expires string
		nameServers               []string
		registrar                 string
	}{
		{
			name: ".tr",
			raw: "** Domain Name: example.com.tr\nDomain Status: Active\n\n" +
				"** Registrant:\nExample Ltd\nHidden upon user request\n\n" +
				"** Registrar:\nNIC Handle\t\t: abc1\nOrganization Name\t: Example Registrar\n\n" +
				"** Domain Servers:\nns1.example.com\nns2.example.com\n\n" +
				"** Additional Info:\nCreated on..............: 2001-Aug-23.\nExpires on..............: 2027-Aug-22.\n",
			created: "2001-Aug-23", expires: "2027-Aug-22",
			nameServers: []string{"ns1.example.com", "ns2.example.com"},
		},
		{
			name: ".il",
			raw: "query:        example.co.il\n\ndomain:       example.co.il\n\n" +
				"nserver:      ns1.example.com\nassigned:     05-06-1999\nvalidity:     05-06-2027\n" +
				"status:       Transfer Locked\n" +
				"changed:      registrar AT ns.il 19990605 (Assigned)\n" +
				"changed:      domain-registrar AT isoc.org.il 20170517 (Changed)\n" +
				"changed:      domain-registrar AT isoc.org.il 20181216 (Changed)\n\n" +
				"registrar name: Example Registrar\n",
			created: "05-06-1999", updated: "20181216", expires: "05-06-2027",
			nameServers: []string{"ns1.example.com"}, registrar: "Example Registrar",
		},
		{
			name: ".bg",
			raw: "DOMAIN NAME: example.bg\nactivated on: 30/06/2003 00:00:00 EEST\nexpires at: 30/06/2014 00:00:00 EEST\n" +
				"registration status: Registered\n\nNAME SERVER INFORMATION:\nns1.example.com\nns2.example.com\n\nDNSSEC: Inactive\n",
			created: "30/06/2003 00:00:00 EEST", expires: "30/06/2014 00:00:00 EEST",
			nameServers: []string{"ns1.example.com", "ns2.example.com"},
		},
		{
			name: ".at",
			raw: "domain:            example.at\nregistrar:         Example Registrar GmbH ( https://nic.at/registrar/1 )\n" +
				"registrant:        EX1234567-NICAT\nnserver:           ns1.example.com\nchanged:           20251121 17:11:24\n" +
				"registered:        20140311 16:06:03\nsource:            AT-DOM\n",
			created: "20140311 16:06:03", updated: "20251121 17:11:24",
			nameServers: []string{"ns1.example.com"}, registrar: "Example Registrar GmbH",
		},
		{
			name: ".bo",
			raw: "Dominio: example.bo\n\nTITULAR:\nOrganizacion: Example\n\n" +
				"Fecha de registro: 2019-01-15\nFecha de vencimiento: 2028-01-15\n",
			created: "2019-01-15", expires: "2028-01-15",
		},
		{
			name: ".ch with values on their own line",
			raw: "Domain name:\nexample.ch\n\nRegistrar:\nExample Registrar AG\n\nMusterstrasse 1\n\n" +
				"First registration date:\n2021-05-18\n\nDNSSEC:N\n\nName servers:\nns1.example.com\n",
			created: "2021-05-18", nameServers: []string{"ns1.example.com"}, registrar: "Example Registrar AG",
		},
		{
			name: ".co.jp",
			raw: "Domain Information:\na. [Domain Name]                EXAMPLE.CO.JP\np. [Name Server]                ns1.example.com\n" +
				"[State]                         Connected (2027/03/31)\n[Registered Date]               2001/03/22\n",
			created: "2001/03/22", expires: "2027/03/31", nameServers: []string{"ns1.example.com"},
		},
		{
			name: ".ac.uk",
			raw: "Domain:\n\texample.ac.uk\n\nRegistered For:\n\tExample University\n\nRegistered By:\n\tExample Registrar\n\n" +
				"Servers:\n\tns1.example.com\t192.0.2.1\n\tns2.example.com\t2001:db8::1\n\nRenewal date:\n\tWednesday 26th Jul 2028\n\n" +
				"Entry updated:\n\tSunday 26th April 2026\n\nEntry created:\n\tFriday 7th November 2003\n",
			created: "Friday 7th November 2003", updated: "Sunday 26th April 2026", expires: "Wednesday 26th Jul 2028",
			nameServers: []string{"ns1.example.com", "ns2.example.com"}, registrar: "Example Registrar",
		},
		{
			name:    "a date field without a value does not take the next field",
			raw:     "Domain Name: example.com\nCreation Date:\nUpdated Date: 2020-01-02\n",
			updated: "2020-01-02",
		},
		{
			name:    ".kr keeps the dots of its dates",
			raw:     "Domain Name                 : example.kr\nRegistered Date             : 2007. 03. 02.\n",
			created: "2007. 03. 02.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := NewLexer(tt.raw).ParseToWhoisInfo()
			if info.Status != StatusOK || info.Domain == nil {
				t.Fatalf("status %v, domain %v", info.Status, info.Domain)
			}
			d := info.Domain
			if d.CreatedDate != tt.created || d.UpdatedDate != tt.updated || d.ExpirationDate != tt.expires {
				t.Errorf("dates = %q, %q, %q; want %q, %q, %q",
					d.CreatedDate, d.UpdatedDate, d.ExpirationDate, tt.created, tt.updated, tt.expires)
			}
			if !slices.Equal(d.NameServers, tt.nameServers) {
				t.Errorf("name servers = %q, want %q", d.NameServers, tt.nameServers)
			}
			if tt.registrar != "" && (info.Registrar == nil || info.Registrar.Name != tt.registrar) {
				t.Errorf("registrar = %+v, want %q", info.Registrar, tt.registrar)
			}
		})
	}
}

func TestCzContactBlocks(t *testing.T) {
	const raw = "domain:       example.cz\nregistrant:   HOLDER\nadmin-c:      FIRST\nadmin-c:      SECOND\nnsset:        NSS\nkeyset:       KEYS\n" +
		"registrar:    REG-EXAMPLE\nchanged:      17.11.2020 14:25:52\n\n" +
		"contact:      HOLDER\norg:          Example s.r.o.\nname:         Hana Holder\nregistrar:    REG-EXAMPLE\n\n" +
		"contact:      FIRST\nname:         First Admin\nregistrar:    REG-OTHER\n\n" +
		"contact:      SECOND\nname:         Second Admin\nregistrar:    REG-OTHER\n\n" +
		"nsset:        NSS\nnserver:      ns1.example.com (192.0.2.1, 2001:db8::1)\ntech-c:       TECH\nregistrar:    REG-EXAMPLE\nchanged:      11.12.2024 12:23:18\n\n" +
		"contact:      TECH\nname:         Tech Person\nregistrar:    REG-OTHER\n\n" +
		"keyset:       KEYS\ntech-c:       KEYTECH\nregistrar:    REG-EXAMPLE\nchanged:      24.12.2026 22:14:00\n\n" +
		"contact:      KEYTECH\nname:         Key Person\nregistrar:    REG-OTHER\n"

	for range 20 { // the choice between two technical contacts must not vary
		info := NewLexer(raw).ParseToWhoisInfo()
		if info.Registrar == nil || *info.Registrar != (Contact{Name: "REG-EXAMPLE"}) {
			t.Fatalf("registrar = %+v", info.Registrar)
		}
		for role, c := range map[string]struct {
			got      *Contact
			id, name string
		}{
			"registrant":     {info.Registrant, "HOLDER", "Hana Holder"},
			"administrative": {info.Administrative, "FIRST", "First Admin"},
			"technical":      {info.Technical, "TECH", "Tech Person"},
		} {
			if c.got == nil || c.got.ID != c.id || c.got.Name != c.name {
				t.Fatalf("%s = %+v, want %s, %s", role, c.got, c.id, c.name)
			}
		}
		if d := info.Domain; d.UpdatedDate != "17.11.2020 14:25:52" || !slices.Equal(d.NameServers, []string{"ns1.example.com"}) {
			t.Fatalf("domain = %+v", d)
		}
	}
}

func TestBoContacts(t *testing.T) {
	info := NewLexer("Dominio: example.bo\n\nTITULAR:\nOrganizacion: Example\nEmail: hostmaster en example.com\nPais: Bolivia\n\n\n" +
		"CONTACTO TECNICO:\nNombre: Tech Person\nTelefono: 123\n\n\nFecha de registro: 2019-01-15\n").ParseToWhoisInfo()
	if r := info.Registrant; r == nil || r.Organization != "Example" || r.Email != "hostmaster@example.com" {
		t.Errorf("registrant = %+v", r)
	}
	if c := info.Technical; c == nil || c.Name != "Tech Person" || c.Phone != "123" {
		t.Errorf("technical = %+v", c)
	}
}

func TestUkrStatus(t *testing.T) {
	info := NewLexer("Domain Name (PUNYCODE): xn--e1afmkfd.xn--j1amh\nRegistry Status: ok\n").ParseToWhoisInfo()
	if d := info.Domain; d == nil || d.Domain != "xn--e1afmkfd.xn--j1amh" || !slices.Equal(d.Status, []string{"ok"}) {
		t.Errorf("domain = %+v", d)
	}
}

func TestRegistrarBlockWithAlignedColons(t *testing.T) {
	info := NewLexer("** Domain Name: example.com.tr\n\n** Registrar:\nNIC Handle\t\t: abc1\nOrganization Name\t: Example Registrar\n").ParseToWhoisInfo()
	if r := info.Registrar; r == nil || r.ID != "abc1" || r.Organization != "Example Registrar" {
		t.Errorf("registrar = %+v", r)
	}
}

func TestRegistryNotices(t *testing.T) {
	tests := []struct {
		raw  string
		want ResponseStatus
	}{
		{"You have exceeded your quota of queries.", StatusThrottled},
		{"whois.example: only 1 request per second allowed, try again later", StatusThrottled},
		{"The WHOIS query quota for 127.0.0.1 has been exceeded\nand will be replenished in 50 seconds.", StatusThrottled},
		{"Available: Error-Retry-Later\nERROR: You have currently exceed your limit, try later", StatusThrottled},
		{"% Error: 55000000002 Connection refused; access control limit reached.", StatusThrottled},
		{"% Excessive querying, grace period of 2 seconds", StatusThrottled},
		{"-1: Still in grace period, wait 10 seconds", StatusThrottled},
		{"-3: IP address blocked", StatusThrottled},
		{"query_status: 440 Request Denied", StatusThrottled},
		{"% Excessive querying is not allowed.\nNo records matching example.bj found.", StatusNotFound},
		{"Domain name example.bg does not exist in database!", StatusNotFound},
		{"Domain example.ai not registred.", StatusNotFound},
		{"No_Se_Encontro_El_Objeto/Object_Not_Found", StatusNotFound},
		{"This Domain is not available in our whois database", StatusNotFound},
		{"\r\n\r\nwhois.nic.bo solo acepta consultas con dominios .bo", StatusNotFound},
		{"Dominio: example.bo\n\nFecha de registro: 2019-01-15\n\nwhois.nic.bo solo acepta consultas con dominios .bo", StatusOK},
	}
	for _, tt := range tests {
		if got := NewLexer(tt.raw).ParseToWhoisInfo().Status; got != tt.want {
			t.Errorf("%q: got %v, want %v", tt.raw, got, tt.want)
		}
	}
}
