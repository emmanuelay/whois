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
	}
	for _, tt := range tests {
		if got := NewLexer(tt.raw).ParseToWhoisInfo().Status; got != tt.want {
			t.Errorf("%q: got %v, want %v", tt.raw, got, tt.want)
		}
	}
}
