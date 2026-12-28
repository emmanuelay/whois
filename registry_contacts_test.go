package whois

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

// The samples below are made up, in the layouts the registries use.

func TestRegistryContacts(t *testing.T) {
	tests := []struct {
		name, raw string
		want      WhoisInfo
	}{
		{
			name: ".kg",
			raw: "Domain EXAMPLE.KG (ACTIVE)\n\nBilling Contact:\n   PID: 12-KG\n   Name: Jane Doe\n   phone: +996555\n\n\n" +
				"Record created: Tue Feb 10 09:42:42 2004\nRecord last updated on:  Tue Mar  3 02:52:39 2026\n" +
				"Record expires on: Sun Mar 28 23:59:00 2027\n\nName servers in the listed order:\n\nNS1.EXAMPLE.COM\nNS2.EXAMPLE.COM\n",
			want: WhoisInfo{
				Domain: &Domain{Domain: "example.kg", Status: []string{"ACTIVE"}, NameServers: []string{"ns1.example.com", "ns2.example.com"},
					CreatedDate: "Tue Feb 10 09:42:42 2004", UpdatedDate: "Tue Mar  3 02:52:39 2026", ExpirationDate: "Sun Mar 28 23:59:00 2027"},
				Billing: &Contact{ID: "12-KG", Name: "Jane Doe", Phone: "+996555"},
			},
		},
		{
			name: ".st",
			raw: "Domain Name: example.st\n\nregistrant-organization: Example Ltd\nregistrant-name:         Jane Doe\nregistrant-street:       1 Main St\n" +
				"registrant-zip:          1234\n\nadmin-name:         John Doe\nadmin-state:        CA\n\ntech-fax:         +1.555\n\nbilling-email:      billing@example.com\n",
			want: WhoisInfo{
				Domain:         &Domain{Domain: "example.st"},
				Registrant:     &Contact{Name: "Jane Doe", Organization: "Example Ltd", Street: "1 Main St", PostalCode: "1234"},
				Administrative: &Contact{Name: "John Doe", Province: "CA"},
				Technical:      &Contact{Fax: "+1.555"},
				Billing:        &Contact{Email: "billing@example.com"},
			},
		},
		{
			name: ".lu",
			raw: "domainname:     example.lu\ndomaintype:     ACTIVE\nnserver:        ns1.example.com\norg-name:       Example SA\norg-zipcode:    1234\n" +
				"adm-email:      admin@example.lu\nregistrar-name:         Example Registrar\nregistrar-url:          http://www.example.com/\nregistrar-country:      LU\n",
			want: WhoisInfo{
				Domain:         &Domain{Domain: "example.lu", Status: []string{"ACTIVE"}, NameServers: []string{"ns1.example.com"}},
				Registrar:      &Contact{Name: "Example Registrar", ReferralURL: "http://www.example.com/", Country: "LU"},
				Registrant:     &Contact{Name: "Example SA", PostalCode: "1234"},
				Administrative: &Contact{Email: "admin@example.lu"},
			},
		},
		{
			name: "registrant known only by its handle, as in .si",
			raw:  "domain:\t\texample.si\nregistrar:\tExample Registrar\nregistrar-url:\thttp://www.example.com\nregistrant:\tG123456\ncreated:\t2005-04-04\n",
			want: WhoisInfo{
				Domain:     &Domain{Domain: "example.si", CreatedDate: "2005-04-04"},
				Registrar:  &Contact{Name: "Example Registrar", ReferralURL: "http://www.example.com"},
				Registrant: &Contact{ID: "G123456"},
			},
		},
		{
			name: "older CentralNic",
			raw: "Domain Name:EXAMPLE.GB.COM\nRegistrant Name:Jane Doe\nRegistrant Street1:1 Main St\nRegistrant Street2:Floor 2\nRegistrant FAX:+44.1\n" +
				"Sponsoring Registrar ID:H123\nSponsoring Registrar IANA ID:99\nSponsoring Registrar Organization:Example Registrar\n" +
				"Sponsoring Registrar Street1:2 High St\nSponsoring Registrar State/Province:Kent\nSponsoring Registrar Website:www.example.com\n",
			want: WhoisInfo{
				Domain:     &Domain{Domain: "example.gb.com"},
				Registrar:  &Contact{ID: "99", Name: "Example Registrar", Street: "2 High St", Province: "Kent", ReferralURL: "www.example.com"},
				Registrant: &Contact{Name: "Jane Doe", Street: "1 Main St, Floor 2", Fax: "+44.1"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if d := tt.want.Domain; d != nil {
				d.setName(d.Domain)
			}
			if diff := cmp.Diff(&tt.want, NewLexer(tt.raw).ParseToWhoisInfo()); diff != "" {
				t.Errorf("mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestOlderRegistryFormats(t *testing.T) {
	tests := []struct {
		name, raw string
		want      WhoisInfo
	}{
		{
			name: ".uy and older .ve",
			raw: "Titular: \nJane Doe  (jd1-adnic)\t\tjane@example.com\n   Example Ltd\n   1 Main St\n   Merida, Zulia  VE\n   +58212 (FAX) +58213\n\n" +
				"   Nombre de Dominio: example.uy\n   Registrado por: Example Registrar (https://www.example.com/)\n\n" +
				"   Contacto Administrativo: \n   \n   Contacto Tecnico: \n      John  Doe  (jd2-adnic)\t\tjohn@example.com\n      2 High St\n       NOT AVAILABLE    NOT AVAILABLE \n      598-1\n   \n" +
				"   Fecha de Vencimiento: 2027-10-27 12:23:43\n   Ultima Actualizacion: \n   Fecha de Creacion: 2010-10-27 12:23:43\n\n   Estatus del dominio: ACTIVO\n\n" +
				"   Servidor(es) de Nombres de Dominio:\n\n   - ns1.example.com\n   - ns2.example.com\n\nNIC\n",
			want: WhoisInfo{
				Domain: &Domain{Domain: "example.uy", Status: []string{"ACTIVO"}, NameServers: []string{"ns1.example.com", "ns2.example.com"},
					CreatedDate: "2010-10-27 12:23:43", ExpirationDate: "2027-10-27 12:23:43"},
				Registrar: &Contact{Name: "Example Registrar", ReferralURL: "https://www.example.com/"},
				Registrant: &Contact{ID: "jd1-adnic", Name: "Jane Doe", Organization: "Example Ltd", Street: "1 Main St", City: "Merida",
					Province: "Zulia", Country: "VE", Phone: "+58212", Fax: "+58213", Email: "jane@example.com"},
				Technical: &Contact{ID: "jd2-adnic", Name: "John Doe", Street: "2 High St", Phone: "598-1", Email: "john@example.com"},
			},
		},
		{
			name: ".lk",
			raw: "Registrant:\n\tExample Ltd.\nDomain Name:\n\texample.lk\nCateogry:\n\tCAT1\n\n\nCreated on...............:null\nExpires on...............:2027-01-01\n" +
				"Record last updated on...:2013-03-14\n\nDomain Servers in listed order:\nns1.example.com.\n",
			want: WhoisInfo{
				Domain:     &Domain{Domain: "example.lk", NameServers: []string{"ns1.example.com"}, UpdatedDate: "2013-03-14", ExpirationDate: "2027-01-01"},
				Registrant: &Contact{Organization: "Example Ltd."},
			},
		},
		{
			name: "older .sk",
			raw: "Domain-name         example.sk\nAdmin-id            EX-1\nAdmin-name          Jane Doe\nAdmin-telephone     02/1\ndns_name            ns1.example.com\n" +
				"Last-update         2010-06-28\nValid-date          2011-07-23\nDomain-status       DOM_OK\n",
			want: WhoisInfo{
				Domain: &Domain{Domain: "example.sk", Status: []string{"DOM_OK"}, NameServers: []string{"ns1.example.com"},
					UpdatedDate: "2010-06-28", ExpirationDate: "2011-07-23"},
				Administrative: &Contact{ID: "EX-1", Name: "Jane Doe", Phone: "02/1"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.want.Domain.setName(tt.want.Domain.Domain)
			if diff := cmp.Diff(&tt.want, NewLexer(tt.raw).ParseToWhoisInfo()); diff != "" {
				t.Errorf("mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
