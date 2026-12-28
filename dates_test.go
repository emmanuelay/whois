package whois

import (
	"testing"
	"time"
)

func TestParseDate(t *testing.T) {
	tests := []struct{ in, tld, want string }{
		{"2026-05-16T18:31:02Z", "com", "2026-05-16T18:31:02Z"},
		{"2026-11-19T21:55:00.00Z", "com", "2026-11-19T21:55:00Z"},
		{"2025-08-23T05:15:24.358301Z", "fr", "2025-08-23T05:15:24.358301Z"},
		{"2019-11-26T00:00:00-0800", "com", "2019-11-26T08:00:00Z"},
		{"2026-07-25T21:08:52+02:00", "de", "2026-07-25T19:08:52Z"},
		{"2026-06-19T04:00:00", "com", "2026-06-19T04:00:00Z"},
		{"2020-06-14-T10:32:43Z", "com", "2020-06-14T10:32:43Z"},
		{"2026-06-06", "it", "2026-06-06T00:00:00Z"},
		{"2027-03-21 16:03:40", "it", "2027-03-21T16:03:40Z"},
		{"2027.03.23 10:19:53", "pl", "2027-03-23T10:19:53Z"},
		{"2028. 07. 14.", "kr", "2028-07-14T00:00:00Z"},
		{"2006/12/19", "jp", "2006-12-19T00:00:00Z"},
		{"2023/04/01 01:04:55 (JST)", "jp", "2023-03-31T16:04:55Z"},
		{"2026-07-21 14:00:40 (UTC+8)", "tw", "2026-07-21T06:00:40Z"},
		{"2019-10-27 (YYYY-MM-DD)", "tw", "2019-10-27T00:00:00Z"},
		{"2022-08-17 16:09:13 (GMT+0:00)", "kz", "2022-08-17T16:09:13Z"},
		{"2022-06-18 16:20:07 +03:00", "ee", "2022-06-18T13:20:07Z"},
		{"2024-10-04 13:40:18+03", "ua", "2024-10-04T10:40:18Z"},
		{"2026-06-15 18:28:00 CLST", "cl", "2026-06-15T21:28:00Z"},
		{"30th April 2003 at 01:02:03.000", "gg", "2003-04-30T01:02:03Z"},
		{"20190523", "br", "2019-05-23T00:00:00Z"},
		{"19961206 #24302", "br", "1996-12-06T00:00:00Z"},
		{"20230303 09:38:55", "at", "2023-03-03T09:38:55Z"},
		{"2001-Aug-23", "tr", "2001-08-23T00:00:00Z"},
		{"02-Jul-2027", "uk", "2027-07-02T00:00:00Z"},
		{"16 Jan 2027", "th", "2027-01-16T00:00:00Z"},
		{"2nd April, 2001", "ug", "2001-04-02T00:00:00Z"},
		{"September  1 2026", "is", "2026-09-01T00:00:00Z"},
		{"Tue Feb 19 2013", "be", "2013-02-19T00:00:00Z"},
		{"Tue Feb 10 09:42:42 2004", "kg", "2004-02-10T09:42:42Z"},
		{"Tue Apr 23 14:05:00 GMT 2002", "biz", "2002-04-23T14:05:00Z"},
		{"15-Jan-2008 11:28:02 UTC", "asia", "2008-01-15T11:28:02Z"},
		{"1/31/2020 11:59:59 PM", "", "2020-01-31T23:59:59Z"},
		{"30/06/2003 00:00:00 EEST", "bg", "2003-06-29T21:00:00Z"},
		{"05-12-2018 11:02:02 GMT+1", "tn", "2018-12-05T10:02:02Z"},
		{"Wednesday 26th Jul 2028", "uk", "2028-07-26T00:00:00Z"},

		// Dots mean day first; otherwise the TLD decides.
		{"4.7.2020 10:15:55", "fi", "2020-07-04T10:15:55Z"},
		{"05-06-1999", "il", "1999-06-05T00:00:00Z"},
		{"03-04-2020", "hk", "2020-04-03T00:00:00Z"},
		{"03/02/2020", "tk", "2020-03-02T00:00:00Z"},
		// Unambiguous without knowing the TLD.
		{"12/18/2001", "", "2001-12-18T00:00:00Z"},
		{"18/12/2001", "", "2001-12-18T00:00:00Z"},
		{"05/05/2001", "", "2001-05-05T00:00:00Z"},

		// Not reliable.
		{"", "com", ""},
		{"03/04/2020", "example", ""},
		{"before 1 January 1996", "ch", ""},
		{"before Aug-1996", "uk", ""},
		{"16/09/03", "es", ""},
		{"2020-02-30", "com", ""},
		{"202001011", "com", ""},
		{"0000-00-00", "com", ""},
		{"2020-01-01 25:00:00", "com", ""},
		{"13.13.2020", "fi", ""},
		{"not available", "com", ""},
	}
	for _, tt := range tests {
		got, ok := parseDate(tt.in, tt.tld)
		if ok != (tt.want != "") {
			t.Errorf("parseDate(%q, %q) = %v, %v; want %q", tt.in, tt.tld, got, ok, tt.want)
		} else if ok && got.Format(time.RFC3339Nano) != tt.want {
			t.Errorf("parseDate(%q, %q) = %s, want %s", tt.in, tt.tld, got.Format(time.RFC3339Nano), tt.want)
		}
	}
}

func TestDomainDates(t *testing.T) {
	d := &Domain{Extension: "il", CreatedDate: "05-06-1999", UpdatedDate: "20181216", ExpirationDate: "05-06-2027"}
	for _, tt := range []struct {
		name string
		get  func() (time.Time, bool)
		want time.Time
	}{
		{"CreatedAt", d.CreatedAt, time.Date(1999, 6, 5, 0, 0, 0, 0, time.UTC)},
		{"UpdatedAt", d.UpdatedAt, time.Date(2018, 12, 16, 0, 0, 0, 0, time.UTC)},
		{"ExpiresAt", d.ExpiresAt, time.Date(2027, 6, 5, 0, 0, 0, 0, time.UTC)},
	} {
		if got, ok := tt.get(); !ok || got != tt.want {
			t.Errorf("%s = %v, %v; want %v", tt.name, got, ok, tt.want)
		}
	}

	var none *Domain
	if _, ok := none.ExpiresAt(); ok {
		t.Error("ExpiresAt on a nil Domain reports true")
	}
}
