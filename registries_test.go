package whois

import (
	"errors"
	"maps"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOwnRegistry(t *testing.T) {
	for domain, want := range map[string]string{
		"example.com":        "",
		"za.com":             "",
		"example.za.com":     "za.com",
		"www.example.za.com": "za.com",
		"notza.com":          "",
		"example.co.uk":      "",
		"ox.ac.uk":           "ac.uk",
		"ac.uk":              "",
	} {
		if suffix, _, ok := ownRegistry(domain); suffix != want || ok != (want != "") {
			t.Errorf("ownRegistry(%q) = %q, %v; want %q", domain, suffix, ok, want)
		}
	}
}

func TestLookupRDAPRegistries(t *testing.T) {
	record := rdapReply{200, []byte(`{"objectClassName":"domain","ldhName":"x","status":["active"]}`)}
	notFound := rdapReply{404, nil}
	c := fakeRDAP(map[string]rdapReply{
		rdapBootstrapURL:                                               {200, []byte(`{"services":[[["com","io","uk"],["https://iana.test/"]]]}`)},
		"https://iana.test/domain/za.com":                              record,
		"https://iana.test/domain/example.za.com":                      notFound,
		"https://rdap.centralnic.com/za.com/domain/example.za.com":     record,
		"https://rdap.nic.ch/domain/example.ch":                        record,
		"https://iana.test/domain/example.io":                          record,
		"https://rdap.identitydigital.services/rdap/domain/example.io": notFound,
		"https://iana.test/domain/example.nhs.uk":                      notFound,
	})
	for domain, want := range map[string]error{
		"za.com":         nil,
		"example.za.com": nil,
		"example.ch":     nil, // missing from IANA's list
		"example.io":     nil, // IANA's server wins if there is one
		"example.nhs.uk": ErrNoRDAPServer,
		"example.co.ca":  ErrNoRDAPServer,
		"example.gr":     ErrNoRDAPServer,
	} {
		if _, err := c.lookup(t.Context(), domain); !errors.Is(err, want) {
			t.Errorf("%s: error = %v, want %v", domain, err, want)
		}
	}
}

// Every server must know a name that exists, and must not know one that does
// not.
func TestRegistriesLive(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in -short mode")
	}
	t.Parallel()
	registered := map[string]string{
		"uk": "bbc.co.uk", "ch": "switch.ch", "li": "nic.li", "de": "denic.de",
		"ac": "nic.ac", "ag": "nic.ag", "bz": "nic.bz", "io": "nic.io", "lc": "nic.lc",
		"me": "nic.me", "mn": "nic.mn", "sh": "nic.sh", "vc": "nic.vc",
		"ae.org": "www.ae.org", "br.com": "google.br.com", "cn.com": "google.cn.com", "co.com": "www.co.com",
		"co.nl": "google.co.nl", "co.no": "google.co.no", "com.de": "www.com.de", "com.se": "google.com.se",
		"de.com": "google.de.com", "eu.com": "google.eu.com", "gb.net": "google.gb.net", "gr.com": "google.gr.com",
		"hu.net": "google.hu.net", "jp.net": "google.jp.net", "jpn.com": "www.jpn.com", "mex.com": "www.mex.com",
		"radio.am": "google.radio.am", "radio.fm": "google.radio.fm", "ru.com": "google.ru.com",
		"sa.com": "google.sa.com", "se.net": "google.se.net", "uk.com": "google.uk.com", "uk.net": "shop.uk.net",
		"us.com": "google.us.com", "us.org": "google.us.org", "za.bz": "www.za.bz", "za.com": "africa.za.com",
		"in.net": "the.in.net", "co.ca": "test.co.ca", "biz.ua": "google.biz.ua", "co.ua": "google.co.ua",
		"pp.ua": "google.pp.ua", "ac.uk": "ox.ac.uk", "gov.uk": "cabinetoffice.gov.uk",
		"co.za": "google.co.za", "net.za": "registry.net.za", "org.za": "wikimedia.org.za", "web.za": "google.web.za",
		"co.pl":  "test.co.pl",
		"hk.com": "mail.hk.com", "hk.org": "www.hk.org", "inc.hk": "apple.inc.hk",
	}

	// Names on the same server are asked one at a time, with a pause.
	type job struct {
		suffix, name string
		exists       bool
	}
	whoisJobs, rdapJobs := map[string][]job{}, map[string][]job{}
	all := maps.Clone(suffixRegistries)
	maps.Copy(all, unlistedServers)
	for suffix, r := range all {
		if r.whois == "" && len(r.rdap) == 0 {
			continue
		}
		name := registered[suffix]
		if name == "" {
			t.Errorf("%s: no registered name to test with", suffix)
			continue
		}
		_, parent, _ := strings.Cut(name, ".")
		jobs := []job{{suffix, name, true}, {suffix, "zzqx81h7k3vw." + parent, false}}
		if r.whois != "" {
			whoisJobs[r.whois] = append(whoisJobs[r.whois], jobs...)
		}
		for _, base := range r.rdap {
			u, err := url.Parse(base)
			if err != nil || !strings.HasSuffix(base, "/") {
				t.Fatalf("%s: invalid url %q", suffix, base)
			}
			rdapJobs[u.Host] = append(rdapJobs[u.Host], jobs...)
		}
	}
	for host, jobs := range whoisJobs {
		t.Run("whois/"+host, func(t *testing.T) {
			t.Parallel()
			for _, j := range jobs {
				resp, err := query(t.Context(), host, j.name)
				if err != nil {
					t.Errorf("%s: %v", j.name, err)
					continue
				}
				status := ClassifyResponse(resp)
				if status == StatusThrottled {
					t.Skipf("%s: throttled, so not every name could be tested", j.name)
				}
				if exists := status == StatusOK && strings.Contains(strings.ToLower(resp), j.name); exists != j.exists {
					t.Errorf("%s: registered = %v, want %v; reply:\n%.300s", j.name, exists, j.exists, resp)
				}
				time.Sleep(time.Second)
			}
		})
	}
	for host, jobs := range rdapJobs {
		t.Run("rdap/"+host, func(t *testing.T) {
			t.Parallel()
			for _, j := range jobs {
				_, _, err := defaultRDAP.fetchDomain(t.Context(), all[j.suffix].rdap[0]+"domain/"+j.name)
				if j.exists && err != nil || !j.exists && !errors.Is(err, ErrNotFound) {
					t.Errorf("%s: error = %v, want registered = %v", j.name, err, j.exists)
				}
				time.Sleep(time.Second)
			}
		})
	}
}
