package whois

import "strings"

// registry holds the servers of a registry. Either field may be empty.
type registry struct {
	whois string   // host name without port
	rdap  []string // base URLs
}

// The tables below are written by hand. They complete servers.txt, which is
// generated from IANA's data, and are not touched by its generator.

// unlistedServers holds servers that work although IANA does not list them for
// the TLD. They are used only where IANA names none.
var unlistedServers = map[string]registry{
	"cd": {whois: "whois.nic.cd"},
	"ga": {whois: "whois.nic.ga", rdap: []string{"https://rdap.nic.ga/"}},
	"kw": {whois: "whois.nic.kw"},
	"sl": {whois: "whois.nic.sl"},
	"uk": {whois: "whois.nic.uk"},

	// whois.nic.ch and whois.nic.li refuse many clients, so RDAP matters here.
	"ch": {rdap: []string{"https://rdap.nic.ch/"}},
	"li": {rdap: []string{"https://rdap.nic.li/"}},
	"de": {rdap: []string{"https://rdap.denic.de/"}},

	"ac": identityDigital,
	"ag": identityDigital,
	"bz": identityDigital,
	"io": identityDigital,
	"lc": identityDigital,
	"me": identityDigital,
	"mn": identityDigital,
	"sh": identityDigital,
	"vc": identityDigital,
}

// suffixRegistries holds suffixes that are not run by their TLD's registry, or
// that its servers do not cover. Asking the TLD's registry about names below
// them gives "not found" for names that are registered. An empty entry means
// that no server is known.
//
// Before adding an entry, check that the server returns the record of a name
// known to exist, and add that name to TestRegistriesLive. A "not found" proves
// nothing: whois.centralnic.com gives it for any zone it does not serve, such
// as africa.com.
var suffixRegistries = map[string]registry{
	// Run by CentralNic.
	"ae.org":   centralNic("ae.org"),
	"br.com":   centralNic("br.com"),
	"cn.com":   centralNic("cn.com"),
	"co.com":   centralNic("co.com"),
	"co.nl":    centralNic("co.nl"),
	"co.no":    centralNic("co.no"),
	"com.de":   centralNic("com.de"),
	"com.se":   centralNic("com.se"),
	"de.com":   centralNic("de.com"),
	"eu.com":   centralNic("eu.com"),
	"gb.net":   centralNic("gb.net"),
	"gr.com":   centralNic("gr.com"),
	"hu.net":   centralNic("hu.net"),
	"jp.net":   centralNic("jp.net"),
	"jpn.com":  centralNic("jpn.com"),
	"mex.com":  centralNic("mex.com"),
	"radio.am": centralNic("radio.am"),
	"radio.fm": centralNic("radio.fm"),
	"ru.com":   centralNic("ru.com"),
	"sa.com":   centralNic("sa.com"),
	"se.net":   centralNic("se.net"),
	"uk.com":   centralNic("uk.com"),
	"uk.net":   centralNic("uk.net"),
	"us.com":   centralNic("us.com"),
	"us.org":   centralNic("us.org"),
	"za.bz":    centralNic("za.bz"),
	"za.com":   centralNic("za.com"),

	// Private registries.
	"biz.ua": {whois: "whois.biz.ua"},
	"co.ca":  {whois: "whois.co.ca"},
	"co.pl":  {whois: "whois.co.pl"}, // allows few queries per day
	"co.ua":  {whois: "whois.co.ua"},
	"hk.com": hkCom,
	"hk.org": hkCom,
	"in.net": {"whois.nic.in.net", []string{"https://rdap.radix.host/rdap/"}},
	"inc.hk": hkCom,
	"pp.ua":  {whois: "whois.pp.ua"},

	// Nominet runs .uk, but not these. Its RDAP server says "not found" about
	// the first and the last two, and whois.nic.uk returns the record of
	// gov.uk itself for every name below it.
	"ac.uk":     {"whois.nic.ac.uk", []string{"https://rdap.centralnic.com/ac.uk/"}},
	"gov.uk":    {rdap: []string{"https://rdap.nominet.uk/gov.uk/"}},
	"nhs.uk":    {},
	"police.uk": {},

	// IANA lists no server for .za. This one covers only these suffixes.
	"co.za":  zaRegistry,
	"net.za": zaRegistry,
	"org.za": zaRegistry,
	"web.za": zaRegistry,
}

var (
	identityDigital = registry{rdap: []string{"https://rdap.identitydigital.services/rdap/"}}
	hkCom           = registry{whois: "whois.registry.hk.com"} // allows few queries at a time
	zaRegistry      = registry{whois: "whois.registry.net.za"}
)

func centralNic(suffix string) registry {
	return registry{"whois.centralnic.com", []string{"https://rdap.centralnic.com/" + suffix + "/"}}
}

// ownRegistry returns the longest suffix of domain in suffixRegistries, and its
// registry. It never considers the whole domain: za.com is itself registered
// under com, while example.za.com belongs to za.com's registry.
func ownRegistry(domain string) (suffix string, r registry, ok bool) {
	for {
		if _, domain, ok = strings.Cut(domain, "."); !ok {
			return "", registry{}, false
		}
		if r, ok = suffixRegistries[domain]; ok {
			return domain, r, true
		}
	}
}
