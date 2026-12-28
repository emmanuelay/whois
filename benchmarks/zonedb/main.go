// Command zonedb compares the servers embedded in this repo's whois package
// with those in github.com/zonedb/zonedb, for every zone where zonedb has any.
//
//	go run ./zonedb          # totals, different servers and what is missing
//	go run ./zonedb -all     # also list the suffixes missing for a common reason
//
// It is for comparison only. zonedb's data is under the Open Database License,
// which is share-alike, so don't copy servers from it into this repo.
package main

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/emmanuelay/whois"
	"github.com/zonedb/zonedb"
)

func main() {
	all := flag.Bool("all", false, "list every missing suffix")
	flag.Parse()

	same, better, zones, changes := 0, 0, 0, 0
	different := map[string][]string{} // names by the change they share
	missing := map[string][]string{}
	for name, zone := range zonedb.ZoneMap {
		server, urls := zone.WhoisServer(), zone.RDAPURLs()
		if server == "" && len(urls) == 0 {
			continue
		}
		zones++
		got, err := whois.Servers(name)
		switch {
		case errors.Is(err, whois.ErrUnknownSuffix):
			missing[unknownReason(name, zone)] = append(missing[unknownReason(name, zone)], name)
			continue
		case err != nil:
			missing["valid suffix, but no server known here"] = append(missing["valid suffix, but no server known here"], describe(name, server, urls))
			continue
		}

		lost, changed, gained := []string{}, false, false
		switch {
		case server != "" && got.WhoisServer == "":
			lost = append(lost, "WHOIS")
		case server == "" && got.WhoisServer != "":
			gained = true
		case !strings.EqualFold(server, got.WhoisServer):
			changed = true
		}
		switch {
		case len(urls) > 0 && len(got.RDAPURLs) == 0:
			lost = append(lost, "RDAP")
		case len(urls) == 0 && len(got.RDAPURLs) > 0:
			gained = true
		case !slices.Equal(normalize(urls), normalize(got.RDAPURLs)):
			changed = true
		}
		switch {
		case len(lost) > 0:
			reason := "only " + strings.Join(lost, " and ") + " missing"
			missing[reason] = append(missing[reason], describe(name, server, urls)+" | here "+describe("", got.WhoisServer, got.RDAPURLs))
		case changed:
			change := describe("", server, urls) + " | here " + describe("", got.WhoisServer, got.RDAPURLs)
			different[change] = append(different[change], name)
			changes++
		case gained:
			better++
		default:
			same++
		}
	}

	lost := 0
	for _, names := range missing {
		lost += len(names)
	}
	fmt.Printf("%d zones with a server in zonedb\nsame: %d\nbetter: %d\ndifferent server: %d\nmissing: %d\n",
		zones, same, better, changes, lost)
	fmt.Printf("\nDifferent server (%d)\n", changes)
	for _, change := range slices.Sorted(maps.Keys(different)) {
		names := different[change]
		slices.Sort(names)
		fmt.Printf("  %s\n    %s\n", change, strings.Join(names, " "))
	}
	for _, reason := range slices.Sorted(maps.Keys(missing)) {
		names := missing[reason]
		slices.Sort(names)
		fmt.Printf("\nMissing: %s (%d)\n", reason, len(names))
		if strings.Contains(names[0], " ") {
			fmt.Println("  " + strings.Join(names, "\n  "))
		} else if *all || len(names) <= 100 {
			fmt.Println("  " + strings.Join(names, " "))
		}
	}
}

func describe(name, server string, urls []string) string {
	if server == "" {
		server = "-"
	}
	return strings.TrimSpace(name + " " + server + " " + strings.Join(urls, ","))
}

// unknownReason explains why Servers does not accept name.
func unknownReason(name string, zone *zonedb.Zone) string {
	_, parentName, multi := strings.Cut(name, ".")
	if !multi {
		return "TLD no longer on IANA's list"
	}
	if strings.HasSuffix(name, ".arpa") || strings.HasPrefix(name, "example.") {
		return "technical or reserved name"
	}
	if parent := zonedb.ZoneMap[parentName]; parent == nil || parent.WhoisServer() != zone.WhoisServer() ||
		!slices.Equal(parent.RDAPURLs(), zone.RDAPURLs()) {
		return "own registry, without a server that passed the test"
	}
	if !zone.AllowsRegistration() {
		return "not an ICANN suffix, same servers as its parent, closed for registration"
	}
	return "not an ICANN suffix, same servers as its parent"
}

func normalize(urls []string) []string {
	out := []string{}
	for _, s := range urls {
		if u, err := url.Parse(s); err == nil {
			s = strings.ToLower(u.Host) + strings.TrimSuffix(u.Path, "/")
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
