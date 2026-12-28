// Command score measures this repo's WHOIS parser against test data it was not
// written for, with likexian/whois-parser alongside for reference.
//
// The data comes from other projects, with expected results they wrote
// themselves. It is downloaded at a pinned commit into corpora/ (ignored by
// git) rather than copied into this repo, because the responses contain
// contact details of real people.
//
// Many samples are of formats that no longer exist, so the aim is not 100%.
// The command fails only if a score drops below baseline.json.
//
// A fixed quarter of the servers is held out: only their totals are printed.
// Do not tune the parser on them, or the held-out score stops meaning anything.
//
//	go run ./score           # compare with the baseline
//	go run ./score -v        # also list failing cases (never held-out ones)
//	go run ./score -update   # record the current scores as the baseline
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	mywhois "github.com/emmanuelay/whois"
	likeparser "github.com/likexian/whois-parser"
)

type corpus struct {
	name, repo, commit string
	dir                string // where the samples are, one directory per server
	cases              func(path, raw string) []check
}

var corpora = []corpus{
	{
		name: "weppos", repo: "https://github.com/weppos/whois-parser",
		commit: "bedb4a48b0c9b28dad1c18e5d2bd0f761642927c",
		dir:    "spec/fixtures/responses", cases: wepposCases,
	},
	{
		name: "flipbit", repo: "https://github.com/flipbit/whois",
		commit: "5a06874e952dc3a4f8f3e8168722efef4463eb60",
		dir:    "tests/Whois.Tests/Samples", cases: flipbitCases,
	},
}

// parsed is the part of a parser's result that is scored.
type parsed struct {
	status                              string
	domain, created, expires, registrar string
	nameServers                         []string
	createdAt, expiresAt                time.Time // zero if not parsed
}

// check is one expectation about a sample.
type check struct {
	name string
	ok   func(parsed) bool
}

type score struct {
	OK    int `json:"ok"`
	Total int `json:"total"`
}

func (s *score) add(ok bool) {
	s.Total++
	if ok {
		s.OK++
	}
}

func (s score) String() string {
	return fmt.Sprintf("%4d/%-4d %3.0f%%", s.OK, s.Total, 100*float64(s.OK)/float64(max(s.Total, 1)))
}

func main() {
	dir := flag.String("dir", "corpora", "directory to download the test data into")
	baselinePath := flag.String("baseline", "score/baseline.json", "recorded scores")
	update := flag.Bool("update", false, "record the current scores as the baseline")
	verbose := flag.Bool("v", false, "list failing cases, except held-out ones")
	flag.Parse()

	ours, theirs := map[string]*score{}, map[string]*score{}
	for _, c := range corpora {
		root, err := download(*dir, c)
		if err == nil {
			err = run(c, filepath.Join(root, c.dir), ours, theirs, *verbose)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "score: %s: %v\n", c.name, err)
			os.Exit(1)
		}
	}

	baseline := map[string]score{}
	if b, err := os.ReadFile(*baselinePath); err == nil {
		if err := json.Unmarshal(b, &baseline); err != nil {
			fmt.Fprintln(os.Stderr, "score: baseline:", err)
			os.Exit(1)
		}
	} else if !*update {
		fmt.Fprintln(os.Stderr, "score:", err)
		os.Exit(1)
	}

	names := make([]string, 0, len(ours))
	for name := range ours {
		names = append(names, name)
	}
	slices.Sort(names)
	fmt.Printf("%-42s %-15s %-15s %s\n", "", "this package", "likexian", "baseline")
	regressed := false
	for _, name := range names {
		note := ""
		if old, ok := baseline[name]; ok {
			note = old.String()
			if ours[name].OK < old.OK {
				note += "  REGRESSED"
				regressed = true
			}
		}
		fmt.Printf("%-42s %-15s %-15s %s\n", name, ours[name], theirs[name], note)
	}

	if *update {
		b, _ := json.MarshalIndent(ours, "", "  ")
		if err := os.WriteFile(*baselinePath, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "score:", err)
			os.Exit(1)
		}
	} else if regressed {
		os.Exit(1)
	}
}

// download fetches the pinned commit of c, unless it is already there.
func download(dir string, c corpus) (string, error) {
	root := filepath.Join(dir, c.name+"-"+c.commit[:12])
	if _, err := os.Stat(filepath.Join(root, c.dir)); err == nil {
		return root, nil
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"fetch", "-q", "--depth", "1", c.repo, c.commit},
		{"-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"},
	} {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("git %s: %w", args[0], err)
		}
	}
	return root, nil
}

func run(c corpus, dir string, ours, theirs map[string]*score, verbose bool) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".txt") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checks := c.cases(path, string(raw))
		if len(checks) == 0 {
			return nil
		}
		id, _ := filepath.Rel(dir, path)
		server, _, _ := strings.Cut(filepath.ToSlash(id), "/")
		group, held := c.name, heldOut(server)
		if held {
			group += " held-out"
		}
		mine, like := parseOurs(string(raw)), parseLikexian(string(raw))
		for _, ch := range checks {
			key := group + ": " + ch.name
			if ours[key] == nil {
				ours[key], theirs[key] = &score{}, &score{}
			}
			ok := ch.ok(mine)
			ours[key].add(ok)
			theirs[key].add(ch.ok(like))
			if verbose && !ok && !held {
				fmt.Printf("FAIL %s: %s\n     got %+v\n", key, id, mine)
			}
		}
		return nil
	})
}

// heldOut picks the same quarter of servers every time, across all corpora.
func heldOut(server string) bool {
	h := fnv.New32a()
	h.Write([]byte(server))
	return h.Sum32()%4 == 0
}

func parseOurs(raw string) parsed {
	info := mywhois.NewLexer(raw).ParseToWhoisInfo()
	p := parsed{status: info.Status.String()}
	if d := info.Domain; d != nil {
		p.domain, p.created, p.expires, p.nameServers = d.Domain, d.CreatedDate, d.ExpirationDate, d.NameServers
		p.createdAt, _ = d.CreatedAt()
		p.expiresAt, _ = d.ExpiresAt()
	}
	if info.Registrar != nil {
		p.registrar = info.Registrar.Name
	}
	return p
}

func parseLikexian(raw string) parsed {
	info, err := likeparser.Parse(raw)
	p := parsed{status: "ok"}
	switch {
	case errors.Is(err, likeparser.ErrNotFoundDomain):
		p.status = "not_found"
	case errors.Is(err, likeparser.ErrDomainLimitExceed):
		p.status = "throttled"
	case errors.Is(err, likeparser.ErrReservedDomain), errors.Is(err, likeparser.ErrBlockedDomain):
		p.status = "reserved"
	case err != nil:
		p.status = "error"
	}
	if d := info.Domain; d != nil {
		p.domain, p.created, p.expires, p.nameServers = d.Domain, d.CreatedDate, d.ExpirationDate, d.NameServers
		if d.CreatedDateInTime != nil {
			p.createdAt = *d.CreatedDateInTime
		}
		if d.ExpirationDateInTime != nil {
			p.expiresAt = *d.ExpirationDateInTime
		}
	}
	if info.Registrar != nil {
		p.registrar = info.Registrar.Name
	}
	return p
}

func isRecord(p parsed) bool    { return p.status == "ok" && p.domain != "" }
func isMissing(p parsed) bool   { return p.status == "not_found" || p.status == "available" }
func isThrottled(p parsed) bool { return p.status == "throttled" }
func isReserved(p parsed) bool  { return p.status == "reserved" }

var (
	expectedTime       = regexp.MustCompile(`%TIME\{(\d{4}-\d\d-\d\d)`)
	expectedNameServer = regexp.MustCompile(`\]\.name\s+== "([^"]*)"`)
	expectedName       = regexp.MustCompile(`%s\.name\s+== "([^"]*)"`)
)

// wepposCases reads the .expected file next to a sample: "#field" headings
// followed by assertions.
func wepposCases(path, _ string) []check {
	b, err := os.ReadFile(strings.TrimSuffix(path, ".txt") + ".expected")
	if err != nil {
		return nil
	}
	want := map[string]string{}
	for _, block := range strings.Split("\n"+string(b), "\n#")[1:] {
		field, body, _ := strings.Cut(block, "\n")
		want[strings.TrimSpace(field)] = body
	}
	if strings.Contains(want["response_throttled?"], "true") {
		return []check{{"throttled", isThrottled}}
	}
	if strings.Contains(want["available?"], "true") {
		return []check{{"not found", isMissing}}
	}
	// "registered?" is true for every name that is not available, so tell apart
	// the reserved names that nobody has registered.
	if strings.Contains(want["status"], ":reserved") &&
		!expectedTime.MatchString(want["created_on"]) && !expectedNameServer.MatchString(want["nameservers"]) {
		return []check{{"reserved", isReserved}}
	}
	if !strings.Contains(want["registered?"], "true") {
		return nil
	}

	checks := []check{{"registered", isRecord}}
	if m := expectedTime.FindStringSubmatch(want["created_on"]); m != nil {
		checks = append(checks,
			check{"created date", func(p parsed) bool { return sameDay(p.created, m[1]) }},
			check{"created date as time", func(p parsed) bool { return near(p.createdAt, m[1]) }})
	}
	if m := expectedTime.FindStringSubmatch(want["expires_on"]); m != nil {
		checks = append(checks,
			check{"expiration date", func(p parsed) bool { return sameDay(p.expires, m[1]) }},
			check{"expiration date as time", func(p parsed) bool { return near(p.expiresAt, m[1]) }})
	}
	if m := expectedNameServer.FindAllStringSubmatch(want["nameservers"], -1); m != nil {
		var hosts []string
		for _, h := range m {
			hosts = append(hosts, h[1])
		}
		checks = append(checks, check{"name servers", func(p parsed) bool {
			return slices.Equal(normalizeHosts(p.nameServers), normalizeHosts(hosts))
		}})
	}
	if m := expectedName.FindStringSubmatch(want["registrar"]); m != nil && m[1] != "" {
		checks = append(checks, check{"registrar", func(p parsed) bool {
			return strings.EqualFold(strings.TrimSpace(p.registrar), strings.TrimSpace(m[1]))
		}})
	}
	return checks
}

// flipbitCases goes by the file name, which states the kind of response.
func flipbitCases(path, _ string) []check {
	name := filepath.Base(path)
	switch {
	case strings.HasPrefix(name, "found"):
		return []check{{"registered", isRecord}}
	case strings.HasPrefix(name, "not_found"):
		return []check{{"not found", isMissing}}
	case strings.HasPrefix(name, "throttled"):
		return []check{{"throttled", isThrottled}}
	case strings.HasPrefix(name, "reserved"):
		return []check{{"reserved", isReserved}}
	}
	return nil
}

func normalizeHosts(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, strings.ToLower(strings.TrimSuffix(h, ".")))
	}
	slices.Sort(out)
	return out
}

// near reports whether got is on the day want (2006-01-02), allowing one day
// either way for time zones.
func near(got time.Time, want string) bool {
	day, err := time.Parse("2006-01-02", want)
	return err == nil && !got.IsZero() && got.UTC().Truncate(24*time.Hour).Sub(day).Abs() <= 24*time.Hour
}

// dayLayouts are the ways registries write a day. Both parsers return dates as
// the source wrote them, so the expected day is rendered in each layout.
var dayLayouts = []string{
	"2006-01-02", "2006-1-2", "2006/01/02", "2006/1/2", "2006.01.02", "2006. 01. 02", "20060102",
	"2006-Jan-02", "2006 Jan 02", "2006 Jan 2",
	"02-01-2006", "02/01/2006", "2/1/2006", "02.01.2006", "2.1.2006", "2. 1. 2006", "01/02/2006", "1/2/2006",
	"02-Jan-2006", "2-Jan-2006", "02.Jan.2006", "02 Jan 2006", "2 Jan 2006",
	"02-January-2006", "02 January 2006", "2 January 2006",
	"Jan 02 2006", "Jan 2 2006", "Jan 02, 2006", "Jan 2, 2006",
	"January 02 2006", "January 2 2006", "January 02, 2006", "January 2, 2006",
}

// sameDay reports whether got denotes the day want (2006-01-02), allowing one
// day either way for time zones.
func sameDay(got, want string) bool {
	day, err := time.Parse("2006-01-02", want)
	if err != nil {
		return false
	}
	got = strings.ToLower(strings.Join(strings.Fields(got), " "))
	// .uk: "before Aug-1996"
	if got == strings.ToLower("before "+day.Format("Jan-2006")) {
		return true
	}
	for offset := -1; offset <= 1; offset++ {
		d := day.AddDate(0, 0, offset)
		for _, layout := range dayLayouts {
			if strings.Contains(got, strings.ToLower(d.Format(layout))) {
				return true
			}
		}
		// "Tue Apr 23 14:05:00 GMT 2002"
		if strings.Contains(got, d.Format("2006")) &&
			(strings.Contains(got, strings.ToLower(d.Format("Jan 2 "))) || strings.Contains(got, strings.ToLower(d.Format("Jan 02 ")))) {
			return true
		}
	}
	return false
}
