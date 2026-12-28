package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emmanuelay/whois/internal/serverlist"
)

func record(tld, server string) string {
	return fmt.Sprintf("%% IANA WHOIS server\n\ndomain:       %s\n\nwhois:        %s\n\nstatus:       ACTIVE\nsource:       IANA\n", strings.ToUpper(tld), server)
}

func TestParseAnswer(t *testing.T) {
	if got, err := parseAnswer("com", []byte(record("com", "whois.example.com"))); err != nil || got != "whois.example.com" {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := parseAnswer("gr", []byte(record("gr", ""))); err != nil || got != "" {
		t.Errorf("without server: got %q, %v", got, err)
	}
	idn := strings.Replace(record("рф", "whois.example.ru"), "whois:", "domain-ace:   XN--P1AI\nwhois:", 1)
	if got, err := parseAnswer("xn--p1ai", []byte(idn)); err != nil || got != "whois.example.ru" {
		t.Errorf("idn: got %q, %v", got, err)
	}
	for name, answer := range map[string]string{
		"empty":     "",
		"other tld": record("org", ""),
		"cut off":   "domain:       COM\n",
		"notice":    "% This query returned 0 objects.\n",
	} {
		if _, err := parseAnswer("com", []byte(answer)); err == nil || errors.Is(err, errThrottled) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	if _, err := parseAnswer("com", []byte("Too many requests\n")); !errors.Is(err, errThrottled) {
		t.Errorf("throttled: error = %v", err)
	}
}

// fakeIANA lists n TLDs, all with both kinds of server.
func fakeIANA(t *testing.T, n int) (g *generator, asked *int, out string) {
	t.Helper()
	var tlds, quoted []string
	for i := range n {
		tlds = append(tlds, fmt.Sprintf("T%04d", i))
		quoted = append(quoted, fmt.Sprintf("%q", strings.ToLower(tlds[i])))
	}
	asked = new(int)
	dir := t.TempDir()
	return &generator{
		cache: filepath.Join(dir, "cache"), maxAge: time.Hour, log: io.Discard, now: time.Now,
		get: func(_ context.Context, url string) ([]byte, error) {
			if url == tldsURL {
				return []byte("# Version 1\n" + strings.Join(tlds, "\n") + "\n"), nil
			}
			return []byte(`{"services":[[[` + strings.Join(quoted, ",") + `],["https://rdap.example/"]]]}`), nil
		},
		ask: func(_ context.Context, tld string) ([]byte, error) {
			*asked++
			return []byte(record(tld, "whois.example.com")), nil
		},
	}, asked, filepath.Join(dir, "servers.txt")
}

func TestRunResumes(t *testing.T) {
	g, asked, out := fakeIANA(t, minTLDs)
	works := g.ask
	for name, fail := range map[string]func() ([]byte, error){
		"throttled":   func() ([]byte, error) { return []byte("Too many requests\n"), nil },
		"unreachable": func() ([]byte, error) { return nil, errors.New("no route") },
		"empty":       func() ([]byte, error) { return nil, nil },
	} {
		g.ask = func(ctx context.Context, tld string) ([]byte, error) {
			if tld == "t0500" {
				return fail()
			}
			return works(ctx, tld)
		}
		if err := g.run(t.Context(), out, false); err == nil {
			t.Fatalf("%s: no error", name)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: wrote a file", name)
		}
	}

	g.ask = works
	if err := g.run(t.Context(), out, false); err != nil {
		t.Fatal(err)
	}
	if *asked != minTLDs {
		t.Errorf("asked %d times, want each of %d TLDs once", *asked, minTLDs)
	}
	list, err := readList(out)
	if err != nil || len(list.Entries) != minTLDs {
		t.Errorf("%d entries, error %v", len(list.Entries), err)
	}
}

func TestRunRefusesImplausibleResult(t *testing.T) {
	list := func(n, withWHOIS, withRDAP int) serverlist.List {
		var l serverlist.List
		for i := range n {
			e := serverlist.Entry{TLD: fmt.Sprintf("t%04d", i)}
			if i < withWHOIS {
				e.WHOIS = "whois.example.com"
			}
			if i < withRDAP {
				e.RDAP = []string{"https://rdap.example/"}
			}
			l.Entries = append(l.Entries, e)
		}
		return l
	}
	current := list(1400, 1000, 1200)
	for _, tt := range []struct {
		name      string
		new       serverlist.List
		allowLoss bool
		ok        bool
	}{
		{"unchanged", current, false, true},
		{"few losses", list(1395, 980, 1190), false, true},
		{"many tlds gone", list(1300, 1000, 1200), false, false},
		{"many whois servers lost", list(1400, 900, 1200), false, false},
		{"many rdap servers lost", list(1400, 1000, 1100), false, false},
		{"losses allowed", list(1400, 900, 1200), true, true},
		{"too small, even if losses are allowed", list(900, 900, 900), true, false},
	} {
		if err := checkPlausible(current, tt.new, tt.allowLoss); (err == nil) != tt.ok {
			t.Errorf("%s: error = %v", tt.name, err)
		}
	}
	if err := checkPlausible(serverlist.List{}, current, false); err != nil {
		t.Errorf("first run: %v", err)
	}
}
