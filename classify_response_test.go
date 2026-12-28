package whois

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readFixtures returns the raw whois bodies in testdata/<dir>, keyed by name.
func readFixtures(t *testing.T, dir string) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, p := range paths {
		switch filepath.Ext(p) {
		case ".json", ".pre", ".md":
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(p)] = string(b)
	}
	if len(out) == 0 {
		t.Fatalf("no fixtures in testdata/%s", dir)
	}
	return out
}

func TestClassifyResponseRecords(t *testing.T) {
	for name, body := range readFixtures(t, "noterror") {
		if got := ClassifyResponse(body); got != StatusOK {
			t.Errorf("%s: got %s, want ok", name, got)
		}
	}
}

func TestClassifyResponseNotFound(t *testing.T) {
	// Registries that say "available" / "free" rather than "not found".
	available := map[string]bool{
		"eu": true, "it": true, "love": true, "nl": true, "nz": true, "sexy": true,
	}
	for name, body := range readFixtures(t, "notfound") {
		want := StatusNotFound
		if tld, _, _ := strings.Cut(name, "_"); available[tld] {
			want = StatusAvailable
		}
		if got := ClassifyResponse(body); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
}

func TestClassifyResponseNotices(t *testing.T) {
	cases := []struct {
		name, in string
		want     ResponseStatus
	}{
		{"empty", " \r\n", StatusEmpty},
		{"comments only", "% hello\n# world\n", StatusEmpty},
		{"throttled", "WHOIS LIMIT EXCEEDED - SEE WWW.PIR.ORG/WHOIS FOR DETAILS\n", StatusThrottled},
		{"throttled in comment", "% Quota exceeded\n", StatusThrottled},
		{"throttled before not found", "Too many requests.\nDomain not found responses are also counted.\n", StatusThrottled},
		{"throttled after preamble", "% This service is available for lawful purposes only.\nQuery rate exceeded, please try again later\n", StatusThrottled},
		{"throttled echoing the name", "Domain Name: example.com\nError: rate limit exceeded\n", StatusThrottled},
		{"not found with rate-limit footer", "Domain not found.\n\nAccess to this service is rate limited.\n", StatusNotFound},
		{"available", "example.nl is free\r\n", StatusAvailable},
		{"not found and available", "Domain not found - is available for registration\n", StatusAvailable},
		{"reserved", "Not available for registration.\n", StatusNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ClassifyResponse(c.in); got != c.want {
				t.Errorf("got %s, want %s", got, c.want)
			}
		})
	}
}
