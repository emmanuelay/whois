// Command genservers writes servers.txt, the list of registry servers embedded
// in the whois package. Run it with "go generate" in the root of the repo.
//
// It asks IANA's WHOIS server about every TLD, at about one query per second,
// which takes some 25 minutes. Answers are saved in a cache directory outside
// the repo, so an interrupted run continues where it stopped.
//
// Nothing is written unless every TLD was answered and the result is plausible
// compared with the current file.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/emmanuelay/whois"
	"github.com/emmanuelay/whois/internal/serverlist"
)

const (
	tldsURL     = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
	rdapURL     = "https://data.iana.org/rdap/dns.json"
	whoisServer = "whois.iana.org:43"
	timeout     = 20 * time.Second
	attempts    = 3
)

func main() {
	out := flag.String("out", "servers.txt", "file to write")
	cache := flag.String("cache", defaultCache(), "directory to save answers in")
	maxAge := flag.Duration("max-age", 24*time.Hour, "ask again if a saved answer is older than this")
	interval := flag.Duration("interval", time.Second, "time between WHOIS queries")
	allowLoss := flag.Bool("allow-loss", false, "write the file even if many TLDs lost a server; only after checking that they really did")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	g := generator{
		cache: *cache, maxAge: *maxAge, interval: *interval,
		get: httpGet, ask: askIANA, log: os.Stderr, now: time.Now,
	}
	if err := g.run(ctx, *out, *allowLoss); err != nil {
		fmt.Fprintln(os.Stderr, "genservers:", err)
		os.Exit(1)
	}
}

func defaultCache() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "whois-genservers")
}

type generator struct {
	cache    string
	maxAge   time.Duration
	interval time.Duration
	get      func(ctx context.Context, url string) ([]byte, error)
	ask      func(ctx context.Context, tld string) ([]byte, error)
	log      io.Writer
	now      func() time.Time
}

func (g *generator) run(ctx context.Context, out string, allowLoss bool) error {
	if err := os.MkdirAll(g.cache, 0o755); err != nil {
		return err
	}
	old, err := readList(out)
	if err != nil {
		return err
	}

	body, err := g.cached("tlds.txt", func() ([]byte, error) { return g.get(ctx, tldsURL) })
	if err != nil {
		return err
	}
	tlds, err := parseTLDs(body)
	if err != nil {
		return fmt.Errorf("%s: %w", tldsURL, err)
	}
	body, err = g.cached("rdap.json", func() ([]byte, error) { return g.get(ctx, rdapURL) })
	if err != nil {
		return err
	}
	rdap, err := parseBootstrap(body)
	if err != nil {
		return fmt.Errorf("%s: %w", rdapURL, err)
	}

	list := serverlist.List{Generated: g.now().UTC()}
	for i, tld := range tlds {
		answer, err := g.cached("whois-"+tld+".txt", func() ([]byte, error) { return g.query(ctx, tld) })
		if err != nil {
			return fmt.Errorf("%s (%d of %d): %w; run again to continue", tld, i+1, len(tlds), err)
		}
		server, err := parseAnswer(tld, answer)
		if err != nil {
			return fmt.Errorf("%s: saved answer: %w", tld, err)
		}
		e := serverlist.Entry{TLD: tld, WHOIS: server, RDAP: rdap[tld]}
		if err := e.Validate(); err != nil {
			return err
		}
		list.Entries = append(list.Entries, e)
		if (i+1)%100 == 0 {
			fmt.Fprintf(g.log, "%d of %d TLDs\n", i+1, len(tlds))
		}
	}

	if err := checkPlausible(old, list, allowLoss); err != nil {
		return err
	}
	data := list.Format()
	if _, err := serverlist.Parse(string(data)); err != nil {
		return fmt.Errorf("result does not parse: %w", err)
	}
	return writeFile(out, data)
}

// query asks IANA about one TLD until it gets a valid answer. Being throttled
// ends the run at once.
func (g *generator) query(ctx context.Context, tld string) ([]byte, error) {
	var err error
	for attempt := range attempts {
		// Back off after a failure: 1, 10 and 20 times the interval.
		select {
		case <-time.After(g.interval * time.Duration(max(1, 10*attempt))):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		var answer []byte
		if answer, err = g.ask(ctx, tld); err != nil {
			continue
		}
		if _, err = parseAnswer(tld, answer); err == nil {
			return answer, nil
		}
		if errors.Is(err, errThrottled) {
			return nil, err
		}
	}
	return nil, err
}

// cached returns the saved copy of name if it is recent, and otherwise calls
// fetch and saves the result.
func (g *generator) cached(name string, fetch func() ([]byte, error)) ([]byte, error) {
	path := filepath.Join(g.cache, name)
	if info, err := os.Stat(path); err == nil && g.now().Sub(info.ModTime()) < g.maxAge {
		return os.ReadFile(path)
	}
	data, err := fetch()
	if err != nil {
		return nil, err
	}
	return data, writeFile(path, data)
}

// writeFile replaces path in one step, so that it is never left half-written.
func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readList returns the current list, which is empty if there is no file yet.
func readList(path string) (serverlist.List, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return serverlist.List{}, nil
	}
	if err != nil {
		return serverlist.List{}, err
	}
	list, err := serverlist.Parse(string(data))
	if err != nil {
		return list, fmt.Errorf("%s: %w", path, err)
	}
	return list, nil
}

func parseTLDs(body []byte) ([]string, error) {
	var tlds []string
	for line := range strings.Lines(string(body)) {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := (serverlist.Entry{TLD: line}).Validate(); err != nil {
			return nil, err
		}
		tlds = append(tlds, line)
	}
	if len(tlds) == 0 {
		return nil, errors.New("no tlds")
	}
	return tlds, nil
}

func parseBootstrap(body []byte) (map[string][]string, error) {
	// Each service is a pair: [[tld, ...], [baseURL, ...]].
	var file struct {
		Services [][2][]string `json:"services"`
	}
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, err
	}
	servers := map[string][]string{}
	for _, s := range file.Services {
		for _, tld := range s[0] {
			servers[strings.ToLower(tld)] = s[1]
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("no services")
	}
	return servers, nil
}

var errThrottled = errors.New("throttled by IANA")

// parseAnswer returns the WHOIS server named in IANA's record for tld, or ""
// if the record names none. Anything but the record of that TLD is an error,
// so a failed query cannot pass for a TLD without a server.
func parseAnswer(tld string, answer []byte) (string, error) {
	var server string
	isRecord, complete := false, false
	for line := range strings.Lines(string(answer)) {
		key, value, _ := strings.Cut(line, ":")
		value = strings.ToLower(strings.TrimSpace(value))
		switch strings.TrimSpace(key) {
		case "domain", "domain-ace": // the latter holds the punycode of an IDN
			isRecord = isRecord || value == tld
		case "whois":
			server = value
		case "source":
			complete = true // the last line of a record
		}
	}
	switch {
	case isRecord && complete:
		return server, nil
	case isRecord:
		return "", errors.New("incomplete answer")
	case whois.IsThrottled(string(answer)):
		return "", errThrottled
	}
	return "", fmt.Errorf("unexpected answer: %.200q", bytes.TrimSpace(answer))
}

// Bounds for a plausible list.
const (
	minTLDs    = 1000
	minServers = 500  // of each kind
	maxLoss    = 0.03 // of what the current list has
)

// checkPlausible compares list with the current one, old.
func checkPlausible(old, list serverlist.List, allowLoss bool) error {
	count := func(l serverlist.List) (whois, rdap int) {
		for _, e := range l.Entries {
			if e.WHOIS != "" {
				whois++
			}
			if len(e.RDAP) > 0 {
				rdap++
			}
		}
		return whois, rdap
	}
	whoisCount, rdapCount := count(list)
	if len(list.Entries) < minTLDs || whoisCount < minServers || rdapCount < minServers {
		return fmt.Errorf("only %d TLDs, %d WHOIS servers and %d RDAP servers", len(list.Entries), whoisCount, rdapCount)
	}

	if allowLoss {
		return nil
	}

	now := map[string]serverlist.Entry{}
	for _, e := range list.Entries {
		now[e.TLD] = e
	}
	var gone, lostWHOIS, lostRDAP []string
	for _, e := range old.Entries {
		n, ok := now[e.TLD]
		if !ok {
			gone = append(gone, e.TLD)
			continue
		}
		if e.WHOIS != "" && n.WHOIS == "" {
			lostWHOIS = append(lostWHOIS, e.TLD)
		}
		if len(e.RDAP) > 0 && len(n.RDAP) == 0 {
			lostRDAP = append(lostRDAP, e.TLD)
		}
	}
	oldWHOIS, oldRDAP := count(old)
	for _, c := range []struct {
		what string
		lost []string
		of   int
	}{
		{"TLDs are gone", gone, len(old.Entries)},
		{"TLDs lost their WHOIS server", lostWHOIS, oldWHOIS},
		{"TLDs lost their RDAP server", lostRDAP, oldRDAP},
	} {
		if float64(len(c.lost)) > maxLoss*float64(c.of) {
			return fmt.Errorf("%d of %d %s: %s; if that is right, use -allow-loss",
				len(c.lost), c.of, c.what, strings.Join(c.lost, " "))
		}
	}
	return nil
}

func httpGet(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func askIANA(ctx context.Context, tld string) ([]byte, error) {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", whoisServer)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "%s\r\n", tld); err != nil {
		return nil, err
	}
	return io.ReadAll(conn)
}
