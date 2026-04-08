// Command fetch reads a domain list and concurrently retrieves the raw whois
// response for each domain, writing one .txt file per domain into the data
// directory. Existing files are skipped so the command is resumable.
//
// IANA's whois server (whois.iana.org) aggressively throttles parallel
// queries, so we resolve the authoritative server for each TLD once and
// cache it. Workers then talk directly to the registry/registrar, never
// hammering IANA per-domain.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ianaServer = "whois.iana.org"
	whoisPort  = "43"
	dialTO     = 10 * time.Second
)

func main() {
	listPath := flag.String("list", "domains.txt", "path to newline-separated domain list")
	dataDir := flag.String("data", "data", "directory to write raw whois responses into")
	workers := flag.Int("workers", 16, "number of concurrent workers")
	limit := flag.Int("limit", 1000, "max number of domains to process (0 = all)")
	flag.Parse()

	domains, err := readList(*listPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fetch:", err)
		os.Exit(1)
	}
	if *limit > 0 && *limit < len(domains) {
		domains = domains[:*limit]
	}
	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "fetch:", err)
		os.Exit(1)
	}

	// Pre-resolve TLD → authoritative whois server, single-flighted so each
	// TLD is asked of IANA exactly once even with many workers.
	tldResolver := newResolver()

	jobs := make(chan string)
	var wg sync.WaitGroup
	var ok, fail, skipped int64
	start := time.Now()

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for d := range jobs {
				out := filepath.Join(*dataDir, d+".txt")
				if _, err := os.Stat(out); err == nil {
					atomic.AddInt64(&skipped, 1)
					continue
				}
				resp, err := fetchOne(d, tldResolver)
				if err != nil {
					atomic.AddInt64(&fail, 1)
					_ = os.WriteFile(out+".err", []byte(err.Error()), 0o644)
					continue
				}
				if err := os.WriteFile(out, []byte(resp), 0o644); err == nil {
					atomic.AddInt64(&ok, 1)
				}
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				fmt.Fprintf(os.Stderr, "[fetch] ok=%d fail=%d skip=%d elapsed=%s\n",
					atomic.LoadInt64(&ok), atomic.LoadInt64(&fail), atomic.LoadInt64(&skipped),
					time.Since(start).Truncate(time.Second))
			}
		}
	}()

	for _, d := range domains {
		jobs <- d
	}
	close(jobs)
	wg.Wait()
	close(done)

	fmt.Fprintf(os.Stderr, "[fetch] done ok=%d fail=%d skip=%d total=%d in %s\n",
		ok, fail, skipped, len(domains), time.Since(start).Truncate(time.Second))
}

// fetchOne queries the appropriate registry/registrar whois server for one
// domain, following at most one referral from the registry to the registrar.
func fetchOne(domain string, r *resolver) (string, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	idx := strings.LastIndex(domain, ".")
	if idx < 0 {
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	tld := domain[idx+1:]

	server, err := r.serverFor(tld)
	if err != nil {
		return "", err
	}
	if server == "" {
		return "", fmt.Errorf("no whois server for tld %q", tld)
	}

	resp, err := query(server, domain)
	if err != nil {
		return "", err
	}
	// Follow a single referral hop (registry → registrar) if present.
	if refer := parseReferral(resp); refer != "" && refer != server {
		if next, err := query(refer, domain); err == nil && next != "" {
			return next, nil
		}
	}
	return resp, nil
}

// resolver caches TLD → whois-server mappings, single-flighting concurrent
// lookups for the same TLD so IANA is only asked once per TLD per process.
type resolver struct {
	mu    sync.Mutex
	known map[string]string
	wait  map[string]chan struct{}
}

// seedTLDServers maps a hand-picked set of common TLDs to their
// authoritative whois servers, eliminating the IANA round-trip for the
// long tail of popular registries. The benchmark domain list is dominated
// by .com / .net / .org / popular ccTLDs, so seeding these covers the
// large majority of queries up front.
var seedTLDServers = map[string]string{
	"com":    "whois.verisign-grs.com",
	"net":    "whois.verisign-grs.com",
	"org":    "whois.publicinterestregistry.org",
	"info":   "whois.afilias.net",
	"biz":    "whois.nic.biz",
	"mobi":   "whois.nic.mobi",
	"co":     "whois.nic.co",
	"io":     "whois.nic.io",
	"me":     "whois.nic.me",
	"tv":     "whois.nic.tv",
	"us":     "whois.nic.us",
	"uk":     "whois.nic.uk",
	"de":     "whois.denic.de",
	"nl":     "whois.domain-registry.nl",
	"fr":     "whois.nic.fr",
	"it":     "whois.nic.it",
	"es":     "whois.nic.es",
	"be":     "whois.dns.be",
	"ch":     "whois.nic.ch",
	"at":     "whois.nic.at",
	"se":     "whois.iis.se",
	"no":     "whois.norid.no",
	"dk":     "whois.dk-hostmaster.dk",
	"fi":     "whois.fi",
	"pl":     "whois.dns.pl",
	"cz":     "whois.nic.cz",
	"ru":     "whois.tcinet.ru",
	"su":     "whois.tcinet.ru",
	"ua":     "whois.ua",
	"jp":     "whois.jprs.jp",
	"cn":     "whois.cnnic.cn",
	"kr":     "whois.kr",
	"in":     "whois.registry.in",
	"ca":     "whois.cira.ca",
	"au":     "whois.auda.org.au",
	"nz":     "whois.srs.net.nz",
	"br":     "whois.registro.br",
	"mx":     "whois.mx",
	"za":     "whois.registry.net.za",
	"gr":     "whois-net.ics.forth.gr",
	"ro":     "whois.rotld.ro",
	"hu":     "whois.nic.hu",
	"pt":     "whois.dns.pt",
	"ie":     "whois.weare.ie",
	"sk":     "whois.sk-nic.sk",
	"tw":     "whois.twnic.net.tw",
	"hk":     "whois.hkirc.hk",
	"sg":     "whois.sgnic.sg",
	"ph":     "whois.dot.ph",
	"vn":     "whois.vnnic.vn",
	"tr":     "whois.nic.tr",
	"kg":     "whois.kg",
	"by":     "whois.cctld.by",
}

// resolveAttempts is the maximum number of times the resolver will hit
// IANA for a single TLD before giving up. IANA's per-IP throttle window
// is short, so a couple of backoffs is usually enough.
const resolveAttempts = 3

func newResolver() *resolver {
	r := &resolver{
		known: map[string]string{},
		wait:  map[string]chan struct{}{},
	}
	for tld, srv := range seedTLDServers {
		r.known[tld] = srv
	}
	return r
}

// serverFor returns the authoritative whois server for a TLD, consulting
// the seed table first and IANA second. Concurrent callers asking for the
// same TLD coalesce on a single in-flight IANA lookup. Failures and
// IANA-throttle responses are NOT cached, so a transient throttle on the
// very first lookup for a TLD doesn't permanently poison every domain in
// that TLD for the rest of the run.
func (r *resolver) serverFor(tld string) (string, error) {
	r.mu.Lock()
	if s, ok := r.known[tld]; ok && s != "" {
		r.mu.Unlock()
		return s, nil
	}
	if ch, inflight := r.wait[tld]; inflight {
		r.mu.Unlock()
		<-ch
		r.mu.Lock()
		s := r.known[tld]
		r.mu.Unlock()
		return s, nil
	}
	ch := make(chan struct{})
	r.wait[tld] = ch
	r.mu.Unlock()

	// We're the leader for this TLD: do the IANA lookup with bounded
	// retries on transient failures / throttles.
	server, err := r.lookupIANA(tld)

	r.mu.Lock()
	if server != "" {
		r.known[tld] = server
	}
	delete(r.wait, tld)
	r.mu.Unlock()
	close(ch)

	return server, err
}

// lookupIANA queries whois.iana.org for tld, retrying on transient errors
// and on bodies that look like throttle notices. Returns the authoritative
// server name from the first successful referral.
func (r *resolver) lookupIANA(tld string) (string, error) {
	backoff := time.Second
	var lastErr error
	for attempt := 0; attempt < resolveAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(backoff)
			backoff *= 3
		}
		resp, err := query(ianaServer, tld)
		if err != nil {
			lastErr = err
			continue
		}
		if isThrottleBody(resp) {
			lastErr = fmt.Errorf("iana throttled")
			continue
		}
		if server := parseReferral(resp); server != "" {
			return server, nil
		}
		// Real "no whois server for this TLD" response — stop retrying.
		return "", fmt.Errorf("no whois server for tld %q", tld)
	}
	return "", lastErr
}

// isThrottleBody is a tiny duplicate of the parent package's classifier
// kept local to avoid pulling in any non-public symbols. The fetcher only
// needs to recognize IANA's throttle text and a couple of common variants.
func isThrottleBody(s string) bool {
	l := strings.ToLower(s)
	for _, p := range []string{"rate limit", "queries per", "too many", "exceeded", "please try again", "try again later", "throttle"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func query(server, q string) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, whoisPort), dialTO)
	if err != nil {
		return "", fmt.Errorf("dial %s: %w", server, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dialTO))
	if _, err := fmt.Fprintf(conn, "%s\r\n", q); err != nil {
		return "", fmt.Errorf("write %s: %w", server, err)
	}
	data, err := io.ReadAll(conn)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", server, err)
	}
	return string(data), nil
}

func parseReferral(resp string) string {
	for _, line := range strings.Split(resp, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		for _, prefix := range []string{"refer:", "whois:", "registrar whois server:", "whois server:"} {
			if strings.HasPrefix(lower, prefix) {
				return strings.TrimSpace(line[len(prefix):])
			}
		}
	}
	return ""
}

func readList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, s.Err()
}
