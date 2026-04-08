package whois

import (
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	ianaWhoisServer = "whois.iana.org"
	whoisPort       = "43"
	defaultTimeout  = 10 * time.Second
)

// maxReferralHops bounds how many referral redirects Retrieve will follow
// before returning whatever the last server replied with.
const maxReferralHops = 5

// Retrieve queries the authoritative whois server for the given domain and
// returns the full, unprocessed whois response from the deepest server in
// the referral chain (typically the registrar).
func Retrieve(domain string) (string, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return "", fmt.Errorf("whois: empty domain")
	}
	idx := strings.LastIndex(domain, ".")
	if idx < 0 || idx == len(domain)-1 {
		return "", fmt.Errorf("whois: invalid domain %q", domain)
	}

	// Step 1: ask IANA which whois server is authoritative for the TLD.
	tld := domain[idx+1:]
	ianaResp, err := query(ianaWhoisServer, tld)
	if err != nil {
		return "", err
	}
	server := parseReferral(ianaResp)
	if server == "" {
		// No referral from IANA — return its raw response as-is.
		return ianaResp, nil
	}

	// Step 2: follow referrals (registry → registrar → ...) and return
	// the deepest response.
	visited := map[string]bool{}
	var resp string
	for hop := 0; hop < maxReferralHops; hop++ {
		if visited[server] {
			break
		}
		visited[server] = true

		next, err := query(server, domain)
		if err != nil {
			if resp != "" {
				// Return the last successful response rather than failing.
				return resp, nil
			}
			return "", err
		}
		resp = next

		refer := parseReferral(resp)
		if refer == "" || refer == server {
			break
		}
		server = refer
	}
	if IsThrottled(resp) {
		return resp, ErrThrottled
	}
	return resp, nil
}

func query(server, domain string) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, whoisPort), defaultTimeout)
	if err != nil {
		return "", fmt.Errorf("whois: dial %s: %w", server, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(defaultTimeout))

	if _, err := fmt.Fprintf(conn, "%s\r\n", domain); err != nil {
		return "", fmt.Errorf("whois: write %s: %w", server, err)
	}

	data, err := io.ReadAll(conn)
	if err != nil {
		return "", fmt.Errorf("whois: read %s: %w", server, err)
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
