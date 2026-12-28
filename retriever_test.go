package whois

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseReferral(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"refer", "refer:        whois.verisign-grs.com\n", "whois.verisign-grs.com"},
		{"whois", "whois: whois.nic.io\n", "whois.nic.io"},
		{"registrar", "Registrar WHOIS Server: whois.markmonitor.com\n", "whois.markmonitor.com"},
		{"none", "no referral here\n", ""},
		{"case-insensitive", "REFER: whois.example.net\n", "whois.example.net"},
		{"url", "Registrar WHOIS Server: http://whois.example.net\r\n", "whois.example.net"},
		{"trailing slash", "Registrar WHOIS Server: whois.example.net/\n", "whois.example.net"},
		{"url with a trailing slash", "whois: HTTPS://whois.example.net/\n", "whois.example.net"},
		{"web page", "whois: https://example.net/whois\n", ""},
		{"web page without scheme", "Registrar WHOIS Server: www.example.net/domains/whois\n", ""},
		{"not a server", "Whois Server: not defined\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseReferral(c.in); got != c.want {
				t.Errorf("parseReferral(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestRetrieveEmptyDomain(t *testing.T) {
	if _, err := Retrieve(t.Context(), ""); err == nil {
		t.Error("expected error for empty domain")
	}
}

func TestRetrieveInvalidDomain(t *testing.T) {
	if _, err := Retrieve(t.Context(), "nodot"); err == nil {
		t.Error("expected error for domain without TLD")
	}
}

func TestRetrieveGoogleCom(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in -short mode")
	}
	resp, err := Retrieve(t.Context(), "google.com")
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	t.Log(resp)
	if !strings.Contains(strings.ToLower(resp), "google.com") {
		t.Errorf("expected response to mention google.com, got: %s", resp)
	}
	if !strings.Contains(strings.ToLower(resp), "registrar") {
		t.Errorf("expected response to include registrar info, got: %s", resp)
	}
}

func TestRetrieveIANAExample(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in -short mode")
	}
	resp, err := Retrieve(t.Context(), "iana.org")
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	if !strings.Contains(strings.ToLower(resp), "iana.org") {
		t.Errorf("expected response to mention iana.org, got: %s", resp)
	}
}

func TestRetrieveNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in -short mode")
	}
	// A domain that is extremely unlikely to be registered.
	resp, err := Retrieve(t.Context(), "this-domain-should-not-exist-zzzqqq-12345.com")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Retrieve: got error %v, want ErrNotFound", err)
	}
	lower := strings.ToLower(resp)
	if !strings.Contains(lower, "no match") && !strings.Contains(lower, "not found") {
		t.Errorf("expected a not-found indication, got: %s", resp)
	}
}

func TestRetrieveReferrals(t *testing.T) {
	const (
		registry  = "Domain Name: example.com\nRegistrar: Example Inc\nRegistrar WHOIS Server: whois.registrar.test\nCreation Date: 2001-01-01T00:00:00Z\n"
		registrar = "Domain Name: example.com\nRegistrar: Example Inc\nCreation Date: 2001-01-01T00:00:00Z\nRegistrant Name: Jane Doe\n"
		notFound  = "Domain not found.\n"
		referral  = "whois: whois.registry.test\n"
	)
	cases := []struct {
		name    string
		domain  string
		replies map[string]string // servers without an entry fail to dial
		want    string
		wantErr error
	}{
		{"registrar record wins", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": registrar}, registrar, nil},
		{"registrar throttled", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": "Rate limit exceeded\n"}, registry, nil},
		{"registrar not found", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": notFound}, registry, nil},
		{"registrar empty", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": ""}, registry, nil},
		{"registrar unrecognised reply", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry, "whois.registrar.test": "Invalid request\n"}, registry, nil},
		{"registrar unreachable", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registry}, registry, nil},
		{"registry not found", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": notFound}, notFound, ErrNotFound},
		{"registry empty", "example.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": ""}, "", ErrEmptyResponse},
		{"registry unreachable", "example.com",
			map[string]string{ianaWhoisServer: referral}, "", ErrDial},
		{"uk fallback", "example.co.uk",
			map[string]string{ianaWhoisServer: "domain: UK\n", "whois.nic.uk": registrar}, registrar, nil},
		{"own registry instead of the tld's", "example.za.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": notFound, "whois.centralnic.com": registrar}, registrar, nil},
		{"own registry is down", "example.za.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": notFound}, "", ErrDial},
		{"name that is also a suffix", "za.com",
			map[string]string{ianaWhoisServer: referral, "whois.registry.test": registrar, "whois.centralnic.com": notFound}, registrar, nil},
		{"own registry without server", "example.nhs.uk",
			map[string]string{"whois.nic.uk": notFound}, "", ErrNoWhoisServer},
		{"no referral or fallback", "example.test",
			map[string]string{ianaWhoisServer: "domain: TEST\n"}, "domain: TEST\n", ErrNoWhoisServer},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := retrieve(t.Context(), c.domain, func(_ context.Context, server, _ string) (string, error) {
				if body, ok := c.replies[server]; ok {
					return body, nil
				}
				return "", ErrDial
			})
			if !errors.Is(err, c.wantErr) {
				t.Errorf("error = %v, want %v", err, c.wantErr)
			}
			if got != c.want {
				t.Errorf("body = %q, want %q", got, c.want)
			}
		})
	}
}

// silentServer accepts connections but never answers.
func silentServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l.Addr().String()
}

func TestQueryKeepsReplyBeforeReset(t *testing.T) {
	const reply = "Domain not found.\n"
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for _, body := range []string{reply, ""} {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Read(make([]byte, 100))
			_, _ = conn.Write([]byte(body))
			time.Sleep(50 * time.Millisecond)    // let the reply arrive first
			_ = conn.(*net.TCPConn).SetLinger(0) // makes Close send a reset
			conn.Close()
		}
	}()

	if got, err := queryAddr(t.Context(), l.Addr().String(), "example.com"); got != reply || err != nil {
		t.Errorf("got %q, %v; want the reply", got, err)
	}
	if _, err := queryAddr(t.Context(), l.Addr().String(), "example.com"); !errors.Is(err, ErrIO) {
		t.Errorf("reset without a reply: error = %v, want ErrIO", err)
	}
}

func TestQueryContext(t *testing.T) {
	addr := silentServer(t)
	start := time.Now()

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err := queryAddr(ctx, addr, "example.com")
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrTimeout) {
		t.Errorf("cancelled: error = %v, want context.Canceled only", err)
	}

	ctx, cancel = context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = queryAddr(ctx, addr, "example.com")
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrTimeout) {
		t.Errorf("deadline: error = %v, want DeadlineExceeded and ErrTimeout", err)
	}

	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v, context was not respected", d)
	}
}

func TestRetrieveSendsPunycode(t *testing.T) {
	const record = "domain: XN--J1AY.XN--P1AI\ncreated: 2009-11-25T08:15:46Z\n"
	var asked []string
	_, err := retrieve(t.Context(), "КЦ.рф", func(_ context.Context, server, q string) (string, error) {
		asked = append(asked, q)
		if server == ianaWhoisServer {
			return "whois: whois.registry.test\n", nil
		}
		return record, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(asked, " "); got != "xn--p1ai xn--j1ay.xn--p1ai" {
		t.Errorf("queries = %q, want punycode", got)
	}
}
