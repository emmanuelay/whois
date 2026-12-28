package whois

import (
	"bufio"
	"errors"
	"net"
	"slices"
	"testing"
)

// recordingServer answers every query with reply, and returns its address and a
// function that lists the queries so far.
func recordingServer(t *testing.T, reply string) (addr string, queries func() []string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	asked := make(chan string, 10)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadString('\n')
			asked <- line
			_, _ = conn.Write([]byte(reply))
			conn.Close()
		}
	}()
	return l.Addr().String(), func() (got []string) {
		for len(asked) > 0 {
			got = append(got, <-asked)
		}
		return got
	}
}

func TestWithServer(t *testing.T) {
	// The referral must not be followed.
	const record = "Domain Name: example.test\nRegistrar: Example Inc\nRegistrar WHOIS Server: 127.0.0.1\nCreation Date: 2001-01-01T00:00:00Z\n"
	addr, queries := recordingServer(t, record)

	result, err := Lookup(t.Context(), "Example.test", WithServer("ignored.test"), WithServer(addr))
	if err != nil {
		t.Fatal(err)
	}
	if result.Source != SourceWHOIS || result.Info.Registrar == nil || result.Info.Registrar.Name != "Example Inc" {
		t.Errorf("got %+v from %s", result.Info, result.Source)
	}
	if body, err := Retrieve(t.Context(), "example.test", WithServer(addr)); body != record || err != nil {
		t.Errorf("Retrieve = %q, %v", body, err)
	}
	if got := queries(); !slices.Equal(got, []string{"example.test\r\n", "example.test\r\n"}) {
		t.Errorf("queries = %q", got)
	}

	addr, _ = recordingServer(t, "Domain not found.\n")
	if _, err := Lookup(t.Context(), "example.test", WithServer(addr)); !errors.Is(err, ErrNotFound) {
		t.Errorf("not found: error = %v", err)
	}
	if _, err := Lookup(t.Context(), "example.test", WithServer("http://example.test")); !errors.Is(err, ErrInvalidServer) {
		t.Errorf("invalid server: error = %v", err)
	}
}

func TestQuery(t *testing.T) {
	const reply = "not found\n" // not an error here
	addr, queries := recordingServer(t, reply)
	got, err := Query(t.Context(), addr, "-i origin AS64500")
	if got != reply || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
	if got := queries(); !slices.Equal(got, []string{"-i origin AS64500\r\n"}) {
		t.Errorf("queries = %q", got)
	}
	if _, err := Query(t.Context(), "", "x"); !errors.Is(err, ErrInvalidServer) {
		t.Errorf("no server: error = %v", err)
	}
}

func TestSplitServer(t *testing.T) {
	for in, want := range map[string]string{
		"whois.example.com":      "whois.example.com:43",
		"whois.example.com:4343": "whois.example.com:4343",
		"localhost":              "localhost:43",
		"192.0.2.1":              "192.0.2.1:43",
		"2001:db8::1":            "[2001:db8::1]:43",
		"[2001:db8::1]":          "[2001:db8::1]:43",
		"[2001:db8::1]:4343":     "[2001:db8::1]:4343",
		"":                       "",
		":43":                    "",
		"example.com:":           "",
		"example.com:0":          "",
		"example.com:whois":      "",
		"example.com:65536":      "",
		"example.com/":           "",
		"not a host":             "",
	} {
		host, port, err := splitServer(in)
		got := ""
		if err == nil {
			got = net.JoinHostPort(host, port)
		} else if !errors.Is(err, ErrInvalidServer) {
			t.Errorf("%q: error = %v", in, err)
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
