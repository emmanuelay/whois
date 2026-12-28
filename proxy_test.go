package whois

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// startProxy runs handle for each connection to a local listener.
func startProxy(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	return l.Addr().String()
}

// answerWhois plays the whois server that the proxy connected to.
func answerWhois(r *bufio.Reader, w io.Writer, target string) {
	q, err := r.ReadString('\n')
	if err == nil {
		io.WriteString(w, target+" was asked "+q)
	}
}

// socksProxy speaks just enough SOCKS5. It wants user:secret if auth is set.
func socksProxy(auth bool) func(net.Conn) {
	return func(conn net.Conn) {
		r := bufio.NewReader(conn)
		read := func(n int) []byte {
			b := make([]byte, n)
			io.ReadFull(r, b)
			return b
		}
		read(int(read(2)[1])) // version, methods
		if auth {
			conn.Write([]byte{5, 2})
			user := string(read(int(read(2)[1])))
			password := string(read(int(read(1)[0])))
			if user != "user" || password != "secret" {
				conn.Write([]byte{1, 1})
				return
			}
			conn.Write([]byte{1, 0})
		} else {
			conn.Write([]byte{5, 0})
		}
		if head := read(4); head[3] != 3 { // 3: a host name, not yet resolved
			conn.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		host := string(read(int(read(1)[0])))
		port := binary.BigEndian.Uint16(read(2))
		conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		answerWhois(r, conn, net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
}

func connectProxy(wantAuth string, status string) func(net.Conn) {
	return func(conn net.Conn) {
		r := bufio.NewReader(conn)
		req, err := http.ReadRequest(r)
		if err != nil || req.Method != http.MethodConnect || req.Header.Get("Proxy-Authorization") != wantAuth {
			io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			return
		}
		io.WriteString(conn, "HTTP/1.1 "+status+"\r\n\r\n")
		answerWhois(r, conn, req.Host)
	}
}

func TestWhoisThroughProxy(t *testing.T) {
	const good = "whois.example.test:43 was asked example.test\r\n"
	tests := []struct {
		name, scheme string
		handle       func(net.Conn)
		wantErr      error
	}{
		{"socks5", "socks5://", socksProxy(false), nil},
		{"socks5h with a password", "socks5h://user:secret@", socksProxy(true), nil},
		{"socks5 with a wrong password", "socks5://user:wrong@", socksProxy(true), ErrDial},
		{"http", "http://", connectProxy("", "200 OK"), nil},
		{"http with a password", "http://user:secret@", connectProxy("Basic dXNlcjpzZWNyZXQ=", "200 OK"), nil},
		{"http with a wrong password", "http://user:wrong@", connectProxy("Basic dXNlcjpzZWNyZXQ=", "200 OK"), ErrDial},
		{"http refusing port 43", "http://", connectProxy("", "403 Forbidden"), ErrDial},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, done, err := withProxy(t.Context(), tt.scheme+startProxy(t, tt.handle))
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			got, err := query(ctx, "whois.example.test", "example.test")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || strings.Contains(err.Error(), "wrong") {
					t.Errorf("error = %v, want %v without the password", err, tt.wantErr)
				}
			} else if err != nil || got != good {
				t.Errorf("got %q, %v; want %q", got, err, good)
			}
		})
	}
}

func TestProxyHandshakeStopsWithContext(t *testing.T) {
	silent := startProxy(t, func(conn net.Conn) { io.Copy(io.Discard, conn) })
	for _, scheme := range []string{"socks5://", "http://", "https://"} {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		ctx, done, err := withProxy(ctx, scheme+silent)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		start := time.Now()
		if _, err := query(ctx, "whois.example.test", "example.test"); !errors.Is(err, ErrTimeout) {
			t.Errorf("%s: error = %v, want %v", scheme, err, ErrTimeout)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: took %v", scheme, took)
		}
	}
}

func TestRDAPThroughProxy(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "asked for "+r.URL.String())
	}))
	defer proxy.Close()
	ctx, done, err := withProxy(t.Context(), proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	const u = "http://rdap.example.test/domain/example.test"
	if _, body, err := rdapGet(ctx, u); err != nil || string(body) != "asked for "+u {
		t.Errorf("got %q, %v", body, err)
	}
}

// A lookup must not connect directly if the proxy is unusable.
func TestLookupWithBadProxy(t *testing.T) {
	refused := startProxy(t, func(net.Conn) {})
	tests := []struct {
		proxy string
		want  error
	}{
		{"", ErrInvalidProxy},
		{"127.0.0.1:1080", ErrInvalidProxy},
		{"ftp://127.0.0.1", ErrInvalidProxy},
		{"socks5://", ErrInvalidProxy},
		{"http://user:secret@bad host", ErrInvalidProxy},
		{"socks5://user:secret@" + refused, ErrDial},
		{"http://user:secret@" + refused, ErrDial},
	}
	for _, tt := range tests {
		_, lookupErr := Lookup(t.Context(), "example.com", WithProxy(tt.proxy))
		_, retrieveErr := Retrieve(t.Context(), "example.com", WithProxy(tt.proxy))
		for _, err := range []error{lookupErr, retrieveErr} {
			if !errors.Is(err, tt.want) || strings.Contains(err.Error(), "secret") {
				t.Errorf("%q: error = %v, want %v without the password", tt.proxy, err, tt.want)
			}
		}
	}
}
