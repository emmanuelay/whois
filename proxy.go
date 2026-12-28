package whois

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

// ErrInvalidProxy — the URL given to WithProxy can't be used.
var ErrInvalidProxy = errors.New("whois: invalid proxy")

// WithProxy sends all WHOIS and RDAP traffic of a lookup through a proxy. The
// URL is of the form scheme://[user:password@]host[:port], where scheme is
// socks5, socks5h, http or https. If the proxy fails, the lookup fails: it
// never connects directly instead.
//
// Server names are resolved by the proxy, with every scheme. WHOIS uses port
// 43, which many HTTP proxies refuse.
//
// The DNS query made by WithForSale does not go through the proxy.
//
// Without this option, RDAP uses the proxy set in the environment (HTTPS_PROXY)
// if there is one, and WHOIS connects directly.
func WithProxy(proxyURL string) Option {
	return Option{proxy: &proxyURL}
}

// network is how a lookup reaches servers. The zero value connects directly.
type network struct {
	dial func(ctx context.Context, addr string) (net.Conn, error)
	http *http.Client
}

type networkKey struct{}

// networkFrom returns the network set by withProxy, or the default.
func networkFrom(ctx context.Context) network {
	if n, ok := ctx.Value(networkKey{}).(network); ok {
		return n
	}
	return network{
		dial: func(ctx context.Context, addr string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", addr)
		},
		http: rdapHTTPClient,
	}
}

// withProxy returns a context whose lookups use the proxy. Call done after the
// last one.
func withProxy(ctx context.Context, proxyURL string) (_ context.Context, done func(), err error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		// The parse error repeats the URL, which may hold a password.
		return nil, nil, fmt.Errorf("%w: malformed url", ErrInvalidProxy)
	}
	if u.Hostname() == "" {
		return nil, nil, fmt.Errorf("%w: %q has no host", ErrInvalidProxy, u.Redacted())
	}

	var n network
	switch u.Scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if u.User != nil {
			password, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: password}
		}
		socks, err := proxy.SOCKS5("tcp", proxyAddr(u, "1080"), auth, new(net.Dialer))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidProxy, err)
		}
		n.dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return socks.(proxy.ContextDialer).DialContext(ctx, "tcp", addr)
		}
	case "http", "https":
		n.dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return dialHTTPProxy(ctx, u, addr)
		}
	default:
		return nil, nil, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidProxy, u.Scheme)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(u)
	n.http = &http.Client{Timeout: defaultTimeout, Transport: transport}
	return context.WithValue(ctx, networkKey{}, n), transport.CloseIdleConnections, nil
}

func proxyAddr(u *url.URL, defaultPort string) string {
	port := u.Port()
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// dialHTTPProxy opens a tunnel to addr with the CONNECT method.
func dialHTTPProxy(ctx context.Context, u *url.URL, addr string) (_ net.Conn, err error) {
	var conn net.Conn
	if u.Scheme == "https" {
		conn, err = new(tls.Dialer).DialContext(ctx, "tcp", proxyAddr(u, "443"))
	} else {
		conn, err = new(net.Dialer).DialContext(ctx, "tcp", proxyAddr(u, "80"))
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	// Unblock the handshake as soon as ctx is done.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		password, _ := u.User.Password()
		credentials := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + password))
		req.Header.Set("Proxy-Authorization", "Basic "+credentials)
	}
	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy: connect to %s: http status %d", addr, resp.StatusCode)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return &bufferedConn{conn, reader}, nil
}

// bufferedConn reads through a buffer, which may already hold data that the
// server sent along with the proxy's reply.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
