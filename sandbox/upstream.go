package sandbox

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
	"strconv"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// DialFunc dials a target address; the egress policy uses one so a task proxy
// can hand every allowed connection to an operator-configured egress proxy
// instead of dialling from the host.
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// NewUpstreamDialer builds a dialer that opens every connection through the
// given proxy URL (http, https, socks5 or socks5h). The egress policy still
// checks and pins the target first; only the last hop changes.
func NewUpstreamDialer(rawURL string) (DialFunc, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid upstream proxy %q: %w", rawURL, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid upstream proxy %q: no host", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if u.User != nil {
			pass, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pass}
		}
		d, err := xproxy.SOCKS5("tcp", u.Host, auth, xproxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("upstream proxy: %w", err)
		}
		cd, ok := d.(xproxy.ContextDialer)
		if !ok {
			return nil, errors.New("upstream proxy: socks5 dialer has no context support")
		}
		return cd.DialContext, nil
	case "http", "https":
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialThroughHTTPProxy(ctx, u, addr)
		}, nil
	default:
		return nil, fmt.Errorf("invalid upstream proxy %q: unsupported scheme", rawURL)
	}
}

func dialThroughHTTPProxy(ctx context.Context, u *url.URL, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy: cannot connect: %w", err)
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if u.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, errors.New("upstream proxy: TLS handshake failed")
		}
		conn = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		pass, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, errors.New("upstream proxy: CONNECT failed")
	}
	// Read the header byte by byte so nothing of the tunnel is consumed here.
	br := bufio.NewReaderSize(oneByteConn{conn}, 1)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, errors.New("upstream proxy: CONNECT failed")
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, errors.New("upstream proxy: CONNECT refused with status " + strconv.Itoa(resp.StatusCode))
	}
	return conn, nil
}

type oneByteConn struct{ net.Conn }

func (o oneByteConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.Conn.Read(p[:1])
}
