package httpclient

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"time"
)

// TLSProbe is one TLS handshake that offers only what is being asked about.
type TLSProbe struct {
	Name    string
	Version uint16   // the only version offered
	Suites  []uint16 // the only cipher suites offered
}

// WeakTLSProbes are the old versions and weak cipher suites a server should
// refuse. Go knows no DHE, EXPORT or NULL suites, so those are not covered.
func WeakTLSProbes() []TLSProbe {
	var all []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		all = append(all, s.ID)
	}
	return []TLSProbe{
		{"TLS 1.0", tls.VersionTLS10, all},
		{"TLS 1.1", tls.VersionTLS11, all},
		{"3DES or RC4 cipher suites", tls.VersionTLS12, []uint16{
			tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_RC4_128_SHA,
		}},
		{"cipher suites without forward secrecy (RSA key exchange)", tls.VersionTLS12, []uint16{
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
		}},
	}
}

// CanProbeTLS reports whether TLS can be tested at u: over a proxy the
// handshake would leave the route the user asked for, or test the proxy.
func (c *Client) CanProbeTLS(u *url.URL) bool {
	return u.Scheme == "https" && !c.proxied && c.InScope(u)
}

// AcceptsTLS makes the handshake of p with the host of u and returns the
// cipher suite the server chose, or "" when it did not complete, whether
// the server refused or did not answer. No request is sent over it.
func (c *Client) AcceptsTLS(ctx context.Context, u *url.URL, p TLSProbe) string {
	if !c.CanProbeTLS(u) {
		return ""
	}
	if err := c.acquire(ctx); err != nil {
		return ""
	}
	defer func() { <-c.sem }()
	leave, err := c.pace.enter(ctx)
	if err != nil {
		return ""
	}
	defer leave()

	start := time.Now()
	suite, err := c.handshake(ctx, u, p)
	c.logRequest(start, "TLS", u.Scheme+"://"+u.Host+" ("+p.Name+")", nil, err)
	return suite
}

func (c *Client) handshake(ctx context.Context, u *url.URL, p TLSProbe) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, maxConnectTimeout)
	defer cancel()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	conn, err := c.dial(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{
		ServerName: u.Hostname(), MinVersion: p.Version, MaxVersion: p.Version, CipherSuites: p.Suites,
		InsecureSkipVerify: true, // nothing is sent: only what the server accepts matters
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", err
	}
	return tls.CipherSuiteName(tc.ConnectionState().CipherSuite), nil
}
