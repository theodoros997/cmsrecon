package httpclient

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/theodoros997/cmsrecon/internal/cli"
)

func TestAcceptsTLS(t *testing.T) {
	serve := func(cfg *tls.Config) *url.URL {
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.TLS = cfg
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)
		return u
	}
	accepted := func(u *url.URL, proxy *url.URL) (out []bool) {
		c, err := New(&cli.ScanOptions{Target: u, Threads: 1, Timeout: 5 * time.Second, Proxy: proxy})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range WeakTLSProbes() {
			out = append(out, c.AcceptsTLS(context.Background(), u, p) != "")
		}
		return out
	}
	old := serve(&tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: []uint16{
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}})
	for i, ok := range accepted(old, nil) {
		if !ok {
			t.Errorf("an old server: %s not seen", WeakTLSProbes()[i].Name)
		}
	}
	modern := serve(&tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}})
	for i, ok := range accepted(modern, nil) {
		if ok {
			t.Errorf("a modern server: %s reported", WeakTLSProbes()[i].Name)
		}
	}
	// Never around a proxy.
	proxy, _ := url.Parse("http://127.0.0.1:1")
	for i, ok := range accepted(old, proxy) {
		if ok {
			t.Errorf("behind a proxy: %s was tested directly", WeakTLSProbes()[i].Name)
		}
	}
}
