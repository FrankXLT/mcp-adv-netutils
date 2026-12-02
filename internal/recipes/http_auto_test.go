package recipes

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	netutilsTLS "github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testAutoDeps(t *testing.T, srv *httptest.Server) Dependencies {
	t.Helper()
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	var tlsCfg *tls.Config
	if srv != nil && srv.TLS != nil && srv.Certificate() != nil {
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return Dependencies{
		Guard: guard,
		HTTP:  &http_ping.Config{Timeout: 5 * time.Second, Count: 1, Guard: guard, TLSConfig: tlsCfg},
		TLS:   &netutilsTLS.Config{Timeout: 5 * time.Second, Guard: guard, RootCAs: rootCAOrNil(tlsCfg)},
	}
}

func rootCAOrNil(cfg *tls.Config) *x509.CertPool {
	if cfg == nil {
		return nil
	}
	return cfg.RootCAs
}

func closedLocalURL(t *testing.T, scheme string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	_ = ln.Close()
	return fmt.Sprintf("%s://%s", scheme, addr)
}

func TestShouldRunAutoSchemeAndDeriveURLs(t *testing.T) {
	t.Parallel()
	assert.True(t, shouldRunAutoScheme(&DiffHTTPParams{URL: "example.com"}))
	assert.True(t, shouldRunAutoScheme(&DiffHTTPParams{URL: "https://example.com:8443", AutoScheme: true}))
	assert.False(t, shouldRunAutoScheme(&DiffHTTPParams{URL: "https://example.com"}))
	assert.False(t, shouldRunAutoScheme(&DiffHTTPParams{URL: "127.0.0.1:8080/healthz"}))
	assert.False(t, shouldRunAutoScheme(&DiffHTTPParams{URL: "example.com", CompareURLs: []string{"https://example.org"}}))

	hURL, sURL, disp, cPort, err := deriveAutoHTTPURLs("192.168.1.50:8000/status?v=1")
	require.NoError(t, err)
	assert.Equal(t, "http://192.168.1.50:8000/status?v=1", hURL)
	assert.Equal(t, "https://192.168.1.50:8000/status?v=1", sURL)
	assert.Equal(t, "192.168.1.50:8000/status?v=1", disp)
	assert.Equal(t, "8000", cPort)
}

func TestExecuteAutoHTTP_Scenarios(t *testing.T) {
	t.Parallel()

	httpsOK := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(httpsOK.Close)

	httpRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsOK.URL, http.StatusMovedPermanently)
	}))
	t.Cleanup(httpRedirect.Close)

	httpPlain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("cleartext"))
	}))
	t.Cleanup(httpPlain.Close)

	t.Run("redirect verified healthy", func(t *testing.T) {
		t.Parallel()
		res := executeAutoHTTPPair(context.Background(), testAutoDeps(t, httpsOK), "example.com", "", httpRedirect.URL, httpsOK.URL, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusOK, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "Redirect Verified", data.Verdict)
		assert.Equal(t, "HTTP + HTTPS", data.ProtocolSummary)
		require.Len(t, data.Endpoints, 2)
		assert.Equal(t, "301 → HTTPS", data.Endpoints[0].StatusText)
		assert.Contains(t, data.Endpoints[1].StatusText, "200 OK")
	})

	t.Run("missing redirect warning", func(t *testing.T) {
		t.Parallel()
		res := executeAutoHTTPPair(context.Background(), testAutoDeps(t, httpsOK), "example.com", "", httpPlain.URL, httpsOK.URL, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusWARN, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "No HTTPS Redirect", data.Verdict)
		assert.Equal(t, StatusWARN, data.Endpoints[0].Status)
		assert.Equal(t, StatusOK, data.Endpoints[1].Status)
	})

	t.Run("port 80 closed https only healthy", func(t *testing.T) {
		t.Parallel()
		closedHTTP := closedLocalURL(t, "http")
		res := executeAutoHTTPPair(context.Background(), testAutoDeps(t, httpsOK), "example.com", "", closedHTTP, httpsOK.URL, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusOK, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "HTTPS Only", data.Verdict)
		assert.True(t, data.Endpoints[0].PortClosed)
		assert.Equal(t, "Port 80 closed", data.Endpoints[0].StatusText)
		assert.Equal(t, StatusINFO, data.Endpoints[0].Status)
	})

	t.Run("homelab custom port http only healthy", func(t *testing.T) {
		t.Parallel()
		u, err := url.Parse(httpPlain.URL)
		require.NoError(t, err)
		res, err := ExecuteDiffHTTP(context.Background(), testAutoDeps(t, nil), &DiffHTTPParams{URL: u.Host, AutoScheme: true})
		require.NoError(t, err)
		require.Equal(t, StatusOK, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "HTTP Only", data.Verdict)
		assert.Equal(t, StatusOK, data.Endpoints[0].Status)
		assert.True(t, data.Endpoints[1].PortClosed)
		assert.Equal(t, "No HTTPS on port "+u.Port(), data.Endpoints[1].StatusText)
	})

	t.Run("port 443 closed http only healthy", func(t *testing.T) {
		t.Parallel()
		closedHTTPS := closedLocalURL(t, "https")
		res := executeAutoHTTPPair(context.Background(), testAutoDeps(t, nil), "192.168.1.50", "", httpPlain.URL, closedHTTPS, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusOK, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "HTTP Only", data.Verdict)
		assert.True(t, data.Endpoints[1].PortClosed)
		assert.Equal(t, "Port 443 closed", data.Endpoints[1].StatusText)
	})

	t.Run("expired or untrusted tls cert still fails", func(t *testing.T) {
		t.Parallel()
		expiredSrv := newExpiredTLSServer(t)
		defer expiredSrv.Close()
		closedHTTP := closedLocalURL(t, "http")
		res := executeAutoHTTPPair(context.Background(), testAutoDeps(t, nil), "expired.example", "", closedHTTP, expiredSrv.URL, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.NotEqual(t, StatusOK, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		require.NotNil(t, data.Endpoints[1].ChainValid)
		assert.False(t, *data.Endpoints[1].ChainValid)
		assert.False(t, data.Endpoints[1].PortClosed)
	})

	t.Run("broken https redirect when 443 closed fails", func(t *testing.T) {
		t.Parallel()
		closedHTTPS := closedLocalURL(t, "https")
		res := executeAutoHTTPPair(context.Background(), testAutoDeps(t, nil), "broken-redir.example", "", httpRedirect.URL, closedHTTPS, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusFAIL, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "Broken HTTPS Redirect", data.Verdict)
		assert.Equal(t, StatusFAIL, data.Endpoints[1].Status)
	})

	t.Run("https 500 with plain http surfaces 500 in summary", func(t *testing.T) {
		t.Parallel()
		https500 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer https500.Close()
		res := executeAutoHTTPPair(context.Background(), testAutoDeps(t, https500), "err500.example", "", httpPlain.URL, https500.URL, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusFAIL, res.Card.Status)
		assert.Contains(t, res.Card.Summary, "500")
	})

	t.Run("both failed fail", func(t *testing.T) {
		t.Parallel()
		closedHTTP := closedLocalURL(t, "http")
		closedHTTPS := closedLocalURL(t, "https")
		res := executeAutoHTTPPair(context.Background(), testAutoDeps(t, nil), "dead.example", "", closedHTTP, closedHTTPS, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusFAIL, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "Both Failed", data.Verdict)
		assert.Equal(t, StatusFAIL, data.Endpoints[0].Status)
		assert.Equal(t, StatusFAIL, data.Endpoints[1].Status)
	})
}

func newExpiredTLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-72 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	return srv
}
