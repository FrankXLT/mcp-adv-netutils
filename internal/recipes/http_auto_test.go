package recipes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"regexp"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	netutilsTLS "github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testAutoDeps(t *testing.T, srv *httptest.Server) Dependencies {
	t.Helper()
	var cert *x509.Certificate
	if srv != nil && srv.TLS != nil {
		cert = srv.Certificate()
	}
	return testAutoDepsWithCA(t, cert)
}

func testAutoDepsWithCA(t *testing.T, rootCert *x509.Certificate) Dependencies {
	t.Helper()
	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)
	var tlsCfg *tls.Config
	if rootCert != nil {
		pool := x509.NewCertPool()
		pool.AddCert(rootCert)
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
	assert.True(t, shouldRunAutoScheme(&DiffHTTPParams{URL: "example.com", Assertions: &http_ping.HTTPAssertions{MinTLSDays: 20}}))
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
		assert.Equal(t, []string{"Endpoint", "Verdict", "Phases", "Total", "Cert"}, res.Card.Headers)
		require.Len(t, res.Card.Rows, 2)
		assert.Regexp(t, regexp.MustCompile(`^\d+/\d+/-/\d+$`), res.Card.Rows[0].Cells[2])
		assert.Regexp(t, regexp.MustCompile(`^\d+ms$`), res.Card.Rows[0].Cells[3])
		assert.Equal(t, "n/a", res.Card.Rows[0].Cells[4])
		assert.Regexp(t, regexp.MustCompile(`^\d+/\d+/\d+/\d+$`), res.Card.Rows[1].Cells[2])
		assert.Regexp(t, regexp.MustCompile(`^\d+ms$`), res.Card.Rows[1].Cells[3])
		assert.Regexp(t, regexp.MustCompile(`^valid \(\d+d\)$`), res.Card.Rows[1].Cells[4])
		assertSuppressVisualsRich(t, res.Card)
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

func TestExecuteDiffHTTP_TableAndSuppressVisuals(t *testing.T) {
	t.Parallel()

	httpPlain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(httpPlain.Close)

	srv30, root30 := newTestCertHTTPSServer(t, 30*24*time.Hour+12*time.Hour)
	res, err := ExecuteDiffHTTP(context.Background(), testAutoDepsWithCA(t, root30), &DiffHTTPParams{
		URL: srv30.URL, CompareURLs: []string{httpPlain.URL}, Count: 1,
	})
	require.NoError(t, err)
	assert.Equal(t, StatusOK, res.Status)
	assert.Equal(t, []string{"Endpoint", "Verdict", "Phases", "Total", "Cert"}, res.Card.Headers)
	require.Len(t, res.Card.Rows, 2)
	assert.Contains(t, res.Card.Rows[0].Cells[1], "200 OK")
	assert.Regexp(t, regexp.MustCompile(`^\d+/\d+/\d+/\d+$`), res.Card.Rows[0].Cells[2])
	assert.Regexp(t, regexp.MustCompile(`^\d+ms$`), res.Card.Rows[0].Cells[3])
	assert.Equal(t, "valid (30d)", res.Card.Rows[0].Cells[4])
	assert.Equal(t, "200 OK", res.Card.Rows[1].Cells[1])
	assert.Regexp(t, regexp.MustCompile(`^\d+/\d+/-/\d+$`), res.Card.Rows[1].Cells[2])
	assert.Regexp(t, regexp.MustCompile(`^\d+ms$`), res.Card.Rows[1].Cells[3])
	assert.Equal(t, "n/a", res.Card.Rows[1].Cells[4])
	assertSuppressVisualsRich(t, res.Card)
}

func TestExecuteAutoHTTP_TLSExpiryFloor(t *testing.T) {
	t.Parallel()

	t.Run("30-day valid cert with redirect reports OK and zero HTTPS Issue", func(t *testing.T) {
		t.Parallel()
		srv30, root30 := newTestCertHTTPSServer(t, 30*24*time.Hour+12*time.Hour)
		redir := newRedirectServer(t, srv30.URL)
		res := executeAutoHTTPPair(context.Background(), testAutoDepsWithCA(t, root30), "valid30.example", "", redir.URL, srv30.URL, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusOK, res.Status)
		require.Equal(t, StatusOK, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "Redirect Verified", data.Verdict)
		assert.NotContains(t, res.Card.Summary, "HTTPS Issue")
		assert.Equal(t, StatusOK, data.Endpoints[1].Status)
		assert.Empty(t, data.Endpoints[1].Detail)
		assert.Equal(t, "valid (30d)", res.Card.Rows[1].Cells[4])
		assertSuppressVisualsRich(t, res.Card)
	})

	t.Run("14-day valid cert on auto HTTP+HTTPS warns as Cert Expiring Soon", func(t *testing.T) {
		t.Parallel()
		srv14, root14 := newTestCertHTTPSServer(t, 14*24*time.Hour+12*time.Hour)
		redir := newRedirectServer(t, srv14.URL)
		res := executeAutoHTTPPair(context.Background(), testAutoDepsWithCA(t, root14), "exp14.example", "", redir.URL, srv14.URL, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusWARN, res.Status)
		require.Equal(t, StatusWARN, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "Cert Expiring Soon", data.Verdict)
		assert.Contains(t, res.Card.Summary, "TLS certificate expires in 14d")
		assert.NotContains(t, res.Card.Summary, "HTTPS Issue")
		assert.NotContains(t, res.Card.Summary, "HTTPS check reported 200 OK")
		assert.Equal(t, StatusWARN, data.Endpoints[1].Status)
		assert.Equal(t, "Cert Expiring Soon", data.Endpoints[1].StatusText)
		assert.Contains(t, data.Endpoints[1].Detail, "TLS certificate expires in 14d")
		assert.Equal(t, "Cert Expiring Soon", res.Card.Rows[1].Cells[1])
		assert.Equal(t, "expiring (14d)", res.Card.Rows[1].Cells[4])
		assertSuppressVisualsRich(t, res.Card)
	})

	t.Run("10-day valid cert on ExecuteDiffHTTP warns as Cert Expiring Soon", func(t *testing.T) {
		t.Parallel()
		srv10, root10 := newTestCertHTTPSServer(t, 10*24*time.Hour+12*time.Hour)
		res, err := ExecuteDiffHTTP(context.Background(), testAutoDepsWithCA(t, root10), &DiffHTTPParams{URL: srv10.URL, Count: 1})
		require.NoError(t, err)
		require.Equal(t, StatusWARN, res.Status)
		require.Equal(t, StatusWARN, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		require.Len(t, data.Endpoints, 1)
		assert.Equal(t, StatusWARN, data.Endpoints[0].Status)
		assert.Equal(t, "Cert Expiring Soon", data.Endpoints[0].StatusText)
		assert.Contains(t, data.Endpoints[0].Detail, "TLS certificate expires in 10d")
		assert.NotContains(t, data.Endpoints[0].Detail, "HTTPS Issue")
		assert.NotContains(t, data.Endpoints[0].Detail, "HTTPS check reported 200 OK")
		assert.NotContains(t, res.Card.Summary, "HTTPS Issue")
		assert.NotContains(t, res.Card.Summary, "HTTPS check reported 200 OK")
		assert.Equal(t, "Cert Expiring Soon", res.Card.Rows[0].Cells[1])
		assert.Equal(t, "expiring (10d)", res.Card.Rows[0].Cells[4])
		assertSuppressVisualsRich(t, res.Card)
	})

	t.Run("explicit MinTLSDays 20 on auto HTTP+HTTPS with 16-day cert warns", func(t *testing.T) {
		t.Parallel()
		srv16, root16 := newTestCertHTTPSServer(t, 16*24*time.Hour+12*time.Hour)
		redir := newRedirectServer(t, srv16.URL)
		params := &DiffHTTPParams{AutoScheme: true, Assertions: &http_ping.HTTPAssertions{MinTLSDays: 20}}
		res := executeAutoHTTPPair(context.Background(), testAutoDepsWithCA(t, root16), "min20.example", "", redir.URL, srv16.URL, params, time.Now())
		require.Equal(t, StatusWARN, res.Status)
		require.Equal(t, StatusWARN, res.Card.Status)
		data := res.Data.(DiffHTTPData)
		assert.Equal(t, "Cert Expiring Soon", data.Verdict)
		assert.Contains(t, res.Card.Summary, "TLS certificate expires in 16d")
		assert.NotContains(t, res.Card.Summary, "HTTPS Issue")
		assert.NotContains(t, res.Card.Summary, "HTTPS check reported 200 OK")
		assert.Equal(t, StatusWARN, data.Endpoints[1].Status)
		assert.Equal(t, "Cert Expiring Soon", data.Endpoints[1].StatusText)
		assert.Contains(t, data.Endpoints[1].Detail, "TLS certificate expires in 16d")
		assert.Equal(t, "Cert Expiring Soon", res.Card.Rows[1].Cells[1])
		assert.Equal(t, "expiring (16d)", res.Card.Rows[1].Cells[4])
		assertSuppressVisualsRich(t, res.Card)
	})

	t.Run("expired less than 24h ago (ExpiresInDays 0) fails as Certificate Expired", func(t *testing.T) {
		t.Parallel()
		srvExpired, rootExpired := newTestCertHTTPSServer(t, -30*time.Minute)
		redir := newRedirectServer(t, srvExpired.URL)

		autoRes := executeAutoHTTPPair(context.Background(), testAutoDepsWithCA(t, rootExpired), "expired24h.example", "", redir.URL, srvExpired.URL, &DiffHTTPParams{AutoScheme: true}, time.Now())
		require.Equal(t, StatusFAIL, autoRes.Status)
		require.Equal(t, StatusFAIL, autoRes.Card.Status)
		autoData := autoRes.Data.(DiffHTTPData)
		assert.Equal(t, "Certificate Expired", autoData.Verdict)
		require.Len(t, autoData.Endpoints, 2)
		assert.Equal(t, StatusFAIL, autoData.Endpoints[1].Status)
		assert.True(t, autoData.Endpoints[1].IsExpired)
		require.NotNil(t, autoData.Endpoints[1].ExpiresDays)
		assert.Equal(t, 0, *autoData.Endpoints[1].ExpiresDays)
		assert.Equal(t, "Certificate Expired", autoData.Endpoints[1].StatusText)
		assert.NotContains(t, autoData.Endpoints[1].Detail, "TLS certificate expires in")
		assert.Equal(t, "Certificate Expired", autoRes.Card.Rows[1].Cells[1])
		assert.Equal(t, "expired", autoRes.Card.Rows[1].Cells[4])
		assertSuppressVisualsRich(t, autoRes.Card)

		diffRes, err := ExecuteDiffHTTP(context.Background(), testAutoDepsWithCA(t, rootExpired), &DiffHTTPParams{URL: srvExpired.URL, Count: 1})
		require.NoError(t, err)
		require.Equal(t, StatusFAIL, diffRes.Status)
		require.Equal(t, StatusFAIL, diffRes.Card.Status)
		diffData := diffRes.Data.(DiffHTTPData)
		require.Len(t, diffData.Endpoints, 1)
		assert.Equal(t, StatusFAIL, diffData.Endpoints[0].Status)
		assert.True(t, diffData.Endpoints[0].IsExpired)
		require.NotNil(t, diffData.Endpoints[0].ExpiresDays)
		assert.Equal(t, 0, *diffData.Endpoints[0].ExpiresDays)
		assert.Equal(t, "Certificate Expired", diffData.Endpoints[0].StatusText)
		assert.Equal(t, "Certificate Expired", diffRes.Card.Rows[0].Cells[1])
		assert.Equal(t, "expired", diffRes.Card.Rows[0].Cells[4])
		assertSuppressVisualsRich(t, diffRes.Card)

		zeroDays := 0
		chainInvalid := false
		failedAssertion := false
		ep := &DiffHTTPEndpoint{IsExpired: true, ExpiresDays: &zeroDays, ChainValid: &chainInvalid}
		assert.False(t, isTLSExpiringSoon(ep, 14))
		assert.Equal(t, "expired", formatCertCell(ep, 14))
		assert.Equal(t, "Certificate Expired", formatHTTPSStatusText(ep, 14))
		assert.Equal(t, "Certificate Expired", classifyHTTPSErrorVerdict(ep, 14))
		assert.Equal(t, "Certificate Expired", formatProbeEndpointVerdict(ep, &failedAssertion, 14))
	})
}

func assertSuppressVisualsRich(t *testing.T, card *ascii.ReportCard) {
	t.Helper()
	require.NotNil(t, card)
	assert.True(t, card.SuppressVisuals)
	rendered, err := ascii.Render(card, ascii.StyleRich)
	require.NoError(t, err)
	for _, forbidden := range []string{"Trend:", "Health:", "Load:", "Legend:"} {
		assert.NotContains(t, rendered, forbidden)
	}
}

func newRedirectServer(t *testing.T, targetURL string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetURL, http.StatusMovedPermanently)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestCertHTTPSServer(t *testing.T, validity time.Duration) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leafCert, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey, Leaf: leafCert}},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, caCert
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
