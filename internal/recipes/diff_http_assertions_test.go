package recipes

import (
	"context"
	cryptotls "crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExecuteDiffHTTP_Assertions(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy","version":"2.1.0"}`))
	}))
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	deps := Dependencies{
		HTTP: &http_ping.Config{Timeout: 3 * time.Second, TLSConfig: &cryptotls.Config{RootCAs: pool}},
		TLS:  &tls.Config{Timeout: 3 * time.Second, RootCAs: pool},
	}

	t.Run("passing assertions", func(t *testing.T) {
		t.Parallel()
		res, err := ExecuteDiffHTTP(context.Background(), deps, &DiffHTTPParams{
			URL:        srv.URL,
			Count:      2,
			Assertions: &http_ping.HTTPAssertions{ExpectedStatus: "200", MinTLSDays: 1, BodyContains: "healthy", BodyRegex: `"version":"2\.[0-9]+\.0"`},
		})
		require.NoError(t, err)
		assert.Equal(t, StatusOK, res.Status)
		data := res.Data.(DiffHTTPData)
		require.Len(t, data.Endpoints, 1)
		assert.Equal(t, StatusOK, data.Endpoints[0].Status)
	})

	t.Run("unexpected status fails with detail", func(t *testing.T) {
		t.Parallel()
		res, err := ExecuteDiffHTTP(context.Background(), deps, &DiffHTTPParams{
			URL:        srv.URL,
			Count:      1,
			Assertions: &http_ping.HTTPAssertions{ExpectedStatus: "204"},
		})
		require.NoError(t, err)
		assert.Equal(t, StatusFAIL, res.Status)
		data := res.Data.(DiffHTTPData)
		require.Len(t, data.Endpoints, 1)
		assert.Equal(t, StatusFAIL, data.Endpoints[0].Status)
		assert.Contains(t, data.Endpoints[0].Detail, "status 200 did not match 204")
	})

	t.Run("missing body text fails with detail", func(t *testing.T) {
		t.Parallel()
		res, err := ExecuteDiffHTTP(context.Background(), deps, &DiffHTTPParams{
			URL:        srv.URL,
			Count:      1,
			Assertions: &http_ping.HTTPAssertions{BodyContains: "missing-token"},
		})
		require.NoError(t, err)
		assert.Equal(t, StatusFAIL, res.Status)
		data := res.Data.(DiffHTTPData)
		require.Len(t, data.Endpoints, 1)
		assert.Equal(t, StatusFAIL, data.Endpoints[0].Status)
		assert.Contains(t, data.Endpoints[0].Detail, `missing "missing-token"`)
	})

	t.Run("min tls days fails with detail", func(t *testing.T) {
		t.Parallel()
		daysRemaining := int(time.Until(srv.Certificate().NotAfter).Hours() / 24)
		res, err := ExecuteDiffHTTP(context.Background(), deps, &DiffHTTPParams{
			URL:        srv.URL,
			Count:      1,
			Assertions: &http_ping.HTTPAssertions{MinTLSDays: daysRemaining + 30},
		})
		require.NoError(t, err)
		assert.Equal(t, StatusFAIL, res.Status)
		data := res.Data.(DiffHTTPData)
		require.Len(t, data.Endpoints, 1)
		assert.Equal(t, StatusFAIL, data.Endpoints[0].Status)
		assert.Contains(t, data.Endpoints[0].Detail, "TLS certificate expires in")
	})

	t.Run("invalid assertions fail fast", func(t *testing.T) {
		t.Parallel()
		res, err := ExecuteDiffHTTP(context.Background(), deps, &DiffHTTPParams{
			URL:        srv.URL,
			Assertions: &http_ping.HTTPAssertions{BodyRegex: "[unclosed"},
		})
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Contains(t, err.Error(), "invalid assertions")
	})
}
