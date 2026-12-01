package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startTestTLSDoHServer(t *testing.T, serverNames []string, answerIP string, observedSNI *atomic.Value) (*httptest.Server, *x509.CertPool, string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     serverNames,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if observedSNI != nil && r.TLS != nil {
			observedSNI.Store(r.TLS.ServerName)
		}
		var wireReq []byte
		var readErr error
		if r.Method == http.MethodGet {
			wireReq, readErr = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		} else {
			wireReq, readErr = io.ReadAll(r.Body)
		}
		if readErr != nil {
			http.Error(w, readErr.Error(), http.StatusBadRequest)
			return
		}
		reqMsg := new(dns.Msg)
		if unpackErr := reqMsg.Unpack(wireReq); unpackErr != nil {
			http.Error(w, unpackErr.Error(), http.StatusBadRequest)
			return
		}
		respMsg := new(dns.Msg)
		respMsg.SetReply(reqMsg)
		if len(reqMsg.Question) > 0 {
			respMsg.Answer = append(respMsg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: reqMsg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(answerIP),
			})
		}
		wireResp, packErr := respMsg.Pack()
		if packErr != nil {
			http.Error(w, packErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(wireResp)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	return srv, pool, port
}

func reserveClosedLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	require.NoError(t, ln.Close())
	return port
}

func TestBuiltinDoHBootstrapProfilesAndClientCaching(t *testing.T) {
	t.Parallel()

	cf, ok := builtinDoHProfiles[defaultPrimaryDoHServer]
	require.True(t, ok)
	assert.Equal(t, "cloudflare-dns.com", cf.ServerName)
	assert.Equal(t, []string{"1.1.1.1", "1.0.0.1"}, cf.DirectIPs)
	assert.Equal(t, "443", cf.Port)

	gg, ok := builtinDoHProfiles[defaultFallbackDoHServer]
	require.True(t, ok)
	assert.Equal(t, "dns.google", gg.ServerName)
	assert.Equal(t, []string{"8.8.8.8", "8.8.4.4"}, gg.DirectIPs)
	assert.Equal(t, "443", gg.Port)

	c1, eph1 := getDoHBootstrapClient("1.1.1.1", "443", "cloudflare-dns.com", nil)
	c2, eph2 := getDoHBootstrapClient("1.1.1.1", "443", "cloudflare-dns.com", nil)
	cEmpty, ephEmpty := getDoHBootstrapClient("1.1.1.1", "", "cloudflare-dns.com", nil)
	c3, eph3 := getDoHBootstrapClient("1.0.0.1", "443", "cloudflare-dns.com", nil)
	c4, eph4 := getDoHBootstrapClient("8.8.8.8", "443", "dns.google", nil)

	assert.False(t, eph1)
	assert.False(t, eph2)
	assert.False(t, ephEmpty)
	assert.False(t, eph3)
	assert.False(t, eph4)
	assert.Same(t, c1, c2)
	assert.Same(t, c1, cEmpty)
	assert.NotSame(t, c1, c3)
	assert.NotSame(t, c1, c4)

	tr, ok := c1.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, tr.TLSClientConfig)
	assert.False(t, tr.TLSClientConfig.InsecureSkipVerify)
	assert.Equal(t, "cloudflare-dns.com", tr.TLSClientConfig.ServerName)
	assert.GreaterOrEqual(t, tr.TLSClientConfig.MinVersion, uint16(tls.VersionTLS12))
}

func TestDirectIPDoHBootstrapTLSServerNameVerification(t *testing.T) {
	t.Parallel()

	var observedSNI atomic.Value
	_, pool, srvPort := startTestTLSDoHServer(t, []string{"cloudflare-dns.com"}, "203.0.113.42", &observedSNI)
	closedPort := reserveClosedLoopbackPort(t)
	queryMsg := buildDNSQuestionMsg("example.com", dns.TypeA)

	t.Run("matching_server_name_via_direct_ip_bootstrap", func(t *testing.T) {
		t.Parallel()

		profile := &dohBootstrapProfile{
			URL:        defaultPrimaryDoHServer,
			ServerName: "cloudflare-dns.com",
			DirectIPs:  []string{"127.0.0.1"},
			Port:       srvPort,
			RootCAs:    pool,
		}
		outcome := queryDoHBootstrapProfile(context.Background(), 2*time.Second, queryMsg, profile, nil)
		require.NoError(t, outcome.err)
		require.NotNil(t, outcome.msg)
		require.Len(t, outcome.msg.Answer, 1)
		assert.Equal(t, "203.0.113.42", extractRData(outcome.msg.Answer[0]))
		assert.Equal(t, "https://cloudflare-dns.com/dns-query (via "+net.JoinHostPort("127.0.0.1", srvPort)+")", outcome.resolver)
		assert.Equal(t, "cloudflare-dns.com", observedSNI.Load())
	})

	t.Run("end_to_end_fallback_after_hostname_dial_failure", func(t *testing.T) {
		t.Parallel()

		primaryURL := "https://" + net.JoinHostPort("127.0.0.1", closedPort) + "/dns-query"
		profiles := map[string]dohBootstrapProfile{
			primaryURL: {
				URL:        primaryURL,
				ServerName: "cloudflare-dns.com",
				DirectIPs:  []string{"127.0.0.1"},
				Port:       srvPort,
				RootCAs:    pool,
			},
		}
		guard, err := security.NewTargetGuard([]string{"127.0.0.1/32"}, nil)
		require.NoError(t, err)

		resp, resolver, err := queryRemoteWithProfiles(context.Background(), queryMsg, 2*time.Second, guard, primaryURL, "", profiles)
		require.NoError(t, err)
		require.Len(t, resp.Answer, 1)
		assert.Equal(t, "203.0.113.42", extractRData(resp.Answer[0]))
		assert.Equal(t, primaryURL+" (via "+net.JoinHostPort("127.0.0.1", srvPort)+")", resolver)
	})

	t.Run("validation_dns_failure_triggers_direct_ip_bootstrap", func(t *testing.T) {
		t.Parallel()

		unresolvableURL := "https://nonexistent.invalid/dns-query"
		profiles := map[string]dohBootstrapProfile{
			unresolvableURL: {
				URL:        unresolvableURL,
				ServerName: "cloudflare-dns.com",
				DirectIPs:  []string{"127.0.0.1"},
				Port:       srvPort,
				RootCAs:    pool,
			},
		}
		guard, err := security.NewTargetGuard(nil, nil)
		require.NoError(t, err)

		resp, resolver, err := queryRemoteWithProfiles(context.Background(), queryMsg, 100*time.Millisecond, guard, unresolvableURL, "", profiles)
		require.NoError(t, err)
		require.Len(t, resp.Answer, 1)
		assert.Equal(t, "203.0.113.42", extractRData(resp.Answer[0]))
		assert.Contains(t, resolver, "(via "+net.JoinHostPort("127.0.0.1", srvPort)+")")
	})

	t.Run("mismatched_server_name_fails_tls_verification", func(t *testing.T) {
		t.Parallel()

		profile := &dohBootstrapProfile{
			URL:        defaultPrimaryDoHServer,
			ServerName: "wrong.example.com",
			DirectIPs:  []string{"127.0.0.1"},
			Port:       srvPort,
			RootCAs:    pool,
		}
		outcome := queryDoHBootstrapProfile(context.Background(), 2*time.Second, queryMsg, profile, nil)
		require.Error(t, outcome.err)
		var hostErr x509.HostnameError
		assert.ErrorAs(t, outcome.err, &hostErr)
	})
}

func TestDirectIPDoHBootstrapGuardValidation(t *testing.T) {
	t.Parallel()

	_, pool, srvPort := startTestTLSDoHServer(t, []string{"dns.google"}, "198.51.100.77", nil)
	queryMsg := buildDNSQuestionMsg("example.org", dns.TypeA)

	t.Run("skips_denied_direct_ip_and_uses_allowed_ip", func(t *testing.T) {
		t.Parallel()

		guard, err := security.NewTargetGuard([]string{"127.0.0.1/32"}, []string{"192.0.2.1/32"})
		require.NoError(t, err)

		profile := &dohBootstrapProfile{
			URL:        defaultFallbackDoHServer,
			ServerName: "dns.google",
			DirectIPs:  []string{"192.0.2.1", "127.0.0.1"},
			Port:       srvPort,
			RootCAs:    pool,
		}
		outcome := queryDoHBootstrapProfile(context.Background(), 2*time.Second, queryMsg, profile, guard)
		require.NoError(t, outcome.err)
		require.Len(t, outcome.msg.Answer, 1)
		assert.Equal(t, "198.51.100.77", extractRData(outcome.msg.Answer[0]))
		assert.Equal(t, "https://dns.google/dns-query (via "+net.JoinHostPort("127.0.0.1", srvPort)+")", outcome.resolver)
	})

	t.Run("all_direct_ips_denied_by_guard_does_not_wrap_unreachable", func(t *testing.T) {
		t.Parallel()

		guard, err := security.NewTargetGuard([]string{"10.0.0.0/8"}, nil)
		require.NoError(t, err)

		_, err = ExecuteRemote(context.Background(), DNSQueryParams{
			Domain:     "example.com",
			RecordType: "A",
		}, &QueryConfig{
			Timeout: 100 * time.Millisecond,
			Guard:   guard,
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, security.ErrTargetNotAllowed)
		assert.NotErrorIs(t, err, ErrPublicDoHUnreachable)
	})

	t.Run("permitted_ip_network_error_takes_precedence_over_subsequent_guard_denial", func(t *testing.T) {
		t.Parallel()

		closedPort := reserveClosedLoopbackPort(t)
		guard, err := security.NewTargetGuard([]string{"127.0.0.1/32"}, []string{"192.0.2.1/32"})
		require.NoError(t, err)

		profileURL := "https://" + net.JoinHostPort("127.0.0.1", closedPort) + "/dns-query"
		profile := &dohBootstrapProfile{
			URL:        profileURL,
			ServerName: "cloudflare-dns.com",
			DirectIPs:  []string{"127.0.0.1", "192.0.2.1"},
			Port:       closedPort,
		}
		outcome := queryDoHBootstrapProfile(context.Background(), time.Second, queryMsg, profile, guard)
		require.Error(t, outcome.err)
		assert.False(t, outcome.guardDenied)
		assert.True(t, outcome.usedBuiltin)
		assert.NotErrorIs(t, outcome.err, security.ErrTargetDenied)
		assert.NotErrorIs(t, outcome.err, security.ErrTargetNotAllowed)

		profiles := map[string]dohBootstrapProfile{profileURL: *profile}
		_, _, qErr := queryRemoteWithProfiles(context.Background(), queryMsg, time.Second, guard, profileURL, "", profiles)
		require.Error(t, qErr)
		assert.ErrorIs(t, qErr, ErrPublicDoHUnreachable)
	})
}

func TestPublicDoHUnreachableWrapping(t *testing.T) {
	t.Parallel()

	closedPort1 := reserveClosedLoopbackPort(t)
	closedPort2 := reserveClosedLoopbackPort(t)
	queryMsg := buildDNSQuestionMsg("example.com", dns.TypeA)

	primaryURL := "https://" + net.JoinHostPort("127.0.0.1", closedPort1) + "/dns-query"
	fallbackURL := "https://" + net.JoinHostPort("127.0.0.1", closedPort2) + "/dns-query"
	blockedProfiles := map[string]dohBootstrapProfile{
		primaryURL: {
			URL:        primaryURL,
			ServerName: "cloudflare-dns.com",
			DirectIPs:  []string{"127.0.0.1"},
			Port:       closedPort1,
		},
		fallbackURL: {
			URL:        fallbackURL,
			ServerName: "dns.google",
			DirectIPs:  []string{"127.0.0.1"},
			Port:       closedPort2,
		},
	}

	t.Run("all_builtin_attempts_fail_wraps_ErrPublicDoHUnreachable", func(t *testing.T) {
		t.Parallel()

		guard, err := security.NewTargetGuard(nil, nil)
		require.NoError(t, err)

		for _, g := range []*security.TargetGuard{nil, guard} {
			_, _, qErr := queryRemoteWithProfiles(context.Background(), queryMsg, time.Second, g, primaryURL, fallbackURL, blockedProfiles)
			require.Error(t, qErr)
			assert.ErrorIs(t, qErr, ErrPublicDoHUnreachable)
			assert.Contains(t, qErr.Error(), "public DoH unreachable (port 443)")
		}
	})

	t.Run("parent_context_canceled_does_not_wrap_ErrPublicDoHUnreachable", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, _, err := queryRemoteWithProfiles(ctx, queryMsg, time.Second, nil, primaryURL, fallbackURL, blockedProfiles)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
		assert.NotErrorIs(t, err, ErrPublicDoHUnreachable)
	})

	t.Run("primary_unreachable_falls_back_to_secondary_bootstrap", func(t *testing.T) {
		t.Parallel()

		_, pool, srvPort := startTestTLSDoHServer(t, []string{"dns.google"}, "198.51.100.88", nil)
		profiles := map[string]dohBootstrapProfile{
			primaryURL: blockedProfiles[primaryURL],
			fallbackURL: {
				URL:        fallbackURL,
				ServerName: "dns.google",
				DirectIPs:  []string{"127.0.0.1"},
				Port:       srvPort,
				RootCAs:    pool,
			},
		}
		resp, resolver, err := queryRemoteWithProfiles(context.Background(), queryMsg, 2*time.Second, nil, primaryURL, fallbackURL, profiles)
		require.NoError(t, err)
		require.Len(t, resp.Answer, 1)
		assert.Equal(t, "198.51.100.88", extractRData(resp.Answer[0]))
		assert.Equal(t, fallbackURL+" (via "+net.JoinHostPort("127.0.0.1", srvPort)+")", resolver)
	})

	t.Run("explicit_remote_server_address_preserves_existing_error_behavior", func(t *testing.T) {
		t.Parallel()

		_, err := ExecuteRemote(context.Background(), DNSQueryParams{
			Domain:     "example.com",
			RecordType: "A",
		}, &QueryConfig{
			Timeout:             time.Second,
			RemoteServerAddress: primaryURL,
		})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrPublicDoHUnreachable)
	})

	t.Run("guard_denied_hostname_does_not_bypass_via_bootstrap", func(t *testing.T) {
		t.Parallel()

		_, pool, srvPort := startTestTLSDoHServer(t, []string{"cloudflare-dns.com"}, "203.0.113.99", nil)
		guard, err := security.NewTargetGuard(nil, []string{"127.0.0.2/32"})
		require.NoError(t, err)

		deniedHostURL := "https://127.0.0.2/dns-query"
		profiles := map[string]dohBootstrapProfile{
			deniedHostURL: {
				URL:        deniedHostURL,
				ServerName: "cloudflare-dns.com",
				DirectIPs:  []string{"127.0.0.1"},
				Port:       srvPort,
				RootCAs:    pool,
			},
		}
		_, _, qErr := queryRemoteWithProfiles(context.Background(), queryMsg, time.Second, guard, deniedHostURL, "", profiles)
		require.Error(t, qErr)
		assert.ErrorIs(t, qErr, security.ErrTargetDenied)
		assert.NotErrorIs(t, qErr, ErrPublicDoHUnreachable)
	})
}
