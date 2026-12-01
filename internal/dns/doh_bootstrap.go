package dns

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/miekg/dns"
)

type dohBootstrapProfile struct {
	URL, ServerName, Port string
	DirectIPs             []string
	RootCAs               *x509.CertPool
}

type dohBootstrapClientKey struct{ ip, port, serverName string }

type dohAttemptOutcome struct {
	msg                      *dns.Msg
	resolver                 string
	err                      error
	guardDenied, usedBuiltin bool
}

const defaultDoHPort = "443"

var (
	// ErrPublicDoHUnreachable indicates all built-in public DoH hostname and direct-IP port 443 attempts failed.
	ErrPublicDoHUnreachable = errors.New("public DoH unreachable (port 443)")

	errNoBootstrapIPs     = errors.New("no direct DoH bootstrap IPs configured")
	dohBootstrapClientsMu sync.Mutex
	dohBootstrapClients   = make(map[dohBootstrapClientKey]*http.Client)
	builtinDoHProfiles    = map[string]dohBootstrapProfile{
		defaultPrimaryDoHServer:  {URL: defaultPrimaryDoHServer, ServerName: "cloudflare-dns.com", DirectIPs: []string{"1.1.1.1", "1.0.0.1"}, Port: defaultDoHPort},
		defaultFallbackDoHServer: {URL: defaultFallbackDoHServer, ServerName: "dns.google", DirectIPs: []string{"8.8.8.8", "8.8.4.4"}, Port: defaultDoHPort},
	}
)

func getDoHBootstrapClient(ip, port, serverName string, rootCAs *x509.CertPool) (*http.Client, bool) {
	port = cmp.Or(port, defaultDoHPort)
	if rootCAs != nil {
		return newDoHBootstrapClient(ip, port, serverName, rootCAs), true
	}
	key := dohBootstrapClientKey{ip: ip, port: port, serverName: serverName}
	dohBootstrapClientsMu.Lock()
	defer dohBootstrapClientsMu.Unlock()
	if client, ok := dohBootstrapClients[key]; ok {
		return client, false
	}
	client := newDoHBootstrapClient(ip, port, serverName, nil)
	dohBootstrapClients[key] = client
	return client, false
}

func newDoHBootstrapClient(ip, port, serverName string, rootCAs *x509.CertPool) *http.Client {
	targetAddr := net.JoinHostPort(ip, port)
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				conn, err := dialer.DialContext(dialCtx, network, targetAddr)
				if err != nil {
					return nil, fmt.Errorf("dial direct DoH %s: %w", targetAddr, err)
				}
				return conn, nil
			},
			TLSClientConfig:       &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, RootCAs: rootCAs},
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          8,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

func queryDoHBootstrapProfile(ctx context.Context, timeout time.Duration, msg *dns.Msg, profile *dohBootstrapProfile, guard *security.TargetGuard) dohAttemptOutcome {
	port := cmp.Or(profile.Port, defaultDoHPort)
	var lastNetErr, lastGuardErr error
	for _, ipStr := range profile.DirectIPs {
		if ctx.Err() != nil {
			if lastNetErr == nil && lastGuardErr == nil {
				lastNetErr = fmt.Errorf("context canceled before DoH bootstrap: %w", ctx.Err())
			}
			break
		}
		ip := net.ParseIP(ipStr)
		if ip == nil {
			lastNetErr = fmt.Errorf("invalid DoH bootstrap IP %q", ipStr)
			continue
		}
		if guard != nil {
			if valErr := guard.ValidateIP(ip); valErr != nil {
				lastGuardErr = fmt.Errorf("DoH bootstrap IP %q rejected: %w", ipStr, valErr)
				continue
			}
		}
		client, ephemeral := getDoHBootstrapClient(ipStr, port, profile.ServerName, profile.RootCAs)
		resp, err := queryDoHWithClient(ctx, timeout, client, profile.URL, msg)
		if ephemeral {
			client.CloseIdleConnections()
		}
		if err == nil {
			return dohAttemptOutcome{msg: resp, resolver: fmt.Sprintf("%s (via %s)", profile.URL, net.JoinHostPort(ipStr, port)), usedBuiltin: true}
		}
		lastNetErr = err
	}
	if lastNetErr != nil {
		return dohAttemptOutcome{err: lastNetErr, usedBuiltin: true}
	}
	if lastGuardErr != nil {
		return dohAttemptOutcome{err: lastGuardErr, guardDenied: true, usedBuiltin: true}
	}
	return dohAttemptOutcome{err: errNoBootstrapIPs, usedBuiltin: true}
}

func queryDoHCandidate(ctx context.Context, timeout time.Duration, msg *dns.Msg, guard *security.TargetGuard, serverURL string, profiles map[string]dohBootstrapProfile) dohAttemptOutcome {
	if profiles == nil {
		profiles = builtinDoHProfiles
	}
	profile, hasBootstrap := profiles[serverURL]
	var hostErr error
	if guard != nil {
		valCtx, cancel := context.WithTimeout(ctx, timeout)
		valErr := validateDoHServerURL(valCtx, guard, serverURL)
		cancel()
		if valErr != nil {
			guardDenied := errors.Is(valErr, security.ErrTargetDenied) || errors.Is(valErr, security.ErrTargetNotAllowed)
			if !hasBootstrap || guardDenied || ctx.Err() != nil {
				return dohAttemptOutcome{err: valErr, guardDenied: guardDenied, usedBuiltin: hasBootstrap}
			}
			hostErr = fmt.Errorf("DoH validation failed: %w", valErr)
		}
	}
	if hostErr == nil {
		resp, queryErr := queryDoHWithTimeout(ctx, timeout, serverURL, msg)
		if queryErr == nil {
			return dohAttemptOutcome{msg: resp, resolver: serverURL, usedBuiltin: hasBootstrap}
		}
		if !hasBootstrap || ctx.Err() != nil {
			return dohAttemptOutcome{err: queryErr, usedBuiltin: hasBootstrap}
		}
		hostErr = fmt.Errorf("DoH query failed: %w", queryErr)
	}
	boot := queryDoHBootstrapProfile(ctx, timeout, msg, &profile, guard)
	if boot.err != nil {
		boot.err = fmt.Errorf("%w; direct-IP bootstrap failed: %w", hostErr, boot.err)
	}
	return boot
}

func queryDoHWithClient(ctx context.Context, timeout time.Duration, client *http.Client, serverURL string, msg *dns.Msg) (*dns.Msg, error) {
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return queryDoHServer(queryCtx, client, serverURL, msg)
}
