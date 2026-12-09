package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

type (
	runMode uint8

	rawCLIFlags struct {
		stdio, httpMode, sseCompat, sseLegacy, runWatchlistOnce bool
		ssePort, ttlSeconds                                     int
		listenAddr, allowCIDRs, denyCIDRs, allowedHosts         string
		trustedIPs, trustedProxies                              string
	}

	appConfig struct {
		Mode                                                       runMode
		HTTPAddr, DataDir, WatchlistPath                           string
		PassHash, PathSecret, LANToken, GlobalpingToken            string
		RemoteServerAddress, CustomWhoisServer                     string
		EnableSSECompat, AllowLockedCronSummary, WatchlistExplicit bool
		MaxStoreMB, PingCount, HTTPPingCount                       int
		AllowCIDRs, DenyCIDRs, AllowedHosts                        []string
		TrustedIPs, TrustedProxies                                 []string
		TTL, DNSTimeout, PingTimeout, HTTPPingTimeout, TLSTimeout  time.Duration
	}
)

const (
	modeStdio runMode = iota
	modeHTTP
	modeWatchlistOnce

	defaultHTTPAddr      = ":8000"
	defaultWatchlistFile = "watchlist.yaml"
	defaultAppWatchlist  = "/app/watchlist.yaml"
	defaultDataDir       = "/data"
	appCacheSubdir       = "mcp-adv-netutils"
	dataDirPerm          = 0o750
)

func parseConfig(args []string, getenv func(string) string, stderr io.Writer) (*appConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg, raw := &appConfig{}, &rawCLIFlags{}
	fs := flag.NewFlagSet("mcp-adv-netutils", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&raw.stdio, "stdio", false, "Run JSON-RPC MCP server over stdin/stdout (default)")
	fs.BoolVar(&raw.httpMode, "http", false, "Start Two-Doorway HTTP server and /web Network Studio")
	fs.StringVar(&cfg.HTTPAddr, "http-addr", defaultHTTPAddr, "HTTP listen address")
	fs.StringVar(&raw.listenAddr, "listen", "", "Backward-compatible alias for --http-addr")
	fs.BoolVar(&raw.sseCompat, "sse-compat", false, "Enable legacy LAN /sse Streamable HTTP route")
	fs.BoolVar(&raw.sseLegacy, "sse", false, "Backward-compatible alias enabling --http and --sse-compat")
	fs.IntVar(&raw.ssePort, "sse-port", 8000, "Backward-compatible HTTP port when --sse is enabled")
	fs.BoolVar(&raw.runWatchlistOnce, "run-watchlist-once", false, "Execute enabled watchlist items once, print ASCII summary, and exit")
	fs.StringVar(&cfg.DataDir, "data-dir", "", "Directory for SQLite job store and Deadbolt state (env NETUTILS_DATA_DIR)")
	fs.StringVar(&cfg.WatchlistPath, "watchlist", "", "Path to YAML cron watchlist (env NETUTILS_WATCHLIST)")
	fs.IntVar(&cfg.MaxStoreMB, "max-store-mb", 256, "Maximum SQLite job store size in MiB")
	fs.StringVar(&raw.allowCIDRs, "allow-cidrs", "", "Comma-separated allowlist CIDRs (merged with NETUTILS_ALLOW_CIDRS)")
	fs.StringVar(&raw.denyCIDRs, "deny-cidrs", "169.254.0.0/16", "Comma-separated denylist CIDRs (merged with NETUTILS_DENY_CIDRS)")
	fs.StringVar(&raw.allowedHosts, "allowed-hosts", "", "Comma-separated allowed Host values for /web (merged with NETUTILS_ALLOWED_HOSTS)")
	fs.StringVar(&raw.trustedIPs, "trusted-ips", "", "Comma-separated trusted client IPs or CIDRs for /web auth bypass (merged with NETUTILS_TRUSTED_IPS)")
	fs.StringVar(&raw.trustedProxies, "trusted-proxies", "", "Comma-separated trusted reverse-proxy IPs or CIDRs (merged with NETUTILS_TRUSTED_PROXIES)")
	fs.IntVar(&raw.ttlSeconds, "ttl-seconds", 1800, "Deadbolt sliding unlock TTL in seconds (env NETUTILS_TTL_SECONDS)")
	fs.StringVar(&cfg.RemoteServerAddress, "remote-server-address", "", "Custom DNS-over-HTTPS server address")
	fs.StringVar(&cfg.CustomWhoisServer, "custom-whois-server", "", "Custom WHOIS server address")
	fs.DurationVar(&cfg.DNSTimeout, "timeout", 5*time.Second, "Timeout for DNS queries")
	fs.DurationVar(&cfg.PingTimeout, "ping-timeout", 5*time.Second, "Timeout for ping operations")
	fs.IntVar(&cfg.PingCount, "ping-count", 4, "Default number of ping packets to send")
	fs.DurationVar(&cfg.HTTPPingTimeout, "http-ping-timeout", 10*time.Second, "Timeout for HTTP ping operations")
	fs.IntVar(&cfg.HTTPPingCount, "http-ping-count", 1, "Default number of HTTP ping requests to send")
	fs.DurationVar(&cfg.TLSTimeout, "tls-timeout", 10*time.Second, "Timeout for TLS certificate checks")
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	visited := make(map[string]bool, fs.NFlag())
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	return finalizeConfig(cfg, raw, visited, getenv)
}

func finalizeConfig(cfg *appConfig, raw *rawCLIFlags, visited map[string]bool, getenv func(string) string) (*appConfig, error) {
	httpReq := raw.httpMode || raw.sseLegacy
	if raw.runWatchlistOnce && (httpReq || raw.stdio) {
		return nil, errors.New("--run-watchlist-once cannot be combined with --http, --sse, or --stdio")
	}
	if raw.stdio && httpReq {
		return nil, errors.New("--stdio cannot be combined with --http or --sse")
	}
	switch {
	case raw.runWatchlistOnce:
		cfg.Mode = modeWatchlistOnce
	case httpReq:
		cfg.Mode = modeHTTP
	default:
		cfg.Mode = modeStdio
	}
	if visited["listen"] && !visited["http-addr"] {
		cfg.HTTPAddr = firstNonEmpty(raw.listenAddr, defaultHTTPAddr)
	}
	cfg.HTTPAddr = firstNonEmpty(cfg.HTTPAddr, defaultHTTPAddr)
	cfg.EnableSSECompat = raw.sseCompat || raw.sseLegacy
	if raw.sseLegacy && !visited["http-addr"] && !visited["listen"] {
		if raw.ssePort < 1 || raw.ssePort > 65535 {
			return nil, fmt.Errorf("invalid --sse-port %d: must be between 1 and 65535", raw.ssePort)
		}
		cfg.HTTPAddr = ":" + strconv.Itoa(raw.ssePort)
	}
	ttlSec := raw.ttlSeconds
	if !visited["ttl-seconds"] {
		if rawEnv := strings.TrimSpace(getenv("NETUTILS_TTL_SECONDS")); rawEnv != "" {
			parsed, err := strconv.Atoi(rawEnv)
			if err != nil {
				return nil, fmt.Errorf("parse NETUTILS_TTL_SECONDS %q: %w", rawEnv, err)
			}
			ttlSec = parsed
		}
	}
	if err := validateToolBounds(cfg, ttlSec); err != nil {
		return nil, err
	}
	if cfg.MaxStoreMB == 0 {
		cfg.MaxStoreMB = 256
	}
	var err error
	if cfg.DataDir, err = resolveDataDir(cfg.DataDir, getenv("NETUTILS_DATA_DIR"), cfg.Mode); err != nil {
		return nil, err
	}
	if cfg.AllowLockedCronSummary, err = parseEnvBool(getenv("NETUTILS_ALLOW_LOCKED_CRON_SUMMARY")); err != nil {
		return nil, err
	}
	cfg.TTL = time.Duration(ttlSec) * time.Second
	explicitWatchlist := firstNonEmpty(cfg.WatchlistPath, getenv("NETUTILS_WATCHLIST"))
	cfg.WatchlistExplicit = explicitWatchlist != ""
	cfg.WatchlistPath = resolveWatchlistPath(explicitWatchlist, defaultWatchlistFile, defaultAppWatchlist)
	cfg.AllowCIDRs = mergeCSV(getenv("NETUTILS_ALLOW_CIDRS"), raw.allowCIDRs)
	cfg.DenyCIDRs = mergeCSV(getenv("NETUTILS_DENY_CIDRS"), raw.denyCIDRs)
	cfg.AllowedHosts = mergeCSV(getenv("NETUTILS_ALLOWED_HOSTS"), raw.allowedHosts)
	cfg.TrustedIPs = mergeCSV(getenv("NETUTILS_TRUSTED_IPS"), raw.trustedIPs)
	cfg.TrustedProxies = mergeCSV(getenv("NETUTILS_TRUSTED_PROXIES"), raw.trustedProxies)
	if err := validateTrustedConfig(cfg); err != nil {
		return nil, err
	}
	cfg.PassHash = firstNonEmpty(getenv("PASS_HASH"), getenv("NETUTILS_PASS_HASH"))
	cfg.PathSecret = firstNonEmpty(getenv("PATH_SECRET"), getenv("NETUTILS_PATH_SECRET"))
	cfg.LANToken = firstNonEmpty(getenv("LAN_MCP_TOKEN"), getenv("NETUTILS_LAN_MCP_TOKEN"))
	cfg.GlobalpingToken = strings.TrimSpace(firstNonEmpty(getenv("GLOBALPING_TOKEN"), getenv("NETUTILS_GLOBALPING_TOKEN")))
	cfg.RemoteServerAddress = strings.TrimSpace(cfg.RemoteServerAddress)
	cfg.CustomWhoisServer = strings.TrimSpace(cfg.CustomWhoisServer)
	return cfg, nil
}

func validateToolBounds(cfg *appConfig, ttlSec int) error {
	for _, chk := range []struct {
		ok  bool
		msg string
	}{
		{ttlSec >= 0, "--ttl-seconds must be >= 0"},
		{cfg.MaxStoreMB >= 0, "--max-store-mb must be >= 0"},
		{cfg.DNSTimeout > 0, "--timeout must be > 0"},
		{cfg.PingTimeout > 0, "--ping-timeout must be > 0"},
		{cfg.PingCount > 0, "--ping-count must be > 0"},
		{cfg.HTTPPingTimeout > 0, "--http-ping-timeout must be > 0"},
		{cfg.HTTPPingCount > 0, "--http-ping-count must be > 0"},
		{cfg.TLSTimeout > 0, "--tls-timeout must be > 0"},
	} {
		if !chk.ok {
			return errors.New(chk.msg)
		}
	}
	return nil
}

func validateTrustedConfig(cfg *appConfig) error {
	if _, err := security.ParseEnvTrustedIPs(cfg.TrustedIPs); err != nil {
		return fmt.Errorf("invalid trusted IPs: %w", err)
	}
	if _, err := security.ParseTrustedProxyCIDRs(cfg.TrustedProxies); err != nil {
		return fmt.Errorf("invalid trusted proxies: %w", err)
	}
	return nil
}

func resolveDataDir(flagVal, envVal string, mode runMode) (string, error) {
	if explicit := firstNonEmpty(flagVal, envVal); explicit != "" {
		return filepath.Clean(explicit), nil
	}
	if mode == modeHTTP {
		return defaultDataDir, nil
	}
	if isWritableDir(defaultDataDir, false) {
		return defaultDataDir, nil
	}
	if cacheBase, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheBase) != "" {
		if candidate := filepath.Join(cacheBase, appCacheSubdir); isWritableDir(candidate, true) {
			return candidate, nil
		}
	}
	if tmpCandidate := filepath.Join(os.TempDir(), appCacheSubdir); isWritableDir(tmpCandidate, true) {
		return tmpCandidate, nil
	}
	return "", errors.New("unable to locate a writable data directory; specify --data-dir or NETUTILS_DATA_DIR")
}

func isWritableDir(dir string, create bool) bool {
	if create && os.MkdirAll(dir, dataDirPerm) != nil {
		return false
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return false
	}
	f, err := os.CreateTemp(dir, ".netutils-writecheck-*")
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(f.Name())
	return true
}
