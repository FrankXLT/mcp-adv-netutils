package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/dispatch"
	internaldns "github.com/FrankXLT/mcp-adv-netutils/internal/dns"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/resolver"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	internalserver "github.com/FrankXLT/mcp-adv-netutils/internal/server"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/FrankXLT/mcp-adv-netutils/internal/transport"
	"github.com/FrankXLT/mcp-adv-netutils/internal/webui"
	"github.com/FrankXLT/mcp-adv-netutils/internal/whois"
	mcpserver "github.com/mark3labs/mcp-go/server"
)

type appRuntime struct {
	version    string
	cfg        *appConfig
	dbPath     string
	watchlist  *cronmon.WatchlistFile
	deadbolt   *security.Deadbolt
	jobStore   *store.JobStore
	dispatcher *dispatch.Dispatcher
	mcpServer  *mcpserver.MCPServer
	scheduler  *cronmon.Scheduler
}

const (
	defaultVersion          = "2.6.0"
	storeDBFilename         = "netutils_jobs.db"
	deadboltStateFilename   = ".deadbolt_state.json"
	unlockTimeoutSettingKey = "unlock_timeout_seconds"
	minUnlockTimeoutSeconds = 60
	maxUnlockTimeoutSeconds = 86400
	defaultReaperInterval   = time.Hour
	defaultStopTimeout      = 10 * time.Second
	minPathSecretLen        = 32
)

var version = defaultVersion

func main() {
	if err := runApp(context.Background(), os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err.Error())
		os.Exit(1)
	}
}

func runApp(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) error {
	if ctx == nil {
		return errors.New("context must not be nil")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	cfg, err := parseConfig(args, getenv, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	sigCtx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	logger := log.New(stderr, "", log.LstdFlags)
	rt, err := initRuntime(sigCtx, cfg, logger)
	if err != nil {
		return err
	}
	defer func() { _ = rt.jobStore.Close() }()

	switch cfg.Mode {
	case modeWatchlistOnce:
		return runWatchlistOnce(sigCtx, rt, stdout)
	case modeHTTP:
		return runHTTPMode(sigCtx, rt, logger)
	case modeStdio:
		return runStdioMode(sigCtx, rt, stdin, stdout, logger)
	default:
		return fmt.Errorf("unsupported run mode %d", cfg.Mode)
	}
}

func initRuntime(ctx context.Context, cfg *appConfig, logger *log.Logger) (*appRuntime, error) {
	ver := firstNonEmpty(version, defaultVersion)
	guard, err := security.NewTargetGuard(cfg.AllowCIDRs, cfg.DenyCIDRs)
	if err != nil {
		return nil, fmt.Errorf("create target guard: %w", err)
	}
	deadbolt := security.NewDeadbolt(security.DeadboltConfig{
		PassHash: cfg.PassHash, TTL: cfg.TTL, AllowLockedCronSummary: cfg.AllowLockedCronSummary,
		StatePath: filepath.Join(cfg.DataDir, deadboltStateFilename),
	})
	dbPath := filepath.Join(cfg.DataDir, storeDBFilename)
	jobStore, err := store.Open(ctx, dbPath, cfg.MaxStoreMB)
	if err != nil {
		return nil, fmt.Errorf("open job store: %w", err)
	}
	applyPersistedUnlockTimeout(ctx, jobStore, deadbolt, logger)
	mcpSrv, disp, err := internalserver.SetupServerWithDispatcher(&internalserver.NetUtilsConfig{
		QueryConfig:    &internaldns.QueryConfig{Timeout: cfg.DNSTimeout, RemoteServerAddress: cfg.RemoteServerAddress, Guard: guard},
		WhoisConfig:    &whois.Config{CustomServer: cfg.CustomWhoisServer, Timeout: 10 * time.Second, Guard: guard},
		ResolverConfig: &resolver.Config{Timeout: cfg.DNSTimeout, Guard: guard},
		PingConfig:     &ping.Config{Timeout: cfg.PingTimeout, Count: cfg.PingCount, Guard: guard},
		HTTPPingConfig: &http_ping.Config{Timeout: cfg.HTTPPingTimeout, Count: cfg.HTTPPingCount, Guard: guard},
		TLSConfig:      &tls.Config{Timeout: cfg.TLSTimeout, Port: 443, Guard: guard},
		Version:        ver, Guard: guard, Store: jobStore, Deadbolt: deadbolt,
		DefaultStdio: cfg.Mode == modeStdio, AllowLockedCronSummary: cfg.AllowLockedCronSummary, GlobalpingToken: cfg.GlobalpingToken,
	})
	if err != nil {
		_ = jobStore.Close()
		return nil, fmt.Errorf("setup mcp server: %w", err)
	}
	watchlistPath := cfg.WatchlistPath
	if !cfg.WatchlistExplicit && cfg.DataDir != "" {
		watchlistPath = seedWritableWatchlist(cfg.DataDir, watchlistPath)
	}
	wlPath, wl, err := loadWatchlistOrEmpty(watchlistPath, logger)
	if err != nil {
		_ = jobStore.Close()
		return nil, err
	}
	sched, err := cronmon.NewScheduler(&cronmon.SchedulerConfig{
		Store: jobStore, WatchlistPath: wlPath, Watchlist: wl, Runner: disp.CronRunner(), Guard: guard,
	})
	if err != nil {
		_ = jobStore.Close()
		return nil, fmt.Errorf("create cron scheduler: %w", err)
	}
	disp.SetScheduler(sched)
	if err := disp.ReconcileDestinationMonitors(ctx); err != nil {
		_ = jobStore.Close()
		return nil, fmt.Errorf("reconcile destination monitors: %w", err)
	}
	return &appRuntime{
		version: ver, cfg: cfg, dbPath: dbPath, watchlist: wl, deadbolt: deadbolt,
		jobStore: jobStore, dispatcher: disp, mcpServer: mcpSrv, scheduler: sched,
	}, nil
}

func applyPersistedUnlockTimeout(ctx context.Context, jobStore *store.JobStore, deadbolt *security.Deadbolt, logger *log.Logger) {
	val, ok, err := jobStore.GetSetting(ctx, unlockTimeoutSettingKey)
	if err != nil {
		if logger != nil {
			logger.Printf("Warning: read %s setting: %v", unlockTimeoutSettingKey, err)
		}
		return
	}
	if !ok {
		return
	}
	secs, parseErr := strconv.Atoi(strings.TrimSpace(val))
	if parseErr != nil || secs < minUnlockTimeoutSeconds || secs > maxUnlockTimeoutSeconds {
		if logger != nil {
			logger.Printf("Warning: ignoring invalid %s setting %q (expected integer between %d and %d)", unlockTimeoutSettingKey, val, minUnlockTimeoutSeconds, maxUnlockTimeoutSeconds)
		}
		return
	}
	deadbolt.SetTTL(time.Duration(secs) * time.Second)
}

func resolveWatchlistPath(explicit string, candidates ...string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	for _, candidate := range candidates {
		clean := filepath.Clean(strings.TrimSpace(candidate))
		if clean == "" || clean == "." {
			continue
		}
		if info, err := os.Stat(clean); err == nil && !info.IsDir() {
			// #nosec G304 -- candidate watchlist path is restricted to known defaults or test paths.
			if f, openErr := os.Open(clean); openErr == nil {
				_ = f.Close()
				return clean
			}
		}
	}
	return ""
}

func buildHTTPHandler(rt *appRuntime) (http.Handler, error) {
	trustedIPs, err := security.ParseEnvTrustedIPs(rt.cfg.TrustedIPs)
	if err != nil {
		return nil, fmt.Errorf("parse trusted IPs: %w", err)
	}
	trustedProxies, err := security.ParseTrustedProxyCIDRs(rt.cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("parse trusted proxies: %w", err)
	}
	webHandler, err := webui.NewHandler(webui.Config{
		Version: rt.version, Dispatcher: rt.dispatcher, Store: rt.jobStore,
		Scheduler: rt.scheduler, Deadbolt: rt.deadbolt, AllowLockedCronSummary: rt.cfg.AllowLockedCronSummary,
		TrustedIPs: trustedIPs, TrustedProxies: trustedProxies,
	})
	if err != nil {
		return nil, fmt.Errorf("create webui handler: %w", err)
	}
	httpHandler, err := transport.NewHTTPHandler(transport.HTTPConfig{
		Version: rt.version, MCPServer: rt.mcpServer, PathSecret: rt.cfg.PathSecret,
		LANToken: rt.cfg.LANToken, EnableSSECompat: rt.cfg.EnableSSECompat, AllowedHosts: rt.cfg.AllowedHosts,
		Deadbolt: rt.deadbolt, WebHandler: webHandler,
		HealthProvider: func(ctx context.Context) map[string]any {
			out := make(map[string]any)
			if res, listErr := rt.scheduler.ManageWatchlist(ctx, cronmon.ManageParams{Action: "list"}); listErr == nil {
				out["watchlist_items"] = len(res.Items)
			}
			if stats, statsErr := rt.jobStore.Stats(ctx); statsErr == nil {
				out["store"] = map[string]any{"jobs": stats.JobCount, "incidents": stats.IncidentCount, "cron_items": stats.CronStateCount, "size_bytes": stats.DBSizeBytes}
			} else {
				out["store_error"] = "unavailable"
			}
			return out
		},
	})
	if err != nil {
		return nil, fmt.Errorf("create http handler: %w", err)
	}
	return httpHandler, nil
}

func runWatchlistOnce(ctx context.Context, rt *appRuntime, stdout io.Writer) error {
	runErr := rt.scheduler.RunOnce(ctx)
	cardCtx, cancelCard := context.WithTimeout(context.WithoutCancel(ctx), defaultStopTimeout)
	defer cancelCard()
	if _, card, cardErr := rt.scheduler.BuildCronStatusCard(cardCtx, "24h"); cardErr == nil && card != nil {
		if rendered, renderErr := ascii.Render(card, ascii.StyleDefault); renderErr == nil {
			_, _ = fmt.Fprintln(stdout, rendered)
		}
	}
	return finishStore(rt.jobStore, runErr, "run watchlist once")
}

func runHTTPMode(ctx context.Context, rt *appRuntime, logger *log.Logger) error {
	httpHandler, err := buildHTTPHandler(rt)
	if err != nil {
		return err
	}
	rt.jobStore.StartReaper(ctx, defaultReaperInterval)
	if err := rt.scheduler.Start(ctx); err != nil {
		return fmt.Errorf("start cron scheduler: %w", err)
	}
	logger.Printf("mcp-adv-netutils %s listening on %s (mode=http sse_compat=%t deadbolt=%t remote_doorway=%t db=%s watchlist_items=%d)", rt.version, rt.cfg.HTTPAddr, rt.cfg.EnableSSECompat, rt.deadbolt.IsEnabled(), len(rt.cfg.PathSecret) >= minPathSecretLen, rt.dbPath, len(rt.watchlist.Items))
	srvErr := transport.StartHTTPServer(ctx, rt.cfg.HTTPAddr, httpHandler)
	stopCtx, cancelStop := context.WithTimeout(context.WithoutCancel(ctx), defaultStopTimeout)
	defer cancelStop()
	if stopErr := rt.scheduler.Stop(stopCtx); stopErr != nil && srvErr == nil {
		srvErr = fmt.Errorf("stop cron scheduler: %w", stopErr)
	}
	return finishStore(rt.jobStore, srvErr, "http server")
}

func runStdioMode(ctx context.Context, rt *appRuntime, stdin io.Reader, stdout io.Writer, logger *log.Logger) error {
	logger.Printf("mcp-adv-netutils %s starting (mode=stdio deadbolt=%t db=%s watchlist_items=%d)", rt.version, rt.deadbolt.IsEnabled(), rt.dbPath, len(rt.watchlist.Items))
	stdioSrv := mcpserver.NewStdioServer(rt.mcpServer)
	stdioSrv.SetErrorLogger(logger)
	listenErr := stdioSrv.Listen(ctx, stdin, stdout)
	if errors.Is(listenErr, context.Canceled) {
		listenErr = nil
	}
	return finishStore(rt.jobStore, listenErr, "serve stdio")
}

func finishStore(jobStore *store.JobStore, runErr error, op string) error {
	closeErr := jobStore.Close()
	if runErr != nil {
		return fmt.Errorf("%s: %w", op, runErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close job store: %w", closeErr)
	}
	return nil
}

func mergeCSV(inputs ...string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, raw := range inputs {
		for item := range strings.SplitSeq(raw, ",") {
			if s := strings.TrimSpace(item); s != "" {
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func parseEnvBool(raw string) (bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, nil
	}
	v, err := strconv.ParseBool(trimmed)
	if err != nil {
		return false, fmt.Errorf("parse boolean env value %q: %w", raw, err)
	}
	return v, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
