package dispatch

import (
	"github.com/FrankXLT/mcp-adv-netutils/internal/ascii"
	"github.com/FrankXLT/mcp-adv-netutils/internal/cronmon"
	"github.com/FrankXLT/mcp-adv-netutils/internal/dns"
	"github.com/FrankXLT/mcp-adv-netutils/internal/geoping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/http_ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/iperf3"
	"github.com/FrankXLT/mcp-adv-netutils/internal/ping"
	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/FrankXLT/mcp-adv-netutils/internal/resolver"
	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/speedtest"
	"github.com/FrankXLT/mcp-adv-netutils/internal/store"
	"github.com/FrankXLT/mcp-adv-netutils/internal/tls"
	"github.com/FrankXLT/mcp-adv-netutils/internal/whois"
)

// Config configures a Dispatcher instance with security guards, persistence, and tool defaults.
type Config struct {
	Version                string
	Deadbolt               *security.Deadbolt
	Guard                  *security.TargetGuard
	Store                  *store.JobStore
	Scheduler              *cronmon.Scheduler
	DNS                    *dns.QueryConfig
	Whois                  *whois.Config
	Resolver               *resolver.Config
	Ping                   *ping.Config
	HTTP                   *http_ping.Config
	TLS                    *tls.Config
	GlobalpingToken        string
	GeoPing                *geoping.Config
	IPerf3                 *iperf3.Config
	SpeedTest              *speedtest.Config
	AllowLockedCronSummary bool
}

// Request represents a single unified tool dispatch invocation.
type Request struct {
	Tool         string         `json:"tool"`
	Args         map[string]any `json:"args,omitempty"`
	Style        string         `json:"style,omitempty"`
	Source       string         `json:"source,omitempty"`
	SkipDeadbolt bool           `json:"skip_deadbolt,omitempty"`
	SkipArchive  bool           `json:"skip_archive,omitempty"`
}

// WhiskerPoint represents one min/avg/max RTT and packet loss sample for SVG whisker charts.
type WhiskerPoint struct {
	Label    string  `json:"label"`
	Segment  string  `json:"segment,omitempty"`
	Hostname string  `json:"hostname,omitempty"`
	Silent   bool    `json:"silent,omitempty"`
	MinMs    float64 `json:"minMs"`
	AvgMs    float64 `json:"avgMs"`
	MaxMs    float64 `json:"maxMs"`
	LossPct  float64 `json:"lossPct"`
}

// WaterfallPhase represents one timing phase bar for SVG latency waterfall charts.
type WaterfallPhase struct {
	Label      string  `json:"label"`
	StartMs    float64 `json:"startMs"`
	DurationMs float64 `json:"durationMs"`
	IsTotal    bool    `json:"isTotal,omitempty"`
}

// LANHostView represents a discovered LAN host formatted for Operator Studio tables.
type LANHostView struct {
	IP              string                    `json:"ip"`
	Hostname        string                    `json:"hostname,omitempty"`
	MAC             string                    `json:"mac,omitempty"`
	Vendor          string                    `json:"vendor,omitempty"`
	Runtime         string                    `json:"runtime,omitempty"`
	Segment         string                    `json:"segment"`
	RTTMs           float64                   `json:"rtt_ms,omitempty"`
	OpenPorts       []int                     `json:"open_ports,omitempty"`
	RefusedPorts    []int                     `json:"refused_ports,omitempty"`
	LivenessVia     string                    `json:"liveness_via,omitempty"`
	NetBIOSName     string                    `json:"netbios_name,omitempty"`
	Workgroup       string                    `json:"workgroup,omitempty"`
	FriendlyName    string                    `json:"friendly_name,omitempty"`
	Manufacturer    string                    `json:"manufacturer,omitempty"`
	ModelName       string                    `json:"model_name,omitempty"`
	PresentationURL string                    `json:"presentation_url,omitempty"`
	ServiceCount    int                       `json:"service_count,omitempty"`
	Services        []probe.DiscoveredService `json:"services,omitempty"`
	FirstSeen       int64                     `json:"first_seen,omitempty"`
	LastSeen        int64                     `json:"last_seen,omitempty"`
}

// SnapshotDiffView represents added, removed, and changed host deltas against a baseline snapshot.
type SnapshotDiffView struct {
	BaselineID string   `json:"baseline_id"`
	CurrentID  string   `json:"current_id"`
	CapturedAt string   `json:"captured_at,omitempty"`
	Added      []string `json:"added"`
	Removed    []string `json:"removed"`
	Changed    []string `json:"changed"`
}

// LANInventoryView groups physical hardware and container/VM LAN hosts alongside optional snapshot deltas.
type LANInventoryView struct {
	BaselineID   string                    `json:"baseline_id,omitempty"`
	CurrentID    string                    `json:"current_id,omitempty"`
	CapturedAt   string                    `json:"captured_at,omitempty"`
	Physical     []LANHostView             `json:"physical"`
	Virtual      []LANHostView             `json:"virtual"`
	Services     []probe.DiscoveredService `json:"services,omitempty"`
	SnapshotDiff *SnapshotDiffView         `json:"snapshot_diff,omitempty"`
}

// TLSHealthView summarizes leaf certificate health and TLS handshake posture for chart views.
type TLSHealthView struct {
	Valid         bool   `json:"valid"`
	IsExpired     bool   `json:"is_expired,omitempty"`
	Subject       string `json:"subject,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	DaysRemaining int    `json:"days_remaining"`
	MinTLSDays    int    `json:"min_tls_days,omitempty"`
	NotAfter      string `json:"not_after,omitempty"`
	HostnameMatch bool   `json:"hostname_match"`
	Protocol      string `json:"protocol,omitempty"`
	Cipher        string `json:"cipher,omitempty"`
}

// DNSComparisonRow represents one resolver comparison entry for split-DNS and host-card views.
type DNSComparisonRow struct {
	Resolver  string   `json:"resolver"`
	LatencyMs float64  `json:"latency_ms,omitempty"`
	Answers   []string `json:"answers,omitempty"`
	Status    string   `json:"status"`
	Match     bool     `json:"match"`
}

// Outcome is the unified result returned across MCP, Operator Studio HTTP API, and cron execution.
type Outcome struct {
	JobID          string                   `json:"job_id"`
	Tool           string                   `json:"tool"`
	Target         string                   `json:"target"`
	Status         string                   `json:"status"`
	Summary        string                   `json:"summary"`
	CreatedAt      string                   `json:"created_at"`
	ExpiresAt      string                   `json:"expires_at"`
	DurationMS     int64                    `json:"duration_ms"`
	ElapsedMS      float64                  `json:"elapsed_ms,omitempty"`
	Style          string                   `json:"style"`
	Output         string                   `json:"output"`
	ASCII          map[string]string        `json:"ascii,omitempty"`
	Data           any                      `json:"data,omitempty"`
	Whiskers       []WhiskerPoint           `json:"whiskers,omitempty"`
	Waterfall      []WaterfallPhase         `json:"waterfall,omitempty"`
	LANInventory   *LANInventoryView        `json:"lan_inventory,omitempty"`
	SnapshotDiff   *SnapshotDiffView        `json:"snapshot_diff,omitempty"`
	TLSHealth      *TLSHealthView           `json:"tls_health,omitempty"`
	DNSComparisons []DNSComparisonRow       `json:"dns_comparisons,omitempty"`
	Deadbolt       *security.DeadboltStatus `json:"deadbolt,omitempty"`
}

type toolExec struct {
	Target         string
	Status         string
	Summary        string
	Data           any
	Card           *ascii.ReportCard
	Whiskers       []WhiskerPoint
	Waterfall      []WaterfallPhase
	LANInventory   *LANInventoryView
	SnapshotDiff   *SnapshotDiffView
	TLSHealth      *TLSHealthView
	DNSComparisons []DNSComparisonRow
	Deadbolt       *security.DeadboltStatus
}
