package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
)

// SubnetScanParams defines parameters for bounded cross-VLAN TCP liveness scanning.
type SubnetScanParams struct {
	CIDR                string `json:"cidr"`
	Ports               []int  `json:"ports,omitempty"`
	TimeoutMS           int    `json:"timeout_ms,omitempty"`
	Concurrency         int    `json:"concurrency,omitempty"`
	BestEffortOnTimeout bool   `json:"best_effort_on_timeout,omitempty"`
}

// SubnetHostProbe reports TCP open/refused liveness evidence for a discovered IPv4 host.
type SubnetHostProbe struct {
	IP           string  `json:"ip"`
	Alive        bool    `json:"alive"`
	OpenPorts    []int   `json:"open_ports,omitempty"`
	RefusedPorts []int   `json:"refused_ports,omitempty"`
	RTTMs        float64 `json:"rtt_ms,omitempty"`
	LivenessVia  string  `json:"liveness_via,omitempty"`
}

type subnetProbeState uint8

type subnetProbeTask struct {
	ip   string
	port int
}

type subnetProbeOutcome struct {
	state subnetProbeState
	rttMs float64
}

const (
	probeStateNone subnetProbeState = iota
	probeStateOpen
	probeStateRefused

	livenessViaTCPOpen = "tcp_open"
	livenessViaTCPRST  = "tcp_rst"

	defaultSubnetScanTimeoutMS   = 350
	maxSubnetScanTimeoutMS       = 10000
	defaultSubnetScanConcurrency = 48
	maxSubnetScanConcurrency     = 128
	maxSubnetScanPorts           = 1024
)

var defaultSubnetScanPorts = []int{22, 80, 443, 445, 5000, 8000, 8080, 8123}

// ExecuteSubnetPortScan sweeps an IPv4 CIDR (/22../32) with bounded concurrent TCP probes,
// treating both open connections (SYN-ACK) and connection-refused replies (TCP RST) as alive
// so routed cross-VLAN hosts dropping ICMP or ARP are discovered cleanly.
func ExecuteSubnetPortScan(ctx context.Context, params SubnetScanParams, guard *security.TargetGuard) ([]SubnetHostProbe, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context must not be nil", security.ErrTargetInvalid)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("subnet scan canceled: %w", ctxErr)
	}
	if strings.TrimSpace(params.CIDR) == "" {
		return nil, fmt.Errorf("%w: CIDR must not be empty", security.ErrTargetInvalid)
	}

	targetNet, _, err := validateARPSweepCIDR(params.CIDR, guard)
	if err != nil {
		return nil, err
	}
	if targetNet == nil {
		return nil, fmt.Errorf("%w: CIDR must not be empty", security.ErrTargetInvalid)
	}

	ports, err := normalizeSubnetPorts(params.Ports)
	if err != nil {
		return nil, err
	}

	hosts := enumerateIPv4SweepHosts(targetNet, guard)
	if len(hosts) == 0 {
		return []SubnetHostProbe{}, nil
	}

	tasks := buildSubnetProbeTasks(hosts, ports)
	timeout := normalizeSubnetTimeout(params.TimeoutMS)
	workers := normalizeSubnetConcurrency(params.Concurrency, len(tasks))

	outcomes := runSubnetProbeWorkers(ctx, tasks, timeout, workers)
	if ctxErr := ctx.Err(); ctxErr != nil {
		if !params.BestEffortOnTimeout || !errors.Is(ctxErr, context.DeadlineExceeded) {
			return nil, fmt.Errorf("subnet scan canceled: %w", ctxErr)
		}
	}

	return aggregateSubnetHostProbes(hosts, ports, outcomes), nil
}

func normalizeSubnetPorts(raw []int) ([]int, error) {
	if len(raw) == 0 {
		ports := make([]int, len(defaultSubnetScanPorts))
		copy(ports, defaultSubnetScanPorts)
		return ports, nil
	}
	if len(raw) > maxSubnetScanPorts {
		return nil, fmt.Errorf("%w: too many ports (%d, max %d)", security.ErrTargetInvalid, len(raw), maxSubnetScanPorts)
	}

	seen := make(map[int]struct{}, len(raw))
	ports := make([]int, 0, len(raw))
	for _, p := range raw {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: invalid port %d (must be 1-65535)", security.ErrTargetInvalid, p)
		}
		if _, exists := seen[p]; exists {
			continue
		}
		seen[p] = struct{}{}
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func normalizeSubnetTimeout(timeoutMS int) time.Duration {
	if timeoutMS <= 0 {
		return defaultSubnetScanTimeoutMS * time.Millisecond
	}
	if timeoutMS > maxSubnetScanTimeoutMS {
		return maxSubnetScanTimeoutMS * time.Millisecond
	}
	return time.Duration(timeoutMS) * time.Millisecond
}

func normalizeSubnetConcurrency(concurrency, taskCount int) int {
	workers := concurrency
	if workers <= 0 {
		workers = defaultSubnetScanConcurrency
	}
	if workers > maxSubnetScanConcurrency {
		workers = maxSubnetScanConcurrency
	}
	if taskCount > 0 && workers > taskCount {
		workers = taskCount
	}
	if workers < 1 {
		return 1
	}
	return workers
}

func buildSubnetProbeTasks(hosts []netip.Addr, ports []int) []subnetProbeTask {
	tasks := make([]subnetProbeTask, 0, len(hosts)*len(ports))
	for _, host := range hosts {
		ip := host.String()
		for _, port := range ports {
			tasks = append(tasks, subnetProbeTask{ip: ip, port: port})
		}
	}
	return tasks
}

func runSubnetProbeWorkers(ctx context.Context, tasks []subnetProbeTask, timeout time.Duration, workers int) []subnetProbeOutcome {
	outcomes := make([]subnetProbeOutcome, len(tasks))
	dialer := &net.Dialer{Timeout: timeout}
	var nextTask atomic.Int64
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				idx := int(nextTask.Add(1) - 1)
				if idx >= len(tasks) {
					return
				}
				outcomes[idx] = probeSubnetPort(ctx, dialer, tasks[idx].ip, tasks[idx].port)
			}
		}()
	}

	wg.Wait()
	return outcomes
}

func probeSubnetPort(ctx context.Context, dialer *net.Dialer, ip string, port int) subnetProbeOutcome {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	rttMs := float64(time.Since(start).Nanoseconds()) / 1e6

	if err == nil {
		_ = conn.Close()
		return subnetProbeOutcome{state: probeStateOpen, rttMs: rttMs}
	}
	if isConnectionRefused(err) {
		return subnetProbeOutcome{state: probeStateRefused, rttMs: rttMs}
	}
	return subnetProbeOutcome{}
}

func isConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "connection refused")
}

func aggregateSubnetHostProbes(hosts []netip.Addr, ports []int, outcomes []subnetProbeOutcome) []SubnetHostProbe {
	portCount := len(ports)
	aliveHosts := make([]SubnetHostProbe, 0, len(hosts))

	for hostIdx, host := range hosts {
		base := hostIdx * portCount
		var openPorts []int
		var refusedPorts []int
		var fastestRTT float64
		hasRTT := false

		for portIdx, port := range ports {
			outcome := outcomes[base+portIdx]
			if outcome.state == probeStateNone {
				continue
			}
			if outcome.state == probeStateOpen {
				openPorts = append(openPorts, port)
			} else {
				refusedPorts = append(refusedPorts, port)
			}
			if !hasRTT || outcome.rttMs < fastestRTT {
				fastestRTT = outcome.rttMs
				hasRTT = true
			}
		}

		if len(openPorts) == 0 && len(refusedPorts) == 0 {
			continue
		}

		livenessVia := livenessViaTCPRST
		if len(openPorts) > 0 {
			livenessVia = livenessViaTCPOpen
		}

		aliveHosts = append(aliveHosts, SubnetHostProbe{
			IP:           host.String(),
			Alive:        true,
			OpenPorts:    openPorts,
			RefusedPorts: refusedPorts,
			RTTMs:        fastestRTT,
			LivenessVia:  livenessVia,
		})
	}

	return aliveHosts
}
