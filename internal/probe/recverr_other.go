//go:build !linux

package probe

import (
	"context"
	"net"
	"strings"
	"time"
)

// ExecuteRecverrWave falls back to direct TCP probing for TCP requests on non-Linux hosts
// and reports UDP IP_RECVERR probing as unsupported outside Linux.
func ExecuteRecverrWave(ctx context.Context, targetIP net.IP, protocol string, maxHops, cycles int, timeout time.Duration) *MTRResult {
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" {
		proto = "udp"
	}
	clampedHops := clampMTRParam(maxHops, defaultMTRMaxHops, 1, maxMTRMaxHops)
	if ctx == nil || targetIP == nil || targetIP.To16() == nil {
		mode := "udp_recverr_unsupported"
		if proto == "tcp" {
			mode = "tcp_traceroute_fallback"
		}
		return &MTRResult{ProbeMode: mode, MaxHops: clampedHops, DestLossPct: 100}
	}
	if proto == "tcp" {
		res := executeTCPWaveMTR(ctx, targetIP, maxHops, cycles, timeout)
		finalizeMTRMetadata(res, targetIP)
		res.ResolvedIP = targetIP.String()
		res.MaxHops = clampedHops
		if res.Cycles == 0 {
			res.Cycles = clampMTRParam(cycles, 4, 1, 10)
		}
		res.Timestamp = time.Now().UTC().Format(time.RFC3339)
		return res
	}
	return &MTRResult{
		ProbeMode:   "udp_recverr_unsupported",
		ResolvedIP:  targetIP.String(),
		MaxHops:     clampedHops,
		DestLossPct: 100,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
	}
}

// ParseRecverrControlMessage returns false on non-Linux platforms lacking IP_RECVERR / MSG_ERRQUEUE.
func ParseRecverrControlMessage(_ []byte) (RecverrEvent, bool) {
	return RecverrEvent{}, false
}
