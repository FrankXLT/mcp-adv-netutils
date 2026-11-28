//go:build !linux

package probe

import (
	"bufio"
	"bytes"
	"context"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func discoverDefaultGateway(ctx context.Context) (GatewayInfo, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	switch runtime.GOOS {
	case "darwin", "freebsd", "openbsd", "netbsd":
		out, err := exec.CommandContext(cmdCtx, "route", "-n", "get", "default").Output()
		if err != nil {
			return GatewayInfo{}, nil
		}
		return parseBSDDefaultRoute(out), nil
	default:
		return GatewayInfo{}, nil
	}
}

func parseBSDDefaultRoute(raw []byte) GatewayInfo {
	var gw GatewayInfo
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(strings.ToLower(key))
		val = strings.TrimSpace(val)
		switch key {
		case "gateway":
			if addr, err := netip.ParseAddr(val); err == nil && addr.Is4() {
				gw.IP = addr.String()
			}
		case "interface":
			gw.Interface = val
		}
	}
	return gw
}
