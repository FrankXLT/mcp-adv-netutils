//go:build linux

package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const procNetRoutePath = "/proc/net/route"

func discoverDefaultGateway(_ context.Context) (GatewayInfo, error) {
	f, err := os.Open(procNetRoutePath)
	if err != nil {
		return GatewayInfo{}, fmt.Errorf("failed to open %s: %w", procNetRoutePath, err)
	}
	defer func() { _ = f.Close() }()

	return parseProcNetRoute(f)
}

func parseProcNetRoute(r io.Reader) (GatewayInfo, error) {
	scanner := bufio.NewScanner(r)
	lineNum := 0
	var best GatewayInfo
	bestMetric := -1

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if lineNum == 1 && strings.HasPrefix(strings.ToLower(line), "iface") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		iface := strings.TrimSpace(fields[0])
		dest := strings.TrimSpace(fields[1])
		gwHex := strings.TrimSpace(fields[2])
		flagsHex := strings.TrimSpace(fields[3])

		if dest != "00000000" {
			continue
		}

		flags, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || (flags&0x2) == 0 {
			continue
		}

		gwVal, err := strconv.ParseUint(gwHex, 16, 32)
		if err != nil || gwVal == 0 {
			continue
		}

		var rawIP [4]byte
		binary.NativeEndian.PutUint32(rawIP[:], uint32(gwVal))
		gwAddr := netip.AddrFrom4(rawIP)

		metric := 0
		if len(fields) >= 7 {
			if parsedMetric, mErr := strconv.Atoi(fields[6]); mErr == nil {
				metric = parsedMetric
			}
		}

		if bestMetric < 0 || metric < bestMetric {
			bestMetric = metric
			best = GatewayInfo{
				IP:        gwAddr.String(),
				Interface: iface,
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return GatewayInfo{}, fmt.Errorf("failed to read %s: %w", procNetRoutePath, err)
	}

	return best, nil
}
