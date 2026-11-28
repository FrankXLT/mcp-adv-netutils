package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"golang.org/x/sync/errgroup"
)

const (
	netbiosPort             = 137
	defaultNetBIOSTimeout   = 350 * time.Millisecond
	netbiosBatchConcurrency = 16
	netbiosMaxPacketBytes   = 2048
	netbiosTypeNBSTAT       = 0x0021
	netbiosClassIN          = 0x0001
	netbiosGroupFlag        = 0x8000
)

var (
	errNetBIOSInvalidInput = errors.New("invalid NetBIOS query input")
	errNetBIOSMalformed    = errors.New("malformed NetBIOS NBSTAT response")
	netbiosTxSeq           atomic.Uint32
)

// NetBIOSInfo contains NetBIOS node status names resolved via UDP port 137 NBSTAT.
type NetBIOSInfo struct {
	IP          string   `json:"ip"`
	NetBIOSName string   `json:"netbios_name,omitempty"`
	Workgroup   string   `json:"workgroup,omitempty"`
	Names       []string `json:"names,omitempty"`
}

// QueryNetBIOS sends an RFC 1002 Node Status Request (NBSTAT) over UDP port 137.
func QueryNetBIOS(ctx context.Context, ip string, timeout time.Duration) (*NetBIOSInfo, error) {
	return queryNetBIOSPort(ctx, ip, netbiosPort, timeout)
}

// EnrichNetBIOSBatch concurrently queries UDP port 137 NBSTAT (concurrency 16, 350ms default).
func EnrichNetBIOSBatch(ctx context.Context, ips []string, timeout time.Duration) map[string]NetBIOSInfo {
	return enrichNetBIOSBatchPort(ctx, ips, netbiosPort, timeout)
}

func queryNetBIOSPort(ctx context.Context, ip string, port int, timeout time.Duration) (*NetBIOSInfo, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context must not be nil", errNetBIOSInvalidInput)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid IP %q: %w", errNetBIOSInvalidInput, ip, err)
	}
	if timeout <= 0 {
		timeout = defaultNetBIOSTimeout
	}
	targetIP := addr.Unmap().String()
	qCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(qCtx, "udp", net.JoinHostPort(targetIP, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("dial NetBIOS %s: %w", targetIP, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := qCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	defer context.AfterFunc(qCtx, func() { _ = conn.SetDeadline(time.Now()) })()

	txID := uint16(netbiosTxSeq.Add(1)) //nolint:gosec // 16-bit transaction ID wrap is intentional.
	if _, err := conn.Write(buildNBSTATQuery(txID)); err != nil {
		return nil, fmt.Errorf("write NBSTAT query: %w", err)
	}
	buf := make([]byte, netbiosMaxPacketBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read NBSTAT response: %w", err)
	}
	return parseNBSTATResponse(buf[:n], txID, targetIP)
}

func enrichNetBIOSBatchPort(ctx context.Context, ips []string, port int, timeout time.Duration) map[string]NetBIOSInfo {
	out := make(map[string]NetBIOSInfo)
	if ctx == nil || len(ips) == 0 {
		return out
	}
	seen := make(map[string]struct{}, len(ips))
	var mu sync.Mutex
	var g errgroup.Group
	g.SetLimit(netbiosBatchConcurrency)
	for _, rawIP := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			continue
		}
		targetIP := addr.Unmap().String()
		if _, exists := seen[targetIP]; exists {
			continue
		}
		seen[targetIP] = struct{}{}
		g.Go(func() error {
			if ctx.Err() == nil {
				if info, qErr := queryNetBIOSPort(ctx, targetIP, port, timeout); qErr == nil && info != nil {
					mu.Lock()
					out[targetIP] = *info
					mu.Unlock()
				}
			}
			return nil
		})
	}
	_ = g.Wait()
	return out
}

func buildNBSTATQuery(txID uint16) []byte {
	pkt := make([]byte, 50)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	pkt[12] = 0x20
	copy(pkt[13:45], "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	binary.BigEndian.PutUint16(pkt[46:48], netbiosTypeNBSTAT)
	binary.BigEndian.PutUint16(pkt[48:50], netbiosClassIN)
	return pkt
}

func parseNBSTATResponse(pkt []byte, expectedTxID uint16, ip string) (*NetBIOSInfo, error) {
	if len(pkt) < 12 || binary.BigEndian.Uint16(pkt[0:2]) != expectedTxID {
		return nil, fmt.Errorf("%w: invalid header or transaction ID", errNetBIOSMalformed)
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	qdCount, anCount := int(binary.BigEndian.Uint16(pkt[4:6])), int(binary.BigEndian.Uint16(pkt[6:8]))
	if flags&0x8000 == 0 || flags&0x000F != 0 || anCount < 1 {
		return nil, fmt.Errorf("%w: unexpected flags %#04x or zero answers", errNetBIOSMalformed, flags)
	}
	offset := 12
	var err error
	for range qdCount {
		if offset, err = skipDNSName(pkt, offset); err != nil || offset+4 > len(pkt) {
			return nil, fmt.Errorf("%w: invalid question", errNetBIOSMalformed)
		}
		offset += 4
	}
	for range anCount {
		if offset, err = skipDNSName(pkt, offset); err != nil || offset+10 > len(pkt) {
			return nil, fmt.Errorf("%w: invalid answer header", errNetBIOSMalformed)
		}
		rrType, rrClass := binary.BigEndian.Uint16(pkt[offset:offset+2]), binary.BigEndian.Uint16(pkt[offset+2:offset+4])
		rdLen := int(binary.BigEndian.Uint16(pkt[offset+8 : offset+10]))
		offset += 10
		if offset+rdLen > len(pkt) {
			return nil, fmt.Errorf("%w: truncated answer rdata", errNetBIOSMalformed)
		}
		if rrType == netbiosTypeNBSTAT && rrClass == netbiosClassIN && rdLen >= 1 {
			return parseNBSTATRData(pkt[offset:offset+rdLen], ip)
		}
		offset += rdLen
	}
	return nil, fmt.Errorf("%w: no NBSTAT answer record found", errNetBIOSMalformed)
}

func skipDNSName(pkt []byte, offset int) (int, error) {
	for range 64 {
		if offset >= len(pkt) {
			return 0, errNetBIOSMalformed
		}
		l := int(pkt[offset])
		if l == 0 {
			return offset + 1, nil
		}
		if l&0xC0 == 0xC0 && offset+2 <= len(pkt) {
			return offset + 2, nil
		}
		if l&0xC0 != 0 || offset+1+l > len(pkt) {
			return 0, errNetBIOSMalformed
		}
		offset += 1 + l
	}
	return 0, errNetBIOSMalformed
}

func parseNBSTATRData(rdata []byte, ip string) (*NetBIOSInfo, error) {
	numNames := int(rdata[0])
	if 1+numNames*18 > len(rdata) {
		return nil, fmt.Errorf("%w: truncated name table", errNetBIOSMalformed)
	}
	info, seen := &NetBIOSInfo{IP: ip}, make(map[string]struct{}, numNames)
	for i := range numNames {
		entry := rdata[1+i*18 : 1+(i+1)*18]
		name := strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsPrint(r) && !unicode.IsControl(r) {
				return r
			}
			return -1
		}, strings.TrimRight(string(entry[:15]), " \x00")))
		if name == "" || strings.Contains(name, "__MSBROWSE__") {
			continue
		}
		if _, exists := seen[name]; !exists {
			seen[name] = struct{}{}
			info.Names = append(info.Names, name)
		}
		suffix, isGroup := entry[15], binary.BigEndian.Uint16(entry[16:18])&netbiosGroupFlag != 0
		if isGroup && (info.Workgroup == "" || suffix == 0x00) {
			info.Workgroup = name
		} else if !isGroup && (info.NetBIOSName == "" || suffix == 0x00) {
			info.NetBIOSName = name
		}
	}
	return info, nil
}
