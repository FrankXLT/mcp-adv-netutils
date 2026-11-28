package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startOpenLoopbackTCP(t *testing.T) int {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	done := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	go func() {
		defer close(done)
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)
	return tcpAddr.Port
}

func allocateClosedLoopbackPort(t *testing.T) int {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)
	port := tcpAddr.Port
	require.NoError(t, ln.Close())
	return port
}

func TestSubnetPortScanOpenAndRefusedDetection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	openPort := startOpenLoopbackTCP(t)
	closedPort := allocateClosedLoopbackPort(t)
	if closedPort == openPort {
		closedPort = allocateClosedLoopbackPort(t)
	}

	// Mixed open + refused ports -> Alive=true, LivenessVia="tcp_open", both lists populated.
	resOpen, err := ExecuteSubnetPortScan(ctx, SubnetScanParams{
		CIDR:        "127.0.0.1/32",
		Ports:       []int{closedPort, openPort, openPort},
		TimeoutMS:   350,
		Concurrency: 8,
	}, guard)
	require.NoError(t, err)
	require.Len(t, resOpen, 1)

	host := resOpen[0]
	assert.Equal(t, "127.0.0.1", host.IP)
	assert.True(t, host.Alive)
	assert.Equal(t, []int{openPort}, host.OpenPorts)
	assert.Equal(t, []int{closedPort}, host.RefusedPorts)
	assert.Equal(t, livenessViaTCPOpen, host.LivenessVia)
	assert.Positive(t, host.RTTMs)

	raw, err := json.Marshal(host)
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(raw, &fields))
	for _, key := range []string{"ip", "alive", "open_ports", "refused_ports", "rtt_ms", "liveness_via"} {
		assert.Contains(t, fields, key)
	}

	// Refused-only port -> Alive=true, LivenessVia="tcp_rst" (cross-VLAN routed host behavior).
	resRST, err := ExecuteSubnetPortScan(ctx, SubnetScanParams{
		CIDR:      "127.0.0.1/32",
		Ports:     []int{closedPort},
		TimeoutMS: 350,
	}, guard)
	require.NoError(t, err)
	require.Len(t, resRST, 1)

	rstHost := resRST[0]
	assert.Equal(t, "127.0.0.1", rstHost.IP)
	assert.True(t, rstHost.Alive)
	assert.Empty(t, rstHost.OpenPorts)
	assert.Equal(t, []int{closedPort}, rstHost.RefusedPorts)
	assert.Equal(t, livenessViaTCPRST, rstHost.LivenessVia)
	assert.Positive(t, rstHost.RTTMs)
}

func TestSubnetPortScanCIDRAndGuardValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	guard, err := security.NewTargetGuard(nil, []string{"172.31.0.0/24"})
	require.NoError(t, err)

	var nilCtx context.Context
	_, err = ExecuteSubnetPortScan(nilCtx, SubnetScanParams{CIDR: "127.0.0.1/32"}, guard)
	require.ErrorIs(t, err, security.ErrTargetInvalid)

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = ExecuteSubnetPortScan(canceledCtx, SubnetScanParams{CIDR: "127.0.0.1/32"}, guard)
	require.ErrorIs(t, err, context.Canceled)

	for _, blank := range []string{"", "   \t "} {
		_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: blank}, guard)
		require.ErrorIs(t, err, security.ErrTargetInvalid)
	}

	_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: "10.0.0.0/8"}, guard)
	require.ErrorIs(t, err, errARPCIDRTooBroad)

	_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: "192.168.0.0/21"}, guard)
	require.ErrorIs(t, err, errARPCIDRTooBroad)

	_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: "fd00:1234::/64"}, guard)
	require.ErrorIs(t, err, errARPIPv4Required)

	_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: "169.254.10.0/24"}, guard)
	require.ErrorIs(t, err, security.ErrTargetDenied)

	_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: "172.31.0.0/24"}, guard)
	require.ErrorIs(t, err, security.ErrTargetDenied)

	privGuard, err := security.NewTargetGuardWithOptions(nil, nil, true)
	require.NoError(t, err)
	_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: "127.0.0.1/32"}, privGuard)
	require.ErrorIs(t, err, security.ErrTargetDenied)

	for _, badPorts := range [][]int{{0}, {65536}, {80, -1}} {
		_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: "127.0.0.1/32", Ports: badPorts}, guard)
		require.ErrorIs(t, err, security.ErrTargetInvalid)
	}

	tooManyPorts := make([]int, maxSubnetScanPorts+1)
	for i := range tooManyPorts {
		tooManyPorts[i] = i + 1
	}
	_, err = ExecuteSubnetPortScan(ctx, SubnetScanParams{CIDR: "127.0.0.1/32", Ports: tooManyPorts}, guard)
	require.ErrorIs(t, err, security.ErrTargetInvalid)
	assert.Contains(t, err.Error(), "too many ports")

	// nil TargetGuard still works via default metadata guard.
	closedPort := allocateClosedLoopbackPort(t)
	resNilGuard, err := ExecuteSubnetPortScan(ctx, SubnetScanParams{
		CIDR:  "127.0.0.1/32",
		Ports: []int{closedPort},
	}, nil)
	require.NoError(t, err)
	require.Len(t, resNilGuard, 1)
	assert.True(t, resNilGuard[0].Alive)
}

func TestSubnetPortScanDefaultsAndHelpers(t *testing.T) {
	t.Parallel()

	ports, err := normalizeSubnetPorts(nil)
	require.NoError(t, err)
	assert.Equal(t, []int{22, 80, 443, 445, 5000, 8000, 8080, 8123}, ports)
	ports[0] = 9999
	assert.Equal(t, 22, defaultSubnetScanPorts[0])

	sortedPorts, err := normalizeSubnetPorts([]int{8080, 22, 443, 22})
	require.NoError(t, err)
	assert.Equal(t, []int{22, 443, 8080}, sortedPorts)

	assert.Equal(t, 350*time.Millisecond, normalizeSubnetTimeout(0))
	assert.Equal(t, 150*time.Millisecond, normalizeSubnetTimeout(150))
	assert.Equal(t, 10000*time.Millisecond, normalizeSubnetTimeout(25000))

	assert.Equal(t, 48, normalizeSubnetConcurrency(0, 100))
	assert.Equal(t, 4, normalizeSubnetConcurrency(0, 4))
	assert.Equal(t, 128, normalizeSubnetConcurrency(500, 500))
	assert.Equal(t, 48, normalizeSubnetConcurrency(-5, 0))
	assert.Equal(t, 1, normalizeSubnetConcurrency(10, 1))

	assert.False(t, isConnectionRefused(nil))
	assert.False(t, isConnectionRefused(context.DeadlineExceeded))
	assert.True(t, isConnectionRefused(syscall.ECONNREFUSED))
	assert.True(t, isConnectionRefused(fmt.Errorf("dial failed: %w", syscall.ECONNREFUSED)))
	assert.True(t, isConnectionRefused(errors.New("dial tcp 10.0.0.1:80: connect: connection refused")))
}
