package traceroute

import (
	"context"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/probe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTracerouteProtocolValidationAndDefaults(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 30, defaultMaxHops)
	assert.Equal(t, 3, defaultProbesPerHop)

	for _, tc := range []struct {
		raw, want string
		wantErr   bool
	}{
		{"", "auto", false},
		{" AUTO ", "auto", false},
		{"udp", "udp", false},
		{"ICMP", "icmp", false},
		{"TcP", "tcp", false},
		{"sctp", "", true},
	} {
		got, err := normalizeTracerouteProtocol(tc.raw)
		if tc.wantErr {
			require.ErrorIs(t, err, errInvalidTracerouteProtocol)
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, tc.want, got)
	}

	_, err := Execute(context.Background(), TracerouteParams{Target: "127.0.0.1", Protocol: "quic"}, nil)
	require.ErrorIs(t, err, errInvalidTracerouteProtocol)

	deps := execDeps{
		lookPath: func(string) (string, error) { return "", errors.New("no cli") },
		icmpExec: func(_ context.Context, target, resolvedIP string, maxHops, _ int) (*TracerouteResponse, error) {
			return &TracerouteResponse{
				Target: target, ResolvedIP: resolvedIP, ProbeMode: "icmp", MaxHops: maxHops,
				ReachedDestination: true, Hops: []HopResult{{Hop: 1, IP: resolvedIP, RTTMs: []float64{1, 1, 1}, AvgRTTMs: 1}},
			}, nil
		},
		lookupAddr: func(context.Context, string) ([]string, error) { return nil, errors.New("no PTR") },
	}
	resDefault, err := executeWithDeps(context.Background(), TracerouteParams{Target: "127.0.0.1"}, nil, deps)
	require.NoError(t, err)
	assert.Equal(t, 30, resDefault.MaxHops)
	assert.Equal(t, "auto", resDefault.Protocol)

	neg, huge := -5, 99
	resNeg, err := executeWithDeps(context.Background(), TracerouteParams{Target: "127.0.0.1", MaxHops: &neg}, nil, deps)
	require.NoError(t, err)
	assert.Equal(t, 1, resNeg.MaxHops)

	resHuge, err := executeWithDeps(context.Background(), TracerouteParams{Target: "127.0.0.1", MaxHops: &huge}, nil, deps)
	require.NoError(t, err)
	assert.Equal(t, 30, resHuge.MaxHops)
}

func TestTracerouteProtocolRoutingAndAutoCascade(t *testing.T) {
	t.Parallel()
	noPTR := func(context.Context, string) ([]string, error) { return nil, errors.New("no PTR") }

	t.Run("auto_picks_udp_recverr_when_icmp_fails", func(t *testing.T) {
		t.Parallel()
		var icmpCalls, recverrCalls, tcpCalls int
		deps := execDeps{
			lookPath:   func(string) (string, error) { return "", errors.New("no cli") },
			lookupAddr: noPTR,
			icmpExec: func(context.Context, string, string, int, int) (*TracerouteResponse, error) {
				icmpCalls++
				return nil, errors.New("icmp permission denied")
			},
			recverrFunc: func(_ context.Context, ip net.IP, proto string, maxHops, cycles int, _ time.Duration) *probe.MTRResult {
				recverrCalls++
				assert.Equal(t, "udp", proto)
				assert.Equal(t, 3, cycles)
				return &probe.MTRResult{
					ProbeMode: "udp_recverr", MaxHops: maxHops, Reached: true,
					Hops: []probe.MTRHop{
						{Hop: 1, IP: "10.0.0.1", Sent: 3, Received: 3, AvgMs: 1.5},
						{Hop: 2, IP: ip.String(), Sent: 3, Received: 3, AvgMs: 3.0},
					},
				}
			},
			tcpFallbackFunc: func(context.Context, net.IP, int, time.Duration) *probe.MTRResult {
				tcpCalls++
				return nil
			},
		}
		res, err := executeWithDeps(context.Background(), TracerouteParams{Target: "127.0.0.1"}, nil, deps)
		require.NoError(t, err)
		assert.Equal(t, []int{1, 1, 0}, []int{icmpCalls, recverrCalls, tcpCalls})
		assert.Equal(t, "udp_recverr", res.ProbeMode)
		assert.True(t, res.ReachedDestination)
	})

	t.Run("auto_picks_more_responding_hops_when_none_reached", func(t *testing.T) {
		t.Parallel()
		deps := execDeps{
			lookPath:   func(string) (string, error) { return "", errors.New("no cli") },
			lookupAddr: noPTR,
			icmpExec: func(context.Context, string, string, int, int) (*TracerouteResponse, error) {
				return &TracerouteResponse{ProbeMode: "icmp", Hops: []HopResult{{Hop: 1, IP: "10.0.0.1", RTTMs: []float64{1}}}}, nil
			},
			recverrFunc: func(context.Context, net.IP, string, int, int, time.Duration) *probe.MTRResult {
				return &probe.MTRResult{
					ProbeMode: "udp_recverr", Reached: false,
					Hops: []probe.MTRHop{
						{Hop: 1, IP: "10.0.0.1", Sent: 3, Received: 3, AvgMs: 1},
						{Hop: 2, IP: "10.0.0.2", Sent: 3, Received: 3, AvgMs: 2},
						{Hop: 3, IP: "10.0.0.3", Sent: 3, Received: 3, AvgMs: 3},
					},
				}
			},
			tcpFallbackFunc: func(context.Context, net.IP, int, time.Duration) *probe.MTRResult {
				return &probe.MTRResult{ProbeMode: "tcp_443", Hops: []probe.MTRHop{{Hop: 1, IP: "10.0.0.1", Sent: 3, Received: 2, AvgMs: 1}}}
			},
		}
		res, err := executeWithDeps(context.Background(), TracerouteParams{Target: "127.0.0.1", Protocol: "auto"}, nil, deps)
		require.NoError(t, err)
		assert.Equal(t, "udp_recverr", res.ProbeMode)
		assert.Len(t, res.Hops, 3)
	})

	t.Run("explicit_udp_tcp_icmp_routing", func(t *testing.T) {
		t.Parallel()
		for _, proto := range []string{"udp", "tcp", "icmp"} {
			var gotProto string
			deps := execDeps{
				lookPath:   func(string) (string, error) { return "", errors.New("no cli") },
				lookupAddr: noPTR,
				icmpExec: func(_ context.Context, target, resolvedIP string, maxHops, _ int) (*TracerouteResponse, error) {
					gotProto = "icmp"
					return &TracerouteResponse{Target: target, ResolvedIP: resolvedIP, ProbeMode: "icmp", MaxHops: maxHops, ReachedDestination: true, Hops: []HopResult{{Hop: 1, IP: resolvedIP, RTTMs: []float64{1, 1, 1}}}}, nil
				},
				recverrFunc: func(_ context.Context, ip net.IP, p string, maxHops, _ int, _ time.Duration) *probe.MTRResult {
					gotProto = p
					return &probe.MTRResult{ProbeMode: p + "_recverr", MaxHops: maxHops, Reached: true, Hops: []probe.MTRHop{{Hop: 1, IP: ip.String(), Sent: 3, Received: 3, AvgMs: 1}}}
				},
			}
			res, err := executeWithDeps(context.Background(), TracerouteParams{Target: "127.0.0.1", Protocol: proto}, nil, deps)
			require.NoError(t, err)
			assert.Equal(t, proto, gotProto)
			assert.Equal(t, proto, res.Protocol)
			assert.True(t, res.ReachedDestination)
		}
	})
}

func TestTracerouteECMPConversionAndMultiResponderPTR(t *testing.T) {
	t.Parallel()

	r1, r2 := 10.0, 20.0
	deps := execDeps{
		lookPath: func(string) (string, error) { return "", errors.New("no cli") },
		lookupAddr: func(_ context.Context, addr string) ([]string, error) {
			switch addr {
			case "10.0.0.1":
				return []string{"ecmp-a.example.net."}, nil
			case "10.0.0.2":
				return []string{"ecmp-b.example.net."}, nil
			case "127.0.0.1":
				return []string{"localhost."}, nil
			default:
				return nil, errors.New("no PTR")
			}
		},
		recverrFunc: func(_ context.Context, ip net.IP, _ string, maxHops, _ int, _ time.Duration) *probe.MTRResult {
			return &probe.MTRResult{
				ProbeMode: "udp_recverr", MaxHops: maxHops, Reached: true,
				Hops: []probe.MTRHop{
					{
						Hop: 1, IP: "10.0.0.1", Sent: 3, Received: 2, AvgMs: 15.0,
						Responders: []probe.MTRHopResponder{
							{IP: "10.0.0.1", ProbeRTTs: []*float64{&r1, nil, nil}, AvgMs: 10.0},
							{IP: "10.0.0.2", ProbeRTTs: []*float64{nil, &r2, nil}, AvgMs: 20.0},
						},
						Probes: []probe.MTRProbeSample{
							{Cycle: 1, IP: "10.0.0.1", RTTMs: 10.0},
							{Cycle: 2, IP: "10.0.0.2", RTTMs: 20.0},
							{Cycle: 3, IP: "*", TimedOut: true},
						},
					},
					{Hop: 2, IP: ip.String(), Sent: 3, Received: 3, AvgMs: 1.0},
				},
			}
		},
	}

	res, err := executeWithDeps(context.Background(), TracerouteParams{Target: "127.0.0.1", Protocol: "udp"}, nil, deps)
	require.NoError(t, err)
	require.Len(t, res.Hops, 2)

	h1 := res.Hops[0]
	assert.Equal(t, "ecmp-a.example.net", h1.Hostname)
	assert.Equal(t, []float64{10.0, 20.0}, h1.RTTMs)
	require.Len(t, h1.Responders, 2)
	assert.Equal(t, "ecmp-a.example.net", h1.Responders[0].Hostname)
	assert.InDelta(t, 10.0, h1.Responders[0].AvgRTTMs, 1e-9)
	require.NotNil(t, h1.Responders[0].ProbeRTTs[0])
	assert.Nil(t, h1.Responders[0].ProbeRTTs[1])
	assert.Equal(t, "ecmp-b.example.net", h1.Responders[1].Hostname)
	assert.InDelta(t, 20.0, h1.Responders[1].AvgRTTMs, 1e-9)
	require.NotNil(t, h1.Responders[1].ProbeRTTs[1])

	require.Len(t, h1.Probes, 3)
	assert.Equal(t, 1, h1.Probes[0].Probe)
	assert.Equal(t, "ecmp-a.example.net", h1.Probes[0].Hostname)
	assert.Equal(t, "ecmp-b.example.net", h1.Probes[1].Hostname)
	assert.True(t, h1.Probes[2].TimedOut)
	assert.Empty(t, h1.Probes[2].Hostname)

	// Single-responder hop 2 gets synthesized Responders/Probes and PTR hostname
	h2 := res.Hops[1]
	assert.Equal(t, "localhost", h2.Hostname)
	require.Len(t, h2.Responders, 1)
	assert.Equal(t, "localhost", h2.Responders[0].Hostname)
	require.Len(t, h2.Probes, 3)
	assert.Equal(t, "localhost", h2.Probes[0].Hostname)

	// Silent hop remains unsynthesized
	hops := []HopResult{{Hop: 1, IP: "*", Silent: true, TimedOut: true}}
	synthesizeSingleResponderHops(hops)
	assert.Empty(t, hops[0].Responders)
	assert.Empty(t, hops[0].Probes)
}

func TestExecuteRecverrLiveLoopbackUDPAndTCP(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, proto := range []string{"udp", "tcp"} {
		maxHops := 3
		res, err := Execute(ctx, TracerouteParams{Target: "127.0.0.1", MaxHops: &maxHops, Protocol: proto}, nil)
		require.NoError(t, err)
		assert.Equal(t, proto, res.Protocol)
		assert.True(t, res.ReachedDestination, "protocol %s failed on loopback", proto)
		require.NotEmpty(t, res.Hops)
		last := res.Hops[len(res.Hops)-1]
		assert.Equal(t, "127.0.0.1", last.IP)
		assert.Equal(t, "Destination", last.Segment)
		assert.NotEmpty(t, last.Responders)
		assert.NotEmpty(t, last.Probes)
		assert.Equal(t, 0.0, res.DestLossPct)
	}
}
