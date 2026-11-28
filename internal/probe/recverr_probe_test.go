package probe

import (
	"context"
	"encoding/binary"
	"net"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildSyntheticLinuxCmsg(level, cmsgType int32, payload []byte) []byte {
	hdrLen, align := 16, 8
	if strconv.IntSize == 32 {
		hdrLen, align = 12, 4
	}
	alignedPayload := (len(payload) + align - 1) &^ (align - 1)
	buf := make([]byte, hdrLen+alignedPayload)
	if hdrLen == 16 {
		binary.NativeEndian.PutUint64(buf[0:8], uint64(hdrLen+len(payload)))
		binary.NativeEndian.PutUint32(buf[8:12], uint32(level))     // #nosec G115
		binary.NativeEndian.PutUint32(buf[12:16], uint32(cmsgType)) // #nosec G115
	} else {
		binary.NativeEndian.PutUint32(buf[0:4], uint32(hdrLen+len(payload))) // #nosec G115
		binary.NativeEndian.PutUint32(buf[4:8], uint32(level))               // #nosec G115
		binary.NativeEndian.PutUint32(buf[8:12], uint32(cmsgType))           // #nosec G115
	}
	copy(buf[hdrLen:], payload)
	return buf
}

func buildRecverrData(errno uint32, origin, icmpType, icmpCode uint8, ip net.IP) []byte {
	var offender []byte
	if ip4 := ip.To4(); ip4 != nil {
		offender = make([]byte, 16)
		binary.NativeEndian.PutUint16(offender[0:2], 2) // AF_INET
		copy(offender[4:8], ip4)
	} else {
		offender = make([]byte, 28)
		binary.NativeEndian.PutUint16(offender[0:2], 10) // AF_INET6
		copy(offender[8:24], ip.To16())
	}
	data := make([]byte, 16+len(offender))
	binary.NativeEndian.PutUint32(data[0:4], errno)
	data[4], data[5], data[6] = origin, icmpType, icmpCode
	copy(data[16:], offender)
	return data
}

func TestParseRecverrControlMessage(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("IP_RECVERR control messages are Linux-only")
	}

	// IPv4 ICMP Time Exceeded (level=0 IPPROTO_IP, type=11 IP_RECVERR, origin=2 SO_EE_ORIGIN_ICMP)
	v4TE := buildSyntheticLinuxCmsg(0, 11, buildRecverrData(113, 2, 11, 0, net.ParseIP("10.10.1.1")))
	ev, ok := ParseRecverrControlMessage(v4TE)
	require.True(t, ok)
	assert.True(t, ev.IsIPv4 && ev.IsICMP && ev.TimeExceed)
	assert.False(t, ev.DestUnreach || ev.PortUnreach)
	assert.Equal(t, "10.10.1.1", ev.OffenderIP)

	// IPv4 ICMP Port Unreachable (Type 3, Code 3)
	v4PU := buildSyntheticLinuxCmsg(0, 11, buildRecverrData(111, 2, 3, 3, net.ParseIP("192.0.2.50")))
	evPU, ok := ParseRecverrControlMessage(v4PU)
	require.True(t, ok)
	assert.True(t, evPU.IsIPv4 && evPU.IsICMP && evPU.DestUnreach && evPU.PortUnreach)
	assert.False(t, evPU.TimeExceed)
	assert.Equal(t, "192.0.2.50", evPU.OffenderIP)

	// IPv6 ICMPv6 Time Exceeded (level=41 IPPROTO_IPV6, type=25 IPV6_RECVERR, origin=3)
	v6TE := buildSyntheticLinuxCmsg(41, 25, buildRecverrData(113, 3, 3, 0, net.ParseIP("2001:db8::1")))
	ev6TE, ok := ParseRecverrControlMessage(v6TE)
	require.True(t, ok)
	assert.False(t, ev6TE.IsIPv4)
	assert.True(t, ev6TE.IsICMP && ev6TE.TimeExceed)
	assert.Equal(t, "2001:db8::1", ev6TE.OffenderIP)

	// IPv6 ICMPv6 Port Unreachable (Type 1, Code 4)
	v6PU := buildSyntheticLinuxCmsg(41, 25, buildRecverrData(111, 3, 1, 4, net.ParseIP("2001:db8::99")))
	ev6PU, ok := ParseRecverrControlMessage(v6PU)
	require.True(t, ok)
	assert.True(t, ev6PU.IsICMP && ev6PU.DestUnreach && ev6PU.PortUnreach)
	assert.Equal(t, "2001:db8::99", ev6PU.OffenderIP)

	// Local error origin (origin=1 SO_EE_ORIGIN_LOCAL) sets IsICMP=false
	localOOB := buildSyntheticLinuxCmsg(0, 11, buildRecverrData(90, 1, 0, 0, net.ParseIP("0.0.0.0")))
	evLocal, ok := ParseRecverrControlMessage(localOOB)
	require.True(t, ok)
	assert.False(t, evLocal.IsICMP)
	assert.Empty(t, evLocal.OffenderIP)

	// Invalid / non-RECVERR / truncated buffers rejected cleanly
	_, okEmpty := ParseRecverrControlMessage(nil)
	assert.False(t, okEmpty)
	_, okOther := ParseRecverrControlMessage(buildSyntheticLinuxCmsg(1, 2, []byte{1, 2, 3, 4}))
	assert.False(t, okOther)
	_, okShort := ParseRecverrControlMessage(buildSyntheticLinuxCmsg(0, 11, []byte{1, 2, 3}))
	assert.False(t, okShort)
}

func TestNormalizeMTRProtocol(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "", want: "auto"},
		{in: "  AUTO ", want: "auto"},
		{in: "udp", want: "udp"},
		{in: " ICMP ", want: "icmp"},
		{in: "TcP", want: "tcp"},
		{in: "sctp", wantErr: true},
	}
	for _, tc := range cases {
		got, err := normalizeMTRProtocol(tc.in)
		if tc.wantErr {
			require.ErrorIs(t, err, errInvalidMTRProtocol)
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, tc.want, got)
	}

	_, err := ExecuteMTRQuality(context.Background(), MTRParams{Target: "127.0.0.1", Protocol: "quic"}, nil)
	require.ErrorIs(t, err, errInvalidMTRProtocol)
}

func TestECMPHopAccumulatorAndPTRResolution(t *testing.T) {
	var acc hopAccumulator
	acc.record(0, "10.0.0.1", 10.0, true, "198.51.100.9")
	acc.record(1, "10.0.0.2", 20.0, true, "198.51.100.9")
	acc.record(2, "", 0, false, "198.51.100.9")
	acc.record(3, "10.0.0.1", 14.0, true, "198.51.100.9")

	hop := buildECMPHop(2, &acc)
	assert.Equal(t, 2, hop.Hop)
	assert.Equal(t, "10.0.0.1", hop.IP)
	assert.Equal(t, 4, hop.Sent)
	assert.Equal(t, 3, hop.Received)
	assert.InDelta(t, 25.0, hop.LossPct, 1e-9)
	assert.InDelta(t, 10.0, hop.BestMs, 1e-9)
	assert.InDelta(t, 20.0, hop.WorstMs, 1e-9)
	assert.InDelta(t, 44.0/3.0, hop.AvgMs, 1e-9)
	assert.InDelta(t, 14.0, hop.LastMs, 1e-9)

	require.Len(t, hop.Probes, 4)
	assert.Equal(t, 1, hop.Probes[0].Cycle)
	assert.Equal(t, "10.0.0.2", hop.Probes[1].IP)
	assert.True(t, hop.Probes[2].TimedOut)
	assert.Equal(t, "*", hop.Probes[2].IP)

	require.Len(t, hop.Responders, 2)
	assert.Equal(t, "10.0.0.1", hop.Responders[0].IP)
	assert.InDelta(t, 12.0, hop.Responders[0].AvgMs, 1e-9)
	require.Len(t, hop.Responders[0].ProbeRTTs, 4)
	require.NotNil(t, hop.Responders[0].ProbeRTTs[0])
	assert.Nil(t, hop.Responders[0].ProbeRTTs[1])
	assert.Nil(t, hop.Responders[0].ProbeRTTs[2])
	require.NotNil(t, hop.Responders[0].ProbeRTTs[3])
	assert.Equal(t, "10.0.0.2", hop.Responders[1].IP)
	assert.InDelta(t, 20.0, hop.Responders[1].AvgMs, 1e-9)
	require.NotNil(t, hop.Responders[1].ProbeRTTs[1])

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for buf := make([]byte, 512); ; {
			n, addr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			var req dns.Msg
			if req.Unpack(buf[:n]) != nil {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(&req)
			for _, q := range req.Question {
				if q.Qtype != dns.TypePTR {
					continue
				}
				target := "ecmp-a.example.net."
				if q.Name == "2.0.0.10.in-addr.arpa." {
					target = "ecmp-b.example.net."
				}
				resp.Answer = append(resp.Answer, &dns.PTR{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
					Ptr: target,
				})
			}
			if wire, packErr := resp.Pack(); packErr == nil {
				_, _ = pc.WriteTo(wire, addr)
			}
		}
	}()
	origPreferGo, origDial := net.DefaultResolver.PreferGo, net.DefaultResolver.Dial
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, pc.LocalAddr().String())
	}
	t.Cleanup(func() {
		_ = pc.Close()
		<-done
		net.DefaultResolver.PreferGo, net.DefaultResolver.Dial = origPreferGo, origDial
	})

	hops := []MTRHop{hop}
	resolveMTRHopHostnames(context.Background(), hops)
	assert.Equal(t, "ecmp-a.example.net", hops[0].Hostname)
	assert.Equal(t, "ecmp-a.example.net", hops[0].Responders[0].Hostname)
	assert.Equal(t, "ecmp-b.example.net", hops[0].Responders[1].Hostname)
	assert.Equal(t, "ecmp-a.example.net", hops[0].Probes[0].Hostname)
	assert.Equal(t, "ecmp-b.example.net", hops[0].Probes[1].Hostname)
	assert.Empty(t, hops[0].Probes[2].Hostname)
	assert.Equal(t, "ecmp-a.example.net", hops[0].Probes[3].Hostname)
}

func TestExecuteRecverrWaveValidationAndLoopback(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	//nolint:staticcheck // Intentionally verifying nil context guard.
	nilRes := ExecuteRecverrWave(nil, net.ParseIP("127.0.0.1"), "udp", 3, 2, 200*time.Millisecond)
	assert.False(t, nilRes.Reached)
	assert.InDelta(t, 100.0, nilRes.DestLossPct, 1e-9)

	badProto := ExecuteRecverrWave(ctx, net.ParseIP("127.0.0.1"), "sctp", 3, 2, 200*time.Millisecond)
	assert.False(t, badProto.Reached)

	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	canceledRes := ExecuteRecverrWave(canceledCtx, net.ParseIP("127.0.0.1"), "udp", 3, 2, 200*time.Millisecond)
	assert.False(t, canceledRes.Reached)

	if runtime.GOOS != "linux" {
		return
	}
	for _, proto := range []string{"udp", "tcp"} {
		res := ExecuteRecverrWave(ctx, net.ParseIP("127.0.0.1"), proto, 3, 2, 300*time.Millisecond)
		require.NotNil(t, res)
		assert.True(t, res.Reached, "protocol %s failed to reach 127.0.0.1", proto)
		require.NotEmpty(t, res.Hops)
		last := res.Hops[len(res.Hops)-1]
		assert.Equal(t, "127.0.0.1", last.IP)
		assert.Equal(t, "Destination", last.Segment)
		assert.NotEmpty(t, last.Responders)
		assert.NotEmpty(t, last.Probes)

		mtrRes, err := ExecuteMTRQuality(ctx, MTRParams{Target: "127.0.0.1", MaxHops: 3, Cycles: 2, TimeoutMS: 250, Protocol: proto}, nil)
		require.NoError(t, err)
		assert.True(t, mtrRes.Reached)
		require.NotEmpty(t, mtrRes.Hops)
		assert.NotEmpty(t, mtrRes.Hops[len(mtrRes.Hops)-1].Responders)
	}
}
