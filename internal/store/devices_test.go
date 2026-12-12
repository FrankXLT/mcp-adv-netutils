package store

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpsertLANDevicesPreservesFirstSeenAndAdvancesLastSeen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	t1 := int64(1700001000)
	firstBatch := []LANDeviceRecord{
		{
			DeviceKey:   "  aa:bb:cc:dd:ee:01 ",
			IP:          " 192.168.10.20 ",
			MAC:         " AA:BB:CC:DD:EE:01 ",
			Hostname:    "truenas.local",
			Vendor:      "Synology",
			Segment:     "uaa",
			NetBIOSName: "TRUENAS",
			Workgroup:   "WORKGROUP",
		},
		{
			DeviceKey: "10.20.30.40",
			IP:        "10.20.30.40",
			Segment:   "   ",
		},
	}

	got1, err := s.UpsertLANDevices(ctx, firstBatch, t1)
	require.NoError(t, err)
	require.Len(t, got1, 2)

	d1 := got1["aa:bb:cc:dd:ee:01"]
	assert.Equal(t, "192.168.10.20", d1.IP)
	assert.Equal(t, "AA:BB:CC:DD:EE:01", d1.MAC)
	assert.Equal(t, "truenas.local", d1.Hostname)
	assert.Equal(t, "Synology", d1.Vendor)
	assert.Equal(t, "uaa", d1.Segment)
	assert.Equal(t, "TRUENAS", d1.NetBIOSName)
	assert.Equal(t, "WORKGROUP", d1.Workgroup)
	assert.Equal(t, t1, d1.FirstSeen)
	assert.Equal(t, t1, d1.LastSeen)

	d2 := got1["10.20.30.40"]
	assert.Equal(t, "uaa", d2.Segment)
	assert.Equal(t, t1, d2.FirstSeen)
	assert.Equal(t, t1, d2.LastSeen)

	// Re-upsert with newer timestamp and even an explicit FirstSeen override; original first_seen must hold.
	t2 := int64(1700002500)
	secondBatch := []LANDeviceRecord{
		{
			DeviceKey:   "aa:bb:cc:dd:ee:01",
			IP:          "192.168.10.21",
			MAC:         "AA:BB:CC:DD:EE:01",
			Hostname:    "truenas-new.local",
			Vendor:      "Synology Inc.",
			Segment:     "uaa",
			NetBIOSName: "TRUENAS2",
			Workgroup:   "LAB",
			FirstSeen:   t2 + 999,
		},
		{
			DeviceKey: "10.20.30.40",
			IP:        "10.20.30.40",
			Segment:   "cross_vlan",
		},
	}

	got2, err := s.UpsertLANDevices(ctx, secondBatch, t2)
	require.NoError(t, err)
	require.Len(t, got2, 2)

	u1 := got2["aa:bb:cc:dd:ee:01"]
	assert.Equal(t, t1, u1.FirstSeen)
	assert.Equal(t, t2, u1.LastSeen)
	assert.Equal(t, "192.168.10.21", u1.IP)
	assert.Equal(t, "truenas-new.local", u1.Hostname)
	assert.Equal(t, "TRUENAS2", u1.NetBIOSName)
	assert.Equal(t, "LAB", u1.Workgroup)

	u2 := got2["10.20.30.40"]
	assert.Equal(t, t1, u2.FirstSeen)
	assert.Equal(t, t2, u2.LastSeen)
	assert.Equal(t, "cross_vlan", u2.Segment)

	// Third upsert touches only device 1 and adds a new device 3 at t3.
	t3 := int64(1700004000)
	got3, err := s.UpsertLANDevices(ctx, []LANDeviceRecord{
		{DeviceKey: "aa:bb:cc:dd:ee:01", IP: "192.168.10.21", Segment: "uaa"},
		{DeviceKey: "02:42:ac:11:00:02", IP: "172.17.0.2", MAC: "02:42:AC:11:00:02", Segment: "laa"},
	}, t3)
	require.NoError(t, err)
	require.Len(t, got3, 2)
	assert.Equal(t, t1, got3["aa:bb:cc:dd:ee:01"].FirstSeen)
	assert.Equal(t, t3, got3["aa:bb:cc:dd:ee:01"].LastSeen)
	assert.Equal(t, t3, got3["02:42:ac:11:00:02"].FirstSeen)
	assert.Equal(t, t3, got3["02:42:ac:11:00:02"].LastSeen)

	listed, err := s.ListLANDevices(ctx, 10)
	require.NoError(t, err)
	require.Len(t, listed, 3)
	assert.Equal(t, "02:42:ac:11:00:02", listed[0].DeviceKey)
	assert.Equal(t, "aa:bb:cc:dd:ee:01", listed[1].DeviceKey)
	assert.Equal(t, "10.20.30.40", listed[2].DeviceKey)
	assert.Equal(t, t1, listed[1].FirstSeen)
	assert.Equal(t, t3, listed[1].LastSeen)
	assert.Equal(t, t1, listed[2].FirstSeen)
	assert.Equal(t, t2, listed[2].LastSeen)
}

func TestUpsertAndListLANDevicesEdgeCasesAndROPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)
	require.True(t, s.separateRO)

	emptyList, err := s.ListLANDevices(ctx, 0)
	require.NoError(t, err)
	require.NotNil(t, emptyList)
	assert.Empty(t, emptyList)

	emptyMap, err := s.UpsertLANDevices(ctx, nil, 1700000000)
	require.NoError(t, err)
	require.NotNil(t, emptyMap)
	assert.Empty(t, emptyMap)

	// Invalid record in batch must reject without committing earlier records in the batch.
	_, err = s.UpsertLANDevices(ctx, []LANDeviceRecord{
		{DeviceKey: "valid-key", IP: "10.0.0.1"},
		{DeviceKey: "   ", IP: "10.0.0.2"},
	}, 1700000000)
	require.Error(t, err)

	afterErr, err := s.ListLANDevices(ctx, 10)
	require.NoError(t, err)
	assert.Empty(t, afterErr)

	// Nil context checks.
	var nilCtx context.Context
	_, err = s.UpsertLANDevices(nilCtx, []LANDeviceRecord{{DeviceKey: "k1"}}, 1700000000)
	require.Error(t, err)
	_, err = s.ListLANDevices(nilCtx, 10)
	require.Error(t, err)

	// nowUnix <= 0 defaults to current UTC unix time.
	gotNow, err := s.UpsertLANDevices(ctx, []LANDeviceRecord{
		{DeviceKey: "dev-a", IP: "192.168.1.50"},
		{DeviceKey: "dev-b", IP: "192.168.1.60"},
	}, 0)
	require.NoError(t, err)
	assert.Positive(t, gotNow["dev-a"].FirstSeen)
	assert.Equal(t, gotNow["dev-a"].FirstSeen, gotNow["dev-a"].LastSeen)

	// Limit is respected.
	limited, err := s.ListLANDevices(ctx, 1)
	require.NoError(t, err)
	require.Len(t, limited, 1)
	assert.Equal(t, "dev-a", limited[0].DeviceKey)

	// JSON serialization check.
	raw, err := json.Marshal(limited[0])
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(raw, &fields))
	for _, key := range []string{
		"device_key", "ip", "mac", "hostname", "vendor",
		"segment", "netbios_name", "workgroup", "first_seen", "last_seen",
	} {
		assert.Contains(t, fields, key)
	}

	// Verify read-only pool rejects writes to lan_devices.
	_, writeErr := s.roDB.ExecContext(
		ctx,
		`INSERT INTO lan_devices (device_key, ip, first_seen, last_seen) VALUES ('bad', '1.1.1.1', 1, 1);`,
	)
	require.Error(t, writeErr)
}

func TestCountLANDevicesBySegment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)
	require.True(t, s.separateRO)

	// Nil store, uninitialized roDB, and nil context must fail cleanly.
	var nilStore *JobStore
	_, err := nilStore.CountLANDevicesBySegment(ctx)
	require.Error(t, err)

	_, err = (&JobStore{}).CountLANDevicesBySegment(ctx)
	require.Error(t, err)

	var nilCtx context.Context
	_, err = s.CountLANDevicesBySegment(nilCtx)
	require.Error(t, err)

	// Empty store returns zero counts.
	emptyCounts, err := s.CountLANDevicesBySegment(ctx)
	require.NoError(t, err)
	assert.Equal(t, LANDeviceSegmentCounts{}, emptyCounts)

	// Mixed segments across uaa, laa, routed, plus an uncategorized segment.
	_, err = s.UpsertLANDevices(ctx, []LANDeviceRecord{
		{DeviceKey: "aa:bb:cc:dd:ee:01", IP: "192.168.1.10", Segment: "uaa"},
		{DeviceKey: "aa:bb:cc:dd:ee:02", IP: "192.168.1.11", Segment: "uaa"},
		{DeviceKey: "02:42:ac:11:00:02", IP: "172.17.0.2", Segment: "laa"},
		{DeviceKey: "10.20.30.40", IP: "10.20.30.40", Segment: "routed"},
		{DeviceKey: "10.20.30.41", IP: "10.20.30.41", Segment: "routed"},
		{DeviceKey: "10.20.30.42", IP: "10.20.30.42", Segment: "routed"},
		{DeviceKey: "10.99.0.5", IP: "10.99.0.5", Segment: "cross_vlan"},
	}, 1700005000)
	require.NoError(t, err)

	counts, err := s.CountLANDevicesBySegment(ctx)
	require.NoError(t, err)
	assert.Equal(t, LANDeviceSegmentCounts{
		Total:        7,
		PhysicalUAA:  2,
		ContainerLAA: 1,
		Routed:       3,
	}, counts)

	raw, err := json.Marshal(counts)
	require.NoError(t, err)
	var fields map[string]int
	require.NoError(t, json.Unmarshal(raw, &fields))
	assert.Equal(t, map[string]int{
		"total":         7,
		"physical_uaa":  2,
		"container_laa": 1,
		"routed":        3,
	}, fields)
}
