package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// LANDeviceRecord represents a discovered LAN or cross-VLAN host tracked across scans.
type LANDeviceRecord struct {
	DeviceKey   string `json:"device_key"`
	IP          string `json:"ip"`
	MAC         string `json:"mac"`
	Hostname    string `json:"hostname"`
	Vendor      string `json:"vendor"`
	Segment     string `json:"segment"`
	NetBIOSName string `json:"netbios_name"`
	Workgroup   string `json:"workgroup"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
}

// LANDeviceSegmentCounts summarizes persisted LAN devices grouped by MAC/topology segment.
type LANDeviceSegmentCounts struct {
	Total        int `json:"total"`
	PhysicalUAA  int `json:"physical_uaa"`
	ContainerLAA int `json:"container_laa"`
	Routed       int `json:"routed"`
}

const (
	defaultLANDeviceSegment = "uaa"

	upsertLANDeviceSQL = `INSERT INTO lan_devices (
	device_key, ip, mac, hostname, vendor, segment, netbios_name, workgroup, first_seen, last_seen
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(device_key) DO UPDATE SET
	ip = excluded.ip,
	mac = excluded.mac,
	hostname = excluded.hostname,
	vendor = excluded.vendor,
	segment = excluded.segment,
	netbios_name = excluded.netbios_name,
	workgroup = excluded.workgroup,
	last_seen = excluded.last_seen
RETURNING device_key, ip, mac, hostname, vendor, segment, netbios_name, workgroup, first_seen, last_seen;`

	listLANDevicesSQL = `SELECT device_key, ip, mac, hostname, vendor, segment, netbios_name, workgroup, first_seen, last_seen
FROM lan_devices
ORDER BY last_seen DESC, ip ASC, device_key ASC
LIMIT ?;`

	countLANDevicesBySegmentSQL = `SELECT segment, COUNT(*) FROM lan_devices GROUP BY segment;`
)

// UpsertLANDevices inserts or updates discovered LAN devices in a single transaction,
// preserving each existing row's original first_seen while advancing last_seen,
// and returns the hydrated records keyed by device_key.
func (s *JobStore) UpsertLANDevices(ctx context.Context, devices []LANDeviceRecord, nowUnix int64) (map[string]LANDeviceRecord, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}
	if len(devices) == 0 {
		return map[string]LANDeviceRecord{}, nil
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().UTC().Unix()
	}

	normalized := make([]LANDeviceRecord, len(devices))
	for i := range devices {
		rec, err := normalizeLANDevice(&devices[i], nowUnix)
		if err != nil {
			return nil, err
		}
		normalized[i] = rec
	}

	tx, err := s.rwDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin lan devices tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	hydrated, err := upsertLANDevicesTx(ctx, tx, normalized)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit lan devices tx: %w", err)
	}
	return hydrated, nil
}

// ListLANDevices returns stored LAN device records ordered newest last_seen first via the read-only pool.
func (s *JobStore) ListLANDevices(ctx context.Context, limit int) ([]LANDeviceRecord, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}
	if limit <= 0 {
		limit = defaultListLimit
	}

	rows, err := s.roDB.QueryContext(ctx, listLANDevicesSQL, limit)
	if err != nil {
		return nil, fmt.Errorf("list lan devices: %w", err)
	}
	defer func() { _ = rows.Close() }()

	devices := []LANDeviceRecord{}
	for rows.Next() {
		rec, scanErr := scanLANDevice(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		devices = append(devices, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate lan device rows: %w", err)
	}
	return devices, nil
}

// CountLANDevicesBySegment returns exact persisted LAN device totals grouped by segment via the read-only pool.
func (s *JobStore) CountLANDevicesBySegment(ctx context.Context) (LANDeviceSegmentCounts, error) {
	if ctx == nil {
		return LANDeviceSegmentCounts{}, errors.New("context must not be nil")
	}
	if s == nil || s.roDB == nil {
		return LANDeviceSegmentCounts{}, errors.New("job store is not initialized")
	}

	rows, err := s.roDB.QueryContext(ctx, countLANDevicesBySegmentSQL)
	if err != nil {
		return LANDeviceSegmentCounts{}, fmt.Errorf("count lan devices by segment: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var counts LANDeviceSegmentCounts
	for rows.Next() {
		var segment string
		var n int
		if scanErr := rows.Scan(&segment, &n); scanErr != nil {
			return LANDeviceSegmentCounts{}, fmt.Errorf("scan lan device segment count: %w", scanErr)
		}
		counts.Total += n
		switch segment {
		case "uaa":
			counts.PhysicalUAA += n
		case "laa":
			counts.ContainerLAA += n
		case "routed":
			counts.Routed += n
		}
	}
	if err := rows.Err(); err != nil {
		return LANDeviceSegmentCounts{}, fmt.Errorf("iterate lan device segment counts: %w", err)
	}
	return counts, nil
}

func upsertLANDevicesTx(ctx context.Context, tx *sql.Tx, devices []LANDeviceRecord) (map[string]LANDeviceRecord, error) {
	stmt, err := tx.PrepareContext(ctx, upsertLANDeviceSQL)
	if err != nil {
		return nil, fmt.Errorf("prepare lan device upsert: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	hydrated := make(map[string]LANDeviceRecord, len(devices))
	for i := range devices {
		rec := devices[i]
		row := stmt.QueryRowContext(
			ctx,
			rec.DeviceKey, rec.IP, rec.MAC, rec.Hostname, rec.Vendor,
			rec.Segment, rec.NetBIOSName, rec.Workgroup, rec.FirstSeen, rec.LastSeen,
		)
		out, scanErr := scanLANDevice(row)
		if scanErr != nil {
			return nil, fmt.Errorf("upsert lan device %q: %w", rec.DeviceKey, scanErr)
		}
		hydrated[out.DeviceKey] = out
	}
	return hydrated, nil
}

func normalizeLANDevice(rec *LANDeviceRecord, nowUnix int64) (LANDeviceRecord, error) {
	key := strings.TrimSpace(rec.DeviceKey)
	if key == "" {
		return LANDeviceRecord{}, errors.New("lan device device_key must not be empty")
	}
	firstSeen := rec.FirstSeen
	if firstSeen <= 0 {
		firstSeen = nowUnix
	}
	return LANDeviceRecord{
		DeviceKey:   key,
		IP:          strings.TrimSpace(rec.IP),
		MAC:         strings.TrimSpace(rec.MAC),
		Hostname:    strings.TrimSpace(rec.Hostname),
		Vendor:      strings.TrimSpace(rec.Vendor),
		Segment:     defaultIfBlank(rec.Segment, defaultLANDeviceSegment),
		NetBIOSName: strings.TrimSpace(rec.NetBIOSName),
		Workgroup:   strings.TrimSpace(rec.Workgroup),
		FirstSeen:   firstSeen,
		LastSeen:    nowUnix,
	}, nil
}

func scanLANDevice(scanner rowScanner) (LANDeviceRecord, error) {
	var rec LANDeviceRecord
	if err := scanner.Scan(
		&rec.DeviceKey, &rec.IP, &rec.MAC, &rec.Hostname, &rec.Vendor,
		&rec.Segment, &rec.NetBIOSName, &rec.Workgroup, &rec.FirstSeen, &rec.LastSeen,
	); err != nil {
		return LANDeviceRecord{}, fmt.Errorf("scan lan device: %w", err)
	}
	return rec, nil
}
