package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// PasskeyRecord represents a persisted WebAuthn credential without expiration.
type PasskeyRecord struct {
	ID           string   `json:"id"`
	RPID         string   `json:"rp_id"`
	UserID       string   `json:"user_id"`
	Name         string   `json:"name"`
	Algorithm    int      `json:"algorithm"`
	PublicKeyB64 string   `json:"public_key_b64"`
	AAGUID       string   `json:"aaguid"`
	DeviceType   string   `json:"device_type"`
	BackedUp     bool     `json:"backed_up"`
	Transports   []string `json:"transports"`
	SignCount    uint32   `json:"sign_count"`
	CreatedAt    int64    `json:"created_at"`
	LastUsedAt   int64    `json:"last_used_at"`
}

// TrustedIPRecord represents an allowlisted client IP or CIDR prefix.
type TrustedIPRecord struct {
	ID        string `json:"id"`
	CIDR      string `json:"cidr"`
	Label     string `json:"label"`
	CreatedAt int64  `json:"created_at"`
}

const (
	defaultPasskeyDeviceType = "multiDevice"
	trustedIPRandByteSize    = 6
	passkeyUserIDBytes       = 16
	passkeyUserIDKey         = "passkey_user_id"

	passkeyCols   = `id, rp_id, user_id, name, algorithm, public_key_cose, aaguid, device_type, backed_up, transports_json, sign_count, created_at, last_used_at`
	getSettingSQL = `SELECT value FROM studio_settings WHERE key = ?;`
)

var (
	// ErrInvalidAuthArg indicates a missing or invalid authentication or allowlist argument.
	ErrInvalidAuthArg = errors.New("invalid auth argument")
	// ErrConflict indicates a unique constraint conflict when inserting a record.
	ErrConflict = errors.New("record already exists")
)

// SavePasskey validates and persists a WebAuthn passkey record.
func (s *JobStore) SavePasskey(ctx context.Context, rec *PasskeyRecord) error {
	if rec == nil {
		return fmt.Errorf("%w: passkey record must not be nil", ErrInvalidAuthArg)
	}
	rec.ID, rec.RPID, rec.UserID = strings.TrimSpace(rec.ID), strings.TrimSpace(rec.RPID), strings.TrimSpace(rec.UserID)
	rec.Name, rec.PublicKeyB64 = strings.TrimSpace(rec.Name), strings.TrimSpace(rec.PublicKeyB64)
	rec.AAGUID, rec.DeviceType = strings.TrimSpace(rec.AAGUID), strings.TrimSpace(rec.DeviceType)
	if rec.ID == "" || rec.RPID == "" || rec.UserID == "" || rec.PublicKeyB64 == "" {
		return fmt.Errorf("%w: id, rp_id, user_id, and public_key_b64 must not be empty", ErrInvalidAuthArg)
	}
	if rec.DeviceType == "" {
		rec.DeviceType = defaultPasskeyDeviceType
	}
	if rec.CreatedAt <= 0 {
		rec.CreatedAt = time.Now().UTC().Unix()
	}
	transports := []string{}
	if rec.Transports != nil {
		transports = rec.Transports
	}
	transportsJSON, err := json.Marshal(transports)
	if err != nil {
		return fmt.Errorf("encode passkey transports: %w", err)
	}
	const q = `INSERT INTO webauthn_credentials (` + passkeyCols + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`
	if _, err := s.rwDB.ExecContext(ctx, q, rec.ID, rec.RPID, rec.UserID, rec.Name, rec.Algorithm, rec.PublicKeyB64, rec.AAGUID, rec.DeviceType, boolToInt(rec.BackedUp), string(transportsJSON), rec.SignCount, rec.CreatedAt, rec.LastUsedAt); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return fmt.Errorf("passkey %q: %w", rec.ID, ErrConflict)
		}
		return fmt.Errorf("save passkey %q: %w", rec.ID, err)
	}
	return nil
}

// GetPasskey retrieves a WebAuthn passkey by RP ID and credential ID via the read-only pool.
func (s *JobStore) GetPasskey(ctx context.Context, rpID, id string) (*PasskeyRecord, error) {
	rpID, id = strings.TrimSpace(rpID), strings.TrimSpace(id)
	const q = `SELECT ` + passkeyCols + ` FROM webauthn_credentials WHERE rp_id = ? AND id = ?;`
	rec, err := scanPasskey(s.roDB.QueryRowContext(ctx, q, rpID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("passkey %q (%w): %w", id, ErrNotFound, err)
	}
	if err != nil {
		return nil, fmt.Errorf("get passkey %q: %w", id, err)
	}
	return rec, nil
}

// ListPasskeys returns persisted passkeys for rpID (or all if rpID is empty), ordered newest first.
func (s *JobStore) ListPasskeys(ctx context.Context, rpID string) ([]PasskeyRecord, error) {
	query, args := `SELECT `+passkeyCols+` FROM webauthn_credentials ORDER BY created_at DESC, rowid DESC;`, []any(nil)
	if rpID = strings.TrimSpace(rpID); rpID != "" {
		query, args = `SELECT `+passkeyCols+` FROM webauthn_credentials WHERE rp_id = ? ORDER BY created_at DESC, rowid DESC;`, []any{rpID}
	}
	rows, err := s.roDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list passkeys: %w", err)
	}
	defer rows.Close()
	var out []PasskeyRecord
	for rows.Next() {
		rec, scanErr := scanPasskey(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, *rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate passkeys: %w", err)
	}
	return out, nil
}

// CountPasskeys returns the number of stored passkeys for rpID (or all if rpID is empty).
func (s *JobStore) CountPasskeys(ctx context.Context, rpID string) (int, error) {
	query, args := `SELECT COUNT(*) FROM webauthn_credentials;`, []any(nil)
	if rpID = strings.TrimSpace(rpID); rpID != "" {
		query, args = `SELECT COUNT(*) FROM webauthn_credentials WHERE rp_id = ?;`, []any{rpID}
	}
	var count int
	if err := s.roDB.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count passkeys: %w", err)
	}
	return count, nil
}

// UpdatePasskeyName renames an existing passkey by credential ID.
func (s *JobStore) UpdatePasskeyName(ctx context.Context, id, name string) error {
	if id, name = strings.TrimSpace(id), strings.TrimSpace(name); id == "" || name == "" {
		return fmt.Errorf("%w: id and name must not be empty", ErrInvalidAuthArg)
	}
	return s.execExpectAffected(ctx, `UPDATE webauthn_credentials SET name = ? WHERE id = ?;`, "passkey", id, name, id)
}

// TouchPasskeyUsage updates the signature counter and last-used timestamp for a passkey.
// When signCount > 0, it requires the stored sign_count to be strictly less than signCount;
// when signCount == 0, it requires the stored sign_count to be 0.
func (s *JobStore) TouchPasskeyUsage(ctx context.Context, id string, signCount uint32, usedAt int64) error {
	if id = strings.TrimSpace(id); id == "" {
		return fmt.Errorf("%w: id must not be empty", ErrInvalidAuthArg)
	}
	if usedAt <= 0 {
		usedAt = time.Now().UTC().Unix()
	}
	var res sql.Result
	var err error
	if signCount > 0 {
		res, err = s.rwDB.ExecContext(ctx, `UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ? AND sign_count < ?;`, signCount, usedAt, id, signCount)
	} else {
		res, err = s.rwDB.ExecContext(ctx, `UPDATE webauthn_credentials SET last_used_at = ? WHERE id = ? AND sign_count = 0;`, usedAt, id)
	}
	if err != nil {
		return fmt.Errorf("update passkey %q: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check passkey %q affected rows: %w", id, err)
	}
	if affected > 0 {
		return nil
	}
	var storedSignCount uint32
	if err := s.rwDB.QueryRowContext(ctx, `SELECT sign_count FROM webauthn_credentials WHERE id = ?;`, id).Scan(&storedSignCount); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("passkey %q: %w", id, ErrNotFound)
		}
		return fmt.Errorf("check passkey %q sign_count: %w", id, err)
	}
	return fmt.Errorf("passkey %q stale sign_count %d (stored %d): %w", id, signCount, storedSignCount, ErrConflict)
}

// DeletePasskey deletes a passkey by credential ID, returning ErrNotFound when absent.
func (s *JobStore) DeletePasskey(ctx context.Context, id string) error {
	return s.deleteByID(ctx, `DELETE FROM webauthn_credentials WHERE id = ?;`, "passkey", id)
}

// ListTrustedIPs returns all allowlisted IP/CIDR records ordered oldest first.
func (s *JobStore) ListTrustedIPs(ctx context.Context) ([]TrustedIPRecord, error) {
	rows, err := s.roDB.QueryContext(ctx, `SELECT id, cidr, label, created_at FROM trusted_ips ORDER BY created_at ASC, rowid ASC;`)
	if err != nil {
		return nil, fmt.Errorf("list trusted IPs: %w", err)
	}
	defer rows.Close()
	var out []TrustedIPRecord
	for rows.Next() {
		var rec TrustedIPRecord
		if err := rows.Scan(&rec.ID, &rec.CIDR, &rec.Label, &rec.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan trusted IP row: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate trusted IPs: %w", err)
	}
	return out, nil
}

// SaveTrustedIP validates and canonicalizes an IP or CIDR, rejecting 0.0.0.0/0 and ::/0,
// and stores a new TrustedIPRecord. Duplicate canonical CIDRs return ErrConflict.
func (s *JobStore) SaveTrustedIP(ctx context.Context, cidr, label string) (*TrustedIPRecord, error) {
	canonical, err := normalizeTrustedCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var raw [trustedIPRandByteSize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("generate trusted_ip id entropy: %w", err)
	}
	rec := &TrustedIPRecord{ID: "tip_" + hex.EncodeToString(raw[:]), CIDR: canonical, Label: strings.TrimSpace(label), CreatedAt: time.Now().UTC().Unix()}
	if _, err := s.rwDB.ExecContext(ctx, `INSERT INTO trusted_ips (id, cidr, label, created_at) VALUES (?, ?, ?, ?);`, rec.ID, rec.CIDR, rec.Label, rec.CreatedAt); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return nil, fmt.Errorf("trusted IP %q: %w", rec.CIDR, ErrConflict)
		}
		return nil, fmt.Errorf("save trusted IP %q: %w", rec.CIDR, err)
	}
	return rec, nil
}

// DeleteTrustedIP deletes a trusted IP record by ID, returning ErrNotFound when absent.
func (s *JobStore) DeleteTrustedIP(ctx context.Context, id string) error {
	return s.deleteByID(ctx, `DELETE FROM trusted_ips WHERE id = ?;`, "trusted IP", id)
}

// GetSetting retrieves a setting value from studio_settings.
func (s *JobStore) GetSetting(ctx context.Context, key string) (string, bool, error) {
	if key = strings.TrimSpace(key); key == "" {
		return "", false, fmt.Errorf("%w: setting key must not be empty", ErrInvalidAuthArg)
	}
	var val string
	err := s.roDB.QueryRowContext(ctx, getSettingSQL, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get setting %q: %w", key, err)
	}
	return val, true, nil
}

// SetSetting stores or updates a key-value setting in studio_settings.
func (s *JobStore) SetSetting(ctx context.Context, key, value string) error {
	if key = strings.TrimSpace(key); key == "" {
		return fmt.Errorf("%w: setting key must not be empty", ErrInvalidAuthArg)
	}
	if _, err := s.rwDB.ExecContext(ctx, `INSERT INTO studio_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at;`, key, value, time.Now().UTC().Unix()); err != nil {
		return fmt.Errorf("set setting %q: %w", key, err)
	}
	return nil
}

// EnsurePasskeyUserID atomically initializes and returns the persistent WebAuthn user handle.
func (s *JobStore) EnsurePasskeyUserID(ctx context.Context) (string, error) {
	var raw [passkeyUserIDBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate passkey user id: %w", err)
	}
	candidate := base64.RawURLEncoding.EncodeToString(raw[:])
	if _, err := s.rwDB.ExecContext(ctx, `INSERT OR IGNORE INTO studio_settings (key, value, updated_at) VALUES (?, ?, ?);`, passkeyUserIDKey, candidate, time.Now().UTC().Unix()); err != nil {
		return "", fmt.Errorf("ensure passkey user id: %w", err)
	}
	var existing string
	if err := s.rwDB.QueryRowContext(ctx, getSettingSQL, passkeyUserIDKey).Scan(&existing); err != nil {
		return "", fmt.Errorf("read passkey user id: %w", err)
	}
	return existing, nil
}

func (s *JobStore) deleteByID(ctx context.Context, query, entity, id string) error {
	if id = strings.TrimSpace(id); id == "" {
		return fmt.Errorf("%w: id must not be empty", ErrInvalidAuthArg)
	}
	return s.execExpectAffected(ctx, query, entity, id, id)
}

func (s *JobStore) execExpectAffected(ctx context.Context, query, entity, id string, args ...any) error {
	res, err := s.rwDB.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update %s %q: %w", entity, id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check %s %q affected rows: %w", entity, id, err)
	}
	if affected == 0 {
		return fmt.Errorf("%s %q: %w", entity, id, ErrNotFound)
	}
	return nil
}

func scanPasskey(scanner rowScanner) (*PasskeyRecord, error) {
	var rec PasskeyRecord
	var backedUpInt int
	var transportsJSON string
	if err := scanner.Scan(&rec.ID, &rec.RPID, &rec.UserID, &rec.Name, &rec.Algorithm, &rec.PublicKeyB64, &rec.AAGUID, &rec.DeviceType, &backedUpInt, &transportsJSON, &rec.SignCount, &rec.CreatedAt, &rec.LastUsedAt); err != nil {
		return nil, fmt.Errorf("scan passkey: %w", err)
	}
	rec.BackedUp = backedUpInt != 0
	if strings.TrimSpace(transportsJSON) != "" {
		if err := json.Unmarshal([]byte(transportsJSON), &rec.Transports); err != nil {
			return nil, fmt.Errorf("decode passkey transports: %w", err)
		}
	}
	return &rec, nil
}

func normalizeTrustedCIDR(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: CIDR must not be empty", ErrInvalidAuthArg)
	}
	if !strings.Contains(trimmed, "/") {
		addr, err := netip.ParseAddr(trimmed)
		if err != nil || addr.Zone() != "" {
			return "", fmt.Errorf("%w: invalid IP %q", ErrInvalidAuthArg, trimmed)
		}
		addr = addr.Unmap()
		trimmed = netip.PrefixFrom(addr, addr.BitLen()).String()
	}
	prefix, err := netip.ParsePrefix(trimmed)
	if err != nil || prefix.Addr().Zone() != "" {
		return "", fmt.Errorf("%w: invalid CIDR %q", ErrInvalidAuthArg, trimmed)
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return "", fmt.Errorf("%w: invalid mapped IPv4 CIDR %q", ErrInvalidAuthArg, trimmed)
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	if prefix = prefix.Masked(); !prefix.IsValid() || prefix.Bits() == 0 {
		return "", fmt.Errorf("%w: wildcard prefix %q is not allowed", ErrInvalidAuthArg, prefix.String())
	}
	return prefix.String(), nil
}
