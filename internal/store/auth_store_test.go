package store

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPasskeyCRUDAndReaperImmunity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	require.ErrorIs(t, s.SavePasskey(ctx, nil), ErrInvalidAuthArg)
	require.ErrorIs(t, s.SavePasskey(ctx, &PasskeyRecord{ID: "c1"}), ErrInvalidAuthArg)

	veryOldTS := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	older := &PasskeyRecord{
		ID:           "cred-old",
		RPID:         "studio.local",
		UserID:       "user-1",
		Name:         "YubiKey 5",
		Algorithm:    -7,
		PublicKeyB64: "cHVibGljLWtleS0x",
		AAGUID:       "00000000-0000-0000-0000-000000000001",
		DeviceType:   "singleDevice",
		BackedUp:     false,
		Transports:   []string{"usb", "nfc"},
		SignCount:    1,
		CreatedAt:    veryOldTS,
	}
	newer := &PasskeyRecord{
		ID:           "cred-new",
		RPID:         "studio.local",
		UserID:       "user-1",
		Name:         "MacBook Touch ID",
		Algorithm:    -7,
		PublicKeyB64: "cHVibGljLWtleS0y",
		BackedUp:     true,
		Transports:   []string{"internal", "hybrid"},
		SignCount:    5,
		CreatedAt:    veryOldTS + 100,
	}
	otherRP := &PasskeyRecord{
		ID:           "cred-other",
		RPID:         "other.local",
		UserID:       "user-1",
		Name:         "Other RP Key",
		Algorithm:    -257,
		PublicKeyB64: "cHVibGljLWtleS0z",
		CreatedAt:    veryOldTS + 200,
	}

	require.NoError(t, s.SavePasskey(ctx, older))
	require.NoError(t, s.SavePasskey(ctx, newer))
	require.NoError(t, s.SavePasskey(ctx, otherRP))

	dup := *older
	dup.Name = "Overwritten"
	dup.PublicKeyB64 = "b3ZlcndyaXR0ZW4="
	require.ErrorIs(t, s.SavePasskey(ctx, &dup), ErrConflict)

	countRP, err := s.CountPasskeys(ctx, "studio.local")
	require.NoError(t, err)
	assert.Equal(t, 2, countRP)

	countAll, err := s.CountPasskeys(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, 3, countAll)

	list, err := s.ListPasskeys(ctx, "studio.local")
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, "cred-new", list[0].ID)
	assert.Equal(t, "cred-old", list[1].ID)
	assert.Equal(t, "multiDevice", list[0].DeviceType)

	got, err := s.GetPasskey(ctx, "studio.local", "cred-old")
	require.NoError(t, err)
	assert.Equal(t, "YubiKey 5", got.Name)
	assert.Equal(t, []string{"usb", "nfc"}, got.Transports)
	assert.False(t, got.BackedUp)

	_, err = s.GetPasskey(ctx, "wrong.rp", "cred-old")
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, s.UpdatePasskeyName(ctx, "cred-old", "Desk Key"))
	require.ErrorIs(t, s.UpdatePasskeyName(ctx, "missing", "Desk Key"), ErrNotFound)
	require.ErrorIs(t, s.UpdatePasskeyName(ctx, "cred-old", "  "), ErrInvalidAuthArg)

	usedAt := time.Now().UTC().Unix()
	require.NoError(t, s.TouchPasskeyUsage(ctx, "cred-old", 42, usedAt))
	require.ErrorIs(t, s.TouchPasskeyUsage(ctx, "missing", 1, usedAt), ErrNotFound)
	require.ErrorIs(t, s.TouchPasskeyUsage(ctx, "missing", 0, usedAt), ErrNotFound)
	require.ErrorIs(t, s.TouchPasskeyUsage(ctx, "cred-old", 42, usedAt+5), ErrConflict)
	require.ErrorIs(t, s.TouchPasskeyUsage(ctx, "cred-old", 41, usedAt+5), ErrConflict)
	require.ErrorIs(t, s.TouchPasskeyUsage(ctx, "cred-old", 0, usedAt+5), ErrConflict)

	updated, err := s.GetPasskey(ctx, "studio.local", "cred-old")
	require.NoError(t, err)
	assert.Equal(t, "Desk Key", updated.Name)
	assert.Equal(t, uint32(42), updated.SignCount)
	assert.Equal(t, usedAt, updated.LastUsedAt)

	require.NoError(t, s.TouchPasskeyUsage(ctx, "cred-other", 0, usedAt))
	zeroCountKey, err := s.GetPasskey(ctx, "other.local", "cred-other")
	require.NoError(t, err)
	assert.Equal(t, uint32(0), zeroCountKey.SignCount)
	assert.Equal(t, usedAt, zeroCountKey.LastUsedAt)

	_, err = s.RunReaperOnce(ctx, time.Now().UTC())
	require.NoError(t, err)
	afterReaper, err := s.CountPasskeys(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, 3, afterReaper, "reaper must never evict webauthn_credentials")

	require.NoError(t, s.DeletePasskey(ctx, "cred-old"))
	require.ErrorIs(t, s.DeletePasskey(ctx, "cred-old"), ErrNotFound)
	_, err = s.GetPasskey(ctx, "studio.local", "cred-old")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestTrustedIPCanonicalizationValidationAndDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	for _, bad := range []string{"", "   ", "0.0.0.0/0", "::/0", "10.0.0.0/0", "not-an-ip", "192.168.1.1/33"} {
		_, err := s.SaveTrustedIP(ctx, bad, "bad")
		require.ErrorIs(t, err, ErrInvalidAuthArg, "expected ErrInvalidAuthArg for %q", bad)
	}

	tipIDPattern := regexp.MustCompile(`^tip_[0-9a-f]{12}$`)

	v4Host, err := s.SaveTrustedIP(ctx, "192.168.1.42", "  Laptop  ")
	require.NoError(t, err)
	assert.Regexp(t, tipIDPattern, v4Host.ID)
	assert.Equal(t, "192.168.1.42/32", v4Host.CIDR)
	assert.Equal(t, "Laptop", v4Host.Label)

	v4CIDR, err := s.SaveTrustedIP(ctx, "10.20.30.99/24", "Office LAN")
	require.NoError(t, err)
	assert.Equal(t, "10.20.30.0/24", v4CIDR.CIDR)

	v6Host, err := s.SaveTrustedIP(ctx, "::1", "Loopback")
	require.NoError(t, err)
	assert.Equal(t, "::1/128", v6Host.CIDR)

	v6CIDR, err := s.SaveTrustedIP(ctx, "2001:0db8:0000:0000::5/64", "IPv6 Net")
	require.NoError(t, err)
	assert.Equal(t, "2001:db8::/64", v6CIDR.CIDR)

	_, err = s.SaveTrustedIP(ctx, "192.168.1.42/32", "Dup host")
	require.ErrorIs(t, err, ErrConflict)
	_, err = s.SaveTrustedIP(ctx, "10.20.30.1/24", "Dup CIDR")
	require.ErrorIs(t, err, ErrConflict)

	items, err := s.ListTrustedIPs(ctx)
	require.NoError(t, err)
	require.Len(t, items, 4)
	assert.Equal(t, "192.168.1.42/32", items[0].CIDR)
	assert.Equal(t, "2001:db8::/64", items[3].CIDR)

	require.NoError(t, s.DeleteTrustedIP(ctx, v4Host.ID))
	require.ErrorIs(t, s.DeleteTrustedIP(ctx, v4Host.ID), ErrNotFound)
	require.ErrorIs(t, s.DeleteTrustedIP(ctx, "  "), ErrInvalidAuthArg)

	remaining, err := s.ListTrustedIPs(ctx)
	require.NoError(t, err)
	assert.Len(t, remaining, 3)
}

func TestStudioSettingsAndEnsurePasskeyUserID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	_, _, err := s.GetSetting(ctx, "  ")
	require.ErrorIs(t, err, ErrInvalidAuthArg)
	require.ErrorIs(t, s.SetSetting(ctx, "", "val"), ErrInvalidAuthArg)

	val, ok, err := s.GetSetting(ctx, "auth_mode")
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Empty(t, val)

	require.NoError(t, s.SetSetting(ctx, "auth_mode", "passkey"))
	val, ok, err = s.GetSetting(ctx, "auth_mode")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "passkey", val)

	require.NoError(t, s.SetSetting(ctx, "auth_mode", "trusted_ip"))
	val, ok, err = s.GetSetting(ctx, "auth_mode")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "trusted_ip", val)

	const workers = 8
	results := make([]string, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			uid, ensureErr := s.EnsurePasskeyUserID(ctx)
			if ensureErr == nil {
				results[idx] = uid
			}
		}(i)
	}
	wg.Wait()

	first := results[0]
	require.NotEmpty(t, first)
	assert.NotEqual(t, 1, len(first)%4, "unpadded base64url length must never be 1 mod 4")
	assert.Regexp(t, regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`), first)

	for _, uid := range results {
		assert.Equal(t, first, uid)
	}
	second, err := s.EnsurePasskeyUserID(ctx)
	require.NoError(t, err)
	assert.Equal(t, first, second)
}

func TestAuthStoreFileBackedROPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dbPath := t.TempDir() + "/auth_test.db"
	s, err := Open(ctx, dbPath, 16)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, s.Close())
	})

	uid, err := s.EnsurePasskeyUserID(ctx)
	require.NoError(t, err)
	stored, ok, err := s.GetSetting(ctx, passkeyUserIDKey)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, uid, stored)

	tip, err := s.SaveTrustedIP(ctx, "127.0.0.1", "local")
	require.NoError(t, err)
	tips, err := s.ListTrustedIPs(ctx)
	require.NoError(t, err)
	require.Len(t, tips, 1)
	assert.Equal(t, tip.ID, tips[0].ID)
	assert.False(t, errors.Is(err, ErrConflict))
}
