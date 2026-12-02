package store

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func saveRecentTestJob(t *testing.T, s *JobStore, id, tool, target string, createdAt int64) {
	t.Helper()
	rec := &JobRecord{
		JobID:     id,
		ToolName:  tool,
		Target:    target,
		Source:    "interactive",
		Status:    "ok",
		Summary:   "ok",
		CreatedAt: createdAt,
		ExpiresAt: createdAt + 3600,
	}
	require.NoError(t, s.SaveJob(context.Background(), rec))
}

func TestListRecentTargetsEmptyStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	got, err := s.ListRecentTargets(ctx, 10)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Empty(t, got)
}

func TestListRecentTargetsValidationErrors(t *testing.T) {
	t.Parallel()
	s := openTestStore(t, 32)

	_, err := s.ListRecentTargets(nil, 10) //nolint:staticcheck // intentionally testing nil context guard
	require.Error(t, err)

	var nilStore *JobStore
	_, err = nilStore.ListRecentTargets(context.Background(), 10)
	require.Error(t, err)

	closedStore := openTestStore(t, 32)
	require.NoError(t, closedStore.Close())
	_, err = closedStore.ListRecentTargets(context.Background(), 10)
	require.Error(t, err)
}

func TestListRecentTargetsNormalizationAndDedup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	saveRecentTestJob(t, s, "job-1", "http_ping", "http://oaworkbench.org", 1000)
	saveRecentTestJob(t, s, "job-2", "tls_certificate_check", "https://oaworkbench.org:8443/docs?x=1", 3000)
	saveRecentTestJob(t, s, "job-3", "ping", "OAWorkbench.org", 2000)

	got, err := s.ListRecentTargets(ctx, 15)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, RecentTarget{
		Target:   "oaworkbench.org",
		LastTool: "tls_certificate_check",
		LastUsed: 3000,
	}, got[0])
}

func TestListRecentTargetsCIDRAndIPv6Preservation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	saveRecentTestJob(t, s, "job-cidr4", "arp_neighbor_sweep", "  198.51.100.0/24  ", 1000)
	saveRecentTestJob(t, s, "job-cidr6", "arp_neighbor_sweep", "2001:db8::/32", 1500)
	saveRecentTestJob(t, s, "job-v6-bare", "ping", "2606:4700:4700::1111", 2000)
	saveRecentTestJob(t, s, "job-v6-brack", "tls_certificate_check", "[2606:4700:4700::1111]:443", 2500)

	got, err := s.ListRecentTargets(ctx, 15)
	require.NoError(t, err)
	assert.Equal(t, []RecentTarget{
		{Target: "2606:4700:4700::1111", LastTool: "tls_certificate_check", LastUsed: 2500},
		{Target: "2001:db8::/32", LastTool: "arp_neighbor_sweep", LastUsed: 1500},
		{Target: "198.51.100.0/24", LastTool: "arp_neighbor_sweep", LastUsed: 1000},
	}, got)
}

func TestListRecentTargetsSkipsSyntheticMACCommaAndInvalid(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	skipped := []string{
		"mdns",
		"SSDP",
		"both",
		"default",
		"local",
		"auto",
		"unknown",
		"24h",
		"7d",
		"30d",
		"network_info",
		"mdns_ssdp_discover",
		"render_run_digest",
		"discover",
		"snap-20261201",
		"SNAP-baseline",
		"00:00:5E:00:53:42",
		"1.1.1.1,8.8.8.8",
		"   ",
		"",
		"host one",
		"-flag",
		"ftp://example.com/file",
	}
	for i, target := range skipped {
		saveRecentTestJob(t, s, fmt.Sprintf("skip-%d", i), "ping", target, int64(100+i))
	}
	saveRecentTestJob(t, s, "valid-1", "ping", "1.1.1.1", 500)

	got, err := s.ListRecentTargets(ctx, 15)
	require.NoError(t, err)
	assert.Equal(t, []RecentTarget{
		{Target: "1.1.1.1", LastTool: "ping", LastUsed: 500},
	}, got)
}

func TestListRecentTargetsLimitEnforcement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	saveRecentTestJob(t, s, "j1", "ping", "192.0.2.1", 100)
	saveRecentTestJob(t, s, "j2", "ping", "192.0.2.2", 200)
	saveRecentTestJob(t, s, "j3", "ping", "192.0.2.3", 300)
	saveRecentTestJob(t, s, "j4", "http_ping", "http://192.0.2.3/health", 350)

	got, err := s.ListRecentTargets(ctx, 2)
	require.NoError(t, err)
	assert.Equal(t, []RecentTarget{
		{Target: "192.0.2.3", LastTool: "http_ping", LastUsed: 350},
		{Target: "192.0.2.2", LastTool: "ping", LastUsed: 200},
	}, got)
}

func TestListRecentTargetsDefaultAndMaxLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t, 32)

	for i := 1; i <= 55; i++ {
		saveRecentTestJob(t, s, fmt.Sprintf("lim-%d", i), "ping", fmt.Sprintf("198.51.100.%d", i), int64(i))
	}

	gotDefault, err := s.ListRecentTargets(ctx, 0)
	require.NoError(t, err)
	assert.Len(t, gotDefault, 15)
	assert.Equal(t, "198.51.100.55", gotDefault[0].Target)

	gotMax, err := s.ListRecentTargets(ctx, 100)
	require.NoError(t, err)
	assert.Len(t, gotMax, 50)
	assert.Equal(t, "198.51.100.55", gotMax[0].Target)
	assert.Equal(t, "198.51.100.6", gotMax[49].Target)
}
