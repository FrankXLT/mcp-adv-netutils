package speedtest_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankXLT/mcp-adv-netutils/internal/security"
	"github.com/FrankXLT/mcp-adv-netutils/internal/speedtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMockSpeedServer(t *testing.T, bloatDelay time.Duration, uploadStatus int) *httptest.Server {
	t.Helper()
	var active atomic.Int32
	chunk := make([]byte, 32*1024)
	for i := range chunk {
		chunk[i] = byte(i)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__down":
			if r.URL.Query().Get("bytes") == "0" {
				if active.Load() > 0 && bloatDelay > 0 {
					select {
					case <-r.Context().Done():
						return
					case <-time.After(bloatDelay):
					}
				}
				w.WriteHeader(http.StatusOK)
				return
			}
			active.Add(1)
			defer active.Add(-1)
			w.WriteHeader(http.StatusOK)
			for i := 0; i < 64 && r.Context().Err() == nil; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-r.Context().Done():
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
		case "/__up":
			if uploadStatus != http.StatusOK {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(uploadStatus)
				return
			}
			active.Add(1)
			defer active.Add(-1)
			buf := make([]byte, 32*1024)
			for r.Context().Err() == nil {
				_, err := r.Body.Read(buf)
				if err != nil {
					break
				}
				select {
				case <-r.Context().Done():
					w.WriteHeader(http.StatusOK)
					return
				case <-time.After(3 * time.Millisecond):
				}
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestExecute_UnloadedBaselineAPlusAndDualBandSamples(t *testing.T) {
	t.Parallel()

	srv := newMockSpeedServer(t, 0, http.StatusOK)
	res, err := speedtest.Execute(context.Background(), speedtest.Params{
		Target:          srv.URL,
		DurationSeconds: 2,
		Parallel:        2,
		ProbeIntervalMS: 50,
	}, nil)
	require.NoError(t, err)
	require.NotNil(t, res)

	assert.Equal(t, srv.URL, res.Target)
	assert.Equal(t, "OK", res.Status)
	assert.Equal(t, "A+", res.BufferbloatGrade)
	assert.Positive(t, res.DownloadBytes)
	assert.Positive(t, res.UploadBytes)
	assert.Positive(t, res.DownloadMbps)
	assert.Positive(t, res.UploadMbps)
	assert.GreaterOrEqual(t, res.DurationMS, int64(4000))

	assert.GreaterOrEqual(t, res.UnloadedRTT.Samples, 5)
	assert.Greater(t, res.UnloadedRTT.MedianMS, 0.0)
	assert.LessOrEqual(t, res.UnloadedRTT.MinMS, res.UnloadedRTT.MedianMS)
	assert.LessOrEqual(t, res.UnloadedRTT.MedianMS, res.UnloadedRTT.MaxMS)
	assert.GreaterOrEqual(t, res.UnloadedRTT.P95MS, res.UnloadedRTT.MedianMS)
	assert.GreaterOrEqual(t, res.UnloadedRTT.JitterMS, 0.0)

	assert.GreaterOrEqual(t, res.DownloadLoadedRTT.Samples, 5)
	assert.GreaterOrEqual(t, res.UploadLoadedRTT.Samples, 5)
	assert.Less(t, res.DownloadBloatMS, 5.0)
	assert.Less(t, res.UploadBloatMS, 5.0)

	phases := map[string]int{}
	positiveMbps := map[string]int{}
	for _, s := range res.Samples {
		phases[s.Phase]++
		if s.Phase == "download" || s.Phase == "upload" {
			assert.GreaterOrEqual(t, s.Mbps, 0.0)
			if s.Mbps > 0 {
				positiveMbps[s.Phase]++
			}
			assert.Positive(t, s.UnloadedMS)
		}
	}
	assert.Positive(t, phases["idle"])
	assert.GreaterOrEqual(t, phases["download"], 3)
	assert.GreaterOrEqual(t, phases["upload"], 3)
	assert.Positive(t, positiveMbps["download"])
	assert.Positive(t, positiveMbps["upload"])
}

func TestExecute_SimulatedBufferbloatGrades(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		bloatDelay time.Duration
		wantGrade  string
		wantStatus string
		minBloatMS float64
	}{
		{name: "grade C warn", bloatDelay: 90 * time.Millisecond, wantGrade: "C", wantStatus: "WARN", minBloatMS: 60},
		{name: "grade D warn", bloatDelay: 240 * time.Millisecond, wantGrade: "D", wantStatus: "WARN", minBloatMS: 200},
		{name: "grade F fail", bloatDelay: 440 * time.Millisecond, wantGrade: "F", wantStatus: "FAIL", minBloatMS: 400},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newMockSpeedServer(t, tc.bloatDelay, http.StatusOK)
			res, err := speedtest.Execute(context.Background(), speedtest.Params{
				Target:          srv.URL,
				DurationSeconds: 2,
				Parallel:        2,
				ProbeIntervalMS: 80,
			}, nil)
			require.NoError(t, err)
			require.NotNil(t, res)

			assert.Equal(t, tc.wantGrade, res.BufferbloatGrade)
			assert.Equal(t, tc.wantStatus, res.Status)
			assert.GreaterOrEqual(t, max(res.DownloadBloatMS, res.UploadBloatMS), tc.minBloatMS)
		})
	}
}

func TestExecute_TargetGuardBlocksMetadataAndRedirects(t *testing.T) {
	t.Parallel()

	guard, err := security.NewTargetGuard(nil, nil)
	require.NoError(t, err)

	for _, blocked := range []string{
		"169.254.169.254",
		"http://169.254.169.254",
		"http://[fd00:ec2::254]",
	} {
		res, execErr := speedtest.Execute(context.Background(), speedtest.Params{Target: blocked}, &speedtest.Config{Guard: guard})
		require.Error(t, execErr)
		assert.Nil(t, res)
		assert.ErrorIs(t, execErr, security.ErrTargetDenied)
	}

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirSrv.Close()

	res, execErr := speedtest.Execute(context.Background(), speedtest.Params{
		Target:          redirSrv.URL,
		DurationSeconds: 2,
		Parallel:        1,
		ProbeIntervalMS: 100,
	}, &speedtest.Config{Guard: guard})
	require.NoError(t, execErr)
	require.NotNil(t, res)
	assert.Equal(t, "FAIL", res.Status)
	assert.Zero(t, res.DownloadBytes)
	assert.Zero(t, res.UploadBytes)

	strictGuard, err := security.NewTargetGuardWithOptions(nil, nil, true)
	require.NoError(t, err)
	res, execErr = speedtest.Execute(context.Background(), speedtest.Params{Target: redirSrv.URL}, &speedtest.Config{Guard: strictGuard})
	require.Error(t, execErr)
	assert.Nil(t, res)
	assert.ErrorIs(t, execErr, security.ErrTargetDenied)
}

func TestExecute_ContextCancellationAndEdgeErrors(t *testing.T) {
	t.Parallel()

	res, err := speedtest.Execute(nil, speedtest.Params{}, nil) //nolint:staticcheck // Intentional nil context test.
	require.Error(t, err)
	assert.Nil(t, res)

	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	res, err = speedtest.Execute(canceledCtx, speedtest.Params{Target: "http://127.0.0.1:1"}, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, res)

	var once sync.Once
	hit := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(hit) })
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-hit
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	res, err = speedtest.Execute(ctx, speedtest.Params{
		Target:          srv.URL,
		DurationSeconds: 10,
		Parallel:        2,
		ProbeIntervalMS: 50,
	}, nil)
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, res)
	assert.Less(t, elapsed, 1500*time.Millisecond)
}

func TestExecute_UploadFailureAndURLOverrides(t *testing.T) {
	t.Parallel()

	failUploadSrv := newMockSpeedServer(t, 0, http.StatusInternalServerError)
	okSrv := newMockSpeedServer(t, 0, http.StatusOK)

	res, err := speedtest.Execute(context.Background(), speedtest.Params{
		Target:          failUploadSrv.URL,
		DownloadURL:     okSrv.URL + "/__down?bytes=1000000",
		ProbeURL:        okSrv.URL + "/__down?bytes=0",
		DurationSeconds: 2,
		Parallel:        2,
		ProbeIntervalMS: 100,
	}, &speedtest.Config{HTTPClient: okSrv.Client()})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Positive(t, res.DownloadBytes)
	assert.Zero(t, res.UploadBytes)
	assert.Equal(t, "FAIL", res.Status)
	assert.NotEmpty(t, res.Notes)
}

func TestExecute_StalledUploadReturnsZero(t *testing.T) {
	t.Parallel()

	okSrv := newMockSpeedServer(t, 0, http.StatusOK)
	testDone := make(chan struct{})
	stallSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.CopyN(io.Discard, r.Body, 128*1024)
		select {
		case <-r.Context().Done():
		case <-testDone:
		}
	}))
	defer func() {
		close(testDone)
		stallSrv.CloseClientConnections()
		stallSrv.Close()
	}()

	res, err := speedtest.Execute(context.Background(), speedtest.Params{
		Target:          okSrv.URL,
		UploadURL:       stallSrv.URL + "/__up",
		DurationSeconds: 2,
		Parallel:        2,
		ProbeIntervalMS: 100,
	}, &speedtest.Config{HTTPClient: okSrv.Client()})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Positive(t, res.DownloadBytes)
	assert.Zero(t, res.UploadBytes)
	assert.Zero(t, res.UploadMbps)
	assert.Equal(t, "FAIL", res.Status)
	assert.NotEmpty(t, res.Notes)
}
