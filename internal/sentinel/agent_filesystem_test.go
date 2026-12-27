package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonsentinel "nocert.io/common/pkg/api/sentinel"
	"nocert.io/sentinel/internal/filesystem"
	"nocert.io/sentinel/internal/transport"
)

// TestFilesystemScanningGuard verifies that triggerFilesystemScan
// respects the fsScanning atomic and short-circuits when a scan is
// already in flight.
func TestFilesystemScanningGuard(t *testing.T) {
	s := newTestSentinel(true)
	s.cfg.AllowFilesystemScan = boolPtr(true)

	// Simulate an already-running scan
	s.fsScanning.Store(true)

	// Should return immediately without panic (scan skipped, but the
	// "skipped" path also calls reportTask with a nil client when taskID
	// is non-empty - so call with an empty taskID to keep the test pure).
	assert.NotPanics(t, func() {
		s.triggerFilesystemScan(context.Background(), "")
	})
}

func TestFilesystemScanStuckOnUnresponsiveMountReleasesTheAgent(t *testing.T) {
	rec := &reportRecorder{accept: true}
	s := newTestSentinelWithClient(t, rec.server(t), true)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	s.fsSweepTimeout = 20 * time.Millisecond
	release := make(chan struct{})
	var calls atomic.Int32
	s.discoverFilesystem = func(context.Context, []string, string) *filesystem.FSScanResult {
		calls.Add(1)
		<-release
		return &filesystem.FSScanResult{Complete: true}
	}

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		s.triggerFilesystemScan(t.Context(), "stuck")
		s.triggerFilesystemScan(t.Context(), "refused")
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		close(release)
		<-returned
		t.Fatal("a stuck filesystem scan blocked the agent")
	}

	require.EqualValues(t, 1, calls.Load(), "only one scan may be stuck at a time")
	require.Contains(t, logs.String(), "level=ERROR")
	require.Contains(t, logs.String(), "filesystem scan did not finish")
	require.Contains(t, logs.String(), "filesystem scan skipped")
	require.NotContains(t, logs.String(), "filesystem scan complete")
	require.Len(t, rec.reports, 2)
	for i, taskID := range []string{"stuck", "refused"} {
		require.Equal(t, taskID, rec.reports[i].TaskID)
		require.Equal(t, commonsentinel.ReportStatusFailed, rec.reports[i].Status)
		require.False(t, rec.reports[i].FilesystemScanComplete)
	}

	close(release)
	require.Eventually(t, func() bool { return !s.fsScanning.Load() }, 5*time.Second, time.Millisecond)
	require.Len(t, rec.reports, 2, "a late result must be dropped")

	s.fsSweepTimeout = 0
	s.triggerFilesystemScan(t.Context(), "recovered")
	require.Len(t, rec.reports, 3)
	require.Equal(t, commonsentinel.ReportStatusCompleted, rec.reports[2].Status)
	require.True(t, rec.reports[2].FilesystemScanComplete)
}

func TestUnreadablePathsAreLoggedOnceAndStayLocal(t *testing.T) {
	rec := &reportRecorder{accept: true}
	s := newTestSentinelWithClient(t, rec.server(t), true)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	var unreadable []string
	s.discoverFilesystem = func(context.Context, []string, string) *filesystem.FSScanResult {
		return &filesystem.FSScanResult{Unreadable: unreadable}
	}
	const message = "cannot read some certificate locations"
	for i, step := range []struct {
		paths []string
		want  int
	}{
		{nil, 0},
		{[]string{"/etc/letsencrypt/live"}, 1},
		{[]string{"/etc/letsencrypt/live"}, 1},
		{nil, 1},
		{[]string{"/etc/letsencrypt/live"}, 2},
	} {
		unreadable = step.paths
		s.triggerFilesystemScan(t.Context(), "sweep")
		require.Equal(t, step.want, strings.Count(logs.String(), message), "sweep %d", i)
	}
	require.Contains(t, logs.String(), "/etc/letsencrypt/live")
	for _, report := range rec.reports {
		body, err := json.Marshal(report)
		require.NoError(t, err)
		require.NotContains(t, string(body), "letsencrypt")
	}
}

func TestSlowFilesystemScanReportsWhatItFoundAtTheDeadline(t *testing.T) {
	rec := &reportRecorder{accept: true}
	s := newTestSentinelWithClient(t, rec.server(t), true)
	s.fsSweepTimeout = 500 * time.Millisecond
	s.discoverFilesystem = func(ctx context.Context, _ []string, _ string) *filesystem.FSScanResult {
		<-ctx.Done()
		return &filesystem.FSScanResult{}
	}
	s.triggerFilesystemScan(t.Context(), "slow")
	require.Len(t, rec.reports, 1)
	require.Equal(t, commonsentinel.ReportStatusCompleted, rec.reports[0].Status)
	require.False(t, rec.reports[0].FilesystemScanComplete)
}

func TestFilesystemScanStuckDoesNotDelayShutdown(t *testing.T) {
	s := newTestSentinel(true)
	release := make(chan struct{})
	defer close(release)
	ctx, cancel := context.WithCancel(t.Context())
	s.discoverFilesystem = func(context.Context, []string, string) *filesystem.FSScanResult {
		cancel()
		<-release
		return &filesystem.FSScanResult{}
	}
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		s.triggerFilesystemScan(ctx, "task")
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("a stuck filesystem scan blocked the shutdown")
	}
}

func TestLongFilesystemScanSendsHeartbeats(t *testing.T) {
	seen := make(chan struct{})
	var once sync.Once
	rec := &reportRecorder{accept: true, onReport: func(r transport.ReportRequest) {
		if r.Status == commonsentinel.ReportStatusPartial {
			once.Do(func() { close(seen) })
		}
	}}
	s := newTestSentinelWithClient(t, rec.server(t), true)
	s.batchTimeout = 20 * time.Millisecond
	s.discoverFilesystem = func(ctx context.Context, _ []string, _ string) *filesystem.FSScanResult {
		select {
		case <-seen:
		case <-ctx.Done():
		}
		return &filesystem.FSScanResult{Complete: true}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.triggerFilesystemScan(ctx, "task")
	require.NoError(t, ctx.Err())
	require.GreaterOrEqual(t, len(rec.reports), 2)
	last := rec.reports[len(rec.reports)-1]
	require.Equal(t, commonsentinel.ReportStatusCompleted, last.Status)
	require.True(t, last.FilesystemScanComplete)
}
