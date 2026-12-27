package sentinel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	api "nocert.io/common/pkg/api/sentinel"
	"nocert.io/common/pkg/tlsprobe"
	"nocert.io/sentinel/internal/scanner"
	"nocert.io/sentinel/internal/transport"
)

var errClosed = errors.New("closed")

func networkTask(t *testing.T, payload map[string]any) transport.TaskResponse {
	t.Helper()
	encoded, err := json.Marshal(payload)
	require.NoError(t, err)
	return transport.TaskResponse{ID: "task", Type: api.TaskTypeNetworkScan, Payload: encoded}
}

func hostnameTask(t *testing.T, host string, deepEnum bool) transport.TaskResponse {
	t.Helper()
	return networkTask(t, map[string]any{"fqdn": host, "ports": []int{443}, "deep_enum": deepEnum})
}

func sentinelWithProber(t *testing.T, prober sweepProber) *Sentinel {
	t.Helper()
	s := deliverySentinel(t, func(w http.ResponseWriter, r *http.Request) {
		deliveryReply(t, w, r, map[string]bool{"accepted": true})
	})
	s.scanner = scanner.NewWithProber(s.logger, prober)
	return s
}

func probedByTask(t *testing.T, payload map[string]any) []string {
	t.Helper()
	var probed []string
	s := sentinelWithProber(t, func(_ context.Context, host string, port int) (*tlsprobe.Result, error) {
		probed = append(probed, fmt.Sprintf("%s:%d", host, port))
		return nil, errClosed
	})
	require.NoError(t, s.runNetworkScan(t.Context(), networkTask(t, payload)))
	return probed
}

func TestSlowHostnameDoesNotDelayOthers(t *testing.T) {
	release := make(chan struct{})
	probed := make(chan string, 3)
	s := sentinelWithProber(t, func(_ context.Context, host string, _ int) (*tlsprobe.Result, error) {
		if host == "slow.test" {
			<-release
		} else {
			probed <- host
		}
		return nil, errClosed
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.runTasks(t.Context(), []transport.TaskResponse{
			hostnameTask(t, "slow.test", false), hostnameTask(t, "a.test", false),
			hostnameTask(t, "b.test", false), hostnameTask(t, "c.test", false),
		}, maxHostnameWorkers)
	}()
	for range 3 {
		select {
		case <-probed:
		case <-time.After(5 * time.Second):
			t.Error("a name waited behind the slow one")
		}
	}
	close(release)
	<-done
}

func TestHostnameWorkersAreBounded(t *testing.T) {
	var active, peak atomic.Int32
	s := sentinelWithProber(t, func(context.Context, string, int) (*tlsprobe.Result, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		return nil, errClosed
	})
	var tasks []transport.TaskResponse
	for i := range 40 {
		tasks = append(tasks, hostnameTask(t, fmt.Sprintf("name%d.test", i), false))
	}
	s.runTasks(t.Context(), tasks, 3)
	require.Equal(t, int32(3), peak.Load())
	require.Zero(t, active.Load(), "every task is finished when the batch returns")
}

func TestGentleProfileScansOneHostnameAtATime(t *testing.T) {
	for _, gentle := range []bool{true, false} {
		var active, peak atomic.Int32
		s := deliverySentinel(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				deliveryReply(t, w, r, map[string]bool{"accepted": true})
				return
			}
			deliveryReply(t, w, r, transport.TasksResponse{
				Config: transport.SentinelConfig{GentleScan: gentle},
				Tasks: []transport.TaskResponse{
					hostnameTask(t, "a.test", false), hostnameTask(t, "b.test", false), hostnameTask(t, "c.test", false),
				},
			})
		})
		s.scanner = scanner.NewWithProber(s.logger, sweepProber(func(context.Context, string, int) (*tlsprobe.Result, error) {
			peak.Store(max(peak.Load(), active.Add(1)))
			defer active.Add(-1)
			time.Sleep(100 * time.Millisecond)
			return nil, errClosed
		}))
		require.NoError(t, s.pollOnce(t.Context()))
		require.Equal(t, gentle, peak.Load() == 1)
	}
}

func TestOnlyPlainHostnameScansOverlap(t *testing.T) {
	plain := map[string]any{"fqdn": "a.test"}
	require.True(t, isPlainHostnameScan(networkTask(t, plain)))
	for name, payload := range map[string]map[string]any{
		"network sweep":    {},
		"deep enumeration": {"fqdn": "a.test", "deep_enum": true},
		"exact target":     {"fqdn": "a.test", "targets": []map[string]any{{"ip": "192.0.2.1", "port": 443}}},
	} {
		require.False(t, isPlainHostnameScan(networkTask(t, payload)), name)
	}
	other := networkTask(t, plain)
	other.Type = api.TaskTypeKubernetesScan
	require.False(t, isPlainHostnameScan(other))
}

func TestDeepEnumerationRunsAlone(t *testing.T) {
	var mu sync.Mutex
	var events []string
	record := func(event string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}
	s := sentinelWithProber(t, func(_ context.Context, host string, _ int) (*tlsprobe.Result, error) {
		record("start " + host)
		time.Sleep(50 * time.Millisecond)
		record("end " + host)
		return nil, errClosed
	})
	s.runTasks(t.Context(), []transport.TaskResponse{
		hostnameTask(t, "before.test", false), hostnameTask(t, "deep.test", true), hostnameTask(t, "after.test", false),
	}, maxHostnameWorkers)
	require.Equal(t, []string{
		"start before.test", "end before.test", "start deep.test", "end deep.test", "start after.test", "end after.test",
	}, events)
}

func TestCancelledBatchStopsStartingTasks(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var probes atomic.Int32
	s := sentinelWithProber(t, func(context.Context, string, int) (*tlsprobe.Result, error) {
		probes.Add(1)
		cancel()
		return nil, errClosed
	})
	s.runTasks(ctx, []transport.TaskResponse{
		hostnameTask(t, "a.test", false), hostnameTask(t, "b.test", true), hostnameTask(t, "c.test", false),
	}, 1)
	require.Equal(t, int32(1), probes.Load())
}

func TestConcurrentScansShareOneHeartbeat(t *testing.T) {
	var heartbeats atomic.Int32
	s := deliverySentinel(t, func(w http.ResponseWriter, r *http.Request) {
		heartbeats.Add(1)
		deliveryReply(t, w, r, map[string]bool{"accepted": true})
	})
	s.batchTimeout = time.Minute
	var scans sync.WaitGroup
	for i := range 10 {
		scans.Go(func() { s.sendHeartbeat(t.Context(), fmt.Sprint(i)) })
	}
	scans.Wait()
	require.Equal(t, int32(1), heartbeats.Load())
	s.lastHeartbeat = time.Now().Add(-2 * time.Minute)
	s.sendHeartbeat(t.Context(), "early")
	require.Equal(t, int32(1), heartbeats.Load())
	s.lastHeartbeat = time.Now().Add(-heartbeatTicks * time.Minute)
	s.sendHeartbeat(t.Context(), "later")
	require.Equal(t, int32(2), heartbeats.Load())
}
