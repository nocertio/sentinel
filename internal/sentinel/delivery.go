package sentinel

import (
	"context"
	"fmt"
	"time"

	"nocert.io/sentinel/internal/transport"
)

// sweepDeliveryTimeout is how long a sweep report is kept while NoCert cannot
// take it. The next sweep collects the same data again, and a report refused for
// good must not hold back the other scans.
const sweepDeliveryTimeout = 15 * time.Minute

// postSweepReport delivers a report of a filesystem, local, Kubernetes or DNS
// zone sweep, retained for up to sweepDeliveryTimeout.
func (s *Sentinel) postSweepReport(ctx context.Context, report *transport.ReportRequest) error {
	timeout := s.sweepDelivery
	if timeout <= 0 {
		timeout = sweepDeliveryTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return s.postRetainedReport(ctx, report)
}

// postRetainedReport keeps the report while delivery is unavailable. The caller
// waits, so a scan still running is slowed by its own buffers and no new task is
// fetched: no separate report queue is needed.
func (s *Sentinel) postRetainedReport(ctx context.Context, report *transport.ReportRequest) error {
	interval := s.cfg.PollingInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	failures := 0
	for {
		err := s.client.PostReport(ctx, report)
		if err == nil || !transport.Retryable(err) {
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %w", ctx.Err(), err)
		}
		if failures == 0 {
			s.logger.Warn("report delivery delayed; retaining the report", "task_id", report.TaskID)
		}
		if failures < 64 {
			failures++
		}
		timer := time.NewTimer(requestDelay(interval, failures, err))
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: %w", ctx.Err(), err)
		case <-timer.C:
		}
	}
}
