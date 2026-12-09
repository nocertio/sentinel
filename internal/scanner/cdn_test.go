package scanner

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"nocert.io/common/pkg/certinfo"
	"nocert.io/common/pkg/tlsprobe"
)

type sharedCDNProber struct {
	cert  *x509.Certificate
	calls atomic.Int32
}

func (p *sharedCDNProber) Probe(_ context.Context, host string, _ int, _ time.Duration, _ string) (*tlsprobe.Result, error) {
	p.calls.Add(1)
	return &tlsprobe.Result{PeerIP: host, Certificate: certinfo.FromX509(p.cert), PeerCerts: []*x509.Certificate{p.cert}}, nil
}

func TestSharedCDNCertificateBoundsSNIReprobes(t *testing.T) {
	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("site-%d.example", i)
	}
	p := &sharedCDNProber{cert: generateTestCertWithSANs(t, "*.example", names)}
	s := NewWithProber(slog.Default(), p)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result, err := s.Scan(ctx, ScanConfig{IPRanges: []string{"192.0.2.1/32"}, Ports: []int{443}, Timeout: time.Second})
	require.NoError(t, err)
	require.Equal(t, int32(1+MaxSNIReprobesPerTarget), p.calls.Load())
	require.Len(t, result.Certificates, 1)
	require.Len(t, result.NetworkObservations, 1+MaxSNIReprobesPerTarget)
	for _, obs := range result.NetworkObservations {
		require.NotEqual(t, "*.example", obs.SNI, "wildcards cannot identify a virtual host")
	}
}
