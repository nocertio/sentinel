package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"nocert.io/common/pkg/certinfo"
	"nocert.io/common/pkg/tlsprobe"
	"nocert.io/sentinel/internal/testutil"
)

func certificateWithNames(t *testing.T, count int) tls.Certificate {
	t.Helper()
	return testutil.Certificate(t, func(c *x509.Certificate) {
		c.DNSNames = nil
		for i := range count {
			c.DNSNames = append(c.DNSNames, fmt.Sprintf("h%d.fixture.invalid", i))
		}
	})
}

func TestUnresponsiveHostEndsSNIReprobes(t *testing.T) {
	cert := certificateWithNames(t, MaxSNIReprobesPerTarget)
	for _, tc := range []struct {
		name string
		hold func(net.Conn)
	}{
		{"silent", func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }},
		{"partial answer then silent", func(c net.Conn) {
			// Plain TLS 1.2 ServerHello: raw collection succeeds without a certificate.
			_, _ = c.Write(append([]byte{22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3}, append(make([]byte, 33), 0xc0, 0x2f, 0)...))
			_, _ = io.Copy(io.Discard, c)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			var conns atomic.Int32
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					first := conns.Add(1) == 1
					go func() {
						defer c.Close()
						if first {
							_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
							return
						}
						tc.hold(c)
					}()
				}
			}()
			const timeout = 50 * time.Millisecond
			ch, _ := New(slog.New(slog.DiscardHandler)).ScanStream(t.Context(), ScanConfig{
				IPRanges: []string{"127.0.0.1/32"}, Ports: []int{ln.Addr().(*net.TCPAddr).Port}, Timeout: timeout, MaxConnPerSec: 1000,
			})
			started := time.Now()
			for range ch {
			}
			require.Less(t, time.Since(started), 2*reprobeBudgetTimeouts*timeout)
		})
	}
}

// Waiting for another port of the same host or for the shared connection rate
// is our own queue: it must not consume the host's budget.
func TestHostTimeExcludesOwnQueues(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	ticks := make(chan time.Time)
	d := &scanDialer{hosts: &hostBudget{}, ticks: ticks}
	release, err := d.hosts.acquire(t.Context(), netip.MustParseAddr("127.0.0.1"), 0)
	require.NoError(t, err)
	go func() {
		time.Sleep(400 * time.Millisecond)
		release()
		time.Sleep(400 * time.Millisecond)
		ticks <- time.Now()
	}()
	started := time.Now()
	conn, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	require.NoError(t, err)
	require.GreaterOrEqual(t, time.Since(started), 800*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, conn.Close())
	_ = conn.Close()
	require.GreaterOrEqual(t, d.hostTime(), 50*time.Millisecond)
	require.Less(t, d.hostTime(), 400*time.Millisecond)
}

type namesProber struct {
	cert  *x509.Certificate
	names chan string
}

func (p namesProber) Probe(_ context.Context, host string, _ int, _ time.Duration, name string) (*tlsprobe.Result, error) {
	if name != "" {
		p.names <- name
	}
	return &tlsprobe.Result{PeerIP: host, Certificate: certinfo.FromX509(p.cert), PeerCerts: []*x509.Certificate{p.cert}}, nil
}

// A host cut short by its time budget must not lose the same names every sweep.
func TestSNIReprobeOrderVariesWithinTheSameNames(t *testing.T) {
	const sweeps = 10
	cert := certificateWithNames(t, MaxSNIReprobesPerTarget+10)
	p := namesProber{cert: cert.Leaf, names: make(chan string, sweeps*MaxSNIReprobesPerTarget)}
	s := NewWithProber(slog.New(slog.DiscardHandler), p)
	first := map[string]bool{}
	for range sweeps {
		ch, _ := s.ScanStream(t.Context(), ScanConfig{IPRanges: []string{"192.0.2.1/32"}, Ports: []int{443}, MaxConnPerSec: 100_000})
		for range ch {
		}
		var names []string
		for range MaxSNIReprobesPerTarget {
			names = append(names, <-p.names)
		}
		first[names[0]] = true
		require.ElementsMatch(t, cert.Leaf.DNSNames[:MaxSNIReprobesPerTarget], names)
	}
	require.Greater(t, len(first), 1)
}
