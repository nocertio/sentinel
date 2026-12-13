package scanner

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWaitTickSharesTokens(t *testing.T) {
	ticks := make(chan time.Time)
	admitted := make(chan struct{}, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if waitTick(ctx, ticks) == nil {
				admitted <- struct{}{}
			}
		})
	}
	for range 3 {
		select {
		case ticks <- time.Now():
		case <-time.After(time.Second):
			t.Fatal("connections did not wait for a token")
		}
		select {
		case <-admitted:
		case <-time.After(time.Second):
			t.Fatal("released token admitted no connection")
		}
	}
	cancel()
	wg.Wait()
	require.Empty(t, admitted, "waiting connections must not be admitted after cancellation")
}

func TestWaitTickCancelledWithReadyToken(t *testing.T) {
	ticks := make(chan time.Time, 1)
	ticks <- time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, waitTick(ctx, ticks), context.Canceled)
}

func TestScanEnumerationSharesConnectionBudget(t *testing.T) {
	_, _, ca, key := generateTestCA()
	certPEM, keyPEM := generateTestLeaf(ca, key, "localhost")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	for _, deep := range []bool{false, true} {
		name := "fast"
		if deep {
			name = "deep"
		}
		t.Run(name, func(t *testing.T) {
			listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
			})
			require.NoError(t, err)
			t.Cleanup(func() { _ = listener.Close() })
			arrivals := make(chan time.Time, 32)
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					arrivals <- time.Now()
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					_ = conn.(*tls.Conn).Handshake()
					_ = conn.Close()
				}
			}()
			port := listener.Addr().(*net.TCPAddr).Port
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			s := New(slog.Default())
			started := time.Now()
			ch, _ := s.ScanStream(ctx, ScanConfig{
				Targets: []target{{host: "127.0.0.1", port: port, serverName: "a.example"}, {host: "127.0.0.1", port: port, serverName: "b.example"}},
				Workers: 2, MaxConnPerSec: 10, Timeout: time.Second, DeepEnum: deep, SkipSNIReprobe: true,
			})
			count := 0
			for out := range ch {
				count++
				require.Equal(t, cert.Certificate[0], out.Chain[0])
				require.Equal(t, deep, out.TLS.DeepEnumAttempted)
			}
			require.NoError(t, ctx.Err())
			require.Equal(t, 2, count)
			want := 2
			if deep {
				want = 12
			} // One fast probe, three TLS versions and two obsolete protocols per target.
			require.Len(t, arrivals, want)
			require.GreaterOrEqual(t, time.Since(started), time.Duration(want)*100*time.Millisecond-50*time.Millisecond,
				"enumeration workers must share the fast probes' connection budget")
		})
	}
}
