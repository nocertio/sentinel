package sentinel

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"nocert.io/common/pkg/httpsig"
)

func TestReadinessRequiresVerifiedResponse(t *testing.T) {
	address := filepath.Join(t.TempDir(), "notify")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: address, Net: "unixgram"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	t.Setenv("NOTIFY_SOCKET", address)
	var valid atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(`{"config":{},"tasks":[]}`)
		if valid.Load() {
			details, err := httpsig.RequestDetails(r)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			digest, input, sig := httpsig.SignResponse(200, body, details.Nonce, testBackendSigningKey(), testBackendSigningKeyID)
			w.Header().Set("Content-Digest", digest)
			w.Header().Set("Signature-Input", input)
			w.Header().Set("Signature", sig)
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()
	s := newTestSentinelWithClient(t, server, false)
	require.Error(t, s.pollOnce(t.Context()), "unsigned success must not mark the service ready")
	require.False(t, s.ready)
	valid.Store(true)
	require.NoError(t, s.pollOnce(t.Context()))
	require.True(t, s.ready)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, 32)
	n, _, err := conn.ReadFromUnix(buf)
	require.NoError(t, err)
	require.Equal(t, "READY=1", string(buf[:n]))
	require.NoError(t, s.pollOnce(t.Context()))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	_, _, err = conn.ReadFromUnix(buf)
	require.Error(t, err, "readiness must be sent only once")
}

func TestNotifyReadyWithoutSystemd(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	require.NoError(t, notifyReady())
}

func TestNotifyReadyUnavailable(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "absent"))
	require.Error(t, notifyReady())
}
