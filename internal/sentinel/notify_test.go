package sentinel

import (
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"nocert.io/sentinel/internal/transport"
)

func listenNotifySocket(t *testing.T) *net.UnixConn {
	t.Helper()
	address := filepath.Join(t.TempDir(), "notify")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: address, Net: "unixgram"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	t.Setenv("NOTIFY_SOCKET", address)
	return conn
}

func readNotification(conn *net.UnixConn, wait time.Duration) (string, error) {
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return "", err
	}
	buf := make([]byte, 32)
	n, _, err := conn.ReadFromUnix(buf)
	return string(buf[:n]), err
}

// A copied host separates before its first poll and may wait on a signed 429
// for longer than the systemd start timeout: the first answer the backend
// signed for this process, whatever its status, makes the service ready.
func TestReadinessFollowsFirstSignedAnswerOfAnyStatus(t *testing.T) {
	conn := listenNotifySocket(t)
	t.Cleanup(transport.SetReportRetryForTest(1, time.Millisecond))
	var attempts atomic.Int32
	s, _, _, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		switch attempts.Add(1) {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests) // unsigned: a proxy
		case 2:
			signedReply(t, brokenSignature{w}, r, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		case 3:
			if got, err := readNotification(conn, 20*time.Millisecond); err == nil {
				t.Errorf("readiness sent before a signed answer: %q", got)
			}
			signedReply(t, w, r, http.StatusTooManyRequests, map[string]string{"error": "too many separations"})
		case 4:
			if got, err := readNotification(conn, time.Second); err != nil || got != "READY=1" {
				t.Errorf("a signed 429 did not make the service ready: %q, %v", got, err)
			}
			separatedReply(t, b, w, r, call, http.StatusCreated)
		default:
			t.Errorf("unexpected %s %s", call.method, call.path)
		}
	})
	s.machineID = "clone"

	_, err := s.ensureRegistered(t.Context(), "")
	require.NoError(t, err)

	require.Equal(t, int32(4), attempts.Load())
	got, err := readNotification(conn, 20*time.Millisecond)
	require.Error(t, err, "readiness must be sent only once, got %q", got)
}

func TestReadinessIgnoresUnsignedSuccess(t *testing.T) {
	conn := listenNotifySocket(t)
	var signed atomic.Bool
	s, kf, _, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		if signed.Load() {
			signedReply(t, w, r, http.StatusForbidden, map[string]string{"error": "sentinel deactivated"})
			return
		}
		_, _ = w.Write([]byte(`{"config":{},"tasks":[]}`))
	})
	readyCalls := 0
	s.OnReady = func() { readyCalls++ }
	require.NoError(t, s.connect(kf))

	require.Error(t, s.pollOnce(t.Context()))
	_, err := readNotification(conn, 20*time.Millisecond)
	require.Error(t, err, "an unsigned success must not make the service ready")
	require.Zero(t, readyCalls)

	signed.Store(true)
	require.ErrorIs(t, s.pollOnce(t.Context()), transport.ErrCredentialsRejected)
	got, err := readNotification(conn, time.Second)
	require.NoError(t, err)
	require.Equal(t, "READY=1", got)
	require.ErrorIs(t, s.pollOnce(t.Context()), transport.ErrCredentialsRejected)
	require.Equal(t, 1, readyCalls)
}

func TestNotifyReadyWithoutSystemd(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	require.NoError(t, notifyReady())
}

func TestNotifyReadyUnavailable(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "absent"))
	require.Error(t, notifyReady())
}
