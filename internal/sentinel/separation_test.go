package sentinel

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	commonsentinel "nocert.io/common/pkg/api/sentinel"
	"nocert.io/common/pkg/httpsig"
	"nocert.io/common/pkg/tlsprobe"
	"nocert.io/sentinel/internal/config"
	"nocert.io/sentinel/internal/keystore"
	"nocert.io/sentinel/internal/scanner"
	"nocert.io/sentinel/internal/transport"
)

// identityBackend verifies every signed request against the agent keys it
// holds, like the real middleware, and lets each test answer.
type identityBackend struct {
	t      *testing.T
	mu     sync.Mutex
	keys   map[string]ed25519.PublicKey
	calls  []identityCall
	handle func(w http.ResponseWriter, r *http.Request, call identityCall)
}

type identityCall struct {
	method, path, keyID, instance string
	body                          []byte
	at                            time.Time
}

func (b *identityBackend) accept(keyID, publicKeyB64 string) {
	public, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(public) != ed25519.PublicKeySize {
		b.t.Errorf("invalid public key for %s", keyID)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keys[keyID] = ed25519.PublicKey(public)
}

func (b *identityBackend) recorded() []identityCall {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]identityCall(nil), b.calls...)
}

func (b *identityBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		b.t.Error(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	call := identityCall{method: r.Method, path: r.URL.Path, instance: r.URL.Query().Get(commonsentinel.InstanceQueryParam), body: body, at: time.Now()}
	if r.URL.Path != "/api/v1/sentinels/register" {
		details, err := httpsig.RequestDetails(r)
		if err != nil {
			b.t.Error(err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b.mu.Lock()
		public := b.keys[details.KeyID]
		b.mu.Unlock()
		if public == nil || httpsig.VerifyRequest(r, public, details.KeyID, nil) != nil || r.Header.Get("Content-Digest") != httpsig.ContentDigest(body) {
			b.t.Errorf("%s %s not signed with a held key (%s)", r.Method, r.URL.Path, details.KeyID)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		call.keyID = details.KeyID
	}
	b.mu.Lock()
	b.calls = append(b.calls, call)
	b.mu.Unlock()
	b.handle(w, r, call)
}

func signedReply(t *testing.T, w http.ResponseWriter, r *http.Request, status int, value any) {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	details, err := httpsig.RequestDetails(r)
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	digest, input, signature := httpsig.SignResponse(status, body, httpsig.BoundResponseTag(details.KeyID, details.Nonce), testBackendSigningKey(), testBackendSigningKeyID)
	w.Header().Set("Content-Digest", digest)
	w.Header().Set("Signature-Input", input)
	w.Header().Set("Signature", signature)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// separatedReply creates the new identity for the key in a /separate request.
func separatedReply(t *testing.T, b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall, status int) {
	t.Helper()
	b.accept("separated-key", separationRequest(t, call).PublicKey)
	signedReply(t, w, r, status, transport.RegisterResponse{
		SentinelID: "separated", KeyID: "separated-key", KeyExpiresAt: time.Now().Add(30 * 24 * time.Hour).UTC(),
		SigningPublicKey: "ignored", SigningKeyID: "ignored",
	})
}

func separationRequest(t *testing.T, call identityCall) transport.SeparateRequest {
	t.Helper()
	var req transport.SeparateRequest
	if err := json.Unmarshal(call.body, &req); err != nil {
		t.Errorf("%s body: %v", call.path, err)
	}
	return req
}

// identityAgent stores an enrolled identity for machine "host" and points a
// Sentinel at a backend holding its key.
func identityAgent(t *testing.T, handle func(*identityBackend, http.ResponseWriter, *http.Request, identityCall)) (*Sentinel, *keystore.KeyFile, *identityBackend, *rotationLogs) {
	t.Helper()
	b := &identityBackend{t: t, keys: map[string]ed25519.PublicKey{}}
	b.handle = func(w http.ResponseWriter, r *http.Request, call identityCall) { handle(b, w, r, call) }
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	priv, pub, err := keystore.GenerateKeyPair()
	require.NoError(t, err)
	kf := &keystore.KeyFile{
		SentinelID: "original", KeyID: "copied-key", PrivateKey: priv, PublicKey: pub,
		KeyExpiresAt:     time.Now().Add(30 * 24 * time.Hour).UTC(),
		SigningPublicKey: base64.StdEncoding.EncodeToString(testBackendSigningKey().Public().(ed25519.PublicKey)),
		SigningKeyID:     testBackendSigningKeyID,
		MachineID:        "host",
	}
	b.accept(kf.KeyID, kf.PublicKey)
	logs := &rotationLogs{}
	s := New(&config.Config{
		ServerURL: srv.URL, KeyFile: filepath.Join(t.TempDir(), "sentinel-key.json"),
		AllowNetworkScan: boolPtr(true), AllowFilesystemScan: boolPtr(true),
		PollingInterval: 10 * time.Millisecond, KeyRotationCheckInterval: 6 * time.Hour, KeyRotationMargin: 5 * 24 * time.Hour,
	}, slog.New(slog.NewTextHandler(logs, nil)))
	s.machineID = "host"
	require.NoError(t, s.store.Save(kf))
	return s, kf, b, logs
}

func requireKeyFile(t *testing.T, s *Sentinel, want *keystore.KeyFile) {
	t.Helper()
	saved, err := s.store.Load()
	require.NoError(t, err)
	require.Equal(t, want, saved)
}

func TestPendingRunsNoTaskAndNoRotation(t *testing.T) {
	var identity atomic.Value
	identity.Store(commonsentinel.IdentityPending)
	rotated := make(chan struct{}, 1)
	payload, err := json.Marshal(commonsentinel.NetworkScanPayload{Targets: []commonsentinel.TargetSpec{{IP: "192.0.2.1", Port: 443}}})
	require.NoError(t, err)
	s, kf, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		switch call.path {
		case "/api/v1/sentinels/original/tasks":
			signedReply(t, w, r, http.StatusOK, transport.TasksResponse{
				Identity: identity.Load().(string),
				Config:   transport.SentinelConfig{GentleScan: true, Ports: []int{8443}},
				Tasks:    []transport.TaskResponse{{ID: "task", Type: commonsentinel.TaskTypeNetworkScan, Payload: payload}},
			})
		case "/api/v1/sentinels/rotate":
			var req transport.RotateRequest
			if err := json.Unmarshal(call.body, &req); err != nil {
				t.Error(err)
			}
			b.accept("rotated-key", req.NewPublicKey)
			signedReply(t, w, r, http.StatusOK, transport.RotateResponse{KeyID: "rotated-key", KeyExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
			select {
			case rotated <- struct{}{}:
			default:
			}
		default:
			signedReply(t, w, r, http.StatusOK, map[string]bool{"accepted": true})
		}
	})
	kf.KeyExpiresAt = time.Now().Add(24 * time.Hour).UTC()
	require.NoError(t, s.store.Save(kf))
	s.cfg.KeyRotationCheckInterval = 10 * time.Millisecond
	require.NoError(t, s.connect(kf))
	var probes atomic.Int32
	s.scanner = scanner.NewWithProber(s.logger, sweepProber(func(context.Context, string, int) (*tlsprobe.Result, error) {
		probes.Add(1)
		return &tlsprobe.Result{PeerIP: "192.0.2.1", RawChain: [][]byte{{0x30, 0x00}}}, nil
	}))
	countPaths := func(path string) int {
		n := 0
		for _, call := range b.recorded() {
			if call.path == path {
				n++
			}
		}
		return n
	}
	rotateUntil := func(ctx context.Context) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.keyRotationLoop(ctx) }()
		select {
		case <-rotated:
		case <-ctx.Done():
		}
		cancel()
		require.NoError(t, <-done)
	}

	require.NoError(t, s.pollOnce(t.Context()))
	require.Zero(t, probes.Load(), "a pending process must not execute tasks")
	require.Zero(t, countPaths("/api/v1/sentinels/original/report"), "a pending process must not report")
	require.Equal(t, []int{8443}, s.scanConfig.Ports, "the configuration still follows the backend")
	pending, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	rotateUntil(pending)
	require.Zero(t, countPaths("/api/v1/sentinels/rotate"), "a pending process must not rotate the shared key")

	identity.Store("")
	require.NoError(t, s.pollOnce(t.Context()))
	require.NotZero(t, probes.Load(), "the same task runs once the process owns the identity")
	require.NotZero(t, countPaths("/api/v1/sentinels/original/report"))
	owner, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	rotateUntil(owner)
	require.NotZero(t, countPaths("/api/v1/sentinels/rotate"), "rotation resumes once the process owns the identity")
}

func TestPendingLoggedOncePerTransition(t *testing.T) {
	var identity atomic.Value
	s, kf, _, logs := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		signedReply(t, w, r, http.StatusOK, transport.TasksResponse{Identity: identity.Load().(string), Tasks: []transport.TaskResponse{}})
	})
	require.NoError(t, s.connect(kf))

	for _, verdict := range []string{commonsentinel.IdentityPending, commonsentinel.IdentityPending, "", commonsentinel.IdentityPending} {
		identity.Store(verdict)
		require.NoError(t, s.pollOnce(t.Context()))
	}

	logs.mu.Lock()
	defer logs.mu.Unlock()
	require.Equal(t, 2, strings.Count(logs.bytes.String(), "level=INFO msg=\"another process uses this sentinel identity"), logs.bytes.String())
}

func TestPendingPausesQueuedSweep(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var polls atomic.Int32
	s, kf, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		if call.method != http.MethodGet {
			signedReply(t, w, r, http.StatusOK, map[string]bool{"accepted": true})
			return
		}
		signedReply(t, w, r, http.StatusOK, transport.TasksResponse{Identity: commonsentinel.IdentityPending, Config: sweepConfig(), Tasks: []transport.TaskResponse{}})
		if polls.Add(1) == 3 {
			cancel()
		}
	})
	require.NoError(t, s.connect(kf))
	var probes atomic.Int32
	s.scanner = scanner.NewWithProber(s.logger, sweepProber(func(context.Context, string, int) (*tlsprobe.Result, error) {
		probes.Add(1)
		return &tlsprobe.Result{PeerIP: "192.0.2.1", RawChain: [][]byte{{0x30, 0x00}}}, nil
	}))
	s.applyConfig(sweepConfig())
	queueTestSweep(t, s, "sweep")

	require.NoError(t, s.pollLoop(ctx))

	require.Zero(t, probes.Load(), "a queued sweep waits while the process is pending")
	for _, call := range b.recorded() {
		require.Equal(t, http.MethodGet, call.method, "a pending process sends no report")
	}
	require.NotNil(t, s.sweep, "the sweep resumes if the process becomes the owner")
}

func TestSeparateInstructionReplacesIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s, kf, b, logs := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		switch call.path {
		case "/api/v1/sentinels/original/tasks":
			signedReply(t, w, r, http.StatusOK, transport.TasksResponse{Identity: commonsentinel.IdentitySeparate, Tasks: []transport.TaskResponse{}})
		case "/api/v1/sentinels/separate":
			separatedReply(t, b, w, r, call, http.StatusCreated)
		case "/api/v1/sentinels/separated/tasks":
			signedReply(t, w, r, http.StatusOK, transport.TasksResponse{Config: transport.SentinelConfig{Ports: []int{443}}, Tasks: []transport.TaskResponse{}})
			cancel()
		default:
			t.Errorf("unexpected %s %s", call.method, call.path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	require.NoError(t, os.WriteFile(s.checkpointPath(), []byte(`{"scope":"inherited","next":7}`), 0o600))
	s.sweep = &networkSweep{taskID: "inherited", retryAfter: time.Now().Add(time.Hour)}

	require.NoError(t, s.Run(ctx, ""))

	calls := b.recorded()
	require.Len(t, calls, 3)
	require.Equal(t, []string{"/api/v1/sentinels/original/tasks", "/api/v1/sentinels/separate", "/api/v1/sentinels/separated/tasks"},
		[]string{calls[0].path, calls[1].path, calls[2].path})
	require.Equal(t, []string{"copied-key", "copied-key", "separated-key"}, []string{calls[0].keyID, calls[1].keyID, calls[2].keyID})
	for _, call := range calls {
		require.Equal(t, s.process.Instance, call.instance, "the process keeps its instance across identities")
	}
	req := separationRequest(t, calls[1])
	require.Empty(t, req.Reason)
	saved, err := s.store.Load()
	require.NoError(t, err)
	require.Equal(t, "separated", saved.SentinelID)
	require.Equal(t, "separated-key", saved.KeyID)
	require.Equal(t, req.PublicKey, saved.PublicKey)
	require.NotEqual(t, kf.PrivateKey, saved.PrivateKey)
	require.Equal(t, "host", saved.MachineID)
	require.Equal(t, kf.SigningPublicKey, saved.SigningPublicKey, "the backend signing key already trusted is kept")
	require.Equal(t, kf.SigningKeyID, saved.SigningKeyID)
	_, err = os.Stat(s.checkpointPath())
	require.ErrorIs(t, err, os.ErrNotExist, "the inherited sweep checkpoint is deleted")
	require.Nil(t, s.sweep)
	logs.mu.Lock()
	defer logs.mu.Unlock()
	require.Contains(t, logs.bytes.String(), "previous_sentinel_id=original sentinel_id=separated")
}

// brokenSignature replaces the signature set by signedReply with one that
// cannot verify, as a tampering proxy would.
type brokenSignature struct{ http.ResponseWriter }

func (w brokenSignature) WriteHeader(status int) {
	w.Header().Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))+":")
	w.ResponseWriter.WriteHeader(status)
}

func TestSeparateRetriesWithSameKeyPair(t *testing.T) {
	t.Cleanup(transport.SetReportRetryForTest(1, time.Millisecond))
	var attempts atomic.Int32
	var created atomic.Value
	s, kf, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		req := separationRequest(t, call)
		switch attempts.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			w.WriteHeader(http.StatusPaymentRequired) // unsigned: a proxy, not the plan
		case 3:
			w.WriteHeader(http.StatusConflict) // unsigned
		case 4:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		case 5:
			w.WriteHeader(http.StatusForbidden) // unsigned: a WAF
		case 6:
			signedReply(t, w, r, http.StatusUnauthorized, map[string]string{"error": "unknown sentinel"})
		case 7:
			created.Store(req.PublicKey)
			separatedReply(t, b, brokenSignature{w}, r, call, http.StatusCreated)
		case 8:
			signedReply(t, w, r, http.StatusOK, transport.RegisterResponse{SentinelID: "separated", KeyExpiresAt: time.Now().Add(time.Hour)})
		case 9:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		default:
			if req.PublicKey != created.Load() {
				signedReply(t, w, r, http.StatusConflict, map[string]string{"error": "separation key cannot be reused"})
				return
			}
			separatedReply(t, b, w, r, call, http.StatusOK)
		}
	})
	s.cfg.PollingInterval = time.Millisecond
	require.NoError(t, s.connect(kf))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	got, err := s.separate(ctx, "")
	require.NoError(t, err)

	calls := b.recorded()
	require.Len(t, calls, 10)
	first := separationRequest(t, calls[0]).PublicKey
	for _, call := range calls {
		require.Equal(t, "/api/v1/sentinels/separate", call.path)
		require.Equal(t, first, separationRequest(t, call).PublicKey, "every retry reuses the first key pair")
	}
	require.GreaterOrEqual(t, calls[4].at.Sub(calls[3].at), time.Second, "Retry-After is honoured")
	require.Equal(t, "separated", got.SentinelID, "the identity created behind an unverifiable answer is adopted")
	require.Equal(t, "separated-key", got.KeyID)
	require.Equal(t, first, got.PublicKey)
	requireKeyFile(t, s, got)
}

func TestSeparateSaveFailureRetriesWithSamePair(t *testing.T) {
	var attempts atomic.Int32
	var keyDir atomic.Value
	s, kf, b, logs := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		dir := keyDir.Load().(string)
		if attempts.Add(1) == 1 {
			if err := os.Rename(dir, dir+".moved"); err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
				t.Error(err)
			}
			separatedReply(t, b, w, r, call, http.StatusCreated)
			return
		}
		if err := os.Remove(dir); err != nil {
			t.Error(err)
		}
		if err := os.Rename(dir+".moved", dir); err != nil {
			t.Error(err)
		}
		separatedReply(t, b, w, r, call, http.StatusOK)
	})
	keyDir.Store(filepath.Dir(s.cfg.KeyFile))
	require.NoError(t, s.connect(kf))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	got, err := s.separate(ctx, "")
	require.NoError(t, err)

	calls := b.recorded()
	require.Len(t, calls, 2)
	require.Equal(t, separationRequest(t, calls[0]).PublicKey, separationRequest(t, calls[1]).PublicKey, "the replay keeps the pair the backend registered")
	require.Equal(t, separationRequest(t, calls[0]).PublicKey, got.PublicKey)
	requireKeyFile(t, s, got)
	logs.mu.Lock()
	defer logs.mu.Unlock()
	require.Contains(t, logs.bytes.String(), "saving key file")
}

// The kernel resolves "link/.." through the link while filepath.Dir drops both,
// so reads succeed and Save fails even as root.
func keyPathInUnwritableDir(t *testing.T, s *Sentinel, kf *keystore.KeyFile) {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "real", "sub"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(root, "real", "sub"), filepath.Join(root, "link")))
	require.NoError(t, keystore.NewStore(filepath.Join(root, "real", "keys", "sentinel-key.json")).Save(kf))
	require.NoError(t, os.WriteFile(filepath.Join(root, "keys"), []byte("not a directory"), 0o600))
	s.cfg.KeyFile = root + "/link/../keys/sentinel-key.json"
	s.store = keystore.NewStore(s.cfg.KeyFile)
	loaded, err := s.store.Load()
	require.NoError(t, err)
	require.Equal(t, kf, loaded)
	require.Error(t, s.store.Save(kf))
}

func TestSeparateRefusesUnwritableKeyDirectory(t *testing.T) {
	for _, path := range []string{"startup", "poll"} {
		t.Run(path, func(t *testing.T) {
			s, kf, b, logs := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
				if call.path == "/api/v1/sentinels/separate" {
					t.Error("a separation was requested with an unwritable key directory")
				}
				signedReply(t, w, r, http.StatusOK, transport.TasksResponse{Identity: commonsentinel.IdentitySeparate, Tasks: []transport.TaskResponse{}})
			})
			keyPathInUnwritableDir(t, s, kf)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			var err error
			if path == "startup" {
				s.machineID = "clone"
				_, err = s.ensureRegistered(ctx, "")
			} else {
				require.NoError(t, s.connect(kf))
				err = s.pollOnce(ctx)
			}

			require.ErrorIs(t, err, ErrSetupRequired)
			for _, call := range b.recorded() {
				require.NotEqual(t, "/api/v1/sentinels/separate", call.path)
			}
			logs.mu.Lock()
			defer logs.mu.Unlock()
			require.Contains(t, logs.bytes.String(), "level=ERROR")
			require.Contains(t, logs.bytes.String(), s.cfg.KeyFile)
		})
	}
}

func TestSeparateEscalatesPersistentCredentialRejection(t *testing.T) {
	t.Cleanup(transport.SetReportRetryForTest(1, time.Millisecond))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var attempts atomic.Int32
	s, kf, _, logs := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		if attempts.Add(1) == credentialAlertAfter+1 {
			cancel()
		}
		status := http.StatusUnauthorized
		if attempts.Load()%2 == 0 {
			status = http.StatusForbidden
		}
		http.Error(w, `{"error":"unknown sentinel"}`, status)
	})
	s.cfg.PollingInterval = time.Millisecond
	require.NoError(t, s.connect(kf))

	_, err := s.separate(ctx, "")

	require.ErrorIs(t, err, context.Canceled, "the agent keeps trying until stopped")
	require.NotErrorIs(t, err, ErrSetupRequired)
	logs.mu.Lock()
	defer logs.mu.Unlock()
	out := logs.bytes.String()
	require.Equal(t, 1, strings.Count(out, "level=ERROR"), out)
	require.Contains(t, out, "re-enroll")
	require.Equal(t, credentialAlertAfter-1, strings.Count(out, "level=WARN msg=\"separation failed"), out)
}

func TestSeparateConflictReturnsToPolling(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var separations atomic.Int32
	s, kf, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		switch call.path {
		case "/api/v1/sentinels/original/tasks":
			signedReply(t, w, r, http.StatusOK, transport.TasksResponse{Identity: commonsentinel.IdentitySeparate, Tasks: []transport.TaskResponse{}})
		case "/api/v1/sentinels/separate":
			if separations.Add(1) == 1 {
				signedReply(t, w, r, http.StatusConflict, map[string]string{"error": "this process may not separate from the sentinel identity"})
				return
			}
			separatedReply(t, b, w, r, call, http.StatusCreated)
		default:
			t.Errorf("unexpected %s %s", call.method, call.path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	require.NoError(t, s.connect(kf))

	require.ErrorIs(t, s.pollLoop(ctx), errIdentityReplaced)

	calls := b.recorded()
	require.Len(t, calls, 4)
	require.Equal(t, []string{"/api/v1/sentinels/original/tasks", "/api/v1/sentinels/separate", "/api/v1/sentinels/original/tasks", "/api/v1/sentinels/separate"},
		[]string{calls[0].path, calls[1].path, calls[2].path, calls[3].path}, "a signed conflict sends the process back to polling")
	refused, accepted := separationRequest(t, calls[1]).PublicKey, separationRequest(t, calls[3]).PublicKey
	require.NotEqual(t, refused, accepted, "the refused key pair is dropped")
	saved, err := s.store.Load()
	require.NoError(t, err)
	require.Equal(t, accepted, saved.PublicKey)
}

func TestMachineIDChangedWithoutTokenSeparates(t *testing.T) {
	s, kf, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		if call.path != "/api/v1/sentinels/separate" {
			t.Errorf("unexpected %s %s before separation", call.method, call.path)
		}
		separatedReply(t, b, w, r, call, http.StatusCreated)
	})
	s.machineID = "clone"

	got, err := s.ensureRegistered(t.Context(), "")
	require.NoError(t, err)

	calls := b.recorded()
	require.Len(t, calls, 1)
	require.Equal(t, kf.KeyID, calls[0].keyID, "the copied key signs the separation")
	require.Equal(t, s.process.Instance, calls[0].instance)
	req := separationRequest(t, calls[0])
	require.Equal(t, commonsentinel.SeparationReasonMachineIDChanged, req.Reason)
	require.Equal(t, "separated", got.SentinelID)
	require.Equal(t, "clone", got.MachineID)
	require.Equal(t, req.PublicKey, got.PublicKey)
	require.NotEqual(t, kf.PrivateKey, got.PrivateKey)
	require.Equal(t, "separated", s.cfg.SentinelID)
	requireKeyFile(t, s, got)
}

func TestMachineIDChangedRetriesUntilSignedAnswer(t *testing.T) {
	t.Cleanup(transport.SetReportRetryForTest(1, time.Millisecond))
	var attempts atomic.Int32
	s, kf, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		switch attempts.Add(1) {
		case 1:
			w.WriteHeader(http.StatusForbidden) // unsigned: a WAF or TLS proxy
		case 2:
			signedReply(t, w, r, http.StatusUnauthorized, map[string]string{"error": "request timestamp too old or too far in the future"})
		case 3:
			w.WriteHeader(http.StatusPaymentRequired) // unsigned
		case 4:
			signedReply(t, w, r, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		default:
			separatedReply(t, b, w, r, call, http.StatusCreated)
		}
	})
	s.machineID = "clone"

	got, err := s.ensureRegistered(t.Context(), "")
	require.NoError(t, err, "no answer other than a signed refusal stops a copied host")

	calls := b.recorded()
	require.Len(t, calls, 5)
	for _, call := range calls {
		require.Equal(t, kf.KeyID, call.keyID)
		require.Equal(t, separationRequest(t, calls[0]).PublicKey, separationRequest(t, call).PublicKey)
	}
	require.Equal(t, "separated", got.SentinelID)
	requireKeyFile(t, s, got)
}

func TestSeparateEndsOnlyOnSignedRefusal(t *testing.T) {
	t.Cleanup(transport.SetReportRetryForTest(1, time.Millisecond))
	for _, status := range []int{400, 401, 402, 403, 404, 405, 409, 410, 413, 415, 422, 451} {
		for _, signed := range []bool{true, false} {
			if signed && (status == http.StatusPaymentRequired || status == http.StatusConflict) {
				continue
			}
			t.Run(fmt.Sprintf("%d signed=%t", status, signed), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var attempts atomic.Int32
				s, kf, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
					if attempts.Add(1) == 2 {
						cancel()
					}
					if signed {
						signedReply(t, w, r, status, map[string]string{"error": "refused"})
						return
					}
					w.WriteHeader(status)
				})
				s.machineID = "clone"

				_, err := s.ensureRegistered(ctx, "")

				require.ErrorIs(t, err, context.Canceled, "only cancellation ends the attempts")
				var httpErr *transport.HTTPError
				require.False(t, errors.As(err, &httpErr), "a status must never reach the exit code mapping")
				require.Len(t, b.recorded(), 2)
				requireKeyFile(t, s, kf)
			})
		}
	}
}

func TestMachineIDChangedWithoutTokenRefused(t *testing.T) {
	for _, tc := range []struct {
		name            string
		status          int
		want            error
		configureNeeded bool
	}{
		{"plan limit", http.StatusPaymentRequired, transport.ErrPlanLimit, true},
		{"not allowed", http.StatusConflict, transport.ErrInstanceNotActive, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, kf, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
				signedReply(t, w, r, tc.status, map[string]string{"error": "refused"})
			})
			s.machineID = "clone"

			got, err := s.ensureRegistered(t.Context(), "")

			require.Nil(t, got)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.configureNeeded, errors.Is(err, ErrSetupRequired), "only a signed plan limit needs an operator")
			var status *transport.HTTPError
			require.False(t, errors.As(err, &status), "a status must never reach the exit code mapping")
			require.Len(t, b.recorded(), 1, "a signed refusal is not retried")
			require.Empty(t, s.cfg.SentinelID)
			requireKeyFile(t, s, kf)
		})
	}
}

func TestMachineIDChangedWithTokenReEnrolls(t *testing.T) {
	s, _, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		if call.path != "/api/v1/sentinels/register" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected %s %s", call.method, call.path)
		}
		_ = json.NewEncoder(w).Encode(transport.RegisterResponse{SentinelID: "enrolled", KeyID: "enrolled-key", KeyExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
	})
	s.machineID = "clone"

	got, err := s.ensureRegistered(t.Context(), "test-token")
	require.NoError(t, err)

	require.Len(t, b.recorded(), 1)
	require.Equal(t, "enrolled", got.SentinelID)
	require.Equal(t, "clone", got.MachineID)
	requireKeyFile(t, s, got)
}

func TestPlanLimitExitsWithConfigurationCode(t *testing.T) {
	s, kf, b, logs := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		switch call.path {
		case "/api/v1/sentinels/original/tasks":
			signedReply(t, w, r, http.StatusOK, transport.TasksResponse{Identity: commonsentinel.IdentitySeparate, Tasks: []transport.TaskResponse{}})
		case "/api/v1/sentinels/separate":
			signedReply(t, w, r, http.StatusPaymentRequired, map[string]string{"error": "sentinel limit reached for this plan"})
		default:
			t.Errorf("unexpected %s %s", call.method, call.path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	err := s.Run(ctx, "")

	require.ErrorIs(t, err, ErrSetupRequired, "a signed plan limit exits with the configuration status")
	require.ErrorIs(t, err, transport.ErrPlanLimit)
	require.NoError(t, ctx.Err())
	require.Len(t, b.recorded(), 2)
	requireKeyFile(t, s, kf)
	logs.mu.Lock()
	defer logs.mu.Unlock()
	require.Contains(t, logs.bytes.String(), "level=ERROR")
	require.Contains(t, logs.bytes.String(), "free a sentinel or change plan")
}

func TestReportConflictDropsBatch(t *testing.T) {
	for _, targeted := range []bool{true, false} {
		t.Run(map[bool]string{true: "targeted", false: "sweep"}[targeted], func(t *testing.T) {
			var calls atomic.Int32
			s := deliverySentinel(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				signedReply(t, w, r, http.StatusConflict, map[string]string{"error": "this process does not own the sentinel identity"})
			})
			outputs := make(chan scanner.ProbeOutput, 1)
			outputs <- scanner.ProbeOutput{IP: "192.0.2.1", Port: 443, Chain: [][]byte{{0x30, 0x00}}}
			close(outputs)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()

			accepted := s.collectAndPushNetwork(ctx, outputs, "task", &scanner.ScanMeta{More: !targeted}, false, false)

			require.False(t, accepted)
			require.NoError(t, ctx.Err(), "the batch is dropped, not retried until the deadline")
			require.Equal(t, int32(1), calls.Load(), "no retry and no completion after a signed conflict")
		})
	}
}

func TestCredentialRejectionAfterVerifiedPollEndsRun(t *testing.T) {
	var polls atomic.Int32
	s, _, b, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		if polls.Add(1) == 1 {
			signedReply(t, w, r, http.StatusOK, transport.TasksResponse{Tasks: []transport.TaskResponse{}})
			return
		}
		http.Error(w, `{"error":"instance separated from this sentinel"}`, http.StatusUnauthorized)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	err := s.Run(ctx, "")

	require.ErrorIs(t, err, transport.ErrCredentialsRejected)
	require.NotErrorIs(t, err, ErrSetupRequired)
	var status *transport.HTTPError
	require.False(t, errors.As(err, &status), "the service restarts: exit 1, not the configuration status")
	require.NoError(t, ctx.Err())
	require.Len(t, b.recorded(), 2)
}

func TestCredentialRejectionBeforeVerifiedPollKeepsPolling(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var polls atomic.Int32
	s, _, _, _ := identityAgent(t, func(b *identityBackend, w http.ResponseWriter, r *http.Request, call identityCall) {
		if polls.Add(1) == 3 {
			cancel()
		}
		http.Error(w, `{"error":"unknown sentinel"}`, http.StatusUnauthorized)
	})

	require.NoError(t, s.Run(ctx, ""), "a rejection before any verified answer keeps today's polling")
	require.GreaterOrEqual(t, polls.Load(), int32(3))
}
