package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	commonsentinel "nocert.io/common/pkg/api/sentinel"
	"nocert.io/common/pkg/httpsig"
	"nocert.io/sentinel/internal/signing"
)

// errTransient marks a failure a request MAY retry: a network failure, or a
// 402/409 the backend did not sign. A 2xx that fails verification is not
// transient: re-delivering an unverifiable exchange would amplify an anomaly.
var errTransient = errors.New("transient transport error")

// ErrCredentialsRejected marks a 401 or 403: the backend refused the identity we
// sign with. Every reason behind it is permanent (sentinel deleted, key replaced
// or expired, sentinel deactivated, clock too far off) and needs a human, so the
// poll loop uses it to tell an actionable failure from a passing blip.
var ErrCredentialsRejected = errors.New("backend rejected the sentinel credentials")

// ErrPlanLimit comes only from a signed 402 on a separation.
var ErrPlanLimit = errors.New("backend refused: plan limit reached")

// ErrSentinelLimit is a 402 on registration: the plan has no Sentinel left.
var ErrSentinelLimit = errors.New("enrollment refused (HTTP 402): this NoCert plan has reached its Sentinel limit. Remove an unused Sentinel in NoCert or contact NoCert for more")

// ErrInstanceNotActive comes only from a signed 409.
var ErrInstanceNotActive = errors.New("backend refused: this process does not own the sentinel identity")

// HTTPError carries status and bounded retry guidance without reflecting a
// proxy response body into retry logs.
type HTTPError struct {
	StatusCode int
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("unexpected HTTP status %d", e.StatusCode)
}

// Retryable distinguishes temporary transport/status failures from invalid
// payloads, rejected credentials and unverifiable signed responses.
func Retryable(err error) bool {
	if errors.Is(err, errTransient) {
		return true
	}
	var status *HTTPError
	return errors.As(err, &status) && (status.StatusCode == http.StatusTooManyRequests || status.StatusCode >= 500 && status.StatusCode <= 599)
}

func responseError(resp *http.Response, signed bool) *HTTPError {
	e := &HTTPError{StatusCode: resp.StatusCode}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		if !signed {
			e.RetryAfter = min(e.RetryAfter, maxUnsignedRetryAfter)
		}
	}
	return e
}

// maxRejectionReasonBytes bounds how much of the rejection body we quote. A
// non-2xx body is unverified and can come from anything on the path (proxy, WAF),
// so it goes in an operator-facing log line as a short clue, never in full.
const maxRejectionReasonBytes = 256

// Report delivery is retried on transient failures (network error, 429, 5xx) so a
// momentary backend/proxy blip - or a 429 from a multi-sentinel NAT sharing the
// pre-auth rate bucket - doesn't silently drop a scan batch. Re-sends are safe:
// ES ingestion is keyed by cert fingerprint / observation identity, so a report
// that actually landed before the response was lost is deduplicated, not doubled.
// These are vars (not consts) purely so tests can shrink the delays.
var (
	reportMaxAttempts    = 4
	reportRetryBaseDelay = 1 * time.Second
	reportRetryMaxDelay  = 30 * time.Second
)

// maxHonoredRetryAfterSeconds bounds a server-supplied Retry-After we will honor;
// anything larger (or overflowing) is ignored in favour of our own backoff.
const maxHonoredRetryAfterSeconds = 3600

// maxUnsignedRetryAfter bounds a Retry-After the backend did not sign: a proxy
// may slow the agent down, not silence it. It matches the polling backoff ceiling.
const maxUnsignedRetryAfter = 5 * time.Minute

// SetReportRetryForTest overrides the report retry schedule and returns a restore
// func. Report retry is exercised in this package's own tests; consumers driving
// delivery paths (e.g. the agent tests) call this to run single-attempt with no
// backoff, so a failing-delivery path stays one report and adds no real delay.
func SetReportRetryForTest(maxAttempts int, baseDelay time.Duration) (restore func()) {
	oldAttempts, oldBase := reportMaxAttempts, reportRetryBaseDelay
	reportMaxAttempts, reportRetryBaseDelay = maxAttempts, baseDelay
	return func() { reportMaxAttempts, reportRetryBaseDelay = oldAttempts, oldBase }
}

// httpClientTimeout caps every backend-bound HTTP request (the signed client and
// the one-shot register client). Sized for a slow backend or proxy roundtrip.
const httpClientTimeout = 30 * time.Second

// maxResponseBytes bounds a response body so a hostile or buggy backend/proxy
// can't OOM the agent by streaming forever (the timeout caps time, not size).
const maxResponseBytes = 8 << 20 // 8 MiB

// sharedTransport is used by both the signed client and Register. Explicit so a
// mutated http.DefaultTransport can't silently drop the client forward-proxy
// support many deployments mandate.
var sharedTransport = &http.Transport{
	Proxy:             http.ProxyFromEnvironment,
	TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
	ForceAttemptHTTP2: true,
	// Without a health check, a connection silently dropped by a firewall is
	// used again until the kernel gives up on it, about 15 minutes later.
	HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second},
}

// noRedirect stops the HTTP client from following 3xx responses. The backend
// API never legitimately redirects, and a redirect can't yield a valid signed
// exchange (the RFC 9421 signature binds @authority and @target-uri to the
// original URL). Refusing to follow keeps a signed request, or the enrollment
// Bearer, from being replayed to an attacker-chosen host by a hostile proxy or
// on-path attacker.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Client is the signed HTTP transport for sentinel-server communication.
type Client struct {
	mu             sync.RWMutex
	baseURL        string
	sentinelID     string
	keyID          string
	privateKey     ed25519.PrivateKey
	signingPubKey  ed25519.PublicKey
	signingKeyID   string
	version        string
	retryNotBefore time.Time
	httpClient     *http.Client
	logger         *slog.Logger
	process        ProcessIdentity
	onSigned       func()
	configRestored bool
}

func is2xx(status int) bool {
	return status >= 200 && status < 300
}

// NewClient creates a new signed HTTP transport client. signingKeyID is
// the keyid the sentinel expects on inbound RFC 9421 response
// signatures (mirrors the backend's configured signing key id). Pass empty
// to fall back to keystore.DefaultSigningKeyID. version is the agent's own
// build version, sent as the advisory X-Sentinel-Version header on every
// signed request; empty omits the header. process goes in the signed query.
func NewClient(baseURL, sentinelID, keyID string, privateKey ed25519.PrivateKey, signingPubKey ed25519.PublicKey, signingKeyID string, version string, process ProcessIdentity, logger *slog.Logger) *Client {
	return &Client{
		baseURL:       baseURL,
		sentinelID:    sentinelID,
		keyID:         keyID,
		privateKey:    privateKey,
		signingPubKey: signingPubKey,
		signingKeyID:  signingKeyID,
		version:       version,
		httpClient:    &http.Client{Timeout: httpClientTimeout, Transport: sharedTransport, CheckRedirect: noRedirect},
		logger:        logger,
		process:       process,
	}
}

// ReportRestoredConfig tells the backend on every request that config.yaml was
// rejected. The reason stays on the host. Call it before the first request.
func (c *Client) ReportRestoredConfig() { c.configRestored = true }

// OnSignedResponse runs f after each response the backend signed, whatever its status.
func (c *Client) OnSignedResponse(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onSigned = f
}

// UpdateCredentials replaces the signing credentials after key rotation.
func (c *Client) UpdateCredentials(keyID string, privateKey ed25519.PrivateKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keyID = keyID
	c.privateKey = privateKey
}

// Wire types are owned by nocert-common (pkg/api/sentinel); these aliases keep
// the frozen contract compiler-enforced end-to-end.

// TaskResponse is one task pulled from the server (alias of commonsentinel.TaskResponse).
type TaskResponse = commonsentinel.TaskResponse

// SentinelConfig is the per-organization scan configuration embedded in
// every TasksResponse (alias of commonsentinel.SentinelConfig).
type SentinelConfig = commonsentinel.SentinelConfig

// TasksResponse is the response from GET /tasks (alias of commonsentinel.TasksResponse).
type TasksResponse = commonsentinel.TasksResponse

// Certificate carries a raw DER blob with its SHA-256 fingerprint.
type Certificate = commonsentinel.Certificate

// TLSObservation carries TLS handshake metadata.
type TLSObservation = commonsentinel.TLSObservation

// SentinelNetworkObservation links one (IP, port, sni?) endpoint to its
// observed certificate chain by fingerprint.
type SentinelNetworkObservation = commonsentinel.SentinelNetworkObservation

// SentinelFilesystemObservation links a certificate (by fingerprint) to the
// absolute paths it was found at on this host, plus filesystem-state warnings.
type SentinelFilesystemObservation = commonsentinel.SentinelFilesystemObservation

// SentinelKubernetesObservation links certificates extracted from one
// Kubernetes Secret/ConfigMap data key to their fingerprints.
type SentinelKubernetesObservation = commonsentinel.SentinelKubernetesObservation

// KubernetesSweepResult is the per-cluster completeness + observed
// location-key set used for reconciliation.
type KubernetesSweepResult = commonsentinel.KubernetesSweepResult

// ReportRequest is the body for POST /report (alias of commonsentinel.ReportRequest).
type ReportRequest = commonsentinel.ReportRequest

// RotateRequest is the body for POST /sentinels/rotate.
type RotateRequest = commonsentinel.RotateRequest

// RotateResponse is the server's response to a key rotation.
type RotateResponse = commonsentinel.RotateResponse

// RegisterRequest is the body for POST /sentinels/register (unauthenticated).
type RegisterRequest = commonsentinel.RegisterRequest

// RegisterResponse is the server's response to registration.
type RegisterResponse = commonsentinel.RegisterResponse

// SeparateRequest is the body for POST /sentinels/separate.
type SeparateRequest = commonsentinel.SeparateRequest

// GetTasks polls the server for pending tasks (also acts as heartbeat).
func (c *Client) GetTasks(ctx context.Context) (*TasksResponse, error) {
	path := fmt.Sprintf("/api/v1/sentinels/%s/tasks", c.sentinelID)

	resp, body, signed, err := c.doSigned(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		reason := bytes.TrimSpace(body)
		if len(reason) > maxRejectionReasonBytes {
			reason = reason[:maxRejectionReasonBytes]
		}
		return nil, fmt.Errorf("%w (status %d): %s", ErrCredentialsRejected, resp.StatusCode, reason)
	}
	if !is2xx(resp.StatusCode) {
		return nil, responseError(resp, signed)
	}

	var tasks TasksResponse
	if err := json.Unmarshal(body, &tasks); err != nil {
		return nil, fmt.Errorf("parsing tasks response: %w", err)
	}
	return &tasks, nil
}

// PostReport sends scan results or task completion to the server, retrying
// transient failures with backoff+jitter so a blip doesn't drop the batch.
func (c *Client) PostReport(ctx context.Context, report *ReportRequest) error {
	path := fmt.Sprintf("/api/v1/sentinels/%s/report", c.sentinelID)

	payload, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshaling report: %w", err)
	}
	_, err = c.postWithRetry(ctx, path, payload, false)
	return err
}

// Separate requests a new identity in the same organization, retried like a report.
func (c *Client) Separate(ctx context.Context, req SeparateRequest) (*RegisterResponse, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshaling separate request: %w", err)
	}
	body, err := c.postWithRetry(ctx, "/api/v1/sentinels/separate", payload, true)
	if err != nil {
		return nil, err
	}
	var result RegisterResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("parsing separate response: %w", err)
	}
	return &result, nil
}

// postWithRetry treats a signed 402 as a plan limit only when separating.
func (c *Client) postWithRetry(ctx context.Context, path string, payload []byte, separating bool) ([]byte, error) {
	var lastErr error
	var retryAfter time.Duration
	for attempt := 0; attempt < reportMaxAttempts; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, retryDelay(attempt, retryAfter)); err != nil {
				return nil, err // context cancelled/expired between attempts
			}
		}
		retryAfter = 0

		resp, body, signed, err := c.doSigned(ctx, http.MethodPost, path, payload)
		if err != nil {
			// Retry only genuine network blips; a signing or response-verification
			// failure is permanent (and re-delivering an unverifiable exchange is
			// the wrong response to a possible tamper), so surface it immediately.
			if errors.Is(err, errTransient) {
				lastErr = err
				continue
			}
			return nil, err
		}
		if is2xx(resp.StatusCode) {
			return body, nil
		}
		statusErr := statusError(resp, signed, separating)
		if !Retryable(statusErr) {
			return nil, statusErr
		}
		lastErr = statusErr
		retryAfter = responseError(resp, signed).RetryAfter
	}
	return nil, fmt.Errorf("request failed after %d attempts: %w", reportMaxAttempts, lastErr)
}

// statusError trusts a 402 or 409 only when the backend signed it; one from a
// proxy or WAF is transient.
func statusError(resp *http.Response, signed, separating bool) error {
	switch {
	case signed && separating && resp.StatusCode == http.StatusPaymentRequired:
		return ErrPlanLimit
	case signed && resp.StatusCode == http.StatusConflict:
		return ErrInstanceNotActive
	case !signed && (resp.StatusCode == http.StatusPaymentRequired || resp.StatusCode == http.StatusConflict):
		return errors.Join(errTransient, responseError(resp, signed))
	}
	return responseError(resp, signed)
}

// retryDelay is the wait before the given attempt (attempt >= 1). It honors a
// server Retry-After plus positive jitter when present, else exponential backoff
// with equal jitter ([backoff/2, backoff]) capped at reportRetryMaxDelay. This spreads a
// NAT-colocated fleet that all got 429'd at once instead of retrying in lockstep.
func retryDelay(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		retryAfter = min(retryAfter, time.Hour)
		extra := min(retryAfter/10, time.Second)
		return retryAfter + time.Duration(rand.Int64N(int64(extra)+1))
	}
	backoff := reportRetryBaseDelay << (attempt - 1)
	if backoff > reportRetryMaxDelay || backoff <= 0 {
		backoff = reportRetryMaxDelay
	}
	half := backoff / 2
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

// sleepCtx waits d, returning early with the context error if it is cancelled.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// parseRetryAfter parses a Retry-After header (delay-seconds or HTTP-date),
// returning 0 when absent or unparseable.
func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		// Ignore non-positive, absurd, or overflow-inducing values: a hostile proxy
		// must not be able to stall the agent with a giant Retry-After, and our own
		// backoff (capped at reportRetryMaxDelay) covers the fallback.
		if secs <= 0 || secs > maxHonoredRetryAfterSeconds {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 && d <= time.Duration(maxHonoredRetryAfterSeconds)*time.Second {
			return d
		}
	}
	return 0
}

// RotateKey sends a new public key to the server and returns the new key_id and expiry.
func (c *Client) RotateKey(ctx context.Context, newPubKeyB64 string) (*RotateResponse, error) {
	path := "/api/v1/sentinels/rotate"

	payload, err := json.Marshal(RotateRequest{NewPublicKey: newPubKeyB64})
	if err != nil {
		return nil, fmt.Errorf("marshaling rotate request: %w", err)
	}

	resp, body, signed, err := c.doSigned(ctx, http.MethodPost, path, payload)
	if err != nil {
		return nil, err
	}
	if !is2xx(resp.StatusCode) {
		return nil, statusError(resp, signed, false)
	}

	var result RotateResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, errors.New("invalid rotation response")
	}
	if result.KeyID == "" || !result.KeyExpiresAt.After(time.Now()) {
		return nil, errors.New("invalid rotation response")
	}
	return &result, nil
}

// Register performs an unauthenticated registration request with a Bearer token.
// This does NOT use Ed25519 signing - registration happens before the sentinel has credentials.
//
// The server's response IS RFC 9421 signed (with the bootstrap server
// public key), but we deliberately skip verification here: the response
// carries the very `signing_public_key` that we'd need to verify it,
// so verification would be circular. The Bearer enrollment token
// already establishes provenance for the bootstrap path.
func Register(ctx context.Context, serverURL, token string, regReq RegisterRequest) (*RegisterResponse, error) {
	url := serverURL + "/api/v1/sentinels/register"

	payload, err := json.Marshal(regReq)
	if err != nil {
		return nil, fmt.Errorf("marshaling register request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("creating register request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Timeout: httpClientTimeout, Transport: sharedTransport, CheckRedirect: noRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending register request: %w", errors.Join(errTransient, err))
	}
	defer func(body io.ReadCloser) { _ = body.Close() }(resp.Body)

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("reading register response: %w", errors.Join(errTransient, err))
	}

	if resp.StatusCode == http.StatusPaymentRequired {
		return nil, ErrSentinelLimit
	}
	if !is2xx(resp.StatusCode) {
		return nil, fmt.Errorf("registration failed: %w", responseError(resp, false))
	}

	var result RegisterResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("parsing register response: %w", err)
	}
	return &result, nil
}

// doSigned signs (RFC 9421), sends the request and verifies the response
// signature. A non-2xx response is never authenticated data: callers act on its
// status and bounded Retry-After only. signed reports a valid backend signature
// on a non-2xx response.
func (c *Client) doSigned(ctx context.Context, method, path string, body []byte) (*http.Response, []byte, bool, error) {
	// The cooldown also covers a new call after the last report attempt failed.
	// Wait before signing, otherwise a long Retry-After could age the signature.
	if err := c.waitForBackend(ctx); err != nil {
		return nil, nil, false, err
	}

	c.mu.RLock()
	baseURL := c.baseURL
	keyID := c.keyID
	privateKey := c.privateKey
	signingPub := c.signingPubKey
	signingKeyID := c.signingKeyID
	onSigned := c.onSigned
	c.mu.RUnlock()

	requestURL := baseURL + path + "?" + url.Values{
		commonsentinel.InstanceQueryParam: {c.process.Instance},
		commonsentinel.BootQueryParam:     {c.process.Boot},
	}.Encode()

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, requestURL, bodyReader)
	if err != nil {
		return nil, nil, false, fmt.Errorf("creating request: %w", err)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	req.Header.Set("X-Sentinel-Features", "gentle-scan-v1")
	if c.version != "" {
		// Advisory, unsigned: lets the backend refresh this agent's stored
		// version on the poll heartbeat (in-place upgrades never re-enroll).
		req.Header.Set("X-Sentinel-Version", c.version)
	}
	if c.configRestored {
		req.Header.Set("X-Sentinel-Config", "restored")
	}

	if err := signing.SignRequest(req, body, privateKey, keyID); err != nil {
		return nil, nil, false, fmt.Errorf("signing request: %w", err)
	}

	expectedTag, err := signing.ResponseTagForRequest(req)
	if err != nil {
		return nil, nil, false, fmt.Errorf("deriving the expected response tag: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, false, fmt.Errorf("sending request: %w", errors.Join(errTransient, err))
	}
	defer func(body io.ReadCloser) { _ = body.Close() }(resp.Body)

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, nil, false, fmt.Errorf("reading response body: %w", errors.Join(errTransient, err))
	}

	// An unsigned 4xx/5xx (rate limiter, proxy) is not an invalid signature.
	signed := false
	if !is2xx(resp.StatusCode) && resp.Header.Get("Signature") != "" {
		signed = resp.Header.Get("Content-Digest") == httpsig.ContentDigest(respBody) &&
			signing.VerifyResponse(resp, expectedTag, signingPub, signingKeyID) == nil
	}
	if is2xx(resp.StatusCode) {
		// The signature covers the Content-Digest value only; recompute it from the
		// received bytes to catch a tampered body.
		if resp.Header.Get("Content-Digest") != httpsig.ContentDigest(respBody) {
			return nil, nil, false, fmt.Errorf("response content digest mismatch")
		}
		if err := signing.VerifyResponse(resp, expectedTag, signingPub, signingKeyID); err != nil {
			return nil, nil, false, fmt.Errorf("response signature invalid: %w", err)
		}
	}
	if (signed || is2xx(resp.StatusCode)) && onSigned != nil {
		onSigned()
	}

	if delay := responseError(resp, signed).RetryAfter; delay > 0 {
		deadline := time.Now().Add(delay)
		c.mu.Lock()
		if deadline.After(c.retryNotBefore) {
			c.retryNotBefore = deadline
		}
		c.mu.Unlock()
	}

	// Hand back a consumable body regardless of the path taken above.
	resp.Body = io.NopCloser(bytes.NewReader(respBody))

	return resp, respBody, signed, nil
}

func (c *Client) waitForBackend(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.RLock()
		remaining := time.Until(c.retryNotBefore)
		c.mu.RUnlock()
		if remaining <= 0 {
			return nil
		}
		if err := sleepCtx(ctx, remaining); err != nil {
			return err
		}
	}
}
