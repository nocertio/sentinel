package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	commonsentinel "nocert.io/common/pkg/api/sentinel"
	"nocert.io/common/pkg/httpsig"
)

var testProcess = ProcessIdentity{
	Instance: strings.Repeat("a", 32),
	Boot:     strings.Repeat("b", 32),
}

var (
	identitySentinelKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	identityServerKey   = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, ed25519.SeedSize))
)

const identityServerKeyID = "server-1"

func newIdentityClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewClient(srv.URL, "sentinel-id-1", "sentinel-1", identitySentinelKey, identityServerKey.Public().(ed25519.PublicKey), identityServerKeyID, "1.2.3", testProcess, logger)
}

func writeSigned(t *testing.T, w http.ResponseWriter, r *http.Request, status int, body string) {
	t.Helper()
	details, err := httpsig.RequestDetails(r)
	if err != nil {
		t.Errorf("request details: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	digest, input, signature := httpsig.SignResponse(status, []byte(body), httpsig.BoundResponseTag(details.KeyID, details.Nonce), identityServerKey, identityServerKeyID)
	w.Header().Set("Content-Digest", digest)
	w.Header().Set("Signature-Input", input)
	w.Header().Set("Signature", signature)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func TestSignedRequestCarriesProcessIdentityCoveredBySignature(t *testing.T) {
	var verifiedAsSent, verifiedAfterTamper error
	var gotInstance, gotBoot string
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotInstance = r.URL.Query().Get(commonsentinel.InstanceQueryParam)
		gotBoot = r.URL.Query().Get(commonsentinel.BootQueryParam)
		sentinelPub := identitySentinelKey.Public().(ed25519.PublicKey)
		verifiedAsSent = httpsig.VerifyRequest(r, sentinelPub, "sentinel-1", nil)

		tampered := r.Clone(r.Context())
		query := tampered.URL.Query()
		query.Set(commonsentinel.InstanceQueryParam, strings.Repeat("c", 32))
		tampered.URL.RawQuery = query.Encode()
		verifiedAfterTamper = httpsig.VerifyRequest(tampered, sentinelPub, "sentinel-1", nil)

		writeSigned(t, w, r, http.StatusOK, `{"config":{},"tasks":[]}`)
	})
	if _, err := c.GetTasks(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotInstance != testProcess.Instance || gotBoot != testProcess.Boot {
		t.Fatalf("query carried instance=%q boot=%q", gotInstance, gotBoot)
	}
	if verifiedAsSent != nil {
		t.Fatalf("request as sent does not verify: %v", verifiedAsSent)
	}
	if verifiedAfterTamper == nil {
		t.Fatal("altering instance after signing must break verification")
	}
}

func TestEverySignedRequestCarriesProcessIdentity(t *testing.T) {
	var seen []string
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get(commonsentinel.InstanceQueryParam) != testProcess.Instance ||
			r.URL.Query().Get(commonsentinel.BootQueryParam) != testProcess.Boot {
			t.Errorf("%s %s lacks the process identity", r.Method, r.URL.Path)
		}
		seen = append(seen, r.URL.Path)
		writeSigned(t, w, r, http.StatusOK, `{}`)
	})
	_, _ = c.GetTasks(context.Background())
	_ = c.PostReport(context.Background(), &ReportRequest{})
	_, _ = c.RotateKey(context.Background(), "key")
	_, _ = c.Separate(context.Background(), SeparateRequest{})
	if len(seen) != 4 {
		t.Fatalf("expected 4 requests, saw %v", seen)
	}
}

func TestGetTasks_ExposesIdentity(t *testing.T) {
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeSigned(t, w, r, http.StatusOK, `{"config":{},"tasks":[],"identity":"pending"}`)
	})
	tasks, err := c.GetTasks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tasks.Identity != commonsentinel.IdentityPending {
		t.Fatalf("identity = %q", tasks.Identity)
	}
}

func TestPostReport_SignedConflictNotRetried(t *testing.T) {
	fastRetriesForTest(t)
	var attempts int32
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		writeSigned(t, w, r, http.StatusConflict, `{"error":"this process does not own the sentinel identity"}`)
	})
	err := c.PostReport(context.Background(), &ReportRequest{})
	if !errors.Is(err, ErrInstanceNotActive) {
		t.Fatalf("err = %v, want ErrInstanceNotActive", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("a signed 409 must not be retried, got %d attempts", got)
	}
}

func TestRotateKey_SignedConflictIsInstanceNotActive(t *testing.T) {
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeSigned(t, w, r, http.StatusConflict, `{"error":"x"}`)
	})
	if _, err := c.RotateKey(context.Background(), "key"); !errors.Is(err, ErrInstanceNotActive) {
		t.Fatalf("err = %v, want ErrInstanceNotActive", err)
	}
}

func TestPostReport_UnsignedConflictIsTransient(t *testing.T) {
	fastRetriesForTest(t)
	var attempts int32
	c := newIdentityClient(t, func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&attempts, 1)
		http.Error(w, "proxy says no", http.StatusConflict)
	})
	err := c.PostReport(context.Background(), &ReportRequest{})
	if err == nil || errors.Is(err, ErrInstanceNotActive) {
		t.Fatalf("err = %v, want a transient failure", err)
	}
	if got := atomic.LoadInt32(&attempts); got != int32(reportMaxAttempts) {
		t.Fatalf("expected %d attempts, got %d", reportMaxAttempts, got)
	}
}

func TestSeparate_SignedPaymentRequired(t *testing.T) {
	var attempts int32
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/sentinels/separate" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		writeSigned(t, w, r, http.StatusPaymentRequired, `{"error":"plan limit"}`)
	})
	if _, err := c.Separate(context.Background(), SeparateRequest{}); !errors.Is(err, ErrPlanLimit) {
		t.Fatalf("err = %v, want ErrPlanLimit", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("a signed 402 must not be retried, got %d attempts", got)
	}
}

func TestSeparate_SignedConflictIsInstanceNotActive(t *testing.T) {
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeSigned(t, w, r, http.StatusConflict, `{"error":"x"}`)
	})
	if _, err := c.Separate(context.Background(), SeparateRequest{}); !errors.Is(err, ErrInstanceNotActive) {
		t.Fatalf("err = %v, want ErrInstanceNotActive", err)
	}
}

func TestSeparate_UnsignedPaymentRequiredIsTransient(t *testing.T) {
	fastRetriesForTest(t)
	var attempts int32
	c := newIdentityClient(t, func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&attempts, 1)
		http.Error(w, "waf", http.StatusPaymentRequired)
	})
	_, err := c.Separate(context.Background(), SeparateRequest{})
	if err == nil || errors.Is(err, ErrPlanLimit) || !Retryable(err) {
		t.Fatalf("err = %v, want a retryable transient failure", err)
	}
	if got := atomic.LoadInt32(&attempts); got != int32(reportMaxAttempts) {
		t.Fatalf("expected %d attempts, got %d", reportMaxAttempts, got)
	}
}

func TestSeparate_BadlySignedPaymentRequiredIsTransient(t *testing.T) {
	fastRetriesForTest(t)
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		details, _ := httpsig.RequestDetails(r)
		wrongKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize))
		digest, input, signature := httpsig.SignResponse(http.StatusPaymentRequired, []byte(`{}`), httpsig.BoundResponseTag(details.KeyID, details.Nonce), wrongKey, identityServerKeyID)
		w.Header().Set("Content-Digest", digest)
		w.Header().Set("Signature-Input", input)
		w.Header().Set("Signature", signature)
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = io.WriteString(w, `{}`)
	})
	_, err := c.Separate(context.Background(), SeparateRequest{})
	if err == nil || errors.Is(err, ErrPlanLimit) || !Retryable(err) {
		t.Fatalf("err = %v, want a retryable transient failure", err)
	}
}

func TestSeparate_HonorsRetryAfter(t *testing.T) {
	fastRetriesForTest(t)
	var attempts int32
	var firstAt, secondAt time.Time
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt32(&attempts, 1) {
		case 1:
			firstAt = time.Now()
			w.Header().Set("Retry-After", "1")
			writeSigned(t, w, r, http.StatusTooManyRequests, `{"error":"too many"}`)
		default:
			secondAt = time.Now()
			writeSigned(t, w, r, http.StatusCreated, `{"sentinel_id":"new-id","key_id":"k"}`)
		}
	})
	resp, err := c.Separate(context.Background(), SeparateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.SentinelID != "new-id" {
		t.Fatalf("response = %+v", resp)
	}
	if gap := secondAt.Sub(firstAt); gap < time.Second {
		t.Fatalf("retried after %v, Retry-After was 1s", gap)
	}
}

func TestSeparate_OKReturnsRegisterResponse(t *testing.T) {
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeSigned(t, w, r, http.StatusOK, `{"sentinel_id":"existing-id","key_id":"k"}`)
	})
	resp, err := c.Separate(context.Background(), SeparateRequest{})
	if err != nil || resp.SentinelID != "existing-id" {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}
}

func TestPostReport_ConflictSignedForAnotherNonceIsTransient(t *testing.T) {
	fastRetriesForTest(t)
	c := newIdentityClient(t, func(w http.ResponseWriter, _ *http.Request) {
		digest, input, signature := httpsig.SignResponse(http.StatusConflict, []byte(`{}`), strings.Repeat("d", 32), identityServerKey, identityServerKeyID)
		w.Header().Set("Content-Digest", digest)
		w.Header().Set("Signature-Input", input)
		w.Header().Set("Signature", signature)
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{}`)
	})
	err := c.PostReport(context.Background(), &ReportRequest{})
	if err == nil || errors.Is(err, ErrInstanceNotActive) || !Retryable(err) {
		t.Fatalf("err = %v, want a retryable transient failure", err)
	}
}

func TestPostReport_SignedPaymentRequiredIsNotPlanLimit(t *testing.T) {
	c := newIdentityClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeSigned(t, w, r, http.StatusPaymentRequired, `{}`)
	})
	err := c.PostReport(context.Background(), &ReportRequest{})
	var status *HTTPError
	if errors.Is(err, ErrPlanLimit) || !errors.As(err, &status) || status.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("err = %v, want a plain 402 HTTPError", err)
	}
}
