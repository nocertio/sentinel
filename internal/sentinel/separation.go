package sentinel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	commonsentinel "nocert.io/common/pkg/api/sentinel"
	"nocert.io/sentinel/internal/keystore"
	"nocert.io/sentinel/internal/transport"
)

var errIdentityReplaced = errors.New("sentinel identity replaced")

func (s *Sentinel) setIdentity(identity string) {
	s.mu.Lock()
	entersPending := identity == commonsentinel.IdentityPending && s.identity != identity
	s.identity = identity
	s.mu.Unlock()
	if entersPending {
		s.logger.Info("another process uses this sentinel identity; tasks wait until the backend tells which process keeps it",
			"sentinel_id", s.sentinelID,
		)
	}
}

func (s *Sentinel) ownsIdentity() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.identity == ""
}

// separate keeps the same key pair until the backend signs an answer: it may
// already hold the new identity and returns it again on a replay.
func (s *Sentinel) separate(ctx context.Context, reason string) (*keystore.KeyFile, error) {
	current, err := s.rewriteKeyFile()
	if err != nil {
		return nil, err
	}
	privB64, pubB64, err := keystore.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	req := transport.SeparateRequest{RegisterRequest: s.registrationRequest(pubB64), Reason: reason}

	interval := s.cfg.PollingInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	var kf *keystore.KeyFile
	rejections := 0
	for failures := 0; ; {
		resp, err := s.client.Separate(ctx, req)
		if err == nil {
			if kf, err = s.storeSeparation(current, resp, privB64, pubB64); err == nil {
				break
			}
		}
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case errors.Is(err, transport.ErrPlanLimit):
			s.logger.Error("separation refused: plan limit reached",
				"sentinel_id", current.SentinelID,
				"action", "free a sentinel or change plan in NoCert, then restart the service",
			)
			return nil, fmt.Errorf("%w: %w", ErrSetupRequired, err)
		case errors.Is(err, transport.ErrInstanceNotActive):
			return nil, err
		}
		if failures < 64 {
			failures++
		}
		var status *transport.HTTPError
		rejected := errors.As(err, &status) && (status.StatusCode == http.StatusUnauthorized || status.StatusCode == http.StatusForbidden)
		if rejected {
			rejections++
		}
		if rejected && credentialAlertDue(rejections) {
			s.logger.Error("the backend keeps rejecting the separation",
				"sentinel_id", current.SentinelID,
				"error", err,
				"rejected_attempts", rejections,
				"action", "the source identity was deleted or revoked: re-enroll this host with sudo nocert-sentinel --enroll-token <token>",
			)
		} else {
			s.logger.Warn("separation failed; retrying with the same key",
				"sentinel_id", current.SentinelID,
				"error", err,
			)
		}
		timer := time.NewTimer(requestDelay(interval, failures, err))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}

	if path := s.checkpointPath(); path != "" {
		_ = os.Remove(path)
	}
	s.sweep = nil
	s.cfg.SentinelID = kf.SentinelID
	s.logger.Info("separated from the copied sentinel identity",
		"previous_sentinel_id", current.SentinelID,
		"sentinel_id", kf.SentinelID,
	)
	return kf, nil
}

// rewriteKeyFile proves the key file can be written before a new identity is
// requested: an identity this host cannot save is lost.
func (s *Sentinel) rewriteKeyFile() (*keystore.KeyFile, error) {
	s.keyFileMu.Lock()
	defer s.keyFileMu.Unlock()
	current, err := s.store.Load()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSetupRequired, err)
	}
	if err := s.store.Save(current); err != nil {
		s.logger.Error("cannot write the key file; not requesting a new identity",
			"path", s.cfg.KeyFile,
			"error", err,
			"action", "make the key file and its directory writable by the service, then restart it",
		)
		return nil, fmt.Errorf("%w: %w", ErrSetupRequired, err)
	}
	return current, nil
}

func (s *Sentinel) storeSeparation(current *keystore.KeyFile, resp *transport.RegisterResponse, privB64, pubB64 string) (*keystore.KeyFile, error) {
	if resp.SentinelID == "" || resp.KeyID == "" || !resp.KeyExpiresAt.After(time.Now()) {
		return nil, errors.New("invalid separation response")
	}
	kf := &keystore.KeyFile{
		SentinelID:       resp.SentinelID,
		KeyID:            resp.KeyID,
		PrivateKey:       privB64,
		PublicKey:        pubB64,
		KeyExpiresAt:     resp.KeyExpiresAt,
		SigningPublicKey: current.SigningPublicKey,
		SigningKeyID:     current.SigningKeyID,
		MachineID:        s.machineID,
	}
	s.keyFileMu.Lock()
	defer s.keyFileMu.Unlock()
	if err := s.store.Save(kf); err != nil {
		return nil, fmt.Errorf("saving key file: %w", err)
	}
	return kf, nil
}
