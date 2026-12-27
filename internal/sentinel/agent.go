package sentinel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	commonsentinel "nocert.io/common/pkg/api/sentinel"
	"nocert.io/sentinel/internal/config"
	"nocert.io/sentinel/internal/dnszone"
	"nocert.io/sentinel/internal/filesystem"
	"nocert.io/sentinel/internal/keystore"
	"nocert.io/sentinel/internal/kubernetes"
	"nocert.io/sentinel/internal/listeners"
	"nocert.io/sentinel/internal/scanner"
	"nocert.io/sentinel/internal/transport"
	"nocert.io/sentinel/internal/version"
)

const bootIDPath = "/proc/sys/kernel/random/boot_id"

const maxRegisterRetries = 5

// Tests shorten the wait without changing the registration retry policy.
var registrationRetryInterval = 10 * time.Second

const (
	batchSize    = 50
	batchTimeout = 30 * time.Second
	// Heartbeats are at least this many batch waits apart.
	heartbeatTicks = 3
	// Leave room below the backend's 5 MiB body limit for report framing.
	maxNetworkBatchBytes = 4 << 20
)

// Consecutive credential rejections before the poll loop escalates, then how
// often it repeats the alert. These count failed polls; backoff changes the
// elapsed time between reminders. The first alert must come before the unit's
// TimeoutStartSec, which stops a process that never got a signed answer.
const (
	credentialAlertAfter  = 3
	credentialAlertRepeat = 20
)

// Sentinel is the top-level orchestrator that ties all components together.
//
// Protocol: the sentinel is a "dumb executor". It runs a single
// polling loop against /tasks; the server lazy-emits periodic sweep tasks
// (network_scan, filesystem_scan), and we dispatch them by type. There is
// no internal cron, no /config fetch - the freshest SentinelConfig comes
// embedded in every TasksResponse.
type Sentinel struct {
	cfg       *config.Config
	store     *keystore.Store
	scanner   *scanner.Scanner
	logger    *slog.Logger
	machineID string
	process   transport.ProcessIdentity

	// HTTP transport client (set after registration)
	client     *transport.Client
	sentinelID string
	// Rotation and separation write the key file from different loops.
	keyFileMu sync.Mutex

	// Dynamic state (cached scan config)
	mu         sync.RWMutex
	scanConfig transport.SentinelConfig
	hasConfig  bool
	// Backend verdict from the last poll; empty when this process owns the identity.
	identity string

	// Prevents concurrent scans (network, filesystem, local and kubernetes are independent).
	scanning      atomic.Bool
	fsScanning    atomic.Bool
	localScanning atomic.Bool
	kubeScanning  atomic.Bool

	// Concurrent scans share one presence heartbeat.
	heartbeatMu   sync.Mutex
	lastHeartbeat time.Time

	discoverFilesystem func(ctx context.Context, certDirs []string, cfgRoot string) *filesystem.FSScanResult
	// Zero falls back to filesystemSweepTimeout; overridable in tests.
	fsSweepTimeout time.Duration
	// Zero falls back to sweepDeliveryTimeout; overridable in tests.
	sweepDelivery time.Duration

	// Last list logged. Owned by the poll loop.
	unreadablePaths []string

	// Kubernetes connector
	kubeScanner *kubernetes.Scanner

	// batchTimeout bounds network batch waits and paces presence heartbeats
	// during quiet scans.
	// Zero falls back to the batchTimeout const; overridable in tests.
	batchTimeout time.Duration

	// credentialFailures counts consecutive polls the backend rejected. Owned by
	// the poll loop, so it needs no lock.
	credentialFailures int
	// Any loop can receive the first signed answer.
	readyMu sync.Mutex
	ready   bool
	// OnReady, when set before Run, runs on the first signed answer.
	OnReady func()
	// Owned by the polling loop: set once the backend accepted this process.
	verifiedPoll bool
	// Sweep progress is owned by the poll loop, not the scanner workers.
	sweep            *networkSweep
	checkpointFailed bool
}

func New(cfg *config.Config, logger *slog.Logger) *Sentinel {
	networkScanner := scanner.New(logger)
	networkScanner.SetAllowLocalScan(cfg.AllowLocalScan == nil || *cfg.AllowLocalScan)
	return &Sentinel{
		cfg:                cfg,
		store:              keystore.NewStore(cfg.KeyFile),
		scanner:            networkScanner,
		discoverFilesystem: filesystem.NewScanner().Discover,
		kubeScanner:        kubernetes.NewScanner(logger),
		logger:             logger,
		machineID:          keystore.CurrentMachineID(),
		process:            transport.NewProcessIdentity(bootIDPath),
		batchTimeout:       batchTimeout,
	}
}

// Run is the main loop. It handles registration and all background tasks.
// It blocks until the context is cancelled.
func (s *Sentinel) Run(ctx context.Context, registerToken string) error {
	kf, err := s.ensureRegistered(ctx, registerToken)
	if err != nil {
		return fmt.Errorf("registration: %w", err)
	}
	for {
		err = s.runLoops(ctx, kf)
		if !errors.Is(err, errIdentityReplaced) {
			return err
		}
		s.setIdentity("")
		if kf, err = s.store.Load(); err != nil {
			return fmt.Errorf("%w: %w", ErrSetupRequired, err)
		}
	}
}

func (s *Sentinel) runLoops(ctx context.Context, kf *keystore.KeyFile) error {
	if err := s.connect(kf); err != nil {
		return err
	}

	s.logger.Info("sentinel started",
		"sentinel_id", kf.SentinelID,
		"key_id", kf.KeyID,
		"server", s.cfg.ServerURL,
	)

	// Run both loops under a child context so that if one returns (a fatal
	// error), the other is cancelled too. Drain both before returning so a scan
	// goroutine isn't abandoned mid-report on shutdown.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errc := make(chan error, 2)
	go func() { errc <- s.pollLoop(runCtx) }()
	go func() { errc <- s.keyRotationLoop(runCtx) }()

	select {
	case <-ctx.Done():
		cancel()
		<-errc
		<-errc
		return nil
	case err := <-errc:
		cancel()
		<-errc
		return err
	}
}

func (s *Sentinel) connect(kf *keystore.KeyFile) error {
	privKey, err := kf.PrivateKeyBytes()
	if err != nil {
		return fmt.Errorf("%w: loading private key: %w", ErrSetupRequired, err)
	}
	signingPub, err := kf.SigningPublicKeyBytes()
	if err != nil {
		return fmt.Errorf("%w: loading backend signing public key: %w", ErrSetupRequired, err)
	}
	s.sentinelID = kf.SentinelID
	s.client = transport.NewClient(s.cfg.ServerURL, kf.SentinelID, kf.KeyID, privKey, signingPub, kf.SigningKeyID, version.Version, s.process, s.logger)
	s.client.OnSignedResponse(s.markReady)
	if s.cfg.Restored {
		s.client.ReportRestoredConfig()
	}
	return nil
}

// markReady runs on any signed answer, a 429 or a refusal included: a process
// waiting on one must not be killed by the start timeout.
func (s *Sentinel) markReady() {
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if s.ready {
		return
	}
	if s.OnReady != nil {
		s.OnReady()
	}
	if err := notifyReady(); err != nil {
		s.logger.Warn("could not notify service readiness", "error", err)
		return
	}
	s.ready = true
}

// EnrollOnce registers the sentinel and returns immediately, without starting
// the poll and key-rotation loops. Backs the one-shot `--enroll-token` install
// step so enrollment is a command that exits 0, not a foreground process to
// Ctrl+C.
//
// An explicit token means "enroll with THIS token now", so it FORCES a fresh
// registration: any existing key is replaced. Otherwise re-pointing a host at a
// new enrollment would silently keep its old (possibly deleted) identity and
// poll forever with an "unknown sentinel" 401. Service start-up (no token) still
// reuses the existing key via ensureRegistered.
func (s *Sentinel) EnrollOnce(ctx context.Context, token string) error {
	if token == "" {
		return ErrTokenRequired
	}
	if s.store.Exists() {
		if kf, err := s.store.Load(); err == nil {
			s.logger.Warn("re-enrolling: replacing existing credentials", "previous_sentinel_id", kf.SentinelID)
		}
	}
	_, err := s.registerWithToken(ctx, token)
	return err
}

// ErrSetupRequired marks local credentials that cannot recover by restarting.
var ErrSetupRequired = errors.New("correct enrollment/configuration and restart the service")

// ErrTokenRequired is returned on a first run with no enrollment token.
var ErrTokenRequired = fmt.Errorf("registration token is required: %w", ErrSetupRequired)

// ensureRegistered returns the durable identity for service start-up: the
// existing key when present, otherwise a fresh first-run registration with the
// token. A foreign machine-id requires a new identity, by enrollment when a
// token is set, else by separation; failure preserves the copied file but never
// authorizes its use on this host.
func (s *Sentinel) ensureRegistered(ctx context.Context, token string) (*keystore.KeyFile, error) {
	if s.store.Exists() {
		kf, err := s.store.Load()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSetupRequired, err)
		}
		if s.machineID != "" && kf.MachineID != "" && kf.MachineID != s.machineID {
			if token != "" {
				s.logger.Warn("key file belongs to a different machine; re-enrollment required")
				return s.registerWithToken(ctx, token)
			}
			s.logger.Warn("key file belongs to a different machine; requesting a new identity", "sentinel_id", kf.SentinelID)
			if err := s.connect(kf); err != nil {
				return nil, err
			}
			return s.separate(ctx, commonsentinel.SeparationReasonMachineIDChanged)
		}
		s.logger.Info("loaded existing credentials", "sentinel_id", kf.SentinelID)
		// In-memory only - the key file is the durable identity, so config.yaml
		// stays the minimal file the operator wrote (never rewritten by the agent).
		s.cfg.SentinelID = kf.SentinelID
		return kf, nil
	}
	return s.registerWithToken(ctx, token)
}

// registerWithToken performs a fresh registration with the token and writes
// (overwriting) the key file. The token is required.
func (s *Sentinel) registerWithToken(ctx context.Context, token string) (*keystore.KeyFile, error) {
	if token == "" {
		return nil, ErrTokenRequired
	}

	s.logger.Info("starting registration")

	privB64, pubB64, err := keystore.GenerateKeyPair()
	if err != nil {
		return nil, err
	}

	resp, err := s.doRegister(ctx, token, pubB64)
	if err != nil {
		return nil, err
	}

	// Adopt the signing keyid from the registration response so the
	// sentinel binds response-signature verification to the keyid the
	// backend actually signs with. Fall back to the platform
	// default only when the backend leaves the field empty.
	signingKeyID := resp.SigningKeyID
	if signingKeyID == "" {
		signingKeyID = keystore.DefaultSigningKeyID
	}

	kf := &keystore.KeyFile{
		SentinelID:       resp.SentinelID,
		KeyID:            resp.KeyID,
		PrivateKey:       privB64,
		PublicKey:        pubB64,
		KeyExpiresAt:     resp.KeyExpiresAt,
		SigningPublicKey: resp.SigningPublicKey,
		SigningKeyID:     signingKeyID,
		MachineID:        s.machineID,
	}

	if err := s.store.Save(kf); err != nil {
		// Registration may already have committed on the backend. Restarting
		// with another key would create another identity without fixing storage.
		return nil, fmt.Errorf("%w: saving key file: %w", ErrSetupRequired, err)
	}

	s.logger.Info("registration successful", "sentinel_id", resp.SentinelID, "key_id", resp.KeyID)

	s.cfg.SentinelID = kf.SentinelID // in-memory only; the key file is the durable identity

	return kf, nil
}

func (s *Sentinel) registrationRequest(pubKeyB64 string) transport.RegisterRequest {
	meta := CollectMetadata(s.cfg.ServerURL)
	return transport.RegisterRequest{
		PublicKey:        pubKeyB64,
		Hostname:         meta.Hostname,
		OS:               meta.OS,
		Arch:             meta.Arch,
		Version:          meta.Version,
		IPAddress:        meta.IPAddress,
		InterfaceSubnets: meta.InterfaceSubnets,
	}
}

func (s *Sentinel) doRegister(ctx context.Context, token, pubKeyB64 string) (*transport.RegisterResponse, error) {
	regReq := s.registrationRequest(pubKeyB64)

	var lastErr error
	for attempt := range maxRegisterRetries {
		resp, err := transport.Register(ctx, s.cfg.ServerURL, token, regReq)
		if err == nil {
			return resp, nil
		}
		lastErr = err

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !transport.Retryable(err) || attempt == maxRegisterRetries-1 {
			return nil, err
		}
		delay := requestDelay(registrationRetryInterval, attempt+1, err)
		s.logger.Warn("registration failed, retrying",
			"delay", delay,
			"attempt", attempt+1,
			"error", err,
		)

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
	return nil, lastErr
}

// trackPollResult logs the outcome of one poll. A backend that rejects our
// credentials is the one failure an operator has to act on: it never recovers
// on its own, so it gets an error carrying the fix instead of blending into the
// warning that every transient blip already produces. Only a poll that goes
// through clears the count, otherwise one flaky proxy timeout mixed into the
// rejections would hold the counter below the threshold forever. Called from
// pollLoop only, which owns credentialFailures.
func (s *Sentinel) trackPollResult(err error, failureMsg string) {
	if err == nil {
		s.credentialFailures = 0
		return
	}
	if !errors.Is(err, transport.ErrCredentialsRejected) {
		s.logger.Warn(failureMsg, "error", err)
		return
	}

	s.credentialFailures++
	if !credentialAlertDue(s.credentialFailures) {
		s.logger.Warn(failureMsg, "error", err)
		return
	}
	// The backend does not say which of its reasons applies in a form we can
	// branch on, and the fixes differ, so the log maps each reason to its own.
	s.logger.Error("the backend keeps rejecting this sentinel",
		"error", err,
		"rejected_polls", s.credentialFailures,
		"action", "unknown or replaced sentinel: re-enroll with sudo nocert-sentinel --enroll-token <token>; rejected timestamp: fix this host's clock; inactive sentinel: re-enable it in NoCert",
	)
}

func credentialAlertDue(rejections int) bool {
	return rejections >= credentialAlertAfter && (rejections-credentialAlertAfter)%credentialAlertRepeat == 0
}

// pollOnce performs a single poll cycle: fetch tasks, cache the embedded
// config, and dispatch each task by type.
func (s *Sentinel) pollOnce(ctx context.Context) error {
	resp, err := s.client.GetTasks(ctx)
	if err != nil {
		return fmt.Errorf("get tasks: %w", err)
	}
	s.verifiedPoll = true
	s.markSeen()
	s.setIdentity(resp.Identity)

	if resp.Identity != commonsentinel.IdentitySeparate {
		s.applyConfig(resp.Config)
	}

	if resp.Identity == commonsentinel.IdentitySeparate {
		s.logger.Warn("another process uses this sentinel identity; requesting a new one", "sentinel_id", s.sentinelID)
		if _, err := s.separate(ctx, ""); err != nil {
			return fmt.Errorf("separate: %w", err)
		}
		return errIdentityReplaced
	}
	if resp.Identity != "" {
		// Pending, or a verdict this version does not know: wait without running tasks.
		return nil
	}

	s.runTasks(ctx, resp.Tasks, hostnameWorkers(resp.Config))
	return ctx.Err()
}

// A hostname scan spends most of its time waiting on filtered ports. The
// per-address connection budget still applies across all of them.
const maxHostnameWorkers = 10

func hostnameWorkers(cfg transport.SentinelConfig) int {
	if cfg.GentleScan {
		return 1
	}
	return maxHostnameWorkers
}

// runTasks returns once every task is finished. Only plain hostname scans
// overlap: a cipher enumeration has a time limit that other names on the same
// address would use up.
func (s *Sentinel) runTasks(ctx context.Context, tasks []transport.TaskResponse, workers int) {
	slots := make(chan struct{}, workers)
	var running sync.WaitGroup
	defer running.Wait()
	for _, task := range tasks {
		run := func() {
			if err := s.dispatchTask(ctx, task); err != nil {
				s.logger.Warn("task failed", "task_id", task.ID, "type", task.Type, "error", err)
			}
		}
		if !isPlainHostnameScan(task) {
			running.Wait()
			if ctx.Err() != nil {
				return
			}
			run()
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		running.Go(func() {
			defer func() { <-slots }()
			run()
		})
	}
}

func isPlainHostnameScan(task transport.TaskResponse) bool {
	var p commonsentinel.NetworkScanPayload
	return task.Type == commonsentinel.TaskTypeNetworkScan &&
		json.Unmarshal(task.Payload, &p) == nil &&
		p.Fqdn != "" && len(p.Targets) == 0 && !p.DeepEnum
}

// applyConfig caches the freshest org-level scan config under the agent's
// lock. Handlers that need ports / IP ranges read from this cache.
func (s *Sentinel) applyConfig(cfg transport.SentinelConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconcileSweepConfig(cfg)
	s.scanner.SetGentle(cfg.GentleScan)
	s.scanConfig = cfg
	s.hasConfig = true
}

// dispatchTask routes a task to the appropriate handler. Unknown task
// types are logged and dropped (no failure report - the backend already
// considers it queued; we just don't speak that dialect).
func (s *Sentinel) dispatchTask(ctx context.Context, task transport.TaskResponse) error {
	s.logger.Info("dispatching task", "task_id", task.ID, "type", task.Type)

	switch task.Type {
	case commonsentinel.TaskTypeNetworkScan:
		return s.runNetworkScan(ctx, task)
	case commonsentinel.TaskTypeFilesystemScan:
		return s.runFilesystemScan(ctx, task)
	case commonsentinel.TaskTypeLocalScan:
		return s.runLocalScan(ctx, task)
	case commonsentinel.TaskTypeKubernetesScan:
		return s.runKubernetesScan(ctx, task)
	case commonsentinel.TaskTypeDNSZoneTransfer:
		return s.runDNSZoneTransfer(ctx, task)
	default:
		s.logger.Warn("unknown task type, dropped", "type", task.Type, "task_id", task.ID)
		return nil
	}
}

// runNetworkScan executes a network_scan task: full CIDR sweep if no
// fqdn, targeted scan otherwise. Ports may be overridden per-task; if
// not, the cached SentinelConfig.Ports apply.
func (s *Sentinel) runNetworkScan(ctx context.Context, task transport.TaskResponse) error {
	if !*s.cfg.AllowNetworkScan {
		// Refused locally - no report. The task was already deleted from
		// the backend pool on claim, and a "failed" report is a no-op
		// there; one report per refused task only causes report bursts.
		s.logger.Warn("network_scan rejected: network scanning is disabled locally", "task_id", task.ID)
		return nil
	}

	var p commonsentinel.NetworkScanPayload
	if len(task.Payload) > 0 {
		if err := json.Unmarshal(task.Payload, &p); err != nil {
			s.reportTask(ctx, task.ID, commonsentinel.ReportStatusFailed)
			return fmt.Errorf("decode network_scan payload: %w", err)
		}
	}

	if len(p.Targets) > 0 {
		s.triggerTargetedScan(ctx, task.ID, p.Targets)
		return nil
	}

	s.mu.RLock()
	cfg := s.scanConfig
	hasConfig := s.hasConfig
	s.mu.RUnlock()

	ports := p.Ports
	if len(ports) == 0 {
		ports = cfg.Ports
	}

	if p.Fqdn != "" {
		if len(ports) == 0 {
			s.logger.Warn("network_scan dropped: no ports configured", "task_id", task.ID, "fqdn", p.Fqdn)
			s.reportTask(ctx, task.ID, commonsentinel.ReportStatusFailed)
			return nil
		}
		s.triggerHostnameScan(ctx, task.ID, p.Fqdn, ports, p.DeepEnum)
		return nil
	}

	if !hasConfig || len(cfg.IPRanges) == 0 {
		s.logger.Warn("network_scan dropped: no IP ranges configured", "task_id", task.ID)
		s.reportTask(ctx, task.ID, commonsentinel.ReportStatusFailed)
		return nil
	}

	s.triggerScan(ctx, task.ID, cfg.IPRanges, ports)
	return nil
}

// runFilesystemScan executes a filesystem_scan task. Payload is currently
// ignored (the backend never emits one); the scan walks the standard FS
// search paths for the detected distro.
func (s *Sentinel) runFilesystemScan(ctx context.Context, task transport.TaskResponse) error {
	if !*s.cfg.AllowFilesystemScan {
		// Refused locally - no report (see runNetworkScan).
		s.logger.Warn("filesystem_scan rejected: filesystem scanning is disabled locally", "task_id", task.ID)
		return nil
	}
	s.triggerFilesystemScan(ctx, task.ID)
	return nil
}

// runLocalScan executes a local_scan task: enumerate the TCP ports listening
// on the sentinel's OWN host and probe each over loopback for a TLS
// certificate. No payload. Refused locally if AllowLocalScan is false.
func (s *Sentinel) runLocalScan(ctx context.Context, task transport.TaskResponse) error {
	if !*s.cfg.AllowLocalScan {
		// Refused locally - no report (see runNetworkScan).
		s.logger.Warn("local_scan rejected: local scanning is disabled locally", "task_id", task.ID)
		return nil
	}
	s.triggerLocalScan(ctx, task.ID)
	return nil
}

// runKubernetesScan executes a kubernetes_scan task: sweep the clusters
// configured in the local config file. No payload. Refused locally if
// AllowKubernetesScan is false.
func (s *Sentinel) runKubernetesScan(ctx context.Context, task transport.TaskResponse) error {
	if !*s.cfg.AllowKubernetesScan {
		// Refused locally - no report (see runNetworkScan).
		s.logger.Warn("kubernetes_scan rejected: kubernetes scanning is disabled locally", "task_id", task.ID)
		return nil
	}
	s.triggerKubernetesScan(ctx, task.ID)
	return nil
}

// dnsZoneTransferTimeout bounds all the transfers of one task. They run in the
// poll loop, and a long silence would show the sentinel offline after 7 minutes.
const dnsZoneTransferTimeout = 5 * time.Minute

// Caps mirroring the backend contract: it never sends more zones or addresses.
const (
	maxDNSZonesPerTask     = 16
	maxTLSAddressesPerTask = 10000
)

// runDNSZoneTransfer executes a dns_zone_transfer task: report this host's
// resolver settings, transfer each zone of the payload and keep only the names
// pointing to an address of the payload. The zones, servers and addresses all
// come from the backend, so the task is refused locally when either
// AllowDNSZoneTransfer or AllowNetworkScan is false: the names it yields are
// only ever used by network scans.
func (s *Sentinel) runDNSZoneTransfer(ctx context.Context, task transport.TaskResponse) error {
	if !*s.cfg.AllowDNSZoneTransfer || !*s.cfg.AllowNetworkScan {
		// Refused locally - no report (see runNetworkScan).
		s.logger.Warn("dns_zone_transfer rejected: zone transfers or network scanning are disabled locally", "task_id", task.ID)
		return nil
	}
	var p commonsentinel.DNSZoneTransferPayload
	if len(task.Payload) > 0 {
		if err := json.Unmarshal(task.Payload, &p); err != nil {
			s.reportTask(ctx, task.ID, commonsentinel.ReportStatusFailed)
			return fmt.Errorf("decode dns_zone_transfer payload: %w", err)
		}
	}
	if len(p.Zones) > maxDNSZonesPerTask {
		p.Zones = p.Zones[:maxDNSZonesPerTask]
	}
	if len(p.TLSAddresses) > maxTLSAddressesPerTask {
		p.TLSAddresses = p.TLSAddresses[:maxTLSAddressesPerTask]
	}
	tlsAddrs := make(map[netip.Addr]bool, len(p.TLSAddresses))
	for _, a := range p.TLSAddresses {
		if addr, err := netip.ParseAddr(a); err == nil {
			tlsAddrs[addr.Unmap()] = true
		}
	}

	resolver := dnszone.ReadResolver()
	report := &transport.ReportRequest{
		TaskID:      task.ID,
		Status:      commonsentinel.ReportStatusCompleted,
		DNSResolver: &resolver,
	}
	transferCtx, cancel := context.WithTimeout(ctx, dnsZoneTransferTimeout)
	defer cancel()
	for _, zone := range p.Zones {
		if transferCtx.Err() != nil {
			// Zones never attempted are left out rather than reported as
			// unreachable; they stay "waiting" in NoCert until the next task.
			break
		}
		res := dnszone.Transfer(transferCtx, zone, tlsAddrs)
		s.logger.Info("dns zone transfer", "task_id", task.ID, "zone", zone.Name, "server", zone.Server,
			"status", res.Status, "records", res.Records, "hostnames", len(res.Hostnames))
		report.DNSZones = append(report.DNSZones, res)
	}
	if err := s.postSweepReport(ctx, report); err != nil {
		s.logger.Error("failed to push dns zone report", "task_id", task.ID, "error", err)
	}
	return nil
}

// kubernetesSweepTimeout bounds an ENTIRE kubernetes sweep (all clusters, all
// list pages), not one request. The sweep runs synchronously in the poll loop,
// so a hostile or stalled API server that never finishes a list would otherwise
// freeze every other scan. Generous versus a real multi-cluster sweep, finite
// so the poll loop always recovers; a sweep cut short reports Complete=false.
const kubernetesSweepTimeout = 10 * time.Minute

// triggerKubernetesScan sweeps all configured clusters and ships the single
// completed report. Concurrent sweeps are coalesced via s.kubeScanning.
func (s *Sentinel) triggerKubernetesScan(ctx context.Context, taskID string) {
	if !s.kubeScanning.CompareAndSwap(false, true) {
		s.logger.Info("kubernetes scan already in progress, skipping", "task_id", taskID)
		if taskID != "" {
			s.reportTask(ctx, taskID, commonsentinel.ReportStatusFailed)
		}
		return
	}
	defer s.kubeScanning.Store(false)

	if len(s.cfg.KubernetesClusters) == 0 {
		// Backend switch is on but this host has no clusters configured: ship
		// a bare completed report that still carries the k8s discriminator
		// (clusters_configured=0), so the backend can record "a sweep ran,
		// zero clusters" instead of an anonymous empty report.
		s.logger.Info("kubernetes_scan: no clusters configured", "task_id", taskID)
		if taskID != "" {
			zero := 0
			report := &transport.ReportRequest{
				TaskID:                       taskID,
				Status:                       commonsentinel.ReportStatusCompleted,
				KubernetesClustersConfigured: &zero,
			}
			if err := s.postSweepReport(ctx, report); err != nil {
				s.logger.Error("failed to report task", "task_id", taskID, "error", err)
			}
		}
		return
	}

	clusters := make([]kubernetes.ClusterSpec, 0, len(s.cfg.KubernetesClusters))
	for _, kc := range s.cfg.KubernetesClusters {
		clusters = append(clusters, kubernetes.ClusterSpec{
			Name: kc.Name, Kubeconfig: kc.Kubeconfig, Context: kc.Context,
			Server: kc.Server, CAFile: kc.CAFile, TokenFile: kc.TokenFile,
		})
	}

	s.mu.RLock()
	opts := kubernetes.SweepOptions{
		IncludeNamespaces: s.scanConfig.KubernetesNamespacesInclude,
		ExcludeNamespaces: s.scanConfig.KubernetesNamespacesExclude,
	}
	s.mu.RUnlock()

	start := time.Now()
	s.logger.Info("starting kubernetes scan", "clusters", len(clusters))
	sweepCtx, cancel := context.WithTimeout(ctx, kubernetesSweepTimeout)
	defer cancel()
	stopHeartbeats := s.startHeartbeats(sweepCtx, taskID)
	result := s.kubeScanner.Sweep(sweepCtx, clusters, opts)
	stopHeartbeats()
	if result.Truncated {
		s.logger.Warn("kubernetes sweep truncated at a hard cap; some certificates went unreported",
			"task_id", taskID, "reported_certs", len(result.Certificates))
	}

	if err := s.postSweepReport(ctx, buildKubernetesReport(taskID, result)); err != nil {
		s.logger.Error("failed to push kubernetes report", "task_id", taskID, "error", err)
		return
	}
	s.logger.Info("kubernetes scan complete",
		"task_id", taskID,
		"certs", len(result.Certificates),
		"observations", len(result.Observations),
		"duration", time.Since(start))
}

// buildKubernetesReport turns an aggregated cluster sweep into the single
// completed report, mirroring buildFilesystemReport: buffered, no streaming,
// carrying the per-cluster reconciliation sets. clusters_configured is set
// ONLY here and on the zero-cluster bare report - never by reportTask, which
// is shared by every task type.
func buildKubernetesReport(taskID string, res *kubernetes.SweepResult) *transport.ReportRequest {
	configured := len(res.Sweeps)
	return &transport.ReportRequest{
		TaskID:                       taskID,
		Status:                       commonsentinel.ReportStatusCompleted,
		Certificates:                 res.Certificates,
		KubernetesObservations:       res.Observations,
		KubernetesSweeps:             res.Sweeps,
		KubernetesClustersConfigured: &configured,
	}
}

func (s *Sentinel) batchWait() time.Duration {
	if s.batchTimeout <= 0 {
		return batchTimeout
	}
	return s.batchTimeout
}

// startHeartbeats keeps the sentinel shown as online during a sweep that reports
// only at its end. The returned func stops the loop and any heartbeat in flight:
// call it before sending the final report. Heartbeat failures do not stop the
// sweep.
func (s *Sentinel) startHeartbeats(ctx context.Context, taskID string) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	interval := s.batchWait()
	go func() {
		defer close(done)
		timer := time.NewTicker(interval)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				s.sendHeartbeat(ctx, taskID)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// markSeen records a request that showed this sentinel as online.
func (s *Sentinel) markSeen() {
	s.heartbeatMu.Lock()
	defer s.heartbeatMu.Unlock()
	s.lastHeartbeat = time.Now()
}

// sendHeartbeat posts a bare partial report during a long, silent scan so the
// backend's per-request last_seen update keeps the sentinel shown as online.
// It carries no certs or observations and never finalizes the task (partial,
// not completed); presence is refreshed by the auth middleware regardless of
// the empty body. Best-effort: a missed heartbeat only affects the UI badge,
// which waits 7 minutes; one every 2 minutes or so, polls included, is enough.
func (s *Sentinel) sendHeartbeat(ctx context.Context, taskID string) {
	s.heartbeatMu.Lock()
	due := time.Since(s.lastHeartbeat) >= heartbeatTicks*s.batchWait()
	if due {
		s.lastHeartbeat = time.Now()
	}
	s.heartbeatMu.Unlock()
	if !due {
		return
	}
	report := &transport.ReportRequest{
		TaskID: taskID,
		Status: commonsentinel.ReportStatusPartial,
	}
	if err := s.client.PostReport(ctx, report); err != nil {
		s.logger.Debug("scan heartbeat failed", "task_id", taskID, "error", err)
		s.heartbeatMu.Lock()
		s.lastHeartbeat = time.Time{} // due again at the next tick
		s.heartbeatMu.Unlock()
	}
}

// reportTask sends a bare task-status report (no observations). Used for
// failure paths and final completion when the channel produced nothing.
func (s *Sentinel) reportTask(ctx context.Context, taskID, status string) {
	report := &transport.ReportRequest{
		TaskID: taskID,
		Status: status,
	}
	if err := s.client.PostReport(ctx, report); err != nil {
		s.logger.Error("failed to report task", "task_id", taskID, "error", err)
	}
}

func localScanCompletionReport(taskID string, keys map[string]commonsentinel.LocalListenerKey, complete bool) *transport.ReportRequest {
	report := &transport.ReportRequest{
		TaskID:            taskID,
		Status:            commonsentinel.ReportStatusCompleted,
		LocalScanComplete: complete,
	}
	if !complete || len(keys) == 0 {
		return report
	}

	report.LocalListenerKeys = make([]commonsentinel.LocalListenerKey, 0, len(keys))
	for _, key := range keys {
		report.LocalListenerKeys = append(report.LocalListenerKeys, key)
	}
	sort.Slice(report.LocalListenerKeys, func(i, j int) bool {
		if report.LocalListenerKeys[i].IP == report.LocalListenerKeys[j].IP {
			return report.LocalListenerKeys[i].Port < report.LocalListenerKeys[j].Port
		}
		return report.LocalListenerKeys[i].IP < report.LocalListenerKeys[j].IP
	})
	return report
}

// collectAndPushNetwork drains a network probe-output channel, computes
// SHA-256 fingerprints, deduplicates certificates within each batch, and
// pushes batches as ReportRequest{Certificates, NetworkObservations}.
//
// When local is true the observations are carried in the LocalObservations
// slice instead (local_scan task). The probe-output shape is identical; only
// the report slice differs.
func (s *Sentinel) collectAndPushNetwork(ctx context.Context, resultCh <-chan scanner.ProbeOutput, taskID string, meta *scanner.ScanMeta, local, localEnumerationComplete bool) bool {
	targeted := !local && !meta.More
	scanTaskID := taskID
	if scanTaskID == "" {
		scanTaskID = meta.ScanID
	}

	var (
		batchCerts         []transport.Certificate
		batchObservations  []transport.SentinelNetworkObservation
		seenCerts          = make(map[string]bool)
		localKeys          = make(map[string]commonsentinel.LocalListenerKey)
		allBatchesAccepted = true
		batchBytes         int
	)

	postReport := func(ctx context.Context, report *transport.ReportRequest) error {
		switch {
		case targeted:
			return s.postRetainedReport(ctx, report)
		case local && allBatchesAccepted:
			return s.postSweepReport(ctx, report)
		default:
			return s.client.PostReport(ctx, report)
		}
	}

	resetBatch := func() {
		batchCerts = nil
		batchObservations = nil
		seenCerts = make(map[string]bool)
		batchBytes = 0
	}

	bt := s.batchWait()
	timer := time.NewTimer(bt)
	defer timer.Stop()

	pushBatch := func() bool {
		if len(batchObservations) == 0 && len(batchCerts) == 0 {
			return true
		}

		report := &transport.ReportRequest{
			TaskID:       scanTaskID,
			Status:       commonsentinel.ReportStatusPartial,
			Certificates: batchCerts,
		}
		if local {
			report.LocalObservations = batchObservations
		} else {
			report.NetworkObservations = batchObservations
		}

		if err := postReport(ctx, report); err != nil {
			s.logger.Error("failed to push batch", "error", err, "observations", len(batchObservations), "certs", len(batchCerts))
			allBatchesAccepted = false
			if targeted {
				return false
			}
		} else {
			s.logger.Debug("pushed batch", "observations", len(batchObservations), "certs", len(batchCerts))
		}

		resetBatch()
		return true
	}

	observationCount := 0

	for {
		select {
		case out, ok := <-resultCh:
			if !ok {
				if !pushBatch() {
					return false
				}
				if meta.More {
					return allBatchesAccepted && ctx.Err() == nil
				}

				report := &transport.ReportRequest{TaskID: scanTaskID, Status: commonsentinel.ReportStatusCompleted}
				if local {
					report = localScanCompletionReport(
						scanTaskID,
						localKeys,
						allBatchesAccepted && localEnumerationComplete && ctx.Err() == nil,
					)
				}
				if err := postReport(ctx, report); err != nil {
					s.logger.Error("failed to send scan completion", "error", err)
					allBatchesAccepted = false
					if targeted {
						return false
					}
				}

				scanType := "network"
				if local {
					scanType = "local"
				}
				s.logger.Info("scan complete",
					"scan_id", meta.ScanID,
					"type", scanType,
					"observations", observationCount,
					"duration", time.Since(meta.StartedAt),
				)
				return allBatchesAccepted && ctx.Err() == nil
			}

			fps := make([]string, 0, len(out.Chain))
			for _, der := range out.Chain {
				fps = append(fps, scanner.Fingerprint(der))
			}
			if len(fps) == 0 && (out.TLS == nil || out.TLS.TLSVersionID == nil) {
				continue
			}

			observation := transport.SentinelNetworkObservation{
				IP:                        out.IP,
				Port:                      out.Port,
				SNI:                       out.SNI,
				ObservedChainFingerprints: fps,
				TLS:                       out.TLS,
			}
			encoded, _ := json.Marshal(observation)
			outputBytes := len(encoded) + 1
			for _, der := range out.Chain {
				// Count shared certificates again for a conservative budget. This
				// remains valid when a flush resets the per-batch deduplication.
				outputBytes += base64.StdEncoding.EncodedLen(len(der)) + 128
			}
			if outputBytes > maxNetworkBatchBytes {
				s.logger.Error("probe output exceeds report budget", "task_id", scanTaskID)
				allBatchesAccepted = false
				if targeted {
					return false
				}
				continue
			}
			if batchBytes+outputBytes > maxNetworkBatchBytes {
				if !pushBatch() {
					return false
				}
			}
			for i, der := range out.Chain {
				fp := fps[i]
				if !seenCerts[fp] {
					seenCerts[fp] = true
					batchCerts = append(batchCerts, transport.Certificate{FingerprintSHA256: fp, DER: der})
				}
			}
			batchObservations = append(batchObservations, observation)
			batchBytes += outputBytes
			if local {
				key := fmt.Sprintf("%s\x00%d", out.IP, out.Port)
				localKeys[key] = commonsentinel.LocalListenerKey{IP: out.IP, Port: out.Port}
			}
			observationCount++

			if len(batchObservations) >= batchSize {
				if !pushBatch() {
					return false
				}
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(bt)
			}

		case <-timer.C:
			if len(batchObservations) == 0 && len(batchCerts) == 0 {
				// Nothing to flush, but a long silent sweep (e.g. a large
				// firewalled CIDR range yielding no TLS endpoint for many
				// minutes) would otherwise send no signed request at all, and
				// the UI would show the sentinel offline while it is working.
				// A bare signed report refreshes last_seen via the auth
				// middleware, before the backend even parses the body.
				s.sendHeartbeat(ctx, scanTaskID)
			} else {
				if !pushBatch() {
					return false
				}
			}
			timer.Reset(bt)

		case <-ctx.Done():
			return false
		}
	}
}

// buildFilesystemReport turns an aggregated filesystem sweep into the single
// completed report. The sweep is buffered and small (dozens of certs), so it
// is sent in one report - no streaming, no batching. The report carries the
// scan-complete flag and the full discovered-fingerprint set the backend
// uses to reconcile vanished findings.
func buildFilesystemReport(taskID string, res *filesystem.FSScanResult) *transport.ReportRequest {
	fps := make([]string, 0, len(res.Observations))
	for _, o := range res.Observations {
		fps = append(fps, o.FingerprintSHA256)
	}
	return &transport.ReportRequest{
		TaskID:                 taskID,
		Status:                 commonsentinel.ReportStatusCompleted,
		Certificates:           res.Certificates,
		FilesystemObservations: res.Observations,
		FilesystemScanComplete: res.Complete,
		FilesystemFingerprints: fps,
	}
}

const (
	defaultScanTimeout = 5 * time.Second
	// localScanTimeout is shorter than the network budget: loopback handshakes
	// complete in milliseconds, so a stalled local port shouldn't hold a worker
	// for the full WAN timeout (keeps the worst-case local sweep short).
	localScanTimeout = 2 * time.Second
)

// triggerScan queues a full CIDR sweep with the supplied ranges and ports.
// Concurrent scans are coalesced via s.scanning.
func (s *Sentinel) triggerScan(ctx context.Context, taskID string, ipRanges []string, ports []int) {
	if !*s.cfg.AllowNetworkScan {
		return
	}

	if !s.scanning.CompareAndSwap(false, true) {
		s.logger.Info("scan already in progress, skipping", "task_id", taskID)
		if taskID != "" {
			s.reportTask(ctx, taskID, commonsentinel.ReportStatusFailed)
		}
		return
	}
	defer s.scanning.Store(false)

	s.queueNetworkSweep(ctx, taskID, ipRanges, ports)
}

// triggerHostnameScan runs a single-target scan against an FQDN. The
// scanner package handles the FQDN -> probe path; we just delegate.
// deepEnum=true asks the scanner to also perform TLS cipher
// enumeration after the fast probe.
func (s *Sentinel) triggerHostnameScan(ctx context.Context, taskID, fqdn string, ports []int, deepEnum bool) {
	if !*s.cfg.AllowNetworkScan {
		return
	}

	scanCtx, cancel := context.WithCancel(ctx)
	resultCh, meta := s.scanner.ScanHostname(scanCtx, fqdn, ports, defaultScanTimeout, deepEnum)
	defer func() {
		cancel()
		for range resultCh {
		}
	}()
	s.collectAndPushNetwork(ctx, resultCh, taskID, meta, false, false)
}

// triggerTargetedScan probes the exact (ip, port, sni) targets from the task
// payload with deep enum, bypassing CIDR expansion - the backend already
// resolved this scope from an earlier discovery (closed-loop verification of
// a specific endpoint), so the sentinel executes it rather than deciding it.
func (s *Sentinel) triggerTargetedScan(ctx context.Context, taskID string, specs []commonsentinel.TargetSpec) {
	if !*s.cfg.AllowNetworkScan {
		return
	}

	targets := make([]scanner.Target, 0, len(specs))
	for _, spec := range specs {
		targets = append(targets, scanner.Target{Host: spec.IP, Port: spec.Port, ServerName: spec.SNI})
	}

	scanCtx, cancel := context.WithCancel(ctx)
	resultCh, meta := s.scanner.ScanTargets(scanCtx, targets, defaultScanTimeout)
	defer func() {
		cancel()
		for range resultCh {
		}
	}()
	s.collectAndPushNetwork(ctx, resultCh, taskID, meta, false, false)
}

// triggerLocalScan enumerates the host's listening ports and probes each over
// loopback. Concurrent local scans are coalesced via s.localScanning.
func (s *Sentinel) triggerLocalScan(ctx context.Context, taskID string) {
	if !*s.cfg.AllowLocalScan {
		return
	}

	if !s.localScanning.CompareAndSwap(false, true) {
		s.logger.Info("local scan already in progress, skipping", "task_id", taskID)
		if taskID != "" {
			s.reportTask(ctx, taskID, commonsentinel.ReportStatusFailed)
		}
		return
	}
	defer s.localScanning.Store(false)

	found, enumerationComplete := listeners.Enumerate()
	s.logger.Info("starting local scan", "listeners", len(found), "enumeration_complete", enumerationComplete)
	if len(found) == 0 {
		// Only an authoritative empty enumeration may remove every previous
		// observation. A missing/truncated /proc view stays additive-only.
		if taskID != "" {
			if err := s.postSweepReport(ctx, localScanCompletionReport(
				taskID,
				map[string]commonsentinel.LocalListenerKey{},
				enumerationComplete && ctx.Err() == nil,
			)); err != nil {
				s.logger.Error("failed to send empty local scan completion", "task_id", taskID, "error", err)
			}
		}
		return
	}

	targets := make([]scanner.LocalTarget, 0, len(found))
	for _, l := range found {
		targets = append(targets, scanner.LocalTarget{Host: l.Host, Port: l.Port})
	}

	resultCh, meta := s.scanner.ScanLocalListeners(ctx, targets, localScanTimeout)
	s.collectAndPushNetwork(ctx, resultCh, taskID, meta, true, enumerationComplete)
}

// filesystemSweepTimeout bounds a filesystem sweep: a read on a hung network
// mount never returns and would freeze the poll loop. Even at both sweep caps
// (10,000 certificate files, 10,000 paths referenced by configuration files), a
// slow but healthy disk has 90 ms per file.
const filesystemSweepTimeout = 30 * time.Minute

func (s *Sentinel) triggerFilesystemScan(ctx context.Context, taskID string) {
	if !s.fsScanning.CompareAndSwap(false, true) {
		s.logger.Warn("filesystem scan skipped: the previous one has not returned", "task_id", taskID)
		if taskID != "" {
			s.reportTask(ctx, taskID, commonsentinel.ReportStatusFailed)
		}
		return
	}

	start := time.Now()
	certDirs := filesystem.SearchPaths()
	s.logger.Info("starting filesystem scan", "cert_dirs", len(certDirs))

	timeout := s.fsSweepTimeout
	if timeout <= 0 {
		timeout = filesystemSweepTimeout
	}
	sweepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stopHeartbeats := s.startHeartbeats(sweepCtx, taskID)
	defer stopHeartbeats()
	done := make(chan *filesystem.FSScanResult, 1)
	go func() {
		result := s.discoverFilesystem(sweepCtx, certDirs, "/etc")
		// Only the end of the sweep allows another one, even after the timeout.
		s.fsScanning.Store(false)
		done <- result
	}()
	var result *filesystem.FSScanResult
	select {
	case result = <-done:
	case <-sweepCtx.Done():
		if ctx.Err() != nil {
			return
		}
		// A slow sweep stops at the deadline with what it found; a stuck one does not.
		select {
		case result = <-done:
		case <-ctx.Done():
			return
		case <-time.After(min(timeout, 10*time.Second)):
		}
	}
	stopHeartbeats()
	if result == nil {
		s.logger.Error("filesystem scan did not finish in time; its result is dropped",
			"task_id", taskID,
			"timeout", timeout,
			"action", "check for an unresponsive network mount under /etc or referenced by a configuration file; no new filesystem scan starts until this one returns",
		)
		if taskID != "" {
			s.reportTask(ctx, taskID, commonsentinel.ReportStatusFailed)
		}
		return
	}
	if result.Truncated {
		s.logger.Warn("filesystem sweep truncated at a hard cap; some certificates on this host went unreported",
			"task_id", taskID,
			"reported_certs", len(result.Observations))
	}
	if !slices.Equal(result.Unreadable, s.unreadablePaths) {
		s.unreadablePaths = result.Unreadable
		if len(result.Unreadable) > 0 {
			s.logger.Warn("the service user cannot read some certificate locations; filesystem scans skip them",
				"paths", result.Unreadable,
				"action", "to monitor them, give the nocert-sentinel user access to the certificates, never to a private key: https://docs.nocert.io/sentinels/scans",
			)
		}
	}

	if err := s.postSweepReport(ctx, buildFilesystemReport(taskID, result)); err != nil {
		s.logger.Error("failed to push filesystem report", "task_id", taskID, "error", err)
		return
	}

	s.logger.Info("filesystem scan complete",
		"task_id", taskID,
		"certs", len(result.Observations),
		"complete", result.Complete,
		"unreadable", len(result.Unreadable),
		"duration", time.Since(start))
}
