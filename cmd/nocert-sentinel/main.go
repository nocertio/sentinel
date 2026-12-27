package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"nocert.io/sentinel/internal/config"
	"nocert.io/sentinel/internal/sentinel"
	"nocert.io/sentinel/internal/transport"
	"nocert.io/sentinel/internal/version"
)

// serviceUser is the system account the systemd unit runs as (created by the
// package postinstall). A root enrollment hands the freshly written key and
// config to this user so the hardened unit can read them.
const serviceUser = "nocert-sentinel"

// serviceUnit is the systemd unit shipped by the package.
const serviceUnit = "nocert-sentinel"

// EX_CONFIG: the packaged unit leaves these failures visible without restarting.
const exitConfiguration = 78

func main() {
	configPath := flag.String("config", "/etc/nocert-sentinel/config.yaml", "path to configuration file")
	enrollToken := flag.String("enroll-token", "", "enroll once with this token, then exit (prefer NOCERT_ENROLL_TOKEN env; argv is visible via ps/proc)")
	checkImage := flag.Bool("check-image", false, "check that a stopped VM template contains no Sentinel identity or enrollment token, then exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *checkImage && (*enrollToken != "" || *showVersion) {
		fmt.Fprintln(os.Stderr, "error: --check-image cannot be combined with --enroll-token or --version")
		os.Exit(1)
	}

	if *showVersion {
		fmt.Println(version.String())
		os.Exit(0)
	}

	// Only the packaged service has a state directory: a command typed by an
	// operator must show the error instead of working around it.
	workingCopy := ""
	if dir := os.Getenv("STATE_DIRECTORY"); dir != "" && *enrollToken == "" && !*checkImage {
		workingCopy = filepath.Join(dir, "config.yaml")
	}
	cfg, rejected, err := config.LoadOrRestore(*configPath, workingCopy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(exitConfiguration)
	}

	if *checkImage {
		if err := checkTemplate(cfg, os.Getenv("NOCERT_ENROLL_TOKEN"), "/etc/nocert-sentinel/enroll.env"); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("No Sentinel identity or enrollment token found. Keep the service stopped until deployment.")
		return
	}

	// When run privileged (a `sudo --enroll-token` re-enrollment), the key write
	// happens as root at cfg.KeyFile. The config it comes from lives in a
	// directory the unprivileged service account owns, so a compromised account
	// could point key_file at an arbitrary file and have the root-run atomic
	// rename overwrite it. Confine the key file to the config directory.
	if err := enforceKeyFileUnderConfigDir(*configPath, cfg.KeyFile); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(exitConfiguration)
	}

	logger := setupLogger(cfg.LogLevel, cfg.LogFormat)
	logger.Info("starting nocert-sentinel", "version", version.Version)
	if rejected != nil {
		logger.Error("configuration rejected, using the last working one",
			"config", *configPath,
			"error", rejected,
			"action", "fix the file, then run: sudo systemctl restart nocert-sentinel",
		)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigCh
		logger.Info("received signal, shutting down", "signal", sig)
		cancel()
	}()

	// The --enroll-token FLAG is the manual one-shot: force a fresh enrollment
	// (replacing any existing key) then exit. A token from config/env is
	// different: it feeds first-boot enrollment and preserves an existing identity.
	// Templates must contain neither credentials nor an enrollment token.
	s := sentinel.New(cfg, logger)

	if *enrollToken != "" {
		if err := s.EnrollOnce(ctx, *enrollToken); err != nil {
			logger.Error("enrollment failed", "error", err)
			os.Exit(1)
		}
		// The identity is on disk, but a service left running on the previous one
		// polls forever with a key the backend no longer knows. Exit non-zero so
		// an operator (or the cloud-init / Ansible run doing this) sees it.
		if err := finishEnroll(cfg, *configPath, logger); err != nil {
			logger.Error("enrolled, but the service is not running the new identity",
				"error", err,
				"action", "read the reason with: sudo journalctl -u nocert-sentinel -n 20",
			)
			os.Exit(1)
		}
		return
	}

	// Service mode. On a fresh template clone (no key yet) self-enroll with the
	// injected token; on an already-enrolled host the token is ignored. Env wins
	// over config so a cloud-init-injected token overrides any stale value baked
	// into the template's config.yaml.
	serviceToken := resolveEnrollToken(os.Getenv("NOCERT_ENROLL_TOKEN"), cfg.EnrollToken)
	if workingCopy != "" && rejected == nil {
		data, err := cfg.WorkingCopy()
		if err != nil {
			logger.Warn("cannot keep a copy of the configuration", "error", err)
		} else {
			// Kept once the server answered, so server_url is known to be right too.
			s.OnReady = func() {
				if err := config.SaveWorkingCopy(workingCopy, data); err != nil {
					logger.Warn("cannot keep a copy of the configuration", "error", err)
				}
			}
		}
	}
	if err := s.Run(ctx, serviceToken); err != nil {
		logger.Error("sentinel exited with error", "error", err)
		os.Exit(startupExitCode(err))
	}

	logger.Info("nocert-sentinel stopped")
}

func startupExitCode(err error) int {
	// An unsigned 402 or 409 may come from a proxy: it must never stop restarts.
	if transport.Retryable(err) {
		return 1
	}
	if errors.Is(err, sentinel.ErrSetupRequired) || errors.Is(err, transport.ErrSentinelLimit) {
		return exitConfiguration
	}
	var status *transport.HTTPError
	if errors.As(err, &status) && status.StatusCode >= 400 && status.StatusCode < 500 &&
		status.StatusCode != 408 && status.StatusCode != 429 {
		return exitConfiguration
	}
	return 1
}

// finishEnroll turns enrollment into a one-liner: after a successful register
// it hands the freshly written key + config to the service user (so a root
// enrollment does not leave them root-owned and unreadable by the
// User=nocert-sentinel unit) and restarts the service via systemd. Off systemd
// there is nothing to drive, so it says what is left to do and succeeds.
func finishEnroll(cfg *config.Config, configPath string, logger *slog.Logger) error {
	// If root can't hand the credentials to the service user, the hardened
	// User=nocert-sentinel unit can't read them and crash-loops - don't start
	// it (and don't claim success) in that case.
	if os.Geteuid() == 0 {
		if err := chownToServiceUser(user.Lookup, cfg.KeyFile, configPath); err != nil {
			return fmt.Errorf("handing credentials to user %q: %w", serviceUser, err)
		}
	}

	path, err := exec.LookPath("systemctl")
	if err != nil {
		logger.Info("enrolled; start the service with your init system", "sentinel_id", cfg.SentinelID)
		return nil
	}
	run := func(args ...string) ([]byte, error) { return exec.Command(path, args...).CombinedOutput() }
	if err := restartService(run); err != nil {
		return err
	}
	logger.Info("enrolled and started", "sentinel_id", cfg.SentinelID)
	return nil
}

// restartService hands the freshly written identity to the service. The restart
// is what makes a re-enrollment take effect: the daemon reads its key once at
// start-up, and `enable --now` does nothing to a unit that is already running,
// so without it the service would keep signing with the replaced key and poll
// forever with an "unknown sentinel" 401.
func restartService(run func(args ...string) ([]byte, error)) error {
	for _, args := range [][]string{{"enable", serviceUnit}, {"restart", serviceUnit}} {
		if out, err := run(args...); err != nil {
			return fmt.Errorf("systemctl %s: %w: %s", args[0], err, bytes.TrimSpace(out))
		}
	}
	return nil
}

func chownToServiceUser(lookup func(string) (*user.User, error), paths ...string) error {
	u, err := lookup(serviceUser)
	if err != nil {
		return fmt.Errorf("lookup user %q: %w", serviceUser, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return fmt.Errorf("parse gid %q: %w", u.Gid, err)
	}
	for _, p := range paths {
		if err := chownNoFollow(p, uid, gid); err != nil {
			return fmt.Errorf("chown %q: %w", p, err)
		}
	}
	return nil
}

// chownNoFollow changes ownership of path without following a final-component
// symlink OR a hardlink. The service account owns /etc/nocert-sentinel, so
// between writing a file and chowning it a compromised account could swap the
// name for a symlink (a plain os.Chown would follow it) or hardlink the name
// onto a root-owned file (a symlink guard alone would miss it, since a hardlink
// is itself a regular file) and get its ownership handed to the service user.
// Opening O_NOFOLLOW + fchown on the descriptor defeats the symlink; requiring
// the inode to have exactly one link defeats the hardlink; the regular-file
// check refuses a planted directory/device/fifo. The credential files this
// touches are freshly written / package-installed and never legitimately
// hardlinked, so nlink==1 always holds for the real thing.
func chownNoFollow(path string, uid, gid int) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return fmt.Errorf("%s has %d hard links; refusing to chown a possibly aliased file", path, st.Nlink)
	}
	return f.Chown(uid, gid)
}

// enforceKeyFileUnderConfigDir applies the key-path confinement only when
// running as root; unprivileged service-mode is unaffected (it can only write
// where it already has access).
func enforceKeyFileUnderConfigDir(configPath, keyFile string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return checkKeyFileUnderConfigDir(configPath, keyFile)
}

// checkKeyFileUnderConfigDir requires key_file to be a direct child of the
// config directory. filepath.Abs cleans away any ".." traversal; requiring a
// direct child (not just a prefix) also defeats an attacker-planted symlinked
// subdirectory. A symlink AT the key path itself is handled separately by the
// no-follow atomic rename in keystore.Save.
func checkKeyFileUnderConfigDir(configPath, keyFile string) error {
	keyAbs, err := filepath.Abs(keyFile)
	if err != nil {
		return fmt.Errorf("resolving key_file: %w", err)
	}
	cfgAbs, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("resolving config path: %w", err)
	}
	cfgDir := filepath.Dir(cfgAbs)
	if filepath.Dir(keyAbs) != cfgDir {
		return fmt.Errorf("key_file %q must be in the config directory %q for a privileged enrollment", keyAbs, cfgDir)
	}
	return nil
}

func resolveEnrollToken(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
}

func setupLogger(level, format string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: lvl}

	var handler slog.Handler
	if format == "text" {
		handler = slog.NewTextHandler(os.Stderr, opts)
	} else {
		handler = slog.NewJSONHandler(os.Stderr, opts)
	}

	return slog.New(handler)
}
