package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"nocert.io/sentinel/internal/testutil"
)

func TestHostBudgetSerializesAndReleases(t *testing.T) {
	var b hostBudget
	ip := netip.MustParseAddr("192.0.2.1")
	release, err := b.acquire(context.Background(), ip, 0)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = b.acquire(ctx, netip.MustParseAddr("::ffff:192.0.2.1"), 0)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	other, err := b.acquire(context.Background(), netip.MustParseAddr("192.0.2.2"), 0)
	require.NoError(t, err)
	other()
	release()
	release()
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done, err := b.acquire(context.Background(), ip, 0)
			if err == nil {
				done()
			}
		}()
	}
	wg.Wait()
	b.mu.Lock()
	defer b.mu.Unlock()
	require.Empty(t, b.hosts)
}

func TestHostBudgetCooldownSurvivesIdleAndCancellation(t *testing.T) {
	var b hostBudget
	ip := netip.MustParseAddr("192.0.2.1")
	release, err := b.acquire(context.Background(), ip, 60*time.Millisecond)
	require.NoError(t, err)
	release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = b.acquire(ctx, ip, 60*time.Millisecond)
	require.Error(t, err)
	start := time.Now()
	done, err := b.acquire(context.Background(), ip, 0)
	require.NoError(t, err)
	require.GreaterOrEqual(t, time.Since(start), 40*time.Millisecond)
	done()
	require.Eventually(t, func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.hosts) == 0 }, time.Second, time.Millisecond)
}

func TestScanDialerSharesIPAcrossPortsAndHostname(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	ticks := make(chan time.Time, 10)
	for range 10 {
		ticks <- time.Now()
	}
	d := &scanDialer{hosts: &hostBudget{}, ticks: ticks}
	first, err := d.DialContext(context.Background(), "tcp", listener.Addr().String())
	require.NoError(t, err)
	server, err := listener.Accept()
	require.NoError(t, err)
	defer server.Close()
	defer first.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	for _, addr := range []string{net.JoinHostPort("localhost", strconv.Itoa(port)), "127.0.0.1:1"} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := d.DialContextWithTimeout(ctx, "tcp", addr, time.Second)
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded)
	}
	require.NoError(t, first.Close())
	next, err := d.DialContext(context.Background(), "tcp", listener.Addr().String())
	require.NoError(t, err)
	next.Close()
}

func TestGentleScanSkipsExtraProbes(t *testing.T) {
	for _, kind := range []string{"targeted", "hostname"} {
		t.Run(kind, func(t *testing.T) {
			cert := testutil.Certificate(t, nil)
			port, connections := certificateServer(t, cert, tls.VersionTLS13)
			s := New(slog.Default())
			s.SetGentle(true)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var ch <-chan ProbeOutput
			if kind == "targeted" {
				ch, _ = s.ScanTargets(ctx, []Target{{Host: "127.0.0.1", Port: port}}, time.Second)
			} else {
				ch, _ = s.ScanHostname(ctx, "127.0.0.1", []int{port}, time.Second, true)
			}
			var got []ProbeOutput
			for r := range ch {
				got = append(got, r)
			}
			require.NoError(t, ctx.Err())
			require.Len(t, got, 1)
			require.False(t, got[0].TLS.DeepEnumAttempted)
			require.Equal(t, int32(1), connections.Load())
		})
	}
}

func TestInterleaveTargets(t *testing.T) {
	targets := []target{{host: "a", port: 1}, {host: "a", port: 2}, {host: "a", port: 3}, {host: "b", port: 1}, {host: "b", port: 2}, {host: "c", port: 1}}
	require.Equal(t, []target{targets[0], targets[3], targets[5], targets[1], targets[4], targets[2]}, interleaveTargets(targets))
}

func TestLocalScanAddressDoesNotBlockRemotePrivateNetworks(t *testing.T) {
	addresses := []net.Addr{&net.IPNet{IP: net.ParseIP("10.20.30.40"), Mask: net.CIDRMask(24, 32)}, &net.IPNet{IP: net.ParseIP("fe80::42"), Mask: net.CIDRMask(64, 128)}}
	for _, tc := range []struct {
		ip    string
		local bool
	}{
		{"127.0.0.1", true}, {"127.12.0.1", true}, {"::1", true}, {"0.0.0.0", true}, {"::", true},
		{"10.20.30.40", true}, {"::ffff:10.20.30.40", true}, {"fe80::42%eth0", true},
		{"10.20.30.41", false}, {"172.16.0.8", false}, {"192.168.1.5", false}, {"fe80::43%eth0", false}, {"192.0.2.1", false},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			require.Equal(t, tc.local, localScanAddress(netip.MustParseAddr(tc.ip), addresses))
		})
	}
}

func TestLocalScanGuardFailsClosedAndRechecksInterfaces(t *testing.T) {
	ticks := make(chan time.Time, 1)
	ticks <- time.Now()
	host := &hostBudget{}
	d := &scanDialer{hosts: host, ticks: ticks, blockLocal: true, interfaceAddrs: func() ([]net.Addr, error) { return nil, errors.New("cannot inspect interfaces") }}
	_, err := d.DialContext(context.Background(), "tcp", "192.0.2.1:443")
	require.EqualError(t, err, "cannot inspect interfaces")
	require.Empty(t, host.hosts)
	// Interface addresses are read at connection time, including during enum
	// and after a network reconfiguration. No stale address cache is retained.
	d.interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.1"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	_, err = d.DialContext(context.Background(), "tcp", "192.0.2.1:443")
	require.ErrorIs(t, err, errLocalScanDisabled)
	require.Empty(t, host.hosts)
	require.Len(t, ticks, 1, "blocked probes must not consume a connection token")
}

func TestLocalScanGuardCoversCIDRAndEnumeration(t *testing.T) {
	cert := testutil.Certificate(t, nil)
	port, connections := certificateServer(t, cert, tls.VersionTLS13)
	s := New(slog.Default())
	s.SetAllowLocalScan(false)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	outputs, _ := s.ScanStream(ctx, ScanConfig{IPRanges: []string{"127.0.0.1/32"}, Ports: []int{port}, DeepEnum: true})
	for range outputs {
		t.Error("unexpected local observation")
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	_, complete := s.runCipherEnum(ctx, "localhost", "127.0.0.1", port, 100*time.Millisecond, ticker, nil)
	require.False(t, complete)
	require.Zero(t, connections.Load())
}

// silentListener fills a listener's accept queue, so the kernel drops further
// SYNs: connecting to it times out like a filtered port.
func silentListener(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = syscall.Close(fd) })
	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))
	require.NoError(t, syscall.Listen(fd, 0))
	name, err := syscall.Getsockname(fd)
	require.NoError(t, err)
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(name.(*syscall.SockaddrInet4).Port))
	for range 4 {
		if conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
			t.Cleanup(func() { _ = conn.Close() })
		}
	}
	return address
}

func TestHostnameScansSkipPortThatKeepsTimingOut(t *testing.T) {
	const timeout = 200 * time.Millisecond
	silent := silentListener(t)
	open, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer open.Close()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	hosts := &hostBudget{}
	dial := func(address string, skip bool) error {
		d := &scanDialer{hosts: hosts, ticks: ticker.C, skipSilent: skip}
		conn, err := d.DialContextWithTimeout(t.Context(), "tcp", address, timeout)
		if err == nil {
			require.NoError(t, conn.Close())
		}
		return err
	}
	requireTimeout := func(err error) {
		t.Helper()
		var netErr net.Error
		require.ErrorAs(t, err, &netErr)
		require.True(t, netErr.Timeout())
	}

	requireTimeout(dial(silent, true))
	requireTimeout(dial(silent, true))
	require.ErrorIs(t, dial(silent, true), errSilentPort)
	require.NoError(t, dial(open.Addr().String(), true), "the other ports of the address stay reachable")
	requireTimeout(dial(silent, false))

	address := netip.MustParseAddrPort(silent)
	hosts.ports[address] = portHistory{timeouts: silentPortTimeouts, last: time.Now().Add(-portHistoryAge)}
	requireTimeout(dial(silent, true))
	require.Equal(t, 1, hosts.ports[address].timeouts)
}

func TestPortThatAnsweredIsNotSilent(t *testing.T) {
	var b hostBudget
	address := netip.MustParseAddrPort("192.0.2.1:443")
	b.recordDial(address, false)
	for range 5 {
		b.recordDial(address, true)
	}
	require.False(t, b.isSilent(address), "an outage must not hide a port that answered")

	b.ports[address] = portHistory{answered: true, last: time.Now().Add(-portHistoryAge)}
	b.recordDial(address, true)
	b.recordDial(address, true)
	require.True(t, b.isSilent(address), "an old answer no longer counts")
}

func TestPortHistoryIsBounded(t *testing.T) {
	var b hostBudget
	for i := range 2 * maxPortHistory {
		b.recordDial(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), uint16(i)), true)
		require.LessOrEqual(t, len(b.ports), maxPortHistory)
	}
}

func TestCancelledDialIsNotASilentPort(t *testing.T) {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	hosts := &hostBudget{}
	d := &scanDialer{hosts: hosts, ticks: ticker.C, skipSilent: true}
	address := silentListener(t)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := d.DialContextWithTimeout(ctx, "tcp", address, time.Minute)
	require.Error(t, err)
	require.Empty(t, hosts.ports)
}

func TestHostnameScanRemembersSilentPorts(t *testing.T) {
	silent := netip.MustParseAddrPort(silentListener(t))
	for _, deepEnum := range []bool{false, true} {
		s := New(slog.New(slog.DiscardHandler))
		for range 2 {
			results, _ := s.ScanHostname(t.Context(), silent.Addr().String(), []int{int(silent.Port())}, 200*time.Millisecond, deepEnum)
			for range results {
			}
		}
		require.Equal(t, !deepEnum, s.hosts.isSilent(silent))
	}
}
