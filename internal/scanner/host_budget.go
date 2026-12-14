package scanner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"nocert.io/common/pkg/tlsprobe"
)

// hostBudget serializes connections to an IP across ports, SNI names and tasks.
// Idle entries expire after their cooldown; the map does not retain scan history.
type hostBudget struct {
	mu    sync.Mutex
	hosts map[netip.Addr]*hostSlot
	ports map[netip.AddrPort]portHistory
}

// Names behind one address share its ports, and each silent port would cost
// every one of them a timeout. A port that answered recently is never silent,
// so a short outage does not hide it.
type portHistory struct {
	answered bool
	timeouts int
	last     time.Time
}

const (
	silentPortTimeouts = 2
	portHistoryAge     = 5 * time.Minute
	maxPortHistory     = 4096
)

func (b *hostBudget) isSilent(addr netip.AddrPort) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	port := b.recentPort(addr)
	return !port.answered && port.timeouts >= silentPortTimeouts
}

func (b *hostBudget) recordDial(addr netip.AddrPort, timedOut bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	port := b.recentPort(addr)
	if timedOut {
		port.timeouts++
	} else {
		port.answered = true
	}
	// Age counts from the last answer, or from the last timeout without one.
	if !timedOut || !port.answered {
		port.last = time.Now()
	}
	if b.ports == nil || len(b.ports) >= maxPortHistory {
		b.ports = make(map[netip.AddrPort]portHistory)
	}
	b.ports[addr] = port
}

func (b *hostBudget) recentPort(addr netip.AddrPort) portHistory {
	if port := b.ports[addr]; time.Since(port.last) < portHistoryAge {
		return port
	}
	return portHistory{}
}

type hostSlot struct {
	ready chan struct{}
	users int
	next  time.Time
}

func (b *hostBudget) acquire(ctx context.Context, ip netip.Addr, gap time.Duration) (func(), error) {
	ip = ip.Unmap()
	b.mu.Lock()
	if b.hosts == nil {
		b.hosts = make(map[netip.Addr]*hostSlot)
	}
	slot := b.hosts[ip]
	if slot == nil {
		slot = &hostSlot{ready: make(chan struct{}, 1)}
		slot.ready <- struct{}{}
		b.hosts[ip] = slot
	}
	slot.users++
	b.mu.Unlock()
	forget := func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		slot.users--
		if slot.users == 0 {
			delay := time.Until(slot.next)
			if delay <= 0 {
				delete(b.hosts, ip)
				return
			}
			time.AfterFunc(delay, func() {
				b.mu.Lock()
				defer b.mu.Unlock()
				if b.hosts[ip] == slot && slot.users == 0 && !time.Now().Before(slot.next) {
					delete(b.hosts, ip)
				}
			})
		}
	}
	select {
	case <-ctx.Done():
		forget()
		return nil, ctx.Err()
	case <-slot.ready:
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			b.mu.Lock()
			slot.next = time.Now().Add(gap)
			b.mu.Unlock()
			slot.ready <- struct{}{}
			forget()
		})
	}
	delay := time.Until(slot.next)
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

type budgetConn struct {
	net.Conn
	release func()
}

func (c *budgetConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

type scanDialer struct {
	hosts          *hostBudget
	ticks          <-chan time.Time
	gap            time.Duration
	blockLocal     bool
	skipSilent     bool
	interfaceAddrs func() ([]net.Addr, error)
	connected      atomic.Int64
}

// hostTime is the time spent connecting or connected to remote hosts, without
// the waits for our own per-host and per-second limits.
func (d *scanDialer) hostTime() time.Duration { return time.Duration(d.connected.Load()) }

var (
	errLocalScanDisabled = errors.New("host-local connections are disabled")
	errSilentPort        = errors.New("port skipped after repeated timeouts on this address")
)

// Compare host addresses, not interface subnets: other machines on the same
// private network remain legitimate targets. Unmap IPv4 and ignore IPv6 zones
// when comparing identity. Unspecified addresses can also connect locally.
func localScanAddress(ip netip.Addr, addresses []net.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Addr().Unmap().WithZone("") == ip {
			return true
		}
	}
	return false
}

func (d *scanDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.DialContextWithTimeout(ctx, network, address, 5*time.Second)
}

func (d *scanDialer) DialContextWithTimeout(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		// Resolve before admission so aliases cannot bypass the destination-IP limit.
		dnsCtx, cancel := context.WithTimeout(ctx, timeout)
		ips, err = net.DefaultResolver.LookupNetIP(dnsCtx, "ip", host)
		cancel()
		if err != nil {
			return nil, err
		}
	}
	if len(ips) > 16 {
		ips = ips[:16]
	}
	lastErr := errors.New("no destination addresses")
	for _, ip := range ips {
		if d.blockLocal {
			lookup := d.interfaceAddrs
			if lookup == nil {
				lookup = net.InterfaceAddrs
			}
			addresses, err := lookup()
			if err != nil {
				return nil, err
			}
			if localScanAddress(ip, addresses) {
				lastErr = errLocalScanDisabled
				continue
			}
		}
		release, err := d.hosts.acquire(ctx, ip, d.gap)
		if err != nil {
			return nil, err
		}
		if err := waitTick(ctx, d.ticks); err != nil {
			release()
			return nil, err
		}
		target, err := netip.ParseAddrPort(net.JoinHostPort(ip.Unmap().String(), port))
		if err != nil {
			release()
			return nil, err
		}
		if d.skipSilent && d.hosts.isSilent(target) {
			release()
			lastErr = errSilentPort
			continue
		}
		started := time.Now()
		finish := sync.OnceFunc(func() {
			d.connected.Add(int64(time.Since(started)))
			release()
		})
		conn, err := tlsprobe.DialContext(ctx, &net.Dialer{}, network, target.String(), timeout)
		// The dialer can time out on the scan's own deadline just before ctx reports it.
		deadline, limited := ctx.Deadline()
		if d.skipSilent && ctx.Err() == nil && (!limited || time.Now().Before(deadline)) {
			var netErr net.Error
			d.hosts.recordDial(target, errors.As(err, &netErr) && netErr.Timeout())
		}
		if err == nil {
			return &budgetConn{Conn: conn, release: finish}, nil
		}
		finish()
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// Interleave ports and SNI names across hosts to spread admission waits.
func interleaveTargets(targets []target) []target {
	groups := make(map[string][]target)
	var hosts []string
	seen := make(map[target]struct{}, len(targets))
	for _, t := range targets {
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		if _, exists := groups[t.host]; !exists {
			hosts = append(hosts, t.host)
		}
		groups[t.host] = append(groups[t.host], t)
	}
	out := make([]target, 0, len(targets))
	for len(hosts) > 0 {
		remaining := hosts[:0]
		for _, host := range hosts {
			group := groups[host]
			out = append(out, group[0])
			if len(group) > 1 {
				groups[host] = group[1:]
				remaining = append(remaining, host)
			}
		}
		hosts = remaining
	}
	return out
}
