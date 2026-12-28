// Package lifecycle starts, stops and checks profiles. It works only through
// interfaces, so that it does not depend on the operating system.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

var (
	// ErrCollision means that the networks of a profile collide.
	ErrCollision = errors.New("network collision")
	// ErrLoginRequired means that the profile needs a login that did not
	// happen.
	ErrLoginRequired = errors.New("login necessary")
)

// Daemon is the NetBird daemon of one profile.
type Daemon interface {
	Status(ctx context.Context) (netbird.Status, error)
	Networks(ctx context.Context) ([]netbird.Network, error)
	DeselectNetworks(ctx context.Context, ids []string) error
	SelectNetworks(ctx context.Context, ids []string) error
}

// NetBird is the NetBird program.
type NetBird interface {
	CheckVersion(ctx context.Context) error
	Up(ctx context.Context, o netbird.UpOptions) error
	ClaimOwner(ctx context.Context, socket string, uid int) error
}

// Timing limits the waits for a daemon.
type Timing struct {
	// Poll is the time between two reads while something is not ready.
	Poll time.Duration
	// Stable is the time between the two reads that must give the same
	// networks.
	Stable time.Duration
	// StableTimeout limits the wait for stable networks after a login.
	StableTimeout time.Duration
	// DaemonTimeout limits the wait for the socket of a new daemon.
	DaemonTimeout time.Duration
	// ConnectTimeout limits the wait for the connection of a started profile.
	ConnectTimeout time.Duration
	// LoginTimeout limits "netbird up", which includes the login of the user.
	LoginTimeout time.Duration
	// GateLockTimeout limits the wait of the start gate for the lock. It must
	// be shorter than the start timeout of the unit (TimeoutStartSec=90): then
	// the gate fails with a clear error, and systemd tries again.
	GateLockTimeout time.Duration
}

// DefaultTiming returns the limits for a real system.
func DefaultTiming() Timing {
	return Timing{
		Poll:           100 * time.Millisecond,
		Stable:         500 * time.Millisecond,
		StableTimeout:  10 * time.Second,
		DaemonTimeout:  15 * time.Second,
		ConnectTimeout: 30 * time.Second,
		LoginTimeout:   5 * time.Minute,

		GateLockTimeout: 60 * time.Second,
	}
}

// cleanupTimeout limits the work after a failure or Ctrl-C.
const cleanupTimeout = 30 * time.Second

// Manager does the work on the profiles.
type Manager struct {
	Paths   platform.Paths
	Store   *registry.Store
	Service platform.Service
	HostNet platform.HostNet
	DNS     platform.DNS
	System  platform.System
	NetBird NetBird
	// Daemon returns the client for the daemon of a profile.
	Daemon  func(profile string) Daemon
	Resolve netbird.Resolver
	// Lock takes the lock for all changes. waiting runs if it is not free.
	Lock   func(ctx context.Context, waiting func()) (unlock func(), err error)
	Timing Timing
	// Log writes progress messages and warnings for the user.
	Log func(format string, args ...any)
}

func (m *Manager) logf(format string, args ...any) {
	if m.Log != nil {
		m.Log(format, args...)
	}
}

// lock is a lock that can be released early and taken again.
type lock struct {
	m      *Manager
	unlock func()
}

func (l *lock) acquire(ctx context.Context) error {
	if l.unlock != nil {
		return nil
	}
	unlock, err := l.m.Lock(ctx, func() { l.m.logf("waiting for another multibird command") })
	if err != nil {
		return err
	}
	l.unlock = unlock
	return nil
}

func (l *lock) release() {
	if l.unlock != nil {
		l.unlock()
		l.unlock = nil
	}
}

func (m *Manager) profile(name string) (*registry.Registry, registry.Profile, error) {
	reg, err := m.Store.Load()
	if err != nil {
		return nil, registry.Profile{}, err
	}
	p, err := reg.Get(name)
	return reg, p, err
}

// checkHost fails if this computer cannot run a profile.
func (m *Manager) checkHost(ctx context.Context) error {
	if err := m.NetBird.CheckVersion(ctx); err != nil {
		return err
	}
	problems, err := m.DNS.Check(ctx)
	if err != nil {
		return err
	}
	for _, p := range problems {
		if p.Fatal {
			return fmt.Errorf("%s. To fix it: %s", p.Summary, p.Fix)
		}
		m.logf("warning: %s. To fix it: %s", p.Summary, p.Fix)
	}
	return nil
}

func running(state platform.UnitState) bool {
	return state.Active == platform.StateActive || state.Active == platform.StateActivating
}

// otherClaims returns the claims of all profiles without name: the claim of a
// profile that starts or runs, or else its last snapshot.
func (m *Manager) otherClaims(reg *registry.Registry, name string) ([]collision.Claim, error) {
	var claims []collision.Claim
	for _, other := range reg.Names() {
		if other == name {
			continue
		}
		n, err := m.Store.Claim(other)
		stopped := false
		if errors.Is(err, fs.ErrNotExist) {
			n, err = m.Store.Snapshot(other)
			stopped = true
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		p, err := reg.Get(other)
		if err != nil {
			return nil, err
		}
		claims = append(claims, markStopped(unaccepted(p, n.Claims), stopped)...)
	}
	return claims, nil
}

// unaccepted returns the claims of a profile without the servers for which the
// user accepted a route: another profile can then route them.
func unaccepted(p registry.Profile, claims []collision.Claim) []collision.Claim {
	return slices.DeleteFunc(slices.Clone(claims), func(c collision.Claim) bool {
		return c.Kind == collision.KindTransport && slices.ContainsFunc(p.AllowOverlaps, func(a netip.Prefix) bool {
			return a.Bits() <= c.Prefix.Bits() && a.Overlaps(c.Prefix)
		})
	})
}

func markStopped(claims []collision.Claim, stopped bool) []collision.Claim {
	out := slices.Clone(claims)
	for i := range out {
		out[i].Stopped = stopped
	}
	return out
}

// compare checks the claims of a profile against the host and the other
// profiles.
func (m *Manager) compare(ctx context.Context, p registry.Profile, claims, others []collision.Claim, opts collision.Options) (collision.Report, error) {
	host, err := m.HostNet.Claims(ctx, []string{p.Interface()})
	if err != nil {
		return collision.Report{}, fmt.Errorf("read the networks of the host: %w", err)
	}
	return compareWith(p, claims, host, others, opts), nil
}

// compareWith is compare with the networks of the host that were read before.
func compareWith(p registry.Profile, claims, host, others []collision.Claim, opts collision.Options) collision.Report {
	host = slices.Clone(host)
	// The servers of the profile are not networks of the profile. A route of
	// the profile must not contain them.
	var candidate []collision.Claim
	for _, c := range claims {
		if c.Kind == collision.KindTransport {
			host = append(host, c)
		} else {
			candidate = append(candidate, c)
		}
	}
	opts.AllowOverlaps = append(slices.Clone(p.AllowOverlaps), opts.AllowOverlaps...)
	return collision.Report{
		Profile:   p.Name,
		Candidate: candidate,
		Findings:  collision.Check(candidate, append(host, others...), opts),
	}
}

// blocked reports whether a report does not permit the start.
func blocked(r collision.Report) bool {
	return slices.ContainsFunc(r.Findings, func(f collision.Finding) bool { return f.Severity == collision.Block })
}

// reportText returns the report as plain text.
func reportText(r collision.Report) string {
	var b strings.Builder
	// Writes to a Builder do not fail.
	_ = collision.Render(&b, r)
	return b.String()
}

// sleep waits for d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
