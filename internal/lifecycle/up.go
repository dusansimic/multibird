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

// UpOptions are the choices of one start.
type UpOptions struct {
	Login
	// SkipRoutes are network IDs that the profile must not use.
	SkipRoutes []string
	// AllowOverlaps are accepted collisions. A successful start keeps them.
	AllowOverlaps []netip.Prefix
	// Strict blocks a route that has a smaller host subnet in it.
	Strict bool
}

// UpResult describes what Up did.
type UpResult struct {
	Profile registry.Profile
	// Report is the result of the check. It is nil if there was no check.
	Report *collision.Report
	// AlreadyRunning is true if the profile ran and Up changed nothing.
	AlreadyRunning bool
	// Status is the state of the daemon of a profile that runs.
	Status netbird.Status
}

// Up starts a profile: a dry run, the check, and then the start. A profile with
// a collision does not start, and the network of the host does not change. After
// a failure, nothing that this call started runs.
func (m *Manager) Up(ctx context.Context, name string, o UpOptions) (res UpResult, err error) {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return res, err
	}
	defer l.release()

	reg, p, err := m.profile(name)
	if err != nil {
		return res, err
	}
	res.Profile = p
	unit := platform.Unit{Profile: name}

	state, err := m.Service.State(ctx, unit)
	if err != nil {
		return res, err
	}
	if running(state) {
		status, keep, err := m.runningStatus(ctx, unit, o.Terminal)
		if err != nil || keep {
			res.AlreadyRunning, res.Status = keep, status
			return res, err
		}
		m.logf("profile %s runs, but its status is %q: stopping it for a new check", name, status.Status)
		if err := m.Service.Stop(ctx, unit); err != nil {
			return res, err
		}
	}

	if err := m.checkHost(ctx); err != nil {
		return res, err
	}
	claims, err := m.probe(ctx, p, o.Login, o.SkipRoutes)
	if err != nil {
		return res, err
	}
	others, err := m.otherClaims(reg, name)
	if err != nil {
		return res, err
	}
	options := collision.Options{Strict: o.Strict, AllowOverlaps: o.AllowOverlaps}
	report, err := m.compare(ctx, p, claims, others, options)
	if err != nil {
		return res, err
	}
	report.Starting = true
	res.Report = &report
	if blocked(report) {
		return res, fmt.Errorf("profile %s: %w", name, ErrCollision)
	}

	// The gate reads the accepted overlaps from the registry.
	before := p.AllowOverlaps
	p.AllowOverlaps = appendNew(before, o.AllowOverlaps)
	changed := len(p.AllowOverlaps) != len(before)
	if changed {
		if err := reg.Set(p); err != nil {
			return res, err
		}
		if err := m.Store.Save(reg); err != nil {
			return res, err
		}
	}

	// From here, a failure must stop the unit and remove its claim.
	defer func() {
		if err == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		err = errors.Join(err, m.Service.Stop(ctx, unit), m.Store.RemoveClaim(name))
		if changed {
			err = errors.Join(err, m.restoreOverlaps(ctx, l, name, before))
		}
	}()

	if err := m.Store.RemoveRejection(name); err != nil {
		return res, err
	}
	// The gate of the unit takes the lock.
	l.release()
	if err := m.Service.Start(ctx, unit); err != nil {
		return res, errors.Join(err, m.rejection(name))
	}
	// A start that the gate skipped is not an error of systemctl.
	state, err = m.Service.State(ctx, unit)
	if err != nil {
		return res, err
	}
	if !running(state) {
		if err := m.rejection(name); err != nil {
			return res, err
		}
		return res, fmt.Errorf("profile %s: the unit is %s after the start: see journalctl -u 'multibird@%s'", name, state.Active, name)
	}

	r, err := m.stableReading(ctx, unit, m.Timing.ConnectTimeout)
	if err != nil {
		return res, err
	}
	res.Status = r.status
	live, err := m.claims(ctx, name, r)
	if err != nil {
		return res, err
	}
	if err := m.waitInterface(ctx, p, live); err != nil {
		return res, err
	}

	// The networks can differ from the dry run, and another profile can have
	// started in the meantime.
	if err := l.acquire(ctx); err != nil {
		return res, err
	}
	if reg, p, err = m.profile(name); err != nil {
		return res, err
	}
	if others, err = m.otherClaims(reg, name); err != nil {
		return res, err
	}
	final, err := m.compare(ctx, p, live, others, options)
	if err != nil {
		return res, err
	}
	if blocked(final) {
		final.Starting = true
		res.Report = &final
		return res, fmt.Errorf("profile %s: %w after the start, stopped it again", name, ErrCollision)
	}
	networks := registry.NewNetworks(name, live)
	return res, errors.Join(m.Store.SaveClaim(networks), m.Store.SaveSnapshot(networks))
}

// runningStatus reads the status of a unit that runs. keep is true if it
// connects or is connected.
func (m *Manager) runningStatus(ctx context.Context, unit platform.Unit, terminal bool) (status netbird.Status, keep bool, err error) {
	// A unit whose gate still runs has no daemon yet.
	if status, err = m.waitDaemon(ctx, unit); err != nil {
		return status, false, err
	}
	// A daemon that just started can be idle for a moment.
	for deadline := time.Now().Add(m.Timing.Stable * 2); status.Status == netbird.StatusIdle && time.Now().Before(deadline); {
		if err := sleep(ctx, m.Timing.Poll); err != nil {
			return status, false, err
		}
		if status, err = m.waitDaemon(ctx, unit); err != nil {
			return status, false, err
		}
	}
	if status.Status == netbird.StatusConnected || status.Status == netbird.StatusConnecting {
		return status, true, nil
	}
	// Without a way to log in, the profile stays as it is.
	if needsLogin(status.Status) && !terminal {
		return status, false, fmt.Errorf("profile %s: %w, and there is no terminal", unit.Profile, ErrLoginRequired)
	}
	return status, false, nil
}

// rejection returns the reason why the gate did not permit the start, or nil.
func (m *Manager) rejection(name string) error {
	r, err := m.Store.Rejection(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	reason := strings.TrimSpace(r.Reason)
	if r.Collision {
		return fmt.Errorf("profile %s: %w: the start gate did not permit the start:\n%s", name, ErrCollision, reason)
	}
	return fmt.Errorf("profile %s: the start gate did not permit the start: %s", name, reason)
}

// waitInterface waits until the interface of the profile has the overlay
// address.
func (m *Manager) waitInterface(ctx context.Context, p registry.Profile, claims []collision.Claim) error {
	var overlays []netip.Prefix
	for _, c := range claims {
		if c.Kind == collision.KindOverlay {
			overlays = append(overlays, c.Prefix)
		}
	}
	deadline := time.Now().Add(m.Timing.StableTimeout)
	for {
		host, err := m.HostNet.Claims(ctx, nil)
		if err != nil {
			return fmt.Errorf("read the networks of the host: %w", err)
		}
		found := slices.ContainsFunc(host, func(h collision.Claim) bool {
			return h.Interface == p.Interface() && slices.Contains(overlays, h.Prefix)
		})
		if found {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("profile %s: the interface %s does not have an address in %v", p.Name, p.Interface(), overlays)
		}
		if err := sleep(ctx, m.Timing.Poll); err != nil {
			return err
		}
	}
}

func (m *Manager) restoreOverlaps(ctx context.Context, l *lock, name string, before []netip.Prefix) error {
	if err := l.acquire(ctx); err != nil {
		return err
	}
	reg, p, err := m.profile(name)
	if err != nil {
		return err
	}
	p.AllowOverlaps = before
	if err := reg.Set(p); err != nil {
		return err
	}
	return m.Store.Save(reg)
}

// appendNew returns a new slice with the prefixes of add that list does not
// have.
func appendNew(list, add []netip.Prefix) []netip.Prefix {
	out := slices.Clone(list)
	for _, p := range add {
		if p = collision.Normalize(p); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
