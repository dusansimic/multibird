package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/registry"
	"github.com/dusansimic/multibird/internal/text"
)

// ErrBusy means that another command did not release the lock in time. The
// unit must try again: the gate command ends with a failure, not a skip.
var ErrBusy = errors.New("another multibird command is working")

// Gate decides if the unit of a profile can start, and reserves its networks if
// it can. It compares the last snapshot with the host and with the claims of the
// other profiles. It starts no programs, because the units have an empty PATH.
//
// Every error means that the unit must not start.
func (m *Manager) Gate(ctx context.Context, name string) (err error) {
	// The reason becomes part of a path, so it must be a name first.
	if err := registry.ValidateName(name); err != nil {
		return err
	}
	defer func() {
		if err == nil {
			return
		}
		err = errors.Join(err, m.Store.SaveRejection(name, registry.Rejection{
			Reason: err.Error(), Collision: errors.Is(err, ErrCollision),
		}))
	}()

	l := &lock{m: m}
	if err := m.gateLock(ctx, l, name); err != nil {
		return err
	}
	defer l.release()

	reg, p, err := m.profile(name)
	if err != nil {
		return err
	}
	snapshot, err := m.Store.Snapshot(name)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("there is no snapshot of the networks of profile %s: run multibird up %s", name, name)
	}
	if err != nil {
		return err
	}
	// The daemon does not use the routes that the guard removed, also after a
	// reboot. The guard checks them again while the profile runs.
	claims := snapshot.Claims
	for _, r := range m.guardRemoved(name) {
		claims = slices.DeleteFunc(slices.Clone(claims), func(c collision.Claim) bool { return c.RouteID == r.ID })
		m.logf("profile %s: the guard still skips the route %s: %s", name, text.Line(r.ID), r.Reason)
	}
	// Only profiles that start or run can stop this start.
	var others []collision.Claim
	for _, other := range reg.Names() {
		if other == name {
			continue
		}
		claim, err := m.Store.Claim(other)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		o, err := reg.Get(other)
		if err != nil {
			return err
		}
		others = append(others, unaccepted(o, claim.Claims)...)
	}
	report, err := m.compare(ctx, p, claims, others, collision.Options{})
	if err != nil {
		return err
	}
	if blocked(report) {
		return fmt.Errorf("%w\n%s", ErrCollision, reportText(report))
	}
	if err := m.Store.SaveClaim(registry.NewNetworks(name, claims)); err != nil {
		return err
	}
	return m.Store.RemoveRejection(name)
}

// gateLock takes the lock, but does not wait for ever: at boot nobody can see
// that a unit hangs.
func (m *Manager) gateLock(ctx context.Context, l *lock, name string) error {
	limited, cancel := context.WithTimeout(ctx, m.Timing.GateLockTimeout)
	defer cancel()
	err := l.acquire(limited)
	if err != nil && ctx.Err() == nil && limited.Err() != nil {
		return fmt.Errorf("%w: it did not release the lock in %s: systemd tries the start of profile %s again", ErrBusy, m.Timing.GateLockTimeout, name)
	}
	return err
}

// Release removes the claim of a profile whose unit stopped. result and
// exitCode are SERVICE_RESULT and EXIT_CODE of systemd. It takes no lock: a
// command that holds the lock can wait for the unit to stop.
func (m *Manager) Release(name, result, exitCode string) error {
	if err := registry.ValidateName(name); err != nil {
		return err
	}
	var mark error
	switch {
	// The daemon did not run, for example because the gate did not permit the
	// start. This says nothing about an earlier run.
	case exitCode == "":
	case result == "success":
		mark = m.Store.ClearUnclean(name)
	default:
		mark = m.Store.MarkUnclean(name)
	}
	return errors.Join(mark, m.Store.RemoveClaim(name))
}
