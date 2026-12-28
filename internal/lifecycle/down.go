package lifecycle

import (
	"context"
	"errors"
	"fmt"

	"github.com/dusansimic/multibird/internal/platform"
)

// Down stops a profile. It reports whether the profile ran.
func (m *Manager) Down(ctx context.Context, name string) (wasRunning bool, err error) {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return false, err
	}
	defer l.release()

	if _, _, err := m.profile(name); err != nil {
		return false, err
	}
	return m.stop(ctx, name)
}

// stop stops the daemons of a profile and removes what they reserved and left
// behind. The caller holds the lock.
func (m *Manager) stop(ctx context.Context, name string) (wasRunning bool, err error) {
	unit := platform.Unit{Profile: name}
	state, err := m.Service.State(ctx, unit)
	if err != nil {
		return false, err
	}
	// An interface with the name of a profile that did not run can belong to
	// another NetBird setup of the user. doctor shows it, but it stays.
	_, claimErr := m.Store.Claim(name)
	// A unit that the gate did not permit to restart has no claim, but its
	// daemon can have left something.
	unclean, err := m.Store.Unclean(name)
	if err != nil {
		return false, err
	}
	started := state.Active != platform.StateInactive || claimErr == nil || unclean
	// Stop also a unit that does not run: it can wait for a restart.
	err = errors.Join(
		m.Service.Stop(ctx, platform.Unit{Profile: name, Probe: true}),
		m.Service.Stop(ctx, unit),
	)
	if err != nil {
		return false, err
	}
	// The stop can be unclean too, for example after a timeout.
	now, err := m.Store.Unclean(name)
	if err != nil {
		return false, err
	}
	if started || now {
		m.cleanUp(ctx, name, unclean || now)
	}
	return running(state), errors.Join(m.Store.ClearUnclean(name), m.Store.RemoveClaim(name), m.Store.RemoveRejection(name))
}

// cleanAfterCrash removes what the daemon of a unit that did not stop cleanly
// left behind. The unit must not run.
func (m *Manager) cleanAfterCrash(ctx context.Context, name string) error {
	unclean, err := m.Store.Unclean(name)
	if err != nil || !unclean {
		return err
	}
	m.cleanUp(ctx, name, true)
	return m.Store.ClearUnclean(name)
}

// cleanUp removes the interface and the firewall rules of a stopped profile. A
// daemon that stops normally leaves nothing, so a rule of iptables is only
// removed if the unit did not stop cleanly: else it is a rule of the user. A
// failure is only a warning: the profile is stopped, and doctor shows what is
// left.
func (m *Manager) cleanUp(ctx context.Context, name string, unclean bool) {
	leftovers, err := m.System.Leftovers(ctx, []string{name})
	if err != nil {
		m.logf("warning: profile %s: cannot look for leftovers: %v", name, err)
	}
	for _, leftover := range leftovers {
		if leftover.Rule && !unclean {
			continue
		}
		if err := m.System.Remove(ctx, leftover); err != nil {
			m.logf("warning: profile %s: %v", name, err)
			continue
		}
		m.logf("profile %s: removed the %s that its daemon left behind", name, leftover.What)
	}
}

// Enable makes a profile start at boot.
func (m *Manager) Enable(ctx context.Context, name string) error {
	return m.setBoot(ctx, name, true)
}

// Disable stops the start of a profile at boot.
func (m *Manager) Disable(ctx context.Context, name string) error {
	return m.setBoot(ctx, name, false)
}

// enableRunning is Enable after a start. It does not enable a profile that
// "down --disable" stopped in the meantime.
func (m *Manager) enableRunning(ctx context.Context, name string) error {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return err
	}
	defer l.release()

	if _, _, err := m.profile(name); err != nil {
		return err
	}
	if err := m.stillRuns(ctx, platform.Unit{Profile: name}); err != nil {
		return fmt.Errorf("%w: it does not start at boot", err)
	}
	return m.setUnit(ctx, name, true)
}

func (m *Manager) setBoot(ctx context.Context, name string, enabled bool) error {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return err
	}
	defer l.release()

	if _, _, err := m.profile(name); err != nil {
		return err
	}
	return m.setUnit(ctx, name, enabled)
}

// setUnit changes the start at boot only if it is different. systemd can then
// also disable a profile without an installed unit.
func (m *Manager) setUnit(ctx context.Context, name string, enabled bool) error {
	state, err := m.Service.State(ctx, platform.Unit{Profile: name})
	if err != nil || state.Enabled == enabled {
		return err
	}
	return m.Service.SetEnabled(ctx, name, enabled)
}

func (m *Manager) disableUnit(ctx context.Context, name string) error {
	return m.setUnit(ctx, name, false)
}
