package lifecycle

import (
	"context"
	"errors"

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
	started := state.Active != platform.StateInactive || claimErr == nil
	// Stop also a unit that does not run: it can wait for a restart.
	err = errors.Join(
		m.Service.Stop(ctx, platform.Unit{Profile: name, Probe: true}),
		m.Service.Stop(ctx, unit),
	)
	if err != nil {
		return false, err
	}
	if started {
		m.cleanUp(ctx, name)
	}
	return running(state), errors.Join(m.Store.RemoveClaim(name), m.Store.RemoveRejection(name))
}

// cleanUp removes the interface and the firewall rules of a stopped profile. A
// daemon that stops normally leaves nothing. A failure is only a warning: the
// profile is stopped, and doctor shows what is left.
func (m *Manager) cleanUp(ctx context.Context, name string) {
	leftovers, err := m.System.Leftovers(ctx, []string{name})
	if err != nil {
		m.logf("warning: profile %s: cannot look for leftovers: %v", name, err)
	}
	for _, leftover := range leftovers {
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
