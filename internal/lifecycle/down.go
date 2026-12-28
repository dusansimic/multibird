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
	unit := platform.Unit{Profile: name}
	state, err := m.Service.State(ctx, unit)
	if err != nil {
		return false, err
	}
	// Stop also a unit that does not run: it can wait for a restart.
	err = errors.Join(
		m.Service.Stop(ctx, platform.Unit{Profile: name, Probe: true}),
		m.Service.Stop(ctx, unit),
	)
	if err != nil {
		return false, err
	}
	return running(state), errors.Join(m.Store.RemoveClaim(name), m.Store.RemoveRejection(name))
}
