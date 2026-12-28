package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dusansimic/multibird/internal/registry"
)

// A login can take minutes, and systemd can restart a unit at any time. So no
// command keeps the lock for all changes while it waits for these: the start
// gate of other units needs it. The mark of the profile keeps other commands
// away from this profile. After such a wait, the registry and the state can be
// different.

// holdWait is the time between two tries of hold. It is longer than the time
// between two tries to take the lock, so that the other command gets it.
const holdWait = 200 * time.Millisecond

// hold takes the mark of a profile. It waits for a command that has it, without
// the lock for all changes. It returns with the lock.
func (m *Manager) hold(ctx context.Context, l *lock, name string) (release func(), err error) {
	for waiting := false; ; waiting = true {
		if err := l.acquire(ctx); err != nil {
			return nil, err
		}
		release, err := m.Store.Hold(name)
		if !errors.Is(err, registry.ErrBusy) {
			return release, err
		}
		l.release()
		if !waiting {
			m.logf("profile %s: waiting for another multibird command", name)
		}
		if err := sleep(ctx, holdWait); err != nil {
			return nil, err
		}
	}
}

// relock takes the lock again. It fails if another command removed the profile
// or changed its identity in the meantime.
func (m *Manager) relock(ctx context.Context, l *lock, p registry.Profile) (*registry.Registry, registry.Profile, error) {
	if err := l.acquire(ctx); err != nil {
		return nil, p, err
	}
	reg, now, err := m.profile(p.Name)
	switch {
	case errors.Is(err, registry.ErrNotFound), err == nil && (now.Index != p.Index || now.ManagementURL != p.ManagementURL):
		return nil, p, fmt.Errorf("profile %s: another command removed or changed it in the meantime", p.Name)
	case err != nil:
		return nil, p, err
	}
	return reg, now, nil
}
