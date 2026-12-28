package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// UninstallOptions are the choices of one uninstall.
type UninstallOptions struct {
	// Stop stops the profiles that run. Without it, they stop the uninstall.
	Stop bool
	// Purge also deletes the registry and the state with all private keys.
	Purge bool
}

// Uninstall removes all that install and the profiles made on the system: the
// units, the start at boot, the wrappers and the runtime files. The profiles and
// their keys stay without Purge. It returns the profiles that it stopped.
func (m *Manager) Uninstall(ctx context.Context, o UninstallOptions) (stopped []string, err error) {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return nil, err
	}
	defer l.release()

	reg, err := m.Store.Load()
	if err != nil {
		return nil, err
	}
	// Units can exist for profiles that are not in the registry.
	instances, err := m.Service.Instances(ctx)
	if err != nil {
		return nil, err
	}
	names := slices.Compact(slices.Sorted(slices.Values(slices.Concat(reg.Names(), instances))))

	var active []string
	for _, name := range names {
		state, err := m.Service.State(ctx, platform.Unit{Profile: name})
		if err != nil {
			return nil, err
		}
		if running(state) {
			active = append(active, name)
		}
	}
	if len(active) > 0 && !o.Stop {
		return nil, fmt.Errorf("these profiles run: %s. Stop them with multibird down, or use --stop", strings.Join(active, ", "))
	}

	for _, name := range names {
		if err := m.disableUnit(ctx, name); err != nil {
			return nil, err
		}
		// The name of a unit that multibird did not make can be anything.
		if registry.ValidateName(name) != nil {
			if err := m.Service.Stop(ctx, platform.Unit{Profile: name}); err != nil {
				return nil, err
			}
			continue
		}
		if _, err := m.stop(ctx, name); err != nil {
			return nil, err
		}
	}
	// Without the units, a running daemon could not be stopped. So they go
	// last.
	if err := m.Service.Uninstall(ctx); err != nil {
		return active, err
	}
	err = os.RemoveAll(m.Paths.RunRoot())
	if o.Purge {
		// RemoveAll does not follow symbolic links.
		err = errors.Join(err, os.RemoveAll(m.Paths.StateRoot()), os.RemoveAll(m.Paths.ConfigDir()))
	}
	return active, err
}
