package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// Login tells how the user can log in while a command waits.
type Login struct {
	// Terminal is true if a user sees the login URL.
	Terminal bool
	// Output gets the login URL.
	Output io.Writer
	// Owner is the user ID that can read the profile without root. 0 is none.
	Owner int
}

// probe does a dry run of a stopped profile: it connects a daemon without a
// network interface, reads the networks of the profile and saves them as the
// snapshot. It does not change the network of the host.
func (m *Manager) probe(ctx context.Context, p registry.Profile, login Login, skip []string) (claims []collision.Claim, err error) {
	unit := platform.Unit{Profile: p.Name, Probe: true}
	// A probe that an earlier command left behind has old settings.
	if err := m.Service.Stop(ctx, unit); err != nil {
		return nil, err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		err = errors.Join(err, m.Service.Stop(ctx, unit))
	}()
	if err := m.Service.Start(ctx, unit); err != nil {
		return nil, err
	}
	status, err := m.waitDaemon(ctx, unit)
	if err != nil {
		return nil, err
	}
	if err := m.connect(ctx, p, status, login); err != nil {
		return nil, err
	}

	r, err := m.stableReading(ctx, unit, m.Timing.StableTimeout)
	if err != nil {
		return nil, err
	}
	if login.Owner > 0 {
		if err := m.NetBird.ClaimOwner(ctx, m.Paths.Socket(p.Name), login.Owner); err != nil {
			m.logf("warning: profile %s: status needs root: %v", p.Name, err)
		}
	}
	if claims, err = m.snapshot(ctx, p.Name, r); err != nil {
		return nil, err
	}
	if len(skip) == 0 {
		return claims, nil
	}

	if err := m.deselect(ctx, p.Name, r, skip); err != nil {
		return nil, err
	}
	if r, err = m.stableReading(ctx, unit, m.Timing.StableTimeout); err != nil {
		return nil, err
	}
	for _, n := range r.networks {
		if n.Selected && slices.Contains(skip, n.ID) {
			return nil, fmt.Errorf("profile %s: the daemon still selects the network %q", p.Name, n.ID)
		}
	}
	return m.snapshot(ctx, p.Name, r)
}

// connect runs "netbird up" and keeps the setup key only until it worked.
func (m *Manager) connect(ctx context.Context, p registry.Profile, status netbird.Status, login Login) error {
	keyFile := m.Paths.SetupKey(p.Name)
	if _, err := os.Stat(keyFile); errors.Is(err, fs.ErrNotExist) {
		keyFile = ""
	} else if err != nil {
		return fmt.Errorf("read the setup key: %w", err)
	}

	canLogin := login.Terminal || keyFile != ""
	noLogin := fmt.Errorf("profile %s: %w, and there is no setup key and no terminal", p.Name, ErrLoginRequired)
	if !canLogin && needsLogin(status.Status) {
		return noLogin
	}

	upCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	upCtx, cancelTimeout := context.WithTimeoutCause(upCtx, m.Timing.LoginTimeout, context.DeadlineExceeded)
	defer cancelTimeout()

	d := m.Daemon(p.Name)
	done := make(chan struct{})
	watched := make(chan struct{})
	// The daemon asks for a login while "netbird up" runs. Without a user who
	// can do it, the command would wait until the login expires.
	go func() {
		defer close(watched)
		for !canLogin {
			select {
			case <-done:
				return
			case <-upCtx.Done():
				return
			default:
			}
			if s, err := d.Status(upCtx); err == nil && needsLogin(s.Status) {
				cancel(noLogin)
				return
			}
			if sleep(upCtx, m.Timing.Poll) != nil {
				return
			}
		}
	}()

	err := m.NetBird.Up(upCtx, netbird.UpOptions{
		Socket:        m.Paths.Socket(p.Name),
		Interface:     p.Interface(),
		Port:          p.Port(),
		ManagementURL: p.ManagementURL,
		SetupKeyFile:  keyFile,
		ClientDir:     m.Paths.ClientDir(p.Name),
		Output:        login.Output,
	})
	close(done)
	<-watched

	if err != nil {
		cause := context.Cause(upCtx)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(cause, ErrLoginRequired):
			return cause
		case errors.Is(cause, context.DeadlineExceeded):
			// The status tells if the user did not log in in time.
			if s, statusErr := d.Status(ctx); statusErr == nil && needsLogin(s.Status) {
				return fmt.Errorf("profile %s: %w: no login in %s", p.Name, ErrLoginRequired, m.Timing.LoginTimeout)
			}
			return fmt.Errorf("profile %s: netbird up did not end in %s: %w", p.Name, m.Timing.LoginTimeout, err)
		default:
			return fmt.Errorf("profile %s: %w", p.Name, err)
		}
	}

	if keyFile != "" {
		if err := os.Remove(keyFile); err != nil {
			return fmt.Errorf("remove the used setup key: %w", err)
		}
	}
	return nil
}

func (m *Manager) snapshot(ctx context.Context, profile string, r reading) ([]collision.Claim, error) {
	claims, err := m.claims(ctx, profile, r)
	if err != nil {
		return nil, err
	}
	if err := m.Store.SaveSnapshot(registry.NewNetworks(profile, claims)); err != nil {
		return nil, err
	}
	return claims, nil
}

// deselect removes routes from the profile. NetBird keeps this.
func (m *Manager) deselect(ctx context.Context, profile string, r reading, ids []string) error {
	var known []string
	for _, n := range r.networks {
		known = append(known, n.ID)
	}
	slices.Sort(known)
	for _, id := range ids {
		if !slices.Contains(known, id) {
			return fmt.Errorf("profile %s has no network %q, it has: %s", profile, id, strings.Join(known, ", "))
		}
	}
	return m.Daemon(profile).DeselectNetworks(ctx, ids)
}
