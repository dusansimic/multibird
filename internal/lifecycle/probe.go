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

// selection changes which routed networks a profile uses.
type selection struct {
	skip, use []string
}

// probed is the result of a dry run.
type probed struct {
	claims []collision.Claim
	// added are the networks that the profile did not use before this run, and
	// uses now because of selection.use.
	added []string
}

// probe does a dry run of a stopped profile: it connects a daemon without a
// network interface, reads the networks of the profile and saves them as the
// snapshot. It does not change the network of the host.
//
// The caller holds the mark of the profile and calls with or without the lock.
// The lock is free while the daemon connects. After success, the caller has it.
func (m *Manager) probe(ctx context.Context, l *lock, p registry.Profile, login Login, choice selection) (res probed, err error) {
	unit := platform.Unit{Profile: p.Name, Probe: true}
	// Nothing of a removed profile must come back.
	if _, _, err := m.relock(ctx, l, p); err != nil {
		return res, err
	}
	// The daemon must not copy the identity of an old NetBird installation.
	if err := m.ensureConfig(p); err != nil {
		return res, err
	}
	// A probe that an earlier command left behind has old settings.
	if err := m.Service.Stop(ctx, unit); err != nil {
		return res, err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		err = errors.Join(err, m.Service.Stop(ctx, unit))
	}()
	if err := m.Service.Start(ctx, unit); err != nil {
		return res, err
	}
	l.release()
	status, err := m.waitDaemon(ctx, unit)
	if err != nil {
		return res, err
	}
	keyFile, err := m.connect(ctx, p, status, login)
	if err != nil {
		return res, err
	}
	if _, _, err := m.relock(ctx, l, p); err != nil {
		return res, err
	}
	// The server knows the identity now, also if a later step fails.
	if err := m.loggedIn(p.Name, keyFile); err != nil {
		return res, err
	}

	r, err := m.unlockedReading(ctx, l, p, unit)
	if err != nil {
		return res, err
	}
	if login.Owner > 0 {
		if err := m.NetBird.ClaimOwner(ctx, m.Paths.Socket(p.Name), login.Owner); err != nil {
			m.logf("warning: profile %s: status needs root: %v", p.Name, err)
		}
	}
	if res.claims, err = m.snapshot(ctx, p.Name, r); err != nil {
		return res, err
	}
	if len(choice.skip) == 0 && len(choice.use) == 0 {
		return res, nil
	}

	added := notSelected(r.networks, choice.use)
	if err := m.apply(ctx, p.Name, r, choice); err != nil {
		return res, err
	}
	res.added = added
	if r, err = m.unlockedReading(ctx, l, p, unit); err != nil {
		return res, err
	}
	if err := checkSelection(p.Name, r.networks, choice); err != nil {
		return res, err
	}
	res.claims, err = m.snapshot(ctx, p.Name, r)
	return res, err
}

// unlockedReading waits for stable networks of a probe without the lock.
func (m *Manager) unlockedReading(ctx context.Context, l *lock, p registry.Profile, unit platform.Unit) (reading, error) {
	l.release()
	r, err := m.stableReading(ctx, unit, m.Timing.StableTimeout)
	if err != nil {
		return r, err
	}
	if _, _, err = m.relock(ctx, l, p); err != nil {
		return r, err
	}
	// "down" stops the probe too. Nothing must start after it.
	return r, m.stillRuns(ctx, unit)
}

// connect runs "netbird up". It returns the file of the setup key that it used,
// or an empty string. It changes no state of multibird.
func (m *Manager) connect(ctx context.Context, p registry.Profile, status netbird.Status, login Login) (string, error) {
	keyFile := m.Paths.SetupKey(p.Name)
	if _, err := os.Stat(keyFile); errors.Is(err, fs.ErrNotExist) {
		keyFile = ""
	} else if err != nil {
		return "", fmt.Errorf("read the setup key: %w", err)
	}

	canLogin := login.Terminal || keyFile != ""
	noLogin := fmt.Errorf("profile %s: %w, and there is no setup key and no terminal", p.Name, ErrLoginRequired)
	if !canLogin && needsLogin(status.Status) {
		return "", noLogin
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
			return "", ctx.Err()
		case errors.Is(cause, ErrLoginRequired):
			return "", cause
		case errors.Is(cause, context.DeadlineExceeded):
			// The status tells if the user did not log in in time.
			if s, statusErr := d.Status(ctx); statusErr == nil && needsLogin(s.Status) {
				return "", fmt.Errorf("profile %s: %w: no login in %s", p.Name, ErrLoginRequired, m.Timing.LoginTimeout)
			}
			return "", fmt.Errorf("profile %s: netbird up did not end in %s: %w", p.Name, m.Timing.LoginTimeout, err)
		default:
			return "", fmt.Errorf("profile %s: %w", p.Name, err)
		}
	}
	return keyFile, nil
}

// loggedIn records a login and removes the setup key that it used.
func (m *Manager) loggedIn(profile, keyFile string) error {
	if err := m.Store.MarkLoggedIn(profile); err != nil {
		return err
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

// apply changes the routes that the profile uses. NetBird keeps this.
func (m *Manager) apply(ctx context.Context, profile string, r reading, choice selection) error {
	var known []string
	for _, n := range r.networks {
		known = append(known, n.ID)
	}
	slices.Sort(known)
	for _, id := range slices.Concat(choice.skip, choice.use) {
		if !slices.Contains(known, id) {
			return fmt.Errorf("profile %s has no network %q, it has: %s", profile, id, strings.Join(known, ", "))
		}
	}
	d := m.Daemon(profile)
	if len(choice.skip) > 0 {
		if err := d.DeselectNetworks(ctx, choice.skip); err != nil {
			return err
		}
	}
	if len(choice.use) > 0 {
		return d.SelectNetworks(ctx, choice.use)
	}
	return nil
}

// notSelected returns the networks of ids that the profile does not use.
func notSelected(networks []netbird.Network, ids []string) []string {
	var out []string
	for _, n := range networks {
		if !n.Selected && slices.Contains(ids, n.ID) {
			out = append(out, n.ID)
		}
	}
	return out
}

// checkSelection fails if the daemon did not do the change.
func checkSelection(profile string, networks []netbird.Network, choice selection) error {
	for _, n := range networks {
		if n.Selected && slices.Contains(choice.skip, n.ID) {
			return fmt.Errorf("profile %s: the daemon still selects the network %q", profile, n.ID)
		}
		if !n.Selected && slices.Contains(choice.use, n.ID) {
			return fmt.Errorf("profile %s: the daemon does not select the network %q", profile, n.ID)
		}
	}
	return nil
}
