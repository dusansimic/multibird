package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strings"

	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// ensureConfig writes the NetBird profile of a profile that has none, so that
// its daemon makes a new identity and does not copy an old one.
func (m *Manager) ensureConfig(p registry.Profile) error {
	_, err := os.Stat(m.Paths.Config(p.Name))
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	data, err := netbird.NewConfig(p.Interface(), p.Port(), p.ManagementURL)
	if err != nil {
		return fmt.Errorf("profile %s: %w", p.Name, err)
	}
	if err := m.makeStateDir(p.Name); err != nil {
		return err
	}
	return registry.WriteFile(m.Paths.Config(p.Name), data, 0o600)
}

// config reads the NetBird profile of a profile. ok is false if there is none.
func (m *Manager) config(name string) (c netbird.Config, ok bool, err error) {
	data, err := os.ReadFile(m.Paths.Config(name))
	if errors.Is(err, fs.ErrNotExist) {
		return c, false, nil
	}
	if err != nil {
		return c, false, fmt.Errorf("profile %s: %w", name, err)
	}
	c, err = netbird.ParseConfig(data)
	if err != nil {
		return c, false, fmt.Errorf("profile %s: %w", name, err)
	}
	return c, true, nil
}

// makeStateDir makes the state directory of a profile. Other users can list the
// profiles, but not read the state of one.
func (m *Manager) makeStateDir(name string) error {
	if err := registry.MkdirAll(m.Paths.ProfilesDir(), 0o755); err != nil {
		return err
	}
	if err := registry.MkdirAll(m.Paths.ProfileDir(name), 0o700); err != nil {
		return err
	}
	return os.Chmod(m.Paths.ProfileDir(name), 0o700) //nolint:gosec // G302: a directory
}

// AddOptions are the settings of a new profile.
type AddOptions struct {
	// ManagementURL can be empty: the NetBird cloud.
	ManagementURL string
	// SetupKey can be nil.
	SetupKey []byte
	// ReuseState takes the identity of a removed profile with the same name.
	ReuseState bool
}

// Add registers a profile without a start.
func (m *Manager) Add(ctx context.Context, name string, o AddOptions) (registry.Profile, error) {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return registry.Profile{}, err
	}
	defer l.release()

	reg, err := m.Store.Load()
	if err != nil {
		return registry.Profile{}, err
	}
	p, err := reg.Add(name, o.ManagementURL)
	if err != nil {
		return p, err
	}
	// The private key of a removed profile must not go to a new one without a
	// request: it is the identity on another server, or of another network.
	old, err := m.Store.HasState(name)
	switch {
	case err != nil:
		return p, err
	case old && !o.ReuseState:
		return p, fmt.Errorf("the state of a removed profile %s is at %s. To use its identity again, with no new login: multibird add %s --reuse-state. To delete it: multibird remove %s --purge",
			name, m.Paths.ProfileDir(name), name, name)
	case !old && o.ReuseState:
		return p, fmt.Errorf("there is no state of a removed profile %s to use again", name)
	case old:
		c, ok, err := m.config(name)
		if err != nil {
			return p, err
		}
		if ok && c.ManagementURL != "" {
			if o.ManagementURL != "" && !sameServer(o.ManagementURL, c.ManagementURL) {
				return p, fmt.Errorf("the identity of profile %s is of the server %s, not of %s", name, c.ManagementURL, o.ManagementURL)
			}
			p.ManagementURL = c.ManagementURL
			if err := reg.Set(p); err != nil {
				return p, err
			}
		}
	}

	// A new identity has no routes that the guard removed, and nothing of a
	// profile that never started.
	if !old {
		if err := errors.Join(m.Store.RemoveGuardMemory(name), m.Store.PurgeState(name)); err != nil {
			return p, err
		}
	}
	if err := m.ensureConfig(p); err != nil {
		return p, err
	}
	if o.SetupKey != nil {
		if err := registry.WriteFile(m.Paths.SetupKey(name), o.SetupKey, 0o600); err != nil {
			return p, err
		}
	}
	return p, m.Store.Save(reg)
}

// sameServer compares two management URLs. NetBird adds the port if a URL has
// none.
func sameServer(a, b string) bool {
	normal := func(s string) string {
		u, err := url.Parse(s)
		if err != nil {
			return s
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		return u.Scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port + strings.TrimSuffix(u.Path, "/")
	}
	return normal(a) == normal(b)
}

// SetOptions are the changes of a profile.
type SetOptions struct {
	// ManagementURL is nil for no change. Empty is the NetBird cloud.
	ManagementURL *string
	// SetupKey is nil for no change.
	SetupKey []byte
}

// Set changes a profile that does not run. The server can only change before
// the first login: after it, the identity of the profile belongs to a server.
func (m *Manager) Set(ctx context.Context, name string, o SetOptions) error {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return err
	}
	defer l.release()

	reg, p, err := m.profile(name)
	if err != nil {
		return err
	}
	state, err := m.Service.State(ctx, platform.Unit{Profile: name})
	if err != nil {
		return err
	}
	if running(state) {
		return fmt.Errorf("profile %s runs: stop it first with multibird down %s", name, name)
	}
	// A start that runs uses the settings.
	held, err := m.Store.Held(name)
	if err != nil {
		return err
	}
	if held {
		return fmt.Errorf("another multibird command works on profile %s: try again when it ends", name)
	}
	if err := m.makeStateDir(name); err != nil {
		return err
	}

	if o.ManagementURL != nil && !sameServer(*o.ManagementURL, p.ManagementURL) {
		loggedIn, err := m.Store.LoggedIn(name)
		if err != nil {
			return err
		}
		if loggedIn {
			return fmt.Errorf("profile %s logged in before, so its identity belongs to its server. For another server: multibird remove %s --purge, then multibird add", name, name)
		}
		// The daemon of a failed login saved the old server. It has no identity
		// that a server knows.
		if err := os.Remove(m.Paths.Config(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("profile %s: %w", name, err)
		}
		p.ManagementURL = *o.ManagementURL
		if err := reg.Set(p); err != nil {
			return err
		}
		if err := m.Store.Save(reg); err != nil {
			return err
		}
	}
	if err := m.ensureConfig(p); err != nil {
		return err
	}
	if o.SetupKey != nil {
		return registry.WriteFile(m.Paths.SetupKey(name), o.SetupKey, 0o600)
	}
	return nil
}

// ImportResult describes what Import did.
type ImportResult struct {
	Profile registry.Profile
	Source  netbird.StoredProfile
}

// Import copies a profile of the normal NetBird service into a new profile. The
// identity stays, so there is no new login. It changes no file of the normal
// service.
func (m *Manager) Import(ctx context.Context, handle, as string) (res ImportResult, err error) {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return res, err
	}
	defer l.release()

	stateDir := m.Paths.NormalStateDir()
	profiles, err := netbird.StoredProfiles(stateDir)
	if err != nil {
		return res, err
	}
	if res.Source, err = netbird.FindProfile(profiles, handle); err != nil {
		return res, err
	}
	name := as
	if name == "" {
		name = res.Source.Name
		if err := registry.ValidateName(name); err != nil {
			return res, fmt.Errorf("give the profile another name with --as: %w", err)
		}
	}

	data, err := os.ReadFile(res.Source.Path)
	if err != nil {
		return res, fmt.Errorf("read the NetBird profile: %w", err)
	}
	source, err := netbird.ParseConfig(data)
	if err != nil {
		return res, err
	}
	if source.PrivateKey == "" {
		return res, fmt.Errorf("the NetBird profile %s has no key: use multibird add", res.Source)
	}
	if source.DisableAutoConnect {
		return res, fmt.Errorf("the NetBird profile %s does not connect by itself, so it would not connect as a multibird profile. Run \"netbird up --disable-auto-connect=false\" with it, then import it", res.Source)
	}
	if err := m.checkNotInUse(ctx, res.Source); err != nil {
		return res, err
	}

	reg, err := m.Store.Load()
	if err != nil {
		return res, err
	}
	// Two daemons with one key take the connections from each other.
	for _, other := range reg.Names() {
		c, ok, err := m.config(other)
		if err != nil {
			return res, err
		}
		if ok && c.PrivateKey == source.PrivateKey {
			return res, fmt.Errorf("the NetBird profile %s is already the profile %s", res.Source, other)
		}
	}
	if res.Profile, err = reg.Add(name, source.ManagementURL); err != nil {
		return res, err
	}
	old, err := m.Store.HasState(name)
	if err != nil {
		return res, err
	}
	if old {
		return res, fmt.Errorf("the state of a removed profile %s is at %s: use another name with --as, or delete it with multibird remove %s --purge", name, m.Paths.ProfileDir(name), name)
	}

	config, err := netbird.RewriteConfig(data, res.Profile.Interface(), res.Profile.Port())
	if err != nil {
		return res, err
	}
	if err := m.makeStateDir(name); err != nil {
		return res, err
	}
	if err := registry.WriteFile(m.Paths.Config(name), config, 0o600); err != nil {
		return res, err
	}
	if err := m.Store.MarkLoggedIn(name); err != nil {
		return res, err
	}
	return res, m.Store.Save(reg)
}

// checkNotInUse fails if the normal service uses the profile now, or would use
// it after its next start. The daemon connects its active profile at each start,
// also after "netbird down".
func (m *Manager) checkNotInUse(ctx context.Context, source netbird.StoredProfile) error {
	active, err := netbird.ActiveProfile(m.Paths.NormalStateDir())
	if err != nil {
		return err
	}
	if active != source.ID {
		return nil
	}
	state, err := m.System.NormalService(ctx)
	if err != nil {
		return err
	}
	var why string
	switch {
	case running(state):
		why = "runs"
	case state.Enabled:
		why = "starts at boot"
	default:
		return nil
	}
	return fmt.Errorf("%s is the active profile of the normal NetBird service, which %s. Two clients cannot use one key. Either select another profile there (netbird profile select <other>), or stop the service (sudo systemctl disable --now netbird), then import it", source, why)
}

// RemoveResult describes what Remove did.
type RemoveResult struct {
	// Registered is false if only the state of a removed profile was deleted.
	Registered bool
	WasRunning bool
	// StateKept is the directory with the identity, if it stays.
	StateKept string
}

// Remove stops a profile and removes it from the registry. With purge, it also
// deletes its state directory with the private key.
func (m *Manager) Remove(ctx context.Context, name string, purge bool) (res RemoveResult, err error) {
	if err := registry.ValidateName(name); err != nil {
		return res, err
	}
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return res, err
	}
	defer l.release()

	// Check the state directory before anything changes.
	hasState, stateErr := m.Store.HasState(name)
	if purge && stateErr != nil {
		return res, stateErr
	}
	reg, _, err := m.profile(name)
	if errors.Is(err, registry.ErrNotFound) {
		switch {
		case hasState && purge:
			return res, m.Store.PurgeState(name)
		case hasState:
			return res, fmt.Errorf("%w: only its state is left at %s, delete it with --purge", err, m.Paths.ProfileDir(name))
		}
	}
	if err != nil {
		return res, err
	}
	res.Registered = true

	if err := m.disableUnit(ctx, name); err != nil {
		return res, err
	}
	if res.WasRunning, err = m.stop(ctx, name); err != nil {
		return res, err
	}
	if err := m.Store.RemoveSnapshot(name); err != nil {
		return res, err
	}
	if err := reg.Remove(name); err != nil {
		return res, err
	}
	if err := m.Store.Save(reg); err != nil {
		return res, err
	}
	// Without an identity, the directory has nothing to keep.
	if purge || (!hasState && stateErr == nil) {
		return res, m.Store.PurgeState(name)
	}
	if hasState {
		res.StateKept = m.Paths.ProfileDir(name)
	}
	return res, nil
}
