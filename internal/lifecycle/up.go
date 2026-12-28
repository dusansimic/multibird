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
	// SkipRoutes are network IDs that the profile must not use, and UseRoutes
	// are IDs that it must use again.
	SkipRoutes, UseRoutes []string
	// Enable makes the profile start at boot, after a successful start.
	Enable bool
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
	// AlreadyRunning is true if the profile ran and Up did not start it.
	AlreadyRunning bool
	// Changed is true if Up changed the routes of a profile that ran.
	Changed bool
	// Status is the state of the daemon of a profile that runs.
	Status netbird.Status
	// GuardSkipped are the routes that the guard still holds back.
	GuardSkipped []registry.GuardRoute
}

// Up starts a profile: a dry run, the check, and then the start. A profile with
// a collision does not start, and the network of the host does not change. After
// a failure, nothing that this call started runs. A profile that runs already
// only gets the changes of its routes.
func (m *Manager) Up(ctx context.Context, name string, o UpOptions) (UpResult, error) {
	res, err := m.up(ctx, name, o)
	if err == nil {
		res.GuardSkipped = m.guardRemoved(name)
		if guardErr := m.EnsureGuard(ctx); guardErr != nil {
			m.logf("warning: the guard does not run: %v", guardErr)
		}
	}
	// A failure here does not stop the profile.
	if err == nil && o.Enable {
		err = m.enableRunning(ctx, name)
	}
	return res, err
}

func (m *Manager) up(ctx context.Context, name string, o UpOptions) (res UpResult, err error) {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return res, err
	}
	defer l.release()

	_, p, err := m.profile(name)
	if err != nil {
		return res, err
	}
	res.Profile = p
	unit := platform.Unit{Profile: name}

	// The guard leaves the profile alone until this command ends, and other
	// commands wait.
	release, err := m.hold(ctx, l, name)
	if err != nil {
		return res, err
	}
	defer release()
	// The wait can have changed everything.
	if _, p, err = m.profile(name); err != nil {
		return res, err
	}

	state, err := m.Service.State(ctx, unit)
	if err != nil {
		return res, err
	}
	if running(state) {
		// The unit can restart, and its gate takes the lock.
		l.release()
		status, keep, statusErr := m.runningStatus(ctx, unit, o.Terminal)
		if _, p, err = m.relock(ctx, l, p); err != nil {
			return res, errors.Join(statusErr, err)
		}
		if state, err = m.Service.State(ctx, unit); err != nil {
			return res, errors.Join(statusErr, err)
		}
		// A gate that does not permit a restart writes a rejection, and a crash
		// leaves a failed unit. Without them, another command or the user
		// stopped the unit, and it stays stopped.
		if _, rejected := m.Store.Rejection(name); state.Active == platform.StateInactive && errors.Is(rejected, fs.ErrNotExist) {
			return res, fmt.Errorf("profile %s was stopped while multibird up worked on it: it stays stopped", name)
		}
		// A unit that the gate did not permit to restart gets a new start.
		if running(state) {
			if statusErr != nil || keep {
				res.AlreadyRunning, res.Status = keep, status
				if statusErr == nil && len(o.SkipRoutes)+len(o.UseRoutes)+len(o.AllowOverlaps) > 0 {
					statusErr = m.reselect(ctx, l, p, o, &res)
				}
				return res, statusErr
			}
			m.logf("profile %s runs, but its status is %q: stopping it for a new check", name, status.Status)
			if err := m.Service.Stop(ctx, unit); err != nil {
				return res, err
			}
		}
	}

	if !running(state) {
		if err := m.cleanAfterCrash(ctx, name); err != nil {
			return res, err
		}
	}
	if state.Active == platform.StateInactive {
		if err := m.interfaceIsFree(ctx, p); err != nil {
			return res, err
		}
	}

	if err := m.checkHost(ctx); err != nil {
		return res, err
	}
	dry, err := m.probe(ctx, l, p, o.Login, selection{skip: o.SkipRoutes, use: o.UseRoutes})
	// A failed start must not leave a route selected: the next start, also at
	// boot, would have it.
	defer func() {
		if err == nil || len(dry.added) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if lockErr := l.acquire(ctx); lockErr != nil {
			err = errors.Join(err, lockErr)
			return
		}
		if _, restoreErr := m.probe(ctx, l, p, o.Login, selection{skip: dry.added}); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("profile %s still uses the networks %s: %w", name, strings.Join(dry.added, ", "), restoreErr))
		}
	}()
	if err != nil {
		return res, err
	}
	// The lock was free during the login.
	reg, p, err := m.relock(ctx, l, p)
	if err != nil {
		return res, err
	}
	// The user chose these routes, so the guard must not change them back.
	if err := m.forgetRoutes(name, o.SkipRoutes); err != nil {
		return res, err
	}
	claims := dry.claims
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
	// NetBird can install more than its list shows.
	if live, err = m.withHidden(ctx, p, r, live); err != nil {
		return res, err
	}

	// The networks can differ from the dry run, and another profile can have
	// started in the meantime.
	if reg, p, err = m.relock(ctx, l, p); err != nil {
		return res, err
	}
	// "down" can have stopped the unit.
	if err := m.stillRuns(ctx, unit); err != nil {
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
		final.Starting, final.Stopped = true, true
		res.Report = &final
		// The gate needs these networks at the next start of the unit.
		return res, errors.Join(
			fmt.Errorf("profile %s: %w after the start, stopped it again", name, ErrCollision),
			m.Store.SaveSnapshot(registry.NewNetworks(name, live)),
		)
	}
	if err := m.forgetRoutes(name, o.UseRoutes); err != nil {
		return res, err
	}
	networks := registry.NewNetworks(name, live)
	claim := networks
	claim.Strict = o.Strict
	return res, errors.Join(m.saveClaim(ctx, claim), m.Store.SaveSnapshot(networks))
}

// reselect changes the routes of a profile that runs. A route that the profile
// uses again is checked before the daemon installs it.
func (m *Manager) reselect(ctx context.Context, l *lock, p registry.Profile, o UpOptions, res *UpResult) error {
	choice := selection{skip: o.SkipRoutes, use: o.UseRoutes}
	unit := platform.Unit{Profile: p.Name}
	var reg *registry.Registry
	var others []collision.Claim
	// read waits for stable networks without the lock.
	read := func() (r reading, err error) {
		l.release()
		if r, err = m.stableReading(ctx, unit, m.Timing.ConnectTimeout); err != nil {
			return r, err
		}
		if reg, p, err = m.relock(ctx, l, p); err != nil {
			return r, err
		}
		if err = m.stillRuns(ctx, unit); err != nil {
			return r, err
		}
		others, err = m.otherClaims(reg, p.Name)
		return r, err
	}
	r, err := read()
	if err != nil {
		return err
	}
	options := collision.Options{Strict: o.Strict, AllowOverlaps: o.AllowOverlaps}
	// blockedUse reports whether a route that comes back collides. Other
	// routes are already installed, and --skip-route must work for them.
	blockedUse := func(r reading) (bool, error) {
		claims, err := m.claims(ctx, p.Name, r)
		if err != nil {
			return false, err
		}
		report, err := m.compare(ctx, p, claims, others, options)
		if err != nil {
			return false, err
		}
		found := slices.ContainsFunc(report.Findings, func(f collision.Finding) bool {
			return f.Severity == collision.Block && slices.Contains(choice.use, f.Candidate.RouteID)
		})
		if found {
			res.Report = &report
		}
		return found, nil
	}

	wanted := reading{status: r.status, networks: slices.Clone(r.networks)}
	for i, n := range wanted.networks {
		if slices.Contains(choice.use, n.ID) {
			wanted.networks[i].Selected = true
		}
		if slices.Contains(choice.skip, n.ID) {
			wanted.networks[i].Selected = false
		}
	}
	notChanged := fmt.Errorf("profile %s: %w: the routes of the profile are not changed", p.Name, ErrCollision)
	if found, err := blockedUse(wanted); err != nil {
		return err
	} else if found {
		return notChanged
	}

	added := notSelected(r.networks, choice.use)
	if err := m.apply(ctx, p.Name, r, choice); err != nil {
		return err
	}
	if r, err = read(); err != nil {
		return err
	}
	if err := checkSelection(p.Name, r.networks, choice); err != nil {
		return err
	}
	// The addresses of a domain are known only after the route is selected.
	if found, err := blockedUse(r); err != nil {
		return err
	} else if found {
		if err := m.Daemon(p.Name).DeselectNetworks(ctx, added); err != nil {
			return errors.Join(notChanged, err)
		}
		return notChanged
	}

	allowed := appendNew(p.AllowOverlaps, o.AllowOverlaps)
	overlapsChanged := len(allowed) != len(p.AllowOverlaps)
	if overlapsChanged {
		p.AllowOverlaps = allowed
		if err := reg.Set(p); err != nil {
			return err
		}
		if err := m.Store.Save(reg); err != nil {
			return err
		}
	}
	claims, err := m.claims(ctx, p.Name, r)
	if err != nil {
		return err
	}
	if claims, err = m.withHidden(ctx, p, r, claims); err != nil {
		return err
	}
	if err := m.forgetRoutes(p.Name, slices.Concat(choice.skip, choice.use)); err != nil {
		return err
	}
	res.Changed = overlapsChanged || len(choice.skip)+len(choice.use) > 0
	networks := registry.NewNetworks(p.Name, claims)
	claim := networks
	// A claim that is missing or damaged does not say more than this call.
	old, _ := m.Store.Claim(p.Name)
	claim.Strict = o.Strict || old.Strict
	return errors.Join(m.saveClaim(ctx, claim), m.Store.SaveSnapshot(networks))
}

// errUnitStopped means that a unit stopped while a command worked on it.
var errUnitStopped = errors.New("its unit does not run any more")

// saveClaim writes the claim of a unit that must run. A unit can stop by itself
// at any time, and its release takes no lock. So the state is read after the
// write: the claim of a unit that does not run is removed here, and a later
// stop removes it itself.
func (m *Manager) saveClaim(ctx context.Context, claim registry.Networks) error {
	if err := m.Store.SaveClaim(claim); err != nil {
		return err
	}
	state, err := m.Service.State(ctx, platform.Unit{Profile: claim.Profile})
	if err != nil || running(state) {
		return err
	}
	return errors.Join(
		fmt.Errorf("profile %s: %w: see journalctl -u 'multibird@%s'", claim.Profile, errUnitStopped, claim.Profile),
		m.Store.RemoveClaim(claim.Profile),
	)
}

// interfaceIsFree fails if the interface of a stopped profile exists. It can
// belong to another NetBird setup of the user, which the new daemon would break.
func (m *Manager) interfaceIsFree(ctx context.Context, p registry.Profile) error {
	exists, err := m.HostNet.HasInterface(ctx, p.Interface())
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("profile %s: the interface %s exists already, and multibird did not start it. Stop the program that uses it, or use another profile name (sudo multibird doctor shows more)", p.Name, p.Interface())
	}
	return nil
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
