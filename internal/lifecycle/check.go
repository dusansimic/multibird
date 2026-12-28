package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// The sources of the networks of a check.
const (
	SourceLive     = "live"
	SourceProbe    = "probe"
	SourceSnapshot = "snapshot"
)

// CheckOptions are the choices of one check.
type CheckOptions struct {
	Login
	Strict bool
}

// CheckResult is the check of one profile.
type CheckResult struct {
	Profile string
	// Source tells where the networks of the profile come from.
	Source string
	// Time is the time of a snapshot.
	Time time.Time
	// Report is nil if the networks of the profile are not known.
	Report *collision.Report
	// Err tells why the networks could not be read.
	Err error
	// GuardSkipped are the routes that the guard removed. They are not part of
	// the check.
	GuardSkipped []registry.GuardRoute
}

// Check compares the named profiles, or all profiles, with the host and with
// each other. It starts no profile.
//
// The networks of a profile that runs come from its daemon. A stopped profile
// gets a dry run, also if it has a snapshot: a server can change the routes at
// any time, and the dry run changes nothing on the host. The snapshot is only
// used if the dry run fails.
//
// The error is ErrCollision if a profile has a blocking finding, joined with the
// errors of the results.
func (m *Manager) Check(ctx context.Context, names []string, o CheckOptions) ([]CheckResult, error) {
	l := &lock{m: m}
	if err := l.acquire(ctx); err != nil {
		return nil, err
	}
	defer l.release()

	reg, err := m.Store.Load()
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		names = reg.Names()
	}
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	profiles := make([]registry.Profile, 0, len(names))
	for _, name := range names {
		p, err := reg.Get(name)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, p)
	}
	if len(profiles) == 0 {
		return nil, nil
	}
	if err := m.checkHost(ctx); err != nil {
		return nil, err
	}

	results := make([]CheckResult, len(profiles))
	claims := map[string][]collision.Claim{}
	for i, p := range profiles {
		release, err := m.hold(ctx, l, p.Name)
		if err != nil {
			return nil, err
		}
		results[i] = CheckResult{Profile: p.Name, GuardSkipped: m.guardRemoved(p.Name)}
		c, err := m.currentClaims(ctx, l, p, o.Login, &results[i])
		release()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		results[i].Err = err
		if c != nil {
			claims[p.Name] = c
		}
	}
	// The lock was free during the reads.
	if err := l.acquire(ctx); err != nil {
		return nil, err
	}
	if reg, err = m.Store.Load(); err != nil {
		return nil, err
	}

	var errs []error
	found := false
	for i, p := range profiles {
		if results[i].Err != nil {
			errs = append(errs, results[i].Err)
		}
		own, ok := claims[p.Name]
		if !ok {
			continue
		}
		others, err := m.otherClaims(reg, p.Name)
		if err != nil {
			return nil, err
		}
		// Prefer what this check just read to the files.
		others = slices.DeleteFunc(others, func(c collision.Claim) bool { return claims[c.Profile] != nil })
		for _, other := range results {
			if other.Profile != p.Name {
				o, err := reg.Get(other.Profile)
				if errors.Is(err, registry.ErrNotFound) {
					continue
				}
				if err != nil {
					return nil, err
				}
				others = append(others, markStopped(unaccepted(o, claims[other.Profile]), other.Source != SourceLive)...)
			}
		}
		report, err := m.compare(ctx, p, own, others, collision.Options{Strict: o.Strict})
		if err != nil {
			return nil, err
		}
		results[i].Report = &report
		found = found || blocked(report)
	}
	if found {
		errs = append(errs, ErrCollision)
	}
	return results, errors.Join(errs...)
}

// currentClaims returns the claims of a profile. It can return both claims from
// a snapshot and the error that made the snapshot necessary.
func (m *Manager) currentClaims(ctx context.Context, l *lock, p registry.Profile, login Login, res *CheckResult) ([]collision.Claim, error) {
	unit := platform.Unit{Profile: p.Name}
	// The profile can be gone after the wait for its mark.
	if _, _, err := m.relock(ctx, l, p); err != nil {
		return nil, err
	}
	state, err := m.Service.State(ctx, unit)
	if err != nil {
		return nil, err
	}

	var claims []collision.Claim
	if running(state) {
		res.Source = SourceLive
		claims, err = m.liveClaims(ctx, l, p)
	} else {
		res.Source = SourceProbe
		var dry probed
		dry, err = m.probe(ctx, l, p, login, selection{})
		claims = dry.claims
	}
	if err == nil {
		return claims, nil
	}

	snapshot, snapshotErr := m.Store.Snapshot(p.Name)
	if errors.Is(snapshotErr, fs.ErrNotExist) {
		res.Source = ""
		return nil, fmt.Errorf("check profile %s: %w", p.Name, err)
	}
	if snapshotErr != nil {
		return nil, errors.Join(err, snapshotErr)
	}
	res.Source, res.Time = SourceSnapshot, snapshot.Time
	return snapshot.Claims, fmt.Errorf("check profile %s, using an old snapshot: %w", p.Name, err)
}

func (m *Manager) liveClaims(ctx context.Context, l *lock, p registry.Profile) ([]collision.Claim, error) {
	unit := platform.Unit{Profile: p.Name}
	// The unit can restart, and its gate takes the lock.
	l.release()
	if _, err := m.waitDaemon(ctx, unit); err != nil {
		return nil, err
	}
	r, err := m.stableReading(ctx, unit, m.Timing.StableTimeout)
	if err != nil {
		return nil, err
	}
	if _, _, err := m.relock(ctx, l, p); err != nil {
		return nil, err
	}
	// A stopped unit has no routes, and its snapshot must not lose any.
	if err := m.stillRuns(ctx, unit); err != nil {
		return nil, err
	}
	claims, err := m.claims(ctx, p.Name, r)
	if err != nil {
		return nil, err
	}
	if claims, err = m.withHidden(ctx, p, r, claims); err != nil {
		return nil, err
	}
	return claims, m.Store.SaveSnapshot(registry.NewNetworks(p.Name, claims))
}
