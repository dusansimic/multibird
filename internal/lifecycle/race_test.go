package lifecycle

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// downDuringUp makes "down a" run just before the n-th time that the lock is
// taken while a daemon of a runs: the other command got the lock first. The
// first lock of a command is not counted, because nothing happened before it.
// ran tells if it ran, and after is the number of calls at that time.
func (w *world) downDuringUp(n int) (ran *bool, after *int) {
	ran, after = new(bool), new(int)
	inner := w.m.Lock
	locks, count := 0, 0
	w.m.Lock = func(ctx context.Context, waiting func()) (func(), error) {
		locks++
		daemon := w.state(platform.Unit{Profile: "a"}) == platform.StateActive ||
			w.state(platform.Unit{Profile: "a", Probe: true}) == platform.StateActive
		if locks > 1 && daemon && !*ran {
			count++
			if count == n {
				*ran = true
				if _, err := w.m.Down(ctx, "a"); err != nil {
					w.t.Error(err)
				}
				*after = len(w.calls)
			}
		}
		return inner(ctx, waiting)
	}
	return ran, after
}

// "up" does not hold the lock all the time. A "down" that wins it must have the
// last word: no claim, no success, nothing starts again, and "up" records
// nothing of its choices.
func TestDownDuringUp(t *testing.T) {
	overlap := UpOptions{AllowOverlaps: []netip.Prefix{prefix("10.55.0.0/16")}}
	for name, tc := range map[string]struct {
		prepare func(*world)
		options UpOptions
		// points is how often a down can win.
		points int
	}{
		"start":               {options: UpOptions{}, points: 3},
		"start with a choice": {options: UpOptions{SkipRoutes: []string{"lan-a"}}, points: 4},
		"start at boot":       {options: UpOptions{Enable: true}, points: 4},
		"start with a route that the guard removed": {
			prepare: func(w *world) {
				w.networks["a"].routes[0].Selected = false
				memory := registry.GuardMemory{Profile: "a", Routes: []registry.GuardRoute{{ID: "lan-a", Removed: true}}}
				if err := w.m.Store.SaveGuardMemory(memory); err != nil {
					w.t.Fatal(err)
				}
			},
			options: UpOptions{UseRoutes: []string{"lan-a"}}, points: 4,
		},
		"running": {prepare: func(w *world) { w.mustUp("a") }, options: UpOptions{}, points: 1},
		"running with a choice": {
			prepare: func(w *world) { w.mustUp("a") }, options: overlap, points: 2,
		},
		"running without a login": {
			prepare: func(w *world) { w.mustUp("a"); w.loggedIn["a"] = false },
			options: UpOptions{Login: Login{Terminal: true}}, points: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			for n := 1; ; n++ {
				w := newWorld(t)
				if tc.prepare != nil {
					tc.prepare(w)
				}
				ran, after := w.downDuringUp(n)
				_, err := w.up("a", tc.options)
				if !*ran {
					if n-1 < tc.points {
						t.Errorf("down could win %d times, want %d", n-1, tc.points)
					}
					return
				}
				if err == nil {
					t.Errorf("point %d: up of a stopped profile worked", n)
				}
				w.assertNothingRuns("a")
				if later := w.calls[*after:]; slices.Contains(later, "start unit a") {
					t.Errorf("point %d: up started the unit again: %q", n, later)
				}
				if _, p, err := w.m.profile("a"); err != nil || len(p.AllowOverlaps) != 0 {
					t.Errorf("point %d: accepted overlaps = %v, %v", n, p.AllowOverlaps, err)
				}
				if tc.options.UseRoutes != nil && len(w.m.guardRemoved("a")) != 1 {
					t.Errorf("point %d: the guard forgot its route", n)
				}
				if w.enabled["a"] {
					t.Errorf("point %d: the profile starts at boot", n)
				}
			}
		})
	}
}

// A unit that the gate does not permit to restart is not one that "down"
// stopped: "up" starts it again.
func TestUpStartsAUnitThatTheGateSkipped(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	unit := platform.Unit{Profile: "a"}
	inner := w.m.Lock
	locks := 0
	w.m.Lock = func(ctx context.Context, waiting func()) (func(), error) {
		if locks++; locks == 2 {
			w.setState(unit, platform.StateInactive)
			if err := w.m.Store.SaveRejection("a", registry.Rejection{Reason: "not now"}); err != nil {
				t.Error(err)
			}
		}
		return inner(ctx, waiting)
	}
	res, err := w.up("a", UpOptions{})
	if err != nil || res.AlreadyRunning || w.state(unit) != platform.StateActive {
		t.Errorf("up = %+v, %v, unit %s, want a new start", res, err, w.state(unit))
	}
}

// stopsAfterState is a unit that stops by itself just after "up" saw that it
// runs for the last time.
type stopsAfterState struct {
	*world
	armed *bool
}

func (s stopsAfterState) State(ctx context.Context, u platform.Unit) (platform.UnitState, error) {
	state, err := s.world.State(ctx, u)
	if *s.armed && !u.Probe {
		*s.armed = false
		s.setState(u, platform.StateInactive)
		if err := s.m.Release(u.Profile, "signal", "killed"); err != nil {
			s.t.Error(err)
		}
	}
	return state, err
}

// The release of a unit takes no lock, so it can run between the check and the
// claim.
func TestUpLeavesNoClaimOfAUnitThatStops(t *testing.T) {
	w := newWorld(t)
	armed := false
	w.m.Service = stopsAfterState{w, &armed}
	inner := w.m.Lock
	w.m.Lock = func(ctx context.Context, waiting func()) (func(), error) {
		// The last lock of "up".
		armed = w.state(platform.Unit{Profile: "a"}) == platform.StateActive
		return inner(ctx, waiting)
	}
	if _, err := w.up("a", UpOptions{}); !errors.Is(err, errUnitStopped) {
		t.Errorf("up = %v, want errUnitStopped", err)
	}
	w.assertNothingRuns("a")
}

// The cleanup after a failed start must not bring a removed profile back.
func TestRemoveWhileUpUsesARouteAgain(t *testing.T) {
	w := newWorld(t)
	w.networks["a"].routes[0].Selected = false
	inner := w.m.Lock
	removed := 0
	w.m.Lock = func(ctx context.Context, waiting func()) (func(), error) {
		w.mu.Lock()
		selected := w.networks["a"].routes[0].Selected
		w.mu.Unlock()
		if selected && removed == 0 {
			removed = -1
			if _, err := w.m.Remove(ctx, "a", true); err != nil {
				t.Error(err)
			}
			removed = len(w.calls)
		}
		return inner(ctx, waiting)
	}
	_, err := w.up("a", UpOptions{UseRoutes: []string{"lan-a"}})
	if err == nil || !strings.Contains(err.Error(), "removed") || removed <= 0 {
		t.Fatalf("up = %v, removed after %d calls", err, removed)
	}
	if _, err := os.Stat(w.paths.ProfileDir("a")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the state directory of the removed profile is back: %v", err)
	}
	if later := w.calls[removed:]; slices.ContainsFunc(later, func(c string) bool { return strings.HasPrefix(c, "start ") }) {
		t.Errorf("calls after the removal: %q", later)
	}
}

// lateDomain resolves a domain route between the last read of the list and the
// read of the routes of the kernel.
type lateDomain struct{ *world }

const lateAddress = "10.1.2.9"

func (l lateDomain) Routes(ctx context.Context, iface string) ([]netip.Prefix, error) {
	out, err := l.world.Routes(ctx, iface)
	if len(out) == 0 {
		return out, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.networks["a"].routes[1].ResolvedIPs = map[string]netbird.IPList{"app.test": {IPs: []string{lateAddress}}}
	return append(out, prefix(lateAddress+"/32")), err
}

// An address of a domain route is a WARN, also if it is new. It is not a network
// that NetBird does not list.
func TestDomainThatResolvesDuringTheCheck(t *testing.T) {
	late := func(t *testing.T) *world {
		w := newWorld(t)
		w.networks["a"].routes = append(w.networks["a"].routes,
			netbird.Network{ID: "app", Range: "invalid Prefix", Domains: []string{"app.test"}, Selected: true})
		w.m.HostNet = lateDomain{w}
		return w
	}
	claimed := func(t *testing.T, w *world) {
		t.Helper()
		claim, err := w.m.Store.Claim("a")
		if err != nil {
			t.Fatal(err)
		}
		var kinds []collision.Kind
		for _, c := range claim.Claims {
			if c.Prefix == prefix(lateAddress+"/32") {
				kinds = append(kinds, c.Kind)
			}
		}
		if !slices.Equal(kinds, []collision.Kind{collision.KindDomain}) {
			t.Errorf("claims of the address = %v, want one of a domain", kinds)
		}
	}

	t.Run("start and check", func(t *testing.T) {
		w := late(t)
		if _, err := w.up("a", UpOptions{}); err != nil {
			t.Fatal(err)
		}
		claimed(t, w)
		// Without its address again, the check sees it come late too.
		w.networks["a"].routes[1].ResolvedIPs = nil
		results, err := w.m.Check(t.Context(), []string{"a"}, CheckOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := reportText(*results[0].Report); !strings.Contains(got, "WARN   "+lateAddress+"/32") {
			t.Errorf("report:\n%s", got)
		}
	})
	t.Run("a choice of a running profile", func(t *testing.T) {
		w := late(t)
		w.m.HostNet = w
		w.mustUp("a")
		w.m.HostNet = lateDomain{w}
		if _, err := w.up("a", UpOptions{AllowOverlaps: []netip.Prefix{prefix("10.55.0.0/16")}}); err != nil {
			t.Fatal(err)
		}
		claimed(t, w)
	})
}
