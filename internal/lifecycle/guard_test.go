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
	"time"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// fakeClock only moves when a test moves it.
type fakeClock struct {
	now   time.Time
	waits chan time.Duration
	tick  chan time.Time
}

func (c *fakeClock) Now() time.Time { return c.now }

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.waits <- d
	return c.tick
}

// guarded is a world in which the profiles a and b run, with a guard.
type guarded struct {
	*world
	clock *fakeClock
	g     *Guard
}

func newGuarded(t *testing.T) *guarded {
	t.Helper()
	w := newWorld(t)
	w.mustUp("a")
	w.mustUp("b")
	w.calls, w.log = nil, nil
	clock := &fakeClock{now: time.Now()}
	return &guarded{world: w, clock: clock, g: w.m.NewGuard(clock)}
}

// restartGuard replaces the guard, as a restart of its service does.
func (w *guarded) restartGuard() { w.g = w.m.NewGuard(w.clock) }

// cycle does one read and then lets the time until the next one pass.
func (w *guarded) cycle() {
	w.t.Helper()
	w.clock.now = w.clock.now.Add(w.g.Cycle(w.t.Context()))
	if w.locked {
		w.t.Fatal("the guard holds the lock after a cycle")
	}
}

func (w *guarded) cycles(n int) {
	for range n {
		w.cycle()
	}
}

// serverRoute adds a route on the server of a profile.
func (w *guarded) serverRoute(profile, id, prefix string) {
	n := w.networks[profile]
	n.routes = append(n.routes, netbird.Network{ID: id, Range: prefix, Selected: true})
}

// lan puts the computer into another network, or removes it again.
func (w *guarded) lan(prefix string) (leave func()) {
	claim := collision.Claim{Prefix: netip.MustParsePrefix(prefix), Kind: collision.KindInterface, Interface: "wlan0", Label: "local LAN"}
	w.host = append(w.host, claim)
	return func() {
		w.host = slices.DeleteFunc(w.host, func(c collision.Claim) bool { return c == claim })
	}
}

func (w *guarded) selected(profile, id string) bool {
	w.t.Helper()
	i := slices.IndexFunc(w.networks[profile].routes, func(n netbird.Network) bool { return n.ID == id })
	if i < 0 {
		w.t.Fatalf("profile %s has no route %s", profile, id)
	}
	return w.networks[profile].routes[i].Selected
}

// claimed reports whether the claim and the snapshot of a have a prefix.
func (w *guarded) claimed(prefix string) (claim, snapshot bool) {
	w.t.Helper()
	has := func(n registry.Networks, err error) bool {
		if err != nil {
			w.t.Fatal(err)
		}
		return slices.ContainsFunc(n.Claims, func(c collision.Claim) bool { return c.Prefix.String() == prefix })
	}
	return has(w.m.Store.Claim("a")), has(w.m.Store.Snapshot("a"))
}

func (w *guarded) status(profile string) ProfileStatus {
	w.t.Helper()
	s, err := w.m.Status(w.t.Context(), profile)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *guarded) logged(part string) int {
	n := 0
	for _, line := range w.log {
		if strings.Contains(line, part) {
			n++
		}
	}
	return n
}

// changes are the calls that change something.
func (w *guarded) assertCalls(want ...string) {
	w.t.Helper()
	if !slices.Equal(w.calls, want) {
		w.t.Errorf("calls = %q, want %q", w.calls, want)
	}
}

func TestGuardRemovesANewRouteThatCollides(t *testing.T) {
	w := newGuarded(t)
	w.cycles(2)
	w.assertCalls()

	// 10.1.2.0/24 is the LAN of the host.
	w.serverRoute("a", "office", "10.1.2.0/24")
	w.serverRoute("a", "other", "10.9.0.0/24")
	w.cycle()

	w.assertCalls("deselect a office")
	if w.selected("a", "office") || !w.selected("a", "other") || !w.selected("a", "lan-a") {
		t.Errorf("routes of a = %+v", w.networks["a"].routes)
	}
	if claim, snapshot := w.claimed("10.1.2.0/24"); claim || snapshot {
		t.Errorf("the removed route is in the claim (%v) or the snapshot (%v)", claim, snapshot)
	}
	// The route that does not collide is visible to the gate and to others.
	if claim, snapshot := w.claimed("10.9.0.0/24"); !claim || !snapshot {
		t.Errorf("the new route is missing in the claim (%v) or the snapshot (%v)", claim, snapshot)
	}
	if w.logged("skipped the route office: 10.1.2.0/24 collides with 10.1.2.0/24 (eth0, local LAN)") != 1 {
		t.Errorf("log = %q", w.log)
	}

	s := w.status("a")
	if s.State != StateConnected || len(s.GuardSkipped) != 1 || s.GuardSkipped[0].ID != "office" {
		t.Errorf("status = %+v", s)
	}
	for _, r := range s.Routes {
		if r.SkippedByGuard != (r.ID == "office") {
			t.Errorf("route = %+v", r)
		}
	}

	// Nothing more happens, and the journal does not repeat it.
	w.cycles(5)
	w.assertCalls("deselect a office")
	if w.logged("skipped the route") != 1 {
		t.Errorf("log = %q", w.log)
	}
}

func TestGuardRemovesTheNewerRouteOfTwoProfiles(t *testing.T) {
	// a was added first, so only the age of the routes explains the choice.
	t.Run("the older route stays", func(t *testing.T) {
		w := newGuarded(t)
		w.cycle()
		w.serverRoute("a", "copy", "192.168.72.0/24")
		w.cycle()
		w.assertCalls("deselect a copy")
		if !w.selected("b", "lan-b") {
			t.Error("b lost its older route")
		}
	})
	t.Run("the other way round", func(t *testing.T) {
		w := newGuarded(t)
		w.cycle()
		w.serverRoute("b", "copy", "192.168.71.0/24")
		w.cycle()
		w.assertCalls("deselect b copy")
	})
	t.Run("both at the same time: the profile that was added first", func(t *testing.T) {
		w := newGuarded(t)
		w.serverRoute("a", "new-a", "10.20.0.0/24")
		w.serverRoute("b", "new-b", "10.20.0.0/24")
		w.cycles(3)
		w.assertCalls("deselect b new-b")
	})
	t.Run("the age stays after a restart of the guard", func(t *testing.T) {
		w := newGuarded(t)
		w.serverRoute("b", "first", "10.20.0.0/24")
		w.cycle()
		w.clock.now = w.clock.now.Add(time.Minute)
		w.restartGuard()
		w.serverRoute("a", "later", "10.20.0.0/24")
		w.cycle()
		w.assertCalls("deselect a later")
	})
}

func TestGuardOnlyReportsAnOverlay(t *testing.T) {
	w := newGuarded(t)
	w.cycle()
	leave := w.lan("100.71.0.0/24")
	w.cycles(3)

	w.assertCalls()
	s := w.status("a")
	if len(s.Alerts) != 1 || !strings.Contains(s.Alerts[0], "100.71.0.0/16 collides with 100.71.0.0/24 (wlan0, local LAN)") {
		t.Errorf("alerts = %q", s.Alerts)
	}
	if w.logged("warning: the overlay network") != 1 {
		t.Errorf("log = %q", w.log)
	}
	if b := w.status("b"); len(b.Alerts) != 0 {
		t.Errorf("alerts of b = %q", b.Alerts)
	}

	leave()
	w.cycle()
	if s := w.status("a"); len(s.Alerts) != 0 || w.logged("solved: the overlay network") != 1 {
		t.Errorf("alerts = %q, log = %q", s.Alerts, w.log)
	}
}

func TestGuardDoesNotTouchTheChoiceOfTheUser(t *testing.T) {
	w := newGuarded(t)
	if _, err := w.up("a", UpOptions{SkipRoutes: []string{"lan-a"}}); err != nil {
		t.Fatal(err)
	}
	w.calls = nil
	// Neither with a collision, nor after it.
	leave := w.lan("192.168.71.0/24")
	w.cycles(3)
	leave()
	w.cycles(20)
	w.assertCalls()
	if w.selected("a", "lan-a") {
		t.Error("the guard selected a route that the user skipped")
	}
	if s := w.status("a"); len(s.GuardSkipped) != 0 {
		t.Errorf("status = %+v", s)
	}
}

// The laptop case: the computer moves into a network that a profile routes.
func TestGuardUsesARouteAgainAfterHysteresis(t *testing.T) {
	w := newGuarded(t)
	w.cycle()
	leave := w.lan("192.168.71.0/24")
	w.cycle()
	w.assertCalls("deselect a lan-a")
	w.calls = nil

	leave()
	start := w.clock.now
	// Two clean reads are not enough.
	w.cycles(2)
	w.assertCalls()
	w.cycle()
	w.assertCalls("select a lan-a")
	if waited := w.clock.now.Sub(start); waited < cleanTime || waited > cleanTime+2*guardInterval {
		t.Errorf("the route came back after %s", waited)
	}
	if claim, snapshot := w.claimed("192.168.71.0/24"); !claim || !snapshot {
		t.Errorf("the route is missing in the claim (%v) or the snapshot (%v)", claim, snapshot)
	}
	if s := w.status("a"); len(s.GuardSkipped) != 0 {
		t.Errorf("status = %+v", s)
	}
	if w.logged("uses the route lan-a again") != 1 {
		t.Errorf("log = %q", w.log)
	}

	// After a long time without a problem, the guard forgets it.
	w.clock.now = w.clock.now.Add(flapWindow)
	w.cycle()
	if m, err := w.m.Store.GuardMemory("a"); err != nil || len(m.Routes) != 0 {
		t.Errorf("memory = %+v, %v", m, err)
	}
}

func TestGuardStartsAgainAfterACollisionInTheMeantime(t *testing.T) {
	w := newGuarded(t)
	leave := w.lan("192.168.71.0/24")
	w.cycle()
	leave()
	w.cycles(2)
	back := w.lan("192.168.71.0/24")
	w.cycle()
	back()
	w.calls = nil
	w.cycles(2)
	w.assertCalls()
	w.cycle()
	w.assertCalls("select a lan-a")
}

func TestGuardBacksOffFromARouteThatFlaps(t *testing.T) {
	w := newGuarded(t)
	// away moves into the colliding network and out of it, and returns the
	// time until the route came back.
	away := func() time.Duration {
		leave := w.lan("192.168.71.0/24")
		w.cycle()
		if w.selected("a", "lan-a") {
			t.Fatal("the route is not removed at once")
		}
		leave()
		start := w.clock.now
		for range 200 {
			w.cycle()
			if w.selected("a", "lan-a") {
				return w.clock.now.Sub(start)
			}
		}
		t.Fatal("the route does not come back")
		return 0
	}
	first, second, third := away(), away(), away()
	if second < 2*cleanTime || third < 4*cleanTime || first >= second {
		t.Errorf("waits = %s, %s, %s, want each about twice as long", first, second, third)
	}
	// A move long after the last one starts from the beginning.
	w.clock.now = w.clock.now.Add(flapWindow)
	w.cycle()
	if again := away(); again != first {
		t.Errorf("wait after a long time = %s, want %s", again, first)
	}
}

func TestGuardMemorySurvivesARestart(t *testing.T) {
	w := newGuarded(t)
	leave := w.lan("192.168.71.0/24")
	w.cycle()
	w.restartGuard()
	leave()
	w.calls = nil
	w.cycles(3)
	w.assertCalls("select a lan-a")
}

// At boot, the gate can run before the LAN has an address.
func TestGuardFindsALateLAN(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	if err := w.Stop(t.Context(), platform.Unit{Profile: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(t.Context(), platform.Unit{Profile: "a"}); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{now: time.Now()}
	g := &guarded{world: w, clock: clock, g: w.m.NewGuard(clock)}
	g.lan("192.168.71.0/24")
	w.calls = nil
	g.cycle()
	g.assertCalls("deselect a lan-a")
}

func TestGuardWorksWhileTheDaemonConnects(t *testing.T) {
	// A route with the gateway in it stops the connection of NetBird, so the
	// guard must not wait for "Connected".
	w := newGuarded(t)
	w.cycle()
	w.onStatus = func(_ string, s *netbird.Status) { s.Status, s.FullStatus = netbird.StatusConnecting, nil }
	w.lan("192.168.71.0/24")
	w.cycle()
	w.assertCalls("deselect a lan-a")
	// The claim keeps the overlay network, which the daemon did not tell.
	if claim, _ := w.claimed("100.71.0.0/16"); !claim {
		t.Error("the claim lost the overlay network")
	}
}

func TestGuardWithADaemonThatDoesNotAnswer(t *testing.T) {
	w := newGuarded(t)
	w.cycle()
	w.silent["a"] = true
	w.lan("192.168.71.0/24")
	w.lan("192.168.72.0/24")
	w.cycles(40)
	// The other profile is still guarded.
	w.assertCalls("deselect b lan-b")
	if claim, _ := w.claimed("192.168.71.0/24"); !claim {
		t.Error("the claim of the silent profile changed")
	}
	if w.logged("profile a: cannot read its routes") != 1 {
		t.Errorf("log = %q", w.log)
	}

	w.silent["a"] = false
	w.calls = nil
	w.cycle()
	w.assertCalls("deselect a lan-a")
}

func TestGuardWithADamagedMemory(t *testing.T) {
	w := newGuarded(t)
	path := w.paths.GuardMemory("a")
	if err := registry.WriteFile(path, []byte("{damaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.lan("192.168.71.0/24")
	w.cycles(2)

	w.assertCalls("deselect a lan-a")
	data, err := os.ReadFile(path + ".damaged") //nolint:gosec // G304: a file of the test
	if err != nil || string(data) != "{damaged" {
		t.Errorf("the damaged file = %q, %v", data, err)
	}
	if m, err := w.m.Store.GuardMemory("a"); err != nil || len(m.Removed()) != 1 {
		t.Errorf("memory = %+v, %v", m, err)
	}
	if w.logged("cannot read the memory of the guard") != 1 {
		t.Errorf("log = %q", w.log)
	}
}

func TestGuardRespectsOtherCommands(t *testing.T) {
	t.Run("the lock is busy", func(t *testing.T) {
		w := newGuarded(t)
		w.lan("192.168.71.0/24")
		unlock, err := w.m.Lock(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if next := w.g.Cycle(t.Context()); next != guardFast {
			t.Errorf("next read after %s", next)
		}
		w.assertCalls()
		unlock()
		w.cycle()
		w.assertCalls("deselect a lan-a")
	})
	t.Run("up works on the profile", func(t *testing.T) {
		w := newGuarded(t)
		release, err := w.m.Store.Hold("a")
		if err != nil {
			t.Fatal(err)
		}
		w.lan("192.168.71.0/24")
		w.cycles(2)
		w.assertCalls()
		release()
		w.cycle()
		w.assertCalls("deselect a lan-a")
	})
	t.Run("up of a starting profile", func(t *testing.T) {
		w := newWorld(t)
		clock := &fakeClock{now: time.Now()}
		g := &guarded{world: w, clock: clock, g: w.m.NewGuard(clock)}
		// The guard reads between the start of the unit and the last check.
		var guardCalls []string
		started := false
		w.onStatus = func(string, *netbird.Status) {
			if started || w.state(platform.Unit{Profile: "a"}) != platform.StateActive {
				return
			}
			started = true
			w.networks["a"].routes = append(w.networks["a"].routes, netbird.Network{ID: "late", Range: "10.1.2.0/24", Selected: true})
			before := len(w.calls)
			g.g.Cycle(context.Background())
			guardCalls = slices.Clone(w.calls[before:])
		}
		// "up" finds the collision itself and stops the unit.
		if _, err := w.up("a", UpOptions{}); !errors.Is(err, ErrCollision) {
			t.Fatalf("Up() = %v", err)
		}
		if !started || len(guardCalls) != 0 {
			t.Errorf("the guard ran: %v, calls %q", started, guardCalls)
		}
	})
}

func TestGuardFollowsTheOptionsOfUp(t *testing.T) {
	t.Run("accepted overlap", func(t *testing.T) {
		w := newWorld(t)
		claim := collision.Claim{Prefix: netip.MustParsePrefix("192.168.71.0/24"), Kind: collision.KindInterface, Interface: "wlan0"}
		w.host = append(w.host, claim)
		if _, err := w.up("a", UpOptions{AllowOverlaps: []netip.Prefix{claim.Prefix}}); err != nil {
			t.Fatal(err)
		}
		w.calls = nil
		clock := &fakeClock{now: time.Now()}
		g := &guarded{world: w, clock: clock, g: w.m.NewGuard(clock)}
		g.cycles(3)
		g.assertCalls()
	})
	for _, strict := range []bool{true, false} {
		w := newWorld(t)
		if _, err := w.up("a", UpOptions{Strict: strict}); err != nil {
			t.Fatal(err)
		}
		w.calls = nil
		clock := &fakeClock{now: time.Now()}
		g := &guarded{world: w, clock: clock, g: w.m.NewGuard(clock)}
		g.cycle()
		// A smaller network of the host inside of the route.
		g.lan("192.168.71.128/25")
		g.cycle()
		if removed := !g.selected("a", "lan-a"); removed != strict {
			t.Errorf("strict %v: removed %v", strict, removed)
		}
	}
}

// removedByGuard returns a world in which the guard removed lan-a because of a
// network that the computer is still in.
func removedByGuard(t *testing.T) (w *guarded, leave func()) {
	t.Helper()
	w = newGuarded(t)
	leave = w.lan("192.168.71.0/24")
	w.cycle()
	w.calls, w.log = nil, nil
	return w, leave
}

func (w *guarded) remembered(profile string) []string {
	w.t.Helper()
	m, err := w.m.Store.GuardMemory(profile)
	if err != nil {
		w.t.Fatal(err)
	}
	var ids []string
	for _, r := range m.Removed() {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestUpAndGateWithARemovedRoute(t *testing.T) {
	t.Run("up of a running profile names it", func(t *testing.T) {
		w, _ := removedByGuard(t)
		res, err := w.up("a", UpOptions{})
		if err != nil || len(res.GuardSkipped) != 1 || res.GuardSkipped[0].ID != "lan-a" {
			t.Errorf("Up() = %+v, %v", res.GuardSkipped, err)
		}
	})
	t.Run("up after down starts without it and names it", func(t *testing.T) {
		w, _ := removedByGuard(t)
		if _, err := w.m.Down(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		res, err := w.up("a", UpOptions{})
		if err != nil || len(res.GuardSkipped) != 1 {
			t.Errorf("Up() = %+v, %v", res.GuardSkipped, err)
		}
		if w.selected("a", "lan-a") {
			t.Error("up selected the route")
		}
	})
	t.Run("skip-route makes it the choice of the user", func(t *testing.T) {
		w, leave := removedByGuard(t)
		res, err := w.up("a", UpOptions{SkipRoutes: []string{"lan-a"}})
		if err != nil || len(res.GuardSkipped) != 0 {
			t.Fatalf("Up() = %+v, %v", res.GuardSkipped, err)
		}
		w.calls = nil
		leave()
		w.cycles(10)
		w.assertCalls()
	})
	t.Run("use-route with a collision changes nothing", func(t *testing.T) {
		w, _ := removedByGuard(t)
		if _, err := w.up("a", UpOptions{UseRoutes: []string{"lan-a"}}); !errors.Is(err, ErrCollision) {
			t.Fatalf("Up() = %v", err)
		}
		if got := w.remembered("a"); !slices.Equal(got, []string{"lan-a"}) {
			t.Errorf("memory = %q", got)
		}
	})
	t.Run("use-route with an accepted overlap", func(t *testing.T) {
		w, _ := removedByGuard(t)
		options := UpOptions{UseRoutes: []string{"lan-a"}, AllowOverlaps: []netip.Prefix{netip.MustParsePrefix("192.168.71.0/24")}}
		if _, err := w.up("a", options); err != nil {
			t.Fatal(err)
		}
		if got := w.remembered("a"); len(got) != 0 {
			t.Errorf("memory = %q", got)
		}
		w.calls = nil
		w.cycles(3)
		w.assertCalls()
	})
	t.Run("the gate ignores it in an old snapshot", func(t *testing.T) {
		w, _ := removedByGuard(t)
		// The guard was killed before it could write the snapshot.
		claims := []collision.Claim{{Prefix: netip.MustParsePrefix("192.168.71.0/24"), Kind: collision.KindRouted, Profile: "a", RouteID: "lan-a"}}
		if err := w.m.Store.SaveSnapshot(registry.NewNetworks("a", claims)); err != nil {
			t.Fatal(err)
		}
		if _, err := w.m.Down(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		if err := w.m.Gate(t.Context(), "a"); err != nil {
			t.Fatalf("Gate() = %v", err)
		}
		if w.logged("the guard still skips the route lan-a") != 1 {
			t.Errorf("log = %q", w.log)
		}
	})
	t.Run("check names it", func(t *testing.T) {
		w, _ := removedByGuard(t)
		results, err := w.m.Check(t.Context(), []string{"a"}, CheckOptions{})
		if err != nil || len(results) != 1 || len(results[0].GuardSkipped) != 1 {
			t.Errorf("Check() = %+v, %v", results, err)
		}
	})
	t.Run("purge forgets it, remove keeps it", func(t *testing.T) {
		w, _ := removedByGuard(t)
		if _, err := w.m.Remove(t.Context(), "a", false); err != nil {
			t.Fatal(err)
		}
		if got := w.remembered("a"); len(got) != 1 {
			t.Errorf("memory after remove = %q", got)
		}
		if _, err := w.m.Remove(t.Context(), "a", true); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(w.paths.GuardMemory("a")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("memory after a purge: %v", err)
		}
	})
}

// The first read is at once, not after the first interval.
func TestGuardRun(t *testing.T) {
	w := newGuarded(t)
	w.clock.waits, w.clock.tick = make(chan time.Duration), make(chan time.Time)
	w.lan("192.168.71.0/24")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- w.g.Run(ctx) }()

	if d := <-w.clock.waits; d != guardInterval {
		t.Errorf("wait = %s", d)
	}
	w.assertCalls("deselect a lan-a")
	w.lan("192.168.72.0/24")
	w.clock.tick <- w.clock.now
	<-w.clock.waits
	w.assertCalls("deselect a lan-a", "deselect b lan-b")

	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run() = %v", err)
	}
}
