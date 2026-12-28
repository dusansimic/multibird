package lifecycle

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
)

var lanA = netip.MustParsePrefix("192.168.71.0/24")

// lan is a LAN of the host that is equal to the routed network of a.
func lan() collision.Claim {
	return collision.Claim{Prefix: lanA, Kind: collision.KindInterface, Interface: "enp5s0", Label: "local LAN"}
}

func routed(claims []collision.Claim) []string {
	var ids []string
	for _, c := range claims {
		if c.Kind == collision.KindRouted {
			ids = append(ids, c.RouteID)
		}
	}
	return ids
}

// assertRoutes checks the routes of a in the snapshot, which the gate reads at
// boot, and in the claim of a running profile.
func (w *world) assertRoutes(claimed bool, want ...string) {
	w.t.Helper()
	snapshot, err := w.m.Store.Snapshot("a")
	if err != nil {
		w.t.Fatal(err)
	}
	if got := routed(snapshot.Claims); !slices.Equal(got, want) {
		w.t.Errorf("routes in the snapshot = %v, want %v", got, want)
	}
	if !claimed {
		return
	}
	claim, err := w.m.Store.Claim("a")
	if err != nil {
		w.t.Fatal(err)
	}
	if got := routed(claim.Claims); !slices.Equal(got, want) {
		w.t.Errorf("routes in the claim = %v, want %v", got, want)
	}
}

func TestUpChangesTheRoutesOfARunningProfile(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	w.calls = nil

	res, err := w.up("a", UpOptions{SkipRoutes: []string{"lan-a"}})
	if err != nil || !res.AlreadyRunning || !res.Changed {
		t.Fatalf("Up() = %+v, %v", res, err)
	}
	if !slices.Equal(w.calls, []string{"deselect a lan-a"}) {
		t.Errorf("calls = %q, want only the deselection: the profile must not restart", w.calls)
	}
	w.assertRoutes(true)

	w.calls = nil
	if _, err := w.up("a", UpOptions{UseRoutes: []string{"lan-a"}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.calls, []string{"select a lan-a"}) {
		t.Errorf("calls = %q", w.calls)
	}
	w.assertRoutes(true, "lan-a")

	if _, err := w.up("a", UpOptions{SkipRoutes: []string{"nope"}}); err == nil || !strings.Contains(err.Error(), "lan-a") {
		t.Errorf("unknown route: %v, want an error with the known ones", err)
	}
}

func TestUpDoesNotUseACollidingRouteOfARunningProfile(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	if _, err := w.up("a", UpOptions{SkipRoutes: []string{"lan-a"}}); err != nil {
		t.Fatal(err)
	}
	w.host = append(w.host, lan())
	w.calls = nil

	res, err := w.up("a", UpOptions{UseRoutes: []string{"lan-a"}})
	if !errors.Is(err, ErrCollision) || res.Report == nil {
		t.Fatalf("Up() = %+v, %v, want a collision with its report", res, err)
	}
	// The daemon must never install the route.
	if len(w.calls) != 0 {
		t.Errorf("calls = %q, want none", w.calls)
	}
	w.assertRoutes(true)

	if _, err := w.up("a", UpOptions{UseRoutes: []string{"lan-a"}, AllowOverlaps: []netip.Prefix{lanA}}); err != nil {
		t.Fatalf("with --allow-overlap: %v", err)
	}
	if got := w.registry("a"); !slices.Equal(got, []netip.Prefix{lanA}) {
		t.Errorf("accepted overlaps = %v", got)
	}
}

// A LAN that appeared after the start must not stop the removal of the route
// that collides with it.
func TestUpSkipsARouteThatCollidesNow(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	w.host = append(w.host, lan())
	if _, err := w.up("a", UpOptions{SkipRoutes: []string{"lan-a"}}); err != nil {
		t.Fatal(err)
	}
	w.assertRoutes(true)
}

// A failed start must not leave the route selected: the start at boot would
// have it.
func TestUpRestoresTheSelectionAfterACollision(t *testing.T) {
	w := newWorld(t)
	w.networks["a"].routes[0].Selected = false
	w.host = append(w.host, lan())

	_, err := w.up("a", UpOptions{UseRoutes: []string{"lan-a"}})
	if !errors.Is(err, ErrCollision) {
		t.Fatalf("Up() = %v, want ErrCollision", err)
	}
	if w.networks["a"].routes[0].Selected {
		t.Error("the route is still selected")
	}
	w.assertRoutes(false)
	w.assertNothingRuns("a")
}

func TestUpEnable(t *testing.T) {
	w := newWorld(t)
	w.host = append(w.host, lan())
	if _, err := w.up("a", UpOptions{Enable: true}); !errors.Is(err, ErrCollision) {
		t.Fatal(err)
	}
	if w.enabled["a"] {
		t.Error("a profile that did not start starts at boot")
	}
	if _, err := w.up("a", UpOptions{Enable: true, SkipRoutes: []string{"lan-a"}}); err != nil {
		t.Fatal(err)
	}
	if !w.enabled["a"] {
		t.Error("the profile does not start at boot")
	}
	// Also for a profile that runs already.
	w.mustUp("b")
	if _, err := w.up("b", UpOptions{Enable: true}); err != nil || !w.enabled["b"] {
		t.Errorf("Up(b, enable) = %v, enabled %v", err, w.enabled["b"])
	}
	if err := w.m.Disable(t.Context(), "b"); err != nil || w.enabled["b"] {
		t.Errorf("Disable(b) = %v, enabled %v", err, w.enabled["b"])
	}
	if w.state(platform.Unit{Profile: "b"}) != platform.StateActive {
		t.Error("Disable stopped the profile")
	}
}

// At boot nobody sees a unit that hangs, and systemd would fail a gate that
// runs into the start timeout.
func TestGateDoesNotWaitForEver(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	if _, err := w.m.Down(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	w.lockBusy = true
	start := time.Now()
	err := w.m.Gate(t.Context(), "a")
	if err == nil || errors.Is(err, ErrCollision) || time.Since(start) > 5*time.Second {
		t.Fatalf("Gate() = %v after %s", err, time.Since(start))
	}
	r, err := w.m.Store.Rejection("a")
	if err != nil || !strings.Contains(r.Reason, "lock") || r.Collision {
		t.Errorf("rejection = %+v, %v", r, err)
	}
	status, err := w.m.Status(t.Context(), "a")
	if err != nil || status.State != StateRejected || status.Reason == "" {
		t.Errorf("status = %+v, %v", status, err)
	}
}

func TestDownRemovesWhatAKilledDaemonLeft(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	w.leftovers = []platform.Leftover{
		{Profile: "a", What: "interface wt-a"},
		{Profile: "b", What: "interface wt-b"},
	}
	if _, err := w.m.Down(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	if len(w.leftovers) != 1 || w.leftovers[0].Profile != "b" {
		t.Errorf("leftovers = %+v, want only the one of b", w.leftovers)
	}
}

func TestInterfaceOfAnotherProgram(t *testing.T) {
	w := newWorld(t)
	w.leftovers = []platform.Leftover{{Profile: "a", What: "interface wt-a"}}
	if _, err := w.m.Down(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	if len(w.leftovers) != 1 {
		t.Error("down of a profile that did not run removed the interface")
	}

	w.host = append(w.host, collision.Claim{
		Prefix: netip.MustParsePrefix("100.99.0.0/16"), Kind: collision.KindOverlay, Interface: "wt-a",
	})
	if _, err := w.up("a", UpOptions{}); err == nil || !strings.Contains(err.Error(), "wt-a exists already") {
		t.Errorf("up = %v, want a message about the interface", err)
	}
	for unit, state := range w.units {
		if state == platform.StateActive {
			t.Errorf("%+v runs, want no start", unit)
		}
	}
}

func TestLoginIsRecorded(t *testing.T) {
	w := newWorld(t)
	w.upErr = errBoom
	_, _ = w.up("a", UpOptions{})
	if ok, err := w.m.Store.LoggedIn("a"); err != nil || ok {
		t.Fatalf("LoggedIn after a failed login = %v, %v", ok, err)
	}
	w.upErr = nil
	// The networks are not read, so only the login itself records it.
	w.onStatus = func(_ string, s *netbird.Status) { s.FullStatus = nil }
	_, _ = w.up("a", UpOptions{})
	if ok, err := w.m.Store.LoggedIn("a"); err != nil || !ok {
		t.Errorf("LoggedIn after a login = %v, %v", ok, err)
	}
}
