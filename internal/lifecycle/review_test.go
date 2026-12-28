package lifecycle

import (
	"context"
	"encoding/json"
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
)

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// realLock gives the fake world the lock of a real system, so that a command
// that holds it can block another one.
func (w *world) realLock() {
	w.m.Lock = w.m.Store.Lock
	w.m.Timing.GateLockTimeout = 500 * time.Millisecond
}

// netbirdProfile is the content of default.json, or nil.
func (w *world) netbirdProfile(name string) map[string]any {
	w.t.Helper()
	data, err := os.ReadFile(w.paths.Config(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func server(profile map[string]any) string {
	u, ok := profile["ManagementURL"].(map[string]any)
	if !ok {
		return ""
	}
	return u["Scheme"].(string) + "://" + u["Host"].(string)
}

// Without a NetBird profile, the daemon copies the identity of an old NetBird
// installation from /etc/netbird/config.json.
func TestEveryFirstStartHasANetBirdProfile(t *testing.T) {
	w := newWorld(t)
	check := func(name, url string) {
		t.Helper()
		c := w.netbirdProfile(name)
		if c == nil {
			t.Fatalf("profile %s has no default.json", name)
		}
		if _, ok := c["PrivateKey"]; ok {
			t.Errorf("profile %s: default.json has a key: %v", name, c)
		}
		if c["WgIface"] != "wt-"+name || server(c) != url {
			t.Errorf("profile %s: default.json = %v, want the interface and %s", name, c, url)
		}
	}

	if _, err := w.m.Add(t.Context(), "work", AddOptions{ManagementURL: "https://work.test"}); err != nil {
		t.Fatal(err)
	}
	check("work", "https://work.test:443")
	other := "http://other.test:8080"
	if err := w.m.Set(t.Context(), "work", SetOptions{ManagementURL: &other}); err != nil {
		t.Fatal(err)
	}
	check("work", other)
	cloud := ""
	if err := w.m.Set(t.Context(), "work", SetOptions{ManagementURL: &cloud}); err != nil {
		t.Fatal(err)
	}
	check("work", "")

	// A profile of an older multibird has none until its next start.
	w.onStart = func(u platform.Unit) {
		if w.netbirdProfile(u.Profile) == nil {
			t.Errorf("%s starts without default.json", unitName(u))
		}
	}
	w.mustUp("a")

	// A profile that never started has no identity to use again.
	res, err := w.m.Remove(t.Context(), "work", false)
	if err != nil || res.StateKept != "" {
		t.Errorf("Remove() = %+v, %v", res, err)
	}
	if _, err := w.m.Add(t.Context(), "work", AddOptions{}); err != nil {
		t.Errorf("Add() after Remove() = %v", err)
	}
}

// dualRoute gives profile a route identifier with two ranges. The second one is
// seldom in the list.
func (w *world) dualRoute(profile, listed, seldom string) {
	n := w.networks[profile]
	n.routes = append(n.routes, netbird.Network{ID: "dual", Range: listed, Selected: true})
	n.more = map[string][]string{"dual": {seldom}}
}

func TestUpSeesAllRangesOfARouteIdentifier(t *testing.T) {
	w := newWorld(t)
	w.dualRoute("a", "10.9.0.0/24", "10.1.2.0/24")
	res, err := w.up("a", UpOptions{})
	if !errors.Is(err, ErrCollision) {
		t.Fatalf("up = %v, want ErrCollision", err)
	}
	if got := reportText(*res.Report); !strings.Contains(got, "BLOCK  10.1.2.0/24") || !strings.Contains(got, "--skip-route dual") {
		t.Errorf("report:\n%s", got)
	}
	if slices.Contains(w.calls, "start unit a") {
		t.Errorf("the profile started: %q", w.calls)
	}
}

// A network that the list never shows is found on the interface after the
// start.
func TestUpBlocksARouteThatTheListDoesNotShow(t *testing.T) {
	w := newWorld(t)
	w.networks["a"].unlisted = []netip.Prefix{prefix("10.1.2.0/24")}
	res, err := w.up("a", UpOptions{})
	if !errors.Is(err, ErrCollision) {
		t.Fatalf("up = %v, want ErrCollision", err)
	}
	got := reportText(*res.Report)
	for _, want := range []string{"BLOCK  10.1.2.0/24", "wt-a", "does not list", "Stopped the profile again"} {
		if !strings.Contains(got, want) {
			t.Errorf("report does not have %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Not started") {
		t.Errorf("report:\n%s", got)
	}
	w.assertNothingRuns("a")
	if err := w.m.Gate(t.Context(), "a"); !errors.Is(err, ErrCollision) || !strings.Contains(err.Error(), "10.1.2.0/24") {
		t.Errorf("Gate() = %v, want the hidden network", err)
	}
}

func TestGuardRemovesAllRangesOfARouteIdentifier(t *testing.T) {
	w := newGuarded(t)
	w.dualRoute("a", "10.9.0.0/24", "10.8.0.0/24")
	w.cycles(3)
	leave := w.lan("10.8.0.0/24")
	w.cycle()
	if w.selected("a", "dual") {
		t.Fatalf("the guard did not skip the route, calls %q, log %q", w.calls, w.log)
	}
	// While the LAN is there, the route stays away, also if the list shows
	// only its other range.
	w.calls = nil
	w.cycles(40)
	if len(w.calls) != 0 {
		t.Errorf("calls while the LAN is there: %q", w.calls)
	}
	leave()
	w.cycles(10)
	if !w.selected("a", "dual") {
		t.Errorf("the guard did not use the route again, log %q", w.log)
	}
}

func TestGuardReportsARouteThatTheListDoesNotShow(t *testing.T) {
	w := newGuarded(t)
	w.networks["a"].unlisted = []netip.Prefix{prefix("10.9.0.0/24")}
	w.lan("10.9.0.0/24")
	w.cycles(5)
	alerts := strings.Join(w.status("a").Alerts, "\n")
	if !strings.Contains(alerts, "10.9.0.0/24") || !strings.Contains(alerts, "multibird down a") {
		t.Errorf("alerts = %q", alerts)
	}
	for _, c := range w.calls {
		if strings.HasPrefix(c, "deselect") {
			t.Errorf("calls = %q", w.calls)
		}
	}
	snapshot, err := w.m.Store.Snapshot("a")
	if err != nil || !slices.ContainsFunc(snapshot.Claims, func(c collision.Claim) bool { return c.Prefix == prefix("10.9.0.0/24") }) {
		t.Errorf("snapshot = %v, %v, want the network", snapshot.Claims, err)
	}
}

// A login can take minutes. It must not block other commands or the gate.
func TestLoginDoesNotBlockOthers(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	if _, err := w.m.Down(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	w.realLock()
	// A short wait, so that a command that must wait shows it quickly.
	w.onUp = func(login context.Context, profile string) error {
		if profile != "b" {
			return nil
		}
		ctx, cancel := context.WithTimeout(login, 2*time.Second)
		defer cancel()
		if err := w.m.Gate(ctx, "a"); err != nil {
			t.Errorf("gate of a during the login of b: %v", err)
		}
		if err := w.m.Release("a", "success", "killed"); err != nil {
			t.Error(err)
		}
		if _, err := w.m.Down(ctx, "a"); err != nil {
			t.Errorf("down a during the login of b: %v", err)
		}
		url := "https://elsewhere.test"
		if err := w.m.Set(ctx, "b", SetOptions{ManagementURL: &url}); err == nil {
			t.Error("set of b during its login worked")
		}
		return nil
	}
	if _, err := w.up("b", UpOptions{}); err != nil {
		t.Fatal(err)
	}
}

// remove during a login wins: the login must not bring the state back.
func TestRemoveDuringLogin(t *testing.T) {
	w := newWorld(t)
	w.realLock()
	w.onUp = func(login context.Context, _ string) error {
		ctx, cancel := context.WithTimeout(login, 2*time.Second)
		defer cancel()
		_, err := w.m.Remove(ctx, "b", true)
		if err != nil {
			t.Errorf("remove during the login: %v", err)
		}
		return nil
	}
	if _, err := w.up("b", UpOptions{}); err == nil {
		t.Fatal("up of a removed profile worked")
	}
	if _, err := os.Stat(w.paths.ProfileDir("b")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the state directory of b is back: %v", err)
	}
	if slices.Contains(w.calls, "start unit b") {
		t.Errorf("calls = %q", w.calls)
	}
}

func TestTwoUpsOfOneProfile(t *testing.T) {
	w := newWorld(t)
	w.realLock()
	logins := 0
	second := make(chan error, 1)
	w.onUp = func(login context.Context, _ string) error {
		logins++
		go func() {
			res, err := w.m.Up(context.WithoutCancel(login), "a", UpOptions{})
			if err == nil && !res.AlreadyRunning {
				err = errors.New("the second up started the profile")
			}
			second <- err
		}()
		select {
		case err := <-second:
			t.Errorf("the second up did not wait: %v", err)
		case <-time.After(200 * time.Millisecond):
		}
		return nil
	}
	w.mustUp("a")
	select {
	case err := <-second:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second up hangs")
	}
	if logins != 1 {
		t.Errorf("logins = %d", logins)
	}
}

func TestGateTimeoutIsBusy(t *testing.T) {
	w := newWorld(t)
	w.lockBusy = true
	if err := w.m.Gate(t.Context(), "a"); !errors.Is(err, ErrBusy) {
		t.Errorf("Gate() = %v, want ErrBusy, so that the unit tries again", err)
	}
}

// systemd can restart a unit at any time. up and check must not hold the lock
// while they wait for it: the gate of the unit needs it.
func TestCommandsWhileAUnitRestarts(t *testing.T) {
	for name, command := range map[string]func(*world) error{
		"up": func(w *world) error { _, err := w.up("a", UpOptions{}); return err },
		"up with a choice": func(w *world) error {
			_, err := w.up("a", UpOptions{SkipRoutes: []string{"lan-a"}})
			return err
		},
		"check": func(w *world) error {
			_, err := w.m.Check(w.t.Context(), []string{"a"}, CheckOptions{})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.mustUp("a")
			w.realLock()
			w.m.Timing.DaemonTimeout, w.m.Timing.ConnectTimeout, w.m.Timing.StableTimeout = 3*time.Second, 3*time.Second, 3*time.Second
			unit := platform.Unit{Profile: "a"}
			if err := w.m.Release("a", "signal", "killed"); err != nil {
				t.Fatal(err)
			}
			w.setState(unit, platform.StateActivating)
			w.silent["a"] = true
			gate := make(chan error, 1)
			go func() {
				time.Sleep(100 * time.Millisecond)
				err := w.m.Gate(context.Background(), "a")
				if err == nil {
					w.mu.Lock()
					w.silent["a"] = false
					w.units[unit] = platform.StateActive
					w.mu.Unlock()
				}
				gate <- err
			}()
			if err := command(w); err != nil {
				t.Error(err)
			}
			if err := <-gate; err != nil {
				t.Errorf("gate: %v", err)
			}
		})
	}
}

// killed is the state after the daemon of a was killed and the gate did not
// permit the restart: no claim, but the interface is there.
func killed(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.mustUp("a")
	w.setState(platform.Unit{Profile: "a"}, platform.StateInactive)
	w.leftovers = []platform.Leftover{{Profile: "a", What: "interface wt-a"}}
	w.host = append(w.host, collision.Claim{Prefix: prefix("100.71.0.0/16"), Kind: collision.KindOverlay, Interface: "wt-a"})
	for _, stop := range [][2]string{{"signal", "killed"}, {"exec-condition", ""}} {
		if err := w.m.Release("a", stop[0], stop[1]); err != nil {
			t.Fatal(err)
		}
	}
	w.calls = nil
	return w
}

// cleared removes the fake interface when the leftover is removed.
func (w *world) assertRemoved(what string) {
	w.t.Helper()
	if !slices.Contains(w.calls, "remove "+what) {
		w.t.Errorf("%s was not removed: %q", what, w.calls)
	}
}

func TestAfterAKilledDaemon(t *testing.T) {
	t.Run("down", func(t *testing.T) {
		w := killed(t)
		if _, err := w.m.Down(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		w.assertRemoved("interface wt-a")
	})
	t.Run("up", func(t *testing.T) {
		w := killed(t)
		w.host = w.host[:len(w.host)-1]
		w.mustUp("a")
		w.assertRemoved("interface wt-a")
		// The next clean stop forgets it.
		if _, err := w.m.Down(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		w.host = append(w.host, collision.Claim{Prefix: prefix("100.71.0.0/16"), Kind: collision.KindOverlay, Interface: "wt-a"})
		if _, err := w.up("a", UpOptions{}); err == nil || !strings.Contains(err.Error(), "did not start it") {
			t.Errorf("up with a foreign interface = %v", err)
		}
	})
	t.Run("an interface of somebody else", func(t *testing.T) {
		w := newWorld(t)
		w.leftovers = []platform.Leftover{{Profile: "a", What: "interface wt-a"}}
		w.host = append(w.host, collision.Claim{Prefix: prefix("100.71.0.0/16"), Kind: collision.KindOverlay, Interface: "wt-a"})
		if err := w.m.Release("a", "exec-condition", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := w.up("a", UpOptions{}); err == nil || !strings.Contains(err.Error(), "did not start it") {
			t.Errorf("up = %v", err)
		}
		if _, err := w.m.Down(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		if len(w.leftovers) != 1 {
			t.Errorf("calls = %q", w.calls)
		}
	})
}

// A rule of iptables can be a rule of the user. A daemon that stops normally
// leaves none of its own.
func TestDownRemovesRulesOnlyAfterAnUncleanStop(t *testing.T) {
	const rule = "iptables rule -A INPUT -i wt-a -j ACCEPT"
	for _, unclean := range []bool{false, true} {
		w := newWorld(t)
		w.mustUp("a")
		w.leftovers = []platform.Leftover{{Profile: "a", What: rule, Rule: true}}
		w.calls = nil
		if unclean {
			if err := w.m.Release("a", "signal", "killed"); err != nil {
				t.Fatal(err)
			}
		}
		// The fake stop is clean, which tells nothing about the crash before.
		w.setState(platform.Unit{Profile: "a"}, platform.StateInactive)
		if !unclean {
			w.setState(platform.Unit{Profile: "a"}, platform.StateActive)
		}
		if _, err := w.m.Down(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(w.calls, "remove "+rule); got != unclean {
			t.Errorf("unclean %v: calls = %q", unclean, w.calls)
		}
	}
}

// The second profile must not take the server of a running one into the tunnel
// of another, or the reverse.
func TestServerInTheRouteOfARunningProfile(t *testing.T) {
	prepared := func(t *testing.T) *world {
		w := newWorld(t)
		w.m.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "b.test" {
				return []netip.Addr{netip.MustParseAddr("192.168.71.10")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		w.mustUp("a")
		return w
	}

	t.Run("up", func(t *testing.T) {
		w := prepared(t)
		res, err := w.up("b", UpOptions{})
		if !errors.Is(err, ErrCollision) {
			t.Fatalf("up b = %v, want ErrCollision", err)
		}
		got := reportText(*res.Report)
		for _, want := range []string{"BLOCK  192.168.71.10/32", "b management server", "multibird up a --skip-route lan-a"} {
			if !strings.Contains(got, want) {
				t.Errorf("report does not have %q:\n%s", want, got)
			}
		}
		if slices.Contains(w.calls, "start unit b") {
			t.Errorf("calls = %q", w.calls)
		}
		if err := w.m.Gate(t.Context(), "b"); !errors.Is(err, ErrCollision) {
			t.Errorf("Gate(b) = %v", err)
		}
	})
	t.Run("accepted", func(t *testing.T) {
		w := prepared(t)
		if _, err := w.up("b", UpOptions{AllowOverlaps: []netip.Prefix{prefix("192.168.71.10/32")}}); err != nil {
			t.Fatal(err)
		}
		// The guard does not take away what the user accepted.
		clock := &fakeClock{now: time.Now()}
		g := w.m.NewGuard(clock)
		w.calls = nil
		for range 20 {
			clock.now = clock.now.Add(g.Cycle(t.Context()))
		}
		if len(w.calls) != 0 {
			t.Errorf("the guard did %q, log %q", w.calls, w.log)
		}
	})
}

// Also an interface without an address or a route belongs to somebody else: the
// daemon would delete it.
func TestUpKeepsAnEmptyInterfaceOfSomebodyElse(t *testing.T) {
	w := newWorld(t)
	w.bare = []string{"wt-a"}
	if _, err := w.up("a", UpOptions{}); err == nil || !strings.Contains(err.Error(), "did not start it") {
		t.Errorf("up = %v", err)
	}
	w.assertNothingRuns("a")
}
