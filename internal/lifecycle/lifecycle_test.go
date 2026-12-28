package lifecycle

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
)

func (w *world) up(name string, o UpOptions) (UpResult, error) {
	return w.m.Up(w.t.Context(), name, o)
}

func (w *world) mustUp(name string) {
	w.t.Helper()
	if _, err := w.up(name, UpOptions{}); err != nil {
		w.t.Fatal(err)
	}
}

// assertNothingRuns checks the state after a failed start of a.
func (w *world) assertNothingRuns(name string) {
	w.t.Helper()
	for _, probe := range []bool{true, false} {
		u := platform.Unit{Profile: name, Probe: probe}
		if s := w.state(u); s != platform.StateInactive {
			w.t.Errorf("%s is %s, want inactive", unitName(u), s)
		}
	}
	if _, err := w.m.Store.Claim(name); !errors.Is(err, fs.ErrNotExist) {
		w.t.Errorf("claim of %s: %v, want none", name, err)
	}
	if w.locked {
		w.t.Error("the lock is still held")
	}
}

func (w *world) registry(name string) []netip.Prefix {
	w.t.Helper()
	_, p, err := w.m.profile(name)
	if err != nil {
		w.t.Fatal(err)
	}
	return p.AllowOverlaps
}

func keyExists(w *world, name string) bool {
	_, err := os.Stat(w.paths.SetupKey(name))
	return err == nil
}

func TestUp(t *testing.T) {
	w := newWorld(t)
	res, err := w.up("a", UpOptions{Login: Login{Owner: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"start probe a", "netbird up a key=true", "claim owner 1000", "stop probe a", "start unit a",
	}
	if !slices.Equal(w.calls, want) {
		t.Errorf("calls = %q, want %q", w.calls, want)
	}
	if res.Report == nil || len(res.Report.Findings) != 0 || res.Status.Status != netbird.StatusConnected {
		t.Errorf("result = %+v", res)
	}
	claim, err := w.m.Store.Claim("a")
	if err != nil || claim.Interface != "wt-a" || len(claim.Claims) != 3 {
		t.Errorf("claim = %+v, %v, want overlay, route and management server", claim, err)
	}
	if _, err := w.m.Store.Snapshot("a"); err != nil {
		t.Errorf("snapshot: %v", err)
	}
	if keyExists(w, "a") {
		t.Error("the used setup key is still there")
	}
	if w.locked {
		t.Error("the lock is still held")
	}
}

func TestUpOfARunningProfileChangesNothing(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	w.calls = nil
	res, err := w.up("a", UpOptions{})
	if err != nil || !res.AlreadyRunning || res.Changed || res.Report != nil {
		t.Errorf("Up() = %+v, %v, want already running", res, err)
	}
	if len(w.calls) != 0 {
		t.Errorf("calls = %q, want none", w.calls)
	}
}

// A session that expired needs a new login. The new login happens in a dry run,
// so that no route of the new session is installed without a check.
func TestUpOfARunningProfileWithAnExpiredSession(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	w.loggedIn["a"] = false
	w.calls = nil

	_, err := w.up("a", UpOptions{})
	if !errors.Is(err, ErrLoginRequired) || len(w.calls) != 0 {
		t.Fatalf("without a terminal: %v, calls %q, want ErrLoginRequired and no change", err, w.calls)
	}

	if _, err := w.up("a", UpOptions{Login: Login{Terminal: true}}); err != nil {
		t.Fatal(err)
	}
	want := []string{"stop unit a", "start probe a", "netbird up a key=false", "stop probe a", "start unit a"}
	if !slices.Equal(w.calls, want) {
		t.Errorf("calls = %q, want %q", w.calls, want)
	}
}

func TestUpFailures(t *testing.T) {
	probe := platform.Unit{Profile: "a", Probe: true}
	unit := platform.Unit{Profile: "a"}
	// mainOnly changes the status only of the unit that runs after the dry run.
	mainOnly := func(w *world, change func(*netbird.Status)) {
		w.onStatus = func(profile string, s *netbird.Status) {
			if profile == "a" && w.state(unit) == platform.StateActive {
				change(s)
			}
		}
	}
	tests := []struct {
		name    string
		setup   func(w *world)
		options UpOptions
		want    error
		message string
	}{
		{name: "old NetBird", setup: func(w *world) { w.versionErr = errBoom }, want: errBoom},
		{name: "DNS", setup: func(w *world) { w.dnsProblem = "boom" }, message: "boom"},
		{name: "probe start", setup: func(w *world) { w.startErr[probe] = errBoom }, want: errBoom},
		{name: "probe dies", setup: func(w *world) {
			w.onStatus = func(string, *netbird.Status) { w.units[probe] = platform.StateFailed }
			w.onUp = func(context.Context, string) error { return errBoom }
		}, message: "boom"},
		{name: "netbird up", setup: func(w *world) { w.upErr = errBoom }, want: errBoom},
		{name: "no network map", setup: func(w *world) {
			w.onStatus = func(_ string, s *netbird.Status) {
				if s.FullStatus != nil {
					s.FullStatus.NetworksRevision = 0
				}
			}
		}, message: "no network map"},
		{name: "networks never stable", setup: func(w *world) {
			n := 0
			w.onStatus = func(_ string, s *netbird.Status) {
				if s.FullStatus != nil {
					n++
					s.FullStatus.LocalPeer.FQDN = strings.Repeat("x", n%3+1)
				}
			}
		}, message: "change all the time"},
		{name: "unknown route to skip", setup: func(*world) {}, options: UpOptions{SkipRoutes: []string{"nope"}}, message: `no network "nope", it has: lan-a`},
		{name: "collision", setup: func(w *world) {
			w.host = append(w.host, collision.Claim{Prefix: netip.MustParsePrefix("192.168.71.0/24"), Kind: collision.KindInterface, Interface: "enp5s0"})
		}, want: ErrCollision},
		{name: "unit start", setup: func(w *world) { w.startErr[unit] = errBoom }, want: errBoom},
		// The LAN appears between the check and the start of the unit.
		{name: "gate rejects", setup: func(w *world) {
			w.onStart = func(u platform.Unit) {
				if u == unit {
					w.host = append(w.host, collision.Claim{Prefix: netip.MustParsePrefix("192.168.71.0/24"), Kind: collision.KindInterface, Interface: "enp5s0"})
				}
			}
		}, want: ErrCollision, message: "start gate"},
		{name: "unit does not connect", setup: func(w *world) {
			mainOnly(w, func(s *netbird.Status) { s.Status, s.FullStatus = netbird.StatusConnecting, nil })
		}, message: `"Connecting"`},
		{name: "unit needs a login", setup: func(w *world) {
			mainOnly(w, func(s *netbird.Status) { s.Status, s.FullStatus = netbird.StatusNeedsLogin, nil })
		}, want: ErrLoginRequired},
		{name: "no interface", setup: func(w *world) { w.noInterface = true }, message: "does not have an address"},
		// The server adds a route after the dry run.
		{name: "final check", setup: func(w *world) {
			w.onStart = func(u platform.Unit) {
				if u == unit {
					mainOnly(w, func(*netbird.Status) {
						w.networks["a"].routes = []netbird.Network{{ID: "late", Range: "10.1.2.0/24", Selected: true}}
					})
				}
			}
		}, want: ErrCollision, message: "after the start"},
		{name: "final check with accepted overlaps", setup: func(w *world) {
			w.host = append(w.host, collision.Claim{Prefix: netip.MustParsePrefix("192.168.71.0/24"), Kind: collision.KindInterface, Interface: "enp5s0"})
			w.noInterface = true
		}, options: UpOptions{AllowOverlaps: []netip.Prefix{netip.MustParsePrefix("192.168.71.0/24")}}, message: "does not have an address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			tt.setup(w)
			_, err := w.up("a", tt.options)
			if err == nil {
				t.Fatal("Up() = nil error")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("Up() = %v, want %v", err, tt.want)
			}
			if !strings.Contains(err.Error(), tt.message) {
				t.Errorf("Up() = %v, want it to contain %q", err, tt.message)
			}
			w.assertNothingRuns("a")
			if got := w.registry("a"); len(got) != 0 {
				t.Errorf("accepted overlaps of a failed start stay: %v", got)
			}
		})
	}
}

// Ctrl-C ends the context of the command.
func TestUpCancel(t *testing.T) {
	tests := []struct {
		name  string
		setup func(w *world, cancel context.CancelFunc)
	}{
		{name: "during netbird up", setup: func(w *world, cancel context.CancelFunc) {
			w.onUp = func(ctx context.Context, _ string) error {
				cancel()
				<-ctx.Done()
				return ctx.Err()
			}
		}},
		{name: "while the unit connects", setup: func(w *world, cancel context.CancelFunc) {
			w.onStatus = func(_ string, s *netbird.Status) {
				if w.state(platform.Unit{Profile: "a"}) == platform.StateActive {
					s.Status, s.FullStatus = netbird.StatusConnecting, nil
					cancel()
				}
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tt.setup(w, cancel)
			if _, err := w.m.Up(ctx, "a", UpOptions{}); !errors.Is(err, context.Canceled) {
				t.Errorf("Up() = %v, want context.Canceled", err)
			}
			w.assertNothingRuns("a")
		})
	}
}

func TestUpLogin(t *testing.T) {
	t.Run("no key and no terminal", func(t *testing.T) {
		w := newWorld(t)
		w.removeKey("a")
		if _, err := w.up("a", UpOptions{}); !errors.Is(err, ErrLoginRequired) {
			t.Fatalf("Up() = %v, want ErrLoginRequired", err)
		}
		if slices.Contains(w.calls, "netbird up a key=false") {
			t.Error("netbird up ran, but nobody can log in")
		}
		w.assertNothingRuns("a")
	})
	// The daemon can learn only during "netbird up" that its login is not
	// valid any more.
	t.Run("login appears during netbird up", func(t *testing.T) {
		w := newWorld(t)
		w.removeKey("a")
		var needs atomic.Bool
		w.onStatus = func(_ string, s *netbird.Status) {
			if !needs.Load() {
				s.Status = netbird.StatusConnecting
			}
		}
		w.onUp = func(ctx context.Context, _ string) error {
			needs.Store(true)
			<-ctx.Done()
			return ctx.Err()
		}
		if _, err := w.up("a", UpOptions{}); !errors.Is(err, ErrLoginRequired) {
			t.Fatalf("Up() = %v, want ErrLoginRequired", err)
		}
		w.assertNothingRuns("a")
	})
	t.Run("the user does not log in in time", func(t *testing.T) {
		w := newWorld(t)
		w.removeKey("a")
		w.m.Timing.LoginTimeout = 20 * time.Millisecond
		w.onUp = func(ctx context.Context, _ string) error {
			<-ctx.Done()
			return ctx.Err()
		}
		_, err := w.up("a", UpOptions{Login: Login{Terminal: true}})
		if !errors.Is(err, ErrLoginRequired) {
			t.Fatalf("Up() = %v, want ErrLoginRequired", err)
		}
		w.assertNothingRuns("a")
	})
	t.Run("a failed login keeps the key", func(t *testing.T) {
		w := newWorld(t)
		w.upErr = errBoom
		_, _ = w.up("a", UpOptions{})
		if !keyExists(w, "a") {
			t.Error("the setup key is gone, but it was not used")
		}
	})
}

func TestUpSkipRoute(t *testing.T) {
	w := newWorld(t)
	w.host = append(w.host, collision.Claim{Prefix: netip.MustParsePrefix("192.168.71.0/24"), Kind: collision.KindInterface, Interface: "enp5s0"})
	res, err := w.up("a", UpOptions{SkipRoutes: []string{"lan-a"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(w.calls, "deselect a lan-a") || len(res.Report.Findings) != 0 {
		t.Errorf("calls = %q, findings = %v", w.calls, res.Report.Findings)
	}
	snapshot, err := w.m.Store.Snapshot("a")
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(snapshot.Claims, func(c collision.Claim) bool { return c.Kind == collision.KindRouted }) {
		t.Error("the skipped route is in the snapshot, so the gate would block it")
	}
}

func TestUpAllowOverlapKeepsIt(t *testing.T) {
	w := newWorld(t)
	lan := netip.MustParsePrefix("192.168.71.0/24")
	w.host = append(w.host, collision.Claim{Prefix: lan, Kind: collision.KindInterface, Interface: "enp5s0"})
	// The fake gate runs during the start, so this also shows that the gate
	// accepts the overlap.
	if _, err := w.up("a", UpOptions{AllowOverlaps: []netip.Prefix{lan}}); err != nil {
		t.Fatal(err)
	}
	if got := w.registry("a"); !slices.Equal(got, []netip.Prefix{lan}) {
		t.Errorf("accepted overlaps = %v", got)
	}
}

func TestUpIsCheckedAgainstTheOtherProfiles(t *testing.T) {
	w := newWorld(t)
	w.networks["b"].overlay = "100.71.0.9/16"
	w.mustUp("a")
	res, err := w.up("b", UpOptions{})
	if !errors.Is(err, ErrCollision) {
		t.Fatalf("Up(b) = %v, want ErrCollision", err)
	}
	if f := res.Report.Findings[0]; f.Host.Profile != "a" || f.Severity != collision.Block {
		t.Errorf("finding = %+v, want a block by profile a", f)
	}
	w.assertNothingRuns("b")
	if w.state(platform.Unit{Profile: "a"}) != platform.StateActive {
		t.Error("the failure of b stopped a")
	}
}

func TestDown(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	was, err := w.m.Down(t.Context(), "a")
	if err != nil || !was {
		t.Fatalf("Down() = %v, %v", was, err)
	}
	w.assertNothingRuns("a")
	if was, err := w.m.Down(t.Context(), "a"); err != nil || was {
		t.Errorf("second Down() = %v, %v, want false and nil", was, err)
	}
	if _, err := w.m.Down(t.Context(), "nope"); err == nil {
		t.Error("Down() of an unknown profile = nil")
	}
}

func TestGate(t *testing.T) {
	lan := collision.Claim{Prefix: netip.MustParsePrefix("192.168.71.0/24"), Kind: collision.KindInterface, Interface: "enp5s0"}
	// prepared has a snapshot of both profiles and nothing runs.
	prepared := func(t *testing.T) *world {
		w := newWorld(t)
		w.mustUp("a")
		w.mustUp("b")
		for _, name := range []string{"a", "b"} {
			if _, err := w.m.Down(t.Context(), name); err != nil {
				t.Fatal(err)
			}
		}
		return w
	}
	rejected := func(t *testing.T, w *world, name string, isCollision bool, reason string) {
		t.Helper()
		err := w.m.Gate(t.Context(), name)
		if err == nil || errors.Is(err, ErrCollision) != isCollision {
			t.Fatalf("Gate() = %v, want a rejection with collision = %v", err, isCollision)
		}
		r, err := w.m.Store.Rejection(name)
		if err != nil || r.Collision != isCollision || !strings.Contains(r.Reason, reason) {
			t.Errorf("rejection = %+v, %v, want the reason %q", r, err, reason)
		}
		w.assertNothingRuns(name)
	}

	t.Run("permits and reserves", func(t *testing.T) {
		w := prepared(t)
		if err := w.m.Gate(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		if _, err := w.m.Store.Claim("a"); err != nil {
			t.Errorf("claim: %v", err)
		}
		if err := w.m.Release("a", "success", "killed"); err != nil {
			t.Fatal(err)
		}
		if _, err := w.m.Store.Claim("a"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("claim after release: %v", err)
		}
	})
	t.Run("new LAN", func(t *testing.T) {
		w := prepared(t)
		w.host = append(w.host, lan)
		rejected(t, w, "a", true, "enp5s0")
	})
	t.Run("claim of another profile", func(t *testing.T) {
		w := prepared(t)
		snapshot, err := w.m.Store.Snapshot("a")
		if err != nil {
			t.Fatal(err)
		}
		// b has the same networks as a and starts first.
		snapshot.Profile = "b"
		for i := range snapshot.Claims {
			snapshot.Claims[i].Profile = "b"
		}
		if err := w.m.Store.SaveClaim(snapshot); err != nil {
			t.Fatal(err)
		}
		if err := w.m.Gate(t.Context(), "a"); !errors.Is(err, ErrCollision) {
			t.Fatalf("Gate() = %v, want ErrCollision", err)
		}
	})
	t.Run("stopped profile does not block", func(t *testing.T) {
		w := prepared(t)
		snapshot, err := w.m.Store.Snapshot("a")
		if err != nil {
			t.Fatal(err)
		}
		snapshot.Profile = "b"
		for i := range snapshot.Claims {
			snapshot.Claims[i].Profile = "b"
		}
		if err := w.m.Store.SaveSnapshot(snapshot); err != nil {
			t.Fatal(err)
		}
		if err := w.m.Gate(t.Context(), "a"); err != nil {
			t.Fatalf("Gate() = %v, want nil", err)
		}
	})
	t.Run("no snapshot", func(t *testing.T) {
		rejected(t, newWorld(t), "a", false, "no snapshot")
	})
	t.Run("damaged registry", func(t *testing.T) {
		w := prepared(t)
		if err := os.WriteFile(w.paths.Registry(), []byte(`{"version":9}`), 0o600); err != nil {
			t.Fatal(err)
		}
		rejected(t, w, "a", false, "newer")
	})
}

func TestCheck(t *testing.T) {
	w := newWorld(t)
	w.networks["b"].overlay = "100.71.0.9/16"
	w.mustUp("a")
	w.calls = nil

	results, err := w.m.Check(t.Context(), nil, CheckOptions{})
	// b cannot start while a runs.
	if !errors.Is(err, ErrCollision) || len(results) != 2 {
		t.Fatalf("Check() = %+v, %v, want ErrCollision", results, err)
	}
	if results[0].Source != SourceLive || results[1].Source != SourceProbe {
		t.Errorf("sources = %s, %s, want live and probe", results[0].Source, results[1].Source)
	}
	// Both report the overlap. For a it is with a profile that does not run.
	a, b := results[0].Report.Findings, results[1].Report.Findings
	if len(a) != 1 || a[0].Severity != collision.Warn || len(b) != 1 || b[0].Severity != collision.Block {
		t.Errorf("findings of a = %+v\nfindings of b = %+v", a, b)
	}
	if w.state(platform.Unit{Profile: "b", Probe: true}) != platform.StateInactive || w.locked {
		t.Error("the probe or the lock stays")
	}
}

func TestCheckReportsCollision(t *testing.T) {
	w := newWorld(t)
	w.networks["b"].overlay = "100.71.0.9/16"
	w.mustUp("a")
	results, err := w.m.Check(t.Context(), []string{"b"}, CheckOptions{})
	if !errors.Is(err, ErrCollision) || len(results) != 1 {
		t.Fatalf("Check(b) = %+v, %v, want ErrCollision", results, err)
	}
	if w.state(platform.Unit{Profile: "b"}) != platform.StateInactive {
		t.Error("check started the unit")
	}
}

func TestCheckUsesTheSnapshotIfTheDryRunFails(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	if _, err := w.m.Down(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	w.upErr = errBoom
	results, err := w.m.Check(t.Context(), []string{"a"}, CheckOptions{})
	if !errors.Is(err, errBoom) {
		t.Errorf("Check() = %v, want the error of the dry run", err)
	}
	if results[0].Source != SourceSnapshot || results[0].Report == nil || results[0].Time.IsZero() {
		t.Errorf("result = %+v, want a report from the snapshot", results[0])
	}
}

func TestCheckWithoutSnapshotReportsTheLogin(t *testing.T) {
	w := newWorld(t)
	w.removeKey("b")
	results, err := w.m.Check(t.Context(), nil, CheckOptions{})
	if !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("Check() = %v, want ErrLoginRequired", err)
	}
	if results[0].Report == nil || results[1].Report != nil {
		t.Errorf("results = %+v, want a report for a only", results)
	}
}

func TestStatus(t *testing.T) {
	w := newWorld(t)
	get := func() ProfileStatus {
		t.Helper()
		s, err := w.m.Status(t.Context(), "a")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := get(); s.State != StateStopped || s.Interface != "wt-a" || s.Port != 51830 {
		t.Errorf("status = %+v", s)
	}
	w.mustUp("a")
	if s := get(); s.State != StateConnected || s.Address != "100.71.0.5/16" || len(s.Routes) != 1 {
		t.Errorf("status = %+v", s)
	}
	// The daemon gives no details to a user who does not own the profile.
	w.onStatus = func(_ string, s *netbird.Status) { s.FullStatus = nil }
	if s := get(); s.State != StateConnected || s.Note != needRoot || s.Address != "" {
		t.Errorf("status without root = %+v", s)
	}
	w.onStatus = nil
	if _, err := w.m.Down(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	w.host = append(w.host, collision.Claim{Prefix: netip.MustParsePrefix("192.168.71.0/24"), Kind: collision.KindInterface, Interface: "enp5s0"})
	if err := w.Start(t.Context(), platform.Unit{Profile: "a"}); err != nil {
		t.Fatal(err)
	}
	if s := get(); s.State != StateRejected || !strings.Contains(s.Reason, "enp5s0") {
		t.Errorf("status after a rejected start = %+v", s)
	}
}
