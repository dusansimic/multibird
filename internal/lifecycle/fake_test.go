package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

var errBoom = errors.New("boom")

// network is what the server of a profile gives to it.
type network struct {
	overlay string
	routes  []netbird.Network
	// more has other ranges of a route identifier. NetBird installs all of
	// them, but its list shows one range, and seldom one of these.
	more map[string][]string
	// unlisted are routes on the interface that the list never shows.
	unlisted []netip.Prefix
	lists    int
}

// world is a fake host with NetBird daemons. Its service runs the real gate and
// release, as the units do.
type world struct {
	t     *testing.T
	m     *Manager
	paths platform.Paths

	mu       sync.Mutex
	networks map[string]*network
	units    map[platform.Unit]platform.ActiveState
	// loggedIn has the profiles with a login. connected has the profiles whose
	// probe ran "netbird up", or that log in by themselves.
	loggedIn map[string]bool
	host     []collision.Claim
	calls    []string
	locked   bool
	log      []string
	owners   map[string]int

	// hooks inject failures.
	versionErr, upErr, claimErr error
	dnsProblem                  string
	startErr                    map[platform.Unit]error
	onUp                        func(ctx context.Context, profile string) error
	onStart                     func(unit platform.Unit)
	onStatus                    func(profile string, s *netbird.Status)
	noInterface                 bool

	// enabled are the profiles whose unit starts at boot.
	enabled map[string]bool
	// normal is the state of the NetBird service that multibird does not
	// manage.
	normal platform.UnitState
	// leftovers are what a daemon that was killed left on the host.
	leftovers []platform.Leftover
	// silent has the daemons that do not answer.
	silent map[string]bool
	// guardStopped means that the user stopped the guard.
	guardStopped bool
	// lockBusy means that another process holds the lock and keeps it.
	lockBusy bool
	// bare are interfaces without any address or route.
	bare []string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	// Each change needs the locks of the registry. See lock_other.go.
	if runtime.GOOS == "windows" {
		t.Skip("multibird has no locks on Windows yet")
	}
	paths := platform.NewPaths(t.TempDir())
	w := &world{
		t: t, paths: paths,
		networks: map[string]*network{
			"a": {overlay: "100.71.0.5/16", routes: []netbird.Network{{ID: "lan-a", Range: "192.168.71.0/24", Selected: true}}},
			"b": {overlay: "100.72.0.5/16", routes: []netbird.Network{{ID: "lan-b", Range: "192.168.72.0/24", Selected: true}}},
		},
		units:    map[platform.Unit]platform.ActiveState{},
		silent:   map[string]bool{},
		loggedIn: map[string]bool{},
		startErr: map[platform.Unit]error{},
		owners:   map[string]int{},
		enabled:  map[string]bool{},
		host: []collision.Claim{{
			Prefix: netip.MustParsePrefix("10.1.2.0/24"), Kind: collision.KindInterface, Interface: "eth0", Label: "local LAN",
		}},
	}
	store := registry.New(paths)
	w.m = &Manager{
		Paths: paths, Store: store, Service: w, HostNet: w, DNS: w, System: w, NetBird: w,
		Daemon: func(profile string) Daemon { return daemon{w, profile} },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		},
		Lock: w.lock,
		Timing: Timing{
			Poll: time.Millisecond, Stable: 2 * time.Millisecond, StableTimeout: 80 * time.Millisecond,
			DaemonTimeout: 80 * time.Millisecond, ConnectTimeout: 80 * time.Millisecond, LoginTimeout: time.Second,
			GateLockTimeout: 20 * time.Millisecond,
		},
		Log: func(format string, args ...any) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.log = append(w.log, fmt.Sprintf(format, args...))
		},
	}
	reg := &registry.Registry{}
	for _, name := range []string{"a", "b"} {
		if _, err := reg.Add(name, "https://"+name+".test"); err != nil {
			t.Fatal(err)
		}
		w.writeKey(name)
	}
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) writeKey(profile string) {
	if err := registry.WriteFile(w.paths.SetupKey(profile), []byte("KEY\n"), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) removeKey(profile string) {
	if err := os.Remove(w.paths.SetupKey(profile)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) record(format string, args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, fmt.Sprintf(format, args...))
}

func unitName(u platform.Unit) string {
	if u.Probe {
		return "probe " + u.Profile
	}
	return "unit " + u.Profile
}

// lock does not wait: the fake gate runs inside of Start, so a command that
// holds the lock during a start would block it for ever on a real system.
func (w *world) lock(ctx context.Context, _ func()) (func(), error) {
	if w.lockBusy {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.locked {
		return nil, errors.New("the lock is held")
	}
	w.locked = true
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.locked = false
	}, nil
}

func (w *world) state(u platform.Unit) platform.ActiveState {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s, ok := w.units[u]; ok {
		return s
	}
	return platform.StateInactive
}

func (w *world) setState(u platform.Unit, s platform.ActiveState) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.units[u] = s
}

func (w *world) Install(context.Context, string) error { return nil }

func (w *world) Uninstall(context.Context) error {
	w.record("uninstall units")
	return nil
}

func (w *world) SetEnabled(_ context.Context, profile string, enabled bool) error {
	w.record("enable %s %v", profile, enabled)
	w.mu.Lock()
	defer w.mu.Unlock()
	if enabled {
		w.enabled[profile] = true
	} else {
		delete(w.enabled, profile)
	}
	return nil
}

func (w *world) StartGuard(context.Context) error {
	w.record("start guard")
	w.mu.Lock()
	defer w.mu.Unlock()
	w.guardStopped = false
	return nil
}

func (w *world) GuardState(context.Context) (platform.UnitState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.guardStopped {
		return platform.UnitState{Active: platform.StateInactive}, nil
	}
	return platform.UnitState{Active: platform.StateActive}, nil
}

func (w *world) Instances(context.Context) ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	names := slices.Collect(maps.Keys(w.enabled))
	for u, s := range w.units {
		if s != platform.StateInactive {
			names = append(names, u.Profile)
		}
	}
	return names, nil
}

func (w *world) Leftovers(_ context.Context, profiles []string) ([]platform.Leftover, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []platform.Leftover
	for _, l := range w.leftovers {
		if profiles == nil || slices.Contains(profiles, l.Profile) {
			out = append(out, l)
		}
	}
	return out, nil
}

func (w *world) Remove(_ context.Context, l platform.Leftover) error {
	w.record("remove %s", l.What)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.leftovers = slices.DeleteFunc(w.leftovers, func(o platform.Leftover) bool { return o.What == l.What })
	return nil
}

func (w *world) NormalService(context.Context) (platform.UnitState, error) { return w.normal, nil }

func (w *world) Installation(context.Context, string, string) ([]platform.Problem, []string, error) {
	return nil, nil, nil
}

func (w *world) FilterChains(context.Context) ([]platform.FilterChain, error) { return nil, nil }

func (w *world) UDPPorts() (map[int]bool, error) { return map[int]bool{}, nil }

func (w *world) Start(ctx context.Context, u platform.Unit) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w.record("start %s", unitName(u))
	if err := w.startErr[u]; err != nil {
		return err
	}
	if w.onStart != nil {
		w.onStart(u)
	}
	if !u.Probe {
		if err := w.m.Gate(context.WithoutCancel(ctx), u.Profile); err != nil {
			// As systemd does for a unit that the gate skips.
			return w.m.Release(u.Profile, "exec-condition", "")
		}
	}
	w.setState(u, platform.StateActive)
	return nil
}

func (w *world) Stop(ctx context.Context, u platform.Unit) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w.state(u) == platform.StateInactive {
		return nil
	}
	w.record("stop %s", unitName(u))
	w.setState(u, platform.StateInactive)
	if !u.Probe {
		return w.m.Release(u.Profile, "success", "killed")
	}
	return nil
}

func (w *world) State(_ context.Context, u platform.Unit) (platform.UnitState, error) {
	active := w.state(u)
	w.mu.Lock()
	defer w.mu.Unlock()
	return platform.UnitState{Active: active, Enabled: !u.Probe && w.enabled[u.Profile]}, nil
}

func (w *world) Claims(_ context.Context, exclude []string) ([]collision.Claim, error) {
	claims := slices.Clone(w.host)
	for name, n := range w.networks {
		iface := "wt-" + name
		if w.noInterface || w.state(platform.Unit{Profile: name}) != platform.StateActive || slices.Contains(exclude, iface) {
			continue
		}
		claims = append(claims, collision.Claim{
			Prefix: netip.MustParsePrefix(n.overlay).Masked(), Kind: collision.KindOverlay, Interface: iface,
		})
		// NetBird installs its routes in the table of the host.
		w.mu.Lock()
		for _, r := range n.routes {
			if p, err := netip.ParsePrefix(r.Range); err == nil && r.Selected {
				claims = append(claims, collision.Claim{Prefix: p, Kind: collision.KindRoute, Interface: iface, Label: "route"})
			}
		}
		w.mu.Unlock()
	}
	return claims, nil
}

// HasInterface reports the interfaces of the host, also those without claims.
func (w *world) HasInterface(ctx context.Context, iface string) (bool, error) {
	claims, err := w.Claims(ctx, nil)
	return slices.Contains(w.bare, iface) ||
		slices.ContainsFunc(claims, func(c collision.Claim) bool { return c.Interface == iface }), err
}

// Routes has what the kernel has on the interface of a profile that runs.
func (w *world) Routes(_ context.Context, iface string) ([]netip.Prefix, error) {
	name := strings.TrimPrefix(iface, "wt-")
	n, ok := w.networks[name]
	if !ok || w.noInterface || w.state(platform.Unit{Profile: name}) != platform.StateActive {
		return nil, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []netip.Prefix{netip.MustParsePrefix(n.overlay).Masked()}
	for _, r := range n.routes {
		if !r.Selected {
			continue
		}
		for _, s := range append([]string{r.Range}, n.more[r.ID]...) {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p)
			}
		}
	}
	return append(out, n.unlisted...), nil
}

func (w *world) Check(context.Context) ([]platform.Problem, error) {
	if w.dnsProblem != "" {
		return []platform.Problem{{Summary: w.dnsProblem, Fatal: true}}, nil
	}
	return nil, nil
}

func (w *world) CheckVersion(context.Context) error { return w.versionErr }

func (w *world) Up(ctx context.Context, o netbird.UpOptions) error {
	profile := strings.TrimPrefix(o.Interface, "wt-")
	w.record("netbird up %s key=%v", profile, o.SetupKeyFile != "")
	if w.onUp != nil {
		if err := w.onUp(ctx, profile); err != nil {
			return err
		}
	}
	if w.upErr != nil {
		return w.upErr
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.loggedIn[profile] = true
	return nil
}

func (w *world) ClaimOwner(_ context.Context, socket string, uid int) error {
	w.record("claim owner %d", uid)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.owners[socket] = uid
	return w.claimErr
}

func (w *world) isSilent(profile string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.silent[profile]
}

type daemon struct {
	w       *world
	profile string
}

func (d daemon) Status(context.Context) (netbird.Status, error) {
	w := d.w
	if w.isSilent(d.profile) {
		return netbird.Status{}, errors.New("no answer")
	}
	if w.state(platform.Unit{Profile: d.profile}) != platform.StateActive &&
		w.state(platform.Unit{Profile: d.profile, Probe: true}) != platform.StateActive {
		return netbird.Status{}, errors.New("no socket")
	}
	w.mu.Lock()
	logged := w.loggedIn[d.profile]
	w.mu.Unlock()
	s := netbird.Status{Status: netbird.StatusNeedsLogin}
	if logged {
		n := w.networks[d.profile]
		s = netbird.Status{Status: netbird.StatusConnected, FullStatus: &netbird.FullStatus{
			ManagementState:  netbird.Endpoint{URL: "https://" + d.profile + ".test"},
			LocalPeer:        netbird.LocalPeer{IP: n.overlay},
			NetworksRevision: 1,
		}}
	}
	if w.onStatus != nil {
		w.onStatus(d.profile, &s)
	}
	return s, nil
}

func (d daemon) Networks(context.Context) ([]netbird.Network, error) {
	if d.w.isSilent(d.profile) {
		return nil, errors.New("no answer")
	}
	d.w.mu.Lock()
	defer d.w.mu.Unlock()
	n := d.w.networks[d.profile]
	n.lists++
	routes := slices.Clone(n.routes)
	for i, r := range routes {
		// As NetBird does, at random: here the list mostly has the first
		// range, and each 8th time another one.
		if more := n.more[r.ID]; len(more) > 0 && n.lists%8 == 0 {
			routes[i].Range = more[n.lists/8%len(more)]
		}
	}
	return routes, nil
}

func (d daemon) DeselectNetworks(_ context.Context, ids []string) error {
	return d.setSelected("deselect", ids, false)
}

func (d daemon) SelectNetworks(_ context.Context, ids []string) error {
	return d.setSelected("select", ids, true)
}

func (d daemon) setSelected(verb string, ids []string, selected bool) error {
	d.w.record("%s %s %s", verb, d.profile, strings.Join(ids, ","))
	d.w.mu.Lock()
	defer d.w.mu.Unlock()
	routes := d.w.networks[d.profile].routes
	for i := range routes {
		if slices.Contains(ids, routes[i].ID) {
			routes[i].Selected = selected
		}
	}
	return nil
}
