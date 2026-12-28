package lifecycle

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
	"github.com/dusansimic/multibird/internal/text"
)

// The guard repeats the check of "up" while the profiles run, because a server
// can change the routes and the computer can move to another network at any
// time. It only removes routes from profiles. It never stops a profile.

const (
	// guardInterval is the time between two reads. With the work of one read,
	// a route that collides is gone in less than 10 s.
	guardInterval = 5 * time.Second
	// guardFast is the time between two reads while a profile starts.
	guardFast = time.Second
	// startingTime limits the fast reads after a claim appears.
	startingTime = 30 * time.Second
	// guardReadTimeout limits the calls to one daemon.
	guardReadTimeout = 3 * time.Second
	// guardLockTimeout limits the wait for the lock. Another command that holds
	// it goes first: the guard tries again.
	guardLockTimeout = time.Second
	// A route comes back after at least cleanReads reads without a collision
	// that cover at least cleanTime.
	cleanReads = 3
	cleanTime  = 10 * time.Second
	// A route that the guard must remove again within flapWindow waits twice as
	// long as before, up to 2^maxFlaps times cleanTime.
	flapWindow = 10 * time.Minute
	maxFlaps   = 6
	// resolveTTL is how long the guard keeps the addresses of a server.
	resolveTTL = time.Minute
)

// Clock is the time of the guard. Tests give their own.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

// SystemClock is the Clock of the system.
type SystemClock struct{}

// Now implements Clock.
func (SystemClock) Now() time.Time { return time.Now() }

// After implements Clock.
func (SystemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

type routeKey struct{ profile, id string }

// cleanState counts the reads in which a removed route had no collision.
type cleanState struct {
	reads int
	since time.Time
}

type resolution struct {
	addrs []netip.Addr
	err   error
	time  time.Time
}

// Guard watches the profiles that start or run.
type Guard struct {
	m     *Manager
	clock Clock

	clean    map[routeKey]cleanState
	firstSaw map[string]time.Time
	resolved map[string]resolution
	// messages has, for each subject, the last message, so that the journal
	// gets each problem only once.
	messages map[string]string
}

// NewGuard returns a guard for the profiles of m.
func (m *Manager) NewGuard(clock Clock) *Guard {
	return &Guard{
		m: m, clock: clock,
		clean: map[routeKey]cleanState{}, firstSaw: map[string]time.Time{},
		resolved: map[string]resolution{}, messages: map[string]string{},
	}
}

// Run checks the profiles until ctx ends. A problem does not stop the guard: it
// writes it and tries again.
func (g *Guard) Run(ctx context.Context) error {
	for {
		next := g.Cycle(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-g.clock.After(next):
		}
	}
}

// view is what the guard knows about one profile that starts or runs.
type view struct {
	p      registry.Profile
	claim  registry.Networks
	memory registry.GuardMemory
	// live is true if the daemon gave its routes, and complete if it also gave
	// all other networks of the profile.
	live, complete bool
	// busy is true while "up" works on the profile. The guard then changes
	// nothing: "up" checks the profile itself.
	busy bool
	// base are the claims that are not routed networks.
	base []collision.Claim
	// used has the claims of the routes that the profile uses, and held those
	// of the routes that the guard removed, by route ID.
	used, held map[string][]collision.Claim
}

func (v *view) actionable() bool { return v.live && !v.busy }

// removal is a route that the guard takes away.
type removal struct {
	id     string
	claims []collision.Claim
	reason string
}

// plan is what one read leads to.
type plan struct {
	remove  map[string][]removal
	restore map[string][]string
	// drop has the memory entries that are not needed any more.
	drop   map[string][]string
	alerts map[string][]string
	clean  map[routeKey]cleanState
}

// Cycle reads the networks, changes what must change, and returns the time until
// the next read.
func (g *Guard) Cycle(ctx context.Context) time.Duration {
	next, err := g.cycle(ctx)
	if err != nil && ctx.Err() == nil {
		g.once("cycle", fmt.Sprintf("guard: %v", err))
		return guardInterval
	}
	delete(g.messages, "cycle")
	return next
}

func (g *Guard) cycle(ctx context.Context) (time.Duration, error) {
	views, host, err := g.observe(ctx)
	if err != nil {
		return 0, err
	}
	next := g.interval(views)
	p := g.plan(views, host)
	if !g.changes(views, p) {
		g.commit(p)
		return next, nil
	}

	// Take the lock only for a change, and never make another command wait long.
	limited, cancel := context.WithTimeout(ctx, guardLockTimeout)
	defer cancel()
	unlock, err := g.m.Lock(limited, nil)
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		g.commit(p)
		return guardFast, nil
	}
	defer unlock()
	// Another command can have changed everything in the meantime.
	if views, host, err = g.observe(ctx); err != nil {
		return 0, err
	}
	p = g.plan(views, host)
	g.commit(p)
	return next, g.apply(ctx, views, p)
}

// interval is short while a profile that started a moment ago has no routes yet.
func (g *Guard) interval(views []*view) time.Duration {
	now := g.clock.Now()
	seen := map[string]bool{}
	next := guardInterval
	for _, v := range views {
		seen[v.p.Name] = true
		if _, ok := g.firstSaw[v.p.Name]; !ok {
			g.firstSaw[v.p.Name] = now
		}
		if !v.complete && now.Sub(g.firstSaw[v.p.Name]) < startingTime {
			next = guardFast
		}
	}
	maps.DeleteFunc(g.firstSaw, func(name string, _ time.Time) bool { return !seen[name] })
	return next
}

// observe reads the profiles that have a claim, and the host without their
// interfaces: their claims tell more, as in "up".
func (g *Guard) observe(ctx context.Context) ([]*view, []collision.Claim, error) {
	reg, err := g.m.Store.Load()
	if err != nil {
		return nil, nil, err
	}
	claimed, err := g.m.Store.ClaimNames()
	if err != nil {
		return nil, nil, err
	}
	var views []*view
	var interfaces []string
	for _, name := range reg.Names() {
		if !slices.Contains(claimed, name) {
			continue
		}
		p, err := reg.Get(name)
		if err != nil {
			return nil, nil, err
		}
		claim, err := g.m.Store.Claim(name)
		if errors.Is(err, fs.ErrNotExist) {
			// The unit stopped a moment ago.
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		v := &view{p: p, claim: claim, memory: g.memory(name)}
		if v.busy, err = g.m.Store.Held(name); err != nil {
			return nil, nil, err
		}
		g.read(ctx, v)
		views = append(views, v)
		interfaces = append(interfaces, p.Interface())
	}
	host, err := g.m.HostNet.Claims(ctx, interfaces)
	if err != nil {
		return nil, nil, fmt.Errorf("read the networks of the host: %w", err)
	}
	return views, host, nil
}

func (g *Guard) memory(profile string) registry.GuardMemory {
	memory, err := g.m.Store.GuardMemory(profile)
	if err == nil {
		return memory
	}
	to, moveErr := g.m.Store.SetAsideGuardMemory(profile)
	if moveErr != nil {
		g.once("memory "+profile, fmt.Sprintf("guard: profile %s: %v: %v", profile, err, moveErr))
		return memory
	}
	g.m.logf("guard: profile %s: cannot read the memory of the guard: %v. It is now at %s. Routes that the guard removed stay skipped: use them again with multibird up %s --use-route <id>",
		profile, err, to, profile)
	return memory
}

// read fills the view from the daemon, or from the claim if the daemon does not
// answer.
func (g *Guard) read(ctx context.Context, v *view) {
	v.base, v.used = byRoute(v.claim.Claims)
	v.held = map[string][]collision.Claim{}

	ctx, cancel := context.WithTimeout(ctx, guardReadTimeout)
	defer cancel()
	problem := g.readDaemon(ctx, v)
	key := "daemon " + v.p.Name
	switch {
	case problem == nil:
		delete(g.messages, key)
	// A profile that starts has no routes for a moment, which is normal.
	case g.clock.Now().Sub(g.firstSeen(v.p.Name)) >= startingTime:
		g.once(key, fmt.Sprintf("guard: profile %s: cannot read its routes, so it cannot change them: %v", v.p.Name, problem))
	}
}

func (g *Guard) firstSeen(profile string) time.Time {
	if t, ok := g.firstSaw[profile]; ok {
		return t
	}
	return g.clock.Now()
}

func (g *Guard) readDaemon(ctx context.Context, v *view) error {
	d := g.m.Daemon(v.p.Name)
	status, err := d.Status(ctx)
	if err != nil {
		return err
	}
	// The daemon lists the routes also while it connects again. This matters:
	// a route that contains the gateway of the host stops the connection.
	networks, err := d.Networks(ctx)
	if err != nil {
		return err
	}
	full := status.FullStatus
	connected := status.Status == netbird.StatusConnected && full != nil && full.NetworksRevision != 0
	if len(networks) == 0 && !connected {
		return errors.New("no network map yet")
	}
	routes, err := g.m.HostNet.Routes(ctx, v.p.Interface())
	if err != nil {
		return fmt.Errorf("read the routes of %s: %w", v.p.Interface(), err)
	}
	mustReadAgain, err := incomplete(v, networks, routes)
	if err != nil {
		return err
	}
	if mustReadAgain {
		if networks, err = listNetworks(ctx, d); err != nil {
			return err
		}
	}
	// The overlay and each listed network, also one that is not used: together
	// they explain the routes on the interface.
	known := overlays(v.claim.Claims)

	used, held := map[string][]collision.Claim{}, map[string][]collision.Claim{}
	for _, n := range networks {
		resolved := map[string][]string{}
		for domain, list := range n.ResolvedIPs {
			resolved[domain] = list.IPs
		}
		claims, err := collision.NetworkClaims(v.p.Name, n.ID, n.Range, n.Domains, resolved)
		if err != nil {
			return err
		}
		known = append(known, claims...)
		_, routed := byRoute(claims)
		for id, c := range routed {
			if n.Selected {
				used[id] = c
			} else if e := v.memory.Route(id); e != nil && e.Removed {
				held[id] = c
			}
		}
	}

	if connected && full.LocalPeer.IP != "" {
		claims, warnings, err := netbird.Claims(ctx, v.p.Name, status, networks, g.resolve)
		if err != nil {
			return err
		}
		if len(warnings) > 0 {
			g.once("resolve "+v.p.Name, fmt.Sprintf("guard: profile %s: %s", v.p.Name, strings.Join(warnings, "; ")))
		} else {
			delete(g.messages, "resolve "+v.p.Name)
		}
		v.base, _ = byRoute(claims)
		known = append(known, overlays(claims)...)
		v.complete = true
	}
	v.base = append(slices.DeleteFunc(v.base, isUnlisted), unlisted(v.p, known, routes)...)
	v.live, v.used, v.held = true, used, held
	return nil
}

// incomplete reports whether one read of the list can miss a network: the
// interface has a route that it does not explain, or a removed route had more
// networks than it shows now.
func incomplete(v *view, networks []netbird.Network, routes []netip.Prefix) (bool, error) {
	known := overlays(v.claim.Claims)
	for _, n := range networks {
		claims, err := collision.NetworkClaims(v.p.Name, n.ID, n.Range, n.Domains, nil)
		if len(n.Domains) > 0 {
			resolved := map[string][]string{}
			for domain, list := range n.ResolvedIPs {
				resolved[domain] = list.IPs
			}
			claims, err = collision.NetworkClaims(v.p.Name, n.ID, n.Range, n.Domains, resolved)
		}
		if err != nil {
			return false, err
		}
		if e := v.memory.Route(n.ID); e != nil && e.Removed && len(e.Networks) > len(claims) {
			return true, nil
		}
		known = append(known, claims...)
	}
	return len(unlisted(v.p, known, routes)) > 0, nil
}

func overlays(claims []collision.Claim) []collision.Claim {
	return slices.DeleteFunc(slices.Clone(claims), func(c collision.Claim) bool { return c.Kind != collision.KindOverlay })
}

// isUnlisted reports whether a claim is a network that the list of the daemon
// does not show. The guard cannot remove it.
func isUnlisted(c collision.Claim) bool {
	return c.Kind == collision.KindRouted && c.RouteID == ""
}

// byRoute splits claims into the routed networks of each route and the rest.
func byRoute(claims []collision.Claim) (rest []collision.Claim, routes map[string][]collision.Claim) {
	routes = map[string][]collision.Claim{}
	for _, c := range claims {
		if c.Kind == collision.KindRouted && !isUnlisted(c) {
			routes[c.RouteID] = append(routes[c.RouteID], c)
		} else {
			rest = append(rest, c)
		}
	}
	return rest, routes
}

// resolve keeps the addresses of the servers: a read every few seconds must not
// ask the DNS server each time, and a new network can have no DNS for a while.
func (g *Guard) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	now := g.clock.Now()
	last, ok := g.resolved[host]
	if ok && now.Sub(last.time) < resolveTTL {
		return slices.Clone(last.addrs), last.err
	}
	addrs, err := g.m.Resolve(ctx, host)
	if err != nil && len(last.addrs) > 0 {
		addrs, err = last.addrs, nil
	}
	g.resolved[host] = resolution{addrs: slices.Clone(addrs), err: err, time: now}
	return addrs, err
}

type candidate struct {
	v     *view
	id    string
	since time.Time
}

// compareAge orders routes from the oldest to the newest. Between two profiles
// that got a route at the same time, the one that was added first wins.
func compareAge(a, b candidate) int {
	return cmp.Or(a.since.Compare(b.since), cmp.Compare(a.v.p.Index, b.v.p.Index), cmp.Compare(a.id, b.id))
}

// since is when the profile got the route. A route that is not in the claim is
// new.
func since(v *view, claims []collision.Claim, now time.Time) time.Time {
	var newest time.Time
	for _, c := range claims {
		t, ok := v.claim.Since[c.Prefix]
		if !ok {
			return now
		}
		if t.After(newest) {
			newest = t
		}
	}
	return newest
}

// check returns the BLOCK findings of one route against the host, its own
// servers and what is accepted of the other profiles.
func check(c candidate, claims, host []collision.Claim, accepted map[string][]collision.Claim) []collision.Finding {
	own := slices.Clone(claims)
	for _, b := range c.v.base {
		if b.Kind == collision.KindTransport {
			own = append(own, b)
		}
	}
	var others []collision.Claim
	for _, name := range slices.Sorted(maps.Keys(accepted)) {
		if name != c.v.p.Name {
			others = append(others, accepted[name]...)
		}
	}
	return blocking(c.v, own, host, others)
}

// plan accepts the routes one after the other, from the oldest to the newest.
// Each one is checked against the host and against what is accepted of the other
// profiles, so of two routes that collide, the newer one gives way. A route that
// the guard removed comes after all routes in use.
func (g *Guard) plan(views []*view, host []collision.Claim) plan {
	now := g.clock.Now()
	p := plan{
		remove: map[string][]removal{}, restore: map[string][]string{}, drop: map[string][]string{},
		alerts: map[string][]string{}, clean: map[routeKey]cleanState{},
	}
	accepted := map[string][]collision.Claim{}
	var used, held []candidate
	for _, v := range views {
		accepted[v.p.Name] = unaccepted(v.p, v.base)
		for id, claims := range v.used {
			used = append(used, candidate{v, id, since(v, claims, now)})
		}
		for id := range v.held {
			held = append(held, candidate{v, id, v.memory.Route(id).Since})
		}
	}
	slices.SortFunc(used, compareAge)
	slices.SortFunc(held, compareAge)

	for _, c := range used {
		claims := c.v.used[c.id]
		// What the guard cannot remove is in use, whatever the check says.
		if c.v.actionable() {
			if f := check(c, claims, host, accepted); len(f) > 0 {
				p.remove[c.v.p.Name] = append(p.remove[c.v.p.Name], removal{id: c.id, claims: claims, reason: f[0].Reason()})
				continue
			}
		}
		accepted[c.v.p.Name] = append(accepted[c.v.p.Name], claims...)
	}

	for _, c := range held {
		if !c.v.actionable() {
			continue
		}
		claims := c.v.held[c.id]
		if len(check(c, claims, host, accepted)) > 0 {
			continue
		}
		// A route that can come back keeps the next one out.
		accepted[c.v.p.Name] = append(accepted[c.v.p.Name], claims...)
		key := routeKey{c.v.p.Name, c.id}
		state, ok := g.clean[key]
		if !ok {
			state = cleanState{since: now}
		}
		state.reads++
		p.clean[key] = state
		flaps := min(c.v.memory.Route(c.id).Flaps, maxFlaps)
		if state.reads >= cleanReads && now.Sub(state.since) >= cleanTime<<flaps {
			p.restore[c.v.p.Name] = append(p.restore[c.v.p.Name], c.id)
		}
	}

	for _, v := range views {
		if !v.actionable() {
			continue
		}
		for _, e := range v.memory.Routes {
			_, inUse := v.used[e.ID]
			removing := slices.ContainsFunc(p.remove[v.p.Name], func(r removal) bool { return r.id == e.ID })
			// A route that was removed and is in use again is the choice of the
			// user. A restored one that stays is not a risk any more.
			if e.Removed && inUse && !removing || !e.Removed && !removing && now.Sub(e.Restored) >= flapWindow {
				p.drop[v.p.Name] = append(p.drop[v.p.Name], e.ID)
			}
		}
	}

	for _, v := range views {
		p.alerts[v.p.Name] = append(overlayAlerts(v, views, host), unlistedAlerts(v, host, accepted)...)
	}
	return p
}

// blocking returns the BLOCK findings of claims of a profile, checked as "up"
// checks them: with the accepted overlaps of the profile and the --strict of its
// start. A server of the profile in a route of another profile is not among
// them: the check of that route finds it.
func blocking(v *view, claims, host, others []collision.Claim) []collision.Finding {
	report := compareWith(v.p, claims, host, others, collision.Options{Strict: v.claim.Strict})
	return slices.DeleteFunc(report.Findings, func(f collision.Finding) bool {
		return f.Severity != collision.Block || f.Candidate.Kind == collision.KindTransport
	})
}

// unlistedAlerts finds the collisions of the networks that the list of the
// daemon does not show.
func unlistedAlerts(v *view, host []collision.Claim, accepted map[string][]collision.Claim) []string {
	var own []collision.Claim
	found := false
	for _, c := range v.base {
		if isUnlisted(c) || c.Kind == collision.KindTransport {
			own = append(own, c)
			found = found || isUnlisted(c)
		}
	}
	if !found {
		return nil
	}
	var others []collision.Claim
	for _, name := range slices.Sorted(maps.Keys(accepted)) {
		if name != v.p.Name {
			others = append(others, accepted[name]...)
		}
	}
	var alerts []string
	for _, f := range blocking(v, own, host, others) {
		alerts = append(alerts, fmt.Sprintf("the network %s. NetBird installs it, but does not list it, so multibird cannot skip it: stop the profile with multibird down %s",
			f.Reason(), v.p.Name))
	}
	return alerts
}

// overlayAlerts finds the collisions of the overlay network of a profile. The
// guard cannot remove an overlay, so it only reports them.
func overlayAlerts(v *view, views []*view, host []collision.Claim) []string {
	addresses := func(claims []collision.Claim) []collision.Claim {
		return slices.DeleteFunc(slices.Clone(claims), func(c collision.Claim) bool {
			return c.Kind != collision.KindOverlay && c.Kind != collision.KindTransport
		})
	}
	var others []collision.Claim
	for _, other := range views {
		if other != v {
			others = append(others, addresses(other.base)...)
		}
	}
	var alerts []string
	for _, f := range blocking(v, addresses(v.base), host, others) {
		if f.Candidate.Kind == collision.KindOverlay {
			alerts = append(alerts, "the overlay network "+f.Reason()+": peers of this network can be unreachable")
		}
	}
	return alerts
}

// desired returns the claim that a profile must have after the plan.
func desired(v *view, p plan) registry.Networks {
	name := v.p.Name
	n := v.claim
	n.Alerts = p.alerts[name]
	gone := map[string]bool{}
	for _, r := range p.remove[name] {
		gone[r.id] = true
	}
	// Without all details from the daemon, the claim only changes with a change
	// of the routes.
	if !v.live || !v.complete && len(gone) == 0 && len(p.restore[name]) == 0 {
		return n
	}
	claims := slices.Clone(v.base)
	for _, id := range slices.Sorted(maps.Keys(v.used)) {
		if !gone[id] {
			claims = append(claims, v.used[id]...)
		}
	}
	for _, id := range p.restore[name] {
		claims = append(claims, v.held[id]...)
	}
	n.Claims = claims
	return n
}

func sameClaims(a, b []collision.Claim) bool {
	set := func(claims []collision.Claim) map[collision.Claim]bool {
		out := map[collision.Claim]bool{}
		for _, c := range claims {
			out[c] = true
		}
		return out
	}
	return maps.Equal(set(a), set(b))
}

func (g *Guard) changes(views []*view, p plan) bool {
	for _, v := range views {
		if v.busy {
			continue
		}
		name := v.p.Name
		if len(p.remove[name])+len(p.restore[name])+len(p.drop[name]) > 0 {
			return true
		}
		n := desired(v, p)
		if !sameClaims(n.Claims, v.claim.Claims) || !slices.Equal(n.Alerts, v.claim.Alerts) {
			return true
		}
	}
	return false
}

func (g *Guard) commit(p plan) { g.clean = p.clean }

// apply does the changes. The caller holds the lock.
func (g *Guard) apply(ctx context.Context, views []*view, p plan) error {
	var errs []error
	for _, v := range views {
		if v.busy {
			continue
		}
		errs = append(errs, g.applyProfile(ctx, v, p))
	}
	return errors.Join(errs...)
}

func (g *Guard) applyProfile(ctx context.Context, v *view, p plan) error {
	name := v.p.Name
	now := g.clock.Now()
	d := g.m.Daemon(name)
	daemonCtx, cancel := context.WithTimeout(ctx, guardReadTimeout)
	defer cancel()

	g.report(v, p.alerts[name])

	memory := v.memory
	memory.Routes = slices.Clone(memory.Routes)
	dropped := memory.Forget(p.drop[name]...)

	var ids []string
	for _, r := range p.remove[name] {
		ids = append(ids, r.id)
		entry := registry.GuardRoute{ID: r.id, Removed: true, Reason: r.reason, Since: now}
		for _, c := range r.claims {
			entry.Networks = append(entry.Networks, c.Prefix)
		}
		old := memory.Route(r.id)
		switch {
		case old == nil:
			memory.Routes = append(memory.Routes, entry)
			continue
		case old.Removed:
			entry.Flaps, entry.Since = old.Flaps, old.Since
		case now.Sub(old.Restored) < flapWindow:
			entry.Flaps = min(old.Flaps+1, maxFlaps)
		}
		*old = entry
	}
	// The memory comes first: a route that is removed and not known would stay
	// hidden for ever.
	if dropped || len(ids) > 0 {
		if err := g.m.Store.SaveGuardMemory(memory); err != nil {
			return err
		}
	}
	if len(ids) > 0 {
		if err := d.DeselectNetworks(daemonCtx, ids); err != nil {
			return fmt.Errorf("profile %s: skip the routes %s: %w", name, strings.Join(ids, ", "), err)
		}
		for _, r := range p.remove[name] {
			g.m.logf("guard: profile %s: skipped the route %s: %s. The profile stays connected. The guard uses the route again when the collision is gone",
				name, text.Line(r.id), r.reason)
		}
	}

	if restore := p.restore[name]; len(restore) > 0 {
		if err := d.SelectNetworks(daemonCtx, restore); err != nil {
			return fmt.Errorf("profile %s: use the routes %s again: %w", name, strings.Join(restore, ", "), err)
		}
		for _, id := range restore {
			e := memory.Route(id)
			e.Removed, e.Restored = false, now
			g.m.logf("guard: profile %s: uses the route %s again: the collision is gone", name, text.Line(id))
		}
		if err := g.m.Store.SaveGuardMemory(memory); err != nil {
			return err
		}
	}

	return g.save(ctx, v, desired(v, p))
}

// save writes the claim and the snapshot if they changed, so that the gate and
// the other profiles see the current networks.
func (g *Guard) save(ctx context.Context, v *view, n registry.Networks) error {
	networks := !sameClaims(n.Claims, v.claim.Claims)
	if !networks && slices.Equal(n.Alerts, v.claim.Alerts) {
		return nil
	}
	n.Time = g.clock.Now().UTC()
	if err := g.m.Store.SaveClaim(n); err != nil {
		return err
	}
	if networks {
		snapshot := registry.NewNetworks(v.p.Name, n.Claims)
		if err := g.m.Store.SaveSnapshot(snapshot); err != nil {
			return err
		}
	}
	// A unit can stop by itself at any time, and its release takes no lock.
	state, err := g.m.Service.State(ctx, platform.Unit{Profile: v.p.Name})
	if err != nil {
		return err
	}
	if !running(state) {
		return g.m.Store.RemoveClaim(v.p.Name)
	}
	return nil
}

// report writes new and solved alerts to the journal.
func (g *Guard) report(v *view, alerts []string) {
	for _, a := range alerts {
		if !slices.Contains(v.claim.Alerts, a) {
			g.m.logf("guard: profile %s: warning: %s", v.p.Name, a)
		}
	}
	for _, a := range v.claim.Alerts {
		if !slices.Contains(alerts, a) {
			g.m.logf("guard: profile %s: solved: %s", v.p.Name, a)
		}
	}
}

// once writes a message if the last one about the subject was different.
func (g *Guard) once(subject, message string) {
	if g.messages[subject] == message {
		return
	}
	g.messages[subject] = message
	g.m.logf("%s", message)
}

// EnsureGuard starts the guard if a profile starts or runs and the guard does
// not: the units of the profiles start it, but the user can stop it.
func (m *Manager) EnsureGuard(ctx context.Context) error {
	names, err := m.Store.ClaimNames()
	if err != nil || len(names) == 0 {
		return err
	}
	state, err := m.Service.GuardState(ctx)
	if err != nil || running(state) {
		return err
	}
	return m.Service.StartGuard(ctx)
}

// guardRemoved returns the routes of a profile that the guard holds back. A
// memory that cannot be read is only a warning.
func (m *Manager) guardRemoved(profile string) []registry.GuardRoute {
	memory, err := m.Store.GuardMemory(profile)
	if err != nil {
		m.logf("warning: profile %s: %v", profile, err)
	}
	return memory.Removed()
}

// forgetRoutes makes these routes the choice of the user: the guard does not
// use them again by itself. The caller holds the lock.
func (m *Manager) forgetRoutes(profile string, ids []string) error {
	memory, err := m.Store.GuardMemory(profile)
	if err != nil {
		m.logf("warning: profile %s: %v", profile, err)
		return nil
	}
	if !memory.Forget(ids...) {
		return nil
	}
	return m.Store.SaveGuardMemory(memory)
}
