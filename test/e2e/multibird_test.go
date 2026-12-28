//go:build e2e

package e2e

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dusansimic/multibird/test/lab"
)

// commandTimeout ends a multibird command that hangs.
const commandTimeout = 90 * time.Second

// multibirdHost is a host with an installed multibird.
type multibirdHost struct {
	*lab.Host
	t *testing.T
}

func startMultibirdHost(t *testing.T) multibirdHost {
	t.Helper()
	h := multibirdHost{Host: startHost(t), t: t}
	if err := h.Copy(t.Context(), binary, "/usr/local/bin/multibird"); err != nil {
		t.Fatal(err)
	}
	h.run("multibird", "install")
	// A new interface gets its IPv6 link-local address after a short time. This
	// is not a change that a test must see.
	err := lab.WaitFor(t.Context(), reachTimeout, "the addresses of the host", func(ctx context.Context) (bool, error) {
		out, err := h.Exec(ctx, "ip", "-6", "addr", "show", "tentative")
		return out == "", err
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h multibirdHost) run(args ...string) string {
	h.t.Helper()
	return run(h.t, h.Host, args...)
}

// result runs a command that can fail. output has both output streams.
func (h multibirdHost) result(args ...string) (output string, code int) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), commandTimeout)
	defer cancel()
	out, err := h.Exec(ctx, args...)
	var exit *lab.ExitError
	if errors.As(err, &exit) {
		return exit.Stdout + exit.Stderr, exit.Code
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return out, 0
}

// expect runs a command and checks its exit code.
func (h multibirdHost) expect(code int, args ...string) string {
	h.t.Helper()
	out, got := h.result(args...)
	if got != code {
		h.t.Fatalf("%s: exit code %d, want %d:\n%s", strings.Join(args, " "), got, code, out)
	}
	return out
}

// tenant makes a group for this host in a network. The purpose makes the name of
// the group unique for the host.
func (h multibirdHost) tenant(n lab.Network, purpose string) *lab.Tenant {
	h.t.Helper()
	tenant, err := env.NewTenant(h.t.Context(), n, h.Hostname()+"-"+purpose)
	if err != nil {
		h.t.Fatal(err)
	}
	// This runs before the removal of the host, which the group permits.
	h.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := tenant.Remove(ctx); err != nil {
			h.t.Error(err)
		}
	})
	return tenant
}

// add registers a profile for a network. The setup key goes through standard
// input, so it is not in a process list of the host.
func (h multibirdHost) add(name string, n lab.Network) *lab.Tenant {
	h.t.Helper()
	tenant := h.tenant(n, name)
	_, err := h.ExecInput(h.t.Context(), tenant.SetupKey,
		"multibird", "add", name, "--management-url", env.ManagementURL(n), "--setup-key-file", "-")
	if err != nil {
		h.t.Fatal(err)
	}
	return tenant
}

// hostNetwork is the network configuration of a host: interfaces, addresses,
// routes of all tables, rules, firewall and DNS.
func (h multibirdHost) hostNetwork() string {
	h.t.Helper()
	return withoutPeers(h.run("sh", "-ec", `
		ip -o link show
		ip -o addr show | sed 's/ *valid_lft.*//'
		ip -4 route show table all
		ip -6 route show table all | sed 's/ expires [0-9]*sec//'
		ip -4 rule show
		ip -6 rule show
		nft --stateless list ruleset
		resolvectl dns
		resolvectl domain
	`))
}

func (h multibirdHost) assertUnchanged(before string) {
	h.t.Helper()
	if after := h.hostNetwork(); after != before {
		h.t.Errorf("the network of the host changed.\nBefore:\n%s\nAfter:\n%s", before, after)
	}
}

func (h multibirdHost) unitState(unit string) string {
	h.t.Helper()
	return strings.TrimSpace(h.run("systemctl", "show", unit, "--property=ActiveState", "--value"))
}

// assertStopped checks that nothing of a profile runs or is reserved.
func (h multibirdHost) assertStopped(name string) {
	h.t.Helper()
	for _, unit := range []string{"multibird@" + name, "multibird-probe@" + name} {
		if state := h.unitState(unit); state != "inactive" {
			h.t.Errorf("%s is %s, want inactive", unit, state)
		}
	}
	h.expect(1, "test", "-e", "/run/multibird/claims/"+name+".json")
	h.expect(1, "ip", "link", "show", "wt-"+name)
}

// assertProfile checks that a profile reaches its router and its LAN through its
// own interface and its own firewall table.
func (h multibirdHost) assertProfile(name string, n lab.Network) {
	h.t.Helper()
	router, err := env.RouterIP(h.t.Context(), n)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, addr := range []netip.Addr{router, n.LANAddr} {
		waitReachable(h.t, h.Host, addr)
		if dev := routeDevice(h.t, h.Host, addr); dev != "wt-"+name {
			h.t.Fatalf("route to %s uses %s, want wt-%s", addr, dev, name)
		}
	}
	h.run("nft", "list", "table", "ip", "netbird-"+name)
}

// isolation is what another profile must not change: the routes of a profile and
// its firewall rules, in its own table and in the tables of iptables.
func (h multibirdHost) isolation(name string) string {
	h.t.Helper()
	routes := h.run("ip", "route", "show", "table", "all", "dev", "wt-"+name)
	table := h.run("nft", "--stateless", "--terse", "list", "table", "ip", "netbird-"+name)
	shared := h.run("sh", "-ec", "{ iptables -S; ip6tables -S; } | { grep -w -- wt-"+name+" || true; }")
	return routes + ownRules(table, "wt-"+name) + shared
}

// withoutPeers removes the parts of a firewall that depend on the peers of a
// network. Other tests add peers to the same network at any time: the sets of
// peers change, and NetBird adds or removes rules that are equal without them.
func withoutPeers(state string) string {
	state = peerSet.ReplaceAllString(state, "")
	state = peerMatch.ReplaceAllString(state, "$1 saddr PEERS")
	lines := slices.DeleteFunc(strings.Split(state, "\n"), func(line string) bool {
		return strings.TrimSpace(line) == ""
	})
	return strings.Join(slices.Compact(lines), "\n") + "\n"
}

var (
	peerSet   = regexp.MustCompile(`(?s)\tset nb-[0-9a-f]+ \{.*?\n\t\}\n`)
	peerMatch = regexp.MustCompile(`(ip6?) saddr (@nb-[0-9a-f]+|[0-9a-f.:/]+)`)
)

// ownRules is a firewall table of a profile without the peers and without the
// rules that other daemons add to permit their own interface.
func ownRules(table, iface string) string {
	var own []string
	for line := range strings.Lines(withoutPeers(table)) {
		if strings.Contains(line, `name "wt`) && !strings.Contains(line, `"`+iface+`"`) {
			continue
		}
		own = append(own, line)
	}
	return strings.Join(own, "")
}

// assertNoIptables checks that no managed daemon uses the chains of iptables,
// which have the same names for all daemons.
func (h multibirdHost) assertNoIptables() {
	h.t.Helper()
	if rules := h.run("sh", "-ec", "iptables-save; ip6tables-save"); strings.Contains(rules, "NETBIRD") {
		h.t.Errorf("a daemon uses iptables:\n%s", rules)
	}
}

// Test 1 and 2 of the plan: two profiles run, and a stop or a start of one does
// not change the other.
func TestTwoProfiles(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	h.add("a", a)
	h.add("b", b)

	out := h.expect(0, "multibird", "up", "--all")
	for _, want := range []string{"a: connected", "b: connected", "interface wt-b"} {
		if !strings.Contains(out, want) {
			t.Errorf("output of up has no %q:\n%s", want, out)
		}
	}
	h.assertProfile("a", a)
	h.assertProfile("b", b)
	// Also on a computer with no iptables rules.
	h.assertNftables("a")
	h.assertNftables("b")
	h.assertNoIptables()
	// The setup keys are used, so they are gone.
	if keys := h.run("find", "/var/lib/multibird/profiles", "-name", "setup-key"); keys != "" {
		t.Errorf("setup keys stay after the login:\n%s", keys)
	}

	// A second up of a running profile changes nothing.
	started := h.run("systemctl", "show", "multibird@a", "--property=MainPID")
	before := h.hostNetwork()
	out = h.expect(0, "multibird", "up", "a")
	if !strings.Contains(out, "runs already") {
		t.Errorf("output of a second up:\n%s", out)
	}
	h.assertUnchanged(before)
	if now := h.run("systemctl", "show", "multibird@a", "--property=MainPID"); now != started {
		t.Errorf("the daemon of a started again: %s, before %s", now, started)
	}

	for _, pair := range []struct {
		stop, keep string
		network    lab.Network
		other      lab.Network
	}{{stop: "a", keep: "b", network: a, other: b}, {stop: "b", keep: "a", network: b, other: a}} {
		want := h.isolation(pair.keep)
		h.expect(0, "multibird", "down", pair.stop)
		h.assertStopped(pair.stop)
		h.assertProfile(pair.keep, pair.other)
		if got := h.isolation(pair.keep); got != want {
			t.Errorf("the stop of %s changed %s.\nBefore:\n%s\nAfter:\n%s", pair.stop, pair.keep, want, got)
		}

		h.expect(0, "multibird", "up", pair.stop)
		h.assertProfile(pair.stop, pair.network)
		h.assertProfile(pair.keep, pair.other)
		if got := h.isolation(pair.keep); got != want {
			t.Errorf("the start of %s changed %s.\nBefore:\n%s\nAfter:\n%s", pair.stop, pair.keep, want, got)
		}
	}

	out = h.expect(0, "multibird", "list")
	for _, want := range []string{"connected", "wt-a", "wt-b"} {
		if !strings.Contains(out, want) {
			t.Errorf("output of list has no %q:\n%s", want, out)
		}
	}
	h.expect(0, "multibird", "down", "--all")
	h.assertStopped("a")
	h.assertStopped("b")
}

// Test 3 of the plan: the same with the normal netbird service as one of the two.
func TestWithTheStockService(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()

	h.run("netbird", "service", "install")
	h.run("netbird", "service", "start")
	err := lab.WaitFor(t.Context(), reachTimeout, "the stock service", func(ctx context.Context) (bool, error) {
		_, err := h.Exec(ctx, "test", "-S", "/var/run/netbird.sock")
		return err == nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	stock := h.tenant(a, "stock")
	if _, err := h.ExecInput(t.Context(), stock.SetupKey, "sh", "-c", "umask 077; cat >/root/stock.key"); err != nil {
		t.Fatal(err)
	}
	stockUp := func() {
		t.Helper()
		h.run("netbird", "up", "--setup-key-file", "/root/stock.key", "--management-url", env.ManagementURL(a))
		waitReachable(t, h.Host, a.LANAddr)
		if dev := routeDevice(t, h.Host, a.LANAddr); dev != "wt0" {
			t.Fatalf("route to %s uses %s, want wt0", a.LANAddr, dev)
		}
	}
	stockUp()
	// The routes and the firewall rules of the stock service. It starts with its
	// iptables manager and, after a restart, can select its nftables manager:
	// read the rules of both. The rules of the peers change when other tests add
	// peers to the network.
	stockState := func() string {
		t.Helper()
		return h.run("sh", "-ec", `
			ip route show table 7120
			ip route show dev wt0
			ip rule show
			iptables -S >/dev/null
			iptables-save | grep -E 'NETBIRD|wt0' | sed 's/ *\[[0-9:]*\]//' | grep -vE -- '-[sd] [0-9]|match-set' | sort
			nft --stateless list table ip netbird 2>/dev/null | grep '"wt0"' | grep -v saddr || true
		`)
	}
	assertStock := func(change, want string) {
		t.Helper()
		waitReachable(t, h.Host, a.LANAddr)
		if got := stockState(); got != want {
			t.Errorf("%s changed the stock service.\nBefore:\n%s\nAfter:\n%s", change, want, got)
		}
	}

	h.add("b", b)
	want := stockState()
	h.expect(0, "multibird", "up", "b")
	h.assertProfile("b", b)
	assertStock("the start of b", want)

	want = h.isolation("b")
	h.run("systemctl", "stop", "netbird")
	h.assertProfile("b", b)
	if got := h.isolation("b"); got != want {
		t.Errorf("the stop of the stock service changed b.\nBefore:\n%s\nAfter:\n%s", want, got)
	}
	h.run("systemctl", "start", "netbird")
	stockUp()
	h.assertProfile("b", b)
	if got := h.isolation("b"); got != want {
		t.Errorf("the start of the stock service changed b.\nBefore:\n%s\nAfter:\n%s", want, got)
	}

	want = stockState()
	h.expect(0, "multibird", "down", "b")
	assertStock("the stop of b", want)
	want = stockState()
	h.expect(0, "multibird", "up", "b")
	h.assertProfile("b", b)
	assertStock("the start of b", want)

	// multibird sees the networks of the stock service: a profile of the same
	// network collides with them.
	h.add("a", a)
	out := h.expect(3, "multibird", "up", "a")
	if !strings.Contains(out, "wt0") {
		t.Errorf("the report does not name wt0:\n%s", out)
	}
	h.assertStopped("a")
	waitReachable(t, h.Host, a.LANAddr)
}

// Test 4 of the plan: the same overlay range in two accounts.
func TestOverlayCollision(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	h.add("a", lab.NetworkA())
	h.add("c", lab.NetworkC())

	out := h.expect(3, "multibird", "up", "a", "c")
	for _, want := range []string{"a: connected", "BLOCK  100.71.0.0/16", "network range"} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q:\n%s", want, out)
		}
	}
	h.assertStopped("c")
	// The failure of c does not stop a.
	h.assertProfile("a", lab.NetworkA())

	before := h.hostNetwork()
	h.expect(3, "multibird", "up", "c")
	h.assertUnchanged(before)
	h.assertStopped("c")

	// --allow-overlap does not apply to overlay networks.
	h.expect(3, "multibird", "up", "c", "--allow-overlap", "100.71.0.0/16")
	h.assertStopped("c")
}

// Test 5 and 6 of the plan: a route that is equal to the LAN of the host, and
// --skip-route.
func TestRouteEqualToLAN(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a := lab.NetworkA()
	tenant := h.add("a", a)
	lan := netip.MustParsePrefix("10.55.1.0/24")
	route := "lan-" + h.Hostname()
	if err := tenant.CreateRoute(t.Context(), route, lan); err != nil {
		t.Fatal(err)
	}
	h.run("sh", "-ec", "ip link add lan0 type dummy && ip addr add 10.55.1.1/24 dev lan0 && ip link set lan0 up")

	before := h.hostNetwork()
	out := h.expect(3, "multibird", "up", "a")
	for _, want := range []string{"BLOCK  10.55.1.0/24", "lan0", "Not started. The host network is unchanged.", "multibird up a --skip-route " + route} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q:\n%s", want, out)
		}
	}
	h.assertUnchanged(before)
	h.assertStopped("a")

	assertSkipped := func() {
		t.Helper()
		h.assertProfile("a", a)
		if routes := h.run("ip", "route", "show", "table", "all", lan.String()); strings.Contains(routes, "wt-a") || !strings.Contains(routes, "lan0") {
			t.Errorf("routes to %s:\n%s", lan, routes)
		}
	}
	h.expect(0, "multibird", "up", "a", "--skip-route", route)
	assertSkipped()

	h.expect(0, "multibird", "down", "a")
	h.expect(0, "multibird", "up", "a")
	assertSkipped()

	// A restart without multibird up, as after a failure of the daemon.
	h.run("systemctl", "restart", "multibird@a")
	assertSkipped()
}

// Test 7 of the plan: names of both networks resolve, although they use the same
// domain. Variables of NetBird in the shell have no effect.
func TestNamesAndCleanEnvironment(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	h.add("a", lab.NetworkA())
	h.add("b", lab.NetworkB())

	dirty := []string{
		"env", "NB_DAEMON_ADDR=unix:///run/nothing.sock", "NB_SETUP_KEY=wrong",
		"NB_MANAGEMENT_URL=http://wrong.invalid:80", "WT_INTERFACE_NAME=wt9", "NB_WIREGUARD_PORT=1234",
	}
	with := func(args ...string) []string { return append(dirty[:len(dirty):len(dirty)], args...) }
	h.expect(0, with("multibird", "up", "a", "b")...)
	h.assertProfile("a", lab.NetworkA())
	h.assertProfile("b", lab.NetworkB())

	for _, name := range []string{"peer-a.netbird.selfhosted", "peer-b.netbird.selfhosted"} {
		h.run("resolvectl", "flush-caches")
		err := lab.WaitFor(t.Context(), reachTimeout, "the name "+name, func(ctx context.Context) (bool, error) {
			_, err := h.Exec(ctx, "resolvectl", "query", "-4", name)
			return err == nil, nil
		})
		if err != nil {
			t.Error(err)
		}
	}

	out := h.expect(0, with("multibird", "exec", "b", "--", "status")...)
	if !strings.Contains(out, "100.72.") {
		t.Errorf("exec b status does not show the address of b:\n%s", out)
	}
	// The exit code of netbird is the exit code of exec.
	if out, code := h.result("multibird", "exec", "b", "--", "nope"); code != 1 {
		t.Errorf("exec of an unknown command: exit code %d:\n%s", code, out)
	}
}

// A check of stopped profiles is a dry run: it changes nothing on the host. The
// gate of the unit does the check again at each start.
func TestCheckAndGate(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a := lab.NetworkA()
	h.add("a", a)
	h.add("b", lab.NetworkB())

	// Without a snapshot, the gate permits no start.
	h.run("systemctl", "start", "multibird@a")
	h.assertStopped("a")

	before := h.hostNetwork()
	out := h.expect(0, "multibird", "check")
	for _, want := range []string{"a      overlay 100.71.0.0/16", "b      overlay 100.72.0.0/16"} {
		if !strings.Contains(out, want) {
			t.Errorf("output of check has no %q:\n%s", want, out)
		}
	}
	h.assertUnchanged(before)
	h.assertStopped("a")
	h.assertStopped("b")
	// The check did the login and saved the networks.
	h.run("test", "-s", "/var/lib/multibird/snapshots/a.json")

	h.expect(0, "multibird", "up", "a")
	h.expect(0, "multibird", "down", "a")

	// A LAN that collides appears, as after a change of the Wi-Fi network.
	h.run("sh", "-ec", "ip link add lan0 type dummy && ip addr add "+netip.PrefixFrom(a.LANAddr.Prev(), a.LAN.Bits()).String()+" dev lan0 && ip link set lan0 up")
	before = h.hostNetwork()
	h.run("systemctl", "start", "multibird@a")
	h.assertStopped("a")
	h.assertUnchanged(before)
	if restarts := h.run("systemctl", "show", "multibird@a", "--property=NRestarts", "--value"); strings.TrimSpace(restarts) != "0" {
		t.Errorf("the unit restarted %s times", strings.TrimSpace(restarts))
	}
	out = h.expect(0, "multibird", "status", "a")
	for _, want := range []string{"not started", "lan0", a.LAN.String()} {
		if !strings.Contains(out, want) {
			t.Errorf("status has no %q:\n%s", want, out)
		}
	}
	// The check finds the same, and reports it with the exit code.
	out = h.expect(3, "multibird", "check", "a", "--json")
	if !strings.Contains(out, `"blocked": true`) || !strings.Contains(out, `"source": "probe"`) {
		t.Errorf("output of check --json:\n%s", out)
	}

	h.run("ip", "link", "del", "lan0")
	h.run("systemctl", "start", "multibird@a")
	h.assertProfile("a", a)
}

// Ctrl-C while up waits, and a login that nobody can do.
func TestInterruptAndMissingLogin(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)

	// Without a setup key and without a terminal, nobody can log in.
	h.run("multibird", "add", "a", "--management-url", env.ManagementURL(lab.NetworkA()))
	// The server of b does not answer, so "netbird up" waits.
	if _, err := h.ExecInput(t.Context(), "0F0F0F0F-0000-0000-0000-000000000000",
		"multibird", "add", "b", "--management-url", "http://192.0.2.1:80", "--setup-key-file", "-"); err != nil {
		t.Fatal(err)
	}

	before := h.hostNetwork()
	h.expect(4, "multibird", "up", "a")
	h.assertStopped("a")
	h.assertUnchanged(before)

	out := h.run("sh", "-c", `
		multibird up b >/root/up.log 2>&1 &
		pid=$!
		until systemctl is-active --quiet multibird-probe@b; do
			kill -0 $pid || break
			sleep 0.1
		done
		sleep 1
		kill -INT $pid
		wait $pid
		echo "exit $?"
		cat /root/up.log
	`)
	if !strings.HasPrefix(out, "exit 1\n") || !strings.Contains(out, "interrupted") {
		t.Errorf("an interrupted up:\n%s", out)
	}
	h.assertStopped("b")
	h.assertUnchanged(before)
	// The lock is free.
	h.expect(0, "timeout", "10", "multibird", "down", "b")
}

// A normal user runs multibird: it uses sudo, and the user can then read the
// status without root.
func TestNormalUser(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	h.add("a", lab.NetworkA())
	as := func(user string, args ...string) []string {
		return append([]string{"setpriv", "--reuid=" + user, "--regid=" + user, "--init-groups", "--reset-env"}, args...)
	}

	h.expect(0, as("tester", "multibird", "up", "a")...)
	h.assertProfile("a", lab.NetworkA())

	for _, args := range [][]string{{"multibird", "status", "a"}, {"multibird", "list"}} {
		out := h.expect(0, as("tester", args...)...)
		for _, want := range []string{"connected", "100.71."} {
			if !strings.Contains(out, want) {
				t.Errorf("%v of the owner has no %q:\n%s", args, want, out)
			}
		}
		// A user who does not own the profile gets less, but no error.
		out = h.expect(0, as("other", args...)...)
		if !strings.Contains(out, "connected") || !strings.Contains(out, "sudo") || strings.Contains(out, "100.71.") {
			t.Errorf("%v of another user:\n%s", args, out)
		}
	}
	h.expect(0, as("tester", "multibird", "down", "a")...)
	h.assertStopped("a")
}
