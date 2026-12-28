//go:build e2e

package e2e

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/test/lab"
)

// The host reads the routes of the normal service after the main table. A wider
// route of a profile would take their traffic, so it blocks.
func TestWideRouteBesideTheStockService(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	narrow, wide := netip.MustParsePrefix("10.60.5.0/24"), netip.MustParsePrefix("10.60.0.0/16")
	stock := h.tenant(a, "stock")
	if err := stock.CreateRoute(t.Context(), "narrow-"+h.Hostname(), narrow); err != nil {
		t.Fatal(err)
	}
	tenant := h.add("b", b)
	route := "wide-" + h.Hostname()
	if err := tenant.CreateRoute(t.Context(), route, wide); err != nil {
		t.Fatal(err)
	}

	h.startStock()
	h.keyFile("/root/stock.key", stock.SetupKey)
	h.run("netbird", "up", "--setup-key-file", "/root/stock.key", "--management-url", env.ManagementURL(a))
	h.within(reachTimeout, "route of the stock service", `ip route show table 7120 | grep -q "^$0 "`, narrow.String())

	out := h.expect(3, "multibird", "up", "b")
	h.contains(out, "BLOCK  "+wide.String(), narrow.String(), "after the main table", "multibird up b --skip-route "+route)
	h.assertStopped("b")
	if dev := routeDevice(t, h.Host, netip.MustParseAddr("10.60.5.9")); dev != "wt0" {
		t.Errorf("the route of the stock service uses %s, want wt0", dev)
	}

	h.expect(0, "multibird", "up", "b", "--skip-route", route)
	h.assertProfile("b", b)
	if dev := routeDevice(t, h.Host, netip.MustParseAddr("10.60.5.9")); dev != "wt0" {
		t.Errorf("the route of the stock service uses %s, want wt0", dev)
	}
}

// NetBird copies /etc/netbird/config.json of an old installation into a state
// directory without a profile. A new profile must not get that identity.
func TestNewKeyWithAnOldNetBirdConfig(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	// A real profile file of another network, at the old place.
	h.startStock()
	h.keyFile("/root/stock.key", h.tenant(b, "stock").SetupKey)
	h.run("sh", "-ec", `
		netbird up --setup-key-file /root/stock.key --management-url "$0"
		netbird down
		systemctl disable --now netbird
		mkdir -p /etc/netbird
		cp /var/lib/netbird/default.json /etc/netbird/config.json
	`, env.ManagementURL(b))
	key := func(file string) string {
		t.Helper()
		return strings.TrimSpace(h.run("sh", "-ec", `grep -o '"PrivateKey": *"[^"]*"' "$0" | cut -d'"' -f4`, file))
	}
	old := key("/etc/netbird/config.json")
	if old == "" {
		t.Fatal("the old file has no key")
	}
	check := func(name string) {
		t.Helper()
		h.expect(0, "multibird", "up", name)
		h.assertProfile(name, a)
		if got := key("/var/lib/multibird/profiles/" + name + "/default.json"); got == old || got == "" {
			t.Errorf("profile %s has the key of the old file, or none", name)
		}
		if address := h.address("wt-" + name); !strings.HasPrefix(address, "100.71.") {
			t.Errorf("profile %s has the address %q, want one of network a", name, address)
		}
		h.expect(0, "multibird", "down", name)
	}
	h.add("a", a)
	check("a")

	// set removes the profile file of a failed login.
	h.run("multibird", "add", "c", "--management-url", "http://192.0.2.1:80")
	h.keyFile("/root/c.key", h.tenant(a, "set").SetupKey)
	h.expect(0, "multibird", "set", "c", "--management-url", env.ManagementURL(a), "--setup-key-file", "/root/c.key")
	check("c")
}

// rarelyListed returns the range of a route with two ranges that NetBird mostly
// does not list. It selects one of the two at random for each request.
func (h multibirdHost) rarelyListed(name, route string, first, second netip.Prefix) netip.Prefix {
	h.t.Helper()
	out := h.run("sh", "-c", `
		for i in $(seq 40); do
			curl -s --unix-socket /run/multibird/$0/http.sock -X POST -H 'Content-Type: application/json' -d '{}' \
				http://netbird/daemon.DaemonService/ListNetworks | tr '}' '\n' | grep "\"$1\""
		done
	`, name, route)
	if strings.Count(out, first.String()) < strings.Count(out, second.String()) {
		return first
	}
	return second
}

// NetBird lists only one of two routes with the same identifier, but it installs
// both. multibird must see the other one too.
func TestRoutesWithOneIdentifier(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a := lab.NetworkA()
	tenant := h.add("a", a)
	ranges := []netip.Prefix{netip.MustParsePrefix("10.61.1.0/24"), netip.MustParsePrefix("10.61.2.0/24")}
	route := "dual-" + h.Hostname()
	h.expect(0, "multibird", "up", "a")
	for _, p := range ranges {
		if err := tenant.CreateRoute(t.Context(), route, p); err != nil {
			t.Fatal(err)
		}
	}
	installedBoth := func() {
		t.Helper()
		for _, p := range ranges {
			h.within(reachTimeout, "route "+p.String(), installed, p.String(), "wt-a")
		}
	}
	installedBoth()

	// The computer moves into the network that NetBird mostly does not list.
	hidden := h.rarelyListed("a", route, ranges[0], ranges[1])
	lanUp := "ip link add lan0 type dummy; ip addr add " + hidden.Addr().Next().String() + "/24 dev lan0; ip link set lan0 up"
	h.run("sh", "-ec", lanUp)
	for _, p := range ranges {
		h.within(reactionLimit, "removal of "+p.String(), gone, p.String(), "wt-a")
	}
	h.contains(h.expect(0, "multibird", "status", "a"), "connected", "skips "+route, hidden.String())
	h.assertProfile("a", a)

	h.run("ip", "link", "del", "lan0")
	installedBoth()
	h.expect(0, "multibird", "down", "a")

	h.run("sh", "-ec", lanUp)
	out := h.expect(3, "multibird", "up", "a")
	h.contains(out, "BLOCK  "+hidden.String(), "lan0")
	h.assertStopped("a")

	// The gate finds it in the snapshot.
	h.run("systemctl", "start", "multibird@a")
	h.assertStopped("a")
	h.contains(h.expect(0, "multibird", "status", "a"), "not started", hidden.String())
}

// A route of a running profile that contains the server of another profile
// would carry the traffic of that profile.
func TestServerInTheRouteOfAnotherProfile(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	tenant := h.add("a", a)
	// The server of b gets an address outside of the LAN of the host, which the
	// host reaches through its default gateway.
	server, err := url.Parse(env.ManagementURL(b))
	if err != nil {
		t.Fatal(err)
	}
	const address = "10.62.0.9"
	h.run("sh", "-ec", `
		real=$(getent ahostsv4 "$0" | awk 'NR==1{print $1}')
		nft add table ip lab
		nft 'add chain ip lab output { type nat hook output priority -100; }'
		nft add rule ip lab output ip daddr "$1" dnat to "$real"
		nft 'add chain ip lab postrouting { type nat hook postrouting priority 100; }'
		nft add rule ip lab postrouting ct original ip daddr "$1" masquerade
	`, server.Hostname(), address)
	h.keyFile("/root/b.key", h.tenant(b, "b").SetupKey)
	h.expect(0, "multibird", "add", "b", "--management-url", "http://"+address+":80", "--setup-key-file", "/root/b.key")
	host := netip.MustParsePrefix(address + "/32")
	route := "server-" + h.Hostname()
	if err := tenant.CreateRoute(t.Context(), route, host); err != nil {
		t.Fatal(err)
	}
	h.expect(0, "multibird", "up", "a")
	h.within(reachTimeout, "route to the server", installed, address, "wt-a")

	out := h.expect(3, "multibird", "up", "b")
	h.contains(out, "BLOCK  "+host.String(), "management server", "multibird up a --skip-route "+route)
	h.assertStopped("b")
	h.within(reactionLimit, "route of a", installed, address, "wt-a")

	// Without the route, b starts.
	h.expect(0, "multibird", "up", "a", "--skip-route", route)
	h.expect(0, "multibird", "up", "b")
}

// A killed daemon leaves its interface. If the gate then rejects the restart,
// up and down must still clean it.
func TestKilledDaemonAndARejectedRestart(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a := lab.NetworkA()
	h.add("a", a)
	h.expect(0, "multibird", "up", "a")

	killAndReject := func() {
		t.Helper()
		// An overlay collision: the guard cannot remove it, so the gate rejects.
		h.run("sh", "-ec", "ip link add lan0 type dummy; ip addr add 100.71.250.1/24 dev lan0; ip link set lan0 up")
		h.run("systemctl", "kill", "--signal=KILL", "multibird@a")
		h.within(reachTimeout, "rejected restart",
			`[ "$(systemctl show multibird@a --property=ActiveState --value)" = inactive ]`)
		h.run("ip", "link", "show", "wt-a")
		h.run("ip", "link", "del", "lan0")
	}

	killAndReject()
	h.expect(0, "multibird", "up", "a")
	h.assertProfile("a", a)

	killAndReject()
	h.expect(0, "multibird", "down", "a")
	h.assertStopped("a")
	h.expect(1, "nft", "list", "table", "ip", "netbird-a")

	// An interface that multibird did not start stays.
	h.run("ip", "link", "add", "wt-a", "type", "dummy")
	h.expect(0, "multibird", "down", "a")
	out := h.expect(1, "multibird", "up", "a")
	h.contains(out, "did not start it")
	h.run("ip", "link", "show", "wt-a")
}

// A login that waits does not stop other commands, or the start of another
// unit.
func TestLoginDoesNotBlockOthers(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a := lab.NetworkA()
	h.add("a", a)
	h.expect(0, "multibird", "up", "a")
	h.expect(0, "multibird", "down", "a")
	// The server of b does not answer, so "netbird up" waits.
	if _, err := h.ExecInput(t.Context(), "0F0F0F0F-0000-0000-0000-000000000000",
		"multibird", "add", "b", "--management-url", "http://192.0.2.1:80", "--setup-key-file", "-"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), reachTimeout)
	defer cancel()
	if _, err := h.Exec(ctx, "sh", "-ec", `
		multibird up b >/root/up.log 2>&1 &
		until systemctl is-active --quiet multibird-probe@b; do sleep 0.1; done
	`); err != nil {
		t.Fatal(err)
	}
	// The gate of a needs the lock.
	h.run("timeout", "15", "systemctl", "start", "multibird@a")
	h.assertProfile("a", a)
	h.expect(0, "timeout", "15", "multibird", "down", "a")
	// down of the profile ends the login.
	h.expect(0, "timeout", "15", "multibird", "down", "b")
	h.within(reachTimeout, "end of up b", `! pgrep -f "multibird up b$" >/dev/null`)
	h.assertStopped("b")
}
