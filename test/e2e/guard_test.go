//go:build e2e

package e2e

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dusansimic/multibird/test/lab"
)

// reactionLimit is the time in which the guard must remove a colliding route.
const reactionLimit = 10 * time.Second

// within runs a shell script in the host until it is true. $0 and the next ones
// are args.
func (h multibirdHost) within(limit time.Duration, what, script string, args ...string) {
	h.t.Helper()
	command := append([]string{
		"timeout", strconv.Itoa(int(limit.Seconds())),
		"sh", "-c", `until eval "$SCRIPT"; do sleep 0.1; done`,
	}, args...)
	command = append([]string{"env", "SCRIPT=" + script}, command...)
	if out, code := h.result(command...); code != 0 {
		status, _ := h.result("sh", "-c", "multibird status; ip route; journalctl -u multibird-guard --no-pager -n 30")
		h.t.Fatalf("no %s in %s:\n%s\n%s", what, limit, out, status)
	}
}

// installed is true if the route of prefix $0 goes through the interface $1.
const installed = `ip route show "$0" | grep -q "dev $1 "`

// gone is true if it does not.
const gone = `! ip route show "$0" | grep -q "dev $1 "`

// guardPID is the process of the guard, or "0".
func (h multibirdHost) guardPID() string {
	h.t.Helper()
	return strings.TrimSpace(h.run("systemctl", "show", "multibird-guard", "--property=MainPID", "--value"))
}

// waitNoGuard waits until the guard stopped by itself.
func (h multibirdHost) waitNoGuard() {
	h.t.Helper()
	h.within(reachTimeout, "stop of the guard",
		`[ "$(systemctl show multibird-guard --property=ActiveState --value)" = inactive ] && ! pgrep -f "multibird guard$" >/dev/null`)
}

func (h multibirdHost) contains(output string, parts ...string) {
	h.t.Helper()
	for _, part := range parts {
		if !strings.Contains(output, part) {
			h.t.Errorf("output has no %q:\n%s", part, output)
		}
	}
}

// joinLAN is a shell command that puts the host into a network with the same
// addresses as the LAN that the network routes.
func joinLAN(n lab.Network) string {
	address := netip.PrefixFrom(n.LANAddr.Prev(), n.LAN.Bits()).String()
	return "ip link add lan0 type dummy; ip addr add " + address + " dev lan0; ip link set lan0 up"
}

// assertRouteRemoved waits until the host uses its own LAN and not the route of
// the profile a.
func (h multibirdHost) assertRouteRemoved(n lab.Network) {
	h.t.Helper()
	h.within(reactionLimit, "removal of the route", gone, n.LAN.String(), "wt-a")
	if dev := routeDevice(h.t, h.Host, n.LANAddr); dev != "lan0" {
		h.t.Errorf("the LAN of the host uses %s, want lan0", dev)
	}
}

func (h multibirdHost) assertRouteReturns(n lab.Network) {
	h.t.Helper()
	h.within(time.Minute, "return of the route", installed, n.LAN.String(), "wt-a")
	h.assertProfile("a", n)
}

// Test 11 of the plan: the server adds a colliding route while the profile runs.
func TestGuardSkipsALateRoute(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	tenant := h.add("a", a)
	h.add("b", b)
	lan := netip.MustParsePrefix("10.55.2.0/24")
	h.run("sh", "-ec", "ip link add lan0 type dummy && ip addr add 10.55.2.1/24 dev lan0 && ip link set lan0 up")
	h.expect(0, "systemctl", "is-active", "--quiet", "systemd-resolved")
	if pid := h.guardPID(); pid != "0" {
		t.Errorf("a guard runs without a profile: %s", pid)
	}
	h.expect(0, "multibird", "up", "a", "b")
	h.assertProfile("a", a)
	h.assertProfile("b", b)
	daemon := h.run("systemctl", "show", "multibird@a", "--property=MainPID")
	other := h.isolation("b")

	route := "late-" + h.Hostname()
	// The host has the clock of this computer.
	changed := time.Now()
	if err := tenant.CreateRoute(t.Context(), route, lan); err != nil {
		t.Fatal(err)
	}
	h.within(reachTimeout, "message of the guard", `journalctl -u multibird-guard --no-pager | grep -q "skipped the route $0"`, route)
	h.within(reactionLimit, "removal of the route", gone, lan.String(), "wt-a")
	stamp := h.run("sh", "-c", `journalctl -u multibird-guard -o short-unix --no-pager | grep -m1 "skipped the route $0" | cut -d' ' -f1`, route)
	seconds, err := strconv.ParseFloat(strings.TrimSpace(stamp), 64)
	if err != nil {
		t.Fatalf("parse %q: %v", stamp, err)
	}
	reaction := time.Unix(0, int64(seconds*float64(time.Second))).Sub(changed)
	t.Logf("from the change on the server to the removed route: %s", reaction.Round(100*time.Millisecond))
	if reaction >= reactionLimit {
		t.Errorf("the guard reacted after %s, want less than %s", reaction, reactionLimit)
	}

	// Only the route is gone. The profile stays, and so does the other one.
	h.assertProfile("a", a)
	h.assertProfile("b", b)
	if now := h.run("systemctl", "show", "multibird@a", "--property=MainPID"); now != daemon {
		t.Errorf("the daemon started again: %s, before %s", now, daemon)
	}
	if got := h.isolation("b"); got != other {
		t.Errorf("the guard changed b.\nBefore:\n%s\nAfter:\n%s", other, got)
	}
	if dev := routeDevice(t, h.Host, netip.MustParseAddr("10.55.2.9")); dev != "lan0" {
		t.Errorf("the LAN of the host uses %s, want lan0", dev)
	}
	h.contains(h.expect(0, "multibird", "status", "a"), "connected", "skipped by the guard", "skips "+route, "lan0")
	h.contains(h.expect(0, "multibird", "list"), "a: the guard skips the route "+route)
	h.contains(h.expect(0, "multibird", "status", "a", "--json"), `"guardSkipped"`, `"skippedByGuard": true`, `"id": "`+route+`"`)
	h.contains(h.expect(0, "multibird", "doctor"), "the guard watches the running profiles")
	h.run("test", "-s", "/var/lib/multibird/guard/a.json")

	h.expect(0, "multibird", "down", "--all")
	h.waitNoGuard()
}

// A laptop moves into a network that a profile routes, and out of it again. The
// guard also works after it was killed, and it never touches a route that the
// user skipped.
func TestGuardAfterAChangeOfTheNetwork(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	h.add("a", a)
	tenant := h.add("b", b)
	mine := "mine-" + h.Hostname()
	skipped := netip.MustParsePrefix("10.55.3.0/24")
	if err := tenant.CreateRoute(t.Context(), mine, skipped); err != nil {
		t.Fatal(err)
	}
	h.expect(0, "multibird", "up", "a", "b")
	h.within(reachTimeout, "route of the user", installed, skipped.String(), "wt-b")
	// The user skips a route with NetBird itself. No collision is in the way.
	h.expect(0, "multibird", "exec", "b", "--", "networks", "deselect", mine)
	h.within(reachTimeout, "removal of the route of the user", gone, skipped.String(), "wt-b")
	h.assertProfile("a", a)

	h.run("sh", "-ec", joinLAN(a))
	h.assertRouteRemoved(a)
	h.contains(h.expect(0, "multibird", "status", "a"), "connected", "skipped by the guard", "lan0")
	// up does not fail, and it does not hide the route.
	h.contains(h.expect(0, "multibird", "up", "a"), "the guard skips the route")

	// A guard that is killed starts again, with its memory.
	before := h.guardPID()
	h.run("systemctl", "kill", "--signal=KILL", "multibird-guard")
	h.within(reachTimeout, "new guard",
		`pid=$(systemctl show multibird-guard --property=MainPID --value); [ "$pid" != 0 ] && [ "$pid" != "$0" ]`, before)
	h.run("ip", "link", "del", "lan0")
	h.assertRouteReturns(a)

	// The route that the user skipped had no collision all the time.
	h.contains(h.expect(0, "multibird", "status", "b"), mine+" "+skipped.String()+" (skipped)")
	h.within(time.Second, "skipped route of the user", gone, skipped.String(), "wt-b")

	h.expect(0, "multibird", "down", "--all")
	h.waitNoGuard()
}

// At boot, the LAN can get its address after the gate of the unit passed, as
// with a slow DHCP server. The guard removes the route then, and it remembers
// this after the next reboot.
func TestGuardWithALateLANAtBoot(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a := lab.NetworkA()
	h.add("a", a)
	h.expect(0, "multibird", "up", "a", "--enable")

	unit := `[Unit]
After=multibird@a.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -ec '` + joinLAN(a) + `'
[Install]
WantedBy=multi-user.target
`
	if _, err := h.ExecInput(t.Context(), unit, "sh", "-ec",
		"cat >/etc/systemd/system/lab-lan.service; systemctl enable lab-lan.service"); err != nil {
		t.Fatal(err)
	}
	h.reboot()
	// The gate let the profile start: the LAN was not there yet.
	h.within(reachTimeout, "start of a", `systemctl is-active --quiet multibird@a && ip link show lan0 >/dev/null`)
	h.within(reachTimeout, "guard", `journalctl -b -u multibird-guard --no-pager | grep -q "skipped the route"`)
	h.assertRouteRemoved(a)

	// The route comes back after a reboot in another network.
	h.run("systemctl", "disable", "lab-lan.service")
	h.reboot()
	h.assertRouteReturns(a)
}
