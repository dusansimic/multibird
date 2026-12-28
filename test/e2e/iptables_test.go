//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/test/lab"
)

// firewalls are the programs for the IPv4 and the IPv6 rules.
var firewalls = []string{"iptables", "ip6tables"}

// strictRules makes rules as a computer with Docker has them: the filter chains
// drop what no rule accepts. The lab itself uses lo and eth0.
const strictRules = `
	for x in iptables ip6tables; do
		$x -A INPUT -i lo -j ACCEPT
		$x -A INPUT -i eth0 -j ACCEPT
		$x -N OTHER
		$x -A OTHER -j RETURN
		$x -A INPUT -j OTHER
		$x -A FORWARD -j OTHER
		$x -P INPUT DROP
		$x -P FORWARD DROP
	done
`

var counters = regexp.MustCompile(` *\[[0-9]+:[0-9]+\]`)

// savedRules is the output of iptables-save without the times and counters.
func (h multibirdHost) savedRules(firewall string) string {
	h.t.Helper()
	var rules []string
	for line := range strings.Lines(h.run(firewall + "-save")) {
		if !strings.HasPrefix(line, "#") {
			rules = append(rules, counters.ReplaceAllString(line, ""))
		}
	}
	return strings.Join(rules, "")
}

// acceptRules are the rules that permit the traffic of an interface, in the form
// of "iptables -S".
func acceptRules(iface string) []string {
	return []string{
		"-A INPUT -i " + iface + " -j ACCEPT",
		"-A FORWARD -i " + iface + " -j ACCEPT",
		"-A FORWARD -o " + iface + " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
	}
}

// assertAcceptRules checks that each rule of a profile is there one time, for
// IPv4 and IPv6, and that iptables can read and find the rules.
func (h multibirdHost) assertAcceptRules(name string) {
	h.t.Helper()
	script := `
		for firewall in iptables ip6tables; do
			list=$($firewall -S)
			for rule in "$@"; do
				n=$(printf '%s\n' "$list" | grep -cFx -- "$rule" || true)
				[ "$n" = 1 ] || echo "$firewall has $n rules $rule, want 1"
				$firewall -C ${rule#-A } >/dev/null 2>&1 || echo "$firewall -C does not find $rule"
			done
		done
	`
	args := append([]string{"sh", "-c", script, "sh"}, acceptRules("wt-"+name)...)
	if out := h.run(args...); out != "" {
		h.t.Errorf("the accept rules of %s:\n%s", name, out)
	}
}

func (h multibirdHost) overlayAddrs(name string) []netip.Addr {
	h.t.Helper()
	out := h.run("sh", "-c", "ip -o addr show dev wt-"+name+" scope global | awk '{print $4}'")
	var addrs []netip.Addr
	for _, field := range strings.Fields(out) {
		prefix, err := netip.ParsePrefix(field)
		if err != nil {
			h.t.Fatal(err)
		}
		addrs = append(addrs, prefix.Addr())
	}
	if len(addrs) != 2 {
		h.t.Fatalf("wt-%s has the addresses %v, want one of IPv4 and one of IPv6", name, addrs)
	}
	return addrs
}

// assertInbound checks that the routing peer of a network reaches the host. The
// host drops this traffic if no rule accepts the interface of the profile.
func (h multibirdHost) assertInbound(name string, n lab.Network) {
	h.t.Helper()
	for _, addr := range h.overlayAddrs(name) {
		what := fmt.Sprintf("a reply from %s to the router of network %s", addr, n.Name)
		err := lab.WaitFor(h.t.Context(), reachTimeout, what, func(ctx context.Context) (bool, error) {
			return env.PingFromRouter(ctx, n, addr)
		})
		if err != nil {
			h.t.Fatal(err)
		}
	}
}

// assertNftables checks that the daemon of a profile uses its nftables manager.
func (h multibirdHost) assertNftables(name string) {
	h.t.Helper()
	h.run("sh", "-c", "journalctl --boot --unit=multibird@"+name+" | grep -q 'creating an nftables firewall manager'")
	for _, family := range []string{"ip", "ip6"} {
		h.run("nft", "list", "table", family, "netbird-"+name)
	}
}

// Two daemons on a computer with iptables rules: each one has its own rules in
// the tables of iptables, and iptables continues to work.
func TestWithIptablesRules(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	h.run("sh", "-ec", strictRules)
	original := map[string]string{}
	for _, firewall := range firewalls {
		original[firewall] = h.savedRules(firewall)
	}
	h.add("a", a)
	h.add("b", b)

	h.expect(0, "multibird", "up", "a", "b")
	assertBoth := func() {
		t.Helper()
		for name, n := range map[string]lab.Network{"a": a, "b": b} {
			h.assertProfile(name, n)
			h.assertNftables(name)
			h.assertAcceptRules(name)
			h.assertInbound(name, n)
		}
		h.assertNoIptables()
		for _, firewall := range firewalls {
			saved := h.savedRules(firewall)
			for _, want := range []string{":INPUT DROP", ":FORWARD DROP", "-A FORWARD -j OTHER", "-A INPUT -i wt-a -j ACCEPT"} {
				if !strings.Contains(saved, want) {
					t.Errorf("%s-save has no %q:\n%s", firewall, want, saved)
				}
			}
		}
	}
	assertBoth()

	// A daemon that dies removes nothing. Its next start must not add the same
	// rules again.
	pid := func() string {
		return strings.TrimSpace(h.run("systemctl", "show", "multibird@b", "--property=MainPID", "--value"))
	}
	old := pid()
	h.run("systemctl", "kill", "--signal=KILL", "multibird@b")
	err := lab.WaitFor(t.Context(), reachTimeout, "the restart of the daemon of b", func(ctx context.Context) (bool, error) {
		out, err := h.Exec(ctx, "sh", "-c", "journalctl --boot --unit=multibird@b | grep -c 'Netbird engine started'")
		if err != nil {
			return false, nil //nolint:nilerr // grep fails until there is a line
		}
		return strings.TrimSpace(out) == "2", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if now := pid(); now == old || now == "0" {
		t.Fatalf("the daemon of b did not start again: process %s, before %s", now, old)
	}
	assertBoth()

	// Two rules of the user that are the same as the one of NetBird. At its
	// stop, the daemon removes its own rule and sometimes one of these too
	// (NetBird does this itself). multibird would remove all of them, so it must
	// not remove any.
	const mine = "INPUT -i wt-a -j ACCEPT"
	h.run("sh", "-c", "iptables -A "+mine+" && iptables -A "+mine)
	h.expect(0, "multibird", "down", "a")
	h.run("sh", "-c", "iptables -C "+mine)
	h.run("sh", "-c", "while iptables -D "+mine+" 2>/dev/null; do :; done")
	h.assertAcceptRules("b")
	h.assertInbound("b", b)
	for _, firewall := range firewalls {
		if list := h.run(firewall, "-S"); strings.Contains(list, "wt-a") {
			t.Errorf("%s has rules of a after its stop:\n%s", firewall, list)
		}
	}

	h.expect(0, "multibird", "down", "b")
	for _, firewall := range firewalls {
		if got := h.savedRules(firewall); got != original[firewall] {
			t.Errorf("%s rules after the stop of both.\nBefore:\n%s\nAfter:\n%s", firewall, original[firewall], got)
		}
	}
}

// A computer without iptables: the wrappers say so, and NetBird uses nftables.
func TestWithoutIptables(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a := lab.NetworkA()
	h.run("sh", "-ec", `
		for program in iptables ip6tables; do
			for dir in /usr/sbin /usr/bin /sbin /usr/local/sbin; do
				if [ -x $dir/$program ]; then mv $dir/$program $dir/$program.hidden; fi
			done
		done
	`)
	const wrapper = "/usr/local/libexec/multibird/bin/iptables"
	h.expect(127, wrapper, "--version")
	h.add("a", a)

	h.expect(0, "multibird", "up", "a")
	h.assertProfile("a", a)
	h.assertNftables("a")

	h.expect(0, "multibird", "uninstall", "--stop")
	h.assertStopped("a")
	h.expect(1, "test", "-e", "/usr/local/libexec/multibird")
}
