//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/test/lab"
)

// startStock installs and starts the normal netbird service.
func (h multibirdHost) startStock() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), reachTimeout)
	defer cancel()
	_, err := h.Exec(ctx, "sh", "-ec", `
		netbird service install
		netbird service start
		until [ -S /var/run/netbird.sock ]; do sleep 0.1; done
	`)
	if err != nil {
		h.t.Fatal(err)
	}
}

// keyFile writes a setup key into a file in the host.
func (h multibirdHost) keyFile(path, key string) {
	h.t.Helper()
	if _, err := h.ExecInput(h.t.Context(), key, "sh", "-c", `umask 077; cat >"$0"`, path); err != nil {
		h.t.Fatal(err)
	}
}

// hashes is the content of all files below the directories.
func (h multibirdHost) hashes(dirs ...string) string {
	h.t.Helper()
	return h.run(append([]string{"sh", "-ec", `find "$@" -type f -exec sha256sum {} + | sort -k2`, "sh"}, dirs...)...)
}

func (h multibirdHost) address(iface string) string {
	h.t.Helper()
	return h.run("sh", "-c", `ip -4 -o addr show dev "$0" | awk '{print $4}'`, iface)
}

// Test 10 of the plan: an import keeps the identity, and it is refused while the
// normal service can use the profile. Then a removed profile keeps its identity
// until a purge, which deletes nothing else.
func TestImportAndRemove(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a := lab.NetworkA()
	h.startStock()
	h.keyFile("/root/stock.key", h.tenant(a, "stock").SetupKey)
	// A named profile: its file is not the default.json of the service.
	h.run("sh", "-ec", `
		netbird profile add work
		netbird profile select work
		netbird up --setup-key-file /root/stock.key --management-url "$0"
	`, env.ManagementURL(a))
	waitReachable(t, h.Host, a.LANAddr)
	address := h.address("wt0")
	if address == "" {
		t.Fatal("the stock service has no address")
	}
	h.run("netbird", "down")

	out := h.expect(1, "multibird", "import", "work")
	for _, want := range []string{"active profile", "which runs"} {
		if !strings.Contains(out, want) {
			t.Errorf("import while the service runs has no %q:\n%s", want, out)
		}
	}
	// A stopped service connects its active profile at the next boot.
	h.run("systemctl", "stop", "netbird")
	if out := h.expect(1, "multibird", "import", "work"); !strings.Contains(out, "starts at boot") {
		t.Errorf("import while the service is enabled:\n%s", out)
	}
	h.expect(1, "test", "-e", "/var/lib/multibird/profiles/work")
	h.run("systemctl", "disable", "netbird")

	normal := h.hashes("/var/lib/netbird")
	out = h.expect(0, "multibird", "import", "work")
	if !strings.Contains(out, "Do not activate") {
		t.Errorf("output of import:\n%s", out)
	}
	if got := h.hashes("/var/lib/netbird"); got != normal {
		t.Errorf("the import changed the files of the normal service.\nBefore:\n%s\nAfter:\n%s", normal, got)
	}
	sameIdentity := func() {
		t.Helper()
		h.expect(0, "multibird", "up", "work")
		h.assertProfile("work", a)
		if got := h.address("wt-work"); got != address {
			t.Errorf("address = %q, want %q: the identity changed", got, address)
		}
		h.run("sh", "-ec", `ss -ulnH 'sport = :51830' | grep -q .`)
	}
	sameIdentity()
	if out := h.expect(1, "multibird", "import", "work", "--as", "again"); !strings.Contains(out, "already") {
		t.Errorf("second import:\n%s", out)
	}

	h.expect(0, "multibird", "remove", "work")
	h.assertStopped("work")
	if out := h.expect(1, "multibird", "add", "work"); !strings.Contains(out, "--reuse-state") {
		t.Errorf("add over the state of a removed profile:\n%s", out)
	}
	h.expect(0, "multibird", "add", "work", "--reuse-state")
	sameIdentity()

	// b has state of its own, c has a link in the place of its state.
	h.run("sh", "-ec", `
		echo key | multibird add b --setup-key-file -
		echo key | multibird add c --setup-key-file -
		mkdir /root/victim
		echo keep >/root/victim/keep
		rm -r /var/lib/multibird/profiles/c
		ln -s /root/victim /var/lib/multibird/profiles/c
		ln -s /var/lib/netbird /var/lib/multibird/profiles/work/link
	`)
	others := func() string {
		t.Helper()
		return h.hashes("/var/lib/netbird", "/var/lib/multibird/profiles/b", "/root/victim")
	}
	before := others()
	if out := h.expect(1, "multibird", "remove", "c", "--purge", "--yes"); !strings.Contains(out, "symbolic link") {
		t.Errorf("purge through a link:\n%s", out)
	}
	// Without a terminal, nobody can confirm.
	if out := h.expect(1, "multibird", "remove", "work", "--purge"); !strings.Contains(out, "--yes") {
		t.Errorf("purge without a confirmation:\n%s", out)
	}
	h.expect(0, "test", "-e", "/var/lib/multibird/profiles/work/default.json")
	h.expect(0, "multibird", "remove", "work", "--purge", "--yes")
	h.assertStopped("work")
	h.expect(1, "test", "-e", "/var/lib/multibird/profiles/work")
	if got := others(); got != before {
		t.Errorf("the purge changed other files.\nBefore:\n%s\nAfter:\n%s", before, got)
	}
}

// assertGone checks that nothing of multibird is in the system.
func (h multibirdHost) assertGone() {
	h.t.Helper()
	out := h.run("sh", "-c", `
		ip -o link show | grep ' wt-'
		nft list tables | grep netbird
		{ iptables -S; ip6tables -S; } | grep wt-
		find /etc/systemd /run/multibird /usr/local/libexec/multibird -name '*multibird*' 2>/dev/null
		systemctl list-units --all --plain --no-legend 'multibird*'
		pgrep -af 'multibird guard$'
		true
	`)
	if out != "" {
		h.t.Errorf("multibird left something:\n%s", out)
	}
}

// Test 10 of the plan: uninstall leaves no interface, table, rule, unit or
// runtime directory, also after a daemon that was killed.
func TestUninstall(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	h.add("a", a)
	h.add("b", b)
	h.expect(0, "multibird", "up", "a", "b", "--enable")
	// A daemon that is killed leaves its interface and its firewall table.
	h.run("sh", "-ec", `
		systemctl kill --signal=KILL multibird@a
		systemctl stop multibird@a
		ip link show wt-a >/dev/null
		nft list table ip netbird-a >/dev/null
	`)
	if out := h.expect(0, "multibird", "doctor"); !strings.Contains(out, "interface wt-a has no running profile a") {
		t.Errorf("doctor does not find the leftover:\n%s", out)
	}

	out := h.expect(1, "multibird", "uninstall")
	for _, want := range []string{"these profiles run: b", "--stop"} {
		if !strings.Contains(out, want) {
			t.Errorf("uninstall has no %q:\n%s", want, out)
		}
	}
	h.assertProfile("b", b)

	if out := h.expect(0, "multibird", "uninstall", "--stop"); !strings.Contains(out, "Stopped: b") {
		t.Errorf("uninstall --stop:\n%s", out)
	}
	h.assertGone()
	h.run("sh", "-ec", "test -s /etc/multibird/profiles.json; test -s /var/lib/multibird/profiles/a/default.json")

	// The profiles come back with an install.
	h.run("multibird", "install")
	h.expect(0, "multibird", "up", "a")
	h.assertProfile("a", a)

	h.expect(0, "multibird", "uninstall", "--stop", "--purge", "--yes")
	h.assertGone()
	h.run("sh", "-ec", "test ! -e /etc/multibird; test ! -e /var/lib/multibird; test -x /usr/local/bin/multibird")
}

type finding struct {
	Check    string   `json:"check"`
	Status   string   `json:"status"`
	Summary  string   `json:"summary"`
	Commands []string `json:"commands"`
}

// doctor returns the results of multibird doctor, which must not fail.
func (h multibirdHost) doctor() (problems []finding) {
	h.t.Helper()
	var report struct {
		Checks []finding `json:"checks"`
	}
	out := h.expect(0, "multibird", "doctor", "--json")
	if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Checks) == 0 {
		h.t.Fatalf("parse %q: %v", out, err)
	}
	return slices.DeleteFunc(report.Checks, func(f finding) bool { return f.Status == "ok" })
}

// NetBird adds its accept rule to a firewall of the user for one daemon only.
// doctor finds this, and its commands solve it.
func TestDoctorFindsAFirewallThatDrops(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	h.add("a", a)
	h.add("b", b)
	h.expect(0, "multibird", "up", "a", "b")
	before := h.hostNetwork()
	if problems := h.doctor(); len(problems) != 0 {
		t.Errorf("problems on a new installation: %+v", problems)
	}
	h.assertUnchanged(before)

	// The lab itself uses lo and eth0. There is no rule for established
	// connections.
	h.run("sh", "-ec", `
		multibird down --all
		nft add table inet filter
		nft 'add chain inet filter input { type filter hook input priority 0; policy drop; }'
		nft 'add rule inet filter input iifname { "lo", "eth0" } accept'
		nft 'add chain inet filter forward { type filter hook forward priority 0; policy drop; }'
		multibird up --all
	`)
	rules := h.run("nft", "list", "chain", "inet", "filter", "input")
	lost, lostNetwork, kept, keptNetwork := "a", a, "b", b
	if strings.Contains(rules, `iifname "wt-a"`) {
		lost, lostNetwork, kept, keptNetwork = "b", b, "a", a
	}
	if strings.Contains(rules, `iifname "wt-`+lost+`"`) || !strings.Contains(rules, `iifname "wt-`+kept+`"`) {
		t.Fatalf("want the rule of one daemon only:\n%s", rules)
	}
	h.assertProfile(kept, keptNetwork)
	router, err := env.RouterIP(t.Context(), lostNetwork)
	if err != nil {
		t.Fatal(err)
	}
	assertUnreachable(t, h.Host, router)

	problems := h.doctor()
	if len(problems) != 2 {
		t.Fatalf("problems = %+v, want one for each drop chain", problems)
	}
	var commands []string
	for _, p := range problems {
		if p.Check != "firewall" || p.Status != "warn" {
			t.Errorf("problem = %+v", p)
		}
		commands = append(commands, p.Commands...)
	}
	// The commands run as the user gets them.
	for _, command := range commands {
		h.run("sh", "-ec", command)
	}
	if problems := h.doctor(); len(problems) != 0 {
		t.Errorf("problems after the commands: %+v", problems)
	}

	for name, n := range map[string]lab.Network{lost: lostNetwork, kept: keptNetwork} {
		h.assertProfile(name, n)
		h.assertInbound(name, n)
	}
	// A stop of one daemon does not remove the rules for the others.
	h.expect(0, "multibird", "down", kept)
	h.assertProfile(lost, lostNetwork)
	h.assertInbound(lost, lostNetwork)
}
