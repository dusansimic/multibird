//go:build e2e

package e2e

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dusansimic/multibird/test/lab"
)

// lanAtBoot makes each next boot find the computer in the network lan, as after
// a move to another Wi-Fi network.
func (h multibirdHost) lanAtBoot(lan netip.Prefix, addr netip.Addr) {
	h.t.Helper()
	unit := `[Unit]
Before=network-online.target multibird@a.service multibird@b.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -ec 'ip link add lan0 type dummy; ip addr add ` + netip.PrefixFrom(addr, lan.Bits()).String() + ` dev lan0; ip link set lan0 up'
[Install]
WantedBy=multi-user.target
`
	if _, err := h.ExecInput(h.t.Context(), unit, "sh", "-ec",
		"cat >/etc/systemd/system/lab-lan.service; systemctl enable lab-lan.service"); err != nil {
		h.t.Fatal(err)
	}
}

func (h multibirdHost) reboot() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), 2*time.Minute)
	defer cancel()
	if err := h.Restart(ctx); err != nil {
		h.t.Fatal(err)
	}
}

// Test 8 of the plan, with a restart of the host: enabled profiles start at boot
// through the gate. One that collides is skipped, with the reason.
func TestBootWithACollision(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	a, b := lab.NetworkA(), lab.NetworkB()
	h.add("a", a)
	h.add("b", b)
	out := h.expect(0, "multibird", "up", "a", "b", "--enable")
	if !strings.Contains(out, "a: starts at boot") {
		t.Errorf("output of up --enable:\n%s", out)
	}

	h.lanAtBoot(a.LAN, a.LANAddr.Prev())
	h.reboot()

	h.assertProfile("b", b)
	h.assertStopped("a")
	// A skipped unit is not a failed one, and it does not try again.
	got := h.run("sh", "-c", `
		systemctl show multibird@a --property=NRestarts --property=Result --property=ActiveState
		systemctl is-system-running
	`)
	for _, want := range []string{"NRestarts=0\n", "Result=exec-condition\n", "ActiveState=inactive\n", "\nrunning\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("state after the boot has no %q:\n%s", want, got)
		}
	}
	if dev := routeDevice(t, h.Host, a.LANAddr); dev != "lan0" {
		t.Errorf("the LAN of the host uses %s, want lan0", dev)
	}

	out = h.expect(0, "multibird", "list")
	for _, want := range []string{"a: not started: ", "lan0", "BOOT"} {
		if !strings.Contains(out, want) {
			t.Errorf("list has no %q:\n%s", want, out)
		}
	}
	out = h.expect(0, "multibird", "status", "a")
	for _, want := range []string{"not started", "starts at boot", "lan0", a.LAN.String()} {
		if !strings.Contains(out, want) {
			t.Errorf("status has no %q:\n%s", want, out)
		}
	}

	out = h.expect(0, "multibird", "down", "a", "b", "--disable")
	if !strings.Contains(out, "does not start at boot") {
		t.Errorf("output of down --disable:\n%s", out)
	}
	if got := h.run("sh", "-c", "systemctl is-enabled multibird@a multibird@b || true"); got != "disabled\ndisabled\n" {
		t.Errorf("is-enabled = %q", got)
	}
}

// Test 9 of the plan: two units with a collision start at the same time, as at
// boot. The lock of the gate permits only one of them.
func TestConcurrentStartOfCollidingUnits(t *testing.T) {
	t.Parallel()
	h := startMultibirdHost(t)
	h.add("a", lab.NetworkA())
	h.add("c", lab.NetworkC())
	// The dry run saves the networks, which the gate needs.
	h.result("multibird", "check")
	h.run("sh", "-ec", "test -s /var/lib/multibird/snapshots/a.json; test -s /var/lib/multibird/snapshots/c.json")

	for round := range 3 {
		got := h.run("sh", "-ec", `
			systemctl stop multibird@a multibird@c
			systemctl start multibird@a multibird@c
			systemctl is-active multibird@a multibird@c || true
		`)
		var winner, loser string
		switch got {
		case "active\ninactive\n":
			winner, loser = "a", "c"
		case "inactive\nactive\n":
			winner, loser = "c", "a"
		default:
			t.Fatalf("round %d: states of a and c = %q, want exactly one active", round, got)
		}
		out := h.expect(0, "multibird", "status", loser)
		for _, want := range []string{"not started", "100.71.0.0/16", winner + " overlay"} {
			if !strings.Contains(out, want) {
				t.Errorf("round %d: status of %s has no %q:\n%s", round, loser, want, out)
			}
		}
	}
}
