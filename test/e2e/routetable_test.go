//go:build e2e

package e2e

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/dusansimic/multibird/test/lab"
)

// stockDaemon is an unmodified NetBird daemon that runs without multibird. Its
// state, socket, interface, port and firewall table are its own.
type stockDaemon struct {
	network lab.Network
	port    int
	// env is added to the isolation variables.
	env []string
}

func (d stockDaemon) unit() string  { return "stock-" + d.network.Name }
func (d stockDaemon) iface() string { return "wt-" + d.network.Name }
func (d stockDaemon) sock() string  { return "/run/" + d.unit() + "/netbird.sock" }

// start starts the daemon as a transient unit and connects it.
func (d stockDaemon) start(t *testing.T, h *lab.Host) {
	t.Helper()
	args := []string{
		"systemd-run", "--quiet", "--collect", "--unit=" + d.unit(),
		"--property=RuntimeDirectory=" + d.unit(),
		"--property=StateDirectory=" + d.unit(),
		"--setenv=NB_STATE_DIR=/var/lib/" + d.unit(),
		"--setenv=NB_RUNTIME_DIR=/run/" + d.unit(),
		"--setenv=NB_NFTABLES_TABLE=netbird-" + d.network.Name,
		"--setenv=NB_DISABLE_SSH_CONFIG=true",
		// Without iptables in PATH, NetBird uses its own nftables table.
		"--setenv=PATH=/usr/local/libexec/lab-empty",
	}
	for _, e := range d.env {
		args = append(args, "--setenv="+e)
	}
	args = append(args, "/usr/bin/netbird", "service", "run",
		"--log-file", "console", "--daemon-addr", "unix://"+d.sock())
	run(t, h, args...)

	err := lab.WaitFor(t.Context(), reachTimeout, d.sock(), func(ctx context.Context) (bool, error) {
		_, err := h.Exec(ctx, "test", "-S", d.sock())
		return err == nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	key, err := env.CreateSetupKey(t.Context(), d.network)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	_, err = h.Exec(ctx, "netbird", "--daemon-addr", "unix://"+d.sock(), "up",
		"--setup-key", key, "--management-url", env.ManagementURL(d.network),
		"--interface-name", d.iface(), "--wireguard-port", strconv.Itoa(d.port))
	if err != nil {
		t.Fatalf("connect %s: %v", d.unit(), err)
	}
}

func (d stockDaemon) stop(t *testing.T, h *lab.Host) {
	t.Helper()
	run(t, h, "systemctl", "stop", d.unit())
}

func waitLAN(t *testing.T, h *lab.Host, d stockDaemon) {
	t.Helper()
	waitReachable(t, h, d.network.LANAddr)
	if dev := routeDevice(t, h, d.network.LANAddr); dev != d.iface() {
		t.Fatalf("route to %s uses %s, want %s", d.network.LANAddr, dev, d.iface())
	}
}

// Two daemons with default routing share route table 7120. The daemon that
// starts second removes the routes of the first one.
func TestRouteTableFaultWithDefaultRouting(t *testing.T) {
	t.Parallel()
	h := startHost(t)
	a := stockDaemon{network: lab.NetworkA(), port: 51830}
	b := stockDaemon{network: lab.NetworkB(), port: 51831}

	a.start(t, h)
	waitLAN(t, h, a)
	b.start(t, h)
	waitLAN(t, h, b)

	// The tunnel of A works, so only the route to its LAN is gone.
	routerA, err := env.RouterIP(t.Context(), a.network)
	if err != nil {
		t.Fatal(err)
	}
	waitReachable(t, h, routerA)
	if dev := routeDevice(t, h, a.network.LANAddr); dev == a.iface() {
		t.Errorf("the route to %s still uses %s", a.network.LANAddr, dev)
	}
	assertUnreachable(t, h, a.network.LANAddr)
}

// Without custom routing, the daemons put their routes into the main table and
// do not disturb each other.
func TestBothLANsWorkWithoutCustomRouting(t *testing.T) {
	t.Parallel()
	h := startHost(t)
	managed := []string{"NB_DISABLE_CUSTOM_ROUTING=true"}
	a := stockDaemon{network: lab.NetworkA(), port: 51830, env: managed}
	b := stockDaemon{network: lab.NetworkB(), port: 51831, env: managed}

	a.start(t, h)
	waitLAN(t, h, a)
	b.start(t, h)
	waitLAN(t, h, b)
	waitLAN(t, h, a)

	b.stop(t, h)
	waitLAN(t, h, a)
	assertUnreachable(t, h, b.network.LANAddr)

	b.start(t, h)
	waitLAN(t, h, b)
	a.stop(t, h)
	waitLAN(t, h, b)
	assertUnreachable(t, h, a.network.LANAddr)
}
