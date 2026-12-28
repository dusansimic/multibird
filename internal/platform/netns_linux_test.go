package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/dusansimic/multibird/internal/collision"
)

const (
	// childEnv marks the copy of the test program that runs in the namespace.
	childEnv = "MULTIBIRD_NETNS_CHILD"
	// requireEnv makes a system without user namespaces a failure, not a skip.
	requireEnv = "MULTIBIRD_REQUIRE_NETNS"
	// deniedMarker tells the parent that the namespace gives no permissions.
	deniedMarker = "NETNS-DENIED"
)

// TestHostNetInNamespace runs a copy of this test program as root of a new
// user and network namespace. It needs no privileges and does not touch the
// network of the computer.
func TestHostNetInNamespace(t *testing.T) {
	if os.Getenv(childEnv) == "1" {
		testHostNet(t)
		return
	}

	//nolint:gosec // the program is this test program
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHostNetInNamespace$", "-test.v", "-test.timeout=1m")
	// The start gate has no programs in PATH.
	cmd.Env = append(os.Environ(), childEnv+"=1", "PATH=")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()

	var exit *exec.ExitError
	switch {
	case err != nil && !errors.As(err, &exit):
		noNamespace(t, fmt.Sprintf("cannot create the namespaces: %v", err))
	case strings.Contains(string(out), deniedMarker):
		noNamespace(t, string(out))
	case err != nil:
		t.Fatalf("test in the namespace: %v\n%s", err, out)
	case !strings.Contains(string(out), "--- PASS: TestHostNetInNamespace"):
		t.Fatalf("the test in the namespace did not run:\n%s", out)
	default:
		t.Logf("%s", out)
	}
}

func noNamespace(t *testing.T, reason string) {
	t.Helper()
	msg := "no unprivileged user and network namespace on this system " +
		"(on Ubuntu: sysctl kernel.apparmor_restrict_unprivileged_userns=0): " + reason
	if os.Getenv(requireEnv) == "1" {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

// namespace builds the network of the test with netlink.
type namespace struct{ t *testing.T }

func (n namespace) check(what string, err error) {
	n.t.Helper()
	if errors.Is(err, fs.ErrPermission) {
		n.t.Skipf("%s: %s: %v", deniedMarker, what, err)
	}
	if err != nil {
		n.t.Fatalf("%s: %v", what, err)
	}
}

// link adds an interface with the addresses. up also sets it up.
func (n namespace) link(l netlink.Link, up bool, addrs ...string) netlink.Link {
	n.t.Helper()
	name := l.Attrs().Name
	n.check("add "+name, netlink.LinkAdd(l))
	l, err := netlink.LinkByName(name)
	n.check("find "+name, err)
	if up {
		n.check("set up "+name, netlink.LinkSetUp(l))
	}
	for _, s := range addrs {
		a, err := netlink.ParseAddr(s)
		n.check("parse "+s, err)
		// Without this, an IPv6 address is not usable for a moment.
		a.Flags = unix.IFA_F_NODAD
		n.check("add "+s, netlink.AddrAdd(l, a))
	}
	return l
}

func (n namespace) route(r netlink.Route) {
	n.t.Helper()
	n.check(fmt.Sprintf("add route %v", r), netlink.RouteAdd(&r))
}

// rule adds a routing rule.
func (n namespace) rule(family, priority, table int, change func(*netlink.Rule)) {
	n.t.Helper()
	r := netlink.NewRule()
	r.Family, r.Priority, r.Table = family, priority, table
	change(r)
	n.check(fmt.Sprintf("add rule %v", r), netlink.RuleAdd(r))
}

func dummy(name string) netlink.Link {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
}

func wireguard(name string) netlink.Link {
	return &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: name}}
}

func ipNet(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func netipNet(ip net.IP, ones, bits int) *net.IPNet {
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(ones, bits)}
}

func testHostNet(t *testing.T) {
	n := namespace{t}
	dst := func(s string) *net.IPNet { return ipNet(t, s) }

	lan0 := n.link(dummy("lan0"), true, "192.168.1.10/24", "2001:db8:1::10/64")
	lan1 := n.link(dummy("lan1"), true, "192.168.2.10/24")
	// A Docker network without containers: the bridge is down.
	n.link(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-0123456789ab"}}, false,
		"172.18.0.1/16", "2001:db8:18::1/64")
	// The interface of the normal NetBird service and of the checked profile.
	wt0 := n.link(wireguard("wt0"), true, "100.90.1.1/16")
	own := n.link(wireguard("wt-work"), true, "100.71.1.1/16", "fd00:71::1/64")

	ptp := n.link(dummy("ptp0"), true)
	peer, err := netlink.ParseAddr("10.99.0.1/32")
	n.check("parse address", err)
	peer.Peer = dst("10.99.0.2/32")
	n.check("add point-to-point address", netlink.AddrAdd(ptp, peer))

	lo, err := netlink.LinkByName("lo")
	n.check("find lo", err)
	n.check("set up lo", netlink.LinkSetUp(lo))
	service, err := netlink.ParseAddr("10.10.10.10/32")
	n.check("parse address", err)
	n.check("add address to lo", netlink.AddrAdd(lo, service))

	gw4, gw6 := net.ParseIP("192.168.1.1"), net.ParseIP("2001:db8:1::1")
	l0, l1 := lan0.Attrs().Index, lan1.Attrs().Index

	n.route(netlink.Route{LinkIndex: l0, Gw: gw4})
	n.route(netlink.Route{LinkIndex: l0, Gw: gw6, Family: netlink.FAMILY_V6, Dst: dst("::/0")})
	n.route(netlink.Route{LinkIndex: l0, Gw: gw4, Dst: dst("10.20.0.0/16")})
	n.route(netlink.Route{LinkIndex: l0, Gw: gw6, Dst: dst("2001:db8:20::/48")})

	// The table of the normal NetBird service, also with an exit node route.
	n.route(netlink.Route{LinkIndex: wt0.Attrs().Index, Table: 7120, Dst: dst("10.71.0.0/16")})
	n.route(netlink.Route{LinkIndex: wt0.Attrs().Index, Table: 7120, Dst: dst("fd00:7120::/64")})
	n.route(netlink.Route{LinkIndex: wt0.Attrs().Index, Table: 7120, Dst: dst("0.0.0.0/0")})
	// A table number that does not fit into one byte of the message.
	n.route(netlink.Route{LinkIndex: l0, Table: 100000, Dst: dst("10.30.0.0/16")})

	n.route(netlink.Route{Dst: dst("10.40.0.0/16"), MultiPath: []*netlink.NexthopInfo{
		{LinkIndex: l0, Gw: gw4},
		{LinkIndex: l1, Gw: net.ParseIP("192.168.2.1")},
	}})
	n.route(netlink.Route{Table: 200, Dst: dst("0.0.0.0/0"), MultiPath: []*netlink.NexthopInfo{
		{LinkIndex: l0, Gw: net.ParseIP("192.168.1.2")},
		{LinkIndex: l1, Gw: net.ParseIP("192.168.2.2")},
	}})
	// One half of a split default is not a network, but it has a gateway.
	n.route(netlink.Route{Table: 201, LinkIndex: l1, Gw: net.ParseIP("192.168.2.3"), Dst: dst("128.0.0.0/1")})
	n.route(netlink.Route{Table: 201, LinkIndex: l0, Gw: gw6, Dst: dst("2000::/3")})

	n.route(netlink.Route{Type: unix.RTN_BLACKHOLE, Dst: dst("10.50.0.0/16")})
	n.route(netlink.Route{Type: unix.RTN_UNREACHABLE, Dst: dst("10.60.0.0/16")})
	n.route(netlink.Route{Type: unix.RTN_PROHIBIT, Dst: dst("fd00:60::/64")})
	n.route(netlink.Route{Type: unix.RTN_BLACKHOLE, Table: 7120, Dst: dst("fd00:50::/64")})
	// A "throw" route uses nothing.
	n.route(netlink.Route{Type: unix.RTN_THROW, Table: 202, Dst: dst("10.61.0.0/16")})

	// Routes of the checked profile, and one that only partly uses it.
	n.route(netlink.Route{LinkIndex: own.Attrs().Index, Dst: dst("10.72.0.0/16")})
	n.route(netlink.Route{LinkIndex: own.Attrs().Index, Table: 203, Dst: dst("0.0.0.0/0")})
	n.route(netlink.Route{Dst: dst("10.73.0.0/16"), MultiPath: []*netlink.NexthopInfo{
		{LinkIndex: own.Attrs().Index},
		{LinkIndex: l0, Gw: gw4},
	}})

	// The rules of the normal NetBird service (105 and 110) and of Tailscale
	// (5270). Its table 52 and table 7120 come after the main table. Table 204
	// comes before it for one source.
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		n.rule(family, 105, unix.RT_TABLE_MAIN, func(r *netlink.Rule) { r.SuppressPrefixlen = 0 })
		n.rule(family, 110, 7120, func(r *netlink.Rule) {
			mask := uint32(0xffffffff)
			r.Invert, r.Mark, r.Mask = true, 0x1bd00, &mask
		})
		n.rule(family, 5270, 52, func(*netlink.Rule) {})
	}
	n.rule(netlink.FAMILY_V4, 90, 204, func(r *netlink.Rule) { r.Src = dst("192.168.2.0/24") })
	n.route(netlink.Route{LinkIndex: wt0.Attrs().Index, Table: 52, Dst: dst("10.52.0.0/16")})
	n.route(netlink.Route{LinkIndex: l1, Table: 204, Dst: dst("10.54.0.0/16")})
	// A table behind the main table, which has a default route: the kernel
	// never reads it.
	for family, prefix := range map[int]string{netlink.FAMILY_V4: "10.55.0.0/16", netlink.FAMILY_V6: "fd00:55::/64"} {
		n.rule(family, 40000, 205, func(*netlink.Rule) {})
		n.route(netlink.Route{LinkIndex: l1, Table: 205, Dst: dst(prefix)})
	}

	root := t.TempDir()
	paths := NewPaths(root)
	n.check("make directory", os.MkdirAll(filepath.Dir(paths.ResolvedConf()), 0o700))
	n.check("write resolv.conf", os.WriteFile(paths.ResolvedConf(), []byte(
		"nameserver 192.168.1.53\nnameserver 2001:db8::53\nnameserver 100.71.255.254\n"+
			"nameserver fd00:71::53\nnameserver 127.0.0.53\nnameserver fe80::1%2\n"), 0o600))
	platform, err := New(paths)
	n.check("new platform", err)

	// All claims of the host, without the checked profile.
	want := []string{
		"interface 192.168.1.0/24 lan0 dummy interface",
		"interface 2001:db8:1::/64 lan0 dummy interface",
		"interface 192.168.2.0/24 lan1 dummy interface",
		"interface 172.18.0.0/16 br-0123456789ab Docker",
		"interface 2001:db8:18::/64 br-0123456789ab Docker",
		"overlay 100.90.0.0/16 wt0 NetBird",
		"interface 10.99.0.1/32 ptp0 dummy interface",
		"interface 10.99.0.2/32 ptp0 dummy interface",
		"interface 10.10.10.10/32 lo loopback interface",

		// Connected routes of the interfaces that are up.
		"route 192.168.1.0/24 lan0 route",
		"route 2001:db8:1::/64 lan0 route",
		"route 192.168.2.0/24 lan1 route",
		"route 100.90.0.0/16 wt0 route",
		"route 10.99.0.2/32 ptp0 route",

		"route 10.20.0.0/16 lan0 route",
		"route 2001:db8:20::/48 lan0 route",
		"route 10.71.0.0/16 wt0 route in table 7120 after-main",
		"route fd00:7120::/64 wt0 route in table 7120 after-main",
		"route 10.52.0.0/16 wt0 route in table 52 after-main",
		"route 10.54.0.0/16 lan1 route in table 204",
		"route 10.55.0.0/16 lan1 route in table 205 unreached",
		"route fd00:55::/64 lan1 route in table 205 unreached",
		"route 10.30.0.0/16 lan0 route in table 100000",
		"route 10.40.0.0/16 lan0 route",
		"route 10.73.0.0/16 lan0 route",
		"route 10.50.0.0/16  blackhole route",
		"route 10.60.0.0/16  unreachable route",
		"route fd00:60::/64  prohibit route",
		"route fd00:50::/64  blackhole route in table 7120 after-main",

		"gateway 192.168.1.1/32 lan0 default gateway",
		"gateway 2001:db8:1::1/128 lan0 default gateway",
		"gateway 192.168.1.2/32 lan0 default gateway",
		"gateway 192.168.2.2/32 lan1 default gateway",
		"gateway 192.168.2.3/32 lan1 default gateway",

		"dns 192.168.1.53/32  DNS server of the host",
		"dns 2001:db8::53/128  DNS server of the host",
	}
	// What the interface of the checked profile adds if nothing is excluded.
	wantOwn := []string{
		"overlay 100.71.0.0/16 wt-work NetBird",
		"overlay fd00:71::/64 wt-work NetBird",
		"route 100.71.0.0/16 wt-work route",
		"route fd00:71::/64 wt-work route",
		"route 10.72.0.0/16 wt-work route",
		"dns 100.71.255.254/32  DNS server of the host",
		"dns fd00:71::53/128  DNS server of the host",
	}
	// The multipath route with both interfaces is reported once, with the
	// interface of the first next hop that is not excluded.
	all := slices.Concat(want, wantOwn)
	all[slices.Index(all, "route 10.73.0.0/16 lan0 route")] = "route 10.73.0.0/16 wt-work route"

	assertClaims(t, platform.HostNet, []string{"wt-work", "not-there"}, want)
	assertClaims(t, platform.HostNet, nil, all)

	// An interface without an address also exists.
	n.link(dummy("wt-empty"), false)
	for iface, want := range map[string]bool{"wt-empty": true, "wt-work": true, "not-there": false} {
		if got, err := platform.HostNet.HasInterface(t.Context(), iface); err != nil || got != want {
			t.Errorf("HasInterface(%s) = %v, %v, want %v", iface, got, err, want)
		}
	}

	// The routes of one interface in the main table.
	routes, err := platform.HostNet.Routes(t.Context(), "wt-work")
	n.check("list the routes of wt-work", err)
	got := fmt.Sprint(routes)
	if want := "[10.72.0.0/16 10.73.0.0/16 100.71.0.0/16 fd00:71::/64]"; got != want {
		t.Errorf("Routes(wt-work) = %s, want %s", got, want)
	}
	if routes, err = platform.HostNet.Routes(t.Context(), "not-there"); err != nil || len(routes) != 0 {
		t.Errorf("Routes(not-there) = %v, %v", routes, err)
	}
}

func assertClaims(t *testing.T, h HostNet, exclude, want []string) {
	t.Helper()
	claims, err := h.Claims(t.Context(), exclude)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range claims {
		got = append(got, claimText(c))
	}
	slices.Sort(got)
	got = slices.Compact(got)
	want = slices.Sorted(slices.Values(want))
	for _, s := range want {
		if !slices.Contains(got, s) {
			t.Errorf("exclude %q: claim is missing: %q", exclude, s)
		}
	}
	for _, s := range got {
		if !slices.Contains(want, s) {
			t.Errorf("exclude %q: claim is not expected: %q", exclude, s)
		}
	}
}

func claimText(c collision.Claim) string {
	s := fmt.Sprintf("%s %s %s %s", c.Kind, c.Prefix, c.Interface, c.Label)
	if c.AfterMain {
		s += " after-main"
	}
	if c.Unreached {
		s += " unreached"
	}
	return s
}
