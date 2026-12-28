package platform

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/dusansimic/multibird/internal/collision"
)

// netlinkHostNet reads the host networks with netlink and files. It starts no
// programs, because the start gate runs with an empty PATH.
type netlinkHostNet struct {
	// resolvConfs are in order of priority. Only the first that exists counts.
	resolvConfs []string
	// ruleList is netlink.RuleList. A test gives its own.
	ruleList func(family int) ([]netlink.Rule, error)
}

// dumpAttempts limits the retries of a netlink dump that changes while the
// kernel sends it.
const dumpAttempts = 10

// Claims implements HostNet.
func (h *netlinkHostNet) Claims(ctx context.Context, exclude []string) ([]collision.Claim, error) {
	links, err := dump(ctx, netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	addrs, err := dump(ctx, func() ([]netlink.Addr, error) {
		return netlink.AddrList(nil, netlink.FAMILY_ALL)
	})
	if err != nil {
		return nil, fmt.Errorf("list addresses: %w", err)
	}
	t := newInterfaceTable(links, exclude)
	var routeClaims []collision.Claim
	// One dump for each family: FAMILY_ALL also gives multicast and MPLS routes.
	for _, family := range families {
		rules, err := familyDump(ctx, func() ([]netlink.Rule, error) { return h.ruleList(family) })
		if err != nil {
			return nil, fmt.Errorf("list routing rules: %w", err)
		}
		routes, err := listRoutes(ctx, family, unix.RT_TABLE_UNSPEC)
		if err != nil {
			return nil, err
		}
		later, unreached := laterTables(rules, routes)
		routeClaims = append(routeClaims, t.routeClaims(routes, later, unreached)...)
	}
	servers, err := h.dnsServers()
	if err != nil {
		return nil, err
	}

	addrClaims, excludedSubnets := t.addressClaims(addrs)
	claims := slices.Concat(addrClaims, routeClaims, dnsClaims(servers, excludedSubnets))
	return claims, nil
}

var families = []int{netlink.FAMILY_V4, netlink.FAMILY_V6}

// listRoutes returns the routes of one family in one table, or in all tables
// for RT_TABLE_UNSPEC.
func listRoutes(ctx context.Context, family, table int) ([]netlink.Route, error) {
	routes, err := familyDump(ctx, func() ([]netlink.Route, error) {
		// Without the table filter, the list has only the main table.
		return netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	})
	if err != nil {
		return nil, fmt.Errorf("list routes: %w", err)
	}
	return routes, nil
}

// HasInterface implements HostNet.
func (h *netlinkHostNet) HasInterface(ctx context.Context, iface string) (bool, error) {
	links, err := dump(ctx, netlink.LinkList)
	if err != nil {
		return false, fmt.Errorf("list interfaces: %w", err)
	}
	return slices.ContainsFunc(links, func(l netlink.Link) bool { return l.Attrs().Name == iface }), nil
}

// Routes implements HostNet.
func (h *netlinkHostNet) Routes(ctx context.Context, iface string) ([]netip.Prefix, error) {
	links, err := dump(ctx, netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	t := newInterfaceTable(links, nil)
	var out []netip.Prefix
	for _, family := range families {
		routes, err := listRoutes(ctx, family, unix.RT_TABLE_MAIN)
		if err != nil {
			return nil, err
		}
		for _, r := range routes {
			dst, ok := prefixOf(r.Dst)
			uses := slices.ContainsFunc(nextHops(r), func(h nextHop) bool { return t.name(h.link) == iface })
			if r.Type == unix.RTN_UNICAST && ok && !collision.Ignored(dst) && uses {
				out = append(out, dst)
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return slices.Compact(out), nil
}

func nextHops(r netlink.Route) []nextHop {
	if len(r.MultiPath) == 0 {
		return []nextHop{{link: r.LinkIndex, gw: r.Gw, via: r.Via}}
	}
	hops := make([]nextHop, 0, len(r.MultiPath))
	for _, h := range r.MultiPath {
		hops = append(hops, nextHop{link: h.LinkIndex, gw: h.Gw, via: h.Via})
	}
	return hops
}

// familyDump is dump for a list of one address family. A kernel without the
// family, for example IPv6 with ipv6.disable=1, has nothing of it: it answers
// EAFNOSUPPORT, for example for the routing rules.
func familyDump[T any](ctx context.Context, list func() ([]T, error)) ([]T, error) {
	out, err := dump(ctx, list)
	if errors.Is(err, unix.EAFNOSUPPORT) {
		return nil, nil
	}
	return out, err
}

// dump runs a netlink dump again if its result can be incomplete.
func dump[T any](ctx context.Context, list func() ([]T, error)) ([]T, error) {
	var err error
	for range dumpAttempts {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		var out []T
		out, err = list()
		if err == nil {
			return out, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) && !errors.Is(err, unix.EINTR) {
			return nil, err
		}
	}
	// An incomplete list can hide a collision, so it is not a result.
	return nil, fmt.Errorf("after %d attempts: %w", dumpAttempts, err)
}

type interfaceTable struct {
	links    map[int]netlink.Link
	excluded []string
}

func newInterfaceTable(links []netlink.Link, exclude []string) interfaceTable {
	t := interfaceTable{links: map[int]netlink.Link{}, excluded: exclude}
	for _, l := range links {
		t.links[l.Attrs().Index] = l
	}
	return t
}

func (t interfaceTable) name(index int) string {
	if l, ok := t.links[index]; ok {
		return l.Attrs().Name
	}
	return ""
}

func (t interfaceTable) isExcluded(index int) bool {
	name := t.name(index)
	return name != "" && slices.Contains(t.excluded, name)
}

// describe returns the kind of an address of the interface and a text that
// tells the user what the interface is for.
func (t interfaceTable) describe(index int) (collision.Kind, string) {
	l, ok := t.links[index]
	if !ok {
		return collision.KindInterface, ""
	}
	name, typ := l.Attrs().Name, l.Type()
	// NetBird names its interfaces wt*. Their subnet is an overlay network.
	if strings.HasPrefix(name, "wt") && (typ == "wireguard" || typ == "tuntap") {
		return collision.KindOverlay, "NetBird"
	}
	return collision.KindInterface, linkLabel(name, typ, l.Attrs().EncapType)
}

func linkLabel(name, typ, encap string) string {
	switch {
	case encap == "loopback":
		return "loopback interface"
	case typ == "wireguard", typ == "tuntap", encap == "ppp", strings.HasPrefix(name, "tailscale"):
		return "VPN"
	case typ == "bridge" && (name == "docker0" || isDockerNetwork(name)):
		return "Docker"
	case typ == "bridge" && strings.HasPrefix(name, "virbr"):
		return "libvirt"
	case typ == "bridge" && strings.HasPrefix(name, "podman"):
		return "Podman"
	case typ == "bridge":
		return "bridge"
	case typ == "device", typ == "vlan", typ == "bond":
		return "local LAN"
	default:
		return typ + " interface"
	}
}

// isDockerNetwork reports whether name is the bridge of a Docker network:
// "br-" and 12 hexadecimal digits.
func isDockerNetwork(name string) bool {
	id, ok := strings.CutPrefix(name, "br-")
	if !ok || len(id) != 12 {
		return false
	}
	_, err := strconv.ParseUint(id, 16, 64)
	return err == nil
}

// addressClaims returns the subnets of all interface addresses, also of
// interfaces that are down. The second result has the subnets of the excluded
// interfaces.
func (t interfaceTable) addressClaims(addrs []netlink.Addr) (claims []collision.Claim, excluded []netip.Prefix) {
	for _, a := range addrs {
		// A point-to-point address also has the address of the other side.
		for _, ipNet := range []*net.IPNet{a.IPNet, a.Peer} {
			p, ok := prefixOf(ipNet)
			if !ok {
				continue
			}
			if t.isExcluded(a.LinkIndex) {
				excluded = append(excluded, p)
				continue
			}
			if collision.Ignored(p) {
				continue
			}
			kind, label := t.describe(a.LinkIndex)
			claims = append(claims, collision.Claim{
				Prefix: p, Kind: kind, Interface: t.name(a.LinkIndex), Label: label,
			})
		}
	}
	return claims, excluded
}

type nextHop struct {
	link int
	gw   net.IP
	via  netlink.Destination
}

// routeClaims returns the destination of each route and the gateway of each
// default route, from all tables except local. later and unreached are the
// results of laterTables.
func (t interfaceTable) routeClaims(routes []netlink.Route, later, unreached map[int]bool) []collision.Claim {
	var claims []collision.Claim
	for _, r := range routes {
		if r.Table == unix.RT_TABLE_LOCAL {
			continue
		}
		label := "route"
		rejects := false
		switch r.Type {
		case unix.RTN_UNICAST:
		case unix.RTN_BLACKHOLE:
			label, rejects = "blackhole route", true
		case unix.RTN_UNREACHABLE:
			label, rejects = "unreachable route", true
		case unix.RTN_PROHIBIT:
			label, rejects = "prohibit route", true
		default:
			// Broadcast and local addresses, and "throw" routes, use nothing.
			continue
		}
		if r.Table != unix.RT_TABLE_MAIN {
			label += " in table " + strconv.Itoa(r.Table)
		}

		hops := nextHops(r)
		// The kernel reports a route that rejects traffic on the loopback
		// interface. This interface has no meaning for it.
		if rejects {
			hops = []nextHop{{}}
		}
		hops = slices.DeleteFunc(hops, func(h nextHop) bool { return t.isExcluded(h.link) })
		if len(hops) == 0 {
			continue
		}

		dst, ok := prefixOf(r.Dst)
		// A default route is not a network of the host, but its gateway must
		// stay reachable. This also applies to the two halves of a split default.
		isDefault := !ok || dst.Bits() <= collision.DefaultRouteBits
		if !isDefault {
			if !collision.Ignored(dst) {
				claims = append(claims, collision.Claim{
					Prefix: dst, Kind: collision.KindRoute, Interface: t.name(hops[0].link), Label: label,
					AfterMain: later[r.Table], Unreached: unreached[r.Table],
				})
			}
			continue
		}
		for _, h := range hops {
			gw, ok := gatewayOf(h)
			if !ok || collision.Ignored(netip.PrefixFrom(gw, gw.BitLen())) {
				continue
			}
			claims = append(claims, collision.Claim{
				Prefix:    netip.PrefixFrom(gw, gw.BitLen()),
				Kind:      collision.KindGateway,
				Interface: t.name(h.link),
				Label:     "default gateway",
			})
		}
	}
	return claims
}

func gatewayOf(h nextHop) (netip.Addr, bool) {
	if via, ok := h.via.(*netlink.Via); ok {
		// An IPv4 route can have an IPv6 next hop.
		addr, ok := netip.AddrFromSlice(via.Addr)
		return addr.Unmap(), ok
	}
	addr, ok := netip.AddrFromSlice(h.gw)
	return addr.Unmap(), ok
}

// prefixOf converts a netlink prefix. A nil value, which netlink can use for a
// default route, is not a prefix.
func prefixOf(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(n.IP)
	ones, size := n.Mask.Size()
	if !ok || size == 0 {
		return netip.Prefix{}, false
	}
	// netlink can give an IPv4 address in 16 bytes with a mask of 4 bytes.
	if size == 32 {
		addr = addr.Unmap()
	}
	p := collision.Normalize(netip.PrefixFrom(addr, ones))
	return p, p.IsValid()
}

// dnsServers reads the name servers from the first resolver configuration that
// exists.
func (h *netlinkHostNet) dnsServers() ([]netip.Addr, error) {
	for _, path := range h.resolvConfs {
		servers, err := readResolvConf(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read DNS servers: %w", err)
		}
		return servers, nil
	}
	return nil, nil
}

func readResolvConf(path string) (servers []netip.Addr, err error) {
	f, err := os.Open(path) //nolint:gosec // one of the two fixed resolver files below the root
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	lines := bufio.NewScanner(f)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		// A link local server has the interface after a percent sign.
		s, _, _ := strings.Cut(fields[1], "%")
		if addr, err := netip.ParseAddr(s); err == nil {
			servers = append(servers, addr.Unmap())
		}
	}
	return servers, lines.Err()
}

// dnsClaims leaves out a server in a subnet of an excluded interface: the
// resolver configuration does not tell the interface of a server, and NetBird
// sets an address in its own overlay as the server of its interface.
func dnsClaims(servers []netip.Addr, excluded []netip.Prefix) []collision.Claim {
	var claims []collision.Claim
	for _, s := range servers {
		p := netip.PrefixFrom(s, s.BitLen())
		own := slices.ContainsFunc(excluded, func(e netip.Prefix) bool { return e.Contains(s) })
		if own || collision.Ignored(p) {
			continue
		}
		claims = append(claims, collision.Claim{Prefix: p, Kind: collision.KindDNS, Label: "DNS server of the host"})
	}
	return claims
}
