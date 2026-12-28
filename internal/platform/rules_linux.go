package platform

import (
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// laterTables returns the routing tables of one family that the kernel reads
// only after the main table, from the routing rules of this family. A route in
// the main table wins against a route in such a table, also if it is less
// specific.
//
// An example is the normal NetBird service: its rule 105 reads the main table
// without the default route, and rule 110 reads its table 7120.
//
// unreached are the tables that the kernel never reads: they come after a rule
// that reads the whole main table, and the main table has a default route, so
// each packet ends there. routes are the routes of the same family.
func laterTables(rules []netlink.Rule, routes []netlink.Route) (later, unreached map[int]bool) {
	// The first rule that reads the main table for all packets and all routes
	// that are not the default route.
	main, found := 0, false
	// The first rule that reads it also with the default route.
	whole, foundWhole := 0, false
	hasDefault := slices.ContainsFunc(routes, isMainDefault)
	first := map[int]int{}
	for _, r := range rules {
		switch r.Table {
		case unix.RT_TABLE_UNSPEC, unix.RT_TABLE_LOCAL:
		case unix.RT_TABLE_MAIN:
			if forAllPackets(r) && r.SuppressPrefixlen <= 0 && (!found || r.Priority < main) {
				main, found = r.Priority, true
			}
			if forAllPackets(r) && r.SuppressPrefixlen < 0 && (!foundWhole || r.Priority < whole) {
				whole, foundWhole = r.Priority, true
			}
		default:
			if p, ok := first[r.Table]; !ok || r.Priority < p {
				first[r.Table] = r.Priority
			}
		}
	}
	later, unreached = map[int]bool{}, map[int]bool{}
	for table, priority := range first {
		switch {
		case hasDefault && foundWhole && priority > whole:
			unreached[table] = true
		case found && priority > main:
			later[table] = true
		}
	}
	return later, unreached
}

// isMainDefault reports whether a route of the main table takes each packet
// that no other route of it takes. A "throw" route does not.
func isMainDefault(r netlink.Route) bool {
	if r.Table != unix.RT_TABLE_MAIN || r.Tos != 0 {
		return false
	}
	switch r.Type {
	case unix.RTN_UNICAST, unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT:
	default:
		return false
	}
	dst, ok := prefixOf(r.Dst)
	return !ok || dst.Bits() == 0
}

func forAllPackets(r netlink.Rule) bool {
	return !r.Invert && r.Src == nil && r.Dst == nil && r.IifName == "" && r.OifName == "" &&
		r.Mark == 0 && r.Mask == nil && r.Tos == 0 && r.TunID == 0 && r.IPProto == 0 &&
		r.UIDRange == nil && r.Sport == nil && r.Dport == nil && r.SuppressIfgroup < 0
}
