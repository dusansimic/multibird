package platform

import (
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
func laterTables(rules []netlink.Rule) map[int]bool {
	// The first rule that reads the main table for all packets and all routes
	// that are not the default route.
	main, found := 0, false
	first := map[int]int{}
	for _, r := range rules {
		switch r.Table {
		case unix.RT_TABLE_UNSPEC, unix.RT_TABLE_LOCAL:
		case unix.RT_TABLE_MAIN:
			if forAllPackets(r) && r.SuppressPrefixlen <= 0 && (!found || r.Priority < main) {
				main, found = r.Priority, true
			}
		default:
			if p, ok := first[r.Table]; !ok || r.Priority < p {
				first[r.Table] = r.Priority
			}
		}
	}
	later := map[int]bool{}
	for table, priority := range first {
		if found && priority > main {
			later[table] = true
		}
	}
	return later
}

func forAllPackets(r netlink.Rule) bool {
	return !r.Invert && r.Src == nil && r.Dst == nil && r.IifName == "" && r.OifName == "" &&
		r.Mark == 0 && r.Mask == nil && r.Tos == 0 && r.TunID == 0 && r.IPProto == 0 &&
		r.UIDRange == nil && r.Sport == nil && r.Dport == nil && r.SuppressIfgroup < 0
}
