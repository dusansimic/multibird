package platform

import (
	"maps"
	"net"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestLaterTables(t *testing.T) {
	rule := func(priority, table int, change ...func(*netlink.Rule)) netlink.Rule {
		r := netlink.NewRule()
		r.Priority, r.Table = priority, table
		for _, c := range change {
			c(r)
		}
		return *r
	}
	suppressDefault := func(r *netlink.Rule) { r.SuppressPrefixlen = 0 }
	suppressShort := func(r *netlink.Rule) { r.SuppressPrefixlen = 16 }
	marked := func(r *netlink.Rule) { r.Mark = 0x80000 }
	source := func(r *netlink.Rule) { _, r.Src, _ = net.ParseCIDR("10.0.0.0/8") }

	defaults := []netlink.Rule{
		rule(0, unix.RT_TABLE_LOCAL), rule(32766, unix.RT_TABLE_MAIN), rule(32767, unix.RT_TABLE_DEFAULT),
	}
	// The rules of Tailscale: its table comes before the main table.
	tailscale := []netlink.Rule{rule(5210, unix.RT_TABLE_MAIN, marked), rule(5270, 52)}
	netbird := []netlink.Rule{rule(105, unix.RT_TABLE_MAIN, suppressDefault), rule(110, 7120)}

	for _, tc := range []struct {
		name  string
		rules []netlink.Rule
		want  []int
	}{
		{"defaults", defaults, []int{unix.RT_TABLE_DEFAULT}},
		{"Tailscale", slices.Concat(defaults, tailscale), []int{unix.RT_TABLE_DEFAULT}},
		{"NetBird", slices.Concat(defaults, netbird), []int{unix.RT_TABLE_DEFAULT, 7120}},
		{"both", slices.Concat(defaults, netbird, tailscale), []int{52, unix.RT_TABLE_DEFAULT, 7120}},
		{"a table before and after", slices.Concat(defaults, netbird, []netlink.Rule{rule(50, 7120, source)}), []int{unix.RT_TABLE_DEFAULT}},
		{"a main rule for some traffic only", slices.Concat(defaults, []netlink.Rule{
			rule(10, unix.RT_TABLE_MAIN, source), rule(11, unix.RT_TABLE_MAIN, suppressShort),
			rule(12, unix.RT_TABLE_MAIN, marked), rule(100, 300),
		}), []int{unix.RT_TABLE_DEFAULT}},
		{"no rule for the main table", []netlink.Rule{rule(100, 300)}, nil},
	} {
		got := slices.Sorted(maps.Keys(laterTables(tc.rules)))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: laterTables() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
