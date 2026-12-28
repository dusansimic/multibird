package platform

import (
	"maps"
	"net"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func rule(priority, table int, change ...func(*netlink.Rule)) netlink.Rule {
	r := netlink.NewRule()
	r.Priority, r.Table = priority, table
	for _, c := range change {
		c(r)
	}
	return *r
}

// The kernel does not read a table behind a rule that takes each packet.
func TestLaterTablesWithADefaultRoute(t *testing.T) {
	suppressDefault := func(r *netlink.Rule) { r.SuppressPrefixlen = 0 }
	// The defaults, the rules of NetBird, and one table behind all of them.
	rules := []netlink.Rule{
		rule(105, unix.RT_TABLE_MAIN, suppressDefault), rule(110, 7120),
		rule(32766, unix.RT_TABLE_MAIN), rule(32767, unix.RT_TABLE_DEFAULT), rule(40000, 400),
	}
	route := func(table, typ int, dst string) netlink.Route {
		r := netlink.Route{Table: table, Type: typ}
		if dst != "" {
			_, r.Dst, _ = net.ParseCIDR(dst)
		}
		return r
	}
	behind := []int{unix.RT_TABLE_DEFAULT, 400}

	for _, tc := range []struct {
		name      string
		rules     []netlink.Rule
		routes    []netlink.Route
		later     []int
		unreached []int
	}{
		{
			"no default route", rules,
			[]netlink.Route{route(unix.RT_TABLE_MAIN, unix.RTN_UNICAST, "10.0.0.0/8")},
			[]int{unix.RT_TABLE_DEFAULT, 400, 7120},
			nil,
		},
		{
			"IPv4 default route", rules,
			[]netlink.Route{route(unix.RT_TABLE_MAIN, unix.RTN_UNICAST, "0.0.0.0/0")},
			[]int{7120},
			behind,
		},
		{
			"IPv6 default route", rules,
			[]netlink.Route{route(unix.RT_TABLE_MAIN, unix.RTN_UNICAST, "::/0")},
			[]int{7120},
			behind,
		},
		{
			"default route without a destination", rules,
			[]netlink.Route{route(unix.RT_TABLE_MAIN, unix.RTN_UNICAST, "")},
			[]int{7120},
			behind,
		},
		{
			"unreachable default route", rules,
			[]netlink.Route{route(unix.RT_TABLE_MAIN, unix.RTN_UNREACHABLE, "0.0.0.0/0")},
			[]int{7120},
			behind,
		},
		{
			"throw default route", rules,
			[]netlink.Route{route(unix.RT_TABLE_MAIN, unix.RTN_THROW, "0.0.0.0/0")},
			[]int{unix.RT_TABLE_DEFAULT, 400, 7120},
			nil,
		},
		{
			"default route of another table", rules,
			[]netlink.Route{route(7120, unix.RTN_UNICAST, "0.0.0.0/0")},
			[]int{unix.RT_TABLE_DEFAULT, 400, 7120},
			nil,
		},
		// No rule reads the default route of the main table.
		{
			"only the rules of NetBird", rules[:2],
			[]netlink.Route{route(unix.RT_TABLE_MAIN, unix.RTN_UNICAST, "0.0.0.0/0")},
			[]int{7120},
			nil,
		},
	} {
		later, unreached := laterTables(tc.rules, tc.routes)
		if got := slices.Sorted(maps.Keys(later)); !slices.Equal(got, tc.later) {
			t.Errorf("%s: later = %v, want %v", tc.name, got, tc.later)
		}
		if got := slices.Sorted(maps.Keys(unreached)); !slices.Equal(got, tc.unreached) {
			t.Errorf("%s: unreached = %v, want %v", tc.name, got, tc.unreached)
		}
	}
}

func TestLaterTables(t *testing.T) {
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
		later, unreached := laterTables(tc.rules, nil)
		if len(unreached) != 0 {
			t.Errorf("%s: unreached = %v without a default route", tc.name, unreached)
		}
		got := slices.Sorted(maps.Keys(later))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: laterTables() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
