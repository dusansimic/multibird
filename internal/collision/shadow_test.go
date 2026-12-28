package collision

import (
	"strings"
	"testing"
)

// behind is a route in a table that the host reads after the main table.
func behind(p string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindRoute, Interface: "wt0", Label: "route in table 7120", AfterMain: true}
}

// The kernel never reads an unreached table: its route does not take traffic of
// the profile, and it is no path to an address.
func TestUnreachedRoute(t *testing.T) {
	unreached := func(p string) Claim {
		c := route(p)
		c.Unreached = true
		return c
	}
	runCases(t, []checkCase{
		{
			name:      "a smaller network is only hidden",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(unreached("10.1.0.0/16")),
			want:      []string{"WARN route-contains-subnet 10.0.0.0/8 10.1.0.0/16"},
		},
		{
			name:      "it does not protect the DNS server",
			candidate: claims(routed("203.0.113.0/24")),
			host:      claims(dnsServer("203.0.113.53/32"), unreached("203.0.113.53/32")),
			want:      []string{"BLOCK route-contains-endpoint 203.0.113.0/24 203.0.113.53/32"},
		},
	})
}

// A route of a profile is in the main table. It takes the traffic of each
// smaller network in a table that the host reads later.
func TestRuleRouteShadows(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 contains a route in a later table",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(behind("10.1.0.0/16")),
			want:      []string{"BLOCK route-takes-later-table 10.0.0.0/8 10.1.0.0/16"},
		},
		{
			name:      "v6 contains a route in a later table",
			candidate: claims(routed("fd00::/32")),
			host:      claims(behind("fd00:0:1::/64")),
			want:      []string{"BLOCK route-takes-later-table fd00::/32 fd00:0:1::/64"},
		},
		{
			name:      "a later route does not protect the gateway",
			candidate: claims(routed("203.0.113.0/24")),
			host:      claims(gateway("203.0.113.1/32"), behind("203.0.113.0/28")),
			want: []string{
				"BLOCK route-takes-later-table 203.0.113.0/24 203.0.113.0/28",
			},
		},
		{
			name:      "a later route around the network does not protect the DNS server",
			candidate: claims(routed("203.0.113.0/24")),
			host:      claims(dnsServer("203.0.113.53/32"), behind("203.0.113.53/32")),
			want:      []string{"BLOCK route-takes-later-table 203.0.113.0/24 203.0.113.53/32"},
		},
		{
			name:      "the main table has the same smaller network",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(behind("10.1.0.0/16"), route("10.1.0.0/16")),
			want:      []string{"WARN route-contains-subnet 10.0.0.0/8 10.1.0.0/16"},
		},
		{
			name:      "allowed",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(behind("10.1.0.0/16")),
			opts:      allow("10.1.0.0/16"),
			want:      []string{"WARN route-takes-later-table 10.0.0.0/8 10.1.0.0/16 accepted"},
		},
	})
}

// The servers of a profile must not be in a route of another profile that runs.
func TestRuleServerRouted(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 management server in a route of another profile",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(transport("203.0.113.9/32"), other("203.0.113.0/24", KindRouted)),
			want:      []string{"BLOCK server-in-route 203.0.113.9/32 203.0.113.0/24"},
		},
		{
			name:      "v6 relay server in a route of another profile",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(transport("2001:db8:5::9/128"), other("2001:db8:5::/48", KindRouted)),
			want:      []string{"BLOCK server-in-route 2001:db8:5::9/128 2001:db8:5::/48"},
		},
		{
			name:      "the host has a more specific path to the server",
			candidate: claims(overlay("100.71.0.0/16")),
			host: claims(transport("203.0.113.9/32"), other("203.0.113.0/24", KindRouted),
				iface("203.0.113.0/28")),
		},
		{
			name:      "a later table is not a path to the server",
			candidate: claims(overlay("100.71.0.0/16")),
			host: claims(transport("203.0.113.9/32"), other("203.0.113.0/24", KindRouted),
				behind("203.0.113.9/32")),
			want: []string{"BLOCK server-in-route 203.0.113.9/32 203.0.113.0/24"},
		},
		{
			name:      "the other profile does not run",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(transport("203.0.113.9/32"), stopped("203.0.113.0/24", KindRouted)),
		},
		{
			name:      "an address of a domain route can change",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(transport("203.0.113.9/32"), other("203.0.113.9/32", KindDomain)),
			want:      []string{"WARN domain-address 203.0.113.9/32 203.0.113.9/32"},
		},
		{
			name:      "allowed",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(transport("203.0.113.9/32"), other("203.0.113.0/24", KindRouted)),
			opts:      allow("203.0.113.9/32"),
			want:      []string{"WARN server-in-route 203.0.113.9/32 203.0.113.0/24 accepted"},
		},
	})
}

func TestRenderNewRules(t *testing.T) {
	dc := Claim{Prefix: pfx("10.0.0.0/8"), Kind: KindRouted, Profile: "work", RouteID: "dc"}
	got := render(t, claims(dc), claims(behind("10.1.0.0/16")), Options{}, true)
	for _, want := range []string{
		"BLOCK  10.0.0.0/8", "after the main table", "--skip-route dc", "--allow-overlap 10.1.0.0/16",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output does not have %q:\n%s", want, got)
		}
	}

	homeRoute := other("203.0.113.0/24", KindRouted)
	got = render(t, claims(overlay("100.71.0.0/16")),
		claims(transport("203.0.113.9/32"), homeRoute), Options{}, true)
	for _, want := range []string{
		"BLOCK  203.0.113.9/32", "work management server", "multibird up home --skip-route h1",
		"multibird up work --allow-overlap 203.0.113.9/32",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output does not have %q:\n%s", want, got)
		}
	}
}

// A collision that shows only after the start must not say that nothing
// started.
func TestRenderAfterTheStart(t *testing.T) {
	var b strings.Builder
	candidate := claims(routed("192.168.1.0/24"))
	err := Render(&b, Report{
		Profile: "work", Candidate: candidate, Starting: true, Stopped: true,
		Findings: Check(candidate, claims(iface("192.168.1.0/24")), Options{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := b.String(); strings.Contains(got, "Not started") || strings.Contains(got, "unchanged") ||
		!strings.Contains(got, "Stopped the profile again") || !strings.Contains(got, "--skip-route r1") {
		t.Errorf("output:\n%s", got)
	}
}
