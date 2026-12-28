package collision

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// Claims of the checked profile "work".
func overlay(p string) Claim { return Claim{Prefix: pfx(p), Kind: KindOverlay, Profile: "work"} }

func routed(p string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindRouted, Profile: "work", RouteID: "r1"}
}

func domain(p string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindDomain, Profile: "work", RouteID: "d1"}
}

func dnsAll(p, profile string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindDNSAll, Profile: profile}
}

// Claims of the host.
func iface(p string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindInterface, Interface: "eth0", Label: "local LAN"}
}

func route(p string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindRoute, Interface: "eth0", Label: "route"}
}

func gateway(p string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindGateway, Interface: "eth0", Label: "default gateway"}
}

func dnsServer(p string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindDNS, Label: "DNS server of the host"}
}

func transport(p string) Claim {
	return Claim{Prefix: pfx(p), Kind: KindTransport, Profile: "work", Label: "management server"}
}

// Claims of the profile "home".
func other(p string, k Kind) Claim {
	return Claim{Prefix: pfx(p), Kind: k, Profile: "home", RouteID: "h1"}
}

func stopped(p string, k Kind) Claim {
	c := other(p, k)
	c.Stopped = true
	return c
}

func claims(c ...Claim) []Claim { return c }

// summary is the part of a finding that the decision rules define.
func summary(f Finding) string {
	s := fmt.Sprintf("%s %s %s", f.Severity, f.Rule, f.Candidate.Prefix)
	if f.Host.Prefix.IsValid() {
		s += " " + f.Host.Prefix.String()
	}
	if f.Accepted {
		s += " accepted"
	}
	return s
}

func summaries(findings []Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, summary(f))
	}
	return out
}

type checkCase struct {
	name      string
	candidate []Claim
	host      []Claim
	opts      Options
	want      []string
}

func runCases(t *testing.T, cases []checkCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := summaries(Check(tc.candidate, tc.host, tc.opts))
			if !slices.Equal(got, tc.want) {
				t.Errorf("Check:\ngot  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func allow(prefixes ...string) Options {
	var o Options
	for _, p := range prefixes {
		o.AllowOverlaps = append(o.AllowOverlaps, pfx(p))
	}
	return o
}

func TestRuleOverlay(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 overlay inside a host route",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(route("100.64.0.0/10")),
			want:      []string{"BLOCK overlay-overlap 100.71.0.0/16 100.64.0.0/10"},
		},
		{
			name:      "v4 host address of another VPN inside the overlay",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(route("100.71.100.100/32")),
			want:      []string{"BLOCK overlay-overlap 100.71.0.0/16 100.71.100.100/32"},
		},
		{
			name:      "v4 overlay of another running profile",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(other("100.71.0.0/16", KindOverlay)),
			want:      []string{"BLOCK overlay-overlap 100.71.0.0/16 100.71.0.0/16"},
		},
		{
			name:      "v4 DNS server inside the overlay",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(dnsServer("100.71.0.53/32")),
			want:      []string{"BLOCK overlay-overlap 100.71.0.0/16 100.71.0.53/32"},
		},
		{
			name:      "v4 address of a domain route inside the overlay",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(other("100.71.3.4/32", KindDomain)),
			want:      []string{"BLOCK overlay-overlap 100.71.0.0/16 100.71.3.4/32"},
		},
		{
			name:      "v4 neighbor ranges",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(route("100.72.0.0/16"), other("100.70.0.0/16", KindOverlay), iface("192.168.1.0/24")),
		},
		{
			name:      "v4 an allowed overlap does not apply",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(route("100.71.0.0/16")),
			opts:      allow("100.64.0.0/10", "100.71.0.0/16"),
			want:      []string{"BLOCK overlay-overlap 100.71.0.0/16 100.71.0.0/16"},
		},
		{
			name:      "v4 an allowed overlap does not apply to the overlay of another instance",
			candidate: claims(routed("100.71.5.0/24")),
			host:      claims(Claim{Prefix: pfx("100.71.0.0/16"), Kind: KindOverlay, Interface: "wt0", Label: "NetBird"}),
			opts:      allow("100.71.0.0/16"),
			want:      []string{"BLOCK route-inside-subnet 100.71.5.0/24 100.71.0.0/16"},
		},
		{
			name:      "v6 overlay overlaps",
			candidate: claims(overlay("fd00:71::/64")),
			host:      claims(route("fd00:71::/48")),
			opts:      allow("fd00:71::/48"),
			want:      []string{"BLOCK overlay-overlap fd00:71::/64 fd00:71::/48"},
		},
		{
			name:      "v6 neighbor ranges",
			candidate: claims(overlay("fd00:71::/64")),
			host:      claims(route("fd00:72::/64"), other("fd00:71:0:1::/64", KindOverlay)),
		},
	})
}

func TestRuleRouteEquals(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 equal to the LAN",
			candidate: claims(routed("192.168.1.0/24")),
			host:      claims(iface("192.168.1.0/24")),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
		{
			name:      "v4 equal to the network of a running profile",
			candidate: claims(routed("10.5.0.0/16")),
			host:      claims(other("10.5.0.0/16", KindRouted)),
			want:      []string{"BLOCK route-equals-subnet 10.5.0.0/16 10.5.0.0/16"},
		},
		{
			name:      "v4 next subnet",
			candidate: claims(routed("192.168.1.0/24")),
			host:      claims(iface("192.168.2.0/24")),
		},
		{
			name:      "v6 equal to the LAN",
			candidate: claims(routed("2001:db8:1::/64")),
			host:      claims(iface("2001:db8:1::/64")),
			want:      []string{"BLOCK route-equals-subnet 2001:db8:1::/64 2001:db8:1::/64"},
		},
		{
			name:      "v6 next subnet",
			candidate: claims(routed("2001:db8:1::/64")),
			host:      claims(iface("2001:db8:2::/64")),
		},
	})
}

func TestRuleRouteInside(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 half of the LAN",
			candidate: claims(routed("192.168.1.128/25")),
			host:      claims(iface("192.168.1.0/24")),
			want:      []string{"BLOCK route-inside-subnet 192.168.1.128/25 192.168.1.0/24"},
		},
		{
			name:      "v4 other half of a larger range",
			candidate: claims(routed("192.168.3.0/25")),
			host:      claims(iface("192.168.1.0/24")),
		},
		{
			name:      "v6 part of the LAN",
			candidate: claims(routed("2001:db8:1::/80")),
			host:      claims(iface("2001:db8:1::/64")),
			want:      []string{"BLOCK route-inside-subnet 2001:db8:1::/80 2001:db8:1::/64"},
		},
		{
			name:      "v6 outside the LAN",
			candidate: claims(routed("2001:db8:2::/80")),
			host:      claims(iface("2001:db8:1::/64")),
		},
	})
}

func TestRuleRouteEndpoint(t *testing.T) {
	var cases []checkCase
	for _, e := range []struct {
		name  string
		claim func(string) Claim
	}{
		{"default gateway", gateway},
		{"DNS server", dnsServer},
		{"management server", transport},
	} {
		cases = append(cases,
			checkCase{
				name:      "v4 contains the " + e.name,
				candidate: claims(routed("203.0.113.0/24")),
				host:      claims(e.claim("203.0.113.1/32")),
				want:      []string{"BLOCK route-contains-endpoint 203.0.113.0/24 203.0.113.1/32"},
			},
			checkCase{
				name:      "v4 is equal to the " + e.name,
				candidate: claims(routed("203.0.113.1/32")),
				host:      claims(e.claim("203.0.113.1/32")),
				want:      []string{"BLOCK route-contains-endpoint 203.0.113.1/32 203.0.113.1/32"},
			},
			checkCase{
				name:      "v4 does not contain the " + e.name,
				candidate: claims(routed("203.0.113.0/24")),
				host:      claims(e.claim("198.51.100.1/32")),
			},
			checkCase{
				name:      "v6 contains the " + e.name,
				candidate: claims(routed("2001:db8:5::/48")),
				host:      claims(e.claim("2001:db8:5::1/128")),
				want:      []string{"BLOCK route-contains-endpoint 2001:db8:5::/48 2001:db8:5::1/128"},
			},
			checkCase{
				name:      "v6 does not contain the " + e.name,
				candidate: claims(routed("2001:db8:5::/48")),
				host:      claims(e.claim("2001:db8:6::1/128")),
			},
		)
	}
	runCases(t, cases)
}

func TestRuleRouteContains(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 contains a smaller LAN",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(iface("10.1.2.0/24")),
			want:      []string{"WARN route-contains-subnet 10.0.0.0/8 10.1.2.0/24"},
		},
		{
			name:      "v4 strict blocks it",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(iface("10.1.2.0/24")),
			opts:      Options{Strict: true},
			want:      []string{"BLOCK route-contains-subnet 10.0.0.0/8 10.1.2.0/24"},
		},
		{
			name:      "v4 LAN outside",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(iface("11.1.2.0/24")),
			opts:      Options{Strict: true},
		},
		{
			name:      "v6 contains a smaller LAN",
			candidate: claims(routed("fd00::/32")),
			host:      claims(iface("fd00:0:1::/64")),
			want:      []string{"WARN route-contains-subnet fd00::/32 fd00:0:1::/64"},
		},
		{
			name:      "v6 strict blocks it",
			candidate: claims(routed("fd00::/32")),
			host:      claims(iface("fd00:0:1::/64")),
			opts:      Options{Strict: true},
			want:      []string{"BLOCK route-contains-subnet fd00::/32 fd00:0:1::/64"},
		},
		{
			name:      "v6 LAN outside",
			candidate: claims(routed("fd00::/32")),
			host:      claims(iface("fd01:0:1::/64")),
		},
	})
}

func TestRuleStopped(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 route of a stopped profile",
			candidate: claims(routed("10.5.0.0/16")),
			host:      claims(stopped("10.5.0.0/16", KindRouted)),
			want:      []string{"WARN stopped-profile 10.5.0.0/16 10.5.0.0/16"},
		},
		{
			name:      "v4 overlay of a stopped profile",
			candidate: claims(overlay("100.71.0.0/16")),
			host:      claims(stopped("100.71.0.0/16", KindOverlay)),
			want:      []string{"WARN stopped-profile 100.71.0.0/16 100.71.0.0/16"},
		},
		{
			name:      "v4 the same profile when it runs",
			candidate: claims(routed("10.5.0.0/16")),
			host:      claims(other("10.5.0.0/16", KindRouted)),
			want:      []string{"BLOCK route-equals-subnet 10.5.0.0/16 10.5.0.0/16"},
		},
		{
			name:      "v4 stopped profile without overlap",
			candidate: claims(routed("10.5.0.0/16")),
			host:      claims(stopped("10.6.0.0/16", KindRouted)),
		},
		{
			name:      "v4 addresses that a stopped profile must reach do not count",
			candidate: claims(routed("203.0.113.0/24")),
			host:      claims(stopped("203.0.113.1/32", KindTransport)),
		},
		{
			name:      "v4 the LAN and a stopped profile are two problems",
			candidate: claims(routed("192.168.1.0/24")),
			host:      claims(stopped("192.168.1.0/24", KindRouted), iface("192.168.1.0/24")),
			want: []string{
				"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24",
				"WARN stopped-profile 192.168.1.0/24 192.168.1.0/24",
			},
		},
		{
			name:      "v6 route of a stopped profile",
			candidate: claims(routed("fd00:5::/64")),
			host:      claims(stopped("fd00:5::/48", KindRouted)),
			want:      []string{"WARN stopped-profile fd00:5::/64 fd00:5::/48"},
		},
		{
			name:      "v6 stopped profile without overlap",
			candidate: claims(routed("fd00:5::/64")),
			host:      claims(stopped("fd00:6::/64", KindRouted)),
		},
	})
}

func TestRuleDomain(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 address of the profile is in the LAN",
			candidate: claims(domain("192.168.1.7/32")),
			host:      claims(iface("192.168.1.0/24")),
			want:      []string{"WARN domain-address 192.168.1.7/32 192.168.1.0/24"},
		},
		{
			name:      "v4 address of another profile is in the routed network",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(other("10.1.1.1/32", KindDomain)),
			opts:      Options{Strict: true},
			want:      []string{"WARN domain-address 10.0.0.0/8 10.1.1.1/32"},
		},
		{
			name:      "v4 address outside",
			candidate: claims(domain("192.168.2.7/32")),
			host:      claims(iface("192.168.1.0/24")),
		},
		{
			name:      "v6 address of the profile is the gateway",
			candidate: claims(domain("2001:db8::1/128")),
			host:      claims(gateway("2001:db8::1/128")),
			want:      []string{"WARN domain-address 2001:db8::1/128 2001:db8::1/128"},
		},
		{
			name:      "v6 address outside",
			candidate: claims(domain("2001:db8:2::7/128")),
			host:      claims(iface("2001:db8:1::/64")),
		},
	})
}

func TestRuleExitNode(t *testing.T) {
	// These collide with each route that is not an exit node route.
	busy := claims(
		iface("192.168.1.0/24"), gateway("192.168.1.1/32"), dnsServer("192.0.2.53/32"),
		other("100.72.0.0/16", KindOverlay), stopped("10.0.0.0/8", KindRouted),
		iface("2001:db8::/64"),
	)
	runCases(t, []checkCase{
		{
			name:      "v4 default route",
			candidate: claims(routed("0.0.0.0/0")),
			host:      busy,
			opts:      Options{Strict: true},
			want:      []string{"WARN exit-node 0.0.0.0/0"},
		},
		{
			name:      "v4 /7",
			candidate: claims(routed("192.0.0.0/7")),
			host:      busy,
			want:      []string{"WARN exit-node 192.0.0.0/7"},
		},
		{
			name:      "v4 /8 is a normal network",
			candidate: claims(routed("192.0.0.0/8")),
			host:      claims(dnsServer("192.0.2.53/32")),
			want:      []string{"BLOCK route-contains-endpoint 192.0.0.0/8 192.0.2.53/32"},
		},
		{
			name:      "v6 default route",
			candidate: claims(routed("::/0")),
			host:      busy,
			want:      []string{"WARN exit-node ::/0"},
		},
		{
			name:      "v6 /8 is a normal network",
			candidate: claims(routed("2000::/8")),
			host:      claims(iface("2001:db8::/64")),
			want:      []string{"WARN route-contains-subnet 2000::/8 2001:db8::/64"},
		},
		{
			name:      "one warning for a route with both families",
			candidate: claims(routed("::/0"), routed("0.0.0.0/0")),
			host:      busy,
			want:      []string{"WARN exit-node 0.0.0.0/0"},
		},
	})
}

func TestRuleDNSAll(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "v4 two profiles",
			candidate: claims(dnsAll("100.71.0.53/32", "work")),
			host:      claims(dnsAll("100.72.0.53/32", "home"), dnsAll("100.72.0.54/32", "home")),
			want:      []string{"WARN dns-all-domains 100.71.0.53/32 100.72.0.53/32"},
		},
		{
			name:      "v4 the same server address",
			candidate: claims(dnsAll("1.1.1.1/32", "work")),
			host:      claims(dnsAll("1.1.1.1/32", "home")),
			want:      []string{"WARN dns-all-domains 1.1.1.1/32 1.1.1.1/32"},
		},
		{
			name:      "v4 only the checked profile",
			candidate: claims(dnsAll("100.71.0.53/32", "work")),
			host:      claims(dnsServer("100.71.0.53/32")),
		},
		{
			name:      "v4 only the other profile",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(dnsAll("10.0.0.53/32", "home")),
		},
		{
			name:      "v6 two profiles",
			candidate: claims(dnsAll("fd00:71::53/128", "work")),
			host:      claims(dnsAll("fd00:72::53/128", "home")),
			want:      []string{"WARN dns-all-domains fd00:71::53/128 fd00:72::53/128"},
		},
		{
			name:      "v6 the profile itself",
			candidate: claims(dnsAll("fd00:71::53/128", "work")),
			host:      claims(dnsAll("fd00:71::53/128", "work")),
		},
	})
}

func TestIgnored(t *testing.T) {
	var cases []checkCase
	for _, p := range []string{
		"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0", "::/1", "2000::/3",
		"127.0.0.0/8", "127.0.0.53/32", "::1/128", "224.0.0.0/4", "239.1.2.3/32",
		"ff00::/8", "ff02::1/128", "fe80::/10", "fe80::/64", "fe80::1/128",
	} {
		// The candidate contains each of these, or is inside it.
		candidate := claims(overlay(p))
		if pfx(p).Bits() <= DefaultRouteBits {
			candidate = claims(routed("10.0.0.0/8"), routed("2001:db8::/64"), overlay("100.71.0.0/16"))
		}
		cases = append(cases, checkCase{name: "host " + p, candidate: candidate, host: claims(route(p))})
	}
	cases = append(cases,
		checkCase{
			name:      "candidate link local, loopback and multicast",
			candidate: claims(routed("fe80::/64"), routed("127.0.0.1/32"), routed("224.0.0.0/8")),
			host:      claims(route("fe80::/64"), route("127.0.0.0/8"), route("224.0.0.0/4")),
		},
		checkCase{
			name:      "claims of the profile itself",
			candidate: claims(overlay("100.71.0.0/16"), routed("10.0.0.0/8")),
			host: claims(
				Claim{Prefix: pfx("100.71.0.0/16"), Kind: KindOverlay, Profile: "work"},
				Claim{Prefix: pfx("10.0.0.0/8"), Kind: KindRouted, Profile: "work"},
			),
		},
		checkCase{
			name:      "a link local IPv4 subnet counts",
			candidate: claims(routed("169.254.0.0/16")),
			host:      claims(iface("169.254.0.0/16")),
			want:      []string{"BLOCK route-equals-subnet 169.254.0.0/16 169.254.0.0/16"},
		},
		checkCase{
			name:      "claims that are not valid",
			candidate: []Claim{{Kind: KindRouted}, routed("10.0.0.0/8")},
			host:      []Claim{{Kind: KindInterface}},
		},
	)
	runCases(t, cases)
}

func TestNormalize(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "host bits are set",
			candidate: claims(routed("192.168.1.77/24")),
			host:      claims(iface("192.168.1.5/24")),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
		{
			name:      "IPv4-mapped candidate",
			candidate: claims(routed("::ffff:192.168.1.0/120")),
			host:      claims(iface("192.168.1.0/24")),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
		{
			name:      "IPv4-mapped host and allowed overlap",
			candidate: claims(routed("192.168.1.0/24")),
			host:      claims(iface("::ffff:192.168.1.9/120")),
			opts:      allow("::ffff:192.168.1.0/120"),
			want:      []string{"WARN route-equals-subnet 192.168.1.0/24 192.168.1.0/24 accepted"},
		},
		{
			name:      "IPv4-mapped loopback is ignored",
			candidate: claims(routed("127.0.0.1/32")),
			host:      claims(route("::ffff:127.0.0.1/128")),
		},
	})
}

func TestDuplicates(t *testing.T) {
	runCases(t, []checkCase{
		{
			name:      "interface address and connected route",
			candidate: claims(routed("192.168.1.0/24")),
			host:      claims(iface("192.168.1.5/24"), route("192.168.1.0/24"), iface("192.168.1.6/24")),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
		{
			name:      "gateway and DNS server in the LAN",
			candidate: claims(routed("192.168.1.0/24")),
			host:      claims(gateway("192.168.1.1/32"), dnsServer("192.168.1.1/32"), iface("192.168.1.0/24")),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
		{
			name:      "gateway in a smaller LAN stays reachable",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(iface("10.1.2.0/24"), gateway("10.1.2.1/32"), iface("10.9.0.0/24")),
			want: []string{
				"WARN route-contains-subnet 10.0.0.0/8 10.1.2.0/24",
				"WARN route-contains-subnet 10.0.0.0/8 10.9.0.0/24",
			},
		},
		{
			name:      "v6 gateway in a smaller LAN stays reachable",
			candidate: claims(routed("2001:db8::/32")),
			host:      claims(iface("2001:db8:1::/64"), gateway("2001:db8:1::1/128")),
			want:      []string{"WARN route-contains-subnet 2001:db8::/32 2001:db8:1::/64"},
		},
		{
			name:      "a smaller LAN protects only its own addresses",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(iface("10.1.2.0/24"), dnsServer("10.9.0.53/32")),
			want: []string{
				"BLOCK route-contains-endpoint 10.0.0.0/8 10.9.0.53/32",
				"WARN route-contains-subnet 10.0.0.0/8 10.1.2.0/24",
			},
		},
		{
			name:      "a stopped profile protects no address",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(stopped("10.1.2.0/24", KindRouted), gateway("10.1.2.1/32")),
			want: []string{
				"BLOCK route-contains-endpoint 10.0.0.0/8 10.1.2.1/32",
				"WARN stopped-profile 10.0.0.0/8 10.1.2.0/24",
			},
		},
		{
			name:      "address goes to the most specific subnet",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(route("10.1.0.0/16"), iface("10.1.2.0/24"), gateway("10.1.2.1/32")),
			want: []string{
				"WARN route-contains-subnet 10.0.0.0/8 10.1.0.0/16",
				"WARN route-contains-subnet 10.0.0.0/8 10.1.2.0/24",
			},
		},
		{
			name:      "the same candidate claim twice",
			candidate: claims(routed("192.168.1.0/24"), routed("192.168.1.9/24")),
			host:      claims(iface("192.168.1.0/24")),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
	})
}

func TestDuplicatesKeepTheBestDescription(t *testing.T) {
	wt := Claim{Prefix: pfx("10.5.0.0/16"), Kind: KindRoute, Interface: "wt-home", Label: "route"}
	findings := Check(claims(routed("10.5.0.0/16")),
		claims(wt, other("10.5.0.0/16", KindRouted)), Options{})
	if len(findings) != 1 {
		t.Fatalf("got %q, want one finding", summaries(findings))
	}
	if got := findings[0].Host.Profile; got != "home" {
		t.Errorf("host claim is from profile %q, want the claim of home", got)
	}
	if !slices.Equal(findings[0].Also, []Claim{wt}) {
		t.Errorf("Also = %+v, want the route", findings[0].Also)
	}

	findings = Check(claims(routed("192.168.1.0/24")),
		claims(route("192.168.1.0/24"), gateway("192.168.1.1/32"), iface("192.168.1.0/24")), Options{})
	if len(findings) != 1 || findings[0].Host.Kind != KindInterface {
		t.Errorf("got %+v, want one finding about the interface", findings)
	}
}

func TestTwoRoutesWithOnePrefix(t *testing.T) {
	second := routed("192.168.1.0/24")
	second.RouteID = "r2"
	got := Check(claims(second, routed("192.168.1.0/24")), claims(iface("192.168.1.0/24")), Options{})
	if len(got) != 2 || got[0].Candidate.RouteID != "r1" || got[1].Candidate.RouteID != "r2" {
		t.Errorf("got %+v, want one finding for each route", got)
	}
}

func TestAllowOverlaps(t *testing.T) {
	lan := claims(iface("192.168.1.0/24"), gateway("192.168.1.1/32"))
	runCases(t, []checkCase{
		{
			name:      "the overlap range",
			candidate: claims(routed("192.168.1.0/24")),
			host:      lan,
			opts:      allow("192.168.1.0/24"),
			want:      []string{"WARN route-equals-subnet 192.168.1.0/24 192.168.1.0/24 accepted"},
		},
		{
			name:      "a wider range",
			candidate: claims(routed("192.168.1.128/25")),
			host:      lan,
			opts:      allow("192.168.0.0/16"),
			want:      []string{"WARN route-inside-subnet 192.168.1.128/25 192.168.1.0/24 accepted"},
		},
		{
			name:      "a smaller range is not sufficient",
			candidate: claims(routed("192.168.1.0/24")),
			host:      lan,
			opts:      allow("192.168.1.0/25"),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
		{
			name:      "the gateway alone does not allow the LAN",
			candidate: claims(routed("192.168.1.0/24")),
			host:      lan,
			opts:      allow("192.168.1.1/32"),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
		{
			name:      "an other range",
			candidate: claims(routed("192.168.1.0/24")),
			host:      lan,
			opts:      allow("192.168.2.0/24"),
			want:      []string{"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24"},
		},
		{
			name:      "the address of an endpoint",
			candidate: claims(routed("203.0.113.0/24")),
			host:      claims(transport("203.0.113.9/32")),
			opts:      allow("203.0.113.9/32"),
			want:      []string{"WARN route-contains-endpoint 203.0.113.0/24 203.0.113.9/32 accepted"},
		},
		{
			name:      "a strict finding",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(iface("10.1.2.0/24")),
			opts:      Options{Strict: true, AllowOverlaps: []netip.Prefix{pfx("10.1.2.0/24")}},
			want:      []string{"WARN route-contains-subnet 10.0.0.0/8 10.1.2.0/24 accepted"},
		},
		{
			name:      "a warning stays as it is",
			candidate: claims(routed("10.0.0.0/8")),
			host:      claims(iface("10.1.2.0/24")),
			opts:      allow("10.1.2.0/24"),
			want:      []string{"WARN route-contains-subnet 10.0.0.0/8 10.1.2.0/24"},
		},
		{
			name:      "v6",
			candidate: claims(routed("2001:db8:1::/64")),
			host:      claims(iface("2001:db8:1::/64")),
			opts:      allow("2001:db8:1::/64"),
			want:      []string{"WARN route-equals-subnet 2001:db8:1::/64 2001:db8:1::/64 accepted"},
		},
	})
}

func TestOrder(t *testing.T) {
	got := summaries(Check(
		claims(routed("10.0.0.0/8"), routed("192.168.1.0/24"), routed("172.16.0.0/12"), overlay("100.71.0.0/16")),
		claims(iface("192.168.1.0/24"), iface("10.2.0.0/16"), iface("10.1.0.0/16"), iface("172.16.0.0/12"), route("100.71.0.0/16")),
		Options{},
	))
	want := []string{
		"BLOCK overlay-overlap 100.71.0.0/16 100.71.0.0/16",
		"BLOCK route-equals-subnet 172.16.0.0/12 172.16.0.0/12",
		"BLOCK route-equals-subnet 192.168.1.0/24 192.168.1.0/24",
		"WARN route-contains-subnet 10.0.0.0/8 10.1.0.0/16",
		"WARN route-contains-subnet 10.0.0.0/8 10.2.0.0/16",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestCheckDoesNotChangeItsInput(t *testing.T) {
	candidate := claims(routed("192.168.1.9/24"), overlay("100.71.0.0/16"))
	host := claims(iface("192.168.1.5/24"), gateway("127.0.0.1/32"), iface("10.0.0.0/8"))
	wantCandidate, wantHost := slices.Clone(candidate), slices.Clone(host)
	Check(candidate, host, allow("192.168.1.0/24"))
	if !slices.Equal(candidate, wantCandidate) || !slices.Equal(host, wantHost) {
		t.Error("Check changed its input")
	}
}
