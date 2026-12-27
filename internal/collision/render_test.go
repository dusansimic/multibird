package collision

import (
	"strings"
	"testing"
)

func render(t *testing.T, candidate, host []Claim, opts Options, starting bool) string {
	t.Helper()
	var b strings.Builder
	err := Render(&b, Report{
		Profile:   "work",
		Candidate: candidate,
		Findings:  Check(candidate, host, opts),
		Starting:  starting,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestRender(t *testing.T) {
	office := Claim{Prefix: pfx("192.168.1.0/24"), Kind: KindRouted, Profile: "work", RouteID: "office-lan"}
	datacenter := Claim{
		Prefix: pfx("10.0.0.0/8"), Kind: KindRouted, Profile: "work",
		RouteID: "dc-all", Name: "datacenter",
	}
	lan := Claim{Prefix: pfx("192.168.1.0/24"), Kind: KindInterface, Interface: "enp5s0", Label: "local LAN"}
	docker := Claim{Prefix: pfx("10.1.2.0/24"), Kind: KindInterface, Interface: "br-3f1c", Label: "Docker"}
	homeOverlay := Claim{Prefix: pfx("100.72.0.0/16"), Kind: KindOverlay, Profile: "home"}
	homeLab := Claim{Prefix: pfx("10.1.2.0/24"), Kind: KindRouted, Profile: "home", RouteID: "lab"}
	homeRoute := Claim{Prefix: pfx("192.168.1.0/24"), Kind: KindRouted, Profile: "home", RouteID: "lan"}
	stoppedHome := homeRoute
	stoppedHome.Stopped = true

	cases := []struct {
		name      string
		candidate []Claim
		host      []Claim
		opts      Options
		check     bool // output of "check", not of a start
		want      string
	}{
		{
			// The example of the specification.
			name:      "blocked start",
			candidate: claims(overlay("100.72.0.0/16"), office, datacenter),
			host:      claims(lan, docker, gateway("192.168.1.1/32")),
			want: `work   overlay 100.72.0.0/16   routes 2
BLOCK  192.168.1.0/24  work route "office-lan" (id office-lan)
       192.168.1.0/24  enp5s0, local LAN
WARN   10.0.0.0/8      work route "datacenter" (id dc-all)
       10.1.2.0/24     br-3f1c, Docker. Remote 10.1.2.0/24 will be hidden.
Not started. The host network is unchanged.
  Skip the route:      multibird up work --skip-route office-lan
  Accept the overlap:  multibird up work --allow-overlap 192.168.1.0/24
`,
		},
		{
			name:      "no findings",
			candidate: claims(overlay("100.72.0.0/16"), overlay("fd00:72::/64")),
			want: `work   overlay 100.72.0.0/16, fd00:72::/64   routes 0
`,
		},
		{
			name:      "accepted overlap",
			candidate: claims(office),
			host:      claims(lan),
			opts:      allow("192.168.1.0/24"),
			want: `work   routes 1
WARN   192.168.1.0/24  work route "office-lan" (id office-lan)
       192.168.1.0/24  enp5s0, local LAN. Accepted with --allow-overlap.
`,
		},
		{
			name:      "check does not tell about a start",
			candidate: claims(office),
			host:      claims(homeRoute),
			check:     true,
			want: `work   routes 1
BLOCK  192.168.1.0/24  work route "office-lan" (id office-lan)
       192.168.1.0/24  home route "lan" (id lan)
`,
		},
		{
			name:      "equal overlays",
			candidate: claims(overlay("100.72.0.0/16"), office),
			host:      claims(homeOverlay, lan),
			want: `work   overlay 100.72.0.0/16   routes 1
BLOCK  100.72.0.0/16   work overlay
       100.72.0.0/16   home overlay
BLOCK  192.168.1.0/24  work route "office-lan" (id office-lan)
       192.168.1.0/24  enp5s0, local LAN
Not started. The host network is unchanged.
  Change the network range of one account in its NetBird dashboard.
  --allow-overlap does not apply to overlay prefixes.
`,
		},
		{
			name:      "two routes, one without a possible override",
			candidate: claims(office, routed("100.72.5.0/24")),
			host:      claims(lan, homeOverlay),
			want: `work   routes 2
BLOCK  100.72.5.0/24   work route "r1" (id r1)
       100.72.0.0/16   home overlay
BLOCK  192.168.1.0/24  work route "office-lan" (id office-lan)
       192.168.1.0/24  enp5s0, local LAN
Not started. The host network is unchanged.
  Skip the route:      multibird up work --skip-route office-lan --skip-route r1
`,
		},
		{
			name:      "gateway and management server",
			candidate: claims(datacenter, routed("203.0.113.0/24")),
			host: claims(
				homeLab, gateway("10.1.2.1/32"), dnsServer("10.1.2.1/32"),
				transport("203.0.113.9/32"),
			),
			want: `work   routes 2
BLOCK  10.0.0.0/8      work route "datacenter" (id dc-all)
       10.1.2.0/24     home route "lab" (id lab). Contains default gateway 10.1.2.1. Contains DNS server 10.1.2.1.
BLOCK  203.0.113.0/24  work route "r1" (id r1)
       203.0.113.9/32  work management server
Not started. The host network is unchanged.
  Skip the route:      multibird up work --skip-route dc-all --skip-route r1
  Accept the overlap:  multibird up work --allow-overlap 10.1.2.0/24 --allow-overlap 203.0.113.9/32
`,
		},
		{
			name:      "one address with two functions",
			candidate: claims(routed("203.0.113.0/24")),
			host:      claims(gateway("203.0.113.1/32"), dnsServer("203.0.113.1/32")),
			check:     true,
			want: `work   routes 1
BLOCK  203.0.113.0/24  work route "r1" (id r1)
       203.0.113.1/32  eth0, default gateway. Also a DNS server.
`,
		},
		{
			name:      "warnings",
			candidate: claims(routed("0.0.0.0/0"), domain("192.168.1.7/32"), dnsAll("100.71.0.53/32", "work")),
			host:      claims(lan, dnsAll("100.72.0.53/32", "home")),
			want: `work   routes 2
WARN   0.0.0.0/0       work route "r1" (id r1)
                       NetBird ignores this exit node route in managed mode.
WARN   100.71.0.53/32  work DNS server for all domains
       100.72.0.53/32  home DNS server for all domains. The answers can come from either network.
WARN   192.168.1.7/32  work route "d1" (id d1), domain address
       192.168.1.0/24  enp5s0, local LAN. The address can change at any time.
`,
		},
		{
			name:      "stopped profile",
			candidate: claims(office),
			host:      claims(stoppedHome),
			want: `work   routes 1
WARN   192.168.1.0/24  work route "office-lan" (id office-lan)
       192.168.1.0/24  home route "lan" (id lan), stopped profile. The two profiles cannot run together.
`,
		},
		{
			// A route name comes from the server.
			name: "name with spaces and control characters",
			candidate: claims(Claim{
				Prefix: pfx("192.168.1.0/24"), Kind: KindRouted, Profile: "work",
				RouteID: "it's $HOME \x1b[2J",
			}),
			host: claims(lan),
			want: `work   routes 1
BLOCK  192.168.1.0/24  work route "it's $HOME \x1b[2J" (id it's $HOME ?[2J)
       192.168.1.0/24  enp5s0, local LAN
Not started. The host network is unchanged.
  Skip the route:      multibird up work --skip-route 'it'\''s $HOME ?[2J'
  Accept the overlap:  multibird up work --allow-overlap 192.168.1.0/24
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := render(t, tc.candidate, tc.host, tc.opts, !tc.check)
			if got != tc.want {
				t.Errorf("output:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}
