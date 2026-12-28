package collision

import (
	"slices"
	"testing"
)

func TestNetworkClaims(t *testing.T) {
	routedClaim := func(p string) Claim {
		return Claim{Prefix: pfx(p), Kind: KindRouted, Profile: "work", RouteID: "n1"}
	}
	domainClaim := func(p string) Claim {
		return Claim{Prefix: pfx(p), Kind: KindDomain, Profile: "work", RouteID: "n1"}
	}
	cases := []struct {
		name     string
		value    string
		domains  []string
		resolved map[string][]string
		want     []Claim
		wantErr  bool
	}{
		{name: "one range", value: "10.1.0.0/16", want: []Claim{routedClaim("10.1.0.0/16")}},
		{
			name:  "two ranges",
			value: "0.0.0.0/0, ::/0",
			want:  []Claim{routedClaim("0.0.0.0/0"), routedClaim("::/0")},
		},
		{name: "host bits", value: "10.1.2.3/16", want: []Claim{routedClaim("10.1.0.0/16")}},
		{
			name:    "domains use the resolved addresses",
			value:   "192.0.2.0/32",
			domains: []string{"example.test", "example.org"},
			resolved: map[string][]string{
				"example.test": {"10.0.0.2", "2001:db8::2", "10.0.0.1"},
				"example.org":  {"10.0.0.1", "::ffff:10.0.0.2"},
			},
			want: []Claim{domainClaim("10.0.0.1/32"), domainClaim("10.0.0.2/32"), domainClaim("2001:db8::2/128")},
		},
		{name: "domain that is not resolved", value: "invalid Prefix", domains: []string{"example.test"}},
		{name: "range is not valid", value: "10.0.0.0/8, x", wantErr: true},
		{name: "range is empty", value: "", wantErr: true},
		{
			name: "address is not valid", domains: []string{"a.test"},
			resolved: map[string][]string{"a.test": {"nope"}}, wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NetworkClaims("work", "n1", tc.value, tc.domains, tc.resolved)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error: %t", err, tc.wantErr)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}
