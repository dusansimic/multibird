package collision

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// NetworkClaims turns one entry of the NetBird ListNetworks answer into claims.
// Call it only for selected networks.
//
// rangeValue can have two prefixes with a comma between them. A network with
// domains has a placeholder range, so its claims are the resolved addresses.
// resolved maps a domain to its addresses.
func NetworkClaims(profile, routeID, rangeValue string, domains []string, resolved map[string][]string) ([]Claim, error) {
	claim := Claim{Kind: KindRouted, Profile: profile, RouteID: routeID}
	var prefixes []netip.Prefix

	if len(domains) > 0 {
		claim.Kind = KindDomain
		for domain, addrs := range resolved {
			for _, s := range addrs {
				addr, err := netip.ParseAddr(s)
				if err != nil {
					return nil, fmt.Errorf("network %q: address of %s: %w", routeID, domain, err)
				}
				prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			}
		}
	} else {
		for s := range strings.SplitSeq(rangeValue, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return nil, fmt.Errorf("network %q: range %q: %w", routeID, rangeValue, err)
			}
			prefixes = append(prefixes, p)
		}
	}

	for i, p := range prefixes {
		prefixes[i] = Normalize(p)
	}
	slices.SortFunc(prefixes, comparePrefixes)
	var claims []Claim
	for _, p := range slices.Compact(prefixes) {
		claim.Prefix = p
		claims = append(claims, claim)
	}
	return claims, nil
}
