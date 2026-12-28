// Package collision compares the networks of a NetBird profile with the
// networks that the host already uses. It does no I/O.
package collision

import (
	"cmp"
	"net/netip"
	"slices"
)

// Kind is the kind of a claim.
type Kind string

// The kinds of claims.
const (
	// KindOverlay is the overlay network of a NetBird instance.
	KindOverlay Kind = "overlay"
	// KindRouted is a network that a profile routes to its peers.
	KindRouted Kind = "routed"
	// KindDomain is an address that a domain route of a profile resolved to.
	KindDomain Kind = "domain"
	// KindInterface is the subnet of an address of a host interface.
	KindInterface Kind = "interface"
	// KindRoute is a route of the host.
	KindRoute Kind = "route"
	// KindGateway is the address of a default gateway.
	KindGateway Kind = "gateway"
	// KindDNS is the address of a DNS server of the host.
	KindDNS Kind = "dns"
	// KindTransport is the address of a management, signal or relay server.
	KindTransport Kind = "transport"
	// KindDNSAll is a DNS server that a profile uses for all domains.
	KindDNSAll Kind = "dns-all"
)

// Claim is one network or address that the host or a profile uses.
type Claim struct {
	Prefix netip.Prefix `json:"prefix"`
	Kind   Kind         `json:"kind"`
	// Profile is the multibird profile of the claim. It is empty for claims
	// that come from the host.
	Profile string `json:"profile,omitempty"`
	// Stopped is true if the claim comes from the snapshot of a profile that
	// does not run.
	Stopped bool `json:"stopped,omitempty"`
	// RouteID identifies the NetBird route of a routed or domain claim.
	RouteID string `json:"routeId,omitempty"`
	// Name is the display name of the route. Empty means RouteID.
	Name string `json:"name,omitempty"`
	// Interface is the host interface of the claim.
	Interface string `json:"interface,omitempty"`
	// Label describes the claim for the user, for example "local LAN" or
	// "management server".
	Label string `json:"label,omitempty"`
	// AfterMain is true for a route in a table that the host reads only after
	// the main table. A route in the main table wins against it, also if it is
	// less specific.
	AfterMain bool `json:"afterMain,omitempty"`
	// Unreached is true for a route in a table that the host never reads: the
	// main table takes each packet before it. So it gives no path to an
	// address.
	Unreached bool `json:"unreached,omitempty"`
}

// DefaultRouteBits is the longest prefix that counts as a default route. A
// route of /7 or larger is an exit node route or one half of a split default.
const DefaultRouteBits = 7

var (
	linkLocal6 = netip.MustParsePrefix("fe80::/10")
	special    = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("ff00::/8"),
		netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("::/128"),
		linkLocal6,
	}
)

// Ignored reports whether a host network never takes part in a collision:
// default routes, loopback, multicast, unspecified and IPv6 link local
// addresses, and prefixes that are not valid.
func Ignored(p netip.Prefix) bool {
	p = Normalize(p)
	return !p.IsValid() || p.Bits() <= DefaultRouteBits || isSpecial(p)
}

func isSpecial(p netip.Prefix) bool {
	return slices.ContainsFunc(special, func(s netip.Prefix) bool { return contains(s, p) })
}

// Normalize clears the host bits of p and turns an IPv4-mapped IPv6 prefix
// into an IPv4 prefix. It returns the zero Prefix if p is not valid.
func Normalize(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return netip.Prefix{}
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// contains reports whether all addresses of inner are in outer.
func contains(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Overlaps(inner)
}

// narrower returns the more specific of two overlapping prefixes, which is the
// range that both of them cover.
func narrower(a, b netip.Prefix) netip.Prefix {
	if b.Bits() > a.Bits() {
		return b
	}
	return a
}

// isPoint reports whether the kind stands for one address that the host must
// reach, and not for a network.
func (k Kind) isPoint() bool {
	return k == KindGateway || k == KindDNS || k == KindTransport
}

// rank orders the kinds. The lower rank gives the better description if two
// claims are about the same prefix.
func (k Kind) rank() int {
	order := []Kind{
		KindOverlay, KindRouted, KindDomain, KindInterface, KindRoute,
		KindGateway, KindDNS, KindTransport, KindDNSAll,
	}
	if i := slices.Index(order, k); i >= 0 {
		return i
	}
	return len(order)
}

func comparePrefixes(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// compareClaims is a total order, so that the result of Check does not depend
// on the order of its input.
func compareClaims(a, b Claim) int {
	return cmp.Or(
		comparePrefixes(a.Prefix, b.Prefix),
		cmp.Compare(a.Kind.rank(), b.Kind.rank()),
		cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(a.Profile, b.Profile),
		compareBools(a.Stopped, b.Stopped),
		cmp.Compare(a.RouteID, b.RouteID),
		cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.Interface, b.Interface),
		cmp.Compare(a.Label, b.Label),
		compareBools(a.AfterMain, b.AfterMain),
		compareBools(a.Unreached, b.Unreached),
	)
}

func compareBools(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	default:
		return 1
	}
}
