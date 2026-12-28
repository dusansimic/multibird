package lifecycle

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/registry"
)

// A server can give more than one network to one route identifier. NetBird
// installs all of them, but its list shows only one of them, which is selected
// at random on each call. A collision check must see them all.

// listReads is how often listNetworks reads the list. With two networks for one
// identifier, the rare one can show in only one of 8 reads. 64 reads miss it in
// about one of 5000 calls, and the check of the kernel routes covers that.
const listReads = 64

// listNetworks returns the networks of a daemon, with all ranges that the list
// shows in many reads.
func listNetworks(ctx context.Context, d Daemon) ([]netbird.Network, error) {
	var out []netbird.Network
	index := map[string]int{}
	for range listReads {
		networks, err := d.Networks(ctx)
		if err != nil {
			return nil, err
		}
		for _, n := range networks {
			i, ok := index[n.ID]
			if !ok {
				index[n.ID] = len(out)
				out = append(out, n)
				continue
			}
			mergeNetwork(&out[i], n)
		}
	}
	return out, nil
}

// mergeNetwork adds the ranges and the addresses of another read to n.
func mergeNetwork(n *netbird.Network, other netbird.Network) {
	n.Range = strings.Join(union(ranges(n.Range), ranges(other.Range)), ", ")
	n.Domains = union(n.Domains, other.Domains)
	resolved := map[string]netbird.IPList{}
	for _, list := range []map[string]netbird.IPList{n.ResolvedIPs, other.ResolvedIPs} {
		for domain, ips := range list {
			resolved[domain] = netbird.IPList{IPs: union(resolved[domain].IPs, ips.IPs)}
		}
	}
	if len(resolved) > 0 {
		n.ResolvedIPs = resolved
	}
}

func ranges(s string) []string {
	var out []string
	for r := range strings.SplitSeq(s, ",") {
		if r = strings.TrimSpace(r); r != "" {
			out = append(out, r)
		}
	}
	return out
}

func union(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

// covers reports whether a claim explains a route on the interface of a
// profile: a network that the profile lists, or a part of its overlay.
func covers(claims []collision.Claim, route netip.Prefix) bool {
	return slices.ContainsFunc(claims, func(c collision.Claim) bool {
		switch c.Kind {
		case collision.KindRouted, collision.KindDomain:
			return c.Prefix == route
		case collision.KindOverlay:
			return c.Prefix.Bits() <= route.Bits() && c.Prefix.Overlaps(route)
		default:
			return false
		}
	})
}

// unlisted returns a claim for each route on the interface of a profile that no
// claim covers. Its route has no identifier.
func unlisted(p registry.Profile, claims []collision.Claim, routes []netip.Prefix) []collision.Claim {
	var out []collision.Claim
	for _, r := range routes {
		if !covers(claims, r) {
			out = append(out, collision.Claim{Prefix: r, Kind: collision.KindRouted, Profile: p.Name, Interface: p.Interface()})
		}
	}
	return out
}

// withHidden adds to claims the networks that NetBird installed on the
// interface of a profile that just started or runs, and that claims does not
// have. r is the reading that gave claims.
func (m *Manager) withHidden(ctx context.Context, p registry.Profile, r reading, claims []collision.Claim) ([]collision.Claim, error) {
	routes, err := m.installedRoutes(ctx, p, claims)
	if err != nil {
		return nil, err
	}
	hidden := unlisted(p, claims, routes)
	if len(hidden) > 0 {
		// The list can be older than the routes: a domain can get its address
		// at any time. So read it again.
		if r.networks, err = listNetworks(ctx, m.Daemon(p.Name)); err != nil {
			return nil, err
		}
		// The warnings are those of the first reading.
		fresh, _, err := netbird.Claims(ctx, p.Name, r.status, r.networks, m.Resolve)
		if err != nil {
			return nil, err
		}
		for _, c := range fresh {
			if !slices.Contains(claims, c) {
				claims = append(claims, c)
			}
		}
		hidden = unlisted(p, claims, routes)
	}
	return append(claims, hidden...), nil
}

// installedRoutes returns the routes on the interface of a profile.
func (m *Manager) installedRoutes(ctx context.Context, p registry.Profile, claims []collision.Claim) ([]netip.Prefix, error) {
	// NetBird adds its routes a moment after the address, so wait a short time
	// until the listed ones are there. One without a connected peer never is.
	deadline := 4 * m.Timing.Stable / m.Timing.Poll
	for i := 0; ; i++ {
		routes, err := m.HostNet.Routes(ctx, p.Interface())
		if err != nil {
			return nil, fmt.Errorf("read the routes of %s: %w", p.Interface(), err)
		}
		missing := slices.ContainsFunc(claims, func(c collision.Claim) bool {
			return c.Kind == collision.KindRouted && !collision.Ignored(c.Prefix) && !slices.Contains(routes, c.Prefix)
		})
		if !missing || i >= int(deadline) {
			return routes, nil
		}
		if err := sleep(ctx, m.Timing.Poll); err != nil {
			return nil, err
		}
	}
}
