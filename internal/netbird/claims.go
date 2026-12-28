package netbird

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
)

// resolveTimeout limits the lookup of one server name.
const resolveTimeout = 2 * time.Second

// Resolver returns the addresses of a host name.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// Resolve is the Resolver of the system.
func Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Claims turns the state of a daemon into the networks that the profile uses.
// The second result has the servers without a known address.
func Claims(ctx context.Context, profile string, status Status, networks []Network, resolve Resolver) ([]collision.Claim, []string, error) {
	full := status.FullStatus
	if full == nil {
		return nil, nil, fmt.Errorf("profile %s: %w", profile, ErrPermission)
	}
	claims, err := overlayClaims(profile, full.LocalPeer)
	if err != nil {
		return nil, nil, err
	}

	for _, n := range networks {
		if !n.Selected {
			continue
		}
		resolved := map[string][]string{}
		for domain, list := range n.ResolvedIPs {
			resolved[domain] = list.IPs
		}
		routed, err := collision.NetworkClaims(profile, n.ID, n.Range, n.Domains, resolved)
		if err != nil {
			return nil, nil, fmt.Errorf("profile %s: %w", profile, err)
		}
		claims = append(claims, routed...)
	}

	claims = append(claims, dnsAllClaims(profile, full.DNSServers)...)
	transport, warnings := transportClaims(ctx, profile, full, resolve)
	return append(claims, transport...), warnings, nil
}

func overlayClaims(profile string, local LocalPeer) ([]collision.Claim, error) {
	if local.IP == "" {
		return nil, fmt.Errorf("profile %s: the daemon reported no overlay address", profile)
	}
	var claims []collision.Claim
	for _, s := range []string{local.IP, local.IPv6} {
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("profile %s: overlay address: %w", profile, err)
		}
		claims = append(claims, collision.Claim{
			Prefix: collision.Normalize(p), Kind: collision.KindOverlay,
			Profile: profile, Interface: "wt-" + profile,
		})
	}
	return claims, nil
}

// dnsAllClaims returns the name servers that the profile uses for all domains:
// the groups without domains, or with the root domain.
func dnsAllClaims(profile string, groups []DNSGroup) []collision.Claim {
	var claims []collision.Claim
	for _, g := range groups {
		all := len(g.Domains) == 0 || slices.ContainsFunc(g.Domains, func(d string) bool { return d == "." || d == "" })
		if !g.Enabled || !all {
			continue
		}
		for _, server := range g.Servers {
			addr, ok := hostAddr(server)
			if !ok {
				continue
			}
			claims = append(claims, collision.Claim{
				Prefix: netip.PrefixFrom(addr, addr.BitLen()), Kind: collision.KindDNSAll, Profile: profile,
			})
		}
	}
	return claims
}

// hostAddr reads an address with or without a port.
func hostAddr(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	addr, err := netip.ParseAddr(s)
	return addr.Unmap(), err == nil
}

// transportClaims returns the addresses of the servers that the daemon needs to
// reach without a tunnel.
func transportClaims(ctx context.Context, profile string, full *FullStatus, resolve Resolver) ([]collision.Claim, []string) {
	type server struct{ label, url string }
	servers := []server{
		{"management server", full.ManagementState.URL},
		{"signal server", full.SignalState.URL},
	}
	for _, r := range full.Relays {
		servers = append(servers, server{"relay server", r.URI})
	}

	var claims []collision.Claim
	var warnings []string
	hosts := map[string]bool{}
	seen := map[netip.Addr]bool{}
	for _, s := range servers {
		host := serverHost(s.url)
		if host == "" || hosts[host] {
			continue
		}
		hosts[host] = true

		addrs, err := lookup(ctx, host, resolve)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("cannot find the address of the %s %s: %v", s.label, host, err))
			continue
		}
		slices.SortFunc(addrs, netip.Addr.Compare)
		for _, a := range addrs {
			a = a.Unmap().WithZone("")
			if seen[a] {
				continue
			}
			seen[a] = true
			claims = append(claims, collision.Claim{
				Prefix: netip.PrefixFrom(a, a.BitLen()), Kind: collision.KindTransport,
				Profile: profile, Label: s.label,
			})
		}
	}
	return claims, warnings
}

func lookup(ctx context.Context, host string, resolve Resolver) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	return resolve(ctx, host)
}

// serverHost returns the host of a server URL. NetBird uses URLs such as
// "https://host:443" and also "stun:host:3478?transport=udp".
func serverHost(s string) string {
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		return u.Hostname()
	}
	_, rest, ok := strings.Cut(s, ":")
	if !ok {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "?")
	host, _, err := net.SplitHostPort(rest)
	if err != nil {
		return strings.Trim(rest, "[]")
	}
	return host
}
