package collision

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
)

// Severity tells what a finding does.
type Severity string

// The severities. BLOCK stops the start of a profile.
const (
	Block Severity = "BLOCK"
	Warn  Severity = "WARN"
)

// Rule identifies the decision rule of a finding.
type Rule string

// The decision rules.
const (
	// RuleOverlay is an overlay network that overlaps anything.
	RuleOverlay Rule = "overlay-overlap"
	// RuleRouteEquals is a routed network equal to a host subnet.
	RuleRouteEquals Rule = "route-equals-subnet"
	// RuleRouteInside is a routed network inside a host subnet.
	RuleRouteInside Rule = "route-inside-subnet"
	// RuleRouteShadows is a routed network with a smaller network in it that
	// the host has in a table after the main table: the routed network takes
	// its traffic.
	RuleRouteShadows Rule = "route-takes-later-table"
	// RuleServerRouted is a management, signal or relay address of the profile
	// in a routed network of another profile that runs.
	RuleServerRouted Rule = "server-in-route"
	// RuleRouteEndpoint is a routed network with the default gateway, a DNS
	// server or a management, signal or relay address in it. It does not apply
	// if the host reaches the address through a more specific subnet.
	RuleRouteEndpoint Rule = "route-contains-endpoint"
	// RuleRouteContains is a routed network with a smaller host subnet in it.
	RuleRouteContains Rule = "route-contains-subnet"
	// RuleStopped is an overlap with a profile that does not run.
	RuleStopped Rule = "stopped-profile"
	// RuleDomain is an overlap with an address of a domain route.
	RuleDomain Rule = "domain-address"
	// RuleExitNode is a route of /7 or larger.
	RuleExitNode Rule = "exit-node"
	// RuleDNSAll is two profiles with a DNS server for all domains.
	RuleDNSAll Rule = "dns-all-domains"
)

// ruleOrder gives the first matching rule if more rules apply.
var ruleOrder = []Rule{
	RuleOverlay, RuleRouteEquals, RuleRouteInside, RuleRouteShadows, RuleServerRouted,
	RuleRouteEndpoint, RuleRouteContains, RuleStopped, RuleDomain, RuleExitNode, RuleDNSAll,
}

// Finding is one result of Check.
type Finding struct {
	Severity Severity `json:"severity"`
	Rule     Rule     `json:"rule"`
	// Candidate is the claim of the checked profile.
	Candidate Claim `json:"candidate"`
	// Host is the claim that collides with it. It is zero for an exit node.
	Host Claim `json:"host,omitzero"`
	// Also has the other claims that this finding covers, for example the
	// default gateway inside the subnet of Host.
	Also []Claim `json:"also,omitempty"`
	// Accepted is true if an allowed overlap turned a BLOCK into a WARN.
	Accepted bool `json:"accepted,omitempty"`
}

// Overlap returns the range that the candidate and the host claim both cover.
// It is the value that accepts the finding as an allowed overlap.
func (f Finding) Overlap() netip.Prefix {
	if !f.Host.Prefix.IsValid() {
		return netip.Prefix{}
	}
	return narrower(f.Candidate.Prefix, f.Host.Prefix)
}

// Acceptable reports whether an allowed overlap can accept the finding. This
// is never the case if an overlay network is one of the two sides.
func (f Finding) Acceptable() bool {
	isOverlay := func(c Claim) bool { return c.Kind == KindOverlay }
	return !isOverlay(f.Candidate) && !isOverlay(f.Host) && !slices.ContainsFunc(f.Also, isOverlay)
}

// Options changes the decision rules.
type Options struct {
	// Strict blocks a routed network that has a smaller host subnet in it.
	Strict bool
	// AllowOverlaps accepts collisions in these ranges. It does not apply to
	// overlay networks.
	AllowOverlaps []netip.Prefix
}

// Check compares the claims of one profile with the claims of the host and of
// the other profiles. candidate has overlay, routed, domain and dns-all claims.
// host must not have claims of the checked profile, with the exception of its
// transport addresses.
//
// The result does not depend on the order of the input. BLOCK findings come
// first.
func Check(candidate, host []Claim, opts Options) []Finding {
	candidates := prepare(candidate, func(c Claim) bool {
		return !isSpecial(c.Prefix)
	})

	own := map[string]bool{}
	for _, c := range candidates {
		if c.Profile != "" {
			own[c.Profile] = true
		}
	}
	hosts := prepare(host, func(h Claim) bool {
		if own[h.Profile] && h.Kind != KindTransport {
			return false
		}
		return h.Kind == KindDNSAll || !Ignored(h.Prefix)
	})

	var findings []Finding
	exitNodes := map[Claim]bool{}
	for _, c := range candidates {
		if c.Kind == KindDNSAll {
			continue
		}
		if c.Kind == KindRouted && c.Prefix.Bits() <= DefaultRouteBits {
			// One warning for a route, also if it has an IPv4 and an IPv6 part.
			id := Claim{Prefix: c.Prefix, Profile: c.Profile, RouteID: c.RouteID}
			if c.RouteID != "" {
				id.Prefix = netip.Prefix{}
			}
			if !exitNodes[id] {
				exitNodes[id] = true
				findings = append(findings, Finding{Severity: Warn, Rule: RuleExitNode, Candidate: c})
			}
			continue
		}
		findings = append(findings, compare(c, hosts, opts)...)
	}
	findings = append(findings, compareServers(hosts, own, opts)...)
	findings = append(findings, compareDNS(candidates, hosts)...)

	slices.SortFunc(findings, compareFindings)
	return findings
}

// prepare normalises, filters and sorts the claims. It does not change in.
func prepare(in []Claim, keep func(Claim) bool) []Claim {
	out := make([]Claim, 0, len(in))
	for _, c := range in {
		c.Prefix = Normalize(c.Prefix)
		if c.Prefix.IsValid() && keep(c) {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, compareClaims)
	return slices.Compact(out)
}

type match struct {
	severity Severity
	rule     Rule
	host     Claim
}

// groupKey collects the matches that are one problem for the user: the same
// prefix on the host side. Stopped profiles stay separate from the live host.
type groupKey struct {
	stopped string
	prefix  netip.Prefix
}

func compareKeys(a, b groupKey) int {
	return cmp.Or(cmp.Compare(a.stopped, b.stopped), comparePrefixes(a.prefix, b.prefix))
}

// compare returns the findings of one candidate claim.
func compare(c Claim, hosts []Claim, opts Options) []Finding {
	groups := map[groupKey][]match{}
	for _, h := range hosts {
		if h.Kind == KindDNSAll || (h.Stopped && h.Kind.isPoint()) || !c.Prefix.Overlaps(h.Prefix) {
			continue
		}
		key := groupKey{prefix: h.Prefix}
		if h.Stopped {
			key.stopped = h.Profile
		}
		severity, rule := decide(c, h, opts.Strict, shielded(c, h, hosts))
		groups[key] = append(groups[key], match{severity: severity, rule: rule, host: h})
	}
	foldPoints(groups)

	findings := make([]Finding, 0, len(groups))
	for _, key := range slices.SortedFunc(maps.Keys(groups), compareKeys) {
		findings = append(findings, merge(c, groups[key], opts.AllowOverlaps))
	}
	return findings
}

// decide applies the decision rules to two overlapping claims.
func decide(c, h Claim, strict, shielded bool) (Severity, Rule) {
	switch {
	case h.Stopped:
		return Warn, RuleStopped
	case c.Kind == KindOverlay:
		return Block, RuleOverlay
	case c.Kind == KindDomain || h.Kind == KindDomain:
		return Warn, RuleDomain
	case h.AfterMain && h.Prefix.Bits() > c.Prefix.Bits() && !shielded:
		return Block, RuleRouteShadows
	case h.Kind.isPoint() && !shielded:
		return Block, RuleRouteEndpoint
	case h.Prefix == c.Prefix:
		return Block, RuleRouteEquals
	case contains(h.Prefix, c.Prefix):
		return Block, RuleRouteInside
	case strict:
		return Block, RuleRouteContains
	default:
		return Warn, RuleRouteContains
	}
}

// shielded reports whether the host keeps its own path to h when the routed
// network c is installed: a subnet or route of the host that is more specific
// than c contains h, so the kernel does not use c for it. A route in a later
// table or in a table that the kernel never reads does not do this.
func shielded(c, h Claim, hosts []Claim) bool {
	return slices.ContainsFunc(hosts, func(s Claim) bool {
		return !s.Stopped && !s.AfterMain && !s.Unreached && (s.Kind == KindInterface || s.Kind == KindRoute) &&
			s.Prefix.Bits() > c.Prefix.Bits() && contains(s.Prefix, h.Prefix)
	})
}

// compareServers checks the servers of the checked profile against the routed
// networks of the other profiles that run: such a route takes the traffic to
// the server into another network.
func compareServers(hosts []Claim, own map[string]bool, opts Options) []Finding {
	var findings []Finding
	seen := map[netip.Prefix]bool{}
	for _, server := range hosts {
		if server.Kind != KindTransport || !own[server.Profile] || seen[server.Prefix] {
			continue
		}
		seen[server.Prefix] = true
		groups := map[groupKey][]match{}
		for _, r := range hosts {
			routed := r.Kind == KindRouted || r.Kind == KindDomain
			if !routed || r.Stopped || r.Profile == "" || own[r.Profile] ||
				!contains(r.Prefix, server.Prefix) || shielded(r, server, hosts) {
				continue
			}
			m := match{severity: Block, rule: RuleServerRouted, host: r}
			if r.Kind == KindDomain {
				m.severity, m.rule = Warn, RuleDomain
			}
			key := groupKey{prefix: r.Prefix}
			groups[key] = append(groups[key], m)
		}
		for _, key := range slices.SortedFunc(maps.Keys(groups), compareKeys) {
			findings = append(findings, merge(server, groups[key], opts.AllowOverlaps))
		}
	}
	return findings
}

// foldPoints moves a gateway, DNS or transport address into the group of the
// most specific subnet that contains it, so that the user sees one problem.
func foldPoints(groups map[groupKey][]match) {
	onlyPoints := func(m []match) bool {
		return !slices.ContainsFunc(m, func(m match) bool { return !m.host.Kind.isPoint() })
	}
	keys := slices.SortedFunc(maps.Keys(groups), compareKeys)
	for _, point := range keys {
		if !onlyPoints(groups[point]) {
			continue
		}
		var best groupKey
		for _, k := range keys {
			if k == point || k.stopped != point.stopped || onlyPoints(groups[k]) || !contains(k.prefix, point.prefix) {
				continue
			}
			if !best.prefix.IsValid() || k.prefix.Bits() > best.prefix.Bits() {
				best = k
			}
		}
		if best.prefix.IsValid() {
			groups[best] = append(groups[best], groups[point]...)
			delete(groups, point)
		}
	}
}

// merge turns the matches of one group into one finding. The strongest match
// gives the severity and the rule, the best description gives the host claim.
func merge(c Claim, matches []match, allowed []netip.Prefix) Finding {
	strongest := slices.MinFunc(matches, func(a, b match) int {
		return cmp.Or(
			cmp.Compare(severityRank(a.severity), severityRank(b.severity)),
			cmp.Compare(slices.Index(ruleOrder, a.rule), slices.Index(ruleOrder, b.rule)),
		)
	})
	slices.SortFunc(matches, func(a, b match) int {
		return cmp.Or(
			// A subnet before an address in it, then a profile before the
			// host: a route with a name tells more than an interface.
			compareBools(a.host.Kind.isPoint(), b.host.Kind.isPoint()),
			compareBools(a.host.Profile == "", b.host.Profile == ""),
			cmp.Compare(a.host.Kind.rank(), b.host.Kind.rank()),
			compareClaims(a.host, b.host),
		)
	})

	f := Finding{Severity: strongest.severity, Rule: strongest.rule, Candidate: c, Host: matches[0].host}
	for _, m := range matches[1:] {
		f.Also = append(f.Also, m.host)
	}

	if f.Severity == Block && f.Acceptable() {
		// All blocking parts must be allowed, not only one of them.
		notAllowed := func(m match) bool {
			region := narrower(c.Prefix, m.host.Prefix)
			return m.severity == Block && !slices.ContainsFunc(allowed, func(a netip.Prefix) bool {
				a = Normalize(a)
				return a.IsValid() && contains(a, region)
			})
		}
		if !slices.ContainsFunc(matches, notAllowed) {
			f.Severity, f.Accepted = Warn, true
		}
	}
	return f
}

// compareDNS warns if the checked profile and another profile both have a DNS
// server for all domains. One finding per other profile is enough.
func compareDNS(candidates, hosts []Claim) []Finding {
	i := slices.IndexFunc(candidates, func(c Claim) bool { return c.Kind == KindDNSAll })
	if i < 0 {
		return nil
	}
	var findings []Finding
	seen := map[string]bool{}
	for _, h := range hosts {
		if h.Kind != KindDNSAll || seen[h.Profile] {
			continue
		}
		seen[h.Profile] = true
		findings = append(findings, Finding{Severity: Warn, Rule: RuleDNSAll, Candidate: candidates[i], Host: h})
	}
	return findings
}

func severityRank(s Severity) int {
	if s == Block {
		return 0
	}
	return 1
}

func compareFindings(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)),
		compareClaims(a.Candidate, b.Candidate),
		compareBools(a.Host.Stopped, b.Host.Stopped),
		compareClaims(a.Host, b.Host),
		cmp.Compare(a.Rule, b.Rule),
	)
}
