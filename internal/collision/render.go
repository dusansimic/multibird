package collision

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/dusansimic/multibird/internal/text"
)

// Report is the data for the text output of one profile.
type Report struct {
	Profile string
	// Candidate has the claims of the profile. They give the first line.
	Candidate []Claim
	Findings  []Finding
	// Starting adds the result and hints for a start that a BLOCK stopped.
	Starting bool
	// Stopped is true if the BLOCK showed only after the start, so the profile
	// was stopped again.
	Stopped bool
}

const (
	severityWidth = 7
	hintWidth     = 21
)

// Render writes the report as plain text.
func Render(w io.Writer, r Report) error {
	var b strings.Builder
	writeHeader(&b, r)

	width := 0
	for _, f := range r.Findings {
		width = max(width, len(prefixText(f.Candidate)), len(prefixText(f.Host)))
	}
	width += 2
	indent := strings.Repeat(" ", severityWidth)

	for _, f := range r.Findings {
		fmt.Fprintf(&b, "%-*s%-*s%s\n", severityWidth, f.Severity, width, prefixText(f.Candidate), describe(f.Candidate))
		if f.Rule == RuleExitNode {
			fmt.Fprintf(&b, "%s%-*sNetBird ignores this exit node route in managed mode.\n", indent, width, "")
			continue
		}
		fmt.Fprintf(&b, "%s%-*s%s\n", indent, width, prefixText(f.Host), hostText(f))
	}

	blocked := slices.DeleteFunc(slices.Clone(r.Findings), func(f Finding) bool { return f.Severity != Block })
	if r.Starting && len(blocked) > 0 {
		if r.Stopped {
			b.WriteString("Stopped the profile again: the collision showed only after the start.\n")
		} else {
			b.WriteString("Not started. The host network is unchanged.\n")
		}
		writeHints(&b, r.Profile, blocked)
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// writeHeader writes the name, the overlay networks and the number of routes.
func writeHeader(b *strings.Builder, r Report) {
	var overlays []netip.Prefix
	routes := map[string]bool{}
	for _, c := range r.Candidate {
		switch c.Kind {
		case KindOverlay:
			overlays = append(overlays, Normalize(c.Prefix))
		case KindRouted, KindDomain:
			routes[cmp.Or(c.RouteID, c.Prefix.String())] = true
		}
	}
	slices.SortFunc(overlays, comparePrefixes)

	fmt.Fprintf(b, "%-*s", severityWidth, text.Line(r.Profile)+"  ")
	if len(overlays) > 0 {
		names := make([]string, 0, len(overlays))
		for _, p := range slices.Compact(overlays) {
			names = append(names, p.String())
		}
		fmt.Fprintf(b, "overlay %s   ", strings.Join(names, ", "))
	}
	fmt.Fprintf(b, "routes %d\n", len(routes))
}

// writeHints writes the commands that solve all blocking findings. A command
// that solves only some of them is not written.
func writeHints(b *strings.Builder, profile string, blocked []Finding) {
	if slices.ContainsFunc(blocked, func(f Finding) bool { return f.Rule == RuleOverlay }) {
		b.WriteString("  Change the network range of one account in its NetBird dashboard.\n")
		b.WriteString("  --allow-overlap does not apply to overlay prefixes.\n")
		return
	}

	command := func(profile string) string { return "multibird up " + text.ShellWord(profile) }

	// A route is skipped in the profile that has it. For a server in a route,
	// this is the other profile.
	var routes, overlaps []string
	owner := ""
	skippable, acceptable := true, true
	for i, f := range blocked {
		route, profileOfRoute := f.Candidate.RouteID, profile
		if f.Rule == RuleServerRouted {
			route, profileOfRoute = f.Host.RouteID, f.Host.Profile
		}
		if route == "" || (i > 0 && profileOfRoute != owner) {
			skippable = false
		}
		owner = profileOfRoute
		if !f.Acceptable() {
			acceptable = false
		}
		routes = append(routes, route)
		overlaps = append(overlaps, f.Overlap().String())
	}

	hint := func(label, command, flag string, values []string) {
		slices.Sort(values)
		fmt.Fprintf(b, "  %-*s%s", hintWidth, label, command)
		for _, v := range slices.Compact(values) {
			fmt.Fprintf(b, " %s %s", flag, text.ShellWord(v))
		}
		b.WriteByte('\n')
	}
	if skippable {
		hint("Skip the route:", command(owner), "--skip-route", routes)
	}
	if acceptable {
		hint("Accept the overlap:", command(profile), "--allow-overlap", overlaps)
	}
}

func prefixText(c Claim) string {
	if !c.Prefix.IsValid() {
		return ""
	}
	return Normalize(c.Prefix).String()
}

// describe returns a short text that tells the user where a claim comes from.
func describe(c Claim) string {
	profile := text.Line(c.Profile)
	switch {
	case profile != "" && c.Kind == KindOverlay:
		return profile + " overlay" + stoppedText(c)
	case profile != "" && c.Kind == KindRouted && c.RouteID == "" && c.Interface != "":
		return profile + " network on " + text.Line(c.Interface) + " that NetBird does not list" + stoppedText(c)
	case profile != "" && (c.Kind == KindRouted || c.Kind == KindDomain):
		desc := profile + " route"
		if c.RouteID != "" {
			desc += fmt.Sprintf(" %s (id %s)", strconv.Quote(cmp.Or(c.Name, c.RouteID)), text.Line(c.RouteID))
		}
		if c.Kind == KindDomain {
			desc += ", domain address"
		}
		return desc + stoppedText(c)
	case profile != "" && c.Kind == KindDNSAll:
		return profile + " DNS server for all domains" + stoppedText(c)
	case profile != "" && c.Kind == KindTransport:
		return profile + " " + text.Line(cmp.Or(c.Label, "server"))
	}

	parts := slices.DeleteFunc([]string{c.Interface, c.Label}, func(s string) bool { return s == "" })
	if len(parts) == 0 {
		parts = []string{string(c.Kind)}
	}
	return text.Line(strings.Join(parts, ", "))
}

func stoppedText(c Claim) string {
	if c.Stopped {
		return ", stopped profile"
	}
	return ""
}

// Reason is one line about a collision: what overlaps what.
func (f Finding) Reason() string {
	return fmt.Sprintf("%s collides with %s (%s)", prefixText(f.Candidate), prefixText(f.Host), describe(f.Host))
}

// hostText is the second line of a finding: the host claim and what occurs.
func hostText(f Finding) string {
	var notes []string
	switch f.Rule {
	case RuleRouteEndpoint:
		for _, c := range f.Also {
			switch {
			case !c.Kind.isPoint():
			case f.Host.Kind.isPoint():
				// One address has more than one function.
				notes = append(notes, fmt.Sprintf("Also a %s.", pointName(c)))
			default:
				notes = append(notes, fmt.Sprintf("Contains %s %s.", pointName(c), Normalize(c.Prefix).Addr()))
			}
		}
		notes = slices.Compact(notes)
	case RuleRouteShadows:
		notes = append(notes, "The route of the profile takes its traffic: the host reads this table after the main table.")
		for _, c := range f.Also {
			if c.Kind.isPoint() {
				notes = append(notes, fmt.Sprintf("Contains %s %s.", pointName(c), Normalize(c.Prefix).Addr()))
			}
		}
		notes = slices.Compact(notes)
	case RuleServerRouted:
		notes = append(notes, "This route would take the traffic to the server.")
	case RuleRouteContains:
		notes = append(notes, fmt.Sprintf("Remote %s will be hidden.", prefixText(f.Host)))
	case RuleStopped:
		notes = append(notes, "The two profiles cannot run together.")
	case RuleDomain:
		notes = append(notes, "The address can change at any time.")
	case RuleDNSAll:
		notes = append(notes, "The answers can come from either network.")
	}
	if f.Accepted {
		notes = append(notes, "Accepted with --allow-overlap.")
	}

	desc := describe(f.Host)
	if len(notes) > 0 {
		desc += ". " + strings.Join(notes, " ")
	}
	return desc
}

func pointName(c Claim) string {
	switch c.Kind {
	case KindGateway:
		return "default gateway"
	case KindDNS:
		return "DNS server"
	default:
		return text.Line(cmp.Or(c.Label, "server"))
	}
}
