package collision

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Report is the data for the text output of one profile.
type Report struct {
	Profile string
	// Candidate has the claims of the profile. They give the first line.
	Candidate []Claim
	Findings  []Finding
	// Starting adds the result and hints for a start that a BLOCK stopped.
	Starting bool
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
		b.WriteString("Not started. The host network is unchanged.\n")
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

	fmt.Fprintf(b, "%-*s", severityWidth, printable(r.Profile)+"  ")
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

	command := "multibird up " + shellWord(profile)

	var routes, overlaps []string
	skippable, acceptable := true, true
	for _, f := range blocked {
		if f.Candidate.RouteID == "" {
			skippable = false
		}
		if !f.Acceptable() {
			acceptable = false
		}
		routes = append(routes, f.Candidate.RouteID)
		overlaps = append(overlaps, f.Overlap().String())
	}

	hint := func(label, flag string, values []string) {
		slices.Sort(values)
		fmt.Fprintf(b, "  %-*s%s", hintWidth, label, command)
		for _, v := range slices.Compact(values) {
			fmt.Fprintf(b, " %s %s", flag, shellWord(v))
		}
		b.WriteByte('\n')
	}
	if skippable {
		hint("Skip the route:", "--skip-route", routes)
	}
	if acceptable {
		hint("Accept the overlap:", "--allow-overlap", overlaps)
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
	profile := printable(c.Profile)
	switch {
	case profile != "" && c.Kind == KindOverlay:
		return profile + " overlay" + stoppedText(c)
	case profile != "" && (c.Kind == KindRouted || c.Kind == KindDomain):
		text := profile + " route"
		if c.RouteID != "" {
			text += fmt.Sprintf(" %s (id %s)", strconv.Quote(cmp.Or(c.Name, c.RouteID)), printable(c.RouteID))
		}
		if c.Kind == KindDomain {
			text += ", domain address"
		}
		return text + stoppedText(c)
	case profile != "" && c.Kind == KindDNSAll:
		return profile + " DNS server for all domains" + stoppedText(c)
	case profile != "" && c.Kind == KindTransport:
		return profile + " " + printable(cmp.Or(c.Label, "server"))
	}

	parts := slices.DeleteFunc([]string{c.Interface, c.Label}, func(s string) bool { return s == "" })
	if len(parts) == 0 {
		parts = []string{string(c.Kind)}
	}
	return printable(strings.Join(parts, ", "))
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

	text := describe(f.Host)
	if len(notes) > 0 {
		text += ". " + strings.Join(notes, " ")
	}
	return text
}

func pointName(c Claim) string {
	switch c.Kind {
	case KindGateway:
		return "default gateway"
	case KindDNS:
		return "DNS server"
	default:
		return printable(cmp.Or(c.Label, "server"))
	}
}

// printable removes control characters: names come from a remote server and
// must not control the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

// shellWord quotes s for a shell if this is necessary.
func shellWord(s string) string {
	s = printable(s)
	plain := func(r rune) bool {
		return r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_.:/", r))
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !plain(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
