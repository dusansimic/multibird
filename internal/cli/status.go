package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/lifecycle"
)

// statuses reads the status of the named profiles, or of all profiles.
func (a *app) statuses(cmd *cobra.Command, names []string) ([]lifecycle.ProfileStatus, error) {
	m, _, err := a.manager()
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		reg, err := m.Store.Load()
		if err != nil {
			return nil, err
		}
		names = reg.Names()
	}
	out := make([]lifecycle.ProfileStatus, 0, len(names))
	for _, name := range names {
		s, err := m.Status(cmd.Context(), name)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func (a *app) printJSON(statuses []lifecycle.ProfileStatus) error {
	e := json.NewEncoder(a.stdout)
	e.SetIndent("", "  ")
	return e.Encode(map[string]any{"profiles": statuses})
}

// whyNotStarted is one line about the rejection of the start gate. A collision
// report has the network of the profile on one line and the other network on
// the next one.
func whyNotStarted(reason string) string {
	lines := strings.Split(reason, "\n")
	words := func(line string) string { return strings.Join(strings.Fields(line), " ") }
	i := slices.IndexFunc(lines, func(line string) bool {
		return strings.HasPrefix(line, string(collision.Block)+" ")
	})
	if i < 1 {
		return lines[0]
	}
	other := ""
	if i+1 < len(lines) && strings.HasPrefix(lines[i+1], " ") {
		other = ", with " + words(lines[i+1])
	}
	return lines[0] + ": " + words(lines[i]) + other
}

func (a *app) listCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:               "list",
		Short:             "List the profiles with their state",
		Args:              cobra.NoArgs,
		ValidArgsFunction: noCompletion,
		RunE: func(cmd *cobra.Command, _ []string) error {
			statuses, err := a.statuses(cmd, nil)
			if err != nil {
				return err
			}
			if asJSON {
				return a.printJSON(statuses)
			}
			if len(statuses) == 0 {
				_, err := fmt.Fprintln(a.stdout, "There is no profile. Add one with multibird add.")
				return err
			}
			w := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
			rows := []string{"NAME\tSTATE\tBOOT\tINTERFACE\tADDRESS\tPEERS\tROUTES"}
			// problems are the lines below the table.
			var notes, problems []string
			for _, s := range statuses {
				peers, routes := "-", "-"
				if s.Peers != nil {
					peers = fmt.Sprintf("%d/%d", s.Peers.Connected, s.Peers.Total)
				}
				if s.Routes != nil {
					selected := 0
					for _, r := range s.Routes {
						if r.Selected {
							selected++
						}
					}
					routes = strconv.Itoa(selected)
				}
				address := s.Address
				if address == "" {
					address = "-"
				}
				boot := "no"
				if s.Enabled {
					boot = "yes"
				}
				rows = append(rows, strings.Join([]string{s.Name, s.State, boot, s.Interface, address, peers, routes}, "\t"))
				for _, r := range s.GuardSkipped {
					problems = append(problems, fmt.Sprintf("%s: the guard skips the route %s: %s (details: multibird status %s)", s.Name, printable(r.ID), printable(r.Reason), s.Name))
				}
				for _, alert := range s.Alerts {
					problems = append(problems, fmt.Sprintf("%s: warning: %s", s.Name, printable(alert)))
				}
				if s.State == lifecycle.StateRejected {
					problems = append(problems, fmt.Sprintf("%s: not started: %s (details: multibird status %s)", s.Name, printable(whyNotStarted(s.Reason)), s.Name))
				}
				if s.Note != "" && !slices.Contains(notes, s.Note) {
					notes = append(notes, s.Note)
				}
			}
			if _, err := fmt.Fprintln(w, strings.Join(rows, "\n")); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
			for _, line := range problems {
				if _, err := fmt.Fprintln(a.stdout, line); err != nil {
					return err
				}
			}
			for _, note := range notes {
				if _, err := fmt.Fprintln(a.stdout, "Note:", note); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the state as JSON")
	return cmd
}

func (a *app) statusCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status [name]",
		Short: "Show the state of the profiles",
		Long: `Show the state, the address, the routes and the start at boot of the profiles,
and the reason if the start of a profile was not permitted. It works without
root, with less details for a user who does not own a profile.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			statuses, err := a.statuses(cmd, args)
			if err != nil {
				return err
			}
			if asJSON {
				return a.printJSON(statuses)
			}
			var b strings.Builder
			for _, s := range statuses {
				writeStatus(&b, s)
			}
			if len(statuses) == 0 {
				b.WriteString("There is no profile. Add one with multibird add.\n")
			}
			_, err = fmt.Fprint(a.stdout, b.String())
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the state as JSON")
	cmd.ValidArgsFunction = a.profiles(false)
	return cmd
}

func writeStatus(b *strings.Builder, s lifecycle.ProfileStatus) {
	line := func(label, value string) {
		if value != "" {
			fmt.Fprintf(b, "  %-11s%s\n", label, value)
		}
	}
	fmt.Fprintln(b, s.Name)
	line("state", s.State)
	if s.Enabled {
		line("boot", "starts at boot")
	}
	line("interface", fmt.Sprintf("%s, port %d", s.Interface, s.Port))
	line("server", s.ManagementURL)
	line("address", strings.Join(slices.DeleteFunc([]string{s.Address, s.IPv6}, func(v string) bool { return v == "" }), ", "))
	line("name", s.FQDN)
	if s.Peers != nil {
		line("peers", fmt.Sprintf("%d of %d connected", s.Peers.Connected, s.Peers.Total))
	}
	label := "routes"
	for _, r := range s.Routes {
		value := printable(r.ID) + " " + printable(r.Range+strings.Join(r.Domains, ", "))
		switch {
		case r.SkippedByGuard:
			value += " (skipped by the guard)"
		case !r.Selected:
			value += " (skipped)"
		}
		line(label, value)
		label = ""
	}
	label = "guard"
	for _, r := range s.GuardSkipped {
		line(label, fmt.Sprintf("skips %s since %s: %s", printable(r.ID), r.Since.Local().Format(time.DateTime), printable(r.Reason)))
		label = ""
	}
	label = "warning"
	for _, alert := range s.Alerts {
		line(label, printable(alert))
		label = ""
	}
	if s.Reason != "" {
		line("reason", strings.ReplaceAll(s.Reason, "\n", "\n"+strings.Repeat(" ", 13)))
	}
	line("note", s.Note)
}

// printable removes control characters: names come from a remote server.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || (r >= 0x7f && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}
