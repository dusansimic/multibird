package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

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

func (a *app) listCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the profiles with their state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			statuses, err := a.statuses(cmd, nil)
			if err != nil {
				return err
			}
			if len(statuses) == 0 {
				_, err := fmt.Fprintln(a.stdout, "There is no profile. Add one with multibird add.")
				return err
			}
			w := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
			rows := []string{"NAME\tSTATE\tINTERFACE\tADDRESS\tPEERS\tROUTES"}
			var notes []string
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
				rows = append(rows, strings.Join([]string{s.Name, s.State, s.Interface, address, peers, routes}, "\t"))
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
			for _, note := range notes {
				if _, err := fmt.Fprintln(a.stdout, "Note:", note); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func (a *app) statusCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status [name]",
		Short: "Show the state of the profiles",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			statuses, err := a.statuses(cmd, args)
			if err != nil {
				return err
			}
			if asJSON {
				e := json.NewEncoder(a.stdout)
				e.SetIndent("", "  ")
				return e.Encode(map[string]any{"profiles": statuses})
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
		if !r.Selected {
			value += " (skipped)"
		}
		line(label, value)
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
