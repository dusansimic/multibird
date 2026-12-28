package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/doctor"
	"github.com/dusansimic/multibird/internal/netbird"
)

func (a *app) doctorCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Find problems with NetBird, DNS, the firewall and leftovers",
		Long: `Check NetBird, systemd-resolved, the installation, the profiles, the ports, the
normal NetBird service, leftovers and the firewall. It changes nothing.

Each line is ok, warn or fail, with a fix. The exit code is 1 only if a check
fails.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, system, err := a.manager()
			if err != nil {
				return err
			}
			// Without the program, the check of the installation uses the usual path.
			path, findErr := netbird.Find(m.Paths.Netbird())
			if findErr != nil {
				path = m.Paths.Netbird()
			}
			self, err := os.Executable()
			if err != nil {
				return fmt.Errorf("find this program: %w", err)
			}
			d := &doctor.Doctor{
				Paths: m.Paths, Store: m.Store, Service: m.Service, DNS: m.DNS, System: system.System,
				NetBird: path, Self: self,
				Version: func(ctx context.Context) (string, error) {
					if findErr != nil {
						return "", findErr
					}
					return netbird.CLI{Path: path}.Version(ctx)
				},
			}
			results := d.Run(cmd.Context())
			if err := a.printDoctor(results, asJSON); err != nil {
				return err
			}
			if doctor.Failed(results) {
				return errors.New("doctor found problems")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the result as JSON")
	return needsRoot(cmd)
}

func (a *app) printDoctor(results []doctor.Result, asJSON bool) error {
	if asJSON {
		e := json.NewEncoder(a.stdout)
		e.SetIndent("", "  ")
		// Fixes have commands with quotes and brackets.
		e.SetEscapeHTML(false)
		return e.Encode(map[string]any{"checks": results})
	}
	color := !a.noColor && os.Getenv("NO_COLOR") == "" && a.isTerminal(a.stdout)
	var b strings.Builder
	const indent = "                 "
	for _, r := range results {
		status := fmt.Sprintf("%-5s", r.Status)
		if color {
			switch r.Status {
			case doctor.Fail:
				status = red + status + reset
			case doctor.Warn:
				status = yellow + status + reset
			}
		}
		fmt.Fprintf(&b, "%s %-10s %s\n", status, r.Check, printable(r.Summary))
		if r.Fix != "" {
			fmt.Fprintf(&b, "%sfix: %s\n", indent, printable(r.Fix))
		}
		for _, c := range r.Commands {
			fmt.Fprintf(&b, "%s  %s\n", indent, printable(c))
		}
	}
	_, err := fmt.Fprint(a.stdout, b.String())
	return err
}
