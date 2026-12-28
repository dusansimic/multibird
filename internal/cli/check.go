package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/lifecycle"
)

type checkJSON struct {
	Name string `json:"name"`
	// Source is "live", "probe" or "snapshot".
	Source       string              `json:"source,omitempty"`
	SnapshotTime time.Time           `json:"snapshotTime,omitzero"`
	Blocked      bool                `json:"blocked"`
	Claims       []collision.Claim   `json:"claims"`
	Findings     []collision.Finding `json:"findings"`
	Error        string              `json:"error,omitempty"`
	// GuardSkipped are the IDs of the routes that the guard removed.
	GuardSkipped []string `json:"guardSkipped,omitempty"`
}

func (a *app) checkCommand() *cobra.Command {
	var asJSON, strict bool
	cmd := &cobra.Command{
		Use:   "check [name]...",
		Short: "Check for collisions without a start",
		Long: `Check for collisions without a start. Without a name, check all profiles against
each other. A stopped profile gets a dry run, which changes nothing on this
computer. The exit code is 3 if there is a collision.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			results, err := m.Check(cmd.Context(), args, lifecycle.CheckOptions{Login: a.login(), Strict: strict})
			if printErr := a.printCheck(results, asJSON); printErr != nil {
				return printErr
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the result as JSON")
	cmd.Flags().BoolVar(&strict, "strict", false, "block a route that has a smaller host network in it")
	cmd.ValidArgsFunction = a.profiles(true)
	return needsRoot(cmd)
}

func (a *app) printCheck(results []lifecycle.CheckResult, asJSON bool) error {
	if asJSON {
		out := struct {
			Profiles []checkJSON `json:"profiles"`
		}{Profiles: []checkJSON{}}
		for _, r := range results {
			j := checkJSON{Name: r.Profile, Source: r.Source, SnapshotTime: r.Time, Claims: []collision.Claim{}, Findings: []collision.Finding{}}
			if r.Report != nil {
				j.Claims = append(j.Claims, r.Report.Candidate...)
				j.Findings = append(j.Findings, r.Report.Findings...)
				j.Blocked = slices.ContainsFunc(j.Findings, func(f collision.Finding) bool { return f.Severity == collision.Block })
			}
			if r.Err != nil {
				j.Error = r.Err.Error()
			}
			for _, g := range r.GuardSkipped {
				j.GuardSkipped = append(j.GuardSkipped, g.ID)
			}
			out.Profiles = append(out.Profiles, j)
		}
		e := json.NewEncoder(a.stdout)
		e.SetIndent("", "  ")
		return e.Encode(out)
	}

	if len(results) == 0 {
		_, err := fmt.Fprintln(a.stdout, "There is no profile.")
		return err
	}
	var errs []error
	for _, r := range results {
		if r.Report == nil {
			continue
		}
		errs = append(errs, a.printReport(*r.Report))
		for _, g := range r.GuardSkipped {
			_, err := fmt.Fprintf(a.stdout, "       Not checked: the guard skips the route %s: %s\n", printable(g.ID), printable(g.Reason))
			errs = append(errs, err)
		}
		if r.Source == lifecycle.SourceSnapshot {
			_, err := fmt.Fprintf(a.stdout, "       From the snapshot of %s.\n", r.Time.Local().Format(time.DateTime))
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
