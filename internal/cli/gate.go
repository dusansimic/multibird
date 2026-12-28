package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/lifecycle"
)

// gateCommand is the ExecCondition of a unit. An exit code from 1 to 254 makes
// systemd skip the start without a failure. Only if the gate could not take the
// lock, it ends with 255: systemd then tries the start again.
func (a *app) gateCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "gate <name>",
		Short:  "Decide if the unit of a profile can start",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("gate: %v", r)
				}
			}()
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			return m.Gate(cmd.Context(), args[0])
		},
	}
}

// releaseCommand is the ExecStopPost of a unit.
func (a *app) releaseCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "release <name>",
		Short:  "Remove the claim of a stopped profile",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			return m.Release(args[0], os.Getenv("SERVICE_RESULT"), os.Getenv("EXIT_CODE"))
		},
	}
}

// guardCommand is the service that watches the routes of the running profiles.
func (a *app) guardCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "guard",
		Short:  "Watch the running profiles for routes that collide",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			return m.NewGuard(lifecycle.SystemClock{}).Run(cmd.Context())
		},
	}
}
