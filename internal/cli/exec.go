package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/netbird"
)

func (a *app) execCommand() *cobra.Command {
	return &cobra.Command{
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			// After "--" the arguments are of netbird.
			if cmd.ArgsLenAtDash() >= 0 {
				return nil, cobra.ShellCompDirectiveDefault
			}
			return a.profiles(false)(cmd, args, toComplete)
		},
		Use:   "exec <name> -- <netbird arguments>",
		Short: "Run a NetBird command against a profile",
		Long: `Run a NetBird command against the daemon of a profile. Everything after "--" goes
to netbird. The exit code is the one of netbird.

multibird sets the daemon address and removes all NB_* and WT_* variables.

multibird does not check what a NetBird command changes. To add or remove a
route, use multibird up --use-route or --skip-route: they check for collisions.`,
		Example: `  multibird exec work -- status -d
  multibird exec work -- networks list`,
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 1 || len(args) < 2 {
				return errors.New(`use: multibird exec <name> -- <netbird arguments>`)
			}
			for _, arg := range args[1:] {
				if arg == "--daemon-addr" || strings.HasPrefix(arg, "--daemon-addr=") {
					return errors.New("--daemon-addr comes from the profile")
				}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			reg, err := m.Store.Load()
			if err != nil {
				return err
			}
			if _, err := reg.Get(args[0]); err != nil {
				return err
			}
			path, err := netbird.Find(m.Paths.Netbird())
			if err != nil {
				return err
			}
			child := netbird.CLI{Path: path}.Command(cmd.Context(), m.Paths.Socket(args[0]), args[1:]...)
			// The child handles Ctrl-C itself.
			child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
			child.Stdin, child.Stdout, child.Stderr = cmd.InOrStdin(), a.stdout, a.stderr
			err = child.Run()
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() > 0 {
				return statusError(exit.ExitCode())
			}
			if err != nil {
				return fmt.Errorf("run netbird: %w", err)
			}
			return nil
		},
	}
}
