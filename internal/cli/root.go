// Package cli contains the multibird commands.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/text"
)

// rootAnnotation marks a command that changes the system. It runs again through
// sudo if a normal user starts it.
const rootAnnotation = "multibird/root"

// Execute runs the command line and returns the process exit code.
func Execute(ctx context.Context, version string, args []string, stdout, stderr io.Writer) int {
	return newApp(stdout, stderr).execute(ctx, version, args)
}

// app has what the commands need from the outside.
type app struct {
	stdout, stderr io.Writer
	// root is the directory below which all files of multibird are. Empty is
	// the real system.
	root       string
	euid       func() int
	sudo       func(args []string) error
	isTerminal func(io.Writer) bool
	// inputIsTerminal reports whether a user can answer a question.
	inputIsTerminal func(io.Reader) bool
	noColor         bool
	// started is true after the arguments of a command are accepted.
	started bool
}

func newApp(stdout, stderr io.Writer) *app {
	return &app{stdout: stdout, stderr: stderr, euid: os.Geteuid, sudo: execSudo, isTerminal: isTerminal, inputIsTerminal: inputIsTerminal}
}

func (a *app) execute(ctx context.Context, version string, args []string) int {
	root := a.command(version, args) //nolint:contextcheck // the commands get ctx from ExecuteContext, through cmd.Context
	root.SetArgs(args)
	root.SetOut(a.stdout)
	root.SetErr(a.stderr)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return exitOK
	}
	// An error before the command started is a wrong use of multibird.
	if !a.started {
		err = usageError{err}
	}
	var status statusError
	switch {
	case errors.As(err, &status):
		// The command that exec ran wrote its own message.
	case ctx.Err() != nil:
		_, _ = fmt.Fprintln(a.stderr, "multibird: interrupted")
	default:
		a.printError(err)
	}
	return exitCode(err)
}

// printError writes an error. Its text can come from a daemon or a server.
func (a *app) printError(err error) {
	_, _ = fmt.Fprintln(a.stderr, "multibird:", text.Lines(err.Error()))
}

func (a *app) command(version string, args []string) *cobra.Command {
	root := &cobra.Command{
		Use:   "multibird",
		Short: "Run many NetBird profiles at the same time",
		Long: `Run many NetBird profiles at the same time, each with its own NetBird daemon.

Before a profile starts, multibird checks that its networks do not collide with
the networks of this computer and of the other profiles.

Commands that change the system run again through sudo.

Exit codes: 0 success, 1 error, 2 wrong use, 3 network collision, 4 login
necessary.`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			a.started = true
			if cmd.Annotations[rootAnnotation] == "" || a.euid() == 0 {
				return nil
			}
			if a.noColor || os.Getenv("NO_COLOR") != "" {
				// sudo does not keep the variable.
				args = append([]string{"--no-color"}, args...)
			}
			if err := a.sudo(args); err != nil {
				return err
			}
			// sudo replaces this process. If it returns, the command is done.
			return statusError(exitOK)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	root.PersistentFlags().BoolVar(&a.noColor, "no-color", false, "do not use colors")
	root.AddCommand(
		a.installCommand(),
		a.uninstallCommand(),
		a.addCommand(),
		a.importCommand(),
		a.setCommand(),
		a.removeCommand(),
		a.upCommand(),
		a.downCommand(),
		a.checkCommand(),
		a.listCommand(),
		a.statusCommand(),
		a.execCommand(),
		a.doctorCommand(),
		a.gateCommand(),
		a.releaseCommand(),
		a.guardCommand(),
		newVersionCommand(version),
	)
	return root
}

// needsRoot marks a command.
func needsRoot(cmd *cobra.Command) *cobra.Command {
	cmd.Annotations = map[string]string{rootAnnotation: "true"}
	return cmd
}
