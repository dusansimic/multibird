package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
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

multibird sets the daemon address and removes all NB_* and WT_* variables. The
profile must run.

It refuses the netbird commands that do not use the daemon of the profile, but
act on this computer or on the normal NetBird service: service, vnc-agent,
profile select, up --foreground-mode and login --log-file.

multibird does not check what a NetBird command changes. To add or remove a
route, use multibird up --use-route or --skip-route: they check for collisions.`,
		Example: `  multibird exec work -- status -d
  multibird exec work -- networks list`,
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 1 || len(args) < 2 {
				return errors.New(`use: multibird exec <name> -- <netbird arguments>`)
			}
			return refusedExec(args[1:])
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
			// netbird takes another socket of /run if this one is not there.
			if _, err := os.Stat(m.Paths.Socket(args[0])); errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("profile %s does not run: start it with multibird up %s", args[0], args[0])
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

// refusedExec returns an error for netbird arguments that do not use the daemon
// of the profile.
func refusedExec(args []string) error {
	for _, arg := range args {
		if arg == "--daemon-addr" || strings.HasPrefix(arg, "--daemon-addr=") {
			return errors.New("--daemon-addr comes from the profile")
		}
	}
	refused := func(what string) error {
		return fmt.Errorf("netbird %s does not use the daemon of the profile, so exec does not run it", what)
	}
	command, rest := netbirdCommand(args)
	switch command {
	case "service", "vnc-agent":
		return refused(command)
	case "profile":
		if sub, _ := netbirdCommand(rest); sub == "select" {
			return refused("profile select")
		}
	case "up":
		if slices.ContainsFunc(args, runsForeground) {
			return refused("up --foreground-mode")
		}
	case "login":
		// Without a log file, netbird logs in without a daemon.
		if slices.ContainsFunc(args, func(a string) bool { return a == "--log-file" || strings.HasPrefix(a, "--log-file=") }) {
			return refused("login --log-file")
		}
	}
	return nil
}

// netbirdCommand returns the command in the arguments of netbird and what
// follows it, as netbird finds it: a flag before the command takes the next
// argument as its value.
func netbirdCommand(args []string) (command string, rest []string) {
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "--":
			return "", nil
		case arg == "--help" || arg == "-h":
		case strings.HasPrefix(arg, "--") && !strings.Contains(arg, "="), len(arg) == 2 && arg[0] == '-':
			i++
		case strings.HasPrefix(arg, "-"):
		default:
			return arg, args[i+1:]
		}
	}
	return "", nil
}

// runsForeground reports whether an argument of "netbird up" is -F or
// --foreground-mode, also in a group of short flags.
func runsForeground(arg string) bool {
	if arg == "--foreground-mode" || strings.HasPrefix(arg, "--foreground-mode=") {
		return true
	}
	if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
		return false
	}
	for _, flag := range arg[1:] {
		switch {
		case flag == 'F':
			return true
		// The rest is the value of this flag.
		case strings.ContainsRune("lmknc=", flag):
			return false
		}
	}
	return false
}
