package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/lifecycle"
	"github.com/dusansimic/multibird/internal/text"
)

// namedOrAll accepts profile names or --all.
func namedOrAll(all *bool) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if *all == (len(args) > 0) {
			return errors.New("name one or more profiles, or use --all")
		}
		return nil
	}
}

func (a *app) upCommand() *cobra.Command {
	var all, strict, enable bool
	var skip, use, allow []string
	var overlaps []netip.Prefix
	cmd := &cobra.Command{
		Use:   "up <name>... | --all",
		Short: "Check the networks of profiles, then start them",
		Long: `Check the networks of profiles, then start them. A profile with a collision does
not start, and the network of this computer does not change.

A collision is also a route of the profile that contains a network from a routing
table that the computer reads after the main table (for example a route of the
normal NetBird service), and a server of the profile that is inside a route of a
running profile.

--skip-route removes a routed network from a profile, and --use-route brings it
back. The profile keeps this. Both also work while the profile runs. A route that
comes back is checked first. "multibird status <name>" shows the routes and their
IDs, and "multibird exec <name> -- networks list" shows the same from NetBird.
Give one ID for each --skip-route or --use-route, and repeat the flag for more.

--enable starts the profiles at boot, after a successful start. At boot, the last
known networks of each profile are checked again, and a profile with a collision
does not start: "multibird status" shows why.`,
		Example: `  multibird up work home
  multibird up --all --enable
  multibird up work --skip-route office-lan
  multibird up work --use-route office-lan`,
		Args: func(cmd *cobra.Command, args []string) error {
			if err := namedOrAll(&all)(cmd, args); err != nil {
				return err
			}
			if (len(skip) > 0 || len(use) > 0 || len(allow) > 0) && len(args) != 1 {
				return errors.New("--skip-route, --use-route and --allow-overlap need exactly one profile")
			}
			for _, id := range use {
				if slices.Contains(skip, id) {
					return fmt.Errorf("route %q is in --skip-route and in --use-route", id)
				}
			}
			overlaps = nil
			for _, s := range allow {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return fmt.Errorf("--allow-overlap %q: use a network such as 192.168.1.0/24", s)
				}
				overlaps = append(overlaps, p.Masked())
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			names, err := allOrNamed(cmd.Context(), m, all, args)
			if err != nil {
				return err
			}
			options := lifecycle.UpOptions{
				Login: a.login(), SkipRoutes: skip, UseRoutes: use, AllowOverlaps: overlaps,
				Strict: strict, Enable: enable,
			}
			// One profile after the other: each one is checked against those
			// that started before it. A failure does not stop them.
			var errs []error
			for _, name := range names {
				res, err := m.Up(cmd.Context(), name, options)
				if printErr := a.printUp(res, err != nil); printErr != nil {
					return printErr
				}
				if err == nil && enable {
					if _, printErr := fmt.Fprintf(a.stdout, "%s: starts at boot\n", name); printErr != nil {
						return printErr
					}
				}
				if err != nil {
					errs = append(errs, err)
				}
				if cmd.Context().Err() != nil {
					break
				}
			}
			return errors.Join(errs...)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "start all profiles")
	// A network ID can have commas and quotes, so each flag takes one ID.
	cmd.Flags().StringArrayVar(&skip, "skip-route", nil, "do not use this network ID of the profile (the profile keeps this); repeat for more")
	cmd.Flags().StringArrayVar(&use, "use-route", nil, "use this network ID of the profile again; repeat for more")
	cmd.Flags().StringSliceVar(&allow, "allow-overlap", nil, "accept collisions in this network (the profile keeps this)")
	cmd.Flags().BoolVar(&strict, "strict", false, "block a route that has a smaller host network in it")
	cmd.Flags().BoolVar(&enable, "enable", false, "start the profiles at boot")
	cmd.ValidArgsFunction = a.profiles(true)
	_ = cmd.RegisterFlagCompletionFunc("skip-route", a.skippableRoutes)
	_ = cmd.RegisterFlagCompletionFunc("use-route", a.skippedRoutes)
	_ = cmd.RegisterFlagCompletionFunc("allow-overlap", noCompletion)
	return needsRoot(cmd)
}

func (a *app) printUp(res lifecycle.UpResult, failed bool) error {
	if res.Report != nil {
		if err := a.printReport(*res.Report); err != nil {
			return err
		}
	}
	if failed {
		return nil
	}
	name := res.Profile.Name
	for _, r := range res.GuardSkipped {
		if _, err := fmt.Fprintf(a.stdout, `%s: the guard skips the route %s: %s
       The guard uses it again when the collision is gone. To skip it always:
       multibird up %s --skip-route %s
`, name, text.Line(r.ID), text.Line(r.Reason), name, text.ShellWord(r.ID)); err != nil {
			return err
		}
	}
	if res.Changed {
		_, err := fmt.Fprintf(a.stdout, "%s: runs already, the changes are applied\n", name)
		return err
	}
	if res.AlreadyRunning {
		_, err := fmt.Fprintf(a.stdout, "%s: runs already, nothing changed\n", name)
		return err
	}
	address := ""
	if full := res.Status.FullStatus; full != nil {
		address = ", address " + text.Line(full.LocalPeer.IP)
	}
	_, err := fmt.Fprintf(a.stdout, "%s: connected%s, interface %s\n", name, address, res.Profile.Interface())
	return err
}

func (a *app) downCommand() *cobra.Command {
	var all, disable bool
	cmd := &cobra.Command{
		Use:   "down <name>... | --all",
		Short: "Stop profiles",
		Long:  "Stop profiles. --disable also removes their start at boot.",
		Args:  namedOrAll(&all),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			names, err := allOrNamed(cmd.Context(), m, all, args)
			if err != nil {
				return err
			}
			var errs []error
			for _, name := range names {
				wasRunning, err := m.Down(cmd.Context(), name)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				message := "stopped"
				if !wasRunning {
					message = "was not running"
				}
				if disable {
					if err := m.Disable(cmd.Context(), name); err != nil {
						errs = append(errs, err)
						continue
					}
					message += ", does not start at boot"
				}
				if _, err := fmt.Fprintf(a.stdout, "%s: %s\n", name, message); err != nil {
					return err
				}
			}
			return errors.Join(errs...)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "stop all profiles")
	cmd.Flags().BoolVar(&disable, "disable", false, "also remove the start at boot")
	cmd.ValidArgsFunction = a.profiles(true)
	return needsRoot(cmd)
}
