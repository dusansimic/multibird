package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/lifecycle"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/registry"
)

func (a *app) importCommand() *cobra.Command {
	var as string
	cmd := &cobra.Command{
		Use:   "import <netbird-profile>",
		Short: "Copy a profile of the normal NetBird service, with no new login",
		Long: `Copy a profile of the normal NetBird service into a new multibird profile.

<netbird-profile> is the ID, the start of the ID or the name that "netbird profile
list --show-id" shows. multibird reads the files in /var/lib/netbird and changes
nothing there. The copy keeps the identity, so there is no new login. Only the
interface name and the WireGuard port change. The routes that you deselected in
the normal service are not copied: use multibird up --skip-route.

The import is refused while the normal service uses the profile (it runs or starts
at boot, and this is its active profile). Do not activate the profile there again:
two clients cannot use one key.`,
		Example: `  multibird import work
  multibird import default --as home`,
		Args: func(cmd *cobra.Command, args []string) error {
			if err := cobra.ExactArgs(1)(cmd, args); err != nil {
				return err
			}
			if as == "" {
				return nil
			}
			return registry.ValidateName(as)
		},
		ValidArgsFunction: noCompletion,
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			res, err := m.Import(cmd.Context(), args[0], as)
			if err != nil {
				return err
			}
			there := "Remove it there with: netbird profile remove " + res.Source.ShortID()
			if res.Source.ID == netbird.DefaultProfile {
				there = "It cannot be removed there, so do not select it again."
			}
			_, err = fmt.Fprintf(a.stdout, `%s: imported the NetBird profile %s (interface %s, port %d). No new login is necessary.
Start it with: multibird up %s
Do not activate %s in the normal NetBird service again: two clients would use one key.
%s
`, res.Profile.Name, res.Source, res.Profile.Interface(), res.Profile.Port(), res.Profile.Name, res.Source, there)
			return err
		},
	}
	cmd.Flags().StringVar(&as, "as", "", "name of the new profile (default: the NetBird name)")
	_ = cmd.RegisterFlagCompletionFunc("as", noCompletion)
	return needsRoot(cmd)
}

func (a *app) removeCommand() *cobra.Command {
	var purge, yes bool
	cmd := &cobra.Command{
		Use:   "remove <name>",
		Short: "Stop a profile and remove it",
		Long: `Stop a profile, remove its start at boot and remove it from multibird.

Without --purge, its state with the private key stays, and multibird add <name>
--reuse-state can use it again. --purge also deletes the state, after a
confirmation. It also deletes the state of a profile that was removed before.
The server does not forget the computer: delete the peer in the NetBird
dashboard.`,
		Args:              oneName,
		ValidArgsFunction: a.profiles(false),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			name := args[0]
			if purge {
				if err := removable(m, name); err != nil {
					return err
				}
				question := fmt.Sprintf("Delete profile %s and its private key in %s? This cannot be undone.", name, m.Paths.ProfileDir(name))
				if err := a.confirm(cmd, yes, question); err != nil {
					return err
				}
			}
			res, err := m.Remove(cmd.Context(), name, purge)
			if err != nil {
				return err
			}
			var message string
			switch {
			case !res.Registered:
				message = "deleted the state of the removed profile"
			case purge:
				message = "removed, and its state with the private key is deleted"
			case res.StateKept != "":
				message = fmt.Sprintf("removed. Its state with the private key stays at %s.\nUse it again: multibird add %s --reuse-state. Delete it: multibird remove %s --purge", res.StateKept, name, name)
			default:
				message = "removed"
			}
			_, err = fmt.Fprintf(a.stdout, "%s: %s\n", name, message)
			return err
		},
	}
	cmd.Flags().BoolVar(&purge, "purge", false, "also delete the state with the private key")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask before --purge")
	return needsRoot(cmd)
}

// removable fails before the question if there is nothing to delete, or if the
// state must not be deleted.
func removable(m *lifecycle.Manager, name string) error {
	hasState, err := m.Store.HasState(name)
	if err != nil {
		return err
	}
	reg, err := m.Store.Load()
	if err != nil {
		return err
	}
	if _, err := reg.Get(name); errors.Is(err, registry.ErrNotFound) && !hasState {
		return err
	}
	return nil
}
