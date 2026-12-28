package cli

import (
	"slices"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
	"github.com/dusansimic/multibird/internal/text"
)

// The shell calls these functions while the user types. They never use sudo,
// read only what every user (or the owner of a profile) can read, and show
// nothing after an error.

type completion = func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective)

// profiles completes profile names. With many, each argument is a profile.
func (a *app) profiles(many bool) completion {
	return func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if !many && len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		reg, err := registry.New(platform.NewPaths(a.root)).Load()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		names := slices.DeleteFunc(reg.Names(), func(name string) bool { return slices.Contains(args, name) })
		return names, cobra.ShellCompDirectiveNoFileComp
	}
}

// skippableRoutes completes the routes that the profile used at its last
// connection. Every user can read the snapshot.
func (a *app) skippableRoutes(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 1 || registry.ValidateName(args[0]) != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	store := registry.New(platform.NewPaths(a.root))
	snapshot, err := store.Snapshot(args[0])
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var ids []string
	// A route that the guard removed is not in the snapshot.
	memory, err := store.GuardMemory(args[0])
	if err == nil {
		for _, r := range memory.Removed() {
			ids = append(ids, r.ID)
		}
	}
	for _, c := range snapshot.Claims {
		if c.RouteID != "" {
			ids = append(ids, c.RouteID)
		}
	}
	slices.Sort(ids)
	return printableOnly(slices.Compact(ids)), cobra.ShellCompDirectiveNoFileComp
}

// printableOnly drops the IDs that a shell cannot show: they are of a server.
func printableOnly(ids []string) []string {
	return slices.DeleteFunc(ids, func(id string) bool { return text.Line(id) != id })
}

// skippedRoutes completes the routes that a profile does not use. Only its
// daemon knows them, so the profile must run.
func (a *app) skippedRoutes(cmd *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
	if len(args) != 1 || registry.ValidateName(args[0]) != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	networks, err := netbird.NewClient(platform.NewPaths(a.root).JSONSocket(args[0])).Networks(cmd.Context())
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var ids []string
	for _, n := range networks {
		if !n.Selected {
			ids = append(ids, n.ID)
		}
	}
	slices.Sort(ids)
	return printableOnly(ids), cobra.ShellCompDirectiveNoFileComp
}

// noCompletion stops the shell from offering file names.
func noCompletion(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveNoFileComp
}
