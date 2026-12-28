package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/lifecycle"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

func (a *app) installCommand() *cobra.Command {
	return needsRoot(&cobra.Command{
		Use:   "install",
		Short: "Install the program, the systemd units and the directories",
		Long: `Copy this program to /usr/local/bin and write the systemd units, the wrappers
for iptables and the directories. Run it again after an update of multibird.`,
		Args:              cobra.NoArgs,
		ValidArgsFunction: noCompletion,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, system, err := a.manager()
			if err != nil {
				return err
			}
			path, err := netbird.Find(m.Paths.Netbird())
			if err != nil {
				return err
			}
			if err := (netbird.CLI{Path: path}).CheckVersion(cmd.Context()); err != nil {
				return err
			}
			unlock, err := m.Lock(cmd.Context(), nil)
			if err != nil {
				return err
			}
			defer unlock()
			if err := installBinary(m.Paths); err != nil {
				return err
			}
			if err := system.Service.Install(cmd.Context(), path); err != nil {
				return err
			}
			// Profiles that run from before this install have no guard yet.
			if err := m.EnsureGuard(cmd.Context()); err != nil {
				return err
			}
			_, err = fmt.Fprintln(a.stdout, "Installed. Add a profile with: multibird add <name>")
			return err
		},
	})
}

// installBinary copies this program to the place where the units run it.
func installBinary(paths platform.Paths) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find this program: %w", err)
	}
	current, err := os.Stat(self)
	if err != nil {
		return fmt.Errorf("find this program: %w", err)
	}
	if installed, err := os.Stat(paths.Binary()); err == nil && os.SameFile(current, installed) {
		return nil
	}
	data, err := os.ReadFile(filepath.Clean(self))
	if err != nil {
		return fmt.Errorf("copy this program: %w", err)
	}
	return registry.WriteFile(paths.Binary(), data, 0o755)
}

func (a *app) uninstallCommand() *cobra.Command {
	var stop, purge, yes bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the systemd units, the wrappers and the runtime files",
		Long: `Remove the start at boot, the systemd units, the wrappers and the runtime files
of multibird.

It refuses while profiles run, unless --stop stops them. The profiles and their
keys stay, so install brings them back. --purge also deletes the registry and the
state with all private keys, after a confirmation. The program itself stays.`,
		Args:              cobra.NoArgs,
		ValidArgsFunction: noCompletion,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			if purge {
				question := fmt.Sprintf("Delete all profiles and their private keys in %s? This cannot be undone.", m.Paths.StateRoot())
				if err := a.confirm(cmd, yes, question); err != nil {
					return err
				}
			}
			stopped, err := m.Uninstall(cmd.Context(), lifecycle.UninstallOptions{Stop: stop, Purge: purge})
			if len(stopped) > 0 {
				if _, printErr := fmt.Fprintln(a.stdout, "Stopped:", strings.Join(stopped, ", ")); printErr != nil {
					return printErr
				}
			}
			if err != nil {
				return err
			}
			kept := "The profiles and their keys stay in " + m.Paths.ConfigDir() + " and " + m.Paths.StateRoot() + "."
			if purge {
				kept = "The profiles and their keys are deleted."
			}
			_, err = fmt.Fprintf(a.stdout, "Removed the units, the wrappers and the runtime files. %s\nThe program stays. To remove it: sudo rm %s\n",
				kept, m.Paths.Binary())
			return err
		},
	}
	cmd.Flags().BoolVar(&stop, "stop", false, "stop the profiles that run")
	cmd.Flags().BoolVar(&purge, "purge", false, "also delete all profiles with their private keys")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask before --purge")
	return needsRoot(cmd)
}
