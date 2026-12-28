package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

func (a *app) installCommand() *cobra.Command {
	return needsRoot(&cobra.Command{
		Use:   "install",
		Short: "Install the program, the systemd units and the directories",
		Args:  cobra.NoArgs,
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
	return needsRoot(&cobra.Command{
		Use:   "uninstall",
		Short: "Stop all profiles and remove the systemd units",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, system, err := a.manager()
			if err != nil {
				return err
			}
			reg, err := m.Store.Load()
			if err != nil {
				return err
			}
			var errs []error
			for _, name := range reg.Names() {
				_, err := m.Down(cmd.Context(), name)
				errs = append(errs, err)
			}
			// Without the units, a running profile could not be stopped.
			if err := errors.Join(errs...); err != nil {
				return err
			}
			if err := system.Service.Uninstall(cmd.Context()); err != nil {
				return err
			}
			_, err = fmt.Fprintln(a.stdout, "Removed the units. The profiles and their keys stay.")
			return err
		},
	})
}
