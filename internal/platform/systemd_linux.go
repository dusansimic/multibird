package platform

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/template"
	"time"
)

//go:embed units/*.service
var unitFiles embed.FS

//go:embed wrapper/iptables.sh
var wrapperScript string

// wrapped are the programs that have a wrapper in the PATH of the daemons.
var wrapped = []string{"iptables", "ip6tables"}

const (
	unitName      = "multibird@.service"
	probeUnitName = "multibird-probe@.service"
	guardUnitName = "multibird-guard.service"
)

var unitNames = []string{unitName, probeUnitName, guardUnitName}

// systemd controls the units with systemctl.
type systemd struct {
	paths Paths
}

// installedFile is one file that Install writes.
type installedFile struct {
	path string
	data []byte
	mode fs.FileMode
}

// dirs are the directories that Install makes, apart from the unit directory.
func (s systemd) dirs() []string {
	return []string{s.paths.EmptyDir(), s.paths.WrapperDir()}
}

// wrapperFiles are the wrappers for iptables and ip6tables.
func wrapperFiles(paths Paths) ([]installedFile, error) {
	var files []installedFile
	for _, name := range wrapped {
		data, err := renderWrapper(paths, name)
		if err != nil {
			return nil, err
		}
		files = append(files, installedFile{filepath.Join(paths.WrapperDir(), name), data, 0o755})
	}
	return files, nil
}

func write(files []installedFile) error {
	for _, f := range files {
		if err := replaceFile(f.path, f.data, f.mode); err != nil {
			return fmt.Errorf("install %s: %w", f.path, err)
		}
	}
	return nil
}

func installWrappers(paths Paths) error {
	files, err := wrapperFiles(paths)
	if err != nil {
		return err
	}
	if err := mkdirPublic(paths.WrapperDir()); err != nil {
		return err
	}
	return write(files)
}

// files are the wrappers and the units.
func (s systemd) files(netbird string) ([]installedFile, error) {
	files, err := wrapperFiles(s.paths)
	if err != nil {
		return nil, err
	}
	for _, name := range unitNames {
		data, err := renderUnit(s.paths, name, netbird)
		if err != nil {
			return nil, err
		}
		files = append(files, installedFile{filepath.Join(s.paths.UnitDir(), name), data, 0o644})
	}
	return files, nil
}

// Install implements Service.
func (s systemd) Install(ctx context.Context, netbird string) error {
	files, err := s.files(netbird)
	if err != nil {
		return err
	}
	for _, dir := range append(s.dirs(), s.paths.UnitDir()) {
		if err := mkdirPublic(dir); err != nil {
			return err
		}
	}
	if err := write(files); err != nil {
		return err
	}
	if _, err := systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	// A guard that runs has the program from before this install.
	_, err = systemctl(ctx, "try-restart", guardUnitName)
	return err
}

// renderWrapper makes the wrapper for one program.
func renderWrapper(paths Paths, name string) ([]byte, error) {
	tmpl, err := template.New(name).Parse(wrapperScript)
	if err != nil {
		return nil, fmt.Errorf("read the wrapper: %w", err)
	}
	var b bytes.Buffer
	err = tmpl.Execute(&b, map[string]any{"Name": name, "Dirs": paths.SystemDirs()})
	if err != nil {
		return nil, fmt.Errorf("fill in the wrapper for %s: %w", name, err)
	}
	return b.Bytes(), nil
}

// renderUnit fills in the paths of a unit file. systemd puts the profile name in
// the place of %i.
func renderUnit(paths Paths, name, netbird string) ([]byte, error) {
	tmpl, err := template.ParseFS(unitFiles, "units/"+name)
	if err != nil {
		return nil, fmt.Errorf("read unit %s: %w", name, err)
	}
	var b bytes.Buffer
	err = tmpl.Execute(&b, map[string]string{
		"Binary":     paths.Binary(),
		"Netbird":    netbird,
		"EmptyDir":   paths.EmptyDir(),
		"WrapperDir": paths.WrapperDir(),
		"RunDir":     paths.RunDir("%i"),
		"StateDir":   paths.ProfileDir("%i"),
	})
	if err != nil {
		return nil, fmt.Errorf("fill in unit %s: %w", name, err)
	}
	return b.Bytes(), nil
}

// Uninstall implements Service.
func (s systemd) Uninstall(ctx context.Context) error {
	// The guard stops by itself without profiles, but not at once. It fails if
	// the unit file is gone already, which is not a problem.
	_, _ = systemctl(ctx, "stop", guardUnitName)
	for _, name := range unitNames {
		if err := os.Remove(filepath.Join(s.paths.UnitDir(), name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", name, err)
		}
	}
	// Remove only the files and the empty directories that Install made.
	var made []string
	for _, name := range wrapped {
		made = append(made, filepath.Join(s.paths.WrapperDir(), name))
	}
	made = append(made, s.paths.WrapperDir(), s.paths.EmptyDir(), filepath.Dir(s.paths.EmptyDir()))
	for _, path := range made {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	if _, err := systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	// systemd keeps a failed instance in its list after the unit file is gone.
	// The command fails if there is none.
	_, _ = systemctl(ctx, "reset-failed", "multibird@*.service", "multibird-probe@*.service", guardUnitName)
	return nil
}

func instance(unit Unit) string {
	if unit.Probe {
		return "multibird-probe@" + unit.Profile + ".service"
	}
	return "multibird@" + unit.Profile + ".service"
}

// Start implements Service.
func (s systemd) Start(ctx context.Context, unit Unit) error {
	// A unit that failed, or that started often in a short time, needs this.
	// It fails for a unit that systemd has not loaded, which is not a problem.
	_, _ = systemctl(ctx, "reset-failed", instance(unit))
	_, err := systemctl(ctx, "start", instance(unit))
	return err
}

// Stop implements Service.
func (s systemd) Stop(ctx context.Context, unit Unit) error {
	if _, err := systemctl(ctx, "stop", instance(unit)); err != nil {
		// Without the unit file, there is nothing that can run.
		state, stateErr := s.State(ctx, unit)
		if stateErr == nil && state.Active == StateInactive {
			return nil
		}
		return err
	}
	return nil
}

// State implements Service. It also works without root.
func (s systemd) State(ctx context.Context, unit Unit) (UnitState, error) {
	out, err := systemctl(ctx, "show", instance(unit), "--property=ActiveState,UnitFileState,Result")
	if err != nil {
		return UnitState{}, err
	}
	return parseState(out), nil
}

func parseState(out string) UnitState {
	var state UnitState
	for line := range strings.Lines(out) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ActiveState":
			state.Active = ActiveState(value)
		case "UnitFileState":
			state.Enabled = value == "enabled"
		case "Result":
			state.Result = value
		}
	}
	return state
}

// StartGuard implements Service.
func (s systemd) StartGuard(ctx context.Context) error {
	_, err := systemctl(ctx, "start", guardUnitName)
	return err
}

// GuardState implements Service.
func (s systemd) GuardState(ctx context.Context) (UnitState, error) {
	out, err := systemctl(ctx, "show", guardUnitName, "--property=ActiveState,UnitFileState,Result")
	if err != nil {
		return UnitState{}, err
	}
	return parseState(out), nil
}

// SetEnabled implements Service.
func (s systemd) SetEnabled(ctx context.Context, profile string, enabled bool) error {
	verb := "disable"
	if enabled {
		verb = "enable"
	}
	_, err := systemctl(ctx, verb, instance(Unit{Profile: profile}))
	return err
}

// Instances implements Service.
func (s systemd) Instances(ctx context.Context) ([]string, error) {
	out, err := systemctl(ctx, "list-units", "--all", "--plain", "--no-legend", "multibird@*.service", "multibird-probe@*.service")
	if err != nil {
		return nil, err
	}
	var units []string
	for line := range strings.Lines(out) {
		if fields := strings.Fields(line); len(fields) > 0 {
			units = append(units, fields[0])
		}
	}
	links, err := os.ReadDir(s.paths.WantsDir())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("list the units that start at boot: %w", err)
	}
	for _, link := range links {
		units = append(units, link.Name())
	}
	return instanceNames(units), nil
}

// instanceNames returns the profiles of the unit names of multibird.
func instanceNames(units []string) []string {
	var names []string
	for _, unit := range units {
		prefix, rest, ok := strings.Cut(unit, "@")
		name, isService := strings.CutSuffix(rest, ".service")
		if ok && isService && name != "" && (prefix == "multibird" || prefix == "multibird-probe") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// systemctl runs one systemctl command and returns its standard output.
func systemctl(ctx context.Context, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "systemctl", args...) //nolint:gosec // G204: the arguments are unit names that multibird checked
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	// Ctrl-C in the terminal must not stop systemctl: multibird decides what
	// to stop, and it uses systemctl for this.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), ctx.Err())
		}
		return "", fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// mkdirPublic makes a directory that all users can read, also with a strict
// umask.
func mkdirPublic(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if parent := filepath.Dir(dir); parent != dir {
		if err := mkdirPublic(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) { //nolint:gosec // G301: all users read this directory
		return fmt.Errorf("make directory: %w", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: see above
		return fmt.Errorf("make directory: %w", err)
	}
	return nil
}

// replaceFile writes a file that all users can read. A reader sees the old or
// the new content, not a part of it.
func replaceFile(path string, data []byte, mode fs.FileMode) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".multibird-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, f.Close(), os.Remove(f.Name()))
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
