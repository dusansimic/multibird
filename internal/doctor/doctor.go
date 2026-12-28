// Package doctor finds problems of the computer and of the installation. It
// reads only, and it changes nothing.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// Status is the result of one check.
type Status string

// The results. Only Fail means that multibird does not work correctly.
const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
)

// Result is one line of the report.
type Result struct {
	Check   string `json:"check"`
	Status  Status `json:"status"`
	Summary string `json:"summary"`
	// Fix tells the user what to do.
	Fix string `json:"fix,omitempty"`
	// Commands are the exact commands of the fix.
	Commands []string `json:"commands,omitempty"`
}

// Doctor has what the checks read.
type Doctor struct {
	Paths   platform.Paths
	Store   *registry.Store
	Service platform.Service
	DNS     platform.DNS
	System  platform.System
	// Version returns the version of the NetBird program.
	Version func(ctx context.Context) (string, error)
	// NetBird is the NetBird program that install would write into the units.
	NetBird string
	// Self is this program. Empty skips the comparison with the installed one.
	Self string
}

// facts are what more than one check needs.
type facts struct {
	profiles []registry.Profile
	// runs has the profiles whose unit or probe runs.
	runs, busy map[string]bool
	// normal is true if the normal NetBird service runs or starts at boot.
	normal      bool
	normalState platform.UnitState
}

// Run does all checks.
func (d *Doctor) Run(ctx context.Context) []Result {
	var out []Result
	out = append(out, d.netbird(ctx)...)
	out = append(out, d.dns(ctx)...)
	out = append(out, d.installation(ctx)...)

	f, results := d.facts(ctx)
	out = append(out, results...)
	out = append(out, d.guard(ctx, f)...)
	out = append(out, d.ports(f)...)
	out = append(out, d.normalService(f)...)
	out = append(out, d.leftovers(ctx, f)...)
	return append(out, d.firewall(ctx, f)...)
}

// Failed reports whether a check failed.
func Failed(results []Result) bool {
	return slices.ContainsFunc(results, func(r Result) bool { return r.Status == Fail })
}

func cannot(check string, err error) []Result {
	return []Result{{Check: check, Status: Warn, Summary: "cannot check: " + err.Error()}}
}

func (d *Doctor) netbird(ctx context.Context) []Result {
	const check = "netbird"
	install := "install NetBird " + netbird.MinVersion + " or later"
	version, err := d.Version(ctx)
	switch {
	case err != nil:
		return []Result{{Check: check, Status: Fail, Summary: err.Error(), Fix: install}}
	case !netbird.Release(version):
		return []Result{{
			Check: check, Status: Warn,
			Summary: fmt.Sprintf("NetBird %q is not a release version, so it is not tested", version),
		}}
	case netbird.Supported(version) != nil:
		return []Result{{Check: check, Status: Fail, Summary: netbird.Supported(version).Error(), Fix: install}}
	case netbird.Untested(version):
		return []Result{{
			Check: check, Status: Warn,
			Summary: fmt.Sprintf("NetBird %s is newer than %s, the newest tested version. A change of NetBird can break the isolation of the daemons",
				version, netbird.NewestTestedVersion),
			Fix: "look for a newer multibird",
		}}
	}
	return []Result{{Check: check, Status: OK, Summary: "NetBird " + version}}
}

func (d *Doctor) dns(ctx context.Context) []Result {
	const check = "dns"
	problems, err := d.DNS.Check(ctx)
	if err != nil {
		return cannot(check, err)
	}
	var out []Result
	for _, p := range problems {
		out = append(out, Result{Check: check, Status: Fail, Summary: p.Summary, Fix: p.Fix})
	}
	if len(out) == 0 {
		out = append(out, Result{Check: check, Status: OK, Summary: "systemd-resolved runs and NetBird uses it"})
	}
	return out
}

func (d *Doctor) installation(ctx context.Context) []Result {
	const check = "install"
	problems, notes, err := d.System.Installation(ctx, d.NetBird, d.Self)
	if err != nil {
		return cannot(check, err)
	}
	var out []Result
	for _, p := range problems {
		status := Warn
		if p.Fatal {
			status = Fail
		}
		out = append(out, Result{Check: check, Status: status, Summary: p.Summary, Fix: p.Fix})
	}
	if len(out) == 0 {
		summary := strings.Join(append([]string{"the program, units, wrappers and directories are installed"}, notes...), ". ")
		out = append(out, Result{Check: check, Status: OK, Summary: summary})
	}
	return out
}

// facts reads the profiles and checks that the registry, the state directories
// and the units agree.
func (d *Doctor) facts(ctx context.Context) (facts, []Result) {
	const check = "profiles"
	f := facts{runs: map[string]bool{}, busy: map[string]bool{}}
	var out []Result

	state, err := d.System.NormalService(ctx)
	if err != nil {
		out = append(out, cannot("normal", err)...)
	}
	f.normalState = state
	f.normal = isRunning(state) || state.Enabled

	reg, err := d.Store.Load()
	if err != nil {
		return f, append(out, Result{Check: check, Status: Fail, Summary: err.Error(), Fix: "repair or remove " + d.Paths.Registry()})
	}
	f.profiles = reg.Profiles

	problem := func(status Status, summary, fix string) {
		out = append(out, Result{Check: check, Status: status, Summary: summary, Fix: fix})
	}
	keys := map[string]string{}
	for _, p := range reg.Profiles {
		for _, probe := range []bool{false, true} {
			state, err := d.Service.State(ctx, platform.Unit{Profile: p.Name, Probe: probe})
			if err != nil {
				out = append(out, cannot(check, err)...)
				continue
			}
			if isRunning(state) {
				f.busy[p.Name] = true
				f.runs[p.Name] = f.runs[p.Name] || !probe
			}
		}

		dir := d.Paths.ProfileDir(p.Name)
		info, err := os.Lstat(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			problem(Warn, fmt.Sprintf("profile %s has no state directory: its next start makes a new identity", p.Name),
				fmt.Sprintf("sudo multibird remove %s, then add it again", p.Name))
			continue
		case err != nil:
			out = append(out, cannot(check, err)...)
			continue
		case !info.IsDir():
			problem(Fail, dir+" is not a directory", "move it away and add the profile again")
			continue
		case info.Mode().Perm()&0o077 != 0:
			problem(Fail, fmt.Sprintf("other users can read %s, which has the private key", dir), "sudo chmod 700 "+dir)
		}
		if key := d.key(p.Name); key != "" {
			if other, ok := keys[key]; ok {
				problem(Fail, fmt.Sprintf("the profiles %s and %s have the same key", other, p.Name),
					fmt.Sprintf("sudo multibird remove %s --purge", p.Name))
			}
			keys[key] = p.Name
		}
	}
	d.orphans(ctx, reg, problem)

	if len(out) == 0 {
		summary := fmt.Sprintf("%d profiles, the registry and the state agree", len(reg.Profiles))
		out = append(out, Result{Check: check, Status: OK, Summary: summary})
	}
	return f, out
}

// orphans finds state and units of profiles that are not registered.
func (d *Doctor) orphans(ctx context.Context, reg *registry.Registry, problem func(Status, string, string)) {
	known := func(name string) bool { _, err := reg.Get(name); return err == nil }

	states, err := d.Store.StateNames()
	if err != nil {
		problem(Warn, "cannot list the state directories: "+err.Error(), "")
	}
	for _, name := range states {
		if !known(name) {
			problem(Warn, fmt.Sprintf("the state of the removed profile %s, with its key, is at %s", name, d.Paths.ProfileDir(name)),
				fmt.Sprintf("sudo multibird remove %s --purge", name))
		}
	}
	snapshots, err := d.Store.SnapshotNames()
	if err != nil {
		problem(Warn, "cannot list the snapshots: "+err.Error(), "")
	}
	for _, name := range snapshots {
		if !known(name) && registry.ValidateName(name) == nil {
			problem(Warn, "a snapshot of the unknown profile "+name+" is left", "sudo rm "+d.Paths.Snapshot(name))
		}
	}
	instances, err := d.Service.Instances(ctx)
	if err != nil {
		problem(Warn, "cannot list the units: "+err.Error(), "")
	}
	for _, name := range instances {
		if !known(name) {
			problem(Warn, "systemd has a unit of the unknown profile "+name,
				fmt.Sprintf("sudo systemctl disable --now 'multibird@%s'; sudo systemctl reset-failed", name))
		}
	}
}

// key returns the private key of a profile, or an empty string. It is only
// compared, never written.
func (d *Doctor) key(name string) string {
	data, err := os.ReadFile(filepath.Join(d.Paths.ProfileDir(name), "default.json"))
	if err != nil {
		return ""
	}
	c, err := netbird.ParseConfig(data)
	if err != nil {
		return ""
	}
	return c.PrivateKey
}

func isRunning(s platform.UnitState) bool {
	return s.Active == platform.StateActive || s.Active == platform.StateActivating
}

// guard checks that the guard runs while a profile runs, and that it can read
// its memory.
func (d *Doctor) guard(ctx context.Context, f facts) []Result {
	const check = "guard"
	var out []Result
	for _, p := range f.profiles {
		if _, err := d.Store.GuardMemory(p.Name); err != nil {
			out = append(out, Result{Check: check, Status: Warn, Summary: err.Error(), Fix: "look at the routes with multibird status " + p.Name})
		}
		damaged := d.Paths.GuardMemory(p.Name) + ".damaged"
		if _, err := os.Stat(damaged); err == nil {
			out = append(out, Result{
				Check: check, Status: Warn,
				Summary: "the guard could not read its memory of profile " + p.Name + ", which is now at " + damaged,
				Fix: fmt.Sprintf("use skipped routes again with sudo multibird up %s --use-route <id>, then sudo rm %s",
					p.Name, damaged),
			})
		}
	}

	state, err := d.Service.GuardState(ctx)
	if err != nil {
		return append(out, cannot(check, err)...)
	}
	switch {
	case len(f.runs) > 0 && !isRunning(state):
		out = append(out, Result{
			Check: check, Status: Warn,
			Summary: "profiles run, but the guard does not: a route that collides later stays",
			Fix:     "sudo systemctl start multibird-guard, then look at journalctl -u multibird-guard",
		})
	case len(out) == 0 && isRunning(state):
		out = append(out, Result{Check: check, Status: OK, Summary: "the guard watches the running profiles"})
	case len(out) == 0:
		out = append(out, Result{Check: check, Status: OK, Summary: "no profile runs, so the guard does not run"})
	}
	return out
}

func (d *Doctor) ports(f facts) []Result {
	const check = "ports"
	used, err := d.System.UDPPorts()
	if err != nil {
		return cannot(check, err)
	}
	var out []Result
	for _, p := range f.profiles {
		// A running profile uses its port itself.
		if !f.busy[p.Name] && used[p.Port()] {
			out = append(out, Result{
				Check: check, Status: Warn,
				Summary: fmt.Sprintf("another program uses UDP port %d of profile %s", p.Port(), p.Name),
				Fix:     fmt.Sprintf("find it with sudo ss -ulpn 'sport = :%d', and stop it", p.Port()),
			})
		}
	}
	if len(out) == 0 {
		out = append(out, Result{Check: check, Status: OK, Summary: "the UDP ports of the stopped profiles are free"})
	}
	return out
}

func (d *Doctor) normalService(f facts) []Result {
	const check = "normal"
	dir := d.Paths.NormalStateDir()
	profiles, err := netbird.StoredProfiles(dir)
	if err != nil {
		return cannot(check, err)
	}
	if !f.normal && len(profiles) == 0 {
		return []Result{{Check: check, Status: OK, Summary: "there is no normal NetBird service"}}
	}
	active, err := netbird.ActiveProfile(dir)
	if err != nil {
		return cannot(check, err)
	}
	i := slices.IndexFunc(profiles, func(p netbird.StoredProfile) bool { return p.ID == active })
	var activeKey string
	if i >= 0 {
		if data, err := os.ReadFile(profiles[i].Path); err == nil {
			if c, err := netbird.ParseConfig(data); err == nil {
				activeKey = c.PrivateKey
			}
		}
	}

	var out []Result
	for _, p := range f.profiles {
		if activeKey == "" || d.key(p.Name) != activeKey {
			continue
		}
		status := Warn
		if f.normal {
			status = Fail
		}
		out = append(out, Result{
			Check: check, Status: status,
			Summary: fmt.Sprintf("profile %s has the key of %s, the active profile of the normal NetBird service: two clients cannot use one key", p.Name, profiles[i]),
			Fix:     "select another profile there (netbird profile select <other>), or sudo systemctl disable --now netbird",
		})
	}
	if len(out) > 0 {
		return out
	}

	state := "stopped"
	if isRunning(f.normalState) {
		state = "running"
	}
	if f.normalState.Enabled {
		state += ", starts at boot"
	}
	return []Result{{Check: check, Status: OK, Summary: "the normal NetBird service is " + state + ". multibird does not change it"}}
}

func (d *Doctor) leftovers(ctx context.Context, f facts) []Result {
	const check = "leftovers"
	var out []Result
	warn := func(summary, fix string, commands ...string) {
		out = append(out, Result{Check: check, Status: Warn, Summary: summary, Fix: fix, Commands: commands})
	}

	found, err := d.System.Leftovers(ctx, nil)
	if err != nil {
		out = append(out, cannot(check, err)...)
	}
	for _, l := range found {
		if f.runs[l.Profile] {
			continue
		}
		warn(fmt.Sprintf("the %s has no running profile %s", l.What, l.Profile),
			"remove it if no other program made it", "sudo "+strings.Join(l.Command, " "))
	}

	claims, err := d.Store.ClaimNames()
	if err != nil {
		out = append(out, cannot(check, err)...)
	}
	for _, name := range claims {
		if !f.busy[name] && registry.ValidateName(name) == nil {
			warn("the stopped profile "+name+" still reserves its networks", "remove the claim", "sudo rm "+d.Paths.Claim(name))
		}
	}

	dirs, err := os.ReadDir(d.Paths.RunRoot())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		out = append(out, cannot(check, err)...)
	}
	for _, dir := range dirs {
		name := dir.Name()
		if dir.IsDir() && registry.ValidateName(name) == nil && !f.busy[name] {
			path := d.Paths.RunDir(name)
			warn("the run directory "+path+" has no running profile", "remove it", "sudo rm -r "+path)
		}
	}
	if len(out) == 0 {
		out = append(out, Result{Check: check, Status: OK, Summary: "no interface, table, rule or file of a stopped profile"})
	}
	return out
}
