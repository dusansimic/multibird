package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// computer is a fake of the parts that doctor reads. It has no method that
// changes something: a call of one panics.
type computer struct {
	platform.Service
	platform.System

	running   map[string]bool
	instances []string
	dns       []platform.Problem
	normal    platform.UnitState
	problems  []platform.Problem
	chains    []platform.FilterChain
	leftovers []platform.Leftover
	ports     map[int]bool
	// guardStopped is true if the guard does not run beside a running profile.
	guardStopped bool
}

func (c *computer) GuardState(context.Context) (platform.UnitState, error) {
	if len(c.running) == 0 || c.guardStopped {
		return platform.UnitState{Active: platform.StateInactive}, nil
	}
	return platform.UnitState{Active: platform.StateActive}, nil
}

func (c *computer) State(_ context.Context, u platform.Unit) (platform.UnitState, error) {
	if !u.Probe && c.running[u.Profile] {
		return platform.UnitState{Active: platform.StateActive}, nil
	}
	return platform.UnitState{Active: platform.StateInactive}, nil
}

func (c *computer) Instances(context.Context) ([]string, error)       { return c.instances, nil }
func (c *computer) Check(context.Context) ([]platform.Problem, error) { return c.dns, nil }

func (c *computer) NormalService(context.Context) (platform.UnitState, error) {
	return c.normal, nil
}

func (c *computer) Installation(context.Context, string, string) ([]platform.Problem, []string, error) {
	return c.problems, nil, nil
}

func (c *computer) Leftovers(context.Context, []string) ([]platform.Leftover, error) {
	return c.leftovers, nil
}

func (c *computer) FilterChains(context.Context) ([]platform.FilterChain, error) {
	return c.chains, nil
}

func (c *computer) UDPPorts() (map[int]bool, error) { return c.ports, nil }

// newDoctor returns a computer with the profiles a and b, without problems.
func newDoctor(t *testing.T) (*computer, *Doctor) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the doctor reads Unix file modes, which Windows does not have")
	}
	paths := platform.NewPaths(t.TempDir())
	store := registry.New(paths)
	reg := &registry.Registry{}
	for _, name := range []string{"a", "b"} {
		if _, err := reg.Add(name, ""); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(paths.ProfileDir(name), "default.json"), `{"PrivateKey": "key-`+name+`"}`)
		if err := os.Chmod(paths.ProfileDir(name), 0o700); err != nil { //nolint:gosec // G302: a directory
			t.Fatal(err)
		}
	}
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	c := &computer{running: map[string]bool{}}
	return c, &Doctor{
		Paths: paths, Store: store, Service: c, DNS: c, System: c,
		Version: func(context.Context) (string, error) { return "0.85.2", nil },
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := registry.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// want checks that there is exactly one result of the check that is not ok,
// with this status and text.
func want(t *testing.T, results []Result, check string, status Status, part string) Result {
	t.Helper()
	var found []Result
	for _, r := range results {
		if r.Status != OK {
			found = append(found, r)
		}
	}
	if len(found) != 1 || found[0].Check != check || found[0].Status != status || !strings.Contains(found[0].Summary, part) {
		t.Fatalf("results = %+v, want one %s %s with %q", found, check, status, part)
	}
	return found[0]
}

func TestHealthy(t *testing.T) {
	c, d := newDoctor(t)
	c.running["a"] = true
	c.ports = map[int]bool{51830: true} // the port of the running a
	c.leftovers = []platform.Leftover{{Profile: "a", What: "interface wt-a"}}
	write(t, d.Paths.Claim("a"), `{}`)
	results := d.Run(t.Context())
	var checks []string
	for _, r := range results {
		if r.Status != OK {
			t.Errorf("%+v", r)
		}
		checks = append(checks, r.Check)
	}
	if want := []string{"netbird", "dns", "install", "profiles", "guard", "ports", "normal", "leftovers", "firewall"}; !slices.Equal(checks, want) {
		t.Errorf("checks = %v, want %v", checks, want)
	}
	if Failed(results) {
		t.Error("Failed() = true")
	}
}

func TestProblems(t *testing.T) {
	tests := []struct {
		name   string
		damage func(t *testing.T, c *computer, d *Doctor)
		check  string
		status Status
		part   string
	}{
		{"old NetBird", func(_ *testing.T, _ *computer, d *Doctor) {
			d.Version = func(context.Context) (string, error) { return "0.84.0", nil }
		}, "netbird", Fail, "too old"},
		{"new NetBird", func(_ *testing.T, _ *computer, d *Doctor) {
			d.Version = func(context.Context) (string, error) { return "0.87.0", nil }
		}, "netbird", Warn, "newer than"},
		{"no NetBird", func(_ *testing.T, _ *computer, d *Doctor) {
			d.Version = func(context.Context) (string, error) { return "", errors.New("no program") }
		}, "netbird", Fail, "no program"},
		{"DNS", func(_ *testing.T, c *computer, _ *Doctor) {
			c.dns = []platform.Problem{{Summary: "resolved is off"}}
		}, "dns", Fail, "resolved is off"},
		{"installed file differs", func(_ *testing.T, c *computer, _ *Doctor) {
			c.problems = []platform.Problem{{Summary: "old unit"}}
		}, "install", Warn, "old unit"},
		{"other can read the state", func(t *testing.T, _ *computer, d *Doctor) {
			if err := os.Chmod(d.Paths.ProfileDir("a"), 0o755); err != nil { //nolint:gosec // G302: the problem
				t.Fatal(err)
			}
		}, "profiles", Fail, "other users can read"},
		{"same key", func(t *testing.T, _ *computer, d *Doctor) {
			write(t, filepath.Join(d.Paths.ProfileDir("b"), "default.json"), `{"PrivateKey": "key-a"}`)
		}, "profiles", Fail, "same key"},
		{"state of a removed profile", func(t *testing.T, _ *computer, d *Doctor) {
			write(t, filepath.Join(d.Paths.ProfileDir("gone"), "default.json"), `{"PrivateKey": "key-gone"}`)
		}, "profiles", Warn, "removed profile gone"},
		{"unit of an unknown profile", func(_ *testing.T, c *computer, _ *Doctor) {
			c.instances = []string{"a", "gone"}
		}, "profiles", Warn, "unknown profile gone"},
		{"guard does not run", func(_ *testing.T, c *computer, _ *Doctor) {
			c.running["a"], c.guardStopped = true, true
		}, "guard", Warn, "the guard does not"},
		{"damaged memory of the guard", func(t *testing.T, _ *computer, d *Doctor) {
			write(t, d.Paths.GuardMemory("a")+".damaged", "{")
		}, "guard", Warn, "could not read its memory"},
		{"port in use", func(_ *testing.T, c *computer, _ *Doctor) {
			c.ports = map[int]bool{51831: true}
		}, "ports", Warn, "port 51831 of profile b"},
		{"key of the active normal profile", func(t *testing.T, c *computer, d *Doctor) {
			c.normal = platform.UnitState{Active: platform.StateInactive, Enabled: true}
			write(t, filepath.Join(d.Paths.NormalStateDir(), "default.json"), `{"PrivateKey": "key-b"}`)
		}, "normal", Fail, "profile b has the key"},
		{"interface of a stopped profile", func(_ *testing.T, c *computer, _ *Doctor) {
			c.leftovers = []platform.Leftover{{Profile: "a", What: "interface wt-a", Command: []string{"ip", "link", "delete", "wt-a"}}}
		}, "leftovers", Warn, "interface wt-a"},
		{"claim of a stopped profile", func(t *testing.T, _ *computer, d *Doctor) {
			write(t, d.Paths.Claim("a"), `{}`)
		}, "leftovers", Warn, "still reserves"},
		{"run directory of a stopped profile", func(t *testing.T, _ *computer, d *Doctor) {
			write(t, filepath.Join(d.Paths.RunDir("old"), "netbird.sock"), "")
		}, "leftovers", Warn, "run directory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, d := newDoctor(t)
			tt.damage(t, c, d)
			results := d.Run(t.Context())
			want(t, results, tt.check, tt.status, tt.part)
			if Failed(results) != (tt.status == Fail) {
				t.Errorf("Failed() = %v", Failed(results))
			}
			for _, r := range results {
				if strings.Contains(r.Summary+r.Fix, "key-") {
					t.Errorf("the report has a key: %+v", r)
				}
			}
		})
	}
}

func TestFirewall(t *testing.T) {
	const (
		input   = `sudo nft 'insert rule inet filter input iifname "wt-*" accept'`
		replies = `sudo nft 'insert rule inet filter input oifname "wt-*" ct state established,related accept'`
	)
	chain := func(hook string, drops bool, accepts, repliesTo []string) platform.FilterChain {
		return platform.FilterChain{
			Family: "inet", Table: "filter", Name: hook, Hook: hook,
			Drops: drops, Accepts: accepts, Replies: repliesTo,
		}
	}
	tests := []struct {
		name     string
		chains   []platform.FilterChain
		normal   bool
		commands []string
	}{
		{name: "nothing drops", chains: []platform.FilterChain{chain("input", false, nil, nil)}},
		{name: "input drops", chains: []platform.FilterChain{chain("input", true, nil, nil)}, commands: []string{input}},
		{name: "rule of one daemon", chains: []platform.FilterChain{chain("input", true, []string{"wt-a"}, nil)}, commands: []string{input}},
		{name: "rule for all", chains: []platform.FilterChain{chain("input", true, []string{"wt-*"}, nil)}},
		{name: "rule for each", chains: []platform.FilterChain{chain("input", true, []string{"wt-a", "wt-b"}, nil)}},
		{name: "forward", chains: []platform.FilterChain{chain("forward", true, nil, nil)}, commands: []string{
			`sudo nft 'insert rule inet filter forward iifname "wt-*" accept'`,
			strings.ReplaceAll(replies, "input", "forward"),
		}},
		{name: "forward covered", chains: []platform.FilterChain{chain("forward", true, []string{"wt-*"}, []string{"wt-*"})}},
		// The interface of the normal service is wt0.
		{
			name: "normal service", normal: true, chains: []platform.FilterChain{chain("input", true, []string{"wt-*"}, nil)},
			commands: []string{`sudo nft 'insert rule inet filter input iifname "wt*" accept'`},
		},
		{name: "normal service covered", normal: true, chains: []platform.FilterChain{chain("input", true, []string{"wt*"}, nil)}},
		{name: "iptables", chains: []platform.FilterChain{{Family: "ip", Table: "filter", Name: "INPUT", Hook: "input", Drops: true, Owner: platform.OwnerIptables}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, d := newDoctor(t)
			c.chains = tt.chains
			if tt.normal {
				c.normal = platform.UnitState{Active: platform.StateActive}
			}
			var commands []string
			status := OK
			for _, r := range d.Run(t.Context()) {
				if r.Check == "firewall" {
					commands = append(commands, r.Commands...)
					if r.Status != OK {
						status = r.Status
					}
				}
			}
			wantStatus := OK
			if tt.commands != nil {
				wantStatus = Warn
			}
			if status != wantStatus || !slices.Equal(commands, tt.commands) {
				t.Errorf("%s %q, want %s %q", status, commands, wantStatus, tt.commands)
			}
		})
	}
}

// With one daemon, NetBird adds its rule itself.
func TestFirewallWithOneProfile(t *testing.T) {
	c, d := newDoctor(t)
	reg, err := d.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Remove("b"); err != nil {
		t.Fatal(err)
	}
	if err := d.Store.Save(reg); err != nil {
		t.Fatal(err)
	}
	c.chains = []platform.FilterChain{{Family: "inet", Table: "filter", Name: "input", Hook: "input", Drops: true}}
	results := d.firewall(t.Context(), facts{profiles: reg.Profiles})
	if len(results) != 1 || results[0].Status != OK {
		t.Errorf("results = %+v", results)
	}
}
