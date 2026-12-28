package cli

import (
	"bytes"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// rootApp is a command line of root with two profiles in a temporary directory.
func rootApp(t *testing.T, terminal bool) (a *app, stdout, stderr *bytes.Buffer) {
	t.Helper()
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	a = newApp(stdout, stderr)
	a.root = t.TempDir()
	a.euid = func() int { return 0 }
	a.inputIsTerminal = func(io.Reader) bool { return terminal }
	store := registry.New(platform.NewPaths(a.root))
	reg := &registry.Registry{}
	for _, name := range []string{"home", "work"} {
		if _, err := reg.Add(name, ""); err != nil {
			t.Fatal(err)
		}
		if err := store.MarkLoggedIn(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	return a, stdout, stderr
}

// --purge deletes keys, so it needs an answer.
func TestPurgeNeedsAConfirmation(t *testing.T) {
	for _, tt := range []struct {
		name     string
		args     []string
		answer   string
		terminal bool
		message  string
	}{
		{name: "remove without a terminal", args: []string{"remove", "work", "--purge"}, message: "--yes"},
		{name: "remove, no", args: []string{"remove", "work", "--purge"}, answer: "n\n", terminal: true, message: "not confirmed"},
		{name: "remove, end of input", args: []string{"remove", "work", "--purge"}, terminal: true, message: "not confirmed"},
		{name: "uninstall without a terminal", args: []string{"uninstall", "--purge"}, message: "--yes"},
		{name: "uninstall, no", args: []string{"uninstall", "--purge", "--stop"}, answer: "no\n", terminal: true, message: "not confirmed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := platform.New(platform.NewPaths(t.TempDir())); err != nil {
				t.Skip(err)
			}
			a, _, stderr := rootApp(t, tt.terminal)
			root := a.command("v", tt.args)
			root.SetArgs(tt.args)
			root.SetIn(strings.NewReader(tt.answer))
			root.SetOut(a.stdout)
			root.SetErr(a.stderr)
			err := root.ExecuteContext(t.Context())
			if err == nil || !strings.Contains(err.Error(), tt.message) {
				t.Fatalf("error = %v, want %q: %s", err, tt.message, stderr)
			}
			paths := platform.NewPaths(a.root)
			reg, err := registry.New(paths).Load()
			if err != nil || len(reg.Profiles) != 2 {
				t.Errorf("registry = %v, %v", reg.Names(), err)
			}
			if _, err := os.Stat(paths.LoggedIn("work")); err != nil {
				t.Errorf("the state is gone: %v", err)
			}
		})
	}
}

func TestCompletion(t *testing.T) {
	complete := func(t *testing.T, a *app, stdout *bytes.Buffer, args ...string) []string {
		t.Helper()
		stdout.Reset()
		if code := a.execute(t.Context(), "v", append([]string{"__complete"}, args...)); code != 0 {
			t.Fatalf("%v: exit code %d", args, code)
		}
		var values []string
		for line := range strings.Lines(stdout.String()) {
			line = strings.TrimSpace(line)
			// The last line is the directive: 4 means no file names.
			if strings.HasPrefix(line, ":") {
				if line != ":4" {
					t.Errorf("%v: directive %s, want :4", args, line)
				}
				break
			}
			value, _, _ := strings.Cut(line, "\t")
			values = append(values, value)
		}
		return values
	}

	a, stdout, _ := rootApp(t, false)
	// The shell runs as a normal user: completion must not use sudo.
	a.euid = func() int { return 1000 }
	a.sudo = func([]string) error {
		t.Error("completion ran sudo")
		return nil
	}
	store := registry.New(platform.NewPaths(a.root))
	route := func(prefix, id string) collision.Claim {
		return collision.Claim{Kind: collision.KindRouted, Profile: "work", Prefix: netip.MustParsePrefix(prefix), RouteID: id}
	}
	if err := store.SaveSnapshot(registry.NewNetworks("work", []collision.Claim{
		{Kind: collision.KindOverlay, Profile: "work", Prefix: netip.MustParsePrefix("100.71.0.0/16")},
		route("10.1.0.0/16", "lab"), route("10.2.0.0/16", "office"), route("10.3.0.1/32", "lab"),
	})); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		args, want []string
	}{
		{[]string{"up", ""}, []string{"home", "work"}},
		{[]string{"up", "home", ""}, []string{"work"}},
		{[]string{"down", ""}, []string{"home", "work"}},
		{[]string{"status", ""}, []string{"home", "work"}},
		{[]string{"status", "home", ""}, nil},
		{[]string{"remove", ""}, []string{"home", "work"}},
		{[]string{"set", ""}, []string{"home", "work"}},
		{[]string{"up", "work", "--skip-route", ""}, []string{"lab", "office"}},
		{[]string{"up", "home", "--skip-route", ""}, nil},
		{[]string{"add", ""}, nil},
		{[]string{"import", ""}, nil},
	} {
		if got := complete(t, a, stdout, tt.args...); !slices.Equal(got, tt.want) {
			t.Errorf("%v: %q, want %q", tt.args, got, tt.want)
		}
	}

	for _, shell := range []string{"bash", "zsh", "fish"} {
		stdout.Reset()
		if code := a.execute(t.Context(), "v", []string{"completion", shell}); code != 0 || !strings.Contains(stdout.String(), "multibird") {
			t.Errorf("completion %s: exit code %d, %d bytes", shell, code, stdout.Len())
		}
	}
}

// The line of list names both sides of the collision.
func TestWhyNotStarted(t *testing.T) {
	reason := "network collision\na      routes 1\nWARN   10.0.0.0/8  x\nBLOCK  192.168.71.0/24  a route \"lan\"\n       192.168.71.0/24  local LAN lan0\nBLOCK  other"
	want := "network collision: BLOCK 192.168.71.0/24 a route \"lan\", with 192.168.71.0/24 local LAN lan0"
	if got := whyNotStarted(reason); got != want {
		t.Errorf("whyNotStarted() = %q, want %q", got, want)
	}
	if got := whyNotStarted("there is no snapshot"); got != "there is no snapshot" {
		t.Errorf("whyNotStarted() = %q", got)
	}
}

// Each command and each flag has a help text.
func TestHelpIsComplete(t *testing.T) {
	a, stdout, _ := rootApp(t, false)
	if code := a.execute(t.Context(), "v", []string{"help"}); code != 0 {
		t.Fatal(code)
	}
	for _, name := range []string{
		"install", "uninstall", "add", "import", "set", "remove", "up", "down", "check",
		"list", "status", "exec", "doctor", "completion",
	} {
		if !strings.Contains(stdout.String(), "\n  "+name) {
			t.Errorf("help does not list %s", name)
		}
	}
	for _, hidden := range []string{"gate", "release"} {
		if strings.Contains(stdout.String(), "\n  "+hidden) {
			t.Errorf("help lists %s", hidden)
		}
	}
}
