package lifecycle

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

const (
	workID = "0123456789abcdef0123456789abcdef"
	secret = "SECRET-PRIVATE-KEY"
)

// netbirdConfig is a profile file as NetBird writes it, with a value that
// multibird does not know and a number that a float cannot keep.
func netbirdConfig(key string) string {
	return `{
    "Name": "work",
    "PrivateKey": "` + key + `",
    "ManagementURL": {"Scheme": "https", "Host": "nb.example.com:443", "Path": ""},
    "WgIface": "wt0",
    "WgPort": 51820,
    "DisableAutoConnect": false,
    "FutureSetting": {"big": 9007199254740993, "text": "<&>"}
}`
}

func (w *world) normalFile(path, content string) {
	w.t.Helper()
	full := filepath.Join(w.paths.NormalStateDir(), path)
	if err := registry.WriteFile(full, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// tree returns all files below dir with their content.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test
		files[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestImport(t *testing.T) {
	w := newWorld(t)
	w.normalFile("default.json", netbirdConfig("other-key"))
	w.normalFile("profiles.v1/"+workID+".json", netbirdConfig(secret))
	w.normalFile("profiles.v1/"+workID+".state.json", `{}`)
	w.normalFile("active_profile.json", `{"name": "default", "username": ""}`)
	w.normal = platform.UnitState{Active: platform.StateActive, Enabled: true}
	before := tree(t, w.paths.NormalStateDir())

	// The short ID, as "netbird profile list --show-id" prints it. The source
	// is not the active profile, so a running service does not matter.
	res, err := w.m.Import(t.Context(), workID[:8], "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Profile.Name != "work" || res.Profile.ManagementURL != "https://nb.example.com:443" || res.Source.ID != workID {
		t.Errorf("result = %+v", res)
	}

	path := filepath.Join(w.paths.ProfileDir("work"), "default.json")
	got, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(got, &values); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"WgIface": `"wt-work"`, "WgPort": "51832", "PrivateKey": `"` + secret + `"`, "Name": `"work"`,
	} {
		if string(values[key]) != want {
			t.Errorf("%s = %s, want %s", key, values[key], want)
		}
	}
	if s := string(got); !strings.Contains(s, "9007199254740993") || !strings.Contains(s, `"<&>"`) {
		t.Errorf("an unknown value changed:\n%s", s)
	}
	if m := mode(t, path); m != 0o600 {
		t.Errorf("mode of the profile file = %o", m)
	}
	if m := mode(t, w.paths.ProfileDir("work")); m != 0o700 {
		t.Errorf("mode of the state directory = %o", m)
	}
	if after := tree(t, w.paths.NormalStateDir()); len(after) != len(before) {
		t.Errorf("files of the normal service: %v", after)
	} else {
		for file, content := range before {
			if after[file] != content {
				t.Errorf("the import changed %s", file)
			}
		}
	}
	if ok, err := w.m.Store.LoggedIn("work"); err != nil || !ok {
		t.Errorf("LoggedIn = %v, %v", ok, err)
	}

	// The same identity a second time.
	_, err = w.m.Import(t.Context(), workID, "work2")
	if err == nil || !strings.Contains(err.Error(), "already the profile work") {
		t.Errorf("second import = %v", err)
	}
}

func TestImportRefusals(t *testing.T) {
	active := platform.UnitState{Active: platform.StateActive}
	enabled := platform.UnitState{Active: platform.StateInactive, Enabled: true}
	stopped := platform.UnitState{Active: platform.StateInactive}
	tests := []struct {
		name, handle, as, config string
		normal                   platform.UnitState
		want                     string
	}{
		{name: "active and running", handle: "default", as: "x", normal: active, want: "which runs"},
		// The daemon connects its active profile at boot.
		{name: "active and starts at boot", handle: "default", as: "x", normal: enabled, want: "starts at boot"},
		{name: "reserved name", handle: "default", normal: stopped, want: "name"},
		{name: "name in use", handle: "default", as: "a", normal: stopped, want: "exists"},
		{name: "unknown profile", handle: "nope", as: "x", normal: stopped, want: "there are"},
		{
			name: "no auto connect", handle: "default", as: "x", normal: stopped, want: "does not connect by itself",
			config: strings.Replace(netbirdConfig(secret), `"DisableAutoConnect": false`, `"DisableAutoConnect": true`, 1),
		},
		{name: "no key", handle: "default", as: "x", normal: stopped, want: "no key", config: netbirdConfig("")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			if tt.config == "" {
				tt.config = netbirdConfig(secret)
			}
			w.normalFile("default.json", strings.Replace(tt.config, `"Name": "work"`, `"Name": "default"`, 1))
			w.normal = tt.normal
			_, err := w.m.Import(t.Context(), tt.handle, tt.as)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Import() = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Error("the message has the private key")
			}
			reg, err := w.m.Store.Load()
			if err != nil {
				t.Fatal(err)
			}
			if len(reg.Profiles) != 2 {
				t.Errorf("profiles = %v", reg.Names())
			}
		})
	}
}

func TestImportOfTheActiveProfileOfADisabledService(t *testing.T) {
	w := newWorld(t)
	// The layout of an older NetBird has a directory for each user.
	w.normalFile("alice/home.json", netbirdConfig(secret))
	w.normalFile("active_profile.json", `{"name": "home", "username": "alice"}`)
	// The active profile is this one, but the service is stopped and disabled.
	res, err := w.m.Import(t.Context(), "work", "home")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source.ID != "home" {
		t.Errorf("source = %+v", res.Source)
	}
}

func TestAddAfterRemove(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	if _, err := w.m.Down(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(w.paths.ProfileDir("a"), "default.json")
	if err := registry.WriteFile(config, []byte(netbirdConfig(secret)), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := w.m.Remove(t.Context(), "a", false)
	if err != nil || res.StateKept != w.paths.ProfileDir("a") {
		t.Fatalf("Remove() = %+v, %v", res, err)
	}

	_, err = w.m.Add(t.Context(), "a", AddOptions{})
	if err == nil || !strings.Contains(err.Error(), "--reuse-state") || !strings.Contains(err.Error(), "--purge") {
		t.Fatalf("Add() over old state = %v", err)
	}
	if _, err := w.m.Add(t.Context(), "a", AddOptions{ReuseState: true, ManagementURL: "https://other.test"}); err == nil {
		t.Error("the old identity went to another server")
	}
	p, err := w.m.Add(t.Context(), "a", AddOptions{ReuseState: true, ManagementURL: "https://NB.example.com"})
	if err != nil || p.ManagementURL != "https://nb.example.com:443" {
		t.Errorf("Add(reuse) = %+v, %v", p, err)
	}
	if _, err := w.m.Add(t.Context(), "new", AddOptions{ReuseState: true}); err == nil {
		t.Error("--reuse-state without state")
	}
}

func TestRemove(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	w.mustUp("b")
	if err := w.m.Enable(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	other := tree(t, w.paths.ProfileDir("b"))

	res, err := w.m.Remove(t.Context(), "a", true)
	if err != nil || !res.Registered || !res.WasRunning || res.StateKept != "" {
		t.Fatalf("Remove() = %+v, %v", res, err)
	}
	w.assertNothingRuns("a")
	if w.enabled["a"] {
		t.Error("the removed profile starts at boot")
	}
	for _, path := range []string{w.paths.ProfileDir("a"), w.paths.Snapshot("a"), w.paths.Rejection("a")} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v, want gone", path, err)
		}
	}
	reg, err := w.m.Store.Load()
	if err != nil || !slices.Equal(reg.Names(), []string{"b"}) {
		t.Errorf("registry = %v, %v", reg.Names(), err)
	}
	if got := tree(t, w.paths.ProfileDir("b")); len(got) != len(other) {
		t.Errorf("state of b = %v, want %v", got, other)
	}
	if _, err := w.m.Store.Snapshot("b"); err != nil {
		t.Errorf("snapshot of b: %v", err)
	}
	if _, err := w.m.Remove(t.Context(), "a", true); !errors.Is(err, registry.ErrNotFound) {
		t.Errorf("second Remove() = %v", err)
	}
	// A name must not leave the directory of the profiles.
	for _, name := range []string{"..", "../profiles", "a/../b"} {
		if _, err := w.m.Remove(t.Context(), name, true); err == nil {
			t.Errorf("Remove(%q) = nil", name)
		}
	}
}

func TestPurgeDoesNotFollowSymlinks(t *testing.T) {
	w := newWorld(t)
	victim := t.TempDir()
	if err := os.WriteFile(filepath.Join(victim, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A link inside of the state goes away, not its target.
	dir := w.paths.ProfileDir("b")
	if err := os.Symlink(victim, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.Remove(t.Context(), "b", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(victim, "keep")); err != nil {
		t.Errorf("the target of a link inside of the state: %v", err)
	}

	// The state directory itself is a link: nothing changes.
	dir = w.paths.ProfileDir("a")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.Remove(t.Context(), "a", true); err == nil {
		t.Error("Remove() of a state that is a link = nil")
	}
	if _, err := os.Stat(filepath.Join(victim, "keep")); err != nil {
		t.Errorf("the target of the link: %v", err)
	}
	if _, _, err := w.m.profile("a"); err != nil {
		t.Errorf("the refused remove changed the registry: %v", err)
	}
}

func TestSet(t *testing.T) {
	w := newWorld(t)
	config := filepath.Join(w.paths.ProfileDir("a"), "default.json")
	url := "https://new.test"
	// A failed login leaves the configuration of the daemon.
	if err := registry.WriteFile(config, []byte(netbirdConfig(secret)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.m.Set(t.Context(), "a", SetOptions{ManagementURL: &url, SetupKey: []byte("NEW\n")}); err != nil {
		t.Fatal(err)
	}
	_, p, err := w.m.profile("a")
	if err != nil || p.ManagementURL != url {
		t.Errorf("profile = %+v, %v", p, err)
	}
	// Nothing of the old server or of its identity is left.
	if c := w.netbirdProfile("a"); c["PrivateKey"] != nil || server(c) != "https://new.test:443" {
		t.Errorf("the configuration after the change of the server = %v", c)
	}
	if key, err := os.ReadFile(w.paths.SetupKey("a")); err != nil || string(key) != "NEW\n" {
		t.Errorf("setup key = %q, %v", key, err)
	}

	w.mustUp("a")
	if err := w.m.Set(t.Context(), "a", SetOptions{SetupKey: []byte("X\n")}); err == nil {
		t.Error("Set() of a running profile = nil")
	}
	if _, err := w.m.Down(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	other := "https://other.test"
	if err := w.m.Set(t.Context(), "a", SetOptions{ManagementURL: &other}); err == nil {
		t.Error("the server of a profile with a login changed")
	}
	if err := w.m.Set(t.Context(), "a", SetOptions{SetupKey: []byte("Y\n")}); err != nil {
		t.Errorf("a new setup key after a login: %v", err)
	}
}

func TestUninstall(t *testing.T) {
	w := newWorld(t)
	w.mustUp("a")
	w.mustUp("b")
	if _, err := w.m.Down(t.Context(), "b"); err != nil {
		t.Fatal(err)
	}
	if err := w.m.Enable(t.Context(), "b"); err != nil {
		t.Fatal(err)
	}
	w.calls = nil

	_, err := w.m.Uninstall(t.Context(), UninstallOptions{})
	if err == nil || !strings.Contains(err.Error(), "a") || !strings.Contains(err.Error(), "--stop") {
		t.Fatalf("Uninstall() while a runs = %v", err)
	}
	if len(w.calls) != 0 || !w.enabled["b"] {
		t.Fatalf("the refused uninstall did %q", w.calls)
	}

	stopped, err := w.m.Uninstall(t.Context(), UninstallOptions{Stop: true})
	if err != nil || !slices.Equal(stopped, []string{"a"}) {
		t.Fatalf("Uninstall(stop) = %v, %v", stopped, err)
	}
	w.assertNothingRuns("a")
	if w.enabled["b"] {
		t.Error("b still starts at boot")
	}
	if last := w.calls[len(w.calls)-1]; last != "uninstall units" {
		t.Errorf("the units are not the last: %q", w.calls)
	}
	if _, err := os.Stat(w.paths.RunRoot()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("run directory: %v", err)
	}
	// The profiles and their state stay.
	for _, path := range []string{w.paths.Registry(), w.paths.Snapshot("a"), w.paths.ProfileDir("a")} {
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
	}

	if _, err := w.m.Uninstall(t.Context(), UninstallOptions{Purge: true}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{w.paths.ConfigDir(), w.paths.StateRoot()} {
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v, want gone", path, err)
		}
	}
}
