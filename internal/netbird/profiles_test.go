package netbird

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	got, err := ParseConfig([]byte(`{"Name": "w", "PrivateKey": "k", "DisableAutoConnect": true,
		"ManagementURL": {"Scheme": "https", "Host": "nb.test:443", "Path": "/mgmt"}}`))
	want := Config{Name: "w", PrivateKey: "k", ManagementURL: "https://nb.test:443/mgmt", DisableAutoConnect: true}
	if err != nil || got != want {
		t.Errorf("ParseConfig() = %+v, %v", got, err)
	}
	if got, err := ParseConfig([]byte(`{"ManagementURL": null}`)); err != nil || got.ManagementURL != "" {
		t.Errorf("without a URL: %+v, %v", got, err)
	}
}

func TestRewriteConfig(t *testing.T) {
	// NetBird reads keys without a difference between cases, so no old value
	// may stay.
	got, err := RewriteConfig([]byte(`{"wgiface": "wt0", "WgPort": 51820,
		"Future": {"n": 12345678901234567890, "f": 1.0, "s": "a<b"}, "Null": null}`), "wt-x", 51831)
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(got, &values); err != nil {
		t.Fatal(err)
	}
	if len(values) != 4 || string(values["WgIface"]) != `"wt-x"` || string(values["WgPort"]) != "51831" || string(values["Null"]) != "null" {
		t.Errorf("RewriteConfig() =\n%s", got)
	}
	for _, part := range []string{"12345678901234567890", "1.0", `"a<b"`} {
		if !strings.Contains(string(values["Future"]), part) {
			t.Errorf("the value %s changed:\n%s", part, got)
		}
	}
	for _, data := range []string{"", "null", "[]", "{"} {
		if _, err := RewriteConfig([]byte(data), "wt-x", 1); err == nil {
			t.Errorf("RewriteConfig(%q) = nil error", data)
		}
	}
}

func TestStoredProfiles(t *testing.T) {
	dir := t.TempDir()
	if got, err := StoredProfiles(filepath.Join(dir, "none")); err != nil || got != nil {
		t.Errorf("without a state directory: %v, %v", got, err)
	}
	const id = "0123456789abcdef0123456789abcdef"
	for path, content := range map[string]string{
		"default.json":                      `{"Name": ""}`,
		"state.json":                        `{}`,
		"active_profile.json":               `{"name": "` + id + `"}`,
		"profiles.v1/" + id + ".json":       `{"Name": "work\u001b[2J"}`,
		"profiles.v1/" + id + ".state.json": `{}`,
		"profiles.v1/broken.json":           `{`,
		"alice/home.json":                   `{"Name": "home"}`,
		"alice/notes.txt":                   `x`,
	} {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	profiles, err := StoredProfiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range profiles {
		// String is for messages, so it has no control characters.
		got = append(got, p.String())
	}
	slices.Sort(got)
	want := []string{"default (ID default)", "home (ID home)", "work?[2J (ID 01234567)"}
	if !slices.Equal(got, want) {
		t.Errorf("StoredProfiles() = %q, want %q", got, want)
	}
	if active, err := ActiveProfile(dir); err != nil || active != id {
		t.Errorf("ActiveProfile() = %q, %v", active, err)
	}
	if active, err := ActiveProfile(filepath.Join(dir, "none")); err != nil || active != DefaultProfile {
		t.Errorf("without the file: %q, %v", active, err)
	}
}

func TestFindProfile(t *testing.T) {
	profiles := []StoredProfile{
		{ID: "default", Name: "default"},
		{ID: "abc111", Name: "work"},
		{ID: "abc222", Name: "home"},
		{ID: "fff000", Name: "home"},
	}
	for handle, want := range map[string]string{
		"default": "default", "work": "abc111", "abc2": "abc222", "fff000": "fff000",
	} {
		if got, err := FindProfile(profiles, handle); err != nil || got.ID != want {
			t.Errorf("FindProfile(%q) = %+v, %v, want %s", handle, got, err, want)
		}
	}
	for handle, message := range map[string]string{
		"home": "not one profile", "abc": "not one profile", "": "there are", "zzz": "there are",
	} {
		if _, err := FindProfile(profiles, handle); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("FindProfile(%q) = %v, want %q", handle, err, message)
		}
	}
	if _, err := FindProfile(nil, "x"); err == nil || !strings.Contains(err.Error(), "no NetBird profile") {
		t.Errorf("without profiles: %v", err)
	}
}

func TestUntested(t *testing.T) {
	for v, want := range map[string]bool{
		"0.85.2": false, "0.86.0": false, "0.86.1": true, "v1.0.0": true, "development": false,
	} {
		if Untested(v) != want {
			t.Errorf("Untested(%q) = %v", v, !want)
		}
	}
}
