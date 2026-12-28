package registry

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPurgeState(t *testing.T) {
	s, paths := store(t)
	victim := t.TempDir()
	keep := filepath.Join(victim, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if err := s.MarkLoggedIn(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(victim, filepath.Join(paths.ProfileDir("a"), "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, paths.ProfileDir("linked")); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"linked", "..", ".", "a/../b", ""} {
		if err := s.PurgeState(name); err == nil {
			t.Errorf("PurgeState(%q) = nil", name)
		}
	}
	if err := s.PurgeState("a"); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeState("none"); err != nil {
		t.Errorf("PurgeState of no state = %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("the target of a link: %v", err)
	}
	if _, err := os.Lstat(paths.ProfileDir("linked")); err != nil {
		t.Errorf("the link: %v", err)
	}
	if ok, err := s.HasState("a"); err != nil || ok {
		t.Errorf("state of a = %v, %v", ok, err)
	}
	if ok, err := s.LoggedIn("b"); err != nil || !ok {
		t.Errorf("LoggedIn(b) = %v, %v", ok, err)
	}
	if names, err := s.StateNames(); err != nil || !slices.Equal(names, []string{"b"}) {
		t.Errorf("StateNames() = %v, %v", names, err)
	}
}
