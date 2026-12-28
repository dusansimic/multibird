package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// The state directory of a profile has its private key. multibird deletes it
// only on request, and never anything outside of the directory of the profiles.

// HasState reports whether a profile has state, also one that is not in the
// registry. A NetBird profile without a key, which multibird writes before the
// first start, is not state. A symbolic link is an error: multibird does not make one, so it
// does not follow it and does not delete through it.
func (s *Store) HasState(profile string) (bool, error) {
	if err := ValidateName(profile); err != nil {
		return false, err
	}
	dir := s.paths.ProfileDir(profile)
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the state of profile %s: %w", profile, err)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%s is not a directory (a symbolic link or a file): multibird does not use and does not delete it", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Errorf("read the state of profile %s: %w", profile, err)
	}
	if len(entries) == 1 && entries[0].Type().IsRegular() && filepath.Join(dir, entries[0].Name()) == s.paths.Config(profile) {
		return s.hasKey(profile)
	}
	return len(entries) > 0, nil
}

// hasKey reports whether the NetBird profile of a profile has a private key. A
// file that cannot be read as one can have it.
func (s *Store) hasKey(profile string) (bool, error) {
	data, err := os.ReadFile(s.paths.Config(profile))
	if err != nil {
		return false, fmt.Errorf("read the state of profile %s: %w", profile, err)
	}
	var config struct{ PrivateKey string }
	read := json.Unmarshal(data, &config) == nil
	return !read || config.PrivateKey != "", nil
}

// StateNames returns the names that have a state directory with content.
func (s *Store) StateNames() ([]string, error) {
	entries, err := os.ReadDir(s.paths.ProfilesDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() || ValidateName(e.Name()) != nil {
			continue
		}
		ok, err := s.HasState(e.Name())
		if err != nil {
			return nil, err
		}
		if ok {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

// PurgeState deletes the state directory of a profile.
func (s *Store) PurgeState(profile string) (err error) {
	// This refuses a symbolic link and a name that leaves the directory.
	if _, err := s.HasState(profile); err != nil {
		return err
	}
	// The routes that the guard removed are a choice in the state.
	if err := s.RemoveGuardMemory(profile); err != nil {
		return err
	}
	// Root keeps every step inside of the directory, also if a part of the path
	// changes in the meantime.
	root, err := os.OpenRoot(s.paths.ProfilesDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("delete the state of profile %s: %w", profile, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if err := root.RemoveAll(profile); err != nil {
		return fmt.Errorf("delete the state of profile %s: %w", profile, err)
	}
	return nil
}

// MarkLoggedIn records that a server knows the identity of the profile.
func (s *Store) MarkLoggedIn(profile string) error {
	return WriteFile(s.paths.LoggedIn(profile), nil, 0o600)
}

// LoggedIn reports whether the profile logged in before.
func (s *Store) LoggedIn(profile string) (bool, error) {
	// A snapshot comes from a connection, so it also proves a login.
	for _, path := range []string{s.paths.LoggedIn(profile), s.paths.Snapshot(profile)} {
		_, err := os.Stat(path)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}
