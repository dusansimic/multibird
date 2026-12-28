package registry

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"time"
)

// GuardRoute is a routed network that the guard removed from a profile.
type GuardRoute struct {
	ID string `json:"id"`
	// Removed is true while the guard holds the route back. It is false after
	// the guard used the route again, until it knows that it stays.
	Removed  bool           `json:"removed"`
	Networks []netip.Prefix `json:"networks"`
	// Reason tells what the route collided with.
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
	// Restored is the time when the guard used the route again, and Flaps
	// counts how often it had to remove it again soon after that.
	Restored time.Time `json:"restored,omitzero"`
	Flaps    int       `json:"flaps,omitempty"`
}

// GuardMemory is what the guard remembers about one profile.
type GuardMemory struct {
	Version int          `json:"version"`
	Profile string       `json:"profile"`
	Routes  []GuardRoute `json:"routes"`
}

// Route returns the entry of a route, or nil.
func (m *GuardMemory) Route(id string) *GuardRoute {
	for i := range m.Routes {
		if m.Routes[i].ID == id {
			return &m.Routes[i]
		}
	}
	return nil
}

// Removed returns the routes that the guard holds back.
func (m GuardMemory) Removed() []GuardRoute {
	return slices.DeleteFunc(slices.Clone(m.Routes), func(r GuardRoute) bool { return !r.Removed })
}

// Forget removes the entries of these routes. It reports whether there was one.
func (m *GuardMemory) Forget(ids ...string) bool {
	n := len(m.Routes)
	m.Routes = slices.DeleteFunc(m.Routes, func(r GuardRoute) bool { return slices.Contains(ids, r.ID) })
	return len(m.Routes) != n
}

// GuardMemory returns what the guard remembers about a profile. It is empty if
// there is no file.
func (s *Store) GuardMemory(profile string) (GuardMemory, error) {
	empty := GuardMemory{Version: Version, Profile: profile}
	path := s.paths.GuardMemory(profile)
	m := empty
	err := readJSON(path, &m)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return empty, nil
	case err != nil:
		return empty, err
	case m.Profile != profile:
		return empty, fmt.Errorf("read %s: it is for the profile %q", path, m.Profile)
	}
	return m, nil
}

// SaveGuardMemory keeps the memory of the guard. Without routes, there is no
// file.
func (s *Store) SaveGuardMemory(m GuardMemory) error {
	if len(m.Routes) == 0 {
		return s.RemoveGuardMemory(m.Profile)
	}
	m.Version = Version
	return writeJSON(s.paths.GuardMemory(m.Profile), m)
}

// RemoveGuardMemory removes the memory of a profile, if there is one.
func (s *Store) RemoveGuardMemory(profile string) error {
	return remove(s.paths.GuardMemory(profile))
}

// SetAsideGuardMemory renames a damaged memory file, so that a new one does not
// replace it. It returns the new path.
func (s *Store) SetAsideGuardMemory(profile string) (string, error) {
	path := s.paths.GuardMemory(profile)
	to := path + ".damaged"
	if err := os.Rename(path, to); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("set aside: %w", err)
	}
	return to, nil
}
