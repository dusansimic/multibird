// Package registry has the list of profiles and the files that describe the
// networks of each profile.
package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/dusansimic/multibird/internal/platform"
)

// Version is the version of the registry and state files. A program must not
// change a file of a newer version, because it would lose data.
const Version = 1

// BasePort is the WireGuard port of the profile with index 0.
const BasePort = 51830

// ErrNotFound is the error for a profile that is not in the registry.
var ErrNotFound = errors.New("unknown profile")

// ErrBusy means that another command works on a profile.
var ErrBusy = errors.New("another multibird command works on the profile")

var (
	// A Linux interface name has at most 15 characters, and "wt-" uses 3.
	namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?$`)
	// These names have a meaning in NetBird or in the runtime directory.
	reserved = []string{"default", "claims", "lock"}
)

// ValidateName reports whether name can be the name of a profile.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("profile name %q: use 1 to 12 characters from a-z, 0-9 and \"-\", and no \"-\" at the start or end", name)
	}
	if slices.Contains(reserved, name) {
		return fmt.Errorf("profile name %q is reserved", name)
	}
	return nil
}

// Profile is one NetBird profile that multibird runs.
type Profile struct {
	Name          string         `json:"name"`
	Index         int            `json:"index"`
	ManagementURL string         `json:"managementUrl,omitempty"`
	AllowOverlaps []netip.Prefix `json:"allowOverlaps,omitempty"`
	// AdapterGUID and DNSDomains are for other systems than Linux.
	AdapterGUID string   `json:"adapterGuid,omitempty"`
	DNSDomains  []string `json:"dnsDomains,omitempty"`
}

// Interface is the name of the WireGuard interface of the profile.
func (p Profile) Interface() string { return InterfaceName(p.Name) }

// InterfaceName is the interface of the profile with this name. It starts with
// "wt", because NetBird does not use such interfaces for its own connections.
func InterfaceName(profile string) string { return "wt-" + profile }

// Port is the WireGuard port of the profile.
func (p Profile) Port() int { return BasePort + p.Index }

// Registry is the content of the registry file.
type Registry struct {
	Version  int       `json:"version"`
	Profiles []Profile `json:"profiles"`
}

// Get returns the profile with this name.
func (r *Registry) Get(name string) (Profile, error) {
	for _, p := range r.Profiles {
		if p.Name == name {
			return p, nil
		}
	}
	return Profile{}, fmt.Errorf("%w %q", ErrNotFound, name)
}

// Names returns the names of all profiles in order.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.Profiles))
	for _, p := range r.Profiles {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	return names
}

// Add adds a profile with the lowest free index.
func (r *Registry) Add(name, managementURL string) (Profile, error) {
	if err := ValidateName(name); err != nil {
		return Profile{}, err
	}
	if _, err := r.Get(name); err == nil {
		return Profile{}, fmt.Errorf("profile %q exists already", name)
	}
	index := 0
	for slices.ContainsFunc(r.Profiles, func(p Profile) bool { return p.Index == index }) {
		index++
	}
	p := Profile{Name: name, Index: index, ManagementURL: managementURL}
	if p.Port() > 65535 {
		return Profile{}, errors.New("no free WireGuard port")
	}
	r.Profiles = append(r.Profiles, p)
	slices.SortFunc(r.Profiles, func(a, b Profile) int { return strings.Compare(a.Name, b.Name) })
	return p, nil
}

// Remove removes the profile with this name.
func (r *Registry) Remove(name string) error {
	i := slices.IndexFunc(r.Profiles, func(p Profile) bool { return p.Name == name })
	if i < 0 {
		return fmt.Errorf("%w %q", ErrNotFound, name)
	}
	r.Profiles = slices.Delete(r.Profiles, i, i+1)
	return nil
}

// Set replaces the profile with the same name.
func (r *Registry) Set(p Profile) error {
	for i := range r.Profiles {
		if r.Profiles[i].Name == p.Name {
			r.Profiles[i] = p
			return nil
		}
	}
	return fmt.Errorf("%w %q", ErrNotFound, p.Name)
}

// Store reads and writes the files of the registry.
type Store struct {
	paths platform.Paths
}

// New returns the store for these paths.
func New(paths platform.Paths) *Store { return &Store{paths: paths} }

// Load reads the registry. Without a file, it is empty. Hold the lock if you
// change it and save it again.
func (s *Store) Load() (*Registry, error) {
	r := &Registry{Version: Version}
	err := readJSON(s.paths.Registry(), r)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	// The names become paths and unit names, so a changed file must not be
	// able to leave the directories of multibird.
	indexes := map[int]bool{}
	for _, p := range r.Profiles {
		if err := ValidateName(p.Name); err != nil {
			return nil, fmt.Errorf("%s: %w", s.paths.Registry(), err)
		}
		if p.Index < 0 || p.Port() > 65535 || indexes[p.Index] {
			return nil, fmt.Errorf("%s: profile %q has a wrong or duplicate index %d", s.paths.Registry(), p.Name, p.Index)
		}
		indexes[p.Index] = true
	}
	return r, nil
}

// Save replaces the registry file. All users can read it: it has no secrets.
func (s *Store) Save(r *Registry) error {
	r.Version = Version
	return writeJSON(s.paths.Registry(), r)
}

// readJSON reads a versioned file. It refuses data that it does not know,
// because a later write would remove that data.
func readJSON(path string, out any) error {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a file of multibird
	if err != nil {
		return err
	}
	var header struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if header.Version > Version {
		return fmt.Errorf("read %s: version %d is from a newer multibird, this one knows version %d", path, header.Version, Version)
	}
	if header.Version < 1 {
		return fmt.Errorf("read %s: no valid version", path)
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return WriteFile(path, append(data, '\n'), 0o644)
}
