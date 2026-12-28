package registry

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
)

// Networks is the content of a snapshot or claim file: the networks of one
// profile at one time.
type Networks struct {
	Version   int               `json:"version"`
	Profile   string            `json:"profile"`
	Interface string            `json:"interface"`
	Time      time.Time         `json:"time"`
	Claims    []collision.Claim `json:"claims"`
	// The rest is only in claims. Since tells when the profile got each routed
	// network: if two profiles collide later, the newer route gives way.
	Since map[netip.Prefix]time.Time `json:"since,omitempty"`
	// Strict is true if the profile was started with --strict.
	Strict bool `json:"strict,omitempty"`
	// Alerts are collisions that the guard found and cannot solve.
	Alerts []string `json:"alerts,omitempty"`
}

// Rejection tells why the start gate did not permit a start.
type Rejection struct {
	Version int       `json:"version"`
	Time    time.Time `json:"time"`
	Reason  string    `json:"reason"`
	// Collision is true if the networks collide, and false after an error.
	Collision bool `json:"collision"`
}

// NewNetworks describes the networks of a profile at this time.
func NewNetworks(profile string, claims []collision.Claim) Networks {
	return Networks{
		Version: Version, Profile: profile, Interface: InterfaceName(profile),
		Time: time.Now().UTC(), Claims: claims,
	}
}

// Snapshot returns the last known networks of a profile. The error is
// fs.ErrNotExist if there are none.
func (s *Store) Snapshot(profile string) (Networks, error) {
	return s.readNetworks(s.paths.Snapshot(profile), profile)
}

// SaveSnapshot keeps the networks of a profile for the start gate and for
// checks of other profiles.
func (s *Store) SaveSnapshot(n Networks) error {
	return writeJSON(s.paths.Snapshot(n.Profile), n)
}

// RemoveSnapshot removes the snapshot, if there is one.
func (s *Store) RemoveSnapshot(profile string) error {
	return remove(s.paths.Snapshot(profile))
}

// SnapshotNames returns the profiles that have a snapshot.
func (s *Store) SnapshotNames() ([]string, error) { return jsonNames(s.paths.SnapshotDir()) }

// ClaimNames returns the profiles that have a claim.
func (s *Store) ClaimNames() ([]string, error) { return jsonNames(s.paths.ClaimsDir()) }

func jsonNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		// The temporary files of WriteFile start with a dot.
		if name, ok := strings.CutSuffix(e.Name(), ".json"); ok && !strings.HasPrefix(name, ".") {
			names = append(names, name)
		}
	}
	return names, nil
}

// Claim returns the networks of a profile that starts or runs. The error is
// fs.ErrNotExist if there is none.
func (s *Store) Claim(profile string) (Networks, error) {
	return s.readNetworks(s.paths.Claim(profile), profile)
}

// SaveClaim reserves the networks of a profile that starts or runs. A routed
// network that the old claim has keeps its time in Since.
func (s *Store) SaveClaim(n Networks) error {
	// Without an old claim, or with a damaged one, all networks are new.
	old, err := s.Claim(n.Profile)
	if err != nil {
		old = Networks{}
	}
	n.Since = map[netip.Prefix]time.Time{}
	for _, c := range n.Claims {
		if c.Kind != collision.KindRouted {
			continue
		}
		since, ok := old.Since[c.Prefix]
		if !ok {
			since = n.Time
		}
		n.Since[c.Prefix] = since
	}
	return writeJSON(s.paths.Claim(n.Profile), n)
}

// RemoveClaim removes the claim of a profile, if it has one.
func (s *Store) RemoveClaim(profile string) error {
	return remove(s.paths.Claim(profile))
}

// Rejection returns why the last start of a profile was not permitted. The
// error is fs.ErrNotExist if it was permitted.
func (s *Store) Rejection(profile string) (Rejection, error) {
	var r Rejection
	err := readJSON(s.paths.Rejection(profile), &r)
	return r, err
}

// SaveRejection records why a start was not permitted.
func (s *Store) SaveRejection(profile string, r Rejection) error {
	r.Version = Version
	r.Time = time.Now().UTC()
	return writeJSON(s.paths.Rejection(profile), r)
}

// RemoveRejection removes the record, if there is one.
func (s *Store) RemoveRejection(profile string) error {
	return remove(s.paths.Rejection(profile))
}

func (s *Store) readNetworks(path, profile string) (Networks, error) {
	var n Networks
	if err := readJSON(path, &n); err != nil {
		return Networks{}, err
	}
	// The check trusts the claims to belong to this profile.
	if n.Profile != profile {
		return Networks{}, fmt.Errorf("read %s: it is for the profile %q", path, n.Profile)
	}
	for _, c := range n.Claims {
		if c.Profile != profile {
			return Networks{}, fmt.Errorf("read %s: a claim is for the profile %q", path, c.Profile)
		}
	}
	return n, nil
}

// MarkUnclean records that the unit of a profile did not stop cleanly.
func (s *Store) MarkUnclean(profile string) error {
	return WriteFile(s.paths.Unclean(profile), nil, 0o644)
}

// Unclean reports whether the unit of a profile did not stop cleanly since the
// last clean stop or cleanup.
func (s *Store) Unclean(profile string) (bool, error) {
	_, err := os.Stat(s.paths.Unclean(profile))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// ClearUnclean removes the mark of MarkUnclean.
func (s *Store) ClearUnclean(profile string) error {
	return remove(s.paths.Unclean(profile))
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove: %w", err)
	}
	return nil
}
