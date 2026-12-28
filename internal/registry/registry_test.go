package registry

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/platform"
)

func store(t *testing.T) (*Store, platform.Paths) {
	t.Helper()
	paths := platform.NewPaths(t.TempDir())
	return New(paths), paths
}

func TestValidateName(t *testing.T) {
	for _, name := range []string{"a", "work", "home-2", "0", "abcdefghijkl", "a--b"} {
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) = %v, want nil", name, err)
		}
	}
	for _, name := range []string{
		"", "-a", "a-", "A", "a_b", "a.b", "a b", "a/b", "..", "abcdefghijklm",
		"default", "claims", "lock",
	} {
		if err := ValidateName(name); err == nil {
			t.Errorf("ValidateName(%q) = nil, want an error", name)
		}
	}
}

func TestAddTakesTheLowestFreeIndex(t *testing.T) {
	r := &Registry{}
	add := func(name string) Profile {
		p, err := r.Add(name, "")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for i, name := range []string{"a", "b", "c"} {
		if p := add(name); p.Index != i || p.Port() != 51830+i {
			t.Errorf("Add(%q) = index %d port %d, want %d and %d", name, p.Index, p.Port(), i, 51830+i)
		}
	}
	r.Profiles = append(r.Profiles[:1], r.Profiles[2:]...) // remove b
	if p := add("d"); p.Index != 1 || p.Interface() != "wt-d" {
		t.Errorf("Add(d) = %+v, want the free index 1 and interface wt-d", p)
	}
	if _, err := r.Add("a", ""); err == nil {
		t.Error("a second profile with the same name was added")
	}
	if got := r.Names(); !reflect.DeepEqual(got, []string{"a", "c", "d"}) {
		t.Errorf("Names() = %v", got)
	}
}

func TestSaveAndLoad(t *testing.T) {
	s, paths := store(t)
	empty, err := s.Load()
	if err != nil || len(empty.Profiles) != 0 {
		t.Fatalf("Load() without a file = %+v, %v", empty, err)
	}
	want := &Registry{Version: Version, Profiles: []Profile{{
		Name: "work", Index: 2, ManagementURL: "https://example.test:443",
		AllowOverlaps: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		AdapterGUID:   "guid", DNSDomains: []string{"corp.test"},
	}}}
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Load() = %+v, %v, want %+v", got, err, want)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(paths.Registry())
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("mode = %v, %v, want 0644", info.Mode(), err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(paths.Registry()))
	if err != nil || len(entries) != 1 {
		t.Errorf("directory has %v, %v: want only the registry", entries, err)
	}
}

// A file that this program does not fully understand must not be read, because
// the next write would lose data.
func TestLoadRefuses(t *testing.T) {
	tests := []struct{ name, content, want string }{
		{name: "newer version", content: `{"version":2,"profiles":[],"new":1}`, want: "newer"},
		{name: "unknown field", content: `{"version":1,"profiles":[],"new":1}`, want: "unknown field"},
		{name: "unknown profile field", content: `{"version":1,"profiles":[{"name":"a","x":1}]}`, want: "unknown field"},
		{name: "no version", content: `{"profiles":[]}`, want: "version"},
		{name: "not JSON", content: `{`, want: "read"},
		{name: "name with a path", content: `{"version":1,"profiles":[{"name":"../x"}]}`, want: "profile name"},
		{name: "duplicate index", content: `{"version":1,"profiles":[{"name":"a","index":0},{"name":"b","index":0}]}`, want: "index"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, paths := store(t)
			if err := WriteFile(paths.Registry(), []byte(tt.content), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Load(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Load() error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestClaimsAndSnapshots(t *testing.T) {
	s, _ := store(t)
	claims := []collision.Claim{{
		Prefix: netip.MustParsePrefix("10.0.0.0/8"), Kind: collision.KindRouted, Profile: "work", RouteID: "x",
	}}
	if _, err := s.Claim("work"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Claim() without a file = %v, want fs.ErrNotExist", err)
	}
	n := NewNetworks("work", claims)
	if err := s.SaveClaim(n); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSnapshot(n); err != nil {
		t.Fatal(err)
	}
	for name, read := range map[string]func(string) (Networks, error){"claim": s.Claim, "snapshot": s.Snapshot} {
		got, err := read("work")
		if err != nil || got.Interface != "wt-work" || !got.Time.Equal(n.Time) || !reflect.DeepEqual(got.Claims, claims) {
			t.Errorf("%s = %+v, %v, want %+v", name, got, err, n)
		}
	}
	if err := s.RemoveClaim("work"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveClaim("work"); err != nil {
		t.Errorf("a second RemoveClaim() = %v, want nil", err)
	}
	if _, err := s.Claim("work"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Claim() after RemoveClaim = %v", err)
	}
}

func TestSnapshotOfAnotherProfileIsRefused(t *testing.T) {
	s, paths := store(t)
	if err := s.SaveSnapshot(NewNetworks("a", nil)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(paths.Snapshot("a"), paths.Snapshot("b")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot("b"); err == nil {
		t.Error("Snapshot() accepted the file of another profile")
	}
}

func TestRemoveFreesTheIndex(t *testing.T) {
	r := &Registry{}
	for _, name := range []string{"a", "b"} {
		if _, err := r.Add(name, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Remove("a"); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove("a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second Remove() = %v", err)
	}
	if p, err := r.Add("c", ""); err != nil || p.Index != 0 {
		t.Errorf("Add() after Remove() = %+v, %v", p, err)
	}
}
