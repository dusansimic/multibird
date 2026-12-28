package netbird

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/dusansimic/multibird/internal/text"
)

// This file reads the profile files of NetBird, as client/internal/
// profilemanager of NetBird writes them. It reads them, and not "netbird
// profile list", because an import must work while the daemon does not run.

// DefaultProfile is the ID of the profile in default.json.
const DefaultProfile = "default"

// Config is the part of a profile file that multibird uses.
type Config struct {
	Name string
	// PrivateKey is the identity of the computer in the network. Never print it.
	PrivateKey string
	// ManagementURL can be empty.
	ManagementURL string
	// DisableAutoConnect means that the daemon does not connect when it starts.
	DisableAutoConnect bool
}

// ParseConfig reads a profile file.
func ParseConfig(data []byte) (Config, error) {
	var file struct {
		Name               string
		PrivateKey         string
		ManagementURL      *url.URL
		DisableAutoConnect bool
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return Config{}, fmt.Errorf("read the NetBird profile: %w", err)
	}
	c := Config{Name: file.Name, PrivateKey: file.PrivateKey, DisableAutoConnect: file.DisableAutoConnect}
	if u := file.ManagementURL; u != nil && u.Host != "" {
		c.ManagementURL = u.Scheme + "://" + u.Host + u.Path
	}
	return c, nil
}

// RewriteConfig returns the profile file with another interface and port. All
// other values stay as they are, also those that multibird does not know.
func RewriteConfig(data []byte, iface string, port int) ([]byte, error) {
	// RawMessage keeps the text of each value, so numbers keep all digits.
	var values map[string]json.RawMessage
	if err := json.Unmarshal(data, &values); err != nil {
		return nil, fmt.Errorf("read the NetBird profile: %w", err)
	}
	if values == nil {
		return nil, errors.New("read the NetBird profile: it is not a JSON object")
	}
	name, err := json.Marshal(iface)
	if err != nil {
		return nil, err
	}
	// NetBird reads the keys without a difference between cases.
	for key := range values {
		if strings.EqualFold(key, "WgIface") || strings.EqualFold(key, "WgPort") {
			delete(values, key)
		}
	}
	values["WgIface"] = name
	values["WgPort"] = json.RawMessage(strconv.Itoa(port))

	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	e.SetIndent("", "    ")
	if err := e.Encode(values); err != nil {
		return nil, fmt.Errorf("write the NetBird profile: %w", err)
	}
	return out.Bytes(), nil
}

// StoredProfile is a profile file of a NetBird state directory.
type StoredProfile struct {
	ID   string
	Name string
	Path string
}

// ShortID is the form of the ID in "netbird profile list --show-id".
func (p StoredProfile) ShortID() string {
	if p.ID == DefaultProfile || len(p.ID) <= 8 {
		return p.ID
	}
	return p.ID[:8]
}

func (p StoredProfile) String() string {
	return fmt.Sprintf("%s (ID %s)", text.Line(p.Name), p.ShortID())
}

// StoredProfiles returns the profiles in a state directory: default.json, and
// the files in profiles.v1 and in the directories of older NetBird versions,
// which have the name of a user.
func StoredProfiles(stateDir string) ([]StoredProfile, error) {
	var profiles []StoredProfile
	add := func(path, id string) error {
		data, err := os.ReadFile(path) //nolint:gosec // G304: a file in the state directory of NetBird
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read a NetBird profile: %w", err)
		}
		c, err := ParseConfig(data)
		if err != nil {
			// NetBird also leaves such a file out of its list.
			return nil //nolint:nilerr // see above
		}
		name := c.Name
		if name == "" {
			name = id
		}
		profiles = append(profiles, StoredProfile{ID: id, Name: name, Path: path})
		return nil
	}

	if err := add(filepath.Join(stateDir, "default.json"), DefaultProfile); err != nil {
		return nil, err
	}
	dirs, err := os.ReadDir(stateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list NetBird profiles: %w", err)
	}
	for _, dir := range dirs {
		if !dir.IsDir() {
			continue
		}
		path := filepath.Join(stateDir, dir.Name())
		files, err := os.ReadDir(path)
		if err != nil {
			return nil, fmt.Errorf("list NetBird profiles: %w", err)
		}
		for _, f := range files {
			id, ok := strings.CutSuffix(f.Name(), ".json")
			// Files such as <id>.state.json have a dot in the rest of the name.
			if !ok || f.IsDir() || id == DefaultProfile || !validID(id) {
				continue
			}
			if err := add(filepath.Join(path, f.Name()), id); err != nil {
				return nil, err
			}
		}
	}
	return profiles, nil
}

func validID(id string) bool {
	return id != "" && len(id) <= 64 && strings.IndexFunc(id, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-'
	}) < 0
}

// ActiveProfile returns the ID of the profile that the NetBird daemon with this
// state directory uses.
func ActiveProfile(stateDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(stateDir, "active_profile.json")) //nolint:gosec // G304: a file of NetBird
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultProfile, nil
	}
	if err != nil {
		return "", fmt.Errorf("read the active NetBird profile: %w", err)
	}
	var state struct {
		// The key has the old meaning of the value.
		ID string `json:"name"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return "", fmt.Errorf("read the active NetBird profile: %w", err)
	}
	if state.ID == "" {
		return DefaultProfile, nil
	}
	return state.ID, nil
}

// FindProfile selects a profile by its ID, its name or the start of its ID, as
// NetBird does.
func FindProfile(profiles []StoredProfile, handle string) (StoredProfile, error) {
	match := func(ok func(StoredProfile) bool) []StoredProfile {
		var out []StoredProfile
		for _, p := range profiles {
			if ok(p) {
				out = append(out, p)
			}
		}
		return out
	}
	for _, found := range [][]StoredProfile{
		match(func(p StoredProfile) bool { return p.ID == handle }),
		match(func(p StoredProfile) bool { return p.Name == handle }),
		match(func(p StoredProfile) bool { return handle != "" && strings.HasPrefix(p.ID, handle) }),
	} {
		switch len(found) {
		case 0:
		case 1:
			return found[0], nil
		default:
			return StoredProfile{}, fmt.Errorf("%q is not one profile, use the ID: %s", handle, list(found))
		}
	}
	if len(profiles) == 0 {
		return StoredProfile{}, errors.New("there is no NetBird profile on this computer")
	}
	return StoredProfile{}, fmt.Errorf("there is no NetBird profile %q, there are: %s", handle, list(profiles))
}

func list(profiles []StoredProfile) string {
	names := make([]string, len(profiles))
	for i, p := range profiles {
		names[i] = p.String()
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// NewConfig returns the profile file of a profile that never started. It has no
// key, so the daemon makes one at its first start. Without a file, the daemon
// copies the one of an old NetBird installation, /etc/netbird/config.json, and
// takes its identity. An empty management URL means the one of NetBird.
func NewConfig(iface string, port int, managementURL string) ([]byte, error) {
	file := struct {
		WgIface       string
		WgPort        int
		ManagementURL *url.URL `json:",omitempty"`
	}{WgIface: iface, WgPort: port}
	if managementURL != "" {
		u, err := url.Parse(managementURL)
		if err != nil {
			return nil, fmt.Errorf("management URL: %w", err)
		}
		// As NetBird writes it.
		if defaultPort := map[string]string{"http": "80", "https": "443"}[u.Scheme]; u.Port() == "" && defaultPort != "" {
			u.Host = net.JoinHostPort(u.Hostname(), defaultPort)
		}
		file.ManagementURL = u
	}
	data, err := json.MarshalIndent(file, "", "    ")
	if err != nil {
		return nil, fmt.Errorf("write the NetBird profile: %w", err)
	}
	return append(data, '\n'), nil
}
