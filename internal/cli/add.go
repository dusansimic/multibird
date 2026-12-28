package cli

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/lifecycle"
	"github.com/dusansimic/multibird/internal/registry"
)

// maxKeySize is more than any setup key has.
const maxKeySize = 4096

func (a *app) addCommand() *cobra.Command {
	var managementURL, keyFile string
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Register a profile without a start",
		Args: func(cmd *cobra.Command, args []string) error {
			if err := cobra.ExactArgs(1)(cmd, args); err != nil {
				return err
			}
			if err := registry.ValidateName(args[0]); err != nil {
				return err
			}
			return validateURL(managementURL)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			var key []byte
			if keyFile != "" {
				if key, err = readSetupKey(keyFile, cmd.InOrStdin()); err != nil {
					return err
				}
			}
			p, err := addProfile(cmd, m, args[0], managementURL, key)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.stdout, "%s: added (interface %s, port %d). Start it with: multibird up %s\n",
				p.Name, p.Interface(), p.Port(), p.Name)
			return err
		},
	}
	cmd.Flags().StringVar(&managementURL, "management-url", "", "management server (default: the NetBird cloud)")
	cmd.Flags().StringVar(&keyFile, "setup-key-file", "", `file with a setup key for the first login, "-" reads standard input`)
	return needsRoot(cmd)
}

func validateURL(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("--management-url %q: use a URL such as https://netbird.example.com", s)
	}
	return nil
}

func readSetupKey(path string, stdin io.Reader) (key []byte, err error) {
	source := stdin
	if path != "-" {
		f, err := os.Open(path) //nolint:gosec // G304: the user names the file
		if err != nil {
			return nil, fmt.Errorf("read the setup key: %w", err)
		}
		defer func() { _ = f.Close() }()
		source = f
	}
	data, err := io.ReadAll(io.LimitReader(source, maxKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("read the setup key: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) != 1 || len(data) > maxKeySize {
		// The content is not in the message: it can be a key.
		return nil, errors.New("the setup key file must have exactly one key")
	}
	return []byte(fields[0] + "\n"), nil
}

// addProfile writes the profile and keeps the setup key until the first login.
func addProfile(cmd *cobra.Command, m *lifecycle.Manager, name, managementURL string, key []byte) (registry.Profile, error) {
	unlock, err := m.Lock(cmd.Context(), nil)
	if err != nil {
		return registry.Profile{}, err
	}
	defer unlock()

	reg, err := m.Store.Load()
	if err != nil {
		return registry.Profile{}, err
	}
	p, err := reg.Add(name, managementURL)
	if err != nil {
		return p, err
	}
	dir := m.Paths.ProfileDir(name)
	// Other users can list the profiles, but not read the state of one.
	if err := registry.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return p, err
	}
	if err := registry.MkdirAll(dir, 0o700); err != nil {
		return p, err
	}
	if key != nil {
		if err := registry.WriteFile(m.Paths.SetupKey(name), key, 0o600); err != nil {
			return p, err
		}
	}
	return p, m.Store.Save(reg)
}
