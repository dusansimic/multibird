package cli

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dusansimic/multibird/internal/lifecycle"
	"github.com/dusansimic/multibird/internal/registry"
)

// maxKeySize is more than any setup key has.
const maxKeySize = 4096

// oneName accepts one valid profile name.
func oneName(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return err
	}
	return registry.ValidateName(args[0])
}

func (a *app) addCommand() *cobra.Command {
	var managementURL, keyFile string
	var reuse bool
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Register a profile without a start",
		Long: `Register a profile without a start. The first multibird up logs it in.

A name has 1 to 12 characters from a-z, 0-9 and "-".

After multibird remove without --purge, the state of the profile (with its
private key) stays. add then refuses the name, so that an identity is not used
again without a request. --reuse-state takes it: the profile is the same
computer in the same network, with no new login.`,
		Example: `  multibird add work --management-url https://netbird.example.com --setup-key-file key.txt
  multibird add home`,
		Args: func(cmd *cobra.Command, args []string) error {
			if err := oneName(cmd, args); err != nil {
				return err
			}
			return validateURL(managementURL)
		},
		ValidArgsFunction: noCompletion,
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			options := lifecycle.AddOptions{ManagementURL: managementURL, ReuseState: reuse}
			if keyFile != "" {
				if options.SetupKey, err = readSetupKey(keyFile, cmd.InOrStdin()); err != nil {
					return err
				}
			}
			p, err := m.Add(cmd.Context(), args[0], options)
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
	cmd.Flags().BoolVar(&reuse, "reuse-state", false, "use the identity of a removed profile with the same name")
	_ = cmd.RegisterFlagCompletionFunc("management-url", noCompletion)
	return needsRoot(cmd)
}

func (a *app) setCommand() *cobra.Command {
	var managementURL, keyFile string
	cmd := &cobra.Command{
		Use:   "set <name>",
		Short: "Change the server or the setup key of a stopped profile",
		Long: `Change the server or the setup key of a stopped profile.

The server can change only before the first successful login: after it, the
identity of the profile belongs to its server. A new setup key is possible at any
time. multibird up uses it if the server asks for a login.`,
		Example: `  multibird set work --setup-key-file new-key.txt
  multibird set work --management-url https://netbird.example.com`,
		Args: func(cmd *cobra.Command, args []string) error {
			if err := oneName(cmd, args); err != nil {
				return err
			}
			if !cmd.Flags().Changed("management-url") && keyFile == "" {
				return errors.New("use --management-url or --setup-key-file")
			}
			return validateURL(managementURL)
		},
		ValidArgsFunction: a.profiles(false),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, _, err := a.manager()
			if err != nil {
				return err
			}
			var options lifecycle.SetOptions
			if cmd.Flags().Changed("management-url") {
				options.ManagementURL = &managementURL
			}
			if keyFile != "" {
				if options.SetupKey, err = readSetupKey(keyFile, cmd.InOrStdin()); err != nil {
					return err
				}
			}
			if err := m.Set(cmd.Context(), args[0], options); err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.stdout, "%s: changed. Start it with: multibird up %s\n", args[0], args[0])
			return err
		},
	}
	cmd.Flags().StringVar(&managementURL, "management-url", "", `management server, "" for the NetBird cloud`)
	cmd.Flags().StringVar(&keyFile, "setup-key-file", "", `file with a setup key, "-" reads standard input`)
	_ = cmd.RegisterFlagCompletionFunc("management-url", noCompletion)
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
