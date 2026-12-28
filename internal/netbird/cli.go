// Package netbird runs the NetBird program and reads the state of its daemons.
package netbird

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MinVersion is the oldest NetBird that multibird is tested with.
const MinVersion = "0.85.2"

// NewestTestedVersion is the newest NetBird whose variables were checked. A
// newer one can change the variables that keep the daemons apart.
const NewestTestedVersion = "0.86.0"

// outputDelay is how long "netbird up" runs before the user sees its output. A
// command that needs no login ends before it, and one that shows a login URL
// waits much longer.
const outputDelay = 2 * time.Second

// Find returns the first candidate that is an executable file.
func Find(candidates ...string) (string, error) {
	for _, path := range candidates {
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("find netbird: %w", err)
		}
		if info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("find netbird: no program at %s: install NetBird %s or later", strings.Join(candidates, " or "), MinVersion)
}

// CleanEnv removes the variables that NetBird reads. NetBird lets them override
// the flags, so one variable can send a command to the wrong daemon.
func CleanEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, v := range env {
		if !strings.HasPrefix(v, "NB_") && !strings.HasPrefix(v, "WT_") {
			out = append(out, v)
		}
	}
	return out
}

// CLI runs the NetBird program. Each command goes to one daemon.
type CLI struct {
	Path string
}

// Command returns a command for the daemon at socket, with a clean environment.
func (c CLI) Command(ctx context.Context, socket string, args ...string) *exec.Cmd {
	full := append([]string{"--daemon-addr", "unix://" + socket}, args...)
	cmd := exec.CommandContext(ctx, c.Path, full...) //nolint:gosec // G204: running NetBird is the purpose
	cmd.Env = CleanEnv(os.Environ())
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// Version returns the version of the program.
func (c CLI) Version(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, c.Path, "version") //nolint:gosec // G204: see Command
	cmd.Env = CleanEnv(os.Environ())
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("read the NetBird version: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// CheckVersion fails if the program is older than MinVersion.
func (c CLI) CheckVersion(ctx context.Context) error {
	version, err := c.Version(ctx)
	if err != nil {
		return err
	}
	return checkVersion(version)
}

func checkVersion(version string) error {
	got, ok := parseVersion(version)
	if !ok {
		return fmt.Errorf("NetBird version %q: not a release version, multibird needs %s or later", version, MinVersion)
	}
	want, _ := parseVersion(MinVersion)
	if slices.Compare(got[:], want[:]) < 0 {
		return fmt.Errorf("NetBird %s is too old, multibird needs %s or later", version, MinVersion)
	}
	return nil
}

// Release reports whether version is the version of a release.
func Release(version string) bool {
	_, ok := parseVersion(version)
	return ok
}

// Supported fails if version is older than MinVersion or is not a release.
func Supported(version string) error { return checkVersion(version) }

// Untested reports whether a release is newer than the newest tested one.
func Untested(version string) bool {
	got, ok := parseVersion(version)
	newest, _ := parseVersion(NewestTestedVersion)
	return ok && slices.Compare(got[:], newest[:]) > 0
}

// parseVersion reads "1.2.3", with an optional "v" and an optional suffix.
func parseVersion(s string) ([3]int, bool) {
	var v [3]int
	core, _, _ := strings.Cut(strings.TrimPrefix(s, "v"), "-")
	core, _, _ = strings.Cut(core, "+")
	parts := strings.Split(core, ".")
	if len(parts) != len(v) {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// UpOptions are the settings of "netbird up".
type UpOptions struct {
	Socket    string
	Interface string
	Port      int
	// ManagementURL can be empty: the daemon keeps its current server.
	ManagementURL string
	// SetupKeyFile can be empty. The key is never an argument, because all
	// users can read the arguments of a process.
	SetupKeyFile string
	// ClientDir holds the files that the command keeps between runs.
	ClientDir string
	// Output gets what the command prints if it does not end quickly, for
	// example the login URL.
	Output io.Writer
}

// Up connects the daemon. It returns after the connection is up, or after a
// login that the user did not finish.
func (c CLI) Up(ctx context.Context, o UpOptions) error {
	args := []string{
		"up", "--no-browser",
		"--interface-name", o.Interface,
		"--wireguard-port", strconv.Itoa(o.Port),
	}
	if o.ManagementURL != "" {
		args = append(args, "--management-url", o.ManagementURL)
	}
	var secret string
	if o.SetupKeyFile != "" {
		key, err := os.ReadFile(o.SetupKeyFile)
		if err != nil {
			return fmt.Errorf("read the setup key: %w", err)
		}
		secret = strings.TrimSpace(string(key))
		args = append(args, "--setup-key-file", o.SetupKeyFile)
	}

	cmd := c.Command(ctx, o.Socket, args...)
	// Without the sudo variables, NetBird acts for root and asks the daemon for
	// the active profile. It does not read the profile of the user.
	cmd.Env = append(withoutSudo(cmd.Env), "XDG_CONFIG_HOME="+o.ClientDir)

	out := &delayedWriter{target: o.Output, secret: secret}
	cmd.Stdout, cmd.Stderr = out, out
	timer := time.AfterFunc(outputDelay, out.flush)
	err := cmd.Run()
	// Stop does not wait for a flush that runs, so end the output too.
	timer.Stop()
	out.stop()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("netbird up: %w", context.Cause(ctx))
		}
		return fmt.Errorf("netbird up: %w%s", err, out.pending())
	}
	return nil
}

// ClaimOwner makes the user the owner of the profile of the daemon, so that the
// user can read its status without root.
func (c CLI) ClaimOwner(ctx context.Context, socket string, uid int) error {
	cmd := c.Command(ctx, socket, "profile", "claim", "default", "--owner", "uid:"+strconv.Itoa(uid))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("netbird profile claim: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func withoutSudo(env []string) []string {
	out := make([]string, 0, len(env))
	for _, v := range env {
		if !strings.HasPrefix(v, "SUDO_") && !strings.HasPrefix(v, "XDG_CONFIG_HOME=") {
			out = append(out, v)
		}
	}
	return out
}

// delayedWriter keeps what it gets until flush, and then passes it on. It
// removes the secret from all of it.
type delayedWriter struct {
	target io.Writer
	secret string

	mu      sync.Mutex
	buf     bytes.Buffer
	flushed bool
}

func (w *delayedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	text := p
	if w.secret != "" {
		text = bytes.ReplaceAll(p, []byte(w.secret), []byte("REDACTED"))
	}
	if w.flushed && w.target != nil {
		if _, err := w.target.Write(text); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	w.buf.Write(text)
	return len(p), nil
}

func (w *delayedWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.target != nil {
		// A failed write cannot stop the login, and there is no other place
		// for the message.
		_, _ = w.target.Write(w.buf.Bytes())
		w.buf.Reset()
		w.flushed = true
	}
}

// stop ends the output. It waits for a flush that runs, and after it nothing
// writes to the target.
func (w *delayedWriter) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.target = nil
}

// pending returns the output that the user did not see, for an error message.
func (w *delayedWriter) pending() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	text := strings.TrimSpace(w.buf.String())
	if text == "" {
		return ""
	}
	return ": " + text
}
