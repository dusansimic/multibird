package platform

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runScript runs a script and returns its output and exit code.
func runScript(t *testing.T, path string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(t.Context(), path, args...) //nolint:gosec // G204: a script that this test wrote
	cmd.Stdout, cmd.Stderr = &out, &errOut
	// The daemons have only the wrappers in PATH.
	cmd.Env = []string{"PATH=" + filepath.Dir(path)}
	var exit *exec.ExitError
	if err := cmd.Run(); errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errOut.String(), code
}

func TestWrapper(t *testing.T) {
	paths := NewPaths(t.TempDir())
	if err := installWrappers(paths); err != nil {
		t.Fatal(err)
	}
	for _, name := range wrapped {
		wrapper := filepath.Join(paths.WrapperDir(), name)
		info, err := os.Stat(wrapper)
		if err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("%s: mode = %v, %v, want 0755", name, info, err)
		}

		// Without the real program, NetBird must see that there is none.
		if _, stderr, code := runScript(t, wrapper, "--version"); code != 127 || !strings.Contains(stderr, "not installed") {
			t.Errorf("%s without the real program: exit code %d, %q", name, code, stderr)
		}

		// The last directory has the program, to check the search.
		dirs := paths.SystemDirs()
		program := filepath.Join(dirs[len(dirs)-1], name)
		if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
			t.Fatal(err)
		}
		fake := "#!/bin/sh\necho \"real $0\"\nfor a in \"$@\"; do echo \"[$a]\"; done\nexit 3\n"
		if err := os.WriteFile(program, []byte(fake), 0o700); err != nil { //nolint:gosec // G306: a test program
			t.Fatal(err)
		}

		for _, args := range [][]string{
			{"-t", "filter", "-S"},
			{"-t", "filter", "-S", "--wait"},
			{"-t", "filter", "-S", "--wait", "5"},
		} {
			stdout, stderr, code := runScript(t, wrapper, args...)
			if code != 1 || stdout != "" || !strings.Contains(stderr, "refused") {
				t.Errorf("%s %v: exit code %d, output %q, %q, want a refusal", name, args, code, stdout, stderr)
			}
		}

		for _, args := range [][]string{
			{},
			{"--version"},
			{"-S"},
			{"-t", "filter", "-S", "INPUT", "--wait"},
			{"-t", "filter", "-S", "--wait", "INPUT"},
			{"-t", "filter", "-S", "--wait", ""},
			{"-t", "filter", "-S", "--wait", "5", "-v"},
			{"-t", "nat", "-S", "--wait"},
			{"-t", "filter", "-I", "INPUT", "1", "-i", "wt-a", "-j", "ACCEPT", "--wait"},
			{"-t", "filter", "-C", "INPUT", "-m", "comment", "--comment", "two words $HOME *"},
		} {
			stdout, stderr, code := runScript(t, wrapper, args...)
			var want strings.Builder
			want.WriteString("real " + program + "\n")
			for _, a := range args {
				want.WriteString("[" + a + "]\n")
			}
			if code != 3 || stdout != want.String() {
				t.Errorf("%s %q: exit code %d, %q, output:\n%s\nwant:\n%s", name, args, code, stderr, stdout, want.String())
			}
		}
	}
}

// A link to the wrapper in a system directory must not make a loop.
func TestWrapperDoesNotRunItself(t *testing.T) {
	paths := NewPaths(t.TempDir())
	if err := installWrappers(paths); err != nil {
		t.Fatal(err)
	}
	dir := paths.SystemDirs()[0]
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(paths.WrapperDir(), "iptables")
	if err := os.Symlink(wrapper, filepath.Join(dir, "iptables")); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runScript(t, wrapper, "--version"); code != 127 {
		t.Errorf("exit code %d, want 127", code)
	}
}
