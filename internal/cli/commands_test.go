package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/internal/lifecycle"
	"github.com/dusansimic/multibird/internal/platform"
)

// testApp is a command line of a normal user. It records what sudo gets.
func testApp(t *testing.T) (a *app, stderr *bytes.Buffer, sudo *[][]string) {
	t.Helper()
	stderr = &bytes.Buffer{}
	sudo = &[][]string{}
	a = newApp(&bytes.Buffer{}, stderr)
	a.root = t.TempDir()
	a.euid = func() int { return 1000 }
	a.sudo = func(args []string) error {
		*sudo = append(*sudo, args)
		return nil
	}
	return a, stderr, sudo
}

// needsPlatform skips a test on a system where no command can run yet.
func needsPlatform(t *testing.T, a *app) {
	t.Helper()
	if _, err := platform.New(platform.NewPaths(a.root)); errors.Is(err, platform.ErrNotSupported) {
		t.Skipf("multibird on %s: %v", runtime.GOOS, err)
	}
}

func TestRootCommandsRunThroughSudo(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	for _, args := range [][]string{
		{"install"},
		{"uninstall"},
		{"add", "work", "--setup-key-file", "-"},
		{"up", "work", "home"},
		{"up", "--all"},
		{"up", "work", "--skip-route", "x", "--allow-overlap", "10.0.0.0/8", "--strict"},
		{"down", "work"},
		{"check", "--json"},
		{"up", "work", "--use-route", "x", "--enable"},
		{"down", "work", "--disable"},
		{"import", "0123abcd", "--as", "home"},
		{"set", "work", "--setup-key-file", "key"},
		{"remove", "work", "--purge", "--yes"},
		{"doctor", "--json"},
		{"uninstall", "--stop", "--purge", "--yes"},
	} {
		a, stderr, sudo := testApp(t)
		if code := a.execute(t.Context(), "v", args); code != 0 {
			t.Errorf("%v: exit code %d: %s", args, code, stderr)
		}
		if len(*sudo) != 1 || !slices.Equal((*sudo)[0], args) {
			t.Errorf("%v: sudo got %q, want the same arguments", args, *sudo)
		}
	}
}

func TestNoColorGoesThroughSudo(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	a, _, sudo := testApp(t)
	a.execute(t.Context(), "v", []string{"down", "work"})
	if want := []string{"--no-color", "down", "work"}; len(*sudo) != 1 || !slices.Equal((*sudo)[0], want) {
		t.Errorf("sudo got %q, want %q", *sudo, want)
	}
}

// A wrong command must fail before sudo asks for a password.
func TestWrongUse(t *testing.T) {
	for _, args := range [][]string{
		{"add"},
		{"add", "default"},
		{"add", "Work"},
		{"add", "work", "--management-url", "example.com"},
		{"add", "work", "--setup-key", "abc"},
		{"up"},
		{"up", "work", "--all"},
		{"up", "a", "b", "--skip-route", "x"},
		{"up", "a", "b", "--allow-overlap", "10.0.0.0/8"},
		{"up", "a", "--allow-overlap", "10.0.0.1"},
		{"down"},
		{"down", "a", "--all"},
		{"exec", "work"},
		{"exec", "work", "status"},
		{"exec", "work", "--"},
		{"exec", "work", "--", "--daemon-addr=unix:///x", "status"},
		{"status", "a", "b"},
		{"list", "a"},
		{"gate"},
		{"--nope"},
		{"up", "a", "--skip-route", "x", "--use-route", "x"},
		{"up", "a", "b", "--use-route", "x"},
		{"import"},
		{"import", "x", "--as", "Work"},
		{"set", "work"},
		{"set", "work", "--management-url", "example.com"},
		{"remove"},
		{"remove", "../x"},
		{"doctor", "work"},
		{"uninstall", "work"},
	} {
		a, stderr, sudo := testApp(t)
		if code := a.execute(t.Context(), "v", args); code != 2 {
			t.Errorf("%v: exit code %d, want 2: %s", args, code, stderr)
		}
		if len(*sudo) != 0 {
			t.Errorf("%v: ran sudo", args)
		}
	}
}

func TestExitCode(t *testing.T) {
	collision := fmt.Errorf("profile a: %w", lifecycle.ErrCollision)
	login := fmt.Errorf("profile b: %w", lifecycle.ErrLoginRequired)
	other := errors.New("boom")
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "success", err: nil, want: 0},
		{name: "error", err: other, want: 1},
		{name: "usage", err: usageError{other}, want: 2},
		{name: "collision", err: collision, want: 3},
		{name: "login", err: login, want: 4},
		{name: "exec", err: statusError(7), want: 7},
		{name: "one joined failure", err: errors.Join(collision), want: 3},
		{name: "collision before login", err: errors.Join(login, collision), want: 3},
		{name: "error before all", err: errors.Join(collision, other, login), want: 1},
		// The cleanup after a collision failed.
		{name: "nested", err: errors.Join(errors.Join(collision, other), login), want: 1},
	}
	for _, tt := range tests {
		if got := exitCode(tt.err); got != tt.want {
			t.Errorf("%s: exitCode() = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestColorize(t *testing.T) {
	in := "work   routes 1\nBLOCK  10.0.0.0/8  work route\nWARN   10.0.0.0/8  x\n       WARNING is text\n"
	want := "work   routes 1\n" + red + "BLOCK" + reset + "  10.0.0.0/8  work route\n" +
		yellow + "WARN" + reset + "   10.0.0.0/8  x\n       WARNING is text\n"
	if got := colorize(in); got != want {
		t.Errorf("colorize() = %q, want %q", got, want)
	}
}

func TestReadSetupKey(t *testing.T) {
	key, err := readSetupKey("-", strings.NewReader("  ABC-123 \n\n"))
	if err != nil || string(key) != "ABC-123\n" {
		t.Errorf("readSetupKey() = %q, %v", key, err)
	}
	for _, in := range []io.Reader{strings.NewReader(""), strings.NewReader("a b"), strings.NewReader(strings.Repeat("x", maxKeySize+1))} {
		if _, err := readSetupKey("-", in); err == nil {
			t.Error("readSetupKey() accepted a file without exactly one key")
		}
	}
}
