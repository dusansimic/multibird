package lab

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOpenPrefixDependsOnWorktree(t *testing.T) {
	worktree := func() string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	prefix := func(dir string) string {
		l, err := Open(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l.Prefix()
	}

	first, second := worktree(), worktree()
	if prefix(first) != prefix(filepath.Join(first, "sub")) {
		t.Error("a subdirectory has a different prefix than its worktree")
	}
	if prefix(first) == prefix(second) {
		t.Error("two worktrees have the same prefix")
	}
	if got := prefix(first); len(got) != len("multibird-12345678-") || !strings.HasPrefix(got, "multibird-") {
		t.Errorf("prefix = %q", got)
	}
}

func TestOpenOutsideWorktree(t *testing.T) {
	if l, err := Open(t.TempDir(), nil); err == nil {
		t.Errorf("Open() outside a Go module gave the prefix %q, want an error", l.Prefix())
	}
}

func TestWaitFor(t *testing.T) {
	ctx := t.Context()

	calls := 0
	err := WaitFor(ctx, 5*time.Second, "third call", func(context.Context) (bool, error) {
		calls++
		return calls == 3, nil
	})
	if err != nil || calls != 3 {
		t.Errorf("err = %v after %d calls, want success after 3", err, calls)
	}

	broken := errors.New("broken")
	err = WaitFor(ctx, 5*time.Second, "error", func(context.Context) (bool, error) { return false, broken })
	if !errors.Is(err, broken) {
		t.Errorf("err = %v, want the error of the check", err)
	}

	err = WaitFor(ctx, 10*time.Millisecond, "never", func(context.Context) (bool, error) { return false, nil })
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "never") {
		t.Errorf("err = %v, want a timeout that names what it waited for", err)
	}
}

func TestSplitResponse(t *testing.T) {
	body, status, err := splitResponse("{\n \"a\": 1\n}\n200")
	if err != nil || status != 200 || body != "{\n \"a\": 1\n}" {
		t.Errorf("got %q, %d, %v", body, status, err)
	}
	if _, _, err := splitResponse("curl failed"); err == nil {
		t.Error("want an error for output without a status code")
	}
}

func TestHostnameFor(t *testing.T) {
	tests := []struct{ label, want string }{
		{label: "TestRouteTable/default_routing", want: "testroutetable-default-r-x1"},
		{label: "___", want: "h-x1"},
		{label: "ok", want: "ok-x1"},
	}
	for _, tt := range tests {
		if got := hostnameFor(tt.label, "x1"); got != tt.want {
			t.Errorf("hostnameFor(%q) = %q, want %q", tt.label, got, tt.want)
		}
	}
}

// All processes of one lab share the places for hosts.
func TestSlots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the lab needs a Unix system")
	}
	open := func() *Lab {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := Open(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l := open()
	t.Cleanup(func() {
		paths, _ := filepath.Glob(l.lockPath("*"))
		for _, path := range paths {
			_ = os.Remove(path)
		}
	})
	short := func() (func(), error) {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		return l.slot(ctx)
	}
	var releases []func()
	for range maxHosts {
		release, err := short()
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	if _, err := short(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("one host too many: %v", err)
	}
	releases[3]()
	release, err := short()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range append(releases, release) {
		r()
	}
}
