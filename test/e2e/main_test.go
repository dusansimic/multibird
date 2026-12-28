//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/dusansimic/multibird/test/lab"
)

const reachTimeout = 45 * time.Second

// env is what all tests share. TestMain sets it once.
var env *lab.Lab

// binary is the multibird program that the tests install in their hosts.
var binary string

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "multibird-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	binary = filepath.Join(dir, "multibird")
	if err := errors.Join(build(context.Background(), binary), setup()); err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		return 1
	}
	return m.Run()
}

// build makes a static binary: it runs on the Fedora host of the lab.
func build(ctx context.Context, out string) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", out, "../../cmd/multibird") //nolint:gosec // out is a temporary file of the tests.
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build multibird: %w", err)
	}
	return nil
}

func setup() error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	l, err := lab.Open(".", os.Stderr)
	if err != nil {
		return err
	}
	env = l
	return l.Up(ctx)
}

// startHost starts a host for one test and removes it after the test.
func startHost(t *testing.T) *lab.Host {
	t.Helper()
	h, err := env.StartHost(t.Context(), t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// The context of the test ends before the cleanup runs.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if t.Failed() {
			journal, err := h.Exec(ctx, "journalctl", "--no-pager", "--lines", "80")
			t.Logf("journal of %s (%v):\n%s", h.Name(), err, journal)
		}
		if err := h.Remove(ctx); err != nil {
			t.Error(err)
		}
	})
	return h
}

func run(t *testing.T, h *lab.Host, args ...string) string {
	t.Helper()
	out, err := h.Exec(t.Context(), args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func ping(ctx context.Context, h *lab.Host, addr netip.Addr) (bool, error) {
	_, err := h.Exec(ctx, "ping", "-c1", "-W1", "-q", addr.String())
	var exit *lab.ExitError
	if errors.As(err, &exit) {
		return false, nil
	}
	return err == nil, err
}

// untilReply is a shell command that waits for a reply from the address in $0.
// The loop runs in the host, because each "podman exec" takes long on a busy
// computer. ping waits one second for a reply itself.
const untilReply = `until ping -c1 -W1 -q "$0" >/dev/null 2>&1; do sleep 0.1; done`

func waitReachable(t *testing.T, h *lab.Host, addr netip.Addr) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), reachTimeout)
	defer cancel()
	if _, err := h.Exec(ctx, "sh", "-c", untilReply, addr.String()); err != nil {
		routes, _ := h.Exec(t.Context(), "ip", "route", "show", "table", "all")
		t.Fatalf("no reply from %s: %v\nroutes:\n%s", addr, err, routes)
	}
}

func assertUnreachable(t *testing.T, h *lab.Host, addr netip.Addr) {
	t.Helper()
	for range 3 {
		ok, err := ping(t.Context(), h, addr)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			t.Fatalf("%s responds, want no reply", addr)
		}
	}
}

// routeDevice returns the interface that the host uses to reach addr.
func routeDevice(t *testing.T, h *lab.Host, addr netip.Addr) string {
	t.Helper()
	var routes []struct {
		Dev string `json:"dev"`
	}
	out := run(t, h, "ip", "-json", "route", "get", addr.String())
	if err := json.Unmarshal([]byte(out), &routes); err != nil || len(routes) != 1 {
		t.Fatalf("parse %q: %v", out, err)
	}
	return routes[0].Dev
}
