//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/dusansimic/multibird/test/lab"
)

const reachTimeout = 45 * time.Second

// env is what all tests share. TestMain sets it once.
var env *lab.Lab

func TestMain(m *testing.M) {
	if err := setup(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		os.Exit(1)
	}
	m.Run()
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

func waitReachable(t *testing.T, h *lab.Host, addr netip.Addr) {
	t.Helper()
	err := lab.WaitFor(t.Context(), reachTimeout, "a reply from "+addr.String(), func(ctx context.Context) (bool, error) {
		return ping(ctx, h, addr)
	})
	if err != nil {
		routes, _ := h.Exec(t.Context(), "ip", "route", "show", "table", "all")
		t.Fatalf("%v\nroutes:\n%s", err, routes)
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
