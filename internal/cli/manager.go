package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/dusansimic/multibird/internal/lifecycle"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
	"github.com/dusansimic/multibird/internal/text"
)

// manager connects the lifecycle to this system.
func (a *app) manager() (*lifecycle.Manager, *platform.Platform, error) {
	paths := platform.NewPaths(a.root)
	system, err := platform.New(paths)
	if err != nil {
		return nil, nil, err
	}
	store := registry.New(paths)
	return &lifecycle.Manager{
		Paths:   paths,
		Store:   store,
		Service: system.Service,
		HostNet: system.HostNet,
		DNS:     system.DNS,
		System:  system.System,
		NetBird: netbird.CLI{Path: paths.Netbird()},
		Daemon: func(profile string) lifecycle.Daemon {
			return netbird.NewClient(paths.JSONSocket(profile))
		},
		Resolve: netbird.Resolve,
		Lock:    store.Lock,
		Timing:  lifecycle.DefaultTiming(),
		// Messages have names and errors from servers, also in the journal.
		Log: func(format string, args ...any) {
			_, _ = fmt.Fprintln(a.stderr, "multibird:", text.Lines(fmt.Sprintf(format, args...)))
		},
	}, system, nil
}

// login tells the lifecycle if a user can log in now.
func (a *app) login() lifecycle.Login {
	l := lifecycle.Login{Terminal: a.isTerminal(a.stderr), Output: text.NewWriter(a.stderr)}
	// The user who ran sudo can then read the status without root.
	if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && uid > 0 {
		l.Owner = uid
	}
	return l
}

// allOrNamed returns the profiles of a command with names or --all.
func allOrNamed(ctx context.Context, m *lifecycle.Manager, all bool, args []string) ([]string, error) {
	if !all {
		return args, nil
	}
	reg, err := m.Store.Load()
	if err != nil {
		return nil, err
	}
	names := reg.Names()
	if len(names) == 0 {
		return nil, errors.New("there is no profile: add one with multibird add")
	}
	return names, ctx.Err()
}
