package platform

import (
	"context"
	"errors"
	"fmt"
)

var errNotImplemented = errors.New("not implemented yet")

// New returns the parts for Linux with systemd.
func New(paths Paths) (*Platform, error) {
	return &Platform{
		Paths:    paths,
		Service:  systemd{},
		HostNet:  &netlinkHostNet{resolvConfs: []string{paths.ResolvedConf(), paths.ResolvConf()}},
		DNS:      resolved{},
		Firewall: nftables{},
	}, nil
}

type systemd struct{}

func (systemd) err() error { return fmt.Errorf("systemd service: %w", errNotImplemented) }

func (s systemd) Install(context.Context) error                  { return s.err() }
func (s systemd) Uninstall(context.Context) error                { return s.err() }
func (s systemd) Start(context.Context, Unit) error              { return s.err() }
func (s systemd) Stop(context.Context, Unit) error               { return s.err() }
func (s systemd) SetEnabled(context.Context, string, bool) error { return s.err() }
func (s systemd) State(context.Context, Unit) (UnitState, error) { return UnitState{}, s.err() }

type resolved struct{}

func (resolved) Check(context.Context) ([]Problem, error) {
	return nil, fmt.Errorf("DNS check: %w", errNotImplemented)
}

type nftables struct{}

func (nftables) Check(context.Context) ([]Problem, error) {
	return nil, fmt.Errorf("firewall check: %w", errNotImplemented)
}
