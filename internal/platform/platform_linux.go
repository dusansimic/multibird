package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// New returns the parts for Linux with systemd.
func New(paths Paths) (*Platform, error) {
	return &Platform{
		Paths:    paths,
		Service:  systemd{paths: paths},
		HostNet:  &netlinkHostNet{resolvConfs: []string{paths.ResolvedConf(), paths.ResolvConf()}},
		DNS:      resolved{cgroup: paths.ResolvedCgroup()},
		Firewall: nftables{},
	}, nil
}

// resolved checks that systemd-resolved runs. NetBird configures the DNS of each
// interface only with it, and two daemons cannot share one resolv.conf.
type resolved struct {
	cgroup string
}

// Check implements DNS.
func (r resolved) Check(context.Context) ([]Problem, error) {
	// systemd removes the control group of a service that does not run.
	procs, err := os.ReadFile(r.cgroup)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("check systemd-resolved: %w", err)
	}
	if strings.TrimSpace(string(procs)) != "" {
		return nil, nil
	}
	return []Problem{{
		Summary: "systemd-resolved does not run",
		Fix:     "systemctl enable --now systemd-resolved",
		Fatal:   true,
	}}, nil
}

// nftables finds no problems yet.
type nftables struct{}

// Check implements Firewall.
func (nftables) Check(context.Context) ([]Problem, error) { return nil, nil }
