package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
)

// New returns the parts for Linux with systemd.
func New(paths Paths) (*Platform, error) {
	return &Platform{
		Paths:   paths,
		Service: systemd{paths: paths},
		HostNet: &netlinkHostNet{
			resolvConfs: []string{paths.ResolvedConf(), paths.ResolvConf()},
			ruleList:    netlink.RuleList,
		},
		DNS:    resolved{cgroup: paths.ResolvedCgroup(), resolvConf: paths.ResolvConf(), nsswitch: paths.NSSwitch()},
		System: linuxSystem{paths: paths},
	}, nil
}

// resolved checks that systemd-resolved runs and that NetBird uses it. NetBird
// configures the DNS of each interface only with it, and two daemons cannot
// share one resolv.conf.
type resolved struct {
	cgroup, resolvConf, nsswitch string
}

// Check implements DNS.
func (r resolved) Check(context.Context) ([]Problem, error) {
	// systemd removes the control group of a service that does not run.
	procs, err := os.ReadFile(r.cgroup)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("check systemd-resolved: %w", err)
	}
	if strings.TrimSpace(string(procs)) == "" {
		return []Problem{{
			Summary: "systemd-resolved does not run",
			Fix:     "systemctl enable --now systemd-resolved",
			Fatal:   true,
		}}, nil
	}
	if r.used() {
		return nil, nil
	}
	return []Problem{{
		Summary: "NetBird would not use systemd-resolved: " + r.resolvConf +
			" does not list 127.0.0.53 and " + r.nsswitch + " has no \"resolve\" before \"dns\"",
		Fix: "ln -sf /run/systemd/resolve/stub-resolv.conf " + r.resolvConf,
	}}, nil
}

// used is the rule of NetBird: it uses systemd-resolved if libc asks it through
// nss-resolve or through its stub address.
func (r resolved) used() bool {
	if data, err := os.ReadFile(r.nsswitch); err == nil && resolveBeforeDNS(string(data)) {
		return true
	}
	servers, err := readResolvConf(r.resolvConf)
	// Without the file, NetBird assumes the stub.
	return err != nil || slices.Contains(servers, netip.AddrFrom4([4]byte{127, 0, 0, 53}))
}

func resolveBeforeDNS(nsswitch string) bool {
	for line := range strings.Lines(nsswitch) {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "hosts:" {
			continue
		}
		for _, source := range fields[1:] {
			switch source {
			case "resolve":
				return true
			case "dns":
				return false
			}
		}
	}
	return false
}
