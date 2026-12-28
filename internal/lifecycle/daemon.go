package lifecycle

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/dusansimic/multibird/internal/collision"
	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
)

// reading is the state of a daemon at one time.
type reading struct {
	status   netbird.Status
	networks []netbird.Network
}

func needsLogin(status string) bool {
	return status == netbird.StatusNeedsLogin || status == netbird.StatusSessionExpired
}

// waitDaemon waits until the daemon of a unit answers.
func (m *Manager) waitDaemon(ctx context.Context, unit platform.Unit) (netbird.Status, error) {
	d := m.Daemon(unit.Profile)
	deadline := time.Now().Add(m.Timing.DaemonTimeout)
	for {
		status, err := d.Status(ctx)
		if err == nil {
			return status, nil
		}
		if err := m.stillRuns(ctx, unit); err != nil {
			return netbird.Status{}, err
		}
		if time.Now().After(deadline) {
			return netbird.Status{}, fmt.Errorf("the daemon of profile %s does not answer: %w", unit.Profile, err)
		}
		if err := sleep(ctx, m.Timing.Poll); err != nil {
			return netbird.Status{}, err
		}
	}
}

// stillRuns fails if the unit of a daemon stopped.
func (m *Manager) stillRuns(ctx context.Context, unit platform.Unit) error {
	state, err := m.Service.State(ctx, unit)
	if err != nil {
		return err
	}
	if !running(state) {
		return fmt.Errorf("the daemon of profile %s stopped (%s): see journalctl -u '%s@%s'",
			unit.Profile, state.Active, unitPrefix(unit), unit.Profile)
	}
	return nil
}

func unitPrefix(unit platform.Unit) string {
	if unit.Probe {
		return "multibird-probe"
	}
	return "multibird"
}

// stableReading waits until the daemon is connected, has a network map, and two
// reads give the same networks.
func (m *Manager) stableReading(ctx context.Context, unit platform.Unit, timeout time.Duration) (reading, error) {
	d := m.Daemon(unit.Profile)
	deadline := time.Now().Add(timeout)
	var previous *reading
	for {
		current, problem := read(ctx, d)
		wait := m.Timing.Poll
		switch {
		case problem == nil:
			if previous != nil && reflect.DeepEqual(fingerprint(*previous), fingerprint(current)) {
				return current, nil
			}
			previous, wait = &current, m.Timing.Stable
		case errors.Is(problem, netbird.ErrPermission):
			return reading{}, problem
		case needsLogin(current.status.Status):
			return reading{}, fmt.Errorf("profile %s: %w", unit.Profile, ErrLoginRequired)
		default:
			previous = nil
			if err := m.stillRuns(ctx, unit); err != nil {
				return reading{}, err
			}
		}
		if time.Now().After(deadline) {
			if problem == nil {
				problem = errors.New("the networks change all the time")
			}
			return reading{}, fmt.Errorf("profile %s is not ready after %s: %w", unit.Profile, timeout, problem)
		}
		if err := sleep(ctx, wait); err != nil {
			return reading{}, err
		}
	}
}

// read returns an error if the daemon is not connected yet.
func read(ctx context.Context, d Daemon) (reading, error) {
	var r reading
	var err error
	if r.status, err = d.Status(ctx); err != nil {
		return r, err
	}
	if r.status.Status != netbird.StatusConnected {
		return r, fmt.Errorf("the status is %q", r.status.Status)
	}
	if r.status.FullStatus == nil {
		return r, netbird.ErrPermission
	}
	// Before the first network map, the list of networks is empty.
	if r.status.FullStatus.NetworksRevision == 0 {
		return r, errors.New("no network map yet")
	}
	r.networks, err = listNetworks(ctx, d)
	return r, err
}

// fingerprint returns the parts of a reading that give claims, in a fixed order.
func fingerprint(r reading) any {
	full := r.status.FullStatus
	var relays []string
	for _, relay := range full.Relays {
		relays = append(relays, relay.URI)
	}
	slices.Sort(relays)

	networks := slices.Clone(r.networks)
	slices.SortFunc(networks, func(a, b netbird.Network) int { return cmp.Compare(a.ID, b.ID) })
	for i := range networks {
		resolved := map[string]netbird.IPList{}
		for domain, list := range networks[i].ResolvedIPs {
			ips := slices.Clone(list.IPs)
			slices.Sort(ips)
			resolved[domain] = netbird.IPList{IPs: ips}
		}
		networks[i].ResolvedIPs = resolved
	}

	return []any{
		full.LocalPeer, full.ManagementState.URL, full.SignalState.URL,
		relays, full.DNSServers, networks,
	}
}

// claims turns a reading into claims and logs the servers without an address.
func (m *Manager) claims(ctx context.Context, profile string, r reading) ([]collision.Claim, error) {
	claims, warnings, err := netbird.Claims(ctx, profile, r.status, r.networks, m.Resolve)
	for _, w := range warnings {
		m.logf("warning: profile %s: %s", profile, w)
	}
	return claims, err
}
