package lifecycle

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/dusansimic/multibird/internal/netbird"
	"github.com/dusansimic/multibird/internal/platform"
)

// The states of a profile in a ProfileStatus.
const (
	StateStopped      = "stopped"
	StateStarting     = "starting"
	StateConnected    = "connected"
	StateConnecting   = "connecting"
	StateDisconnected = "disconnected"
	StateLogin        = "login necessary"
	StateRejected     = "not started"
	StateFailed       = "failed"
	StateRunning      = "running"
)

// ProfileStatus is the state of one profile.
type ProfileStatus struct {
	Name          string        `json:"name"`
	ManagementURL string        `json:"managementUrl,omitempty"`
	Interface     string        `json:"interface"`
	Port          int           `json:"port"`
	State         string        `json:"state"`
	Enabled       bool          `json:"enabled"`
	Address       string        `json:"address,omitempty"`
	IPv6          string        `json:"ipv6,omitempty"`
	FQDN          string        `json:"fqdn,omitempty"`
	Peers         *PeerCount    `json:"peers,omitempty"`
	Routes        []RouteStatus `json:"routes,omitempty"`
	// GuardSkipped are the routes that the guard removed, because they collide.
	GuardSkipped []SkippedRoute `json:"guardSkipped,omitempty"`
	// Alerts are collisions that the guard found and cannot solve.
	Alerts []string `json:"alerts,omitempty"`
	// Reason tells why the start gate did not permit the last start.
	Reason string `json:"reason,omitempty"`
	// Note tells why some details are not known.
	Note string `json:"note,omitempty"`
}

// PeerCount counts the other computers of a network.
type PeerCount struct {
	Connected int `json:"connected"`
	Total     int `json:"total"`
}

// RouteStatus is a routed network of a profile.
type RouteStatus struct {
	ID       string   `json:"id"`
	Range    string   `json:"range,omitempty"`
	Domains  []string `json:"domains,omitempty"`
	Selected bool     `json:"selected"`
	// SkippedByGuard is true if the guard removed the route.
	SkippedByGuard bool `json:"skippedByGuard,omitempty"`
}

// SkippedRoute is a route that the guard removed from a profile.
type SkippedRoute struct {
	ID       string    `json:"id"`
	Networks []string  `json:"networks"`
	Reason   string    `json:"reason"`
	Since    time.Time `json:"since"`
}

const needRoot = "details need root: use sudo"

// Status returns the state of a profile. It works without root, with less
// details for a user who does not own the profile.
func (m *Manager) Status(ctx context.Context, name string) (ProfileStatus, error) {
	_, p, err := m.profile(name)
	if err != nil {
		return ProfileStatus{}, err
	}
	s := ProfileStatus{Name: name, ManagementURL: p.ManagementURL, Interface: p.Interface(), Port: p.Port()}
	state, err := m.Service.State(ctx, platform.Unit{Profile: name})
	if err != nil {
		return s, err
	}
	s.Enabled = state.Enabled

	// Every user can read the memory of the guard and the claims.
	memory, err := m.Store.GuardMemory(name)
	if err != nil {
		s.Note = err.Error()
	}
	for _, r := range memory.Removed() {
		skipped := SkippedRoute{ID: r.ID, Reason: r.Reason, Since: r.Since}
		for _, n := range r.Networks {
			skipped.Networks = append(skipped.Networks, n.String())
		}
		s.GuardSkipped = append(s.GuardSkipped, skipped)
	}
	if running(state) {
		// Without a claim, there are no alerts.
		claim, err := m.Store.Claim(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.Note = err.Error()
		}
		s.Alerts = claim.Alerts
	}

	rejection, err := m.Store.Rejection(name)
	switch {
	case err == nil:
		s.Reason = strings.TrimSpace(rejection.Reason)
	case !errors.Is(err, fs.ErrNotExist):
		s.Note = err.Error()
	}

	switch {
	case state.Active == platform.StateActive:
		m.daemonStatus(ctx, &s)
	case state.Active == platform.StateActivating:
		s.State = StateStarting
	case state.Active == platform.StateFailed:
		s.State = StateFailed
	case s.Reason != "":
		s.State = StateRejected
	default:
		s.State = StateStopped
	}
	return s, nil
}

func (m *Manager) daemonStatus(ctx context.Context, s *ProfileStatus) {
	s.State = StateRunning
	d := m.Daemon(s.Name)
	status, err := d.Status(ctx)
	if err != nil {
		s.Note = "the daemon does not answer: " + err.Error()
		if errors.Is(err, fs.ErrPermission) {
			s.Note = needRoot
		}
		return
	}
	switch status.Status {
	case netbird.StatusConnected:
		s.State = StateConnected
	case netbird.StatusConnecting:
		s.State = StateConnecting
	case netbird.StatusIdle:
		s.State = StateDisconnected
	case netbird.StatusNeedsLogin, netbird.StatusSessionExpired, netbird.StatusLoginFailed:
		s.State = StateLogin
	}

	full := status.FullStatus
	if full == nil {
		// The daemon gives details only for a connection, and only to root and
		// to the owner of the profile.
		if status.Status == netbird.StatusConnected {
			s.Note = needRoot
		}
		return
	}
	s.Address, s.IPv6, s.FQDN = full.LocalPeer.IP, full.LocalPeer.IPv6, full.LocalPeer.FQDN
	s.Peers = &PeerCount{Total: len(full.Peers)}
	for _, peer := range full.Peers {
		if peer.ConnStatus == netbird.StatusConnected {
			s.Peers.Connected++
		}
	}
	if status.Status != netbird.StatusConnected {
		return
	}
	networks, err := d.Networks(ctx)
	if err != nil {
		s.Note = "cannot list the networks: " + err.Error()
		if errors.Is(err, netbird.ErrPermission) {
			s.Note = needRoot
		}
		return
	}
	for _, n := range networks {
		r := RouteStatus{ID: n.ID, Range: n.Range, Domains: n.Domains, Selected: n.Selected}
		if len(r.Domains) > 0 {
			r.Range = ""
		}
		i := slices.IndexFunc(s.GuardSkipped, func(g SkippedRoute) bool { return g.ID == n.ID })
		switch {
		case i < 0:
		// The user uses it again, and the guard did not see it yet.
		case n.Selected:
			s.GuardSkipped = slices.Delete(s.GuardSkipped, i, i+1)
		default:
			r.SkippedByGuard = true
		}
		s.Routes = append(s.Routes, r)
	}
}
