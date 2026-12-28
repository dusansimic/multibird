// Package platform has the parts of multibird that depend on the operating
// system. The other packages use only the interfaces of this package.
package platform

import (
	"context"
	"errors"
	"net/netip"

	"github.com/dusansimic/multibird/internal/collision"
)

// ErrNotSupported is the error of New on a system that multibird does not
// support.
var ErrNotSupported = errors.New("not supported yet")

// Unit is one NetBird daemon that the service manager runs.
type Unit struct {
	Profile string
	// Probe selects the daemon for the dry run, without a network interface.
	Probe bool
}

// ActiveState is the state of a unit.
type ActiveState string

// The states of a unit.
const (
	StateActive       ActiveState = "active"
	StateActivating   ActiveState = "activating"
	StateDeactivating ActiveState = "deactivating"
	StateInactive     ActiveState = "inactive"
	StateFailed       ActiveState = "failed"
)

// UnitState tells if a unit runs and if it starts at boot.
type UnitState struct {
	Active  ActiveState
	Enabled bool
	// Result tells why the unit is not active, for example "exec-condition" if
	// the start gate skipped it.
	Result string
}

// Service controls the daemons of the profiles.
type Service interface {
	// Install writes the unit definitions. They run the NetBird program at the
	// path netbird. Uninstall removes them.
	Install(ctx context.Context, netbird string) error
	Uninstall(ctx context.Context) error
	// Start can return nil also if the start gate skipped the unit. Read the
	// state after it.
	Start(ctx context.Context, unit Unit) error
	Stop(ctx context.Context, unit Unit) error
	State(ctx context.Context, unit Unit) (UnitState, error)
	// SetEnabled controls the start of a profile at boot.
	SetEnabled(ctx context.Context, profile string, enabled bool) error
	// Instances returns the profiles that have a unit: one that the service
	// manager knows, or one that starts at boot. Some can be unknown to the
	// registry.
	Instances(ctx context.Context) ([]string, error)
	// StartGuard starts the guard, which runs while a profile runs. The units
	// of the profiles start it too, so this only brings back one that was
	// stopped.
	StartGuard(ctx context.Context) error
	GuardState(ctx context.Context) (UnitState, error)
}

// HostNet reads the networks of the host.
type HostNet interface {
	// Claims returns the networks and addresses that the host uses. It does not
	// include anything that belongs to the interfaces in exclude.
	Claims(ctx context.Context, exclude []string) ([]collision.Claim, error)
	// Routes returns the destinations of the routes of one interface in the
	// main table, without those that never collide. These are the networks that
	// NetBird installed on it.
	Routes(ctx context.Context, iface string) ([]netip.Prefix, error)
	// HasInterface reports whether an interface exists, also one without an
	// address or a route.
	HasInterface(ctx context.Context, iface string) (bool, error)
}

// Problem is one thing on the host that does not let a profile work correctly.
type Problem struct {
	Summary string
	// Fix tells the user what to do.
	Fix string
	// Fatal means that a profile must not start.
	Fatal bool
}

// DNS checks the DNS setup of the host.
type DNS interface {
	Check(ctx context.Context) ([]Problem, error)
}

// Leftover is a part of the network setup that a daemon made and did not
// remove, for example after it was killed.
type Leftover struct {
	Profile string
	// What names the thing, for example "interface wt-work".
	What string
	// Command removes it.
	Command []string
	// Rule is true for a rule of iptables. It can be an identical rule of the
	// user, so it is only removed after a daemon that did not stop cleanly.
	Rule bool
}

// The owners of a FilterChain that NetBird handles without a rule of the user.
const (
	// OwnerIptables is a table of iptables. Each daemon adds its own rules
	// with the iptables program.
	OwnerIptables = "iptables"
	// OwnerFirewalld is the table of firewalld. Each daemon adds its interface
	// to the trusted zone.
	OwnerFirewalld = "firewalld"
)

// FilterChain is a firewall chain that is not of NetBird and that sees incoming
// or forwarded packets.
type FilterChain struct {
	Family, Table, Name string
	// Hook is "input" or "forward".
	Hook string
	// Owner is empty for a chain in which all daemons share one set of rules.
	Owner string
	// Drops is true if the chain drops the packets that no rule accepts.
	Drops bool
	// Accepts has the incoming interfaces that a rule accepts without other
	// conditions. A name can end in "*".
	Accepts []string
	// Replies has the outgoing interfaces for which a rule accepts the packets
	// of established connections.
	Replies []string
}

// System reads and cleans the parts of the host that no profile owns.
type System interface {
	// Leftovers returns what the daemons of these profiles left behind. A nil
	// list means all profiles that have a name of the form of multibird. Call
	// it only for profiles that do not run, or ignore the running ones.
	Leftovers(ctx context.Context, profiles []string) ([]Leftover, error)
	// Remove removes one leftover.
	Remove(ctx context.Context, l Leftover) error
	// NormalService is the state of the NetBird service that is not managed by
	// multibird. It is active also if a daemon listens on the default socket.
	NormalService(ctx context.Context) (UnitState, error)
	// Installation compares the installed files with what Install writes for
	// the NetBird program netbird and the multibird program self. notes has
	// facts that are not problems.
	Installation(ctx context.Context, netbird, self string) (problems []Problem, notes []string, err error)
	// FilterChains returns the firewall chains.
	FilterChains(ctx context.Context) ([]FilterChain, error)
	// UDPPorts returns the local UDP ports that are in use.
	UDPPorts() (map[int]bool, error)
}

// Platform is the set of parts of one operating system. New makes it.
type Platform struct {
	Paths   Paths
	Service Service
	HostNet HostNet
	DNS     DNS
	System  System
}
