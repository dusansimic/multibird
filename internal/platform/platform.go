// Package platform has the parts of multibird that depend on the operating
// system. The other packages use only the interfaces of this package.
package platform

import (
	"context"
	"errors"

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
}

// HostNet reads the networks of the host.
type HostNet interface {
	// Claims returns the networks and addresses that the host uses. It does not
	// include anything that belongs to the interfaces in exclude.
	Claims(ctx context.Context, exclude []string) ([]collision.Claim, error)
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

// Firewall checks the firewall of the host.
type Firewall interface {
	Check(ctx context.Context) ([]Problem, error)
}

// Platform is the set of parts of one operating system. New makes it.
type Platform struct {
	Paths    Paths
	Service  Service
	HostNet  HostNet
	DNS      DNS
	Firewall Firewall
}
