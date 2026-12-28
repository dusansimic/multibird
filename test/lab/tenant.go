package lab

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
)

// Tenant is a group of peers in one network. Its routes go only to these peers,
// so that tests that run in parallel do not see the routes of each other.
type Tenant struct {
	// SetupKey registers peers in the group.
	SetupKey string

	lab     *Lab
	network Network
	token   string
	group   string
	key     string
	routes  []string
}

// NewTenant makes a group and a setup key for it. name must be unique in the
// network.
func (l *Lab) NewTenant(ctx context.Context, n Network, name string) (*Tenant, error) {
	ns, err := l.networkState(n)
	if err != nil {
		return nil, err
	}
	var group struct {
		ID string `json:"id"`
	}
	if err := l.call(ctx, n, ns.Token, "POST", "/groups", map[string]any{"name": name}, &group); err != nil {
		return nil, fmt.Errorf("create group %s: %w", name, err)
	}
	t := &Tenant{lab: l, network: n, token: ns.Token, group: group.ID}
	key, err := l.newSetupKey(ctx, n, ns.Token, []string{group.ID})
	if err != nil {
		return nil, errors.Join(err, t.Remove(ctx))
	}
	t.key, t.SetupKey = key.ID, key.Key
	return t, nil
}

// CreateRoute routes cidr for the peers of the tenant. name is the network ID
// that the peers see. It must be unique in the network and have at most 40
// characters.
func (t *Tenant) CreateRoute(ctx context.Context, name string, cidr netip.Prefix) error {
	id, err := t.lab.createRoute(ctx, t.network, t.token, name, cidr, t.group)
	if err != nil {
		return err
	}
	t.routes = append(t.routes, id)
	return nil
}

// Remove deletes the routes, the setup key and the group. Remove the peers
// before it.
func (t *Tenant) Remove(ctx context.Context) error {
	var errs []error
	for _, id := range t.routes {
		errs = append(errs, t.lab.call(ctx, t.network, t.token, "DELETE", "/routes/"+id, nil, nil))
	}
	if t.key != "" {
		errs = append(errs, t.lab.call(ctx, t.network, t.token, "DELETE", "/setup-keys/"+t.key, nil, nil))
	}
	errs = append(errs, t.lab.call(ctx, t.network, t.token, "DELETE", "/groups/"+t.group, nil, nil))
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("remove the group of the tenant: %w", err)
	}
	return nil
}
