package lab

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
)

type peer struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	IP        netip.Addr `json:"ip"`
	Connected bool       `json:"connected"`
}

type route struct {
	ID      string `json:"id"`
	Network string `json:"network"`
	Peer    string `json:"peer"`
	Enabled bool   `json:"enabled"`
}

// CreateRoute routes cidr into the network through its routing peer, for all
// peers. name must be unique in the network and have at most 40 characters. It
// returns the ID of the route.
func (l *Lab) CreateRoute(ctx context.Context, n Network, name string, cidr netip.Prefix) (string, error) {
	ns, err := l.networkState(n)
	if err != nil {
		return "", err
	}
	return l.createRoute(ctx, n, ns.Token, name, cidr, "")
}

// createRoute routes cidr for the peers of the group, or for all peers if group
// is empty.
func (l *Lab) createRoute(ctx context.Context, n Network, token, name string, cidr netip.Prefix, group string) (string, error) {
	router, err := l.router(ctx, n, token)
	if err != nil {
		return "", err
	}
	if group == "" {
		if group, err = l.groupAll(ctx, n, token); err != nil {
			return "", err
		}
	}

	var created route
	request := map[string]any{
		"network_id": name, "description": "lab", "enabled": true, "peer": router.ID,
		"network": cidr.String(), "metric": 9999, "masquerade": true,
		"groups": []string{group}, "keep_route": false,
	}
	if err := l.call(ctx, n, token, "POST", "/routes", request, &created); err != nil {
		return "", fmt.Errorf("create route %s: %w", cidr, err)
	}
	return created.ID, nil
}

func (l *Lab) groupAll(ctx context.Context, n Network, token string) (string, error) {
	var groups []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := l.call(ctx, n, token, "GET", "/groups", nil, &groups); err != nil {
		return "", fmt.Errorf("list groups: %w", err)
	}
	for _, g := range groups {
		if g.Name == "All" {
			return g.ID, nil
		}
	}
	return "", errors.New(`no group "All"`)
}

// DeleteRoute deletes a route that CreateRoute returned.
func (l *Lab) DeleteRoute(ctx context.Context, n Network, id string) error {
	ns, err := l.networkState(n)
	if err != nil {
		return err
	}
	if err := l.call(ctx, n, ns.Token, "DELETE", "/routes/"+id, nil, nil); err != nil {
		return fmt.Errorf("delete route %s: %w", id, err)
	}
	return nil
}

// SetNetworkRange changes the overlay range of the account. The server gives all
// peers new addresses. This changes the lab for all tests, so set it back.
func (l *Lab) SetNetworkRange(ctx context.Context, n Network, cidr netip.Prefix) error {
	ns, err := l.networkState(n)
	if err != nil {
		return err
	}
	return l.setRange(ctx, n, ns, cidr)
}

func (l *Lab) account(ctx context.Context, n Network, token string) (map[string]any, error) {
	var accounts []map[string]any
	if err := l.call(ctx, n, token, "GET", "/accounts", nil, &accounts); err != nil {
		return nil, fmt.Errorf("read account: %w", err)
	}
	if len(accounts) != 1 {
		return nil, fmt.Errorf("read account: got %d accounts, want 1", len(accounts))
	}
	return accounts[0], nil
}

func (l *Lab) setRange(ctx context.Context, n Network, ns networkState, cidr netip.Prefix) error {
	acc, err := l.account(ctx, n, ns.Token)
	if err != nil {
		return err
	}
	// The API replaces all settings, so send back the current ones.
	settings, ok := acc["settings"].(map[string]any)
	if !ok {
		return errors.New("account has no settings")
	}
	settings["network_range"] = cidr.String()
	if err := l.call(ctx, n, ns.Token, "PUT", "/accounts/"+ns.AccountID, map[string]any{"settings": settings}, nil); err != nil {
		return fmt.Errorf("set network range %s: %w", cidr, err)
	}
	return nil
}

// CreateSetupKey returns a new reusable setup key of the network.
func (l *Lab) CreateSetupKey(ctx context.Context, n Network) (string, error) {
	ns, err := l.networkState(n)
	if err != nil {
		return "", err
	}
	return l.createSetupKey(ctx, n, ns.Token)
}

func (l *Lab) createSetupKey(ctx context.Context, n Network, token string) (string, error) {
	created, err := l.newSetupKey(ctx, n, token, []string{})
	return created.Key, err
}

type setupKey struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

// newSetupKey makes a reusable key. Its peers join the groups.
func (l *Lab) newSetupKey(ctx context.Context, n Network, token string, groups []string) (setupKey, error) {
	var created setupKey
	const thirtyDays = 30 * 24 * 60 * 60
	request := map[string]any{
		"name": "lab", "type": "reusable", "expires_in": thirtyDays,
		"auto_groups": groups, "usage_limit": 0,
	}
	if err := l.call(ctx, n, token, "POST", "/setup-keys", request, &created); err != nil {
		return created, fmt.Errorf("create setup key: %w", err)
	}
	if created.Key == "" {
		return created, errors.New("create setup key: no key in the response")
	}
	return created, nil
}

func (l *Lab) peers(ctx context.Context, n Network, token string) ([]peer, error) {
	var peers []peer
	if err := l.call(ctx, n, token, "GET", "/peers", nil, &peers); err != nil {
		return nil, fmt.Errorf("list peers: %w", err)
	}
	return peers, nil
}

func (l *Lab) router(ctx context.Context, n Network, token string) (peer, error) {
	peers, err := l.peers(ctx, n, token)
	if err != nil {
		return peer{}, err
	}
	i := slices.IndexFunc(peers, func(p peer) bool { return p.Name == routerHostname(n) })
	if i < 0 {
		return peer{}, fmt.Errorf("routing peer %s is not registered", routerHostname(n))
	}
	return peers[i], nil
}

// RouterIP returns the overlay address of the routing peer.
func (l *Lab) RouterIP(ctx context.Context, n Network) (netip.Addr, error) {
	if ip, ok := l.routers.Load(n.Name); ok {
		return ip.(netip.Addr), nil
	}
	ns, err := l.networkState(n)
	if err != nil {
		return netip.Addr{}, err
	}
	p, err := l.router(ctx, n, ns.Token)
	if err != nil {
		return netip.Addr{}, err
	}
	l.routers.Store(n.Name, p.IP)
	return p.IP, nil
}

// PingFromRouter sends one ping from the routing peer of a network. It reports
// whether a reply arrived.
func (l *Lab) PingFromRouter(ctx context.Context, n Network, addr netip.Addr) (bool, error) {
	args := append([]string{"exec", l.peerName(n)}, cleanEnv()...)
	_, err := podman(ctx, nil, append(args, "ping", "-c1", "-W1", "-q", addr.String())...)
	var exit *ExitError
	if errors.As(err, &exit) {
		return false, nil
	}
	return err == nil, err
}

// deletePeers removes the peers with this name from all networks. The networks
// are independent, so it works on all of them at the same time.
func (l *Lab) deletePeers(ctx context.Context, name string) error {
	networks := servers()
	errs := make([]error, len(networks))
	var wg sync.WaitGroup
	for i, n := range networks {
		wg.Go(func() { errs[i] = l.deleteNetworkPeers(ctx, n, name) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (l *Lab) deleteNetworkPeers(ctx context.Context, n Network, name string) error {
	ns, err := l.networkState(n)
	if err != nil {
		return err
	}
	peers, err := l.peers(ctx, n, ns.Token)
	if err != nil {
		return err
	}
	for _, p := range peers {
		if p.Name != name {
			continue
		}
		if err := l.call(ctx, n, ns.Token, "DELETE", "/peers/"+p.ID, nil, nil); err != nil {
			return fmt.Errorf("delete peer %s: %w", name, err)
		}
	}
	return nil
}

// checkNetwork returns nil if the network has the expected range, a connected
// routing peer and the route to its LAN.
func (l *Lab) checkNetwork(ctx context.Context, n Network) error {
	ns, err := l.networkState(n)
	if err != nil {
		return err
	}
	acc, err := l.account(ctx, n, ns.Token)
	if err != nil {
		return err
	}
	settings, _ := acc["settings"].(map[string]any)
	if got := settings["network_range"]; got != n.Overlay.String() {
		return fmt.Errorf("network range is %v, want %s", got, n.Overlay)
	}
	if !n.routed() {
		return nil
	}
	router, err := l.router(ctx, n, ns.Token)
	if err != nil {
		return err
	}
	if !router.Connected {
		return errors.New("routing peer is not connected")
	}
	var routes []route
	if err := l.call(ctx, n, ns.Token, "GET", "/routes", nil, &routes); err != nil {
		return fmt.Errorf("list routes: %w", err)
	}
	ok := slices.ContainsFunc(routes, func(r route) bool {
		return r.Enabled && r.Peer == router.ID && r.Network == n.LAN.String()
	})
	if !ok {
		return fmt.Errorf("no route to %s", n.LAN)
	}
	return nil
}
