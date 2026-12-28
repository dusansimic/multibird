package netbird

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// The values of Status.Status.
const (
	StatusIdle           = "Idle"
	StatusConnecting     = "Connecting"
	StatusConnected      = "Connected"
	StatusNeedsLogin     = "NeedsLogin"
	StatusLoginFailed    = "LoginFailed"
	StatusSessionExpired = "SessionExpired"
)

// ErrPermission means that the daemon does not show this to the user.
var ErrPermission = errors.New("the NetBird daemon does not permit this user")

// codePermissionDenied is the gRPC code PermissionDenied.
const codePermissionDenied = 7

// Error is an error that the daemon returned.
type Error struct {
	Method  string
	Code    int
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("NetBird %s: %s", e.Method, e.Message)
}

// Is lets errors.Is find ErrPermission.
func (e *Error) Is(target error) bool {
	return target == ErrPermission && e.Code == codePermissionDenied
}

// Status is the part of the answer of the Status method that multibird uses.
type Status struct {
	Status        string `json:"status"`
	DaemonVersion string `json:"daemonVersion"`
	// FullStatus is nil if the daemon does not permit the details.
	FullStatus *FullStatus `json:"fullStatus"`
}

// FullStatus has the details of a connection.
type FullStatus struct {
	ManagementState Endpoint   `json:"managementState"`
	SignalState     Endpoint   `json:"signalState"`
	LocalPeer       LocalPeer  `json:"localPeerState"`
	Peers           []Peer     `json:"peers"`
	Relays          []Relay    `json:"relays"`
	DNSServers      []DNSGroup `json:"dnsServers"`
	// NetworksRevision is 0 until the daemon got its first network map.
	NetworksRevision uint64 `json:"networksRevision,string"`
}

// Endpoint is the management or the signal server.
type Endpoint struct {
	URL       string `json:"URL"`
	Connected bool   `json:"connected"`
}

// LocalPeer is this computer in the network. IP and IPv6 have a prefix length.
type LocalPeer struct {
	IP   string `json:"IP"`
	IPv6 string `json:"ipv6"`
	FQDN string `json:"fqdn"`
}

// Peer is another computer of the network.
type Peer struct {
	FQDN       string `json:"fqdn"`
	IP         string `json:"IP"`
	ConnStatus string `json:"connStatus"`
}

// Relay is a relay or STUN server.
type Relay struct {
	URI string `json:"URI"`
}

// DNSGroup is a group of name servers that the network sets.
type DNSGroup struct {
	Servers []string `json:"servers"`
	Domains []string `json:"domains"`
	Enabled bool     `json:"enabled"`
}

// Network is a routed network that the profile can use.
type Network struct {
	ID          string            `json:"ID"`
	Range       string            `json:"range"`
	Selected    bool              `json:"selected"`
	Domains     []string          `json:"domains"`
	ResolvedIPs map[string]IPList `json:"resolvedIPs"`
}

// IPList is the list of addresses of a domain.
type IPList struct {
	IPs []string `json:"ips"`
}

// Client calls a daemon through its JSON socket.
type Client struct {
	socket string
	http   *http.Client
}

// requestTimeout ends a call to a daemon that does not answer.
const requestTimeout = 10 * time.Second

// NewClient returns a client for the JSON socket at path. It does not connect.
func NewClient(path string) *Client {
	var dialer net.Dialer
	return &Client{
		socket: path,
		http: &http.Client{
			Timeout: requestTimeout,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", path)
				},
			},
		},
	}
}

// Status returns the state of the daemon with all details.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var status Status
	err := c.call(ctx, "Status", map[string]any{"getFullPeerStatus": true}, &status)
	return status, err
}

// Networks returns the routed networks. It fails if the daemon is not connected.
func (c *Client) Networks(ctx context.Context) ([]Network, error) {
	var res struct {
		Routes []Network `json:"routes"`
	}
	err := c.call(ctx, "ListNetworks", map[string]any{}, &res)
	return res.Routes, err
}

// DeselectNetworks stops the use of these networks. The daemon keeps this in the
// state directory of the profile.
func (c *Client) DeselectNetworks(ctx context.Context, ids []string) error {
	return c.call(ctx, "DeselectNetworks", map[string]any{"networkIDs": ids}, &struct{}{})
}

// SelectNetworks uses these networks again, in addition to the selected ones.
func (c *Client) SelectNetworks(ctx context.Context, ids []string) error {
	return c.call(ctx, "SelectNetworks", map[string]any{"networkIDs": ids, "append": true}, &struct{}{})
}

func (c *Client) call(ctx context.Context, method string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("NetBird %s: %w", method, err)
	}
	// The host name has no meaning for a unix socket.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://netbird/daemon.DaemonService/"+method, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("NetBird %s: %w", method, err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("NetBird %s on %s: %w", method, c.socket, err)
	}
	defer func() { _ = res.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("NetBird %s: %w", method, err)
	}
	if res.StatusCode != http.StatusOK {
		e := &Error{Method: method, Message: res.Status}
		var body struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(data, &body) == nil && body.Message != "" {
			e.Code, e.Message = body.Code, body.Message
		}
		return e
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("NetBird %s: decode the answer: %w", method, err)
	}
	return nil
}
