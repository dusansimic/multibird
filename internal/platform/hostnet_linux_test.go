package platform

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestDumpRetries(t *testing.T) {
	cases := []struct {
		name      string
		errs      []error // one for each call, then success
		wantCalls int
		wantErr   error
	}{
		{name: "success", wantCalls: 1},
		{
			name:      "interrupted dump and system call",
			errs:      []error{netlink.ErrDumpInterrupted, unix.EINTR},
			wantCalls: 3,
		},
		{name: "other error", errs: []error{unix.EPERM}, wantCalls: 1, wantErr: unix.EPERM},
		{
			name:      "never complete",
			errs:      slices.Repeat([]error{netlink.ErrDumpInterrupted}, dumpAttempts),
			wantCalls: dumpAttempts,
			wantErr:   netlink.ErrDumpInterrupted,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			out, err := dump(t.Context(), func() ([]int, error) {
				calls++
				if calls <= len(tc.errs) {
					// netlink gives a partial result together with the error.
					return []int{0}, tc.errs[calls-1]
				}
				return []int{1, 2}, nil
			})
			if calls != tc.wantCalls {
				t.Errorf("calls = %d, want %d", calls, tc.wantCalls)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && !slices.Equal(out, []int{1, 2}) {
				t.Errorf("result = %v", out)
			}
			if tc.wantErr != nil && out != nil {
				t.Errorf("result = %v with an error", out)
			}
		})
	}
}

func TestDumpStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := dump(ctx, func() ([]int, error) {
		t.Error("list was called")
		return nil, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
}

// A kernel with ipv6.disable=1 has no IPv6 rules and says so with an error.
func TestClaimsWithoutIPv6(t *testing.T) {
	var asked []int
	h := &netlinkHostNet{ruleList: func(family int) ([]netlink.Rule, error) {
		asked = append(asked, family)
		if family == netlink.FAMILY_V6 {
			return nil, unix.EAFNOSUPPORT
		}
		return nil, nil
	}}
	if _, err := h.Claims(t.Context(), nil); err != nil {
		t.Errorf("Claims() = %v", err)
	}
	if !slices.Equal(asked, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}) {
		t.Errorf("families = %v", asked)
	}

	// Any other error stays one: an incomplete list can hide a collision.
	h.ruleList = func(int) ([]netlink.Rule, error) { return nil, unix.EPERM }
	if _, err := h.Claims(t.Context(), nil); !errors.Is(err, unix.EPERM) {
		t.Errorf("Claims() = %v, want EPERM", err)
	}
}

func TestDNSServers(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	first := write("first", "# comment\nsearch example.test\nnameserver 192.0.2.1\n"+
		"nameserver fe80::1%2\nnameserver ::ffff:192.0.2.3\nnameserver not-an-address\nnameserver\n")
	second := write("second", "nameserver 192.0.2.2\n")
	missing := filepath.Join(dir, "missing")

	cases := []struct {
		name    string
		paths   []string
		want    []string
		wantErr bool
	}{
		{name: "first file", paths: []string{first, second}, want: []string{"192.0.2.1", "fe80::1", "192.0.2.3"}},
		{name: "second if the first does not exist", paths: []string{missing, second}, want: []string{"192.0.2.2"}},
		{name: "no file", paths: []string{missing}},
		{name: "a file that cannot be read", paths: []string{dir, second}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			servers, err := (&netlinkHostNet{resolvConfs: tc.paths}).dnsServers()
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error: %t", err, tc.wantErr)
			}
			var got []string
			for _, s := range servers {
				got = append(got, s.String())
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("servers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLinkLabel(t *testing.T) {
	for _, tc := range []struct{ name, typ, encap, want string }{
		{"enp5s0", "device", "ether", "local LAN"},
		{"enp5s0.10", "vlan", "ether", "local LAN"},
		{"docker0", "bridge", "ether", "Docker"},
		{"br-3f1c9a0b1c2d", "bridge", "ether", "Docker"},
		{"br-lan", "bridge", "ether", "bridge"},
		{"virbr0", "bridge", "ether", "libvirt"},
		{"podman1", "bridge", "ether", "Podman"},
		{"wg0", "wireguard", "none", "VPN"},
		{"tun0", "tuntap", "none", "VPN"},
		{"tailscale0", "tuntap", "none", "VPN"},
		{"ppp0", "device", "ppp", "VPN"},
		{"lo", "device", "loopback", "loopback interface"},
		{"veth12", "veth", "ether", "veth interface"},
	} {
		if got := linkLabel(tc.name, tc.typ, tc.encap); got != tc.want {
			t.Errorf("linkLabel(%s, %s, %s) = %q, want %q", tc.name, tc.typ, tc.encap, got, tc.want)
		}
	}
}

func TestPrefixOf(t *testing.T) {
	if p, ok := prefixOf(nil); ok {
		t.Errorf("prefixOf(nil) = %v", p)
	}
	addr := netip.MustParseAddr("192.168.1.5").As16()
	n := netipNet(addr[:], 24, 32)
	if p, ok := prefixOf(n); !ok || p != netip.MustParsePrefix("192.168.1.0/24") {
		t.Errorf("prefixOf(%v) = %v, %t", n, p, ok)
	}
}
