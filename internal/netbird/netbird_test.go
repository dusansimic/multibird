package netbird

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCleanEnv(t *testing.T) {
	got := CleanEnv([]string{"PATH=/bin", "NB_DAEMON_ADDR=x", "WT_SETUP_KEY=y", "NBX=1", "HOME=/root", "NB_X="})
	if want := []string{"PATH=/bin", "NBX=1", "HOME=/root"}; !reflect.DeepEqual(got, want) {
		t.Errorf("CleanEnv() = %v, want %v", got, want)
	}
}

func TestCheckVersion(t *testing.T) {
	for _, v := range []string{"0.85.2", "v0.85.2", "0.85.3", "0.86.0", "1.0.0", "0.100.0"} {
		if err := checkVersion(v); err != nil {
			t.Errorf("checkVersion(%q) = %v, want nil", v, err)
		}
	}
	for _, v := range []string{"0.85.1", "0.84.9", "0.9.0", "development", "dev-abc", "", "0.85"} {
		if err := checkVersion(v); err == nil {
			t.Errorf("checkVersion(%q) = nil, want an error", v)
		}
	}
}

// fakeNetbird writes a program that records its arguments and environment.
func fakeNetbird(t *testing.T, script string) (CLI, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "netbird")
	record := filepath.Join(dir, "record")
	content := "#!/bin/sh\n{ printf 'arg %s\\n' \"$@\"; env; } >" + record + "\n" + script + "\n"
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil { //nolint:gosec // an executable for the test
		t.Fatal(err)
	}
	return CLI{Path: path}, record
}

func recorded(t *testing.T, path string) (args, env []string) {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSuffix(line, "\n")
		if a, ok := strings.CutPrefix(line, "arg "); ok {
			args = append(args, a)
		} else {
			env = append(env, line)
		}
	}
	return args, env
}

func TestUpKeepsTheSetupKeyPrivate(t *testing.T) {
	const key = "0F0F-SECRET-KEY"
	// The fake prints the key, as a broken NetBird could do.
	cli, record := fakeNetbird(t, `echo "bad key `+key+`" >&2; exit 1`)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NB_DAEMON_ADDR", "unix:///elsewhere")
	t.Setenv("NB_SETUP_KEY", "other")
	t.Setenv("SUDO_USER", "someone")

	var out bytes.Buffer
	err := cli.Up(t.Context(), UpOptions{
		Socket: "/run/x/netbird.sock", Interface: "wt-x", Port: 51831,
		ManagementURL: "https://m.test", SetupKeyFile: keyFile, ClientDir: "/var/x/client", Output: &out,
	})
	if err == nil || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "bad key REDACTED") {
		t.Errorf("Up() = %v, want the output of the command without the key", err)
	}
	args, env := recorded(t, record)
	want := []string{
		"--daemon-addr", "unix:///run/x/netbird.sock", "up", "--no-browser",
		"--interface-name", "wt-x", "--wireguard-port", "51831",
		"--management-url", "https://m.test", "--setup-key-file", keyFile,
	}
	if !reflect.DeepEqual(args, want) {
		t.Errorf("arguments = %q, want %q", args, want)
	}
	for _, v := range env {
		if strings.HasPrefix(v, "NB_") || strings.HasPrefix(v, "SUDO_") || strings.Contains(v, key) {
			t.Errorf("environment has %q", v)
		}
	}
	if !slices.Contains(env, "XDG_CONFIG_HOME=/var/x/client") {
		t.Error("environment has no XDG_CONFIG_HOME of the profile")
	}
}

// syncBuffer is a buffer that the timer of Up and the test can both use.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	// delay makes a write slow.
	delay time.Duration
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	time.Sleep(b.delay)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func TestUpShowsTheOutputOfASlowCommand(t *testing.T) {
	cli, _ := fakeNetbird(t, `echo "Use this URL to log in"; sleep 3`)
	var out syncBuffer
	if err := cli.Up(t.Context(), UpOptions{Output: &out}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Use this URL") {
		t.Errorf("output = %q, want the URL", out.String())
	}

	cli, _ = fakeNetbird(t, `echo "Connected"`)
	out.Reset()
	if err := cli.Up(t.Context(), UpOptions{Output: &out}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "" {
		t.Errorf("output of a fast command = %q, want none", out.String())
	}
}

// The command ends while the delayed output is still on its way. The caller can
// use the output after Up, so Up must wait for it.
func TestUpEndsItsOutputBeforeItReturns(t *testing.T) {
	cli, _ := fakeNetbird(t, `echo "Use this URL to log in"; sleep 2.5`)
	out := syncBuffer{delay: 1500 * time.Millisecond}
	if err := cli.Up(t.Context(), UpOptions{Output: &out}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Use this URL") {
		t.Errorf("output at the return of Up = %q, want the URL", out.String())
	}
}

func TestUpReturnsTheCauseOfACancel(t *testing.T) {
	cli, _ := fakeNetbird(t, `exec sleep 30`)
	cause := errors.New("stop now")
	ctx, cancel := context.WithCancelCause(t.Context())
	time.AfterFunc(200*time.Millisecond, func() { cancel(cause) })
	if err := cli.Up(ctx, UpOptions{}); !errors.Is(err, cause) {
		t.Errorf("Up() = %v, want the cause", err)
	}
}

// serve runs a JSON socket that answers like the daemon.
func serve(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	// The path of a socket must be short.
	path := filepath.Join(t.TempDir(), "s")
	var config net.ListenConfig
	l, err := config.Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return NewClient(path)
}

// The bodies are from a daemon of NetBird 0.85.2.
func TestClient(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/daemon.DaemonService/Status":
			_, _ = w.Write([]byte(`{"status":"Connected","fullStatus":{"managementState":{"URL":"http://m.test:80","connected":true,"error":""},` +
				`"signalState":{"URL":"http://m.test:80","connected":true},"localPeerState":{"IP":"100.71.158.2/16","ipv6":"fdbb::1/64","fqdn":"h.netbird.selfhosted"},` +
				`"peers":[{"IP":"100.71.0.1","connStatus":"Idle","bytesRx":"0"}],"relays":[{"URI":"stun:m.test:3478"}],"dnsServers":[],"networksRevision":"3","sshServerState":null},"daemonVersion":"0.85.2"}`))
		case "/daemon.DaemonService/ListNetworks":
			_, _ = w.Write([]byte(`{"routes":[{"ID":"lan-a","range":"192.168.71.0/24","selected":true,"domains":[],"resolvedIPs":{}},` +
				`{"ID":"d","range":"invalid Prefix","selected":true,"domains":["x.test"],"resolvedIPs":{"x.test":{"ips":["10.1.1.1"]}}}]}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":7,"message":"refused","details":[]}`))
		}
	})

	status, err := c.Status(t.Context())
	if err != nil || status.Status != StatusConnected || status.FullStatus.NetworksRevision != 3 ||
		status.FullStatus.LocalPeer.IP != "100.71.158.2/16" || len(status.FullStatus.Peers) != 1 {
		t.Fatalf("Status() = %+v, %v", status, err)
	}
	networks, err := c.Networks(t.Context())
	if err != nil || len(networks) != 2 || networks[1].ResolvedIPs["x.test"].IPs[0] != "10.1.1.1" {
		t.Fatalf("Networks() = %+v, %v", networks, err)
	}
	err = c.DeselectNetworks(t.Context(), []string{"x"})
	if !errors.Is(err, ErrPermission) || !strings.Contains(err.Error(), "refused") {
		t.Errorf("DeselectNetworks() = %v, want ErrPermission with the message", err)
	}
}

func TestClaims(t *testing.T) {
	status := Status{FullStatus: &FullStatus{
		ManagementState: Endpoint{URL: "https://api.test:443"},
		SignalState:     Endpoint{URL: "https://api.test:443"},
		LocalPeer:       LocalPeer{IP: "100.71.158.2/16", IPv6: "fdbb:1:2:3::5/64"},
		Relays: []Relay{
			{URI: "stun:stun.test:3478"},
			{URI: "turn:192.0.2.9:3478?transport=udp"},
			{URI: "rels://gone.test:443"},
		},
		DNSServers: []DNSGroup{
			{Servers: []string{"10.0.0.53:53"}, Domains: []string{"corp.test"}, Enabled: true},
			{Servers: []string{"10.0.0.54:53"}, Enabled: true},
			{Servers: []string{"10.0.0.55:53"}, Domains: []string{"."}, Enabled: true},
			{Servers: []string{"10.0.0.56:53"}, Domains: []string{"."}},
		},
	}}
	networks := []Network{
		{ID: "lan", Range: "192.168.71.0/24", Selected: true},
		{ID: "off", Range: "10.9.0.0/16"},
		{ID: "d", Range: "invalid Prefix", Selected: true, Domains: []string{"x.test"}, ResolvedIPs: map[string]IPList{"x.test": {IPs: []string{"10.1.1.1"}}}},
	}
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "api.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")}, nil
		case "stun.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		default:
			return nil, errors.New("no such host")
		}
	}

	claims, warnings, err := Claims(t.Context(), "work", status, networks, resolve)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range claims {
		if c.Profile != "work" {
			t.Errorf("claim %v has no profile", c)
		}
		got = append(got, string(c.Kind)+" "+c.Prefix.String())
	}
	want := []string{
		"overlay 100.71.0.0/16", "overlay fdbb:1:2:3::/64",
		"routed 192.168.71.0/24", "domain 10.1.1.1/32",
		"dns-all 10.0.0.54/32", "dns-all 10.0.0.55/32",
		"transport 192.0.2.1/32", "transport 192.0.2.2/32", "transport 192.0.2.9/32",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("claims =\n%v\nwant\n%v", got, want)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "gone.test") {
		t.Errorf("warnings = %v, want one for gone.test", warnings)
	}
}

func TestClaimsNeedsAnAddress(t *testing.T) {
	_, _, err := Claims(t.Context(), "work", Status{FullStatus: &FullStatus{}}, nil, Resolve)
	if err == nil {
		t.Error("Claims() without an overlay address = nil error")
	}
	_, _, err = Claims(t.Context(), "work", Status{}, nil, Resolve)
	if !errors.Is(err, ErrPermission) {
		t.Errorf("Claims() without details = %v, want ErrPermission", err)
	}
}

// Select must add to the selection, not replace it.
func TestSelectNetworks(t *testing.T) {
	var path, body string
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		path, body = r.URL.Path, string(data)
		_, _ = w.Write([]byte(`{}`))
	})
	if err := c.SelectNetworks(t.Context(), []string{"lan-a"}); err != nil {
		t.Fatal(err)
	}
	if path != "/daemon.DaemonService/SelectNetworks" || body != `{"append":true,"networkIDs":["lan-a"]}` {
		t.Errorf("request = %s %s", path, body)
	}
}
