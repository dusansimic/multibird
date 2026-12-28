// Package lab is the test lab of multibird: two independent NetBird networks in
// rootless Podman, each with a management server and a routing peer that has a
// LAN behind it. Tests start their own host containers in this lab.
//
// All containers, the network and the image carry a prefix that depends on the
// path of the worktree, so that many worktrees can use the lab together. The lab
// publishes no ports.
package lab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	clientImage = "docker.io/netbirdio/netbird:0.85.2"
	serverImage = "docker.io/netbirdio/netbird-server:0.85.2"

	// dnsDomain is the domain of the container names in a Podman network.
	// systemd-resolved does not send single label names to DNS servers, so the
	// lab uses full names.
	dnsDomain = "dns.podman"

	stateDirName = ".lab"
)

// Network describes one of the two NetBird networks of the lab.
type Network struct {
	// Name is "a" or "b".
	Name string
	// Overlay is the network range of the account.
	Overlay netip.Prefix
	// LAN is behind the routing peer. The lab routes it into the network.
	LAN netip.Prefix
	// LANAddr is an address in the LAN that responds to ping.
	LANAddr netip.Addr
}

// NetworkA returns the first network of the lab.
func NetworkA() Network { return newNetwork("a", 71) }

// NetworkB returns the second network of the lab.
func NetworkB() Network { return newNetwork("b", 72) }

// NetworkC has its own server and the same overlay range as network A. It has
// no routing peer and no LAN. It is for tests of a collision between two
// overlay ranges: a change of the range of A or B would disturb other tests.
func NetworkC() Network {
	return Network{Name: "c", Overlay: NetworkA().Overlay}
}

// Networks returns the networks of the lab that have a routing peer.
func Networks() []Network { return []Network{NetworkA(), NetworkB()} }

// servers returns all networks with a management server.
func servers() []Network { return append(Networks(), NetworkC()) }

// routed reports whether the network has a routing peer with a LAN.
func (n Network) routed() bool { return n.LAN.IsValid() }

func newNetwork(name string, n byte) Network {
	// The LAN address is unusual on purpose: a ping must not be able to reach
	// a router in the real network of the computer.
	return Network{
		Name:    name,
		Overlay: netip.PrefixFrom(netip.AddrFrom4([4]byte{100, n, 0, 0}), 16),
		LAN:     netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, n, 0}), 24),
		LANAddr: netip.AddrFrom4([4]byte{192, 168, n, 213}),
	}
}

// Lab is the lab of one worktree.
type Lab struct {
	root   string
	prefix string
	log    io.Writer
	// routers keeps the address of each routing peer, which does not change
	// while the lab runs.
	routers sync.Map
}

// Open returns the lab of the worktree that contains dir. It writes progress
// messages to log. Open does not start anything.
func Open(dir string, log io.Writer) (*Lab, error) {
	root, err := findRoot(dir)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = io.Discard
	}
	return &Lab{root: root, prefix: prefixFor(root), log: log}, nil
}

// findRoot returns the directory with go.mod at or above dir.
func findRoot(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("find worktree: %w", err)
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("find worktree: %w", err)
	}
	for d := abs; ; {
		_, err := os.Stat(filepath.Join(d, "go.mod"))
		if err == nil {
			return d, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("find worktree: %w", err)
		}
		parent := filepath.Dir(d)
		if parent == d {
			return "", fmt.Errorf("find worktree: no go.mod at or above %s", abs)
		}
		d = parent
	}
}

func prefixFor(root string) string {
	sum := sha256.Sum256([]byte(root))
	return "multibird-" + hex.EncodeToString(sum[:4]) + "-"
}

// Prefix is the name prefix of all Podman objects of this lab.
func (l *Lab) Prefix() string { return l.prefix }

// Image is the name of the host image.
func (l *Lab) Image() string { return "localhost/" + l.prefix + "host:latest" }

// ManagementURL is the address of the management server of a network, as the
// containers in the lab see it.
func (l *Lab) ManagementURL(n Network) string {
	return "http://" + l.serverName(n) + "." + dnsDomain + ":80"
}

func (l *Lab) networkName() string         { return l.prefix + "net" }
func (l *Lab) apiName() string             { return l.prefix + "api" }
func (l *Lab) serverName(n Network) string { return l.prefix + "mgmt-" + n.Name }
func (l *Lab) peerName(n Network) string   { return l.prefix + "peer-" + n.Name }

// routerHostname is the name of the routing peer in its NetBird network.
func routerHostname(n Network) string { return "peer-" + n.Name }

func (l *Lab) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(l.log, "lab: "+format+"\n", args...)
}

// Up starts the lab. If the lab already works, Up changes nothing. If a part of
// it does not work, Up builds the lab again.
func (l *Lab) Up(ctx context.Context) error {
	unlock, err := l.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := l.buildImage(ctx); err != nil {
		return err
	}

	reason := l.check(ctx)
	if reason == nil {
		l.logf("%s is up", l.prefix)
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start lab: %w", err)
	}
	l.logf("start %s (%v)", l.prefix, reason)

	if err := l.down(ctx); err != nil {
		return err
	}
	if _, err := podman(ctx, nil, "network", "create", l.networkName()); err != nil {
		return fmt.Errorf("create lab network: %w", err)
	}
	// The API helper has curl. It calls the servers without published ports.
	if _, err := podman(ctx, nil, "run", "--detach", "--name", l.apiName(), "--network", l.networkName(),
		"--entrypoint", "sleep", l.Image(), "infinity"); err != nil {
		return fmt.Errorf("start API helper: %w", err)
	}

	networks := servers()
	states := make([]networkState, len(networks))
	errs := make([]error, len(networks))
	var wg sync.WaitGroup
	for i, n := range networks {
		wg.Go(func() {
			states[i], errs[i] = l.startNetwork(ctx, n)
			if errs[i] != nil {
				errs[i] = fmt.Errorf("network %s: %w", n.Name, errs[i])
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}

	st := state{Networks: map[string]networkState{}}
	for i, n := range networks {
		st.Networks[n.Name] = states[i]
	}
	if err := l.saveState(st); err != nil {
		return err
	}
	l.logf("%s is up", l.prefix)
	return nil
}

func (l *Lab) buildImage(ctx context.Context) error {
	dir := filepath.Join(l.root, "test", "lab", "image")
	sum, err := hashDir(dir)
	if err != nil {
		return fmt.Errorf("build host image: %w", err)
	}
	// A build that changes nothing takes some seconds, so skip it.
	const label = "multibird.sources"
	have, err := podman(ctx, nil, "image", "inspect", "--format", "{{index .Labels \""+label+"\"}}", l.Image())
	if err == nil && strings.TrimSpace(have) == sum {
		return nil
	}
	l.logf("build %s", l.Image())
	if _, err := podman(ctx, nil, "build", "--quiet", "--tag", l.Image(), "--label", label+"="+sum,
		"--file", filepath.Join(dir, "Containerfile"), dir); err != nil {
		return fmt.Errorf("build host image: %w", err)
	}
	return nil
}

// hashDir is a hash of the names and the content of the files in dir.
func hashDir(dir string) (string, error) {
	// ReadDir sorts the files by name.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // G304: a file of the image
		if err != nil {
			return "", err
		}
		// The length keeps the files apart.
		_, _ = fmt.Fprintf(h, "%s %d\n%s", e.Name(), len(data), data)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// check returns nil if the lab works, or the reason why it does not.
func (l *Lab) check(ctx context.Context) error {
	names := []string{l.apiName()}
	for _, n := range servers() {
		names = append(names, l.serverName(n))
		if n.routed() {
			names = append(names, l.peerName(n))
		}
	}
	for _, name := range names {
		ok, err := running(ctx, name)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("container %s does not run", name)
		}
	}
	for _, n := range servers() {
		if err := l.checkNetwork(ctx, n); err != nil {
			return fmt.Errorf("network %s: %w", n.Name, err)
		}
	}
	return nil
}

// Down removes the containers, the network and the state of this lab. It keeps
// the images.
func (l *Lab) Down(ctx context.Context) error {
	unlock, err := l.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return l.down(ctx)
}

func (l *Lab) down(ctx context.Context) error {
	names, err := l.containers(ctx)
	if err != nil {
		return err
	}
	if err := removeContainers(ctx, names...); err != nil {
		return fmt.Errorf("remove lab containers: %w", err)
	}

	out, err := podman(ctx, nil, "network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return fmt.Errorf("list networks: %w", err)
	}
	for name := range strings.FieldsSeq(out) {
		if !strings.HasPrefix(name, l.prefix) {
			continue
		}
		if _, err := podman(ctx, nil, "network", "rm", name); err != nil {
			return fmt.Errorf("remove lab network: %w", err)
		}
	}

	if err := os.RemoveAll(l.stateDir()); err != nil {
		return fmt.Errorf("remove lab state: %w", err)
	}
	return nil
}

// containers returns the names of all containers of this lab, also stopped ones.
func (l *Lab) containers(ctx context.Context) ([]string, error) {
	out, err := podman(ctx, nil, "ps", "--all", "--format", "{{.Names}}")
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	var names []string
	for name := range strings.FieldsSeq(out) {
		if strings.HasPrefix(name, l.prefix) {
			names = append(names, name)
		}
	}
	return names, nil
}

// Status writes the state of the lab to w. It returns an error if the lab does
// not work.
func (l *Lab) Status(ctx context.Context, w io.Writer) error {
	names, err := l.containers(ctx)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "prefix      %s\nimage       %s\ncontainers  %d\n", l.prefix, l.Image(), len(names)); err != nil {
		return fmt.Errorf("write status: %w", err)
	}
	for _, name := range names {
		if _, err := fmt.Fprintf(w, "  %s\n", name); err != nil {
			return fmt.Errorf("write status: %w", err)
		}
	}
	if err := l.check(ctx); err != nil {
		return fmt.Errorf("lab is not up: %w", err)
	}
	for _, n := range Networks() {
		ip, err := l.RouterIP(ctx, n)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "network %s   overlay %s, router %s, LAN %s: connected\n", n.Name, n.Overlay, ip, n.LAN); err != nil {
			return fmt.Errorf("write status: %w", err)
		}
	}
	return nil
}
