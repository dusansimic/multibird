package lab

import (
	"context"
	"fmt"
	"net/netip"
)

// cleanEnv is the environment of the commands in the lab containers. NetBird
// lets NB_* variables override its flags, and the NetBird image sets some.
func cleanEnv() []string {
	return []string{
		"env", "-i",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root", "LANG=C.UTF-8",
	}
}

// capabilities are the flags that a container needs to run NetBird.
func capabilities() []string {
	return []string{"--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--cap-add", "SYS_ADMIN", "--device", "/dev/net/tun"}
}

// startRouter starts the routing peer with a dummy LAN and connects it.
func (l *Lab) startRouter(ctx context.Context, n Network, ns networkState) error {
	name := l.peerName(n)
	args := []string{"run", "--detach", "--name", name, "--hostname", routerHostname(n), "--network", l.networkName()}
	args = append(args, capabilities()...)
	args = append(args,
		"--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv4.conf.all.src_valid_mark=1",
		"--entrypoint", "env", clientImage)
	args = append(args, cleanEnv()[1:]...)
	args = append(args, "netbird", "service", "run", "--log-file", "console")
	if _, err := podman(ctx, nil, args...); err != nil {
		return fmt.Errorf("start routing peer: %w", err)
	}

	exec := func(args ...string) error {
		full := append([]string{"exec", name}, cleanEnv()...)
		_, err := podman(ctx, nil, append(full, args...)...)
		return err
	}
	lanAddr := netip.PrefixFrom(n.LANAddr, n.LAN.Bits())
	for _, cmd := range [][]string{
		{"ip", "link", "add", "lan0", "type", "dummy"},
		{"ip", "addr", "add", lanAddr.String(), "dev", "lan0"},
		{"ip", "link", "set", "lan0", "up"},
	} {
		if err := exec(cmd...); err != nil {
			return fmt.Errorf("make the LAN of the routing peer: %w", err)
		}
	}

	err := WaitFor(ctx, startTimeout, "the daemon of the routing peer", func(context.Context) (bool, error) {
		return exec("test", "-S", "/var/run/netbird.sock") == nil, nil
	})
	if err != nil {
		return fmt.Errorf("%w\n%s", err, l.logs(ctx, name))
	}
	if err := exec("netbird", "up", "--setup-key", ns.SetupKey, "--management-url", l.ManagementURL(n)); err != nil {
		return fmt.Errorf("connect the routing peer: %w\n%s", redact(err, ns.SetupKey), l.logs(ctx, name))
	}
	err = WaitFor(ctx, startTimeout, "the routing peer to connect", func(ctx context.Context) (bool, error) {
		p, err := l.router(ctx, n, ns.Token)
		return err == nil && p.Connected, nil
	})
	if err != nil {
		return fmt.Errorf("%w\n%s", err, l.logs(ctx, name))
	}
	return nil
}
