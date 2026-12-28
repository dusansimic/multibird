package lab

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
)

// Host is a computer with systemd in the lab network. Each test uses its own, so
// that tests can run in parallel.
type Host struct {
	lab      *Lab
	name     string
	hostname string
}

// StartHost starts a new host container and waits until it is ready. label makes
// the name readable; it does not have to be unique.
func (l *Lab) StartHost(ctx context.Context, label string) (*Host, error) {
	hostname := hostnameFor(label, strings.ToLower(rand.Text()[:6]))
	h := &Host{lab: l, name: l.prefix + "host-" + hostname, hostname: hostname}

	args := []string{
		"run", "--detach", "--name", h.name, "--hostname", h.hostname,
		"--network", l.networkName(), "--systemd=always",
		// Do not copy the search domains of this computer into the host.
		"--dns-search", dnsDomain,
		"--cap-add", "SETPCAP", "--cap-add", "SYS_PTRACE",
	}
	args = append(args, capabilities()...)
	args = append(args, l.Image())
	if _, err := podman(ctx, nil, args...); err != nil {
		return nil, fmt.Errorf("start host: %w", err)
	}
	if err := h.waitReady(ctx); err != nil {
		journal, _ := h.Exec(context.WithoutCancel(ctx), "journalctl", "--no-pager", "--lines", "30")
		err = fmt.Errorf("%w\n%s", err, journal)
		return nil, errors.Join(err, removeContainers(context.WithoutCancel(ctx), h.name))
	}
	return h, nil
}

func (h *Host) waitReady(ctx context.Context) error {
	return WaitFor(ctx, startTimeout, "host "+h.name, func(ctx context.Context) (bool, error) {
		_, err := h.Exec(ctx, "systemctl", "is-active", "--quiet", "lab-dns.service")
		var exit *ExitError
		if errors.As(err, &exit) {
			return false, nil
		}
		return err == nil, err
	})
}

// hostnameFor makes a valid host name, which NetBird also uses as peer name.
func hostnameFor(label, suffix string) string {
	clean := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(label))
	clean = strings.Trim(clean[:min(len(clean), 24)], "-")
	if clean == "" {
		return "h-" + suffix
	}
	return clean + "-" + suffix
}

// Name is the name of the container.
func (h *Host) Name() string { return h.name }

// Exec runs a command as root in the host, with a clean environment, and returns
// its standard output. A non-zero exit code gives an *ExitError.
func (h *Host) Exec(ctx context.Context, args ...string) (string, error) {
	full := append([]string{"exec", h.name}, cleanEnv()...)
	return podman(ctx, nil, append(full, args...)...)
}

// ExecInput is Exec with a standard input.
func (h *Host) ExecInput(ctx context.Context, input string, args ...string) (string, error) {
	full := append([]string{"exec", "--interactive", h.name}, cleanEnv()...)
	return podman(ctx, strings.NewReader(input), append(full, args...)...)
}

// Hostname is the name of the host, which is also its peer name in NetBird.
func (h *Host) Hostname() string { return h.hostname }

// Copy copies a file from this computer into the host.
func (h *Host) Copy(ctx context.Context, src, dst string) error {
	if _, err := podman(ctx, nil, "cp", src, h.name+":"+dst); err != nil {
		return fmt.Errorf("copy %s to the host: %w", src, err)
	}
	return nil
}

// Remove removes the host and its peers in both networks.
func (h *Host) Remove(ctx context.Context) error {
	return errors.Join(
		removeContainers(ctx, h.name),
		h.lab.deletePeers(ctx, h.hostname),
	)
}
