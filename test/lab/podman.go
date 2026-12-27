package lab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// ExitError is a command that ran and returned a non-zero exit code.
type ExitError struct {
	Args   []string
	Code   int
	Stdout string
	Stderr string
}

func (e *ExitError) Error() string {
	out := strings.TrimSpace(e.Stderr)
	if out == "" {
		out = strings.TrimSpace(e.Stdout)
	}
	return fmt.Sprintf("%s: exit code %d: %s", strings.Join(e.Args, " "), e.Code, out)
}

// podman runs a podman command and returns its standard output.
func podman(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := podmanCommand(ctx, args...)
	cmd.Stdin = stdin
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		return stdout.String(), nil
	}
	full := append([]string{"podman"}, args...)
	if ctx.Err() != nil {
		return stdout.String(), fmt.Errorf("%s: %w", strings.Join(full, " "), ctx.Err())
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return stdout.String(), &ExitError{Args: full, Code: exit.ExitCode(), Stdout: stdout.String(), Stderr: stderr.String()}
	}
	return stdout.String(), fmt.Errorf("%s: %w", strings.Join(full, " "), err)
}

func podmanCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "podman", args...) //nolint:gosec // G204: the lab builds all arguments.
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// containerLog returns both output streams of a container. "podman logs" keeps
// them apart, and NetBird writes to both.
func containerLog(ctx context.Context, args ...string) (string, error) {
	out, err := podmanCommand(ctx, append([]string{"logs"}, args...)...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("read the container log: %w: %s", err, out)
	}
	return string(out), nil
}

// running reports whether the container exists and runs.
func running(ctx context.Context, name string) (bool, error) {
	out, err := podman(ctx, nil, "ps", "--filter", "name=^"+name+"$", "--filter", "status=running", "--format", "{{.Names}}")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) == name, nil
}

// removeContainers removes containers together with their anonymous volumes.
func removeContainers(ctx context.Context, names ...string) error {
	if len(names) == 0 {
		return nil
	}
	_, err := podman(ctx, nil, append([]string{"rm", "--force", "--volumes", "--time", "0", "--ignore"}, names...)...)
	return err
}
