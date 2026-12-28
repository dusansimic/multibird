//go:build unix

package cli

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// execSudo replaces this process with the same command as root. Secrets are in
// files or on standard input, never in args.
func execSudo(args []string) error {
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		return fmt.Errorf("this command needs root, and there is no sudo: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find this program: %w", err)
	}
	argv := append([]string{"sudo", "--", self}, args...)
	if err := syscall.Exec(sudo, argv, os.Environ()); err != nil { //nolint:gosec // G204: this program and its own arguments
		return fmt.Errorf("run sudo: %w", err)
	}
	return nil
}
