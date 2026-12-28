//go:build !linux

package cli

import "io"

// isTerminal is only known on Linux.
func isTerminal(io.Writer) bool { return false }
