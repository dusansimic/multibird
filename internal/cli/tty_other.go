//go:build !linux

package cli

import "io"

// isTerminal is only known on Linux.
func isTerminal(io.Writer) bool { return false }

// inputIsTerminal is not known on this system.
func inputIsTerminal(io.Reader) bool { return false }
