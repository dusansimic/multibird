//go:build !unix

package cli

import "errors"

// execSudo is not possible on this system.
func execSudo([]string) error { return errors.New("this command needs an administrator") }
