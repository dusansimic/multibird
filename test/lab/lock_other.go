//go:build !unix

package lab

import "errors"

// tryLock is not supported: the lab needs Podman on Linux.
func tryLock(string) (unlock func(), ok bool, err error) {
	return nil, false, errors.New("the lab needs a Unix system")
}
