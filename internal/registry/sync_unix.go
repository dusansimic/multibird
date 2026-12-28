//go:build unix

package registry

import (
	"errors"
	"os"
)

// syncDir makes a rename in the directory permanent.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: a directory of multibird
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
