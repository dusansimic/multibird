//go:build !unix

package registry

import (
	"context"
	"errors"
)

// Lock is not supported on this system yet.
func (s *Store) Lock(context.Context, func()) (func(), error) {
	return nil, errors.New("lock: not supported yet")
}
