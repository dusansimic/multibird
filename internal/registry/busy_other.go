//go:build !unix

package registry

import "errors"

// Hold is only implemented on unix systems.
func (s *Store) Hold(string) (release func(), err error) {
	return nil, errors.ErrUnsupported
}

// Held is only implemented on unix systems.
func (s *Store) Held(string) (bool, error) {
	return false, errors.ErrUnsupported
}
