//go:build unix

package registry

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Hold marks that a command works on a profile, so that the guard does not
// change it. More than one command can hold a profile. The mark goes away with
// the process, also if it is killed. Call Hold and Held only with the lock for
// all changes.
func (s *Store) Hold(profile string) (release func(), err error) {
	f, err := s.busyFile(profile)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("mark profile %s as busy: %w", profile, err), f.Close())
	}
	return func() { _ = f.Close() }, nil
}

// Held reports whether a command works on the profile.
func (s *Store) Held(profile string) (held bool, err error) {
	f, err := s.busyFile(profile)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the mark of profile %s: %w", profile, err)
	}
	return false, nil
}

func (s *Store) busyFile(profile string) (*os.File, error) {
	path := s.paths.Busy(profile)
	if err := MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: a file of multibird
	if err != nil {
		return nil, fmt.Errorf("mark profile %s: %w", profile, err)
	}
	return f, nil
}
