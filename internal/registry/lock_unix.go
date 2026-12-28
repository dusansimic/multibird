//go:build unix

package registry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const lockRetry = 50 * time.Millisecond

// Lock takes the lock for all changes and waits for it until ctx ends. The
// returned function releases it. waiting, if not nil, runs one time if another
// process has the lock.
func (s *Store) Lock(ctx context.Context, waiting func()) (unlock func(), err error) {
	path := s.paths.Lock()
	if err := MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// Only root can open the file: a user with a lock on it would stop all
	// starts.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: the lock file of multibird
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	ticker := time.NewTicker(lockRetry)
	defer ticker.Stop()
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// Closing the file releases the lock.
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return nil, errors.Join(fmt.Errorf("lock %s: %w", path, err), f.Close())
		}
		if waiting != nil {
			waiting()
			waiting = nil
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(fmt.Errorf("wait for the lock %s: %w", path, ctx.Err()), f.Close())
		case <-ticker.C:
		}
	}
}
