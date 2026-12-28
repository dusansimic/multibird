package lab

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Some processes can use one lab at the same time, for example the shards of
// the end-to-end tests. Lock files keep them apart.

// maxHosts is the number of hosts that all processes together run at the same
// time, so that the computer stays usable.
const maxHosts = 8

// slotTimeout is how long a test waits for a host of another process to go.
const slotTimeout = 10 * time.Minute

// lockPath is not in the state directory of the lab, which Down deletes.
func (l *Lab) lockPath(name string) string {
	return filepath.Join(os.TempDir(), l.prefix+name+".lock")
}

// lock waits until only this process changes the lab.
func (l *Lab) lock(ctx context.Context) (unlock func(), err error) {
	return waitLock(ctx, "the lock of the lab", l.lockPath("lab"))
}

// slot waits until this process may start one more host.
func (l *Lab) slot(ctx context.Context) (release func(), err error) {
	paths := make([]string, maxHosts)
	for i := range paths {
		paths[i] = l.lockPath(fmt.Sprintf("host%d", i))
	}
	return waitLock(ctx, "a free host", paths...)
}

// waitLock takes the lock of one of the paths.
func waitLock(ctx context.Context, what string, paths ...string) (unlock func(), err error) {
	err = WaitFor(ctx, slotTimeout, what, func(context.Context) (bool, error) {
		for _, path := range paths {
			release, ok, err := tryLock(path)
			if err != nil {
				return false, err
			}
			if ok {
				unlock = release
				return true, nil
			}
		}
		return false, nil
	})
	return unlock, err
}
