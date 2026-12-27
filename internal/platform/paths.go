package platform

import "path/filepath"

// Paths gives the location of each file of multibird. All of them are below a
// root directory, so that tests can use a temporary directory.
type Paths struct {
	root string
}

// NewPaths returns the paths below root. An empty root means the real system.
func NewPaths(root string) Paths {
	if root == "" {
		root = "/"
	}
	return Paths{root: root}
}

func (p Paths) join(elem ...string) string {
	return filepath.Join(append([]string{p.root}, elem...)...)
}

// Binary is the installed multibird program. The units run it.
func (p Paths) Binary() string { return p.join("usr/local/bin/multibird") }

// EmptyDir is the PATH of the daemons. It has no programs.
func (p Paths) EmptyDir() string { return p.join("usr/local/libexec/multibird/empty") }

// UnitDir is the directory for the unit files of multibird.
func (p Paths) UnitDir() string { return p.join("etc/systemd/system") }

// Registry is the list of profiles.
func (p Paths) Registry() string { return p.join("etc/multibird/profiles.json") }

// ProfileDir is the NetBird state directory of a profile.
func (p Paths) ProfileDir(profile string) string {
	return p.join("var/lib/multibird/profiles", profile)
}

// SnapshotDir has the last known networks of each profile.
func (p Paths) SnapshotDir() string { return p.join("var/lib/multibird/snapshots") }

// Snapshot is the last known networks of a profile.
func (p Paths) Snapshot(profile string) string {
	return filepath.Join(p.SnapshotDir(), profile+".json")
}

// RunDir is the runtime directory of a profile.
func (p Paths) RunDir(profile string) string { return p.join("run/multibird", profile) }

// Socket is the gRPC socket of the daemon of a profile.
func (p Paths) Socket(profile string) string {
	return filepath.Join(p.RunDir(profile), "netbird.sock")
}

// JSONSocket is the JSON socket of the daemon of a profile.
func (p Paths) JSONSocket(profile string) string {
	return filepath.Join(p.RunDir(profile), "http.sock")
}

// ClaimsDir has the networks of each profile that starts or runs.
func (p Paths) ClaimsDir() string { return p.join("run/multibird/claims") }

// Claim is the networks of a profile that starts or runs.
func (p Paths) Claim(profile string) string {
	return filepath.Join(p.ClaimsDir(), profile+".json")
}

// Lock is the lock file for all changes.
func (p Paths) Lock() string { return p.join("run/multibird/lock") }

// ResolvedConf has the DNS servers that systemd-resolved uses.
func (p Paths) ResolvedConf() string { return p.join("run/systemd/resolve/resolv.conf") }

// ResolvConf is the resolver configuration for a host without ResolvedConf.
func (p Paths) ResolvConf() string { return p.join("etc/resolv.conf") }
