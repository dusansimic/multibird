package platform

import (
	"path/filepath"
	"testing"
)

func TestPaths(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		paths Paths
		root  string
	}{
		{NewPaths(root), root},
		{NewPaths(""), "/"},
	} {
		p := tc.paths
		for got, want := range map[string]string{
			p.Binary():        "usr/local/bin/multibird",
			p.EmptyDir():      "usr/local/libexec/multibird/empty",
			p.WrapperDir():    "usr/local/libexec/multibird/bin",
			p.UnitDir():       "etc/systemd/system",
			p.Registry():      "etc/multibird/profiles.json",
			p.ProfileDir("a"): "var/lib/multibird/profiles/a",
			p.SnapshotDir():   "var/lib/multibird/snapshots",
			p.Snapshot("a"):   "var/lib/multibird/snapshots/a.json",
			p.RunDir("a"):     "run/multibird/a",
			p.Socket("a"):     "run/multibird/a/netbird.sock",
			p.JSONSocket("a"): "run/multibird/a/http.sock",
			p.ClaimsDir():     "run/multibird/claims",
			p.Claim("a"):      "run/multibird/claims/a.json",
			p.Lock():          "run/multibird/lock",
			p.ResolvedConf():  "run/systemd/resolve/resolv.conf",
			p.ResolvConf():    "etc/resolv.conf",
		} {
			if want = filepath.Join(tc.root, want); got != want {
				t.Errorf("path = %q, want %q", got, want)
			}
		}
	}
}
