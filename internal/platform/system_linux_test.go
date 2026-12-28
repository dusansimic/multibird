package platform

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// ruleset is the output of nft 1.1.6 for chains of several kinds, without the
// counters and handles.
const ruleset = `{"nftables": [{"metainfo": {"json_schema_version": 1}},
{"table": {"family": "inet", "name": "filter"}},
{"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "policy": "drop"}},
{"chain": {"family": "inet", "table": "filter", "name": "forward", "type": "filter", "hook": "forward", "policy": "accept"}},
{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}},
{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wt-*"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}},
{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": {"set": ["wt-a", "wt-b"]}}}, {"accept": null}]}},
{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"accept": null}]}},
{"rule": {"family": "inet", "table": "filter", "chain": "forward", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "wt-*"}}, {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}},
{"rule": {"family": "inet", "table": "filter", "chain": "forward", "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]}},
{"rule": {"family": "inet", "table": "filter", "chain": "forward", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wt-after-the-drop"}}, {"accept": null}]}},
{"table": {"family": "inet", "name": "netbird-a"}},
{"chain": {"family": "inet", "table": "netbird-a", "name": "input", "type": "filter", "hook": "input", "policy": "drop"}},
{"table": {"family": "inet", "name": "firewalld"}},
{"chain": {"family": "inet", "table": "firewalld", "name": "filter_INPUT", "type": "filter", "hook": "input", "policy": "accept"}},
{"table": {"family": "ip", "name": "filter"}},
{"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "type": "filter", "hook": "forward", "policy": "drop"}},
{"chain": {"family": "ip", "table": "filter", "name": "OUTPUT", "type": "filter", "hook": "output", "policy": "drop"}},
{"chain": {"family": "ip", "table": "filter", "name": "helper"}},
{"rule": {"family": "ip", "table": "filter", "chain": "FORWARD", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "wt-a"}}, {"xt": {"type": "match", "name": "conntrack"}}, {"accept": null}]}}
]}`

func TestParseRuleset(t *testing.T) {
	got, err := parseRuleset([]byte(ruleset), true)
	if err != nil {
		t.Fatal(err)
	}
	want := []FilterChain{
		{
			Family: "inet", Table: "filter", Name: "input", Hook: "input", Drops: true,
			Accepts: []string{"wt-*", "wt-a", "wt-b"},
		},
		{
			Family: "inet", Table: "filter", Name: "forward", Hook: "forward", Drops: true,
			Replies: []string{"wt-*"},
		},
		{Family: "inet", Table: "firewalld", Name: "filter_INPUT", Hook: "input", Owner: OwnerFirewalld},
		{Family: "ip", Table: "filter", Name: "FORWARD", Hook: "forward", Drops: true, Owner: OwnerIptables},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseRuleset() =\n%+v\nwant\n%+v", got, want)
	}

	// Without the iptables program, NetBird uses nftables for all tables.
	got, err = parseRuleset([]byte(ruleset), false)
	if err != nil || got[3].Owner != "" {
		t.Errorf("without iptables: %+v, %v", got, err)
	}
}

func TestParseTables(t *testing.T) {
	got, err := parseTables([]byte(`{"nftables": [{"metainfo": {}}, {"table": {"family": "ip", "name": "netbird-a", "handle": 2}}]}`))
	want := []FilterChain{{Family: "ip", Table: "netbird-a"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("parseTables() = %+v, %v", got, err)
	}
}

// Only the rules of NetBird are leftovers that multibird may delete.
func TestNetbirdRules(t *testing.T) {
	listing := `-P INPUT ACCEPT
-P FORWARD DROP
-A INPUT -i wt-a -j ACCEPT
-A INPUT -i wt-a -p tcp -m tcp --dport 80 -j ACCEPT
-A INPUT -i wt-a -j DROP
-A FORWARD -i wt-b -j ACCEPT
-A FORWARD -o wt-b -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -o wt-b -j ACCEPT
-A OUTPUT -o wt-a -j ACCEPT
`
	var got []string
	for _, r := range netbirdRules(listing) {
		got = append(got, r.iface+": "+strings.Join(r.args, " "))
	}
	want := []string{
		"wt-a: INPUT -i wt-a -j ACCEPT",
		"wt-b: FORWARD -i wt-b -j ACCEPT",
		"wt-b: FORWARD -o wt-b -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
	}
	if !slices.Equal(got, want) {
		t.Errorf("netbirdRules() = %q, want %q", got, want)
	}
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestUDPPorts(t *testing.T) {
	paths := NewPaths(t.TempDir())
	writeFile(t, paths.ProcUDP()[0], `   sl  local_address rem_address   st tx_queue
  1: 00000000:CA76 00000000:0000 07 00000000:00000000
  2: 3500007F:0035 00000000:0000 07 00000000:00000000
`, 0o600)
	writeFile(t, paths.ProcUDP()[1], `  sl  local_address remote_address
  3: 00000000000000000000000000000000:CA77 00000000000000000000000000000000:0000 07
`, 0o600)
	got, err := linuxSystem{paths}.UDPPorts()
	want := map[int]bool{51830: true, 53: true, 51831: true}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("UDPPorts() = %v, %v, want %v", got, err, want)
	}
}

func TestInstanceNames(t *testing.T) {
	got := instanceNames([]string{
		"multibird@work.service", "multibird-probe@work.service", "multibird@a.service",
		"multibird@.service", "netbird.service", "other@x.service", "multibird@b.socket",
	})
	if want := []string{"a", "work"}; !slices.Equal(got, want) {
		t.Errorf("instanceNames() = %q, want %q", got, want)
	}
}

func TestResolvedUsed(t *testing.T) {
	stub, other := "nameserver 127.0.0.53\n", "nameserver 192.0.2.1\n"
	tests := []struct {
		name, nsswitch, resolvConf string
		want                       bool
	}{
		{"stub address", "hosts: files dns", stub, true},
		{"nss-resolve before dns", "# x\nhosts: files resolve [!UNAVAIL=return] dns", other, true},
		{"nss-resolve after dns", "hosts: files dns resolve", other, false},
		{"neither", "passwd: resolve\nhosts: files dns", other, false},
		{"no resolv.conf", "hosts: files dns", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			r := resolved{
				cgroup:     filepath.Join(dir, "procs"),
				nsswitch:   filepath.Join(dir, "nsswitch.conf"),
				resolvConf: filepath.Join(dir, "resolv.conf"),
			}
			writeFile(t, r.cgroup, "16\n", 0o600)
			writeFile(t, r.nsswitch, tt.nsswitch+"\n", 0o600)
			if tt.resolvConf != "" {
				writeFile(t, r.resolvConf, tt.resolvConf, 0o600)
			}
			problems, err := r.Check(t.Context())
			if err != nil || (len(problems) == 0) != tt.want {
				t.Errorf("Check() = %+v, %v, want used %v", problems, err, tt.want)
			}
		})
	}
}

func TestInstallation(t *testing.T) {
	root := t.TempDir()
	paths := NewPaths(root)
	system := linuxSystem{paths}
	check := func(self string) []Problem {
		t.Helper()
		problems, _, err := system.Installation(t.Context(), "/usr/bin/netbird", self)
		if err != nil {
			t.Fatal(err)
		}
		return problems
	}
	// has reports whether there is exactly one problem, of this kind.
	has := func(problems []Problem, part string, fatal bool) {
		t.Helper()
		if len(problems) != 1 || !strings.Contains(problems[0].Summary, part) || problems[0].Fatal != fatal {
			t.Errorf("problems = %+v, want one with %q, fatal %v", problems, part, fatal)
		}
	}

	has(check(""), "is not installed", true)

	s := systemd{paths: paths}
	files, err := s.files("/usr/bin/netbird")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range append(s.dirs(), paths.UnitDir(), filepath.Dir(paths.Binary())) {
		if err := mkdirPublic(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := write(files); err != nil {
		t.Fatal(err)
	}
	writeFile(t, paths.Binary(), "program", 0o755)
	self := filepath.Join(root, "self")
	writeFile(t, self, "program", 0o755)
	if problems := check(self); len(problems) != 0 {
		t.Fatalf("after an install: %+v", problems)
	}

	newer := filepath.Join(root, "newer")
	writeFile(t, newer, "other program", 0o755)
	has(check(newer), "is not the same program", false)

	unit := filepath.Join(paths.UnitDir(), unitName)
	writeFile(t, unit, "[Service]\n", 0o644)
	has(check(self), unit+" is not what", false)
	if err := os.Remove(unit); err != nil {
		t.Fatal(err)
	}
	has(check(self), unit+" is missing", true)
	if err := write(files); err != nil {
		t.Fatal(err)
	}

	// A program in a home directory.
	home := filepath.Join(paths.HomeDirs()[0], "user", "multibird")
	writeFile(t, home, "program", 0o755)
	if err := os.Remove(paths.Binary()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, paths.Binary()); err != nil {
		t.Fatal(err)
	}
	has(check(self), "home directory", true)
}
