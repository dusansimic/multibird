package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The units are the isolation between the daemons, so each line matters.
func TestRenderUnit(t *testing.T) {
	render := func(name string) []string {
		data, err := renderUnit(NewPaths(""), name, "/usr/bin/netbird")
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for line := range strings.Lines(string(data)) {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				lines = append(lines, line)
			}
		}
		return lines
	}

	want := `[Unit]
Description=NetBird profile %i (multibird)
After=network-online.target systemd-resolved.service
Wants=network-online.target multibird-guard.service
[Service]
ExecCondition=/usr/local/bin/multibird gate %i
ExecStart=/usr/bin/netbird service run --log-file console --log-level info \
--daemon-addr unix:///run/multibird/%i/netbird.sock \
--enable-json-socket --json-socket unix:///run/multibird/%i/http.sock
ExecStopPost=/usr/local/bin/multibird release %i
Environment=NB_STATE_DIR=/var/lib/multibird/profiles/%i
Environment=NB_RUNTIME_DIR=/run/multibird/%i
Environment=NB_NFTABLES_TABLE=netbird-%i
Environment=NB_DISABLE_CUSTOM_ROUTING=true
Environment=NB_DISABLE_SSH_CONFIG=true
Environment=SYSTEMD_UNIT=multibird@%i
Environment=PATH=/usr/local/libexec/multibird/bin
StateDirectory=multibird/profiles/%i
StateDirectoryMode=0700
RuntimeDirectory=multibird/%i
TimeoutStartSec=90
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target`
	if got := strings.Join(render(unitName), "\n"); got != want {
		t.Errorf("unit =\n%s\nwant\n%s", got, want)
	}

	probe := strings.Join(render(probeUnitName), "\n")
	for _, line := range []string{
		"Conflicts=multibird@%i.service", "Restart=no",
		"Environment=NB_USE_NETSTACK_MODE=true", "Environment=NB_NETSTACK_SKIP_PROXY=true",
		"Environment=NB_STATE_DIR=/var/lib/multibird/profiles/%i",
		"Environment=PATH=/usr/local/libexec/multibird/empty",
	} {
		if !strings.Contains(probe, line+"\n") && !strings.HasSuffix(probe, line) {
			t.Errorf("probe unit has no line %q", line)
		}
	}
	for _, part := range []string{"ExecCondition", "ExecStopPost", "[Install]", "NB_DISABLE_CUSTOM_ROUTING"} {
		if strings.Contains(probe, part) {
			t.Errorf("probe unit has %q, want none", part)
		}
	}
}

// The guard runs only while a profile runs, and stopping it must not remove the
// files of the profiles.
func TestRenderGuardUnit(t *testing.T) {
	data, err := renderUnit(NewPaths(""), guardUnitName, "/usr/bin/netbird")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"ExecStart=/usr/local/bin/multibird guard", "StopWhenUnneeded=yes",
		"Restart=on-failure", "RuntimeDirectoryPreserve=yes",
	} {
		if !strings.Contains(string(data), "\n"+line+"\n") {
			t.Errorf("guard unit has no line %q", line)
		}
	}
	// Without [Install], it cannot start by itself at boot.
	if strings.Contains(string(data), "[Install]") {
		t.Error("the guard unit has an [Install] section")
	}
}

func TestParseState(t *testing.T) {
	got := parseState("Result=exec-condition\nActiveState=inactive\nUnitFileState=enabled\n")
	want := UnitState{Active: StateInactive, Enabled: true, Result: "exec-condition"}
	if got != want {
		t.Errorf("parseState() = %+v, want %+v", got, want)
	}
}

func TestResolvedCheck(t *testing.T) {
	cgroup := filepath.Join(t.TempDir(), "cgroup.procs")
	check := func() []Problem {
		problems, err := resolved{cgroup: cgroup}.Check(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return problems
	}
	if p := check(); len(p) != 1 || !p[0].Fatal {
		t.Errorf("without a control group: %+v, want one fatal problem", p)
	}
	if err := os.WriteFile(cgroup, []byte("16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := check(); len(p) != 0 {
		t.Errorf("with a process: %+v, want no problem", p)
	}
}
