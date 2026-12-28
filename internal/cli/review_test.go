package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/dusansimic/multibird/internal/lifecycle"
	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// A network ID can have commas, quotes and spaces.
func TestRouteFlagsTakeOneID(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"up", "work", "--skip-route", "A, B", "--use-route", "A"}, exitOK},
		{[]string{"up", "work", "--skip-route", `say "hi"`, "--use-route", "it's"}, exitOK},
		{[]string{"up", "work", "--skip-route", "A, B", "--use-route", "A, B"}, exitUsage},
	} {
		a, stderr, _ := testApp(t)
		if code := a.execute(t.Context(), "v", tc.args); code != tc.code {
			t.Errorf("%q: exit code %d, want %d: %s", tc.args, code, tc.code, stderr)
		}
	}
}

// The commands that multibird prints must work in a shell.
func TestGuardHintQuotesTheID(t *testing.T) {
	a, _, _ := testApp(t)
	out := &bytes.Buffer{}
	a.stdout = out
	err := a.printUp(lifecycle.UpResult{
		Profile:      registry.Profile{Name: "work"},
		GuardSkipped: []registry.GuardRoute{{ID: "a b,c'd", Reason: "x\x1b[2J"}},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := `multibird up work --skip-route 'a b,c'\''d'`; !strings.Contains(out.String(), want) {
		t.Errorf("output does not have %s:\n%s", want, out)
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Errorf("output has a control character: %q", out)
	}
}

// Some netbird commands do not use the daemon of --daemon-addr.
func TestExecRefusesCommandsThatIgnoreTheDaemon(t *testing.T) {
	refused := [][]string{
		{"service", "stop"},
		{"service", "install"},
		{"--log-level", "debug", "service", "restart"},
		{"-l", "debug", "service", "stop"},
		{"--anything", "value", "service", "stop"},
		{"--log-level=debug", "service", "stop"},
		{"vnc-agent"},
		{"up", "-F"},
		{"up", "--foreground-mode"},
		{"up", "--foreground-mode=true"},
		{"up", "-dF"},
		{"--log-file", "console", "up", "-F"},
		{"login", "--log-file", "console"},
		{"--log-file=console", "login"},
		{"profile", "select", "other"},
	}
	allowed := [][]string{
		{"status", "-d"},
		{"networks", "list"},
		{"ssh", "host", "service"},
		{"up"},
		{"up", "-nFred"},
		{"profile", "list"},
		{"--log-level", "service", "status"},
		{"down"},
	}
	for _, args := range refused {
		a, stderr, _ := testApp(t)
		code := a.execute(t.Context(), "v", append([]string{"exec", "work", "--"}, args...))
		if code != exitUsage {
			t.Errorf("%q: exit code %d, want %d: %s", args, code, exitUsage, stderr)
		}
	}
	for _, args := range allowed {
		a, stderr, _ := testApp(t)
		// The profile does not exist, so the command ends after its checks.
		code := a.execute(t.Context(), "v", append([]string{"exec", "work", "--"}, args...))
		if code != exitError {
			t.Errorf("%q: exit code %d, want %d: %s", args, code, exitError, stderr)
		}
	}
}

// addProfile puts a profile into the registry of the test.
func addProfile(t *testing.T, a *app, name string) {
	t.Helper()
	reg := &registry.Registry{}
	if _, err := reg.Add(name, ""); err != nil {
		t.Fatal(err)
	}
	if err := registry.New(platform.NewPaths(a.root)).Save(reg); err != nil {
		t.Fatal(err)
	}
}

// Without the socket, netbird takes the socket of another daemon.
func TestExecNeedsTheSocketOfTheProfile(t *testing.T) {
	a, stderr, _ := testApp(t)
	needsPlatform(t, a)
	addProfile(t, a, "work")
	if code := a.execute(t.Context(), "v", []string{"exec", "work", "--", "status"}); code != exitError ||
		!strings.Contains(stderr.String(), "multibird up work") {
		t.Errorf("exit code %d: %s", code, stderr)
	}
}

func TestOutputHasNoControlCharacters(t *testing.T) {
	const bad = "a\x1b]0;x\x07\u009b2J\u202eb"
	status := lifecycle.ProfileStatus{
		Name: "work", State: lifecycle.StateRejected, FQDN: bad, Address: bad, IPv6: bad, Note: bad,
		Reason: "first " + bad + "\nsecond " + bad, Alerts: []string{bad},
		Routes:       []lifecycle.RouteStatus{{ID: bad, Range: bad, Domains: []string{bad}}},
		GuardSkipped: []lifecycle.SkippedRoute{{ID: bad, Reason: bad}},
	}
	clean := func(what, out string) {
		t.Helper()
		if i := strings.IndexAny(out, "\x1b\x07\u009b\u202e"); i >= 0 {
			t.Errorf("%s has a control character: %q", what, out[max(0, i-20):])
		}
	}

	var b strings.Builder
	writeStatus(&b, status)
	clean("status", b.String())
	if !strings.Contains(b.String(), "second a?]0;x??2J?b") {
		t.Errorf("status lost the text:\n%s", b.String())
	}

	a, stderr, _ := testApp(t)
	out := &bytes.Buffer{}
	a.stdout = out
	if err := a.printJSON([]lifecycle.ProfileStatus{status}); err != nil {
		t.Fatal(err)
	}
	clean("status --json", out.String())
	out.Reset()
	if err := a.printCheck([]lifecycle.CheckResult{{Profile: "work", Err: errors.New(bad)}}, true); err != nil {
		t.Fatal(err)
	}
	clean("check --json", out.String())

	a.printError(errors.New("NetBird Status: " + bad))
	clean("errors", stderr.String())
	stderr.Reset()

	needsPlatform(t, a)
	m, _, err := a.manager()
	if err != nil {
		t.Fatal(err)
	}
	m.Log("warning: %s", bad)
	clean("messages", stderr.String())
}

// A gate that could not take the lock must fail, so that systemd tries again.
func TestBusyGateExitCode(t *testing.T) {
	err := errors.Join(fmt.Errorf("%w: no lock", lifecycle.ErrBusy), nil)
	if got := exitCode(err); got != 255 {
		t.Errorf("exitCode() = %d, want 255", got)
	}
}

func TestReleaseReadsTheStopResult(t *testing.T) {
	for _, tc := range []struct {
		result, code string
		unclean      bool
	}{
		{"signal", "killed", true},
		{"success", "killed", false},
		{"exec-condition", "", false},
	} {
		a, stderr, _ := testApp(t)
		needsPlatform(t, a)
		a.euid = func() int { return 0 }
		t.Setenv("SERVICE_RESULT", tc.result)
		t.Setenv("EXIT_CODE", tc.code)
		if code := a.execute(t.Context(), "v", []string{"release", "work"}); code != 0 {
			t.Fatalf("exit code %d: %s", code, stderr)
		}
		_, err := os.Stat(platform.NewPaths(a.root).Unclean("work"))
		if (err == nil) != tc.unclean {
			t.Errorf("%s %s: marker %v, want %v", tc.result, tc.code, err, tc.unclean)
		}
	}
}
