package cli

import (
	"bytes"
	"runtime/debug"
	"strings"
	"testing"
)

func TestExecute(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "version from the linker", args: []string{"version"}, wantStdout: "multibird v1.2.3\n"},
		{name: "no arguments shows help", args: nil, wantStdout: "Usage:"},
		{name: "unknown command", args: []string{"nope"}, wantCode: 1, wantStderr: "unknown command"},
		{name: "unexpected argument", args: []string{"version", "extra"}, wantCode: 1, wantStderr: "multibird:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(t.Context(), "v1.2.3", tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestResolveVersion(t *testing.T) {
	info := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: v}}
	}
	tests := []struct {
		name   string
		linked string
		info   *debug.BuildInfo
		want   string
	}{
		{name: "linker wins", linked: "v2", info: info("v1"), want: "v2"},
		{name: "module version", info: info("v1.4.0"), want: "v1.4.0"},
		{name: "local build without VCS", info: info("(devel)"), want: "devel"},
		{name: "no build information", want: "devel"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVersion(tt.linked, tt.info); got != tt.want {
				t.Errorf("resolveVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}
