package cli

import (
	"io"
	"os"
	"strings"

	"github.com/dusansimic/multibird/internal/collision"
)

const (
	red    = "\x1b[31m"
	yellow = "\x1b[33m"
	reset  = "\x1b[0m"
)

// printReport writes a report, with colors on a terminal.
func (a *app) printReport(r collision.Report) error {
	var b strings.Builder
	if err := collision.Render(&b, r); err != nil {
		return err
	}
	text := b.String()
	if !a.noColor && os.Getenv("NO_COLOR") == "" && a.isTerminal(a.stdout) {
		text = colorize(text)
	}
	_, err := io.WriteString(a.stdout, text)
	return err
}

// colorize colors the severity at the start of each finding.
func colorize(report string) string {
	var b strings.Builder
	for line := range strings.Lines(report) {
		for severity, color := range map[collision.Severity]string{collision.Block: red, collision.Warn: yellow} {
			if rest, ok := strings.CutPrefix(line, string(severity)+" "); ok {
				line = color + string(severity) + reset + " " + rest
				break
			}
		}
		b.WriteString(line)
	}
	return b.String()
}
