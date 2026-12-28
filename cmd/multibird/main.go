// Command multibird runs many NetBird profiles at the same time.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/dusansimic/multibird/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version string

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	return cli.Execute(ctx, version, os.Args[1:], os.Stdout, os.Stderr)
}
