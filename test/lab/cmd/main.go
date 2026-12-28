// Command cmd controls the test lab: go run ./test/lab/cmd up|down|status.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dusansimic/multibird/test/lab"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "lab:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: go run ./test/lab/cmd up|down|status")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	l, err := lab.Open(".", os.Stderr)
	if err != nil {
		return err
	}
	switch args[0] {
	case "up":
		return l.Up(ctx)
	case "down":
		return l.Down(ctx)
	case "status":
		return l.Status(ctx, os.Stdout)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
