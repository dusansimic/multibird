package cli

import (
	"errors"
	"strconv"

	"github.com/dusansimic/multibird/internal/lifecycle"
)

// The exit codes of multibird.
const (
	exitOK        = 0
	exitError     = 1
	exitUsage     = 2
	exitCollision = 3
	exitLogin     = 4
	// exitBusy is only the code of the start gate. It makes systemd fail the
	// start, and not skip it.
	exitBusy = 255
)

// usageError is a wrong use of the command line.
type usageError struct{ error }

func (e usageError) Unwrap() error { return e.error }

// statusError is the exit code of a program that multibird ran for the user.
// The program wrote its own messages.
type statusError int

func (s statusError) Error() string { return "exit status " + strconv.Itoa(int(s)) }

// severity orders the exit codes of more than one failure: the highest wins.
var severity = map[int]int{exitOK: 0, exitLogin: 1, exitCollision: 2, exitError: 3, exitUsage: 4, exitBusy: 5}

// exitCode returns the exit code for err. For joined errors, it is the worst of
// them.
func exitCode(err error) int {
	if err == nil {
		return exitOK
	}
	var status statusError
	if errors.As(err, &status) {
		return int(status)
	}
	var usage usageError
	if errors.As(err, &usage) {
		return exitUsage
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		worst := exitOK
		for _, e := range joined.Unwrap() {
			if code := exitCode(e); severity[code] > severity[worst] {
				worst = code
			}
		}
		if worst != exitOK {
			return worst
		}
	}
	switch {
	case errors.Is(err, lifecycle.ErrBusy):
		return exitBusy
	case errors.Is(err, lifecycle.ErrCollision):
		return exitCollision
	case errors.Is(err, lifecycle.ErrLoginRequired):
		return exitLogin
	default:
		return exitError
	}
}
