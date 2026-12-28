//go:build unix

package registry

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLock(t *testing.T) {
	s, _ := store(t)
	unlock, err := s.Lock(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}

	waited := false
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()
	if _, err := s.Lock(ctx, func() { waited = true }); !errors.Is(err, context.DeadlineExceeded) || !waited {
		t.Fatalf("second Lock() = %v, waited = %v, want a timeout after it waited", err, waited)
	}

	done := make(chan error, 1)
	go func() {
		second, err := s.Lock(t.Context(), nil)
		if err == nil {
			second()
		}
		done <- err
	}()
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lock was not free after unlock")
	}
}
