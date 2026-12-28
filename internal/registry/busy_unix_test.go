//go:build unix

package registry

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// Only one command can work on a profile.
func TestHold(t *testing.T) {
	s, _ := store(t)
	held := func() bool {
		t.Helper()
		h, err := s.Held("work")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if held() {
		t.Fatal("held before Hold")
	}
	release, err := s.Hold("work")
	if err != nil {
		t.Fatal(err)
	}
	if !held() {
		t.Error("not held after Hold")
	}
	started := time.Now()
	if _, err := s.Hold("work"); !errors.Is(err, ErrBusy) {
		t.Errorf("second Hold() = %v, want ErrBusy", err)
	}
	if time.Since(started) > time.Second {
		t.Error("second Hold() waited long")
	}
	other, err := s.Hold("home")
	if err != nil {
		t.Fatal(err)
	}
	other()
	release()
	if held() {
		t.Error("held after release")
	}
}

// The test of the guard, whether a profile is held, must not make Hold fail.
func TestHoldWhileHeldRuns(t *testing.T) {
	s, _ := store(t)
	stop := make(chan struct{})
	var readers sync.WaitGroup
	readers.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := s.Held("work"); err != nil {
				t.Error(err)
				return
			}
		}
	})
	defer readers.Wait()
	defer close(stop)

	for i := range 3000 {
		release, err := s.Hold("work")
		if err != nil {
			t.Fatalf("Hold %d: %v", i, err)
		}
		release()
	}
}
