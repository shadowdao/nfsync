package proxy

import (
	"testing"
	"time"
)

// A waiter is woken by release and by a larger limit, also after releases
// that found nobody waiting (those do not replace the wake channel).
func TestLimiterWakes(t *testing.T) {
	l := newLimiter(1)
	done := make(chan struct{})
	for range 3 { // releases without waiters
		if ok, waited := l.acquire(done); !ok || waited {
			t.Fatalf("acquire = %v, %v", ok, waited)
		}
		l.release()
	}
	l.acquire(done)
	got := make(chan bool, 1)
	go func() { _, waited := l.acquire(done); got <- waited }()
	select {
	case <-got:
		t.Fatal("acquired past the limit")
	case <-time.After(50 * time.Millisecond):
	}
	l.release()
	select {
	case waited := <-got:
		if !waited {
			t.Fatal("waited = false")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("release did not wake the waiter")
	}
	// Full again (n = 1): a larger limit wakes the next waiter.
	go func() { _, waited := l.acquire(done); got <- waited }()
	time.Sleep(50 * time.Millisecond)
	l.setMax(2)
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("setMax did not wake the waiter")
	}
	// done ends a wait.
	go func() { ok, _ := l.acquire(done); got <- ok }()
	time.Sleep(50 * time.Millisecond)
	close(done)
	select {
	case ok := <-got:
		if ok {
			t.Fatal("acquired after done")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("done did not end the wait")
	}
}
