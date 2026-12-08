package trigger

import (
	"context"
	"testing"
	"time"
)

func TestNext(t *testing.T) {
	cases := []struct {
		rnd  float64
		want time.Duration
	}{{0, 48 * time.Second}, {0.5, 60 * time.Second}, {0.999999999, 72 * time.Second}}
	for _, c := range cases {
		got := Next(60*time.Second, 20, func() float64 { return c.rnd })
		if d := got - c.want; d > time.Millisecond || d < -time.Millisecond {
			t.Errorf("rnd=%v: got %v want %v", c.rnd, got, c.want)
		}
	}
	if got := Next(500*time.Millisecond, 0, func() float64 { return 0 }); got != time.Second {
		t.Errorf("floor: got %v", got)
	}
}

func TestPullStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Pull(ctx, time.Hour, 0, func(context.Context) { n++; cancel() })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Pull did not return after cancel")
	}
	if n != 1 {
		t.Fatalf("ran %d times, want 1", n)
	}
}
