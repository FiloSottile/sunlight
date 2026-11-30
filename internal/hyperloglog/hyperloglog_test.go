package hyperloglog

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func add(s *Sketch, prefix string, n int) {
	for i := range n {
		s.Add(fmt.Sprintf("%s%d", prefix, i))
	}
}

func checkEstimate(t *testing.T, got float64, want int) {
	t.Helper()
	// The hash seed is random, so every run gets a different estimate. The
	// standard error is 1.6%, and where Estimate switches from linear counting,
	// at 2.5 × 2^p values, it is 2.6% with a bias of 1.5%. A tolerance of 10%
	// is more than six standard errors anywhere else, and the worst of 300,000
	// estimates at the switch was off by 8.8%. The absolute slack is for the
	// linear counting of very few values.
	tolerance := 0.10*float64(want) + 2
	if math.Abs(got-float64(want)) > tolerance {
		t.Errorf("estimate = %.0f, want %d ± %.0f", got, want, tolerance)
	}
}

func TestSketch(t *testing.T) {
	for _, n := range []int{0, 1, 10, 100, 1000, 10000, 100000, 1000000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			var s Sketch
			add(&s, "item-", n)
			checkEstimate(t, s.Estimate(), n)
			// Adding the same values again doesn't change the estimate.
			e := s.Estimate()
			add(&s, "item-", n)
			if s.Estimate() != e {
				t.Errorf("estimate changed after adding duplicates: %.0f != %.0f", s.Estimate(), e)
			}
		})
	}
}

func TestMerge(t *testing.T) {
	var a, b Sketch
	add(&a, "a-", 10000)
	add(&b, "b-", 10000)
	add(&b, "a-", 5000) // overlaps with a
	a.Merge(&b)
	checkEstimate(t, a.Estimate(), 20000)
}

func TestWindow(t *testing.T) {
	now := time.Date(2026, 9, 12, 0, 0, 0, 0, time.UTC)
	w := NewWindow(5, time.Minute)
	w.now = func() time.Time { return now }

	checkWindow := func(distinct, total int) {
		t.Helper()
		d, n := w.Estimate()
		checkEstimate(t, d, distinct)
		if n != total {
			t.Errorf("total %d, want %d", n, total)
		}
	}

	for i := range 1000 {
		w.Add(fmt.Sprintf("first-%d", i))
	}
	checkWindow(1000, 1000)

	// Duplicates count towards the total but not the distinct estimate.
	for i := range 1000 {
		w.Add(fmt.Sprintf("first-%d", i))
	}
	checkWindow(1000, 2000)

	now = now.Add(2 * time.Minute)
	for i := range 1000 {
		w.Add(fmt.Sprintf("second-%d", i))
	}
	checkWindow(2000, 3000)

	// Two minutes later, the first batch is four minutes old, still in the
	// window of five buckets.
	now = now.Add(2 * time.Minute)
	checkWindow(2000, 3000)

	// After five minutes the first batch is out, and the second is not.
	now = now.Add(time.Minute)
	checkWindow(1000, 1000)

	// Far in the future, everything is out, however many buckets were skipped.
	now = now.Add(time.Hour)
	checkWindow(0, 0)
}
