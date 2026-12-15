package flowml

import (
	"fmt"
	"testing"
)

func pattern(n int32) Features {
	return Features{Trace: Trace{Sizes: [8]int32{180, -n, 140, -n, 165, -n, 180, -n}, Gaps: [7]int32{1000, 2200, 800, 2300, 800, 2300, 800}}}
}

func TestAbstentionAndIsolation(t *testing.T) {
	var m Model
	for i := range 6 {
		e := Example{"one", fmt.Sprint(i), "A", 123, pattern(1400 + int32(i))}
		if i >= 3 {
			e.Label = "B"
			e.Features = pattern(180 + int32(i))
		}
		if !m.Learn(e) || m.Learn(e) {
			t.Fatal("duplicate generation")
		}
		if label, why := m.Classify("one", "query", pattern(1400)); i < 5 && (label != "" || why != InsufficientData) {
			t.Fatal("premature classification")
		}
	}
	if m.Predict("one", "query", pattern(1380)) != "A" || m.Predict("one", "query", pattern(190)) != "B" {
		t.Fatal("held out sample not recognized")
	}
	if m.Predict("one", "2", pattern(1400)) != "" || m.Predict("two", "query", pattern(1380)) != "" {
		t.Fatal("self vote or scope leak")
	}
	outlier := pattern(120)
	outlier.Sizes = [8]int32{1200, 1200, 1200, 1200, -1300, -1200, -1200, -1200}
	if label, why := m.Classify("one", "query", outlier); label != "" || why != Unfamiliar {
		t.Fatal("unfamiliar shape accepted")
	}
	m.Learn(Example{"one", "rare", "C", 123, pattern(1360)})
	if label, why := m.Classify("one", "query", pattern(1380)); label != "" || why != Ambiguous {
		t.Fatal("close competitor ignored")
	}
}

func TestBoundedTrainingAndIntervals(t *testing.T) {
	f := pattern(100)
	slow := f
	for i := range slow.Gaps {
		slow.Gaps[i] = 180000
	}
	if distance(f, slow) <= 0 || distance(f, f) != 0 {
		t.Fatal("packet timing ignored")
	}
	context := f
	context.Context = Context{PreviousMS: 9000, Burst: 7, SameTransport: true}
	if distance(f, context) <= 0 {
		t.Fatal("context ignored")
	}
	for _, bad := range []func(*Features){
		func(x *Features) { x.Sizes[0] = -100 }, func(x *Features) { x.Sizes[2] = 0 },
		func(x *Features) { x.Gaps[1] = -1 }, func(x *Features) { x.Gaps[0] = 3000000 },
		func(x *Features) { x.Sizes = [8]int32{100, 100, 100, 100, 100, 100, 100, 100} },
	} {
		x := f
		bad(&x)
		if x.Valid() {
			t.Fatal(x)
		}
	}
	var m Model
	for i := range MaxPerClass + 5 {
		m.Learn(Example{"one", fmt.Sprint(i), "A", 1, f})
	}
	if len(m) != MaxPerClass || m[0].Generation != "5" {
		t.Fatal("per-class limit")
	}
	for i := range MaxExamples {
		m.Learn(Example{fmt.Sprint(i), fmt.Sprint("b", i), "B", 2, f})
	}
	if len(m) != MaxExamples || m[0].Generation != "b0" {
		t.Fatal("overall limit")
	}
	if m.Prune(RetentionSeconds+1) || !m.Prune(RetentionSeconds+2) || len(m) != 0 {
		t.Fatal("retention")
	}
}

func BenchmarkPredictFullModel(b *testing.B) {
	var m Model
	for i := range MaxExamples {
		m.Learn(Example{"client", fmt.Sprint(i), fmt.Sprint(i / MaxPerClass), 1, pattern(100 + int32(i))})
	}
	b.ResetTimer()
	for b.Loop() {
		m.Predict("client", "new", pattern(800))
	}
}

// The real 4.2 reader can distinguish these two synthetic HTTP requests
// from host headers. Packet shape alone has no reliable separation.
func TestNearIdenticalHTTPShapesStayUnknown(t *testing.T) {
	var m Model
	for i := range 6 {
		n, label := int32(109), "YouTube"
		if i >= 3 {
			n, label = 105, "Discord"
		}
		f := Features{Trace: Trace{Sizes: [8]int32{n, -185, n, -185, n, -185, n, -185}, Gaps: [7]int32{3000, 3000, 3000, 3000, 3000, 3000, 3000}}}
		m.Learn(Example{"tcp", fmt.Sprint(i), label, 123, f})
	}
	if m.Predict("tcp", "unlabelled", m[0].Features) != "" {
		t.Fatal("common HTTP pattern guessed")
	}
}

func TestStrongAssessmentRequiresSupportAndSeparation(t *testing.T) {
	var m Model
	for i := range 5 {
		for _, e := range []Example{
			{"s", fmt.Sprint("a", i), "A", 123, pattern(150)},
			{"s", fmt.Sprint("b", i), "B", 123, pattern(1400)},
		} {
			m.Learn(e)
		}
		a := m.Assess("s", "query", pattern(150))
		if a.Strong != (i == 4) || i >= 2 && a.Label != "A" {
			t.Fatal(i, a)
		}
	}
	if a := m.Assess("s", "query", pattern(650)); a.Strong {
		t.Fatal("distant sample", a)
	}
	m.Learn(Example{"s", "other", "C", 123, pattern(450)})
	if a := m.Assess("s", "query", pattern(150)); a.Strong || a.Label != "A" {
		t.Fatal("insufficient separation", a)
	}
}

func TestExtendedSampleAndLegacyPrefix(t *testing.T) {
	var sizes, gaps []int32
	for range 16 {
		sizes = append(sizes, 100, -120)
	}
	gaps = make([]int32, len(sizes)-1)
	a := Sample(sizes, gaps)
	old := Sample(sizes[:8], gaps[:7])
	if a == nil || a.Count() != 32 || old == nil || old.Tail != nil || distance(*old, *a) != 0 {
		t.Fatal("old sample incompatible")
	}
	for i := 9; i < len(sizes); i += 2 {
		sizes[i] = -1450
	}
	b := Sample(sizes, gaps)
	if b == nil || distance(*a, *b) < .1 || distance(*old, *b) != 0 {
		t.Fatal("tail ignored or prefix distorted")
	}
	if Sample(append(sizes, 100), append(gaps, 0)) != nil || Sample(sizes, gaps[:10]) != nil {
		t.Fatal("accepted invalid tail")
	}
	gaps[30] = -1
	if Sample(sizes, gaps) != nil {
		t.Fatal("negative tail gap")
	}
}
