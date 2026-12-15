// Package flowml classifies packet samples without consulting addresses, ports,
// DNS or routing decisions. The caller supplies an opaque client and transport scope.
package flowml

import (
	"math"
	"slices"
)

const (
	Packets          = 8 // minimum; also the original on-disk prefix
	MaxPackets       = 32
	Neighbors        = 3
	RouteNeighbors   = 5
	MaxExamples      = 10000
	MaxPerClass      = 96
	RetentionSeconds = 30 * 86400
)

// The first sampled packet is in the original direction. Negative sizes
// indicate replies. Gaps are measured between packets of this flow only.
type Tail struct {
	Sizes []int32 `json:"sizes"`
	Gaps  []int32 `json:"gaps"`
}

type Trace struct {
	Tail  *Tail              `json:"tail,omitempty"`
	Sizes [Packets]int32     `json:"sizes"`
	Gaps  [Packets - 1]int32 `json:"gaps"`
}

type Context struct {
	PreviousMS    int  `json:"previousMS"` // 10000 if no recent predecessor
	Burst         int  `json:"burst"`      // previous still-open flows started within 2 seconds
	SameTransport bool `json:"sameTransport"`
}

type Features struct {
	Trace
	Context
}

func Sample(sizes, gaps []int32) *Features {
	if len(sizes) < Packets || len(sizes) > MaxPackets || len(gaps) != len(sizes)-1 {
		return nil
	}
	f := new(Features)
	copy(f.Sizes[:], sizes)
	copy(f.Gaps[:], gaps)
	if len(sizes) > Packets {
		f.Tail = &Tail{slices.Clone(sizes[Packets:]), slices.Clone(gaps[Packets-1:])}
	}
	if !f.Valid() {
		return nil
	}
	return f
}

func (f Features) Count() int {
	if f.Tail == nil {
		return Packets
	}
	return Packets + len(f.Tail.Sizes)
}
func (f Features) Valid() bool {
	if f.Sizes[0] <= 0 || f.PreviousMS < 0 || f.PreviousMS > 10000 || f.Burst < 0 || f.Burst > 8 {
		return false
	}
	replies := 0
	if f.Tail != nil && (len(f.Tail.Sizes) == 0 || len(f.Tail.Sizes) != len(f.Tail.Gaps) || f.Count() > MaxPackets) {
		return false
	}
	for i := range f.Count() {
		var size int32
		if i < Packets {
			size = f.Sizes[i]
		} else {
			size = f.Tail.Sizes[i-Packets]
		}
		if size < -65535 || size > 65535 || (size > -28 && size < 28) {
			return false
		}
		if size < 0 {
			replies++
		}
	}
	var total int64
	for i := range f.Count() - 1 {
		var gap int32
		if i < Packets-1 {
			gap = f.Gaps[i]
		} else {
			gap = f.Tail.Gaps[i-Packets+1]
		}
		if gap < 0 {
			return false
		}
		total += int64(gap)
	}
	return replies >= 2 && replies <= f.Count()-2 && total <= 2100000
}

// Normalise sizes at the Ethernet MTU and gaps on a log scale. Directions
// and order dominate. Neighbouring connections provide weaker context.
func distance(a, b Features) float64 {
	var size, direction, timing float64
	n := min(a.Count(), b.Count())
	for i := range n {
		var x, y int32
		if i < Packets {
			x, y = a.Sizes[i], b.Sizes[i]
		} else {
			x, y = a.Tail.Sizes[i-Packets], b.Tail.Sizes[i-Packets]
		}
		if (x < 0) != (y < 0) {
			direction++
		}
		size += math.Abs(min(1500, math.Abs(float64(x)))-min(1500, math.Abs(float64(y)))) / 1500
	}
	for i := range n - 1 {
		var x, y int32
		if i < Packets-1 {
			x, y = a.Gaps[i], b.Gaps[i]
		} else {
			x, y = a.Tail.Gaps[i-Packets+1], b.Tail.Gaps[i-Packets+1]
		}
		timing += math.Abs(math.Log1p(float64(x))-math.Log1p(float64(y))) / math.Log1p(2100000)
	}
	context := math.Abs(float64(a.Burst-b.Burst))/8 + math.Abs(math.Log1p(float64(a.PreviousMS))-math.Log1p(float64(b.PreviousMS)))/math.Log1p(10000)
	if a.SameTransport != b.SameTransport {
		context++
	}
	return (0.40*size+0.30*direction)/float64(n) + 0.20*timing/float64(n-1) + 0.10*context/3
}

type Example struct {
	Scope      string   `json:"scope"`
	Generation string   `json:"generation"`
	Label      string   `json:"label"`
	At         int64    `json:"at"`
	Features   Features `json:"features"`
}

// Oldest first. Each generation contributes at most one vote, even when
// the same connection spans many capture windows.
type Model []Example

func (m *Model) Prune(now int64) bool {
	before := len(*m)
	*m = slices.DeleteFunc(*m, func(e Example) bool { return e.At <= now-RetentionSeconds || e.At > now })
	return before != len(*m)
}

func (m *Model) Learn(e Example) bool {
	if e.Generation == "" || e.Scope == "" || e.Label == "" || !e.Features.Valid() {
		return false
	}
	count, oldest := 0, -1
	for i := range *m {
		p := &(*m)[i]
		if p.Generation == e.Generation {
			return false
		}
		if p.Scope == e.Scope && p.Label == e.Label {
			count++
			if oldest < 0 {
				oldest = i
			}
		}
	}
	if count >= MaxPerClass {
		*m = slices.Delete(*m, oldest, oldest+1)
	} else if len(*m) >= MaxExamples {
		*m = slices.Delete(*m, 0, 1)
	}
	*m = append(*m, e)
	return true
}

func Ready(counts map[string]int) bool {
	n := 0
	for _, count := range counts {
		if count >= Neighbors {
			n++
		}
	}
	return n >= 2
}

type Decision uint8

const (
	Accepted Decision = iota
	InsufficientData
	Unfamiliar
	Ambiguous
)

func (m Model) Predict(scope, generation string, f Features) string {
	label, _ := m.Classify(scope, generation, f)
	return label
}

// Classify keeps each class's nearest examples in one pass. Even a single
// example from a competing class can veto an otherwise close match.
func (m Model) Classify(scope, generation string, f Features) (string, Decision) {
	a := m.Assess(scope, generation, f)
	return a.Label, a.Decision
}

// Strong describes separation of observed examples, not a probability.
type Assessment struct {
	Label    string
	Decision Decision
	Strong   bool
}

func (m Model) Assess(scope, generation string, f Features) Assessment {
	if !f.Valid() {
		return Assessment{Decision: InsufficientData}
	}
	groups := map[string][RouteNeighbors]float64{}
	best := math.Inf(1)
	label := ""
	for i := range m {
		p := &m[i]
		if p.Scope != scope || p.Generation == generation {
			continue
		}
		nearest, ok := groups[p.Label]
		if !ok {
			for i := range nearest {
				nearest[i] = math.Inf(1)
			}
		}
		d := distance(p.Features, f)
		if d < best {
			best, label = d, p.Label
		}
		for i := range nearest {
			if d < nearest[i] {
				nearest[i], d = d, nearest[i]
			}
		}
		groups[p.Label] = nearest
	}
	other := math.Inf(1)
	ready, dense := 0, 0
	for name, nearest := range groups {
		if !math.IsInf(nearest[Neighbors-1], 1) {
			ready++
		}
		if !math.IsInf(nearest[RouteNeighbors-1], 1) {
			dense++
		}
		if name != label {
			other = min(other, nearest[0])
		}
	}
	if ready < 2 {
		return Assessment{Decision: InsufficientData}
	}
	radius := groups[label][Neighbors-1]
	if radius > 0.12 {
		return Assessment{Decision: Unfamiliar}
	}
	if other <= radius*1.3+0.025 {
		return Assessment{Decision: Ambiguous}
	}
	r := groups[label][RouteNeighbors-1]
	return Assessment{Label: label, Decision: Accepted, Strong: dense >= 2 && r <= 0.06 && other > 2*r+0.05}
}
