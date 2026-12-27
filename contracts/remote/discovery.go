package remote

// Four fixed-size entries fit in one frame even at the largest valid
// revision, timestamp and request ID. The cursor is exclusive.
const (
	PageSize    = 4
	MaxRevision = 1<<53 - 1
)

// Capabilities applies to one session and profile. Each operation is
// separately authorized, including each new page of history.
type Capabilities struct {
	Modules                                *ModuleSummary `json:",omitempty"`
	SetPool, History                       bool
	QueueLimit, Queued, PageSize, MaxFrame int
	MaxDeadlineMS                          int64
}

type ModuleSummary struct {
	Installed, Enabled, Subscribers int
	Starts, Deliveries              uint64
	AtMS                            int64
}

func (c Capabilities) valid() bool {
	if m := c.Modules; m != nil && (m.AtMS <= 0 || m.Installed < 1 || m.Installed > 64 || m.Enabled < 0 || m.Enabled > m.Installed || m.Subscribers < 0 || m.Subscribers > m.Enabled) {
		return false
	}
	return c.QueueLimit >= 1 && c.QueueLimit <= 64 && c.Queued >= 0 && c.Queued <= c.QueueLimit &&
		c.MaxFrame == MaxFrame && c.MaxDeadlineMS == Idle.Milliseconds() &&
		(c.History && c.PageSize == PageSize || !c.History && c.PageSize == 0)
}

// Revision excludes free text, actor identity, digests and operation tokens.
type Revision struct {
	Number    uint64
	AtMS      int64
	Parallel  uint16
	TimeoutMS uint32
}
type Page struct {
	Watermark uint64
	Entries   []Revision
}

func (p Page) valid(after uint64) bool {
	if after > p.Watermark || p.Watermark > MaxRevision || p.Entries == nil || uint64(len(p.Entries)) != min(uint64(PageSize), p.Watermark-after) {
		return false
	}
	for i, e := range p.Entries {
		if e.Number != after+1+uint64(i) || e.AtMS <= 0 || e.Parallel == 0 || e.Parallel > 64 || e.TimeoutMS == 0 || e.TimeoutMS > 60000 {
			return false
		}
	}
	return true
}
