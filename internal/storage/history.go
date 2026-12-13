package storage

import (
	"maps"
	"sync"
	"time"
)

// History stores value-only observations. Files keep their existing JSON
// schemas. A slow checkpoint cannot block readers or overwrite a newer write.
type History[T any] struct {
	mu     sync.Mutex
	writer sync.Mutex
	rows   map[string]T
	dirty  bool
	last   time.Time
}

func (h *History[T]) Load(rows map[string]T) {
	h.writer.Lock()
	defer h.writer.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.rows = maps.Clone(rows)
	h.dirty = false
	h.last = time.Time{}
}
func (h *History[T]) View() map[string]T {
	h.mu.Lock()
	defer h.mu.Unlock()
	return maps.Clone(h.rows)
}
func (h *History[T]) Update(fn func(map[string]T)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rows == nil {
		h.rows = make(map[string]T)
	}
	fn(h.rows)
	h.dirty = true
}
func (h *History[T]) Checkpoint(interval time.Duration, save func(map[string]T) error) error {
	h.writer.Lock()
	defer h.writer.Unlock()
	h.mu.Lock()
	if !h.dirty || time.Since(h.last) < interval {
		h.mu.Unlock()
		return nil
	}
	snapshot := maps.Clone(h.rows)
	h.dirty = false
	h.mu.Unlock()
	err := save(snapshot)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.dirty = true
	} else {
		h.last = time.Now()
	}
	return err
}
func MakeRoom[T any](rows map[string]T, key string, limit int, at func(T) int64) {
	if _, ok := rows[key]; ok || len(rows) < limit {
		return
	}
	oldest := ""
	for id, v := range rows {
		if oldest == "" || at(v) < at(rows[oldest]) || at(v) == at(rows[oldest]) && id < oldest {
			oldest = id
		}
	}
	delete(rows, oldest)
}
