package probe

import "vpnguard/internal/work"

// Engine shares only concurrent measurements with the exact same binding and
// target. Completed probes never certify a reconnect or a different service.
type Key struct{ Interface, Target string }
type Engine struct{ probes work.KeyedFlight[Key, HTTP] }

func (e *Engine) Measure(key Key, run func() HTTP) HTTP { return e.probes.Do(key, run) }
