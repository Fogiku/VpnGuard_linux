package main

const maxReachabilityComparisonAge = 45

type egressReachability struct {
	Exit       string `json:"exit"`
	State      string `json:"state"`
	ObservedAt int64  `json:"observedAt"`
}

// Only public-network-independent observations from the same probe target
// and near the same time qualify as a path comparison. A responding control
// shows a difference in reachability, without assigning a cause to it.
func compareEgressReachability(samples []qualityResult, now int64) []egressReachability {
	result := []egressReachability{}
	recent := func(s qualityResult) bool {
		return s.Target != "" && s.Iface != "" && s.Sent > 0 && s.Loss != nil &&
			s.At <= now && now-s.At <= maxReachabilityComparisonAge
	}
	for _, path := range samples {
		if !recent(path) || path.Received != 0 {
			continue
		}
		state := "no-reply"
		for _, control := range samples {
			if recent(control) && control.ID != path.ID && control.Iface != path.Iface && control.Target == path.Target &&
				control.Received > 0 && *control.Loss < 20 {
				state = "path-specific-no-reply"
				break
			}
		}
		result = append(result, egressReachability{path.ID, state, path.At})
	}
	return result
}
