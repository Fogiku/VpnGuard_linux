// Package probe distinguishes a received response from a usable service.
package probe

import (
	"math"
	"strconv"
	"strings"
)

type HTTP struct {
	Status       int
	ExitCode     int
	Milliseconds int
}

func (h HTTP) Reachable() bool { return h.Status >= 100 && h.Status <= 599 }
func (h HTTP) Available() bool { return h.ExitCode == 0 && h.Status >= 200 && h.Status < 400 }
func Curl(output string, exitCode int) HTTP {
	h := HTTP{ExitCode: exitCode, Milliseconds: -1}
	f := strings.Fields(output)
	if len(f) == 0 || len(f) > 2 || len(f[0]) != 3 {
		return h
	}
	h.Status, _ = strconv.Atoi(f[0])
	if len(f) == 2 {
		seconds, err := strconv.ParseFloat(f[1], 64)
		if err != nil || math.IsNaN(seconds) || seconds < 0 || seconds > 86400 {
			h.Status = 0
			return h
		}
		h.Milliseconds = int(seconds * 1000)
	}
	return h
}
