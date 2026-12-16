package main

import (
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

// Each arm is scoped by its nfqws2 filter. Keep all other arms constant in a component trial.
var armIDs = []string{"tcp", "discord", "player", "quic"}
var armDomains = []string{"googlevideo.com", "gateway.discord.gg", "youtube.com,ytimg.com"}
var tlsOptions = []string{"fakedsplit", "fakeddisorder", "multisplit", "multidisorder", "hostfakesplit", "fake"}
var udpOptions = []string{"2", "1", "3"}

func armOptions(i int) []string {
	if i == 3 {
		return udpOptions
	}
	return tlsOptions
}

type armRecipe [4]string

var referenceRecipe = armRecipe{"fakedsplit", "fakedsplit", "fakedsplit", "2"}

func armSection(i int, option string) string {
	if i == 3 {
		return strings.TrimSuffix(strings.TrimPrefix(quicStepArgs, "--new "), "2") + option
	}
	return "--filter-tcp=443 --hostlist-domains=" + armDomains[i] + " --payload=tls_client_hello " + zapretStepArgs[option]
}
func (r armRecipe) profile() zStrategy {
	parts := []string{}
	for i, v := range r {
		parts = append(parts, armSection(i, v))
	}
	// Keep general HTTPS, including the independent control site, on the reference method.
	parts = slices.Insert(parts, 3, "--filter-tcp=443 --payload=tls_client_hello "+zapretStepArgs["fakedsplit"])
	return zStrategy{Name: "Компоненты · " + strings.Join(r[:], " / "), Args: strings.TrimSuffix(zapretBaseArgs, " --payload=tls_client_hello") + " " + strings.Join(parts, " --new ")}
}
func readRecipe(args string) (armRecipe, bool) {
	var r armRecipe
	prefix := strings.TrimSuffix(zapretBaseArgs, " --payload=tls_client_hello") + " "
	parts := strings.Split(strings.TrimPrefix(args, prefix), " --new ")
	if len(parts) != 5 {
		return r, false
	}
	for i := range r {
		j := i
		if i == 3 {
			j = 4
		}
		for _, v := range armOptions(i) {
			if parts[j] == armSection(i, v) {
				r[i] = v
				break
			}
		}
		if r[i] == "" {
			return r, false
		}
	}
	return r, r.profile().Args == args
}

type armRecord struct {
	OK, Failed, Unknown, Streak int
	UnknownStreak               int
	Last, Confirmed, Next       time.Time
	Detail                      string
}
type armPool map[string]armRecord

func armKey(i int, v string) string { return armIDs[i] + "/" + v }
func (m *zapret2) armFile() string {
	wan := wanIface()
	identity := wan
	if iface, err := net.InterfaceByName(wan); err == nil {
		identity += iface.HardwareAddr.String()
	}
	if data, err := os.ReadFile("/proc/net/route"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) > 2 && f[0] == wan && f[1] == "00000000" {
				identity += "/" + f[2]
				break
			}
		}
	}
	return "zapret-components-" + draftHash(identity + "/" + cfg("zapret.componentNetwork", "") + "/" + m.poolKey(""))[:24] + ".json"
}
func readArmPool(file string) armPool {
	p := armPool{}
	loadJSON(file, &p)
	if p == nil {
		p = armPool{}
	}
	return p
}
func (a armRecord) valid(now time.Time) bool {
	return !a.Confirmed.IsZero() && !a.Confirmed.After(now) && now.Sub(a.Confirmed) < 24*time.Hour
}
func (p armPool) count(i int, now time.Time) int {
	n := 0
	for _, v := range armOptions(i) {
		if p[armKey(i, v)].valid(now) {
			n++
		}
	}
	return n
}
func (p armPool) update(i int, v string, res isolatedResult, now time.Time) {
	k := armKey(i, v)
	a := p[k]
	before := a.Last
	a.Last = now
	a.Detail = res.Detail
	if res.Measured {
		a.UnknownStreak = 0
	}
	switch {
	case !res.Measured:
		a.Unknown++
		if a.UnknownStreak < 4 {
			a.UnknownStreak++
		}
		a.Next = now.Add((15 * time.Minute) << (a.UnknownStreak - 1))
	case !res.Passed:
		a.Failed++
		a.Streak = 0
		a.Confirmed = time.Time{}
		a.Next = now.Add(6 * time.Hour)
	default:
		a.OK++
		if a.Streak == 0 || (!before.IsZero() && now.Sub(before) >= 30*time.Minute) {
			a.Streak++
		}
		if a.Streak >= 2 {
			a.Confirmed = now
			a.Next = now.Add(24 * time.Hour)
			if p.count(i, now) < 2 {
				a.Next = now.Add(6 * time.Hour)
			}
		} else {
			a.Next = now.Add(30 * time.Minute)
		}
	}
	p[k] = a
	if i == 3 && !res.Measured && res.QUICUnavailable {
		for _, other := range armOptions(i) {
			key := armKey(i, other)
			peer := p[key]
			if peer.Next.Before(a.Next) {
				peer.Next = a.Next
				p[key] = peer
			}
		}
	}
}

type armChoice struct {
	i, priority int
	v           string
	at          time.Time
}

func (p armPool) next(now time.Time) (armChoice, bool) {
	var list []armChoice
	for i := range armIDs {
		n := p.count(i, now)
		for _, v := range armOptions(i) {
			a := p[armKey(i, v)]
			if now.Before(a.Next) {
				continue
			}
			priority := 3
			switch {
			case a.Streak > 0:
				priority = 0
			case n == 0:
				priority = 1
			case n < 3:
				priority = 2
			default:
				continue
			}
			list = append(list, armChoice{i, priority, v, a.Last})
		}
	}
	if len(list) == 0 {
		return armChoice{}, false
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if a.at.Equal(b.at) { // Round robin across services before taking their next method.
			return slices.Index(armOptions(a.i), a.v) < slices.Index(armOptions(b.i), b.v)
		}
		return a.at.Before(b.at)
	})
	return list[0], true
}

// Prefer combinations of currently confirmed arms, retaining normal profile admission and cooldowns.
func (p armPool) assemblies(now time.Time) []zStrategy {
	var confirmed [4][]string
	for i := range armIDs {
		for _, v := range armOptions(i) {
			if p[armKey(i, v)].valid(now) {
				confirmed[i] = append(confirmed[i], v)
			}
		}
	}
	// A browser may consistently negotiate TCP. Keep the reference UDP setting
	// in that case and send the assembled candidate through full qualification.
	if len(confirmed[3]) == 0 && p[armKey(3, referenceRecipe[3])].Failed == 0 {
		confirmed[3] = []string{referenceRecipe[3]}
	}
	var out []zStrategy
	for _, a := range confirmed[0] {
		for _, b := range confirmed[1] {
			for _, c := range confirmed[2] {
				for _, d := range confirmed[3] {
					out = append(out, (armRecipe{a, b, c, d}).profile())
				}
			}
		}
	}
	return out
}
func armStamp(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("02.01 15:04")
}
