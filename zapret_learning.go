package main

import (
	"slices"
	"sort"
	"strings"
)

// Store only measured outcomes and canonical step names. Retain a rolling
// window per configuration so later changes in service quality can be learned.
type strategyObservation struct {
	Steps         string
	Test          string
	Passed, Total int
	Detail        string `json:",omitempty"`
	Focus         string `json:",omitempty"`
}
type strategyExperience struct {
	Key    string
	Trials []strategyObservation
}

const experienceFile = "zapret-experience.json"

func strategySteps(args string) string {
	if v, ok := parseRTC(args); ok {
		return v.profile().Name
	}
	if r, ok := readRecipe(args); ok {
		return r.profile().Name
	}
	if strings.Contains(args, "--hostlist-domains=") {
		if name := jointNames[args]; name != "" {
			return name
		}
		return serviceNames[args]
	}
	tls, quic := strings.CutSuffix(args, " "+quicStepArgs)
	if quic {
		tls = strings.Replace(tls, "--filter-tcp=443 ", "", 1)
	}
	tail, ok := strings.CutPrefix(tls, zapretBaseArgs+" ")
	if !ok {
		return ""
	}
	var steps []string
	for _, part := range strings.Fields(tail) {
		for name, arg := range zapretStepArgs {
			if part == arg {
				steps = append(steps, name)
				break
			}
		}
	}
	if quic {
		steps = append(steps, "quic_initial")
	}
	canonical, err := compileDraftSteps(steps)
	if err != nil || canonical != args {
		return ""
	}
	return strings.Join(steps, "+")
}

func (m *zapret2) learnResult(args, test string, passed, total int, detail ...string) {
	steps := strategySteps(args)
	if steps == "" || total <= 0 || passed < 0 || passed > total {
		return
	}
	key := m.mediaNetwork()
	var memory strategyExperience
	loadJSON(experienceFile, &memory)
	if memory.Key != key {
		memory = strategyExperience{Key: key}
	}
	observation := strategyObservation{Steps: steps, Test: test, Passed: passed, Total: total}
	if len(detail) > 0 {
		observation.Detail = detail[0]
	}
	if len(detail) > 1 {
		observation.Focus = detail[1]
	}
	memory.Trials = append(memory.Trials, observation)
	if len(memory.Trials) > 256 {
		memory.Trials = memory.Trials[len(memory.Trials)-256:]
	}
	if err := saveJSON(experienceFile, memory); err != nil {
		Log("WARN", "zapret2: сохранение опыта: %v", err)
	}
}

type learnedProfile struct {
	Steps      string `json:"steps"`
	Test       string `json:"test"`
	Runs       int    `json:"runs"`
	Full       int    `json:"full_passes"`
	LastPassed int    `json:"last_passed"`
	LastDetail string `json:"last_detail,omitempty"`
	Focus      string `json:"failed_service,omitempty"`
	LastTotal  int    `json:"last_total"`
}

func learnedProfiles(key string) []learnedProfile {
	var memory strategyExperience
	if !loadJSON(experienceFile, &memory) || memory.Key != key {
		return nil
	}
	profiles := summarizeStrategyTrials(memory.Trials)
	if len(profiles) > 8 {
		profiles = append(profiles[:4], profiles[len(profiles)-4:]...)
	}
	return profiles
}

func summarizeStrategyTrials(trials []strategyObservation) []learnedProfile {
	var profiles []learnedProfile
	for _, t := range trials {
		i := slices.IndexFunc(profiles, func(p learnedProfile) bool { return p.Steps == t.Steps && p.Test == t.Test })
		if i < 0 {
			i = len(profiles)
			profiles = append(profiles, learnedProfile{Steps: t.Steps, Test: t.Test})
		}
		p := &profiles[i]
		p.Runs++
		p.LastDetail = t.Detail
		p.Focus = t.Focus
		p.LastPassed = t.Passed
		p.LastTotal = t.Total
		if t.Passed == t.Total {
			p.Full++
		}
	}
	// Rank by the smoothed probability of a full pass.
	sort.SliceStable(profiles, func(i, j int) bool {
		a, b := profiles[i], profiles[j]
		return (a.Full+1)*(b.Runs+2) > (b.Full+1)*(a.Runs+2)
	})
	return profiles
}

func strategyExperienceView() map[string]any {
	var memory strategyExperience
	found := loadJSON(experienceFile, &memory)
	module, ok := mod("zapret").(*zapret2)
	current := found && ok && memory.Key == module.mediaNetwork()
	return map[string]any{"current": current, "profiles": summarizeStrategyTrials(memory.Trials)}
}
