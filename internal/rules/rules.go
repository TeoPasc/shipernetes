// Package rules holds the incident rule engine.
// Rules take a snapshot of evidence and return ranked findings.
package rules

import "sort"

// Evidence is a snapshot collected for one failing pod.
type Evidence struct {
	PodName              string
	LastTerminatedReason string
	ExitCode             int
	RolloutMinutesAgo    int // -1 when there was no recent rollout
	MemUsageMi           int
	MemLimitMi           int
}

type Finding struct {
	RuleID     string
	Cause      string
	Confidence float64 // 0..1
	Actions    []string
}

type Rule interface {
	ID() string
	Match(ev Evidence) (Finding, bool)
}

// Evaluate runs all rules and returns findings sorted by confidence.
// Findings below minConfidence are dropped: no guess is better than a wrong one.
func Evaluate(ev Evidence, rs []Rule, minConfidence float64) []Finding {
	var out []Finding
	for _, r := range rs {
		if f, ok := r.Match(ev); ok && f.Confidence >= minConfidence {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Confidence > out[j].Confidence })
	return out
}

// Builtin returns the starter rule set.
func Builtin() []Rule {
	return []Rule{OOMAfterRollout{}}
}
