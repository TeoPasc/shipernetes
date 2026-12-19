package rules

// OOMAfterRollout fires when a container was OOMKilled, boosted by a recent
// rollout and by usage close to the limit, weakened by low memory usage.
type OOMAfterRollout struct{}

func (OOMAfterRollout) ID() string { return "oom-after-rollout" }

func (OOMAfterRollout) Match(ev Evidence) (Finding, bool) {
	if ev.LastTerminatedReason != "OOMKilled" {
		return Finding{}, false
	}
	c := 0.6
	if ev.RolloutMinutesAgo >= 0 && ev.RolloutMinutesAgo <= 60 {
		c += 0.25
	}
	if ev.MemLimitMi > 0 {
		ratio := float64(ev.MemUsageMi) / float64(ev.MemLimitMi)
		if ratio >= 0.9 {
			c += 0.1
		}
		if ratio < 0.5 {
			c -= 0.3
		}
	}
	if c > 1 {
		c = 1
	}
	return Finding{
		RuleID:     "oom-after-rollout",
		Cause:      "Out of memory after rollout",
		Confidence: c,
		Actions:    []string{"rollback", "raise-memory-limit", "restart"},
	}, true
}
