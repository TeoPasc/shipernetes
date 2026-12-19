package rules

import "testing"

func TestOOMAfterRollout(t *testing.T) {
	ev := Evidence{
		PodName:              "api-7f9c",
		LastTerminatedReason: "OOMKilled",
		ExitCode:             137,
		RolloutMinutesAgo:    1,
		MemUsageMi:           400,
		MemLimitMi:           256,
	}
	got := Evaluate(ev, Builtin(), 0.5)
	if len(got) != 1 || got[0].RuleID != "oom-after-rollout" {
		t.Fatalf("expected the OOM finding, got %+v", got)
	}
	if got[0].Confidence < 0.9 {
		t.Fatalf("expected high confidence, got %v", got[0].Confidence)
	}
}

func TestOOMWeakWhenUsageLow(t *testing.T) {
	ev := Evidence{LastTerminatedReason: "OOMKilled", RolloutMinutesAgo: -1, MemUsageMi: 50, MemLimitMi: 256}
	if got := Evaluate(ev, Builtin(), 0.5); len(got) != 0 {
		t.Fatalf("expected no finding, got %+v", got)
	}
}

func TestNoMatch(t *testing.T) {
	if got := Evaluate(Evidence{LastTerminatedReason: "Error"}, Builtin(), 0); len(got) != 0 {
		t.Fatalf("expected no finding, got %+v", got)
	}
}
