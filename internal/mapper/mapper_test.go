package mapper

import "testing"

func TestMapPod(t *testing.T) {
	cases := []struct {
		name     string
		pod      PodInfo
		want     Status
		severity int
	}{
		{"running and ready", PodInfo{Phase: "Running", Ready: true}, OnDuty, 0},
		{"pending", PodInfo{Phase: "Pending"}, Boarding, 1},
		{"crash loop", PodInfo{Phase: "Running", WaitingReason: "CrashLoopBackOff"}, FireOnDeck, 2},
		{"oom killed", PodInfo{LastTerminatedReason: "OOMKilled", WaitingReason: "CrashLoopBackOff"}, OutOfPower, 2},
		{"terminating", PodInfo{Phase: "Running", Ready: true, Terminating: true}, Disembarking, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MapPod("test", c.pod)
			if got.Status != c.want || got.Severity != c.severity {
				t.Fatalf("got %s/%d, want %s/%d", got.Status, got.Severity, c.want, c.severity)
			}
		})
	}
}
