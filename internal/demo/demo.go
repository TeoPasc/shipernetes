// Package demo provides fake cluster data so the project can be tried
// without a real cluster.
package demo

import (
	"fmt"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/mapper"
)

func Entities() []mapper.Entity {
	var out []mapper.Entity
	for n := 1; n <= 3; n++ {
		node := fmt.Sprintf("node-a%d", n)
		out = append(out, mapper.Entity{
			ID: node, Kind: mapper.KindDeck, Status: mapper.OnDuty,
			Gauges:  map[string]float64{"cpu": 0.4, "memory": 0.55},
			Ref:     mapper.ObjectRef{Cluster: "demo", Kind: "Node", Name: node},
			Version: "1",
		})
		for i := 0; i < 5; i++ {
			p := mapper.PodInfo{
				UID: fmt.Sprintf("%s-pod-%d", node, i), Name: fmt.Sprintf("web-%d%d", n, i),
				Namespace: "prod", Node: node, Phase: "Running", Ready: true, ResourceVersion: "1",
			}
			if n == 2 && i == 3 {
				p.Name, p.Ready, p.WaitingReason, p.LastTerminatedReason = "api-7f9c", false, "CrashLoopBackOff", "OOMKilled"
			}
			out = append(out, mapper.MapPod("demo", p))
		}
	}
	return out
}
