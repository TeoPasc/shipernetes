// Package mapper turns Kubernetes objects into game entities.
// It is deliberately pure: no clients, no I/O, easy to test.
package mapper

type Kind string

const (
	KindDeck Kind = "deck" // node
	KindCrew Kind = "crew" // pod
)

type Status string

const (
	OnDuty       Status = "on_duty"
	Boarding     Status = "boarding"
	FireOnDeck   Status = "fire_on_deck"
	OutOfPower   Status = "out_of_power"
	Disembarking Status = "disembarking"
)

// ObjectRef points back to the real resource, powering the Engineering view.
type ObjectRef struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

type Entity struct {
	ID       string             `json:"id"`
	Kind     Kind               `json:"kind"`
	ParentID string             `json:"parentId"`
	Status   Status             `json:"status"`
	Severity int                `json:"severity"` // 0 ok, 1 warn, 2 critical
	Gauges   map[string]float64 `json:"gauges"`   // normalized 0..1
	Ref      ObjectRef          `json:"ref"`
	Version  string             `json:"version"`
}

// PodInfo is the small slice of a Pod the mapper needs.
// The informer layer (milestone M1) fills it from client-go objects.
type PodInfo struct {
	UID                  string
	Name                 string
	Namespace            string
	Node                 string
	Phase                string
	Ready                bool
	Terminating          bool
	WaitingReason        string
	LastTerminatedReason string
	ResourceVersion      string
}

// MapPod converts a pod into a crew member.
func MapPod(cluster string, p PodInfo) Entity {
	status, sev := classify(p)
	return Entity{
		ID:       p.UID,
		Kind:     KindCrew,
		ParentID: p.Node,
		Status:   status,
		Severity: sev,
		Gauges:   map[string]float64{},
		Ref:      ObjectRef{Cluster: cluster, Namespace: p.Namespace, Kind: "Pod", Name: p.Name},
		Version:  p.ResourceVersion,
	}
}

func classify(p PodInfo) (Status, int) {
	switch {
	case p.Terminating:
		return Disembarking, 0
	case p.LastTerminatedReason == "OOMKilled":
		return OutOfPower, 2
	case p.WaitingReason == "CrashLoopBackOff":
		return FireOnDeck, 2
	case p.Phase == "Running" && p.Ready:
		return OnDuty, 0
	default:
		return Boarding, 1
	}
}
