// Package rbac decides what a signed-in person may do, and where.
// Roles grant actions; a binding limits a role to a cluster, namespace and
// environment ("*" means all). Actions on global resources (integrations,
// audit log, roles) need a binding that is "*" in every dimension.
package rbac

type Role string

const (
	Viewer          Role = "viewer"
	Responder       Role = "responder"
	SecurityAnalyst Role = "security_analyst"
	Admin           Role = "admin"
)

type Action string

const (
	StateRead         Action = "state.read"
	IntegrationsRead  Action = "integrations.read"
	IntegrationsWrite Action = "integrations.write"
	AuditRead         Action = "audit.read"
	RolesRead         Action = "roles.read"
	RolesWrite        Action = "roles.write"
	IncidentRespond   Action = "incident.respond"
	SecurityRead      Action = "security.read"
)

var grants = map[Role][]Action{
	Viewer:          {StateRead, IntegrationsRead},
	Responder:       {StateRead, IntegrationsRead, IncidentRespond},
	SecurityAnalyst: {StateRead, IntegrationsRead, SecurityRead, AuditRead},
	Admin:           {StateRead, IntegrationsRead, IntegrationsWrite, AuditRead, RolesRead, RolesWrite, IncidentRespond, SecurityRead},
}

func ValidRole(r Role) bool {
	_, ok := grants[r]
	return ok
}

func (r Role) Allows(a Action) bool {
	for _, g := range grants[r] {
		if g == a {
			return true
		}
	}
	return false
}

// Scope limits a binding. An empty field means "*".
type Scope struct {
	Cluster     string `json:"cluster"`
	Namespace   string `json:"namespace"`
	Environment string `json:"environment"`
}

func (s Scope) Normalize() Scope {
	if s.Cluster == "" {
		s.Cluster = "*"
	}
	if s.Namespace == "" {
		s.Namespace = "*"
	}
	if s.Environment == "" {
		s.Environment = "*"
	}
	return s
}

// IsGlobal reports whether the scope covers everything.
func (s Scope) IsGlobal() bool {
	n := s.Normalize()
	return n.Cluster == "*" && n.Namespace == "*" && n.Environment == "*"
}

// Resource describes what is being accessed. Empty fields mean the resource is
// not tied to that dimension (global), which only a "*" binding can reach.
type Resource struct {
	Cluster     string
	Namespace   string
	Environment string
}

type Binding struct {
	ID    int64
	Role  Role
	Scope Scope
}

type Principal struct {
	ID       string
	Subject  string
	Email    string
	Name     string
	Bindings []Binding
}

func dim(bound, actual string) bool {
	return bound == "*" || (actual != "" && bound == actual)
}

func (b Binding) covers(r Resource) bool {
	s := b.Scope.Normalize()
	return dim(s.Cluster, r.Cluster) && dim(s.Namespace, r.Namespace) && dim(s.Environment, r.Environment)
}

// Can reports whether the principal may perform the action on the resource.
func (p Principal) Can(a Action, r Resource) bool {
	for _, b := range p.Bindings {
		if b.Role.Allows(a) && b.covers(r) {
			return true
		}
	}
	return false
}

// HasAction reports whether any binding grants the action somewhere.
func (p Principal) HasAction(a Action) bool {
	for _, b := range p.Bindings {
		if b.Role.Allows(a) {
			return true
		}
	}
	return false
}
