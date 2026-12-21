package rbac

import "testing"

func principal(bs ...Binding) Principal { return Principal{ID: "u", Bindings: bs} }

func TestRoleGrants(t *testing.T) {
	cases := []struct {
		role   Role
		action Action
		want   bool
	}{
		{Viewer, StateRead, true},
		{Viewer, IntegrationsWrite, false},
		{Viewer, AuditRead, false},
		{Responder, IncidentRespond, true},
		{Responder, RolesWrite, false},
		{SecurityAnalyst, SecurityRead, true},
		{SecurityAnalyst, AuditRead, true},
		{SecurityAnalyst, IntegrationsWrite, false},
		{Admin, RolesWrite, true},
		{Admin, IntegrationsWrite, true},
	}
	for _, c := range cases {
		if got := c.role.Allows(c.action); got != c.want {
			t.Errorf("%s %s: want %v, got %v", c.role, c.action, c.want, got)
		}
	}
	if Role("root").Allows(StateRead) || ValidRole("root") {
		t.Error("unknown roles must grant nothing")
	}
}

func TestGlobalBindingReachesEverything(t *testing.T) {
	p := principal(Binding{Role: Admin, Scope: Scope{}})
	if !p.Can(IntegrationsWrite, Resource{}) {
		t.Error("global admin must reach global resources")
	}
	if !p.Can(StateRead, Resource{Cluster: "prod", Namespace: "payments", Environment: "production"}) {
		t.Error("global admin must reach scoped resources")
	}
}

func TestNamespaceScopedBinding(t *testing.T) {
	p := principal(Binding{Role: Viewer, Scope: Scope{Namespace: "payments"}})
	if !p.Can(StateRead, Resource{Cluster: "prod", Namespace: "payments"}) {
		t.Error("should read its own namespace")
	}
	if p.Can(StateRead, Resource{Cluster: "prod", Namespace: "billing"}) {
		t.Error("must not read another namespace")
	}
	if p.Can(StateRead, Resource{Cluster: "prod"}) {
		t.Error("cluster-wide resources (no namespace) need a wildcard namespace")
	}
	if p.Can(IntegrationsRead, Resource{}) {
		t.Error("a scoped binding must not reach global resources")
	}
}

func TestEnvironmentSeparation(t *testing.T) {
	p := principal(Binding{Role: Admin, Scope: Scope{Environment: "development"}})
	if !p.Can(IntegrationsWrite, Resource{Environment: "development"}) {
		t.Error("development admin should act in development")
	}
	if p.Can(StateRead, Resource{Cluster: "prod", Namespace: "x", Environment: "production"}) {
		t.Error("development admin must not reach production")
	}
	if p.Can(RolesWrite, Resource{}) {
		t.Error("development admin must not manage global roles")
	}
}

func TestClusterScopedBinding(t *testing.T) {
	p := principal(Binding{Role: Viewer, Scope: Scope{Cluster: "dev"}})
	if !p.Can(StateRead, Resource{Cluster: "dev", Namespace: "a"}) || p.Can(StateRead, Resource{Cluster: "prod", Namespace: "a"}) {
		t.Error("cluster scoping failed")
	}
}

func TestMultipleBindingsAndNoBindings(t *testing.T) {
	p := principal(
		Binding{Role: Viewer, Scope: Scope{Namespace: "a"}},
		Binding{Role: Admin, Scope: Scope{Namespace: "b"}},
	)
	if !p.Can(IntegrationsWrite, Resource{Namespace: "b"}) || p.Can(IntegrationsWrite, Resource{Namespace: "a"}) {
		t.Error("bindings must be evaluated independently")
	}
	if (Principal{}).Can(StateRead, Resource{}) || (Principal{}).HasAction(StateRead) {
		t.Error("no bindings means no access")
	}
	if !p.HasAction(IntegrationsWrite) || p.HasAction(AuditRead) {
		t.Error("HasAction should reflect role grants")
	}
}

func TestScopeHelpers(t *testing.T) {
	if !(Scope{}).IsGlobal() || (Scope{Namespace: "x"}).IsGlobal() {
		t.Error("IsGlobal is wrong")
	}
	if n := (Scope{Cluster: "c"}).Normalize(); n.Namespace != "*" || n.Environment != "*" || n.Cluster != "c" {
		t.Errorf("Normalize is wrong: %+v", n)
	}
}
