package storage

import (
	"strings"
	"testing"
	"time"
)

func validBoundaryServer() Server {
	created := time.Date(2026, 8, 17, 8, 0, 0, 0, time.UTC)
	seen := created.Add(time.Minute)
	return Server{
		ID:         "11111111-1111-4111-8111-111111111111",
		Hostname:   "web01",
		PrimaryIP:  "45.9.148.99",
		OS:         "ubuntu",
		OSVersion:  "24.04",
		Panel:      "baota",
		RiskScore:  1_000_000,
		Status:     "online",
		AgentCount: 1,
		LastSeenAt: &seen,
		CreatedAt:  created,
	}
}

func validBoundaryAgent() Agent {
	created := time.Date(2026, 8, 17, 8, 0, 0, 0, time.UTC)
	beat := created.Add(time.Minute)
	enrolled := created
	return Agent{
		ID:               "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		ServerID:         "11111111-1111-4111-8111-111111111111",
		Hostname:         "web01",
		Version:          "v1.2.3",
		Status:           "online",
		LifecycleVersion: 1,
		LastHeartbeat:    &beat,
		EnrolledAt:       &enrolled,
		CreatedAt:        created,
	}
}

func TestValidateServerBoundaries(t *testing.T) {
	base := validBoundaryServer()
	tests := []struct {
		name   string
		mutate func(*Server)
	}{
		{"hostname exact", func(s *Server) { s.Hostname = strings.Repeat("h", MaxAssetHostnameBytes) }},
		{"os exact", func(s *Server) { s.OS = strings.Repeat("o", MaxAssetOSBytes) }},
		{"os version exact", func(s *Server) { s.OSVersion = strings.Repeat("v", MaxAssetOSVersionBytes) }},
		{"panel exact", func(s *Server) { s.Panel = strings.Repeat("p", MaxAssetPanelBytes) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := base
			tt.mutate(&item)
			if err := ValidateServer(item); err != nil {
				t.Fatalf("ValidateServer exact boundary: %v", err)
			}
		})
	}

	invalid := []struct {
		name   string
		mutate func(*Server)
	}{
		{"empty hostname", func(s *Server) { s.Hostname = "" }},
		{"hostname too long", func(s *Server) { s.Hostname = strings.Repeat("h", MaxAssetHostnameBytes+1) }},
		{"os too long", func(s *Server) { s.OS = strings.Repeat("o", MaxAssetOSBytes+1) }},
		{"os version too long", func(s *Server) { s.OSVersion = strings.Repeat("v", MaxAssetOSVersionBytes+1) }},
		{"panel too long", func(s *Server) { s.Panel = strings.Repeat("p", MaxAssetPanelBytes+1) }},
		{"control", func(s *Server) { s.Hostname = "web\n01" }},
		{"invalid utf8", func(s *Server) { s.OS = string([]byte{0xff}) }},
		{"uppercase uuid", func(s *Server) { s.ID = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA" }},
		{"noncanonical ip", func(s *Server) { s.PrimaryIP = "2001:0db8::1" }},
		{"invalid status", func(s *Server) { s.Status = "disabled" }},
		{"negative count", func(s *Server) { s.AgentCount = -1 }},
		{"two agents", func(s *Server) { s.AgentCount = 2 }},
		{"zero created", func(s *Server) { s.CreatedAt = time.Time{} }},
		{"seen before created", func(s *Server) { value := s.CreatedAt.Add(-time.Second); s.LastSeenAt = &value }},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			item := base
			tt.mutate(&item)
			if err := ValidateServer(item); err != ErrInvalidAssetResult {
				t.Fatalf("ValidateServer error = %v, want ErrInvalidAssetResult", err)
			}
		})
	}
}

func TestValidateAgentBoundaries(t *testing.T) {
	base := validBoundaryAgent()
	base.Hostname = strings.Repeat("h", MaxAssetHostnameBytes)
	base.Version = strings.Repeat("v", MaxAssetVersionBytes)
	if err := ValidateAgentList([]Agent{base}, 1); err != nil {
		t.Fatalf("ValidateAgentList exact boundary: %v", err)
	}

	invalid := []struct {
		name   string
		mutate func(*Agent)
	}{
		{"bad id", func(a *Agent) { a.ID = "agent" }},
		{"bad server id", func(a *Agent) { a.ServerID = "server" }},
		{"empty hostname", func(a *Agent) { a.Hostname = "" }},
		{"hostname too long", func(a *Agent) { a.Hostname = strings.Repeat("h", MaxAssetHostnameBytes+1) }},
		{"version too long", func(a *Agent) { a.Version = strings.Repeat("v", MaxAssetVersionBytes+1) }},
		{"control", func(a *Agent) { a.Version = "v1\r2" }},
		{"invalid status", func(a *Agent) { a.Status = "missing" }},
		{"zero lifecycle version", func(a *Agent) { a.LifecycleVersion = 0 }},
		{"heartbeat before created", func(a *Agent) { value := a.CreatedAt.Add(-time.Second); a.LastHeartbeat = &value }},
		{"enrolled before created", func(a *Agent) { value := a.CreatedAt.Add(-time.Second); a.EnrolledAt = &value }},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			item := validBoundaryAgent()
			tt.mutate(&item)
			if err := ValidateAgentList([]Agent{item}, 1); err != ErrInvalidAssetResult {
				t.Fatalf("ValidateAgentList error = %v, want ErrInvalidAssetResult", err)
			}
		})
	}
}

func TestValidateAssetListsRejectOversizedAndBadLaterRows(t *testing.T) {
	servers := make([]Server, MaxAssetLimit+1)
	for i := range servers {
		servers[i] = validBoundaryServer()
	}
	if err := ValidateServerList(servers, MaxAssetLimit); err != ErrInvalidAssetResult {
		t.Fatalf("server count error = %v, want ErrInvalidAssetResult", err)
	}

	agents := []Agent{validBoundaryAgent(), validBoundaryAgent()}
	agents[1].Version = strings.Repeat("x", MaxAssetVersionBytes+1)
	if err := ValidateAgentList(agents, 2); err != ErrInvalidAssetResult {
		t.Fatalf("bad second agent error = %v, want ErrInvalidAssetResult", err)
	}
}

func TestValidateAssetListsRequireStrictCompositeOrderAndUniqueIDs(t *testing.T) {
	serverA := validBoundaryServer()
	serverB := validBoundaryServer()
	serverB.ID = "22222222-2222-4222-8222-222222222222"
	serverB.CreatedAt = serverA.CreatedAt.Add(-time.Second)
	serverB.LastSeenAt = nil
	if err := ValidateServerList([]Server{serverA, serverB}, 2); err != nil {
		t.Fatalf("valid server order: %v", err)
	}
	if err := ValidateServerList([]Server{serverB, serverA}, 2); err != ErrInvalidAssetResult {
		t.Fatalf("reversed server order error = %v", err)
	}
	serverB.CreatedAt = serverA.CreatedAt
	if err := ValidateServerList([]Server{serverB, serverA}, 2); err != nil {
		t.Fatalf("same-time server UUID order: %v", err)
	}
	if err := ValidateServerList([]Server{serverA, serverA}, 2); err != ErrInvalidAssetResult {
		t.Fatalf("duplicate server error = %v", err)
	}

	agentA := validBoundaryAgent()
	agentB := validBoundaryAgent()
	agentB.ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	if err := ValidateAgentList([]Agent{agentB, agentA}, 2); err != nil {
		t.Fatalf("same-time agent UUID order: %v", err)
	}
	if err := ValidateAgentList([]Agent{agentA, agentB}, 2); err != ErrInvalidAssetResult {
		t.Fatalf("reversed agent order error = %v", err)
	}
	if err := ValidateAgentList([]Agent{agentA, agentA}, 2); err != ErrInvalidAssetResult {
		t.Fatalf("duplicate agent error = %v", err)
	}
}

func TestValidateAssetPagination(t *testing.T) {
	before := time.Date(2026, 8, 18, 8, 0, 0, 0, time.UTC)
	id := "11111111-1111-4111-8111-111111111111"
	for _, q := range []AssetQuery{{}, {Offset: -1}, {Before: before, BeforeID: id}} {
		if err := ValidateAssetPagination(q); err != nil {
			t.Fatalf("valid pagination %+v: %v", q, err)
		}
	}
	for _, q := range []AssetQuery{
		{Before: before},
		{BeforeID: id},
		{Before: before, BeforeID: "bad"},
		{Before: before, BeforeID: id, Offset: 1},
	} {
		if err := ValidateAssetPagination(q); err != ErrInvalidAssetResult {
			t.Fatalf("invalid pagination %+v error = %v", q, err)
		}
	}
}
