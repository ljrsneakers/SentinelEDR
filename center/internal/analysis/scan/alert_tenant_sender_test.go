package scan

import (
	"context"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

type tenantSenderProbe struct {
	orgID    string
	text     string
	unscoped int
}

func (s *tenantSenderProbe) Send(context.Context, string) error {
	s.unscoped++
	return nil
}

func (s *tenantSenderProbe) SendForOrg(_ context.Context, orgID, text string) error {
	s.orgID, s.text = orgID, text
	return nil
}

func TestSendAlertRouteUsesResolvedTenantIdentity(t *testing.T) {
	const agentID = "30000000-0000-4000-8000-000000000001"
	const orgID = "10000000-0000-4000-8000-000000000001"
	p := &Processor{}
	p.refs.Store(agentID, storage.AgentRef{OrgID: orgID})
	sender := &tenantSenderProbe{}
	if err := p.sendAlertRoute(context.Background(), sender, agentID, "fixed-text"); err != nil {
		t.Fatal(err)
	}
	if sender.orgID != orgID || sender.text != "fixed-text" || sender.unscoped != 0 {
		t.Fatalf("sender = %+v", sender)
	}
}

func TestSendAlertRouteRejectsTenantSenderWithoutResolvedOrganization(t *testing.T) {
	p := &Processor{}
	sender := &tenantSenderProbe{}
	if err := p.sendAlertRoute(context.Background(), sender, "unknown-agent", "fixed-text"); err == nil {
		t.Fatal("missing tenant identity must fail closed")
	}
	if sender.orgID != "" || sender.unscoped != 0 {
		t.Fatalf("sender = %+v", sender)
	}
}
