package storage

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

const (
	claimTestAgentID     = "55a0f403-6b03-481d-a7d1-67d0c3f828be"
	claimTestUpgrade     = "bc532364-58e9-424f-8a97-e3331d507191"
	claimTestConfig      = "7c532364-58e9-424f-8a97-e3331d507191"
	claimTestMaintenance = "8c532364-58e9-424f-8a97-e3331d507191"
)

func TestPendingAgentUpgradeUsesNarrowClaimFunction(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Now().UTC()
	signature := base64.RawStdEncoding.EncodeToString(make([]byte, 64))
	mock.ExpectQuery(`FROM public\.sentineledr_claim_agent_upgrade\(\$1::uuid\)`).
		WithArgs(claimTestAgentID).
		WillReturnRows(pgxmock.NewRows([]string{
			"job_id", "agent_id", "release_id", "target_version", "architecture", "sha256",
			"size_bytes", "signature", "release_created_at", "from_version", "status",
			"claim_epoch", "job_created_at", "delivered_at", "staged_at", "completed_at",
		}).AddRow(claimTestUpgrade, claimTestAgentID, "release-a", "m4.330a", "amd64",
			strings.Repeat("a", 64), int64(1024), signature, now, "m4.329a", "delivered",
			int64(1), now, &now, nil, nil))

	job, err := pg.PendingAgentUpgrade(context.Background(), claimTestAgentID)
	if err != nil {
		t.Fatalf("PendingAgentUpgrade: %v", err)
	}
	if job == nil || job.ID != claimTestUpgrade || job.Status != "delivered" ||
		job.ClaimEpoch != 1 || job.DeliveredAt == nil {
		t.Fatalf("job = %+v", job)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestPendingMaintenanceUpgradeUsesNarrowClaimFunction(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Now().UTC()
	signature := base64.RawStdEncoding.EncodeToString(make([]byte, 64))
	mock.ExpectQuery(`FROM public\.sentineledr_claim_agent_maintenance_upgrade\(\$1::uuid\)`).
		WithArgs(claimTestAgentID).
		WillReturnRows(pgxmock.NewRows([]string{
			"job_id", "agent_id", "release_id", "target_version", "tool", "architecture", "sha256",
			"size_bytes", "signature", "release_created_at", "from_version", "status",
			"job_created_at", "delivered_at", "staged_at", "activated_at", "completed_at",
		}).AddRow(claimTestMaintenance, claimTestAgentID, "maintenance-a", "m4.404a",
			MaintenanceToolQuarantineKeyctl, "amd64", strings.Repeat("c", 64), int64(2048),
			signature, now, "m4.403a", "delivered", now, &now, nil, nil, nil))

	job, err := pg.PendingMaintenanceUpgrade(context.Background(), claimTestAgentID)
	if err != nil {
		t.Fatalf("PendingMaintenanceUpgrade: %v", err)
	}
	if job == nil || job.ID != claimTestMaintenance || job.Status != "delivered" ||
		job.Release.Tool != MaintenanceToolQuarantineKeyctl {
		t.Fatalf("job = %+v", job)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestPendingAgentConfigUsesNarrowClaimFunction(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Now().UTC()
	signature := base64.RawStdEncoding.EncodeToString(make([]byte, 64))
	mock.ExpectQuery(`FROM public\.sentineledr_claim_agent_config\(\$1::uuid\)`).
		WithArgs(claimTestAgentID).
		WillReturnRows(pgxmock.NewRows([]string{
			"job_id", "agent_id", "config_id", "target_revision", "sha256", "size_bytes",
			"signature", "config_created_at", "from_revision", "status", "claim_epoch",
			"job_created_at", "delivered_at", "staged_at", "completed_at",
		}).AddRow(claimTestConfig, claimTestAgentID, "config-a", int64(2), strings.Repeat("b", 64),
			int64(512), signature, now, int64(1), "delivered", int64(1), now, &now, nil, nil))

	job, err := pg.PendingAgentConfig(context.Background(), claimTestAgentID)
	if err != nil {
		t.Fatalf("PendingAgentConfig: %v", err)
	}
	if job == nil || job.ID != claimTestConfig || job.Status != "delivered" ||
		job.ClaimEpoch != 1 || job.DeliveredAt == nil {
		t.Fatalf("job = %+v", job)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}
