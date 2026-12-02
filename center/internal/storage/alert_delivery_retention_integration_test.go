//go:build postgresintegration

package storage

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestAlertDeliveryRetentionOutboxGuardIntegration exercises the production-reachable
// over_capacity path of sentineledr_sweep_alert_delivery_history against the live
// schema. It pins the organization's OLDEST attempt with a still-live retry outbox
// row (source_attempt_id -> attempts, the FK 0089 added with no ON DELETE), pushes
// the org past the 100,000 capacity line, and asserts the Worker sweep still
// converges. Before 0104 the sweep's final DELETE hit that FK and aborted the entire
// statement (foreign_key_violation) — stalling attempts retention for every org — so
// this test fails if 0104's NOT EXISTS guard is reverted.
func TestAlertDeliveryRetentionOutboxGuardIntegration(t *testing.T) {
	workerURL := os.Getenv("TEST_WORKER_DATABASE_URL")
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	if workerURL == "" || ownerURL == "" {
		t.Fatal("TEST_WORKER_DATABASE_URL and TEST_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	worker := openRuntimeIntegrationPool(t, ctx, workerURL)
	defer ClosePool(worker)
	store := NewWithPool(worker, nil)
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)

	// Dedicated org so cleanup and the over_capacity selection never touch other
	// tenants' rows or depend on shared seed data.
	const (
		orgID     = "4d000104-0000-4000-8000-000000000001"
		userID    = "4d000104-0000-4000-8000-000000000002"
		serverID  = "4d000104-0000-4000-8000-000000000003"
		findingID = "4d000104-0000-4000-8000-000000000004"
		pinnedID  = "4d000104-0000-4000-8000-0000000000a1"
	)
	cleanup := func() {
		c, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		_, _ = owner.Exec(c, `DELETE FROM alert_delivery_outbox WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM alert_delivery_attempts WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM findings WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM servers WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM users WHERE org_id=$1::uuid`, orgID)
		_, _ = owner.Exec(c, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
	}
	cleanup()
	defer cleanup()

	if _, err := owner.Exec(ctx,
		`INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4480a-retention-guard')`, orgID); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO users(id,org_id,username,password_hash,role,is_active)
	  VALUES ($1::uuid,$2::uuid,'m4480a-actor','$argon2id$bounded','analyst',true)`, userID, orgID); err != nil {
		t.Fatalf("seed actor: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO servers(id,org_id,hostname,status)
	  VALUES ($1::uuid,$2::uuid,'m4480a-host','online')`, serverID, orgID); err != nil {
		t.Fatalf("seed server: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO findings(id,org_id,server_id,type,title)
	  VALUES ($1::uuid,$2::uuid,$3::uuid,'process','m4480a retention guard')`, findingID, orgID, serverID); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	// 100,001 unpinned attempts, all newer than the pinned one -> the org is over
	// the 100,000 capacity line and the pinned attempt is the single oldest.
	if _, err := owner.Exec(ctx, `INSERT INTO alert_delivery_attempts
	  (id,org_id,finding_id,kind,status,attempted_at,completed_at)
	  SELECT gen_random_uuid(),$1::uuid,$2::uuid,'telegram','unknown',
	         statement_timestamp()-(g||' seconds')::interval, statement_timestamp()
	  FROM generate_series(1,100001) AS g`, orgID, findingID); err != nil {
		t.Fatalf("seed bulk attempts: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO alert_delivery_attempts
	  (id,org_id,finding_id,kind,status,attempted_at,completed_at)
	  VALUES ($1::uuid,$2::uuid,$3::uuid,'telegram','unknown',
	          statement_timestamp()-interval '200000 seconds', statement_timestamp())`,
		pinnedID, orgID, findingID); err != nil {
		t.Fatalf("seed pinned attempt: %v", err)
	}
	// A live retry outbox row (status='queued') that references the oldest attempt.
	if _, err := owner.Exec(ctx, `INSERT INTO alert_delivery_outbox
	  (id,org_id,finding_id,kind,source_attempt_id,actor_user_id,status,expires_at)
	  VALUES (gen_random_uuid(),$1::uuid,$2::uuid,'telegram',$3::uuid,$4::uuid,
	          'queued',statement_timestamp()+interval '1 hour')`,
		orgID, findingID, pinnedID, userID); err != nil {
		t.Fatalf("seed pinning outbox row: %v", err)
	}

	// The sweep must succeed despite the FK-pinned attempt sitting in the
	// over_capacity window. A non-nil error here is exactly the 0085 regression.
	deleted, err := store.SweepAlertDeliveryHistory(ctx)
	if err != nil {
		t.Fatalf("sweep error (0085 regression: FK-pin aborts the whole sweep): %v", err)
	}
	if deleted < 1 {
		t.Fatalf("sweep deleted=%d, want >=1 (the unpinned oldest over-capacity attempt)", deleted)
	}

	// The pinned attempt must survive: the guard skips FK-referenced rows rather
	// than deleting them.
	var pinned int64
	if err := owner.QueryRow(ctx,
		`SELECT count(*) FROM alert_delivery_attempts WHERE id=$1::uuid`, pinnedID).Scan(&pinned); err != nil {
		t.Fatalf("count pinned attempt: %v", err)
	}
	if pinned != 1 {
		t.Fatalf("pinned attempt count=%d, want 1 (guard must skip, not delete, referenced rows)", pinned)
	}
	// The pinning outbox row is untouched (no cascade, FK intact).
	var outbox int64
	if err := owner.QueryRow(ctx,
		`SELECT count(*) FROM alert_delivery_outbox WHERE source_attempt_id=$1::uuid`, pinnedID).Scan(&outbox); err != nil {
		t.Fatalf("count pinning outbox row: %v", err)
	}
	if outbox != 1 {
		t.Fatalf("pinning outbox row count=%d, want 1", outbox)
	}
}
