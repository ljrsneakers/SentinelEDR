//go:build postgresintegration

package storage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestAlertOutboxKeyRotationStateIntegration(t *testing.T) {
	workerURL := os.Getenv("TEST_WORKER_DATABASE_URL")
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	if workerURL == "" || ownerURL == "" {
		t.Fatal("TEST_WORKER_DATABASE_URL and TEST_DATABASE_URL are required for postgresintegration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool := openRuntimeIntegrationPool(t, ctx, workerURL)
	defer ClosePool(pool)
	store := NewWithPool(pool, nil)
	owner := openRuntimeIntegrationPool(t, ctx, ownerURL)
	defer ClosePool(owner)
	oldIdentity := bytes.Repeat([]byte{1}, AlertOutboxKeyIdentityBytes)
	newIdentity := bytes.Repeat([]byte{2}, AlertOutboxKeyIdentityBytes)
	// M4.491a：迁移只种入默认组织，夹具必须自建专属组织，否则 servers_org_id_fkey
	// 在干净库上必然拒绝插入。清理按外键依赖逆序：outbox → finding → server → 组织。
	const (
		orgID     = "37300000-0000-4000-8000-000000000000"
		serverID  = "37300000-0000-4000-8000-000000000001"
		findingID = "37300000-0000-4000-8000-000000000002"
		attemptID = "37300000-0000-4000-8000-000000000003"
		lateID    = "37300000-0000-4000-8000-000000000004"
		legacyID  = "37300000-0000-4000-8000-000000000005"
	)
	cleanup := func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM alert_delivery_outbox
		  WHERE org_id=$1::uuid OR id IN ($2::uuid,$3::uuid,$4::uuid)`, orgID, attemptID, lateID, legacyID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM findings WHERE org_id=$1::uuid OR id=$2::uuid`, orgID, findingID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM servers WHERE org_id=$1::uuid OR id=$2::uuid`, orgID, serverID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM organizations WHERE id=$1::uuid`, orgID)
		_, _ = owner.Exec(cleanupCtx, `DELETE FROM alert_outbox_key_state`)
	}
	cleanup()
	defer cleanup()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1::uuid,'m4373-key-rotation')`, orgID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO servers(id,org_id,hostname,status)
	  VALUES ($1::uuid,$2::uuid,'m4373-key-rotation','online')`, serverID, orgID); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO findings(id,org_id,server_id,type,title)
	  VALUES ($1::uuid,$2::uuid,$3::uuid,'process','m4373 key rotation')`, findingID, orgID, serverID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO alert_delivery_outbox
	  (id,org_id,finding_id,kind,status,ciphertext,nonce,key_identity,expires_at)
	VALUES ($1::uuid,$2::uuid,$3::uuid,'telegram','prepared',$4::bytea,$5::bytea,
	  decode(repeat('00',32),'hex'),statement_timestamp()+interval '1 hour')`,
		legacyID, orgID, findingID, bytes.Repeat([]byte{7}, 32),
		bytes.Repeat([]byte{6}, AlertOutboxNonceBytes)); err != nil {
		t.Fatalf("insert legacy payload: %v", err)
	}

	active, err := store.ReconcileAlertOutboxKeys(ctx, oldIdentity, nil)
	if err != nil || active.Phase != "active" || active.RetirementReady {
		t.Fatalf("initialize=(%+v,%v)", active, err)
	}
	var boundIdentity []byte
	if err := owner.QueryRow(ctx, `SELECT key_identity FROM alert_delivery_outbox WHERE id=$1::uuid`, legacyID).
		Scan(&boundIdentity); err != nil || !bytes.Equal(boundIdentity, oldIdentity) {
		t.Fatalf("legacy identity=(%x,%v)", boundIdentity, err)
	}
	if err := store.CompleteAlertDeliveryPayload(ctx, legacyID, AlertOutboxAccepted); err != nil {
		t.Fatalf("complete legacy payload: %v", err)
	}
	prepared, err := store.ReconcileAlertOutboxKeys(ctx, oldIdentity, newIdentity)
	if err != nil || prepared.Phase != "prepared" || prepared.RetirementReady {
		t.Fatalf("prepare=(%+v,%v)", prepared, err)
	}
	payload := AlertDeliveryPayload{AlertDeliveryAttempt: AlertDeliveryAttempt{
		ID: attemptID, OrgID: orgID, FindingID: findingID, Kind: AlertChannelTelegram,
	}, Ciphertext: bytes.Repeat([]byte{9}, 32), Nonce: bytes.Repeat([]byte{8}, AlertOutboxNonceBytes),
		KeyIdentity: oldIdentity, ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := store.PrepareAlertDeliveryPayload(ctx, payload); err != nil {
		t.Fatalf("prepare payload: %v", err)
	}
	activated, err := store.ReconcileAlertOutboxKeys(ctx, newIdentity, oldIdentity)
	if err != nil || activated.Phase != "activated" || activated.RetirementReady ||
		activated.UnexpiredPreviousPayloads != 1 {
		t.Fatalf("activate=(%+v,%v)", activated, err)
	}
	latePayload := payload
	latePayload.ID = lateID
	if err := store.PrepareAlertDeliveryPayload(ctx, latePayload); !errors.Is(err, ErrInvalidAlertDeliveryOutbox) {
		t.Fatalf("old active late write error=%v", err)
	}
	if _, err := store.ReconcileAlertOutboxKeys(ctx, newIdentity, nil); !errors.Is(err, ErrAlertOutboxKeyRetirement) {
		t.Fatalf("premature finalize error=%v", err)
	}
	read, err := store.GetAlertOutboxKeyStatus(ctx, newIdentity, oldIdentity)
	if err != nil || read != activated {
		t.Fatalf("status=(%+v,%v), want %+v", read, err, activated)
	}
	if err := store.CompleteAlertDeliveryPayload(ctx, attemptID, AlertOutboxAccepted); err != nil {
		t.Fatalf("complete old payload: %v", err)
	}
	ready, err := store.GetAlertOutboxKeyStatus(ctx, newIdentity, oldIdentity)
	if err != nil || !ready.RetirementReady || ready.UnexpiredPreviousPayloads != 0 {
		t.Fatalf("ready=(%+v,%v)", ready, err)
	}
	finalized, err := store.ReconcileAlertOutboxKeys(ctx, newIdentity, nil)
	if err != nil || finalized.Phase != "active" || finalized.RetirementReady {
		t.Fatalf("finalize=(%+v,%v)", finalized, err)
	}
}
